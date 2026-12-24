// SPDX-License-Identifier: GPL-2.0-only
/*
 * susfs_selinux_query.c - the query half of selinux_hide (SUSFS 2.4.0).
 *
 * The three LSM slots selinux_hide replaces only answer "may I set this label".
 * The matching question - "does u:r:su:s0 exist, and what may it do" - is
 * answered by selinuxfs, and on a KernelSU device the su/ksu types really are
 * in the policy, so /sys/fs/selinux/context and /access hand a detector the
 * answer for free.  Upstream closes that inside security/selinux with a fake
 * policydb (susfs_security_context_to_sid + susfs_security_compute_av_user) and
 * a fake status page.
 *
 * A module cannot build a fake policydb, and the running KernelSU here exports
 * no susfs_* helpers, so this layer answers the same questions from the real
 * policy with one rule: a su/ksu/ksud/magisk/zygisk/susfs type does not exist.
 *
 *   SEL_CONTEXT  (write_op[5])  CHECK_CONTEXT first, exactly like
 *                               sel_write_context, then a hidden type answers
 *                               -EINVAL the way an undefined context does;
 *                               anything else goes to the saved original.
 *   SEL_ACCESS   (write_op[6])  COMPUTE_AV first, then any hidden type on either
 *                               side answers -EINVAL; otherwise the original
 *                               computes and prints the decision.
 *   SEL_STATUS   (open hook)    app callers get a page that looks like a stock
 *                               boot instead of the real one, whose
 *                               sequence/policyload carries the policy reload
 *                               the manager did (the strongest selinux_hide
 *                               tell on a device that never re-enforces).
 *
 * Both write handlers are reached from selinux_transaction_write (a
 * .write callback), so they run in process context and may sleep.  The saved
 * originals are called through function pointers, so the call sites stay
 * __nocfi.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/version.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/cred.h>
#include <linux/kallsyms.h>	/* KSYM_SYMBOL_LEN: kallsyms_lookup() can write KSYM_NAME_LEN bytes */
#include <linux/gfp.h>
#include <linux/atomic.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <linux/jiffies.h>
#include <linux/delay.h>

#include "btf_layout.h"
#include "patch_memory.h"
#include "symbol_resolver.h"
#include "susfs_selinux_ctx.h"
#include "susfs_selinux_hide.h"
#include "susfs_selinux_query.h"
#include "susfs_core.h"
#include "susfs_log.h"

/* selinuxfs inode numbers: write_op[] is indexed by i_ino directly. */
#define SUSFS_SEL_CONTEXT_INO		5
#define SUSFS_SEL_ACCESS_INO		6
/* Simple-transaction payload limit, security/selinux/selinuxfs.c. */
#define SUSFS_SIMPLE_TRANSACTION_LIMIT	4096

/* security/selinux/include/flask.h + classmap order. */
#define SUSFS_SECINITSID_SECURITY	2
#define SUSFS_SECCLASS_SECURITY		1
/* security/selinux/include/av_permissions.h */
#define SUSFS_SECURITY__CHECK_CONTEXT	0x00000008
#define SUSFS_SECURITY__COMPUTE_AV	0x00000001

/* include/uapi/linux/selinux_netlink.h is not reachable from a module; the
 * page layout is an ABI with libselinux and has not changed since v1. */
struct susfs_selinux_kernel_status {
	u32 version;
	u32 sequence;
	u32 enforcing;
	u32 policyload;
	u32 deny_unknown;
} __packed;

typedef ssize_t (*susfs_write_op_fn)(struct file *, char *, size_t);
typedef int (*susfs_status_open_fn)(struct inode *, struct file *);

static susfs_write_op_fn *susfs_q_context_slot;
static susfs_write_op_fn susfs_q_context_orig;
static susfs_write_op_fn *susfs_q_access_slot;
static susfs_write_op_fn susfs_q_access_orig;
static susfs_status_open_fn *susfs_q_status_open_slot;
static susfs_status_open_fn susfs_q_status_open_orig;
static struct page *susfs_q_fake_status;

static bool susfs_q_context_ok;
static bool susfs_q_access_ok;
static bool susfs_q_status_ok;

#define SUSFS_Q_MAINT_INTERVAL_MS 10000
static struct delayed_work susfs_q_maint_work;
static bool susfs_q_maint_work_inited;
static bool susfs_q_maint_stopping;
static unsigned int susfs_q_maint_true_streak;

/* The registration input.  Each name is tried as a domain and as an object
 * type, with and without the _file suffix, so a manager that injects
 * u:object_r:ksu_file:s0 is covered without naming it here.  Only the ones the
 * policy really defines resolve; the rest are skipped. */
static const char *const susfs_sus_type_names[] = {
	"su", "ksu", "ksud", "magisk", "zygisk", "susfs",
};

static const char *const susfs_sus_fmts[] = {
	"u:r:%s:s0", "u:object_r:%s:s0",
	"u:r:%s_file:s0", "u:object_r:%s_file:s0",
};

#define SUSFS_SUS_TYPE_MAX	256

/* Filled by susfs_selinux_sus_type_register() and incrementally by the
 * sidtab scan work; entries are append-only and count is released after the
 * sid store, so the hot lookup stays lockless. */
static u32 susfs_sus_tab[SUSFS_SUS_TYPE_MAX];
static int susfs_sus_tab_count;
static DEFINE_SPINLOCK(susfs_sus_tab_lock);

/* The compare half - upstream's susfs_is_sus_type_rcu, over sids. */
static bool susfs_is_sus_type_rcu(u32 sid)
{
	int i, n = smp_load_acquire(&susfs_sus_tab_count);

	for (i = 0; i < n; i++)
		if (READ_ONCE(susfs_sus_tab[i]) == sid)
			return true;
	return false;
}

static void susfs_sus_tab_add(u32 sid)
{
	unsigned long flags;
	int i, n;

	spin_lock_irqsave(&susfs_sus_tab_lock, flags);
	n = susfs_sus_tab_count;
	for (i = 0; i < n; i++)
		if (susfs_sus_tab[i] == sid)
			goto out;
	if (n >= SUSFS_SUS_TYPE_MAX)
		goto out;
	WRITE_ONCE(susfs_sus_tab[n], sid);
	/* Publish the count last so a reader never sees a half-written row. */
	smp_store_release(&susfs_sus_tab_count, n + 1);
out:
	spin_unlock_irqrestore(&susfs_sus_tab_lock, flags);
}

bool susfs_selinux_sid_is_hidden(u32 sid)
{
	return susfs_is_sus_type_rcu(sid);
}

void susfs_selinux_sid_add(u32 sid)
{
	if (sid)
		susfs_sus_tab_add(sid);
}

bool susfs_selinux_context_base_hidden(const char *ctx)
{
	size_t i, j;

	if (!ctx)
		return false;
	for (i = 0; i < ARRAY_SIZE(susfs_sus_type_names); i++) {
		for (j = 0; j < ARRAY_SIZE(susfs_sus_fmts); j++) {
			char base[64];
			size_t blen;

			snprintf(base, sizeof(base), susfs_sus_fmts[j],
				 susfs_sus_type_names[i]);
			blen = strlen(base);
			if (!strncmp(ctx, base, blen) &&
			    (!ctx[blen] || ctx[blen] == ':'))
				return true;
		}
	}
	return false;
}

static void susfs_sus_tab_try(const char *ctx)
{
	u32 sid = 0;

	if (susfs_security_context_sid(ctx, strlen(ctx), &sid))
		return;
	susfs_sus_tab_add(sid);
	SUSFS_LOGI("selinux_query: registered %s sid=%u\n", ctx, sid);
}

/* Rule registering pass: runs once, in the process that loads the module (the
 * same loader that decides whether selinux_hide is on).  A context the policy
 * does not define simply fails to resolve, which is the normal case for a
 * device whose manager never injected that type. */
void susfs_selinux_sus_type_register(void)
{
	char ctx[64];
	size_t i, j;

	for (i = 0; i < ARRAY_SIZE(susfs_sus_type_names); i++) {
		for (j = 0; j < ARRAY_SIZE(susfs_sus_fmts); j++) {
			snprintf(ctx, sizeof(ctx), susfs_sus_fmts[j],
				 susfs_sus_type_names[i]);
			susfs_sus_tab_try(ctx);
		}
	}
	SUSFS_LOGI("selinux_query: hidden table holds %d sids\n",
		   READ_ONCE(susfs_sus_tab_count));
}

/* Does the table cover this context?  Anything it cannot resolve is left to
 * the original node, which rejects it exactly as it always did. */
static bool susfs_context_hidden(const char *ctx, size_t len)
{
	u32 sid = 0;

	if (!ctx || !len)
		return false;
	if (susfs_security_context_sid(ctx, len, &sid))
		return false;
	return susfs_is_sus_type_rcu(sid);
}

/* u32, not bool: xchg() has no 1-byte form on arm64. */
static u32 susfs_q_registered;

/* Only app uids outside KernelSU's allowlist see the fake answers, and only
 * while selinux_hide is armed - the same gate the parser hooks use; the
 * manager and su-granted apps are allowed through. */
static inline bool susfs_query_gate(void)
{
	return susfs_selinux_app_id() && susfs_selinux_hide_armed();
}

/* The table is normally filled by the loader (susfs_selinux_hide_init).  If the
 * manager armed selinux_hide after the module was loaded, the first gated query
 * fills it - once, in that process's context. */
static void susfs_query_register_once(void)
{
	if (READ_ONCE(susfs_q_registered))
		return;
	if (xchg(&susfs_q_registered, 1))
		return;
	susfs_selinux_sus_type_register();
}

static ssize_t __nocfi noinline
susfs_q_write_context(struct file *file, char *buf, size_t size)
{
	ssize_t rc;

	if (!susfs_query_gate())
		return susfs_q_context_orig(file, buf, size);
	susfs_query_register_once();

	/* Same first step as sel_write_context: the permission decides before
	 * anything about the context leaks. */
	rc = susfs_selinux_avc_perm(susfs_selinux_current_sid(),
				    SUSFS_SECINITSID_SECURITY,
				    SUSFS_SECCLASS_SECURITY,
				    SUSFS_SECURITY__CHECK_CONTEXT);
	if (rc)
		return rc;

	if (susfs_context_hidden(buf, size)) {
		SUSFS_LOGI("selinux_query: context hidden (pid %d)\n",
			   current->pid);
		return -EINVAL;
	}
	return susfs_q_context_orig(file, buf, size);
}

static ssize_t __nocfi noinline
susfs_q_write_access(struct file *file, char *buf, size_t size)
{
	char scon[256], tcon[256];
	unsigned int tclass;
	ssize_t rc;

	if (!susfs_query_gate())
		return susfs_q_access_orig(file, buf, size);
	susfs_query_register_once();

	rc = susfs_selinux_avc_perm(susfs_selinux_current_sid(),
				    SUSFS_SECINITSID_SECURITY,
				    SUSFS_SECCLASS_SECURITY,
				    SUSFS_SECURITY__COMPUTE_AV);
	if (rc)
		return rc;

	/* "scontext tcontext tclass"; a malformed body is the original's job. */
	if (sscanf(buf, "%255s %255s %u", scon, tcon, &tclass) != 3)
		return susfs_q_access_orig(file, buf, size);
	(void)tclass;

	if (susfs_context_hidden(scon, strlen(scon)) ||
	    susfs_context_hidden(tcon, strlen(tcon))) {
		SUSFS_LOGI("selinux_query: av hidden (pid %d)\n", current->pid);
		return -EINVAL;
	}
	return susfs_q_access_orig(file, buf, size);
}

static int __nocfi noinline
susfs_q_open_status(struct inode *inode, struct file *filp)
{
	int rc;

	rc = susfs_q_status_open_orig(inode, filp);
	if (rc)
		return rc;
	if (!susfs_query_gate() || !filp->private_data)
		return rc;
	susfs_query_register_once();

	if (!susfs_q_fake_status) {
		struct susfs_selinux_kernel_status *st;
		struct page *page;

		page = alloc_page(GFP_KERNEL | __GFP_ZERO);
		if (!page)
			return rc;	/* real page stays, just no cover */
		/* Start from the live page so version and deny_unknown stay
		 * whatever this kernel says, then rewrite the two fields that
		 * record history. */
		memcpy(page_address(page),
		       page_address((struct page *)filp->private_data),
		       sizeof(struct susfs_selinux_kernel_status));
		st = page_address(page);
		/* A stock boot ends with one policy load and one setenforce.
		 * The 6.10 status page gained a creation sentinel sequence. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
		st->sequence = 4;
		st->policyload = 1;
#else
		st->sequence = 0;
		st->policyload = 0;
#endif
		if (!st->enforcing)
			st->enforcing = 1;
		susfs_q_fake_status = page;
		SUSFS_LOGI("selinux_query: fake status page armed "
			   "(sequence=%u policyload=%u enforcing=%u)\n",
			   st->sequence, st->policyload, st->enforcing);
	}
	filp->private_data = susfs_q_fake_status;
	return rc;
}

static int susfs_q_patch(void *slot, void *fn)
{
	void *target = fn;

	return ksu_patch_text(slot, &target, sizeof(target),
			      KSU_PATCH_TEXT_FLUSH_DCACHE);
}

/* The slot has to hold the function we think it does before it is rewritten.
 *
 * On a CFI/BTI kernel the tables do not store the function itself: each entry
 * is a landing pad ("bti c; b <fn>", 8 bytes, one per target), which is what
 * the two /sys/fs/selinux write slots hold on 5.15.180.  So accept the plain
 * symbol, and accept a pad whose branch lands on it.  Anything else means the
 * table moved and the slot stays untouched.
 */
/* Branch target of a "bti c; b <fn>" landing pad, 0 when it is not one. */
static unsigned long susfs_q_pad_target(unsigned long pad)
{
	u32 insn[2] = { 0, 0 };
	long imm;

	if (!pad || pad & 3)
		return 0;
	memcpy(insn, (void *)pad, sizeof(insn));
	if (insn[0] != 0xd503245f ||			/* bti c */
	    (insn[1] & 0xfc000000) != 0x14000000)	/* b */
		return 0;
	imm = insn[1] & 0x03ffffff;
	if (imm & 0x02000000)				/* sign-extend imm26 */
		imm -= 0x04000000;
	/* "b" branches relative to its own address, i.e. pad + 4. */
	return pad + 4 + (unsigned long)(imm << 2);
}

static bool susfs_q_pad_branches_to(unsigned long pad, unsigned long fn)
{
	return fn && susfs_q_pad_target(pad) == fn;
}

static bool susfs_q_ptr_installed(void *slot, void *fn)
{
	unsigned long actual;

	if (!slot || !fn)
		return false;
	actual = READ_ONCE(*(unsigned long *)slot);
	if (!actual)
		return false;
	return actual == (unsigned long)fn ||
	       susfs_q_pad_branches_to(actual, (unsigned long)fn);
}

/* Is @addr a function whose kallsyms name carries @tail?  KernelSU replaces
 * these very slots with my_write_context/my_write_access/
 * my_sel_open_handle_status, so on a device the entry is somebody else's
 * handler, not selinuxfs' own.  Matching on the member's tail keeps the check
 * meaningful in both cases ("sel_write_context" and "my_write_context" both
 * carry it) without having to know who hooked it first. */
static bool susfs_q_name_has(unsigned long addr, const char *tail)
{
	/* ksu_symbol_name_of() hands this buffer to kallsyms_lookup(); for a
	 * module address module_address_lookup() strncpy()s up to
	 * KSYM_NAME_LEN - 1 bytes into it (zero-padding the tail).  A 128-byte
	 * buffer here was overflowed on KernelSU devices, clobbering the stack
	 * canary and panicking at susfs_q_slot_matches+0x588. */
	char buf[KSYM_SYMBOL_LEN];
	char *mod = NULL;
	int len;

	if (!addr)
		return false;
	len = ksu_symbol_name_of(addr, buf, &mod);
	if (len <= 0)
		return false;
	return strstr(buf, tail) != NULL;
}

static bool susfs_q_slot_matches(void *slot, const char *symbol,
				 const char *tail)
{
	unsigned long addrs[8];
	unsigned long actual = *(unsigned long *)slot;
	unsigned long target = 0;
	int n, i;

	/* Whatever the table already holds has to look like the handler: either
	 * the selinuxfs function itself, a landing pad onto it, or another
	 * component's replacement for it (KernelSU's, on a real device). */
	n = ksu_find_symbol_all(symbol, addrs, (int)ARRAY_SIZE(addrs));
	for (i = 0; i < n; i++) {
		if (addrs[i] == actual)
			return true;
		if (susfs_q_pad_branches_to(actual, addrs[i]))
			return true;
	}
	if (susfs_q_name_has(actual, tail))
		goto ok;
	target = susfs_q_pad_target(actual);
	if (target && susfs_q_name_has(target, tail))
		goto ok;
	pr_warn("susfs_guard_lkm: selinux_query: %s slot %#lx [%pS] does not look like %s\n",
		symbol, actual, (void *)actual, symbol);
	return false;
ok:
	SUSFS_LOGI("selinux_query: %s slot taken; displaced %pS (pass-through calls it)\n",
		   symbol, (void *)actual);
	return true;
}

/* Find file_operations.open without a BTF layout.
 *
 * 5.10's module-visible BTF does not expose file_operations (the layout
 * lookup fails on both 5.10 KMIs), which used to leave the status page
 * unspoofed there while context/access worked.  The operations object is a
 * static kernel symbol and its open slot points at sel_open_handle_status
 * (or a CFI landing pad onto it); scan the object for that pointer.  A
 * unique match is required so an unrelated callback can never be patched. */
static bool susfs_q_ptr_is_status_open(unsigned long actual)
{
	unsigned long target;

	if (!actual)
		return false;
	if (susfs_q_name_has(actual, "open_handle_status"))
		return true;
	target = susfs_q_pad_target(actual);
	return target && susfs_q_name_has(target, "open_handle_status");
}

static bool susfs_q_find_fops_open(unsigned long ops, size_t *out)
{
	size_t off, found_off = 0;
	bool found = false;

	if (!susfs_btf_member_offset_any("file_operations", "open", &off) &&
	    off <= 0x200) {
		*out = off;
		return true;
	}
	for (off = 0; off <= 0x200; off += sizeof(unsigned long)) {
		unsigned long actual = *(unsigned long *)(ops + off);

		if (!susfs_q_ptr_is_status_open(actual))
			continue;
		if (found)
			return false;
		found = true;
		found_off = off;
	}
	if (found)
		*out = found_off;
	return found;
}

static void susfs_q_arm_context(void)
{
	unsigned long write_op = find_kernel_symbol_exact_any("write_op");

	if (!write_op) {
		pr_warn("susfs_guard_lkm: selinux_query: write_op not found\n");
		return;
	}

	susfs_q_context_slot = (susfs_write_op_fn *)write_op +
			       SUSFS_SEL_CONTEXT_INO;
	if (!*susfs_q_context_slot ||
	    !susfs_q_slot_matches(susfs_q_context_slot, "sel_write_context",
				  "write_context"))
		return;
	susfs_q_context_orig = *susfs_q_context_slot;
	if (susfs_q_patch(susfs_q_context_slot, (void *)susfs_q_write_context)) {
		susfs_q_context_orig = NULL;
		susfs_q_context_ok = false;
	} else {
		susfs_q_context_ok = true;
		SUSFS_LOGI("selinux_query: context hooked (%pS -> %pS)\n",
			   (void *)susfs_q_context_orig,
			   (void *)susfs_q_write_context);
	}
}

static void susfs_q_arm_access(void)
{
	unsigned long write_op = find_kernel_symbol_exact_any("write_op");

	if (!write_op) {
		pr_warn("susfs_guard_lkm: selinux_query: write_op not found\n");
		return;
	}

	susfs_q_access_slot = (susfs_write_op_fn *)write_op +
			      SUSFS_SEL_ACCESS_INO;
	if (!*susfs_q_access_slot ||
	    !susfs_q_slot_matches(susfs_q_access_slot, "sel_write_access",
				  "write_access"))
		return;
	susfs_q_access_orig = *susfs_q_access_slot;
	if (susfs_q_patch(susfs_q_access_slot, (void *)susfs_q_write_access)) {
		susfs_q_access_orig = NULL;
		susfs_q_access_ok = false;
	} else {
		susfs_q_access_ok = true;
		SUSFS_LOGI("selinux_query: access hooked (%pS -> %pS)\n",
			   (void *)susfs_q_access_orig,
			   (void *)susfs_q_write_access);
	}
}

static void susfs_q_arm_context_access(void)
{
	susfs_q_arm_context();
	susfs_q_arm_access();
}

static void susfs_q_arm_status(void)
{
	unsigned long ops = find_kernel_symbol_exact_any("sel_handle_status_ops");
	size_t off = 0;

	if (!ops) {
		pr_warn("susfs_guard_lkm: selinux_query: sel_handle_status_ops not found\n");
		return;
	}
	if (!susfs_q_find_fops_open(ops, &off) || off > 0x200) {
		pr_warn("susfs_guard_lkm: selinux_query: no file_operations.open offset\n");
		return;
	}
	susfs_q_status_open_slot = (susfs_status_open_fn *)(ops + off);
	if (!*susfs_q_status_open_slot ||
	    !susfs_q_slot_matches(susfs_q_status_open_slot,
				      "sel_open_handle_status",
				      "open_handle_status"))
		return;
	susfs_q_status_open_orig = *susfs_q_status_open_slot;
	if (susfs_q_patch(susfs_q_status_open_slot, (void *)susfs_q_open_status)) {
		susfs_q_status_open_orig = NULL;
		return;
	}
	susfs_q_status_ok = true;
	SUSFS_LOGI("selinux_query: status open hooked (%pS -> %pS)\n",
		   (void *)susfs_q_status_open_orig, (void *)susfs_q_open_status);
}

static void susfs_q_maint_work_fn(struct work_struct *work)
{
	bool running = susfs_selinux_ksu_hide_running();

	if (running &&
	    !susfs_q_ptr_installed(susfs_q_context_slot,
				   (void *)susfs_q_write_context)) {
		if (++susfs_q_maint_true_streak >= 2) {
			susfs_q_maint_true_streak = 0;
			SUSFS_LOGI("selinux_query: re-arming query hooks after KSU re-enabled selinux_hide\n");
			if (!susfs_q_ptr_installed(susfs_q_context_slot,
						   (void *)susfs_q_write_context))
				susfs_q_arm_context();
			if (!susfs_q_ptr_installed(susfs_q_access_slot,
						   (void *)susfs_q_write_access))
				susfs_q_arm_access();
			if (!susfs_q_ptr_installed(susfs_q_status_open_slot,
						   (void *)susfs_q_open_status))
				susfs_q_arm_status();
		}
	} else {
		susfs_q_maint_true_streak = 0;
	}

	if (!READ_ONCE(susfs_q_maint_stopping))
		schedule_delayed_work(&susfs_q_maint_work,
				      msecs_to_jiffies(SUSFS_Q_MAINT_INTERVAL_MS));
}

int susfs_selinux_query_init(void)
{
	/* The hidden table is filled here, in the loader's process context, when
	 * selinux_hide is already armed - the same condition the answering gate
	 * uses.  If it is armed later, the first gated query fills it. */
	if (susfs_selinux_hide_armed()) {
		WRITE_ONCE(susfs_q_registered, 1);
		susfs_selinux_sus_type_register();
	}

	/* Arming is structural; whether a caller sees the cover is decided per
	 * call by susfs_query_gate(). */
	susfs_q_arm_context_access();
	susfs_q_arm_status();

	WRITE_ONCE(susfs_q_maint_stopping, false);
	susfs_q_maint_true_streak = 0;
	INIT_DELAYED_WORK(&susfs_q_maint_work, susfs_q_maint_work_fn);
	susfs_q_maint_work_inited = true;
	schedule_delayed_work(&susfs_q_maint_work,
			      msecs_to_jiffies(SUSFS_Q_MAINT_INTERVAL_MS));

	if (!susfs_q_context_ok && !susfs_q_access_ok && !susfs_q_status_ok) {
		SUSFS_LOGI("selinux_query: nothing armed\n");
		return -ENOENT;
	}
	SUSFS_LOGI("selinux_query: armed (context=%d access=%d status=%d)\n",
		   susfs_q_context_ok, susfs_q_access_ok, susfs_q_status_ok);
	return 0;
}

void susfs_selinux_query_exit(void)
{
	if (susfs_q_maint_work_inited) {
		WRITE_ONCE(susfs_q_maint_stopping, true);
		cancel_delayed_work_sync(&susfs_q_maint_work);
		susfs_q_maint_work_inited = false;
	}
	while (susfs_q_context_ok) {
		if (!susfs_q_context_orig) {
			pr_warn("susfs_guard_lkm: selinux_query: context restore has no original\n");
			ssleep(60);
			continue;
		}
		if (!susfs_q_patch(susfs_q_context_slot,
				   (void *)susfs_q_context_orig)) {
			susfs_q_context_ok = false;
			break;
		}
		pr_warn("susfs_guard_lkm: selinux_query: context restore failed, retrying\n");
		ssleep(60);
	}
	while (susfs_q_access_ok) {
		if (!susfs_q_access_orig) {
			pr_warn("susfs_guard_lkm: selinux_query: access restore has no original\n");
			ssleep(60);
			continue;
		}
		if (!susfs_q_patch(susfs_q_access_slot,
				   (void *)susfs_q_access_orig)) {
			susfs_q_access_ok = false;
			break;
		}
		pr_warn("susfs_guard_lkm: selinux_query: access restore failed, retrying\n");
		ssleep(60);
	}
	while (susfs_q_status_ok) {
		if (!susfs_q_status_open_orig) {
			pr_warn("susfs_guard_lkm: selinux_query: status restore has no original\n");
			ssleep(60);
			continue;
		}
		if (!susfs_q_patch(susfs_q_status_open_slot,
				   (void *)susfs_q_status_open_orig)) {
			susfs_q_status_ok = false;
			break;
		}
		pr_warn("susfs_guard_lkm: selinux_query: status restore failed, retrying\n");
		ssleep(60);
	}
	/* No slot points into this module any more; wait for an in-flight
	 * context/access/status handler before the module text is unmapped. */
	susfs_wait_for_readers();
	/* The fake page may still be in an app's filp->private_data or mapped
	 * through mmap(), and nothing here can prove otherwise, so it stays
	 * allocated: one page per load is cheaper than a use-after-free. */
	if (susfs_q_fake_status) {
		SUSFS_LOGI("selinux_query: fake status page kept (%d bytes)\n",
			   (int)PAGE_SIZE);
		susfs_q_fake_status = NULL;
	}
}
