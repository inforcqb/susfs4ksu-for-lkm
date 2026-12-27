// SPDX-License-Identifier: GPL-2.0
/*
 * susfs_hooks.c - one registration surface and one target table.
 *
 * Feature layers only call susfs_hook_register()/unregister().  This file owns
 * the installation, the backend choice and the ordered consumer list.
 *
 * Two consumer shapes share the table:
 *
 *  - structured: the target has a centre-owned inline wrapper (only these can
 *    be inline-hooked), the feature supplies pre()/post() over a typed context
 *    and the centre keeps one installation plus a consumer list;
 *  - raw: the feature owns the kprobe/kretprobe/kretprobe entry+ret handlers
 *    (and the instance data layout), the centre only registers and removes the
 *    probe set.  This is the migration shape for targets whose handler has to
 *    reinterpret pt_regs or return values itself; it moves installation into
 *    this layer without pretending the target has a portable context.
 *
 * sys_call_table replacement (FP) is the third backend and is owned here too:
 * the feature hands over its struct susfs_fp_hook.
 */
#include <linux/kernel.h>
#include <linux/bits.h>
#include <linux/dcache.h>
#include <linux/delay.h>
#include <linux/fs.h>
#include <linux/kprobes.h>
#include <linux/seq_file.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/version.h>
#include "susfs_hooks.h"
#include "susfs_hook_engine.h"
#include "susfs_fp_hook.h"
#include "susfs_kprobe.h"
#include "susfs_log.h"
#include "sus_path.h"
#include "patch_memory.h"
#include "lsm_hook.h"
#include "hk.h"
#include "hk_inline.h"

#define CONSUMERS_MAX 8
#define RAW_PROBES_MAX 64

enum hook_backend {
	BACKEND_NONE = 0,
	BACKEND_INLINE,
	BACKEND_KPROBE,
	BACKEND_FP,
	BACKEND_TABLE,
};

struct hook_target {
	const char *symbol;
	int slot;				/* -1: not in the inline map */
	const char *wrapper;			/* NULL: no structured wrapper */
	enum hook_backend backend;		/* structured installation */
	bool installed;
	struct susfs_hook *consumers[CONSUMERS_MAX];
	unsigned int nconsumers;
	struct hk_inline inline_hook;
	struct kprobe kp;
	struct susfs_hook *hook;		/* first consumer, for raw fallback */
};

static struct hook_target targets[SUSFS_HOOK_TARGET_COUNT];
static DEFINE_MUTEX(susfs_hooks_lock);

/* ---- structured target: slow_avc_audit ---- */

/* Entry-stub form (see susfs_avc_stub.S): the entry signs its return address and the
 * audit report is built from the actor fields the caller passed.  The stub keeps the
 * caller's SP/LR and calls this decision over the saved arguments, so the trampoline's
 * paciasp is replayed on the original frame.  A C wrapper would sign its own frame
 * instead (the FPAC class of panic) and could not hand the consumer's field changes back
 * to the call. */
extern void susfs_avc_stub(void);
extern unsigned long susfs_avc_tramp;

/* 6.4 dropped the leading struct selinux_state argument; the two shapes below follow it */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0)
__visible __nocfi noinline int susfs_avc_decide(u64 *r)
{
	struct susfs_avc_ctx ctx = {
		.ssid = (u32)r[0], .tsid = (u32)r[1], .tclass = (u16)r[2],
		.requested = (u32)r[3], .audited = (u32)r[4], .denied = (u32)r[5],
		.result = (int)r[6], .a = (void *)r[7],
	};
	unsigned int i;
	int skip = 0;

	for (i = 0; i < CONSUMERS_MAX; i++) {
		struct susfs_hook *c = READ_ONCE(targets[SUSFS_HOOK_TARGET_AVC_AUDIT].consumers[i]);

		if (c && c->pre)
			skip |= c->pre(&ctx);
	}
	/* write the adjusted fields back so the restore hands them to the call */
	r[0] = ctx.ssid;
	r[1] = ctx.tsid;
	return skip;
}

static int __nocfi avc_kprobe_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct susfs_avc_ctx ctx = {
		.ssid = (u32)regs->regs[0], .tsid = (u32)regs->regs[1],
		.tclass = (u16)regs->regs[2], .requested = (u32)regs->regs[3],
		.audited = (u32)regs->regs[4], .denied = (u32)regs->regs[5],
		.result = (int)regs->regs[6], .a = (void *)regs->regs[7],
	};
	unsigned int i;

	for (i = 0; i < CONSUMERS_MAX; i++) {
		struct susfs_hook *c = READ_ONCE(targets[SUSFS_HOOK_TARGET_AVC_AUDIT].consumers[i]);

		if (c && c->pre && c->pre(&ctx))
			return 1;
	}
	regs->regs[0] = ctx.ssid;
	regs->regs[1] = ctx.tsid;
	return 0;
}
#else
__visible __nocfi noinline int susfs_avc_decide(u64 *r)
{
	struct susfs_avc_ctx ctx = {
		.state = (void *)r[0], .ssid = (u32)r[1], .tsid = (u32)r[2],
		.tclass = (u16)r[3], .requested = (u32)r[4], .audited = (u32)r[5],
		.denied = (u32)r[6], .result = (int)r[7], .a = (void *)r[8],
	};
	unsigned int i;
	int skip = 0;

	for (i = 0; i < CONSUMERS_MAX; i++) {
		struct susfs_hook *c = READ_ONCE(targets[SUSFS_HOOK_TARGET_AVC_AUDIT].consumers[i]);

		if (c && c->pre)
			skip |= c->pre(&ctx);
	}
	r[0] = (u64)(unsigned long)ctx.state;
	r[1] = ctx.ssid;
	r[2] = ctx.tsid;
	return skip;
}

static int __nocfi avc_kprobe_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct susfs_avc_ctx ctx = {
		.state = (void *)regs->regs[0], .ssid = (u32)regs->regs[1],
		.tsid = (u32)regs->regs[2], .tclass = (u16)regs->regs[3],
		.requested = (u32)regs->regs[4], .audited = (u32)regs->regs[5],
		.denied = (u32)regs->regs[6], .result = (int)regs->regs[7],
		.a = (void *)regs->regs[8],
	};
	unsigned int i;

	for (i = 0; i < CONSUMERS_MAX; i++) {
		struct susfs_hook *c = READ_ONCE(targets[SUSFS_HOOK_TARGET_AVC_AUDIT].consumers[i]);

		if (c && c->pre && c->pre(&ctx))
			return 1;
	}
	regs->regs[1] = ctx.ssid;
	regs->regs[2] = ctx.tsid;
	return 0;
}
#endif

static bool target_is_avc(enum susfs_hook_target target)
{
	return target == SUSFS_HOOK_TARGET_AVC_AUDIT;
}

/* ---- structured target: VFS inode_permission (sus_path), entry-stub form ---- */

extern void susfs_inode_perm_stub(void);
extern unsigned long susfs_inode_perm_tramp;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
__visible __nocfi noinline int susfs_inode_perm_decide(u64 *r)
{
	struct susfs_inode_ctx ctx = { .inode = (struct inode *)r[1], .mask = (int)r[2], .ret = 0 };
	unsigned int i;
	int skip = 0;

	for (i = 0; i < CONSUMERS_MAX; i++) {
		struct susfs_hook *c = READ_ONCE(targets[SUSFS_HOOK_TARGET_INODE_PERMISSION].consumers[i]);

		if (c && c->pre)
			skip |= c->pre(&ctx);
	}
	return skip ? (int)ctx.ret : 0;
}
#else
__visible __nocfi noinline int susfs_inode_perm_decide(u64 *r)
{
	struct susfs_inode_ctx ctx = { .inode = (struct inode *)r[0], .mask = (int)r[1], .ret = 0 };
	unsigned int i;
	int skip = 0;

	for (i = 0; i < CONSUMERS_MAX; i++) {
		struct susfs_hook *c = READ_ONCE(targets[SUSFS_HOOK_TARGET_INODE_PERMISSION].consumers[i]);

		if (c && c->pre)
			skip |= c->pre(&ctx);
	}
	return skip ? (int)ctx.ret : 0;
}
#endif

/* ---- structured target: VFS vfs_open (sus_path), entry-stub form ----
 *
 * vfs_open starts with a PAC prologue on this tree, so a C wrapper cannot be
 * its detour (the trampoline would sign the wrapper's frame).  The stub runs
 * with the target's SP and LR, restores them, and jumps to the trampoline,
 * which replays the paciasp exactly as the real entry would.  The stub is
 * assembly (susfs_vfs_stub.S) and calls this decision function.
 */
extern void susfs_vfs_open_stub(void);
extern unsigned long susfs_vfs_open_tramp;

int __nocfi susfs_vfs_open_decide(const struct path *path, struct file *file)
{
	struct susfs_inode_ctx ctx = {
		.inode = (path && path->dentry) ? d_inode(path->dentry) : NULL,
		.path = path,
		.ret = 0,
	};
	unsigned int i;
	int skip = 0;

	for (i = 0; i < CONSUMERS_MAX; i++) {
		struct susfs_hook *c = READ_ONCE(targets[SUSFS_HOOK_TARGET_VFS_OPEN].consumers[i]);

		if (c && c->pre)
			skip |= c->pre(&ctx);
	}
	return skip ? (int)ctx.ret : 0;
}

/* ---- structured targets: fs/namei.c lookup faces (sus_path) ----
 *
 * Return hooks: the entry stub runs the trampoline (which replays the
 * overwritten prologue and falls into the body), the body returns to the stub,
 * and the stub hands the saved argument window plus the real return value to
 * one of these decisions.  That way the answer can be replaced after the body
 * ran, which a plain entry hook could not do.  filename_lookup is preferred
 * over path_lookupat; each is armed only when the loader proved it out of
 * line (map slots FILENAME_LOOKUP/PATH_LOOKUPAT).
 */
extern void susfs_path_lookupat_stub(void);
extern unsigned long susfs_path_lookupat_tramp;
extern void susfs_filename_lookup_stub(void);
extern unsigned long susfs_filename_lookup_tramp;
extern void susfs_user_path_at_empty_stub(void);
extern unsigned long susfs_user_path_at_empty_tramp;
extern void susfs_user_path_at_stub(void);
extern unsigned long susfs_user_path_at_tramp;
extern void susfs_filename_parentat_stub(void);
extern unsigned long susfs_filename_parentat_tramp;
extern void susfs_filename_parentat7_stub(void);
extern unsigned long susfs_filename_parentat7_tramp;
extern void susfs_do_open_execat_stub(void);
extern unsigned long susfs_do_open_execat_tramp;

static long __nocfi
susfs_lookup_decide(struct path *path, long ret,
		    enum susfs_hook_target target)
{
	struct susfs_inode_ctx ctx = { .inode = NULL, .ret = 0 };
	unsigned int i, n = READ_ONCE(targets[target].nconsumers);
	int skip = 0;

	/* Common case: no rule layer is armed, so the inline face costs the stub
	 * call and nothing else. */
	if (ret || !path || !path->dentry || !n ||
	    unlikely(sus_path_lookup_bypassed()))
		return ret;
	ctx.inode = d_inode(path->dentry);
	ctx.path = path;
	for (i = 0; i < n; i++) {
		struct susfs_hook *c = READ_ONCE(targets[target].consumers[i]);

		if (c && c->pre)
			skip |= c->pre(&ctx);
	}
	if (!skip)
		return ret;
	/* The caller does not put a failed lookup: drop the reference here. */
	path_put(path);
	return ctx.ret;
}

long __nocfi susfs_path_lookupat_decide(unsigned long *saved)
{
	return susfs_lookup_decide((struct path *)saved[2], (long)saved[20],
				   SUSFS_HOOK_TARGET_PATH_LOOKUPAT);
}

long __nocfi susfs_filename_lookup_decide(unsigned long *saved)
{
	/* filename_lookup() returns 32-bit int in w0; on AArch64 a negative
	 * errno like -ENOTDIR arrives zero-extended in x0 (0x00000000ffffffec),
	 * so narrow through int before comparing against -ENOTDIR. */
	int ret = (int)saved[20];

	if (unlikely(ret == -ENOTDIR) &&
	    READ_ONCE(targets[SUSFS_HOOK_TARGET_FILENAME_LOOKUP].nconsumers)) {
		const struct filename *fname = (const struct filename *)saved[1];

		if (fname && !IS_ERR(fname) && fname->name &&
		    sus_path_enotdir_hidden((int)saved[0], fname->name))
			return -ENOENT;
	}
	return susfs_lookup_decide((struct path *)saved[3], (long)ret,
				   SUSFS_HOOK_TARGET_FILENAME_LOOKUP);
}

/* The lookup-family syscalls (faccessat/faccessat2, readlinkat, statfs,
 * chdir, chmod, chown, utimensat, truncate, ...) all enter through
 * user_path_at_empty (<= 6.11) or user_path_at (>= 6.12).  Neither reports
 * the hidden path through the lookup ret hooks when the call is inlined into
 * the syscall, and the missing path answers ENOENT while a hidden
 * non-directory can still fail with ENOTDIR on the trailing slash/path walk.
 * Translate that one return value here so every caller of the common entry
 * agrees with the missing path.
 */
static long __nocfi susfs_user_path_decide(unsigned long *saved)
{
	int ret = (int)saved[20];

	if (unlikely(ret == -ENOTDIR) &&
	    sus_path_enotdir_hidden_user((int)saved[0],
					 (const char __user *)saved[1]))
		return -ENOENT;
	return (long)ret;
}

long __nocfi susfs_user_path_at_empty_decide(unsigned long *saved)
{
	return susfs_user_path_decide(saved);
}

long __nocfi susfs_user_path_at_decide(unsigned long *saved)
{
	return susfs_user_path_decide(saved);
}

/* filename_parentat()/__filename_parentat() is the common entry of the
 * create/rename/unlink family (including the legacy AArch32 spellings).
 * Before 5.15 the ABI returns struct filename * and consumes the name on
 * failure, so the name cannot be read after the call; the >= 5.15 ABI returns
 * int and keeps the caller's name, which is the one this ret hook translates.
 */
static long __nocfi susfs_parentat_decide(unsigned long *saved)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
	const struct filename *fname = (const struct filename *)saved[1];
	int ret = (int)saved[20];

	if (unlikely(ret == -ENOTDIR) && fname && !IS_ERR(fname) &&
	    fname->name &&
	    sus_path_enotdir_hidden((int)saved[0], fname->name))
		return -ENOENT;
	return (long)ret;
#else
	return (long)saved[20];
#endif
}

long __nocfi susfs_filename_parentat_decide(unsigned long *saved)
{
	return susfs_parentat_decide(saved);
}

long __nocfi susfs_filename_parentat7_decide(unsigned long *saved)
{
	return susfs_parentat_decide(saved);
}

/* do_open_execat(fd, struct filename *name, flags) returns struct file * or
 * ERR_PTR; the caller keeps the name alive, so the ret hook can translate
 * -ENOTDIR here for both execve and execveat (native and compat). */
long __nocfi susfs_do_open_execat_decide(unsigned long *saved)
{
	struct file *file = (struct file *)saved[20];
	const struct filename *fname = (const struct filename *)saved[1];

	if (IS_ERR(file) && PTR_ERR(file) == -ENOTDIR && fname &&
	    !IS_ERR(fname) && fname->name &&
	    sus_path_enotdir_hidden((int)saved[0], fname->name))
		return (long)ERR_PTR(-ENOENT);
	return (long)file;
}

/* path_openat returns struct file *, not a path: the decision runs after the
 * body returned, so it can fput a hidden file and hand back ERR_PTR(-ENOENT). */
extern void susfs_path_openat_stub(void);
extern unsigned long susfs_path_openat_tramp;

long __nocfi susfs_path_openat_decide(unsigned long *saved)
{
	struct file *file = (struct file *)saved[20];
	struct susfs_inode_ctx ctx = { .inode = NULL, .ret = 0 };
	unsigned int i, n = READ_ONCE(targets[SUSFS_HOOK_TARGET_PATH_OPENAT].nconsumers);
	int skip = 0;

	if (IS_ERR_OR_NULL(file) || !n)
		return (long)file;
	ctx.inode = file_inode(file);
	ctx.path = &file->f_path;
	for (i = 0; i < n; i++) {
		struct susfs_hook *c = READ_ONCE(targets[SUSFS_HOOK_TARGET_PATH_OPENAT].consumers[i]);

		if (c && c->pre)
			skip |= c->pre(&ctx);
	}
	if (!skip)
		return (long)file;
	fput(file);
	return (long)ERR_PTR(-ENOENT);
}

/* ---- structured targets: proc symlink resolvers (sus_map) ----
 *
 * map_files_get_link (fs/proc/base.c) and proc_fd_link (fs/proc/fd.c) both
 * implement ei->op.proc_get_link:
 *   int fn(struct dentry *dentry, struct path *path [, struct task_struct *task])
 * On success (return 0) they populate *path and take a path_get() reference
 * whose ownership transfers to proc_pid_readlink()/proc_pid_get_link() only on
 * the 0 return path.  Running as an inline return hook in process context
 * avoids kretprobe exception overhead and lets us drop the reference directly
 * via path_put().
 */
extern void susfs_stub_map_files_get_link(void);
extern unsigned long susfs_stub_map_files_get_link_tramp;
extern void susfs_stub_proc_fd_link(void);
extern unsigned long susfs_stub_proc_fd_link_tramp;
extern void susfs_selinux_sid_stub(void);
extern unsigned long susfs_selinux_sid_tramp;
extern void susfs_selinux_sid2ctx_stub(void);
extern unsigned long susfs_selinux_sid2ctx_tramp;

static long __nocfi
susfs_proc_link_decide(struct path *path, unsigned long raw_ret,
		       enum susfs_hook_target target)
{
	struct susfs_inode_ctx ctx = { .inode = NULL, .ret = -ENOENT };
	unsigned int i;
	int skip = 0;

	/* proc_get_link returns 32-bit int in w0 (0 on success, -errno on
	 * failure); narrow through int so a zero-extended negative errno is
	 * passed through unchanged. */
	if ((int)raw_ret != 0 || !path || !path->dentry ||
	    !READ_ONCE(targets[target].nconsumers))
		return (long)raw_ret;
	ctx.inode = d_inode(path->dentry);
	ctx.path = path;
	for (i = 0; i < CONSUMERS_MAX; i++) {
		struct susfs_hook *c = READ_ONCE(targets[target].consumers[i]);

		if (c && c->pre)
			skip |= c->pre(&ctx);
	}
	if (!skip)
		return (long)raw_ret;
	/* Process context: drop the path_get() reference the resolver handed
	 * out before turning the return value into an error. */
	path_put(path);
	return ctx.ret;
}

__visible __nocfi noinline long susfs_map_files_get_link_decide(unsigned long *saved)
{
	return susfs_proc_link_decide((struct path *)saved[1], saved[20],
				      SUSFS_HOOK_TARGET_MAP_FILES_GET_LINK);
}

__visible __nocfi noinline long susfs_proc_fd_link_decide(unsigned long *saved)
{
	return susfs_proc_link_decide((struct path *)saved[1], saved[20],
				      SUSFS_HOOK_TARGET_PROC_FD_LINK);
}

/* Only a target with a centre-owned wrapper can be inline-hooked and can carry
 * more than one consumer.  Raw targets are installed per consumer. */
static struct hook_target *target_of(enum susfs_hook_target target)
{
	if ((unsigned int)target >= SUSFS_HOOK_TARGET_COUNT)
		return NULL;
	if (!target_is_avc(target) &&
	    target != SUSFS_HOOK_TARGET_INODE_PERMISSION &&
	    target != SUSFS_HOOK_TARGET_VFS_OPEN &&
	    target != SUSFS_HOOK_TARGET_ARM64_SYS_NEWUNAME &&
	    target != SUSFS_HOOK_TARGET_S_SHOW &&
	    target != SUSFS_HOOK_TARGET_M_SHOW &&
	    target != SUSFS_HOOK_TARGET_PATH_LOOKUPAT &&
	    target != SUSFS_HOOK_TARGET_FILENAME_LOOKUP &&
	    target != SUSFS_HOOK_TARGET_PATH_OPENAT &&
	    target != SUSFS_HOOK_TARGET_MAP_FILES_GET_LINK &&
	    target != SUSFS_HOOK_TARGET_PROC_FD_LINK &&
	    target != SUSFS_HOOK_TARGET_GENERIC_SHUTDOWN_SUPER &&
	    target != SUSFS_HOOK_TARGET_SHOW_MAP &&
	    target != SUSFS_HOOK_TARGET_SHOW_SMAP &&
	    target != SUSFS_HOOK_TARGET_SELINUX_CTX_TO_SID &&
	    target != SUSFS_HOOK_TARGET_SELINUX_SID_TO_CTX &&
	    target != SUSFS_HOOK_TARGET_USER_PATH_AT_EMPTY &&
	    target != SUSFS_HOOK_TARGET_USER_PATH_AT &&
	    target != SUSFS_HOOK_TARGET_FILENAME_PARENTAT &&
	    target != SUSFS_HOOK_TARGET_FILENAME_PARENTAT_7 &&
	    target != SUSFS_HOOK_TARGET_DO_OPEN_EXECAT)
		return NULL;
	return &targets[target];
}

static bool consumer_present(struct hook_target *t, struct susfs_hook *hook)
{
	unsigned int i;

	for (i = 0; i < CONSUMERS_MAX; i++)
		if (t->consumers[i] == hook)
			return true;
	return false;
}

static int add_consumer(struct hook_target *t, struct susfs_hook *hook)
{
	unsigned int i;

	if (consumer_present(t, hook))
		return SUSFS_HOOK_OK;
	for (i = 0; i < CONSUMERS_MAX; i++) {
		if (!t->consumers[i]) {
			WRITE_ONCE(t->consumers[i], hook);
			t->nconsumers++;
			return SUSFS_HOOK_OK;
		}
	}
	return SUSFS_HOOK_INSTALL_FAILED;
}

static void remove_consumer(struct hook_target *t, struct susfs_hook *hook)
{
	unsigned int i;

	for (i = 0; i < CONSUMERS_MAX; i++) {
		if (t->consumers[i] == hook) {
			WRITE_ONCE(t->consumers[i], NULL);
			t->nconsumers--;
			return;
		}
	}
}

/* __arm64_sys_newuname has a PAC prologue, so it uses the return-hook stub
 * (susfs_lookup_stub.S) instead of the C wrapper form. */
extern void susfs_uname_stub(void);
extern unsigned long susfs_uname_tramp;

/* the unified hk_inline_hook() takes the stub through a pointer (NULL means "not set");
 * this keeps the stub call sites readable. */
static int susfs_hk_inline_stub(struct hk_inline *ih, const char *sym,
				unsigned long stub, unsigned long *tramp)
{
	return hk_inline_hook(ih, sym, NULL, NULL, &stub, tramp);
}

/* ---- structured target: generic_shutdown_super ---- */

extern void susfs_shutdown_super_stub(void);
extern unsigned long susfs_shutdown_super_tramp;

/* Runs in the unmounting task (kill_anon_super -> deactivate_locked_super -> cleanup_mnt),
 * so a consumer may sleep - sus_path drops the inodes it holds for that super_block here,
 * before the VFS checks s_inodes.  The hook itself has to be the entry stub form: the entry
 * carries a PAC prologue on the DDK trees (and may already hold a kprobe's BRK), and this
 * call site is where "no sleep" would be fatal if it were a kprobe. */
__visible __nocfi noinline void susfs_shutdown_super_decide(void *sb)
{
	struct susfs_shutdown_ctx ctx = { .sb = sb };
	unsigned int i;

	for (i = 0; i < CONSUMERS_MAX; i++) {
		struct susfs_hook *c = READ_ONCE(targets[SUSFS_HOOK_TARGET_GENERIC_SHUTDOWN_SUPER].consumers[i]);

		if (c && c->pre)
			c->pre(&ctx);
	}
}

static int install_inline(struct hook_target *t, struct susfs_hook *h)
{
	int rc;

	t->hook = h;
	/* The table-identity callbacks have no map slot: their symbol is resolved
	 * by the feature and installed through the PAC-safe stub form. */
	if (h->target == SUSFS_HOOK_TARGET_S_SHOW ||
	    h->target == SUSFS_HOOK_TARGET_M_SHOW) {
		if (!h->stub || !h->tramp)
			return SUSFS_HOOK_INSTALL_FAILED;
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)h->stub, h->tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (h->target == SUSFS_HOOK_TARGET_SELINUX_CTX_TO_SID) {
		unsigned long stub = (unsigned long)susfs_selinux_sid_stub;

		if (!susfs_hook_engine_active())
			return SUSFS_HOOK_INSTALL_FAILED;
		rc = hk_inline_hook(&t->inline_hook, t->symbol, NULL, NULL,
				    &stub, &susfs_selinux_sid_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (h->target == SUSFS_HOOK_TARGET_SELINUX_SID_TO_CTX) {
		unsigned long stub = (unsigned long)susfs_selinux_sid2ctx_stub;

		if (!susfs_hook_engine_active())
			return SUSFS_HOOK_INSTALL_FAILED;
		rc = hk_inline_hook(&t->inline_hook, t->symbol, NULL, NULL,
				    &stub, &susfs_selinux_sid2ctx_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (!susfs_hook_engine_active() || t->slot < 0)
		return SUSFS_HOOK_INSTALL_FAILED;
	/* The loader proves a symbol is reachable by triggering it during its probe run.
	 * generic_shutdown_super only runs when a filesystem is unmounted, which that run
	 * never does, so its bit is not the proof here - the symbol is resolved and the
	 * entry is checked directly instead. */
	if (t->slot != SUSFS_HOOK_GENERIC_SHUTDOWN_SUPER &&
	    !susfs_hook_slot_enabled((enum susfs_hook_slot)t->slot))
		return SUSFS_HOOK_INSTALL_FAILED;
	if (t->slot == SUSFS_HOOK_GENERIC_SHUTDOWN_SUPER) {
		unsigned long stub = (unsigned long)susfs_shutdown_super_stub;

		rc = hk_inline_hook(&t->inline_hook, t->symbol, NULL, NULL,
				    &stub, &susfs_shutdown_super_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (t->slot == SUSFS_HOOK_VFS_OPEN) {
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)susfs_vfs_open_stub,
					 &susfs_vfs_open_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (t->slot == SUSFS_HOOK_PATH_LOOKUPAT) {
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)susfs_path_lookupat_stub,
					 &susfs_path_lookupat_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (t->slot == SUSFS_HOOK_FILENAME_LOOKUP) {
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)susfs_filename_lookup_stub,
					 &susfs_filename_lookup_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (t->slot == SUSFS_HOOK_PATH_OPENAT) {
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)susfs_path_openat_stub,
					 &susfs_path_openat_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (t->slot == SUSFS_HOOK_USER_PATH_AT_EMPTY) {
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)susfs_user_path_at_empty_stub,
					 &susfs_user_path_at_empty_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (t->slot == SUSFS_HOOK_USER_PATH_AT) {
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)susfs_user_path_at_stub,
					 &susfs_user_path_at_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (t->slot == SUSFS_HOOK_FILENAME_PARENTAT) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)susfs_filename_parentat_stub,
					 &susfs_filename_parentat_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
#else
		return SUSFS_HOOK_INSTALL_FAILED;
#endif
	}
	if (t->slot == SUSFS_HOOK_FILENAME_PARENTAT_7) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)susfs_filename_parentat7_stub,
					 &susfs_filename_parentat7_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
#else
		return SUSFS_HOOK_INSTALL_FAILED;
#endif
	}
	if (t->slot == SUSFS_HOOK_DO_OPEN_EXECAT) {
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)susfs_do_open_execat_stub,
					 &susfs_do_open_execat_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (t->slot == SUSFS_HOOK_ARM64_SYS_NEWUNAME) {
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)susfs_uname_stub,
					 &susfs_uname_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (t->slot == SUSFS_HOOK_SLOW_AVC_AUDIT) {
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)susfs_avc_stub,
					 &susfs_avc_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (t->slot == SUSFS_HOOK_INODE_PERMISSION) {
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)susfs_inode_perm_stub,
					 &susfs_inode_perm_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (t->slot == SUSFS_HOOK_MAP_FILES_GET_LINK) {
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)susfs_stub_map_files_get_link,
					 &susfs_stub_map_files_get_link_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	if (t->slot == SUSFS_HOOK_PROC_FD_LINK) {
		rc = susfs_hk_inline_stub(&t->inline_hook, t->symbol,
					 (unsigned long)susfs_stub_proc_fd_link,
					 &susfs_stub_proc_fd_link_tramp);
		if (rc)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_INLINE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	/* every inline target installs as an entry stub now: the C-wrapper form is gone
	 * (a wrapper signs the target's prologue with its own SP - the FPAC class of panic -
	 * and cannot hand field changes back to the call). */
	return SUSFS_HOOK_INSTALL_FAILED;
}

static int __nocfi vfs_open_kprobe_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct path *path = (struct path *)regs->regs[0];
	struct susfs_inode_ctx ctx = {
		.inode = (path && path->dentry) ? d_inode(path->dentry) : NULL,
		.path = path,
		.ret = 0,
	};
	unsigned int i;
	int skip = 0;

	for (i = 0; i < CONSUMERS_MAX; i++) {
		struct susfs_hook *c = READ_ONCE(targets[SUSFS_HOOK_TARGET_VFS_OPEN].consumers[i]);

		if (c && c->pre)
			skip |= c->pre(&ctx);
	}
	if (!skip)
		return 0;
	/* Answer as vfs_open would have: return to the caller with ctx.ret. */
	susfs_kprobe_skip(regs, (unsigned long)ctx.ret);
	return 1;
}

static int raw_probes_install(struct susfs_hook *h);
static void raw_probes_uninstall(struct susfs_hook *h);

static int install_table(struct hook_target *t, struct susfs_hook *h)
{
	struct seq_operations *op = h->seq_op;

	t->hook = h;
	if (!op || !h->seq_wrap)
		return SUSFS_HOOK_INSTALL_FAILED;
	h->seq_orig = (void *)READ_ONCE(op->show);
	if (!h->seq_orig)
		return SUSFS_HOOK_INSTALL_FAILED;
	if (ksu_patch_text((void *)&op->show, &h->seq_wrap,
			   sizeof(h->seq_wrap), KSU_PATCH_TEXT_FLUSH_DCACHE))
		return SUSFS_HOOK_INSTALL_FAILED;
	t->backend = BACKEND_TABLE;
	t->installed = true;
	return SUSFS_HOOK_OK;
}

static int install_kprobe(struct hook_target *t, struct susfs_hook *h)
{
	int rc;

	t->hook = h;
	/* A structured target may still fall back to the feature's own probe set
	 * (uname's kretprobe): the centre installs it, the handler stays there. */
	if (h->probes && h->nprobes) {
		rc = raw_probes_install(h);
		if (rc != SUSFS_HOOK_OK && rc != SUSFS_HOOK_FALLBACK)
			return SUSFS_HOOK_INSTALL_FAILED;
		t->backend = BACKEND_KPROBE;
		t->installed = true;
		return SUSFS_HOOK_OK;
	}
	t->kp.symbol_name = t->symbol;
	if (t->slot == SUSFS_HOOK_SLOW_AVC_AUDIT)
		t->kp.pre_handler = avc_kprobe_pre;
	else if (t->slot == SUSFS_HOOK_VFS_OPEN)
		t->kp.pre_handler = vfs_open_kprobe_pre;
	else
		t->kp.pre_handler = NULL;
	if (!t->kp.pre_handler)
		return SUSFS_HOOK_INSTALL_FAILED;
	if (register_kprobe(&t->kp))
		return SUSFS_HOOK_INSTALL_FAILED;
	t->backend = BACKEND_KPROBE;
	t->installed = true;
	return SUSFS_HOOK_OK;
}

static void uninstall_target(struct hook_target *t)
{
	if (!t->installed)
		return;
	if (t->backend == BACKEND_INLINE)
		hk_inline_unhook(&t->inline_hook);
	else if (t->backend == BACKEND_KPROBE) {
		if (t->hook && t->hook->probes && t->hook->nprobes) {
			raw_probes_uninstall(t->hook);
		} else {
			unregister_kprobe(&t->kp);
			/* register_kprobe() writes .addr on success and never clears
			 * it; a second register with .addr non-NULL and .symbol_name
			 * set is -EINVAL, so an enable/disable/enable cycle failed
			 * with -225.  Put the target back to its named state. */
			t->kp.addr = NULL;
			t->kp.symbol_name = t->symbol;
		}
	} else if (t->backend == BACKEND_TABLE) {
		struct susfs_hook *h = t->hook;

		if (h && h->seq_op && h->seq_orig &&
		    ksu_patch_text((void *)&h->seq_op->show, &h->seq_orig,
				   sizeof(h->seq_orig),
				   KSU_PATCH_TEXT_FLUSH_DCACHE)) {
			/* The callback still points at this module.  Keeping installed set is
			 * what makes susfs_hooks_exit() retry instead of letting the unload
			 * proceed with a stale pointer. */
			pr_err("susfs_hooks: %s table restore failed, keeping it installed\n",
			       h->name);
			return;
		}
	}
	t->backend = BACKEND_NONE;
	t->installed = false;
}

/* ---- raw consumers: centre-owned installation of feature-owned probes ---- */

static bool raw_hook(const struct susfs_hook *h)
{
	return h->fp || h->probes || h->lsm;
}

static void raw_probes_rollback(struct susfs_hook *h, unsigned int upto)
{
	unsigned int i;

	for (i = 0; i < upto; i++) {
		if (!(h->probe_mask & BIT_ULL(i)))
			continue;
		if (h->probes[i].kr) {
			unregister_kretprobe(h->probes[i].kr);
			susfs_krp_forget_addr(h->probes[i].kr);
		} else if (h->probes[i].kp) {
			unregister_kprobe(h->probes[i].kp);
			susfs_kp_forget_addr(h->probes[i].kp);
		}
	}
	h->probe_mask = 0;
}

static int raw_probes_install(struct susfs_hook *h)
{
	unsigned int i;
	int inst = 0, degraded = 0;

	if (!h->probes || !h->nprobes || h->nprobes > RAW_PROBES_MAX)
		return SUSFS_HOOK_INSTALL_FAILED;
	h->probe_mask = 0;
	for (i = 0; i < h->nprobes; i++) {
		const struct susfs_hook_probe *p = &h->probes[i];
		int rc;

		if (p->kr) {
			rc = register_kretprobe(p->kr);
			if (rc) {
				susfs_krp_forget_addr(p->kr);
			} else {
				h->probe_mask |= BIT_ULL(i);
				inst++;
				continue;
			}
		} else if (p->kp) {
			rc = register_kprobe(p->kp);
			if (rc) {
				susfs_kp_forget_addr(p->kp);
			} else {
				h->probe_mask |= BIT_ULL(i);
				inst++;
				continue;
			}
		} else {
			rc = -EINVAL;
		}
		if (p->required) {
			raw_probes_rollback(h, i);
			return SUSFS_HOOK_INSTALL_FAILED;
		}
		degraded = 1;
	}
	if (!inst)
		return SUSFS_HOOK_INSTALL_FAILED;
	h->installed = true;
	h->backend = SUSFS_HOOK_BACKEND_KPROBE;
	return degraded ? SUSFS_HOOK_FALLBACK : SUSFS_HOOK_OK;
}

static void raw_probes_uninstall(struct susfs_hook *h)
{
	raw_probes_rollback(h, h->nprobes);
}

static int raw_fp_install(struct susfs_hook *h)
{
	int rc;

	if (!h->fp)
		return SUSFS_HOOK_INSTALL_FAILED;
	rc = susfs_fp_install(h->fp);
	if (rc) {
		/* A failed rollback can leave our wrapper in the table.  Keep the
		 * hook marked installed so the exit path retries the restore. */
		if (h->fp->installed) {
			h->installed = true;
			h->backend = SUSFS_HOOK_BACKEND_FP;
		}
		return SUSFS_HOOK_INSTALL_FAILED;
	}
	h->installed = true;
	h->backend = SUSFS_HOOK_BACKEND_FP;
	return SUSFS_HOOK_OK;
}

static void raw_fp_uninstall(struct susfs_hook *h)
{
	int rc;

	while ((rc = susfs_fp_remove(h->fp))) {
		pr_warn("susfs_hooks: %s fp restore failed %d, retrying\n",
			h->name ? h->name : "?", rc);
		ssleep(60);
	}
	h->installed = false;
	h->backend = SUSFS_HOOK_BACKEND_NONE;
}

static int raw_lsm_install(struct susfs_hook *h)
{
	int rc;

	if (!h->lsm)
		return SUSFS_HOOK_INSTALL_FAILED;
	rc = ksu_register_lsm_hook(h->lsm);
	if (rc)
		return SUSFS_HOOK_INSTALL_FAILED;
	h->installed = true;
	h->backend = SUSFS_HOOK_BACKEND_LSM;
	return SUSFS_HOOK_OK;
}

static void raw_lsm_uninstall(struct susfs_hook *h)
{
	int rc;

	while ((rc = ksu_unregister_lsm_hook(h->lsm))) {
		pr_warn("susfs_hooks: %s lsm restore failed %d, retrying\n",
			h->name ? h->name : "?", rc);
		ssleep(60);
	}
	h->installed = false;
	h->backend = SUSFS_HOOK_BACKEND_NONE;
}

static int raw_install_auto(struct susfs_hook *h)
{
	int rc;

	/* syscall targets prefer the table replacement: no breakpoint, no
	 * kprobe locking, and the compat/native split is explicit.  A failed FP
	 * install keeps the raw probes usable, exactly the old two-path shape. */
	if (h->fp) {
		rc = raw_fp_install(h);
		if (!rc)
			return SUSFS_HOOK_OK;
		/* Do not fall back to probes while an FP wrapper may still be
		 * live; the caller must take this hook down through unregister. */
		if (h->installed)
			return SUSFS_HOOK_INSTALL_FAILED;
		if (!h->probes)
			return SUSFS_HOOK_INSTALL_FAILED;
		rc = raw_probes_install(h);
		return rc == SUSFS_HOOK_OK ? SUSFS_HOOK_FALLBACK : rc;
	}
	if (h->lsm)
		return raw_lsm_install(h);
	return raw_probes_install(h);
}

/* ---- registration ---- */

int susfs_hook_register(struct susfs_hook *hook)
{
	struct hook_target *t;
	int rc;

	if (!hook || (unsigned int)hook->target >= SUSFS_HOOK_TARGET_COUNT)
		return SUSFS_HOOK_INSTALL_FAILED;

	/* Idempotent for an already installed raw hook: do not touch the live
	 * probe set, just report which backend it ended up on. */
	if (hook->backend == SUSFS_HOOK_BACKEND_FP)
		return SUSFS_HOOK_OK;
	if (hook->backend == SUSFS_HOOK_BACKEND_KPROBE)
		return SUSFS_HOOK_FALLBACK;

	hook->installed = false;
	hook->probe_mask = 0;
	hook->backend = SUSFS_HOOK_BACKEND_NONE;

	t = target_of(hook->target);
	if (!t) {
		if (!raw_hook(hook))
			return SUSFS_HOOK_INSTALL_FAILED;
		mutex_lock(&susfs_hooks_lock);
		rc = raw_install_auto(hook);
		mutex_unlock(&susfs_hooks_lock);
		return rc;
	}

	mutex_lock(&susfs_hooks_lock);
	if (t->installed) {
		rc = add_consumer(t, hook);
		if (!rc) {
			if (t->backend == BACKEND_INLINE)
				hook->backend = SUSFS_HOOK_BACKEND_INLINE;
			rc = t->backend == BACKEND_KPROBE ? SUSFS_HOOK_FALLBACK : SUSFS_HOOK_OK;
		}
		mutex_unlock(&susfs_hooks_lock);
		return rc;
	}
	rc = add_consumer(t, hook);
	if (rc) {
		mutex_unlock(&susfs_hooks_lock);
		return rc;
	}
	rc = install_inline(t, hook);
	if (rc == SUSFS_HOOK_OK) {
		/* Report where it landed: the feature reads this to log the
		 * backend and to pick its own path (uname inline vs kretprobe). */
		hook->backend = SUSFS_HOOK_BACKEND_INLINE;
		mutex_unlock(&susfs_hooks_lock);
		return rc;
	}
	rc = install_kprobe(t, hook);
	mutex_unlock(&susfs_hooks_lock);
	if (rc == SUSFS_HOOK_OK)
		return SUSFS_HOOK_FALLBACK;
	remove_consumer(t, hook);
	return SUSFS_HOOK_INSTALL_FAILED;
}

int susfs_hook_register_assign(struct susfs_hook *hook,
			       enum susfs_hook_backend backend)
{
	struct hook_target *t;
	int rc;

	if (!hook || (unsigned int)hook->target >= SUSFS_HOOK_TARGET_COUNT ||
	    backend == SUSFS_HOOK_BACKEND_AUTO)
		return SUSFS_HOOK_INSTALL_FAILED;

	if (hook->backend != SUSFS_HOOK_BACKEND_NONE)
		return hook->backend == backend ? SUSFS_HOOK_OK
						: SUSFS_HOOK_INSTALL_FAILED;

	hook->installed = false;
	hook->probe_mask = 0;
	hook->backend = SUSFS_HOOK_BACKEND_NONE;

	t = target_of(hook->target);
	if (!t) {
		if (!raw_hook(hook))
			return SUSFS_HOOK_INSTALL_FAILED;
		mutex_lock(&susfs_hooks_lock);
		switch (backend) {
		case SUSFS_HOOK_BACKEND_FP:
			rc = raw_fp_install(hook);
			break;
		case SUSFS_HOOK_BACKEND_KPROBE:
			rc = raw_probes_install(hook);
			if (rc == SUSFS_HOOK_FALLBACK)
				rc = SUSFS_HOOK_OK;
			break;
		case SUSFS_HOOK_BACKEND_LSM:
			rc = raw_lsm_install(hook);
			break;
		default:
			rc = SUSFS_HOOK_INSTALL_FAILED;
			break;
		}
		mutex_unlock(&susfs_hooks_lock);
		return rc == SUSFS_HOOK_OK ? SUSFS_HOOK_OK : SUSFS_HOOK_INSTALL_FAILED;
	}

	mutex_lock(&susfs_hooks_lock);
	if (t->installed) {
		int same = (backend == SUSFS_HOOK_BACKEND_INLINE && t->backend == BACKEND_INLINE) ||
			   (backend == SUSFS_HOOK_BACKEND_KPROBE && t->backend == BACKEND_KPROBE) ||
			   (backend == SUSFS_HOOK_BACKEND_TABLE && t->backend == BACKEND_TABLE);
		rc = same ? add_consumer(t, hook) : SUSFS_HOOK_INSTALL_FAILED;
		if (!rc && backend == SUSFS_HOOK_BACKEND_INLINE)
			hook->backend = SUSFS_HOOK_BACKEND_INLINE;
		mutex_unlock(&susfs_hooks_lock);
		return rc;
	}
	rc = add_consumer(t, hook);
	if (rc) {
		mutex_unlock(&susfs_hooks_lock);
		return rc;
	}
	if (backend == SUSFS_HOOK_BACKEND_INLINE)
		rc = install_inline(t, hook);
	else if (backend == SUSFS_HOOK_BACKEND_KPROBE)
		rc = install_kprobe(t, hook);
	else if (backend == SUSFS_HOOK_BACKEND_TABLE)
		rc = install_table(t, hook);
	else
		rc = SUSFS_HOOK_INSTALL_FAILED;
	mutex_unlock(&susfs_hooks_lock);
	if (rc != SUSFS_HOOK_OK)
		remove_consumer(t, hook);
	else if (backend == SUSFS_HOOK_BACKEND_INLINE && t->backend == BACKEND_INLINE)
		hook->backend = SUSFS_HOOK_BACKEND_INLINE;
	return rc == SUSFS_HOOK_OK ? SUSFS_HOOK_OK : SUSFS_HOOK_INSTALL_FAILED;
}

void susfs_hook_unregister(struct susfs_hook *hook)
{
	struct hook_target *t;

	if (!hook || (unsigned int)hook->target >= SUSFS_HOOK_TARGET_COUNT)
		return;
	t = target_of(hook->target);
	mutex_lock(&susfs_hooks_lock);
	if (!t) {
		if (raw_hook(hook)) {
			if (hook->backend == SUSFS_HOOK_BACKEND_FP)
				raw_fp_uninstall(hook);
			else if (hook->backend == SUSFS_HOOK_BACKEND_KPROBE)
				raw_probes_uninstall(hook);
			else if (hook->backend == SUSFS_HOOK_BACKEND_LSM)
				raw_lsm_uninstall(hook);
			/* The raw uninstall helpers do not touch this field, and
			 * register() treats a stale KPROBE backend as "already
			 * installed" (its idempotency fast path returns FALLBACK
			 * without calling register_kprobe()).  Leaving it behind
			 * made every second enable of a raw-probe feature
			 * (sus_mount's three show hooks, statx/fdinfo, ...) report
			 * armed while no probe was in the kprobe list at all. */
			hook->backend = SUSFS_HOOK_BACKEND_NONE;
			hook->installed = false;
			hook->probe_mask = 0;
		}
		mutex_unlock(&susfs_hooks_lock);
		return;
	}
	remove_consumer(t, hook);
	if (!t->nconsumers)
		uninstall_target(t);
	hook->backend = SUSFS_HOOK_BACKEND_NONE;
	hook->installed = false;
	hook->probe_mask = 0;
	mutex_unlock(&susfs_hooks_lock);
}

/* ---- target table ---- */

struct target_desc {
	const char *symbol;
	int slot;
	const char *wrapper;
};

static const struct target_desc target_desc[SUSFS_HOOK_TARGET_COUNT] = {
	[SUSFS_HOOK_TARGET_AVC_AUDIT]			= { "slow_avc_audit", 2, NULL },
	[SUSFS_HOOK_TARGET_SHOW_MAP_VMA]		= { "show_map_vma", 4, NULL },
	[SUSFS_HOOK_TARGET_SHOW_SMAP]			= { "show_smap", 5, NULL },
	[SUSFS_HOOK_TARGET_SHOW_MAP]			= { "show_map", 6, NULL },
	[SUSFS_HOOK_TARGET_WALK_PAGE_RANGE]		= { "walk_page_range", 7, NULL },
	[SUSFS_HOOK_TARGET_WALK_PAGE_VMA]		= { "walk_page_vma", 8, NULL },
	[SUSFS_HOOK_TARGET_GET_USER_PAGES_REMOTE]	= { "get_user_pages_remote", 9, NULL },
	[SUSFS_HOOK_TARGET_GET_USER_PAGES_REMOTE_INNER]	= { "__get_user_pages_remote", 10, NULL },
	[SUSFS_HOOK_TARGET_PIN_USER_PAGES_REMOTE]	= { "pin_user_pages_remote", 35, NULL },
	[SUSFS_HOOK_TARGET_MAP_FILES_GET_LINK]		= { "map_files_get_link", 11, NULL },
	[SUSFS_HOOK_TARGET_D_PATH]			= { "d_path", 12, NULL },
	[SUSFS_HOOK_TARGET_VFS_STATFS]			= { "vfs_statfs", 13, NULL },
	[SUSFS_HOOK_TARGET_SHOW_VFSSTAT]		= { "show_vfsstat", 14, NULL },
	[SUSFS_HOOK_TARGET_SHOW_MOUNTINFO]		= { "show_mountinfo", 15, NULL },
	[SUSFS_HOOK_TARGET_SHOW_VFSMNT]			= { "show_vfsmnt", 16, NULL },
	[SUSFS_HOOK_TARGET_ARM64_SYS_STATX]		= { "__arm64_sys_statx", 17, NULL },
	[SUSFS_HOOK_TARGET_DO_STATX]			= { "do_statx", 18, NULL },
	[SUSFS_HOOK_TARGET_GENERIC_SHUTDOWN_SUPER]	= { "generic_shutdown_super", 19, NULL },
	[SUSFS_HOOK_TARGET_COPY_MNT_NS]			= { "copy_mnt_ns", 20, NULL },
	[SUSFS_HOOK_TARGET_ATTACH_RECURSIVE_MNT]	= { "attach_recursive_mnt", 21, NULL },
	[SUSFS_HOOK_TARGET_ARM64_SYS_NEWUNAME]		= { "__arm64_sys_newuname", 3, NULL },
	[SUSFS_HOOK_TARGET_VFS_OPEN]			= { "vfs_open", 0, NULL },
	[SUSFS_HOOK_TARGET_PATH_OPENAT]			= { "path_openat", 1, NULL },
	[SUSFS_HOOK_TARGET_ARM64_SYS_REBOOT]		= { "__arm64_sys_reboot", -1, NULL },
	[SUSFS_HOOK_TARGET_SEQ_SHOW]			= { "seq_show", -1, NULL },
	[SUSFS_HOOK_TARGET_LSM]				= { NULL, -1, NULL },
	[SUSFS_HOOK_TARGET_FP]				= { NULL, -1, NULL },
	[SUSFS_HOOK_TARGET_INODE_PERMISSION]		= { "inode_permission", 24, NULL },
	[SUSFS_HOOK_TARGET_S_SHOW]			= { "s_show", -1, NULL },
	[SUSFS_HOOK_TARGET_M_SHOW]			= { "m_show", -1, NULL },
	[SUSFS_HOOK_TARGET_PATH_LOOKUPAT]		= { "path_lookupat", 37, NULL },
	[SUSFS_HOOK_TARGET_FILENAME_LOOKUP]		= { "filename_lookup", 36, NULL },
	[SUSFS_HOOK_TARGET_PROC_FD_LINK]		= { "proc_fd_link", SUSFS_HOOK_PROC_FD_LINK, NULL },
	[SUSFS_HOOK_TARGET_SELINUX_CTX_TO_SID]		= { "security_context_to_sid_core", -1, NULL },
	[SUSFS_HOOK_TARGET_SELINUX_SID_TO_CTX]		= { "security_sid_to_context", -1, NULL },
	[SUSFS_HOOK_TARGET_USER_PATH_AT_EMPTY]		= { "user_path_at_empty", SUSFS_HOOK_USER_PATH_AT_EMPTY, NULL },
	[SUSFS_HOOK_TARGET_USER_PATH_AT]		= { "user_path_at", SUSFS_HOOK_USER_PATH_AT, NULL },
	[SUSFS_HOOK_TARGET_FILENAME_PARENTAT]		= { "filename_parentat", SUSFS_HOOK_FILENAME_PARENTAT, NULL },
	[SUSFS_HOOK_TARGET_FILENAME_PARENTAT_7]		= { "__filename_parentat", SUSFS_HOOK_FILENAME_PARENTAT_7, NULL },
	[SUSFS_HOOK_TARGET_DO_OPEN_EXECAT]		= { "do_open_execat", SUSFS_HOOK_DO_OPEN_EXECAT, NULL },
};

int susfs_hooks_init(void)
{
	unsigned int i;

	memset(targets, 0, sizeof(targets));
	for (i = 0; i < SUSFS_HOOK_TARGET_COUNT; i++) {
		targets[i].symbol = target_desc[i].symbol;
		targets[i].slot = target_desc[i].slot;
		targets[i].wrapper = target_desc[i].wrapper;
	}
	return 0;
}

void susfs_hooks_exit(void)
{
	unsigned int i;

	/*
	 * A TABLE restore can fail (ksu_patch_text); the target keeps installed set and
	 * the callback still points into this module.  Retry until every one is back -
	 * the unload must not finish while a stale callback could still be invoked
	 * (hk_exit_block does the same for the inline backend).
	 */
	for (;;) {
		unsigned int live = 0;

		for (i = 0; i < SUSFS_HOOK_TARGET_COUNT; i++) {
			struct hook_target *t = &targets[i];

			if (!t->installed || t->backend != BACKEND_TABLE)
				continue;
			uninstall_target(t);
			if (t->installed)
				live++;
		}
		if (!live)
			break;
		pr_warn("susfs_hooks: %u table restore(s) still pending\n", live);
		ssleep(60);
	}
}
