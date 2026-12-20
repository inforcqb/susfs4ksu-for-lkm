// SPDX-License-Identifier: GPL-2.0-only
/*
 * susfs_selinux_ctx.c - force-parse a SELinux context into a sid, from a module.
 *
 * 2.4.0's built-in selinux_hide copies security_context_to_sid_core() and adds a
 * "force" branch: when string_to_context_struct() rejects an undefined context
 * (u:r:su:s0 and friends), the string is stored as an uninterpreted context and
 * sidtab_context_to_sid() still returns a sid.
 *
 * A module cannot include security/selinux/ss, so the three internal symbols are
 * resolved through kallsyms and the struct offsets through vmlinux BTF:
 *   selinux_state.policy -> selinux_policy.sidtab / .policydb
 *   struct context.len / .str
 *
 * Prototype: only runs when selinux_ctx_test=1, logs the result and does not
 * touch any hook.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/version.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/ptrace.h>
#include <linux/spinlock.h>
#include <linux/sched/signal.h>

#include "btf_layout.h"
#include <linux/uaccess.h>

#include "susfs_layout_selinux.h"
#include "hk.h"		/* hk_resolve: the HooKern symbol lookup */
#include "susfs_selinux_ctx.h"
#include "susfs_log.h"

/* SELinux ABI values the upstream setprocattr checks pass to avc_has_perm().
 * The class ids and permission bits are generated from the fixed classmap
 * order, so they are stable across the GKI matrix. */
#define SUSFS_SECCLASS_PROCESS		2
#define SUSFS_SECCLASS_FILESYSTEM	5
#define SUSFS_PROCESS__PTRACE		0x00000080
#define SUSFS_PROCESS__SETCURRENT	0x00040000
#define SUSFS_PROCESS__DYNTRANSITION	0x00100000
#define SUSFS_FILE__RELABELFROM		0x00000080
#define SUSFS_FILE__RELABELTO		0x00000100
#define SUSFS_FILESYSTEM__ASSOCIATE	0x00000040
/* security/selinux/include/security.h: SBLABEL_MNT is 0x10 on every kernel in
 * the matrix (checked in v5.10, v5.15, v6.1), and the running 5.15.180 kernel
 * tests exactly that bit: selinux_inode_setxattr does
 * "ldrh w8, [sbsec, #14]; tbz w8, #4, -> -EOPNOTSUPP".  A guest reading 0x1
 * there refuses every relabel on a tmpfs that the kernel itself allows. */
#define SUSFS_SBLABEL_MNT		0x00000010
#define SUSFS_LABEL_INITIALIZED		1
#define SUSFS_CAP_MAC_ADMIN		33

/* struct context { u32 user, role, type, len; struct mls_range range; char *str; } */
static size_t off_ctx_len, off_ctx_str, ctx_size;
static size_t off_state_policy, off_policy_sidtab, off_policy_policydb;
/* The sid-bearing fields the entry layer updates, all from BTF as well. */
static size_t off_isec_sid;		/* inode_security_struct.sid */
static size_t off_isec_base;		/* SELinux slot inside inode->i_security (per-LSM blob) */
static size_t off_cred_security;	/* cred.security (the LSM blob pointer) */
static size_t off_cred_base;		/* SELinux slot inside cred->security (per-LSM blob) */
static size_t off_tsec_sid;		/* task_security_struct.sid */
static size_t off_lbs_superblock;	/* SELinux slot inside sb->s_security */
static size_t off_sbsec_flags, off_sbsec_sid;
static size_t off_isec_sclass, off_isec_init, off_isec_lock;
static size_t off_pclasses, off_nprim;
static void *pfn_inode_owner_or_capable;
static void *pfn_security_validate_transition;
static void *pfn_capable;
static unsigned long selinux_state_addr;
static void *pfn_string_to_context_struct;
static void *pfn_sidtab_context_to_sid;
static void *pfn_avc_has_perm;
static void *pfn_security_bounded_transition;

static bool selinux_ctx_test;
module_param_named(selinux_ctx_test, selinux_ctx_test, bool, 0644);

static bool logged_offsets;

static bool ksu_ctx_parse_ready;

/* Group A: the sid-parse path (state.policy, policy.sidtab/policydb, struct
 * context).  The entry-layer offsets below are a separate step, so a kernel that
 * can answer "sid of this context" does not need the inode/superblock layout. */
static int susfs_selinux_ctx_resolve_parse(void)
{
	int rc = 0;

	if (ksu_ctx_parse_ready)
		return 0;

	if (!selinux_state_addr)
		selinux_state_addr = hk_resolve("selinux_state");
	if (!pfn_string_to_context_struct)
		pfn_string_to_context_struct = (void *)hk_resolve(
			"string_to_context_struct");
	if (!pfn_sidtab_context_to_sid)
		pfn_sidtab_context_to_sid = (void *)hk_resolve(
			"sidtab_context_to_sid");
	if (!pfn_avc_has_perm)
		pfn_avc_has_perm = (void *)hk_resolve("avc_has_perm");
	if (!pfn_security_bounded_transition)
		pfn_security_bounded_transition = (void *)hk_resolve(
			"security_bounded_transition");
	if (!pfn_inode_owner_or_capable)
		pfn_inode_owner_or_capable = (void *)hk_resolve(
			"inode_owner_or_capable");
	if (!pfn_security_validate_transition)
		pfn_security_validate_transition = (void *)hk_resolve(
			"security_validate_transition");
	if (!pfn_capable)
		pfn_capable = (void *)hk_resolve("capable");
	if (!selinux_state_addr || !pfn_string_to_context_struct ||
	    !pfn_sidtab_context_to_sid || !pfn_avc_has_perm ||
	    !pfn_security_bounded_transition || !pfn_inode_owner_or_capable ||
	    !pfn_security_validate_transition || !pfn_capable) {
		SUSFS_LOGI("selinux_ctx: symbols state=%px s2c=%px s2sid=%px "
			   "avc=%px bounded=%px owner=%px validate=%px capable=%px\n",
			   (void *)selinux_state_addr, pfn_string_to_context_struct,
			   pfn_sidtab_context_to_sid, pfn_avc_has_perm,
			   pfn_security_bounded_transition,
			   pfn_inode_owner_or_capable,
			   pfn_security_validate_transition, pfn_capable);
		return -ENOENT;
	}

	if (susfs_btf_layout_init()) {
		/* No vmlinux BTF (android12-5.10): the same values are decoded from
		 * security_context_to_sid_core() and string_to_context_struct(). */
		struct susfs_selinux_code_layout code;

		if (susfs_code_selinux_layout(&code)) {
			SUSFS_LOGI("selinux_ctx: BTF unavailable and its policy/context layout is not in the code - closing the layer\n");
			return -ENOENT;
		}
		off_state_policy = code.state_policy;
		off_policy_sidtab = code.policy_sidtab;
		off_policy_policydb = code.policy_policydb;
		off_ctx_len = code.ctx_len;
		off_ctx_str = code.ctx_str;
		ctx_size = code.ctx_size;
		ksu_ctx_parse_ready = true;
		return 0;
	}
	if (susfs_btf_member_offset_any("selinux_state", "policy",
					&off_state_policy)) {
		SUSFS_LOGI("selinux_ctx: no selinux_state.policy offset\n");
		rc = -EINVAL;
	}
	if (!rc && susfs_btf_member_offset_any("selinux_policy", "sidtab",
						   &off_policy_sidtab)) {
		SUSFS_LOGI("selinux_ctx: no selinux_policy.sidtab offset\n");
		rc = -EINVAL;
	}
	if (!rc && susfs_btf_member_offset_any("selinux_policy", "policydb",
						   &off_policy_policydb)) {
		SUSFS_LOGI("selinux_ctx: no selinux_policy.policydb offset\n");
		rc = -EINVAL;
	}
	if (!rc && susfs_btf_member_offset_any("context", "len",
						   &off_ctx_len)) {
		SUSFS_LOGI("selinux_ctx: no context.len offset\n");
		rc = -EINVAL;
	}
	if (!rc && susfs_btf_member_offset_any("context", "str",
						   &off_ctx_str)) {
		SUSFS_LOGI("selinux_ctx: no context.str offset\n");
		rc = -EINVAL;
	}
	if (!rc && susfs_btf_struct_size("context", &ctx_size)) {
		SUSFS_LOGI("selinux_ctx: no context size\n");
		rc = -EINVAL;
	}
	if (rc)
		return rc;
	ksu_ctx_parse_ready = true;
	return 0;
}

void *susfs_selinux_live_sidtab(void)
{
	void *policy;

	if (susfs_selinux_ctx_resolve_parse() || !selinux_state_addr)
		return NULL;
	policy = READ_ONCE(*(void **)((char *)selinux_state_addr +
				     off_state_policy));
	if (!policy)
		return NULL;
	return READ_ONCE(*(void **)((char *)policy + off_policy_sidtab));
}

int susfs_selinux_ctx_resolve(void)
{
	int rc = susfs_selinux_ctx_resolve_parse();

	if (rc)
		return rc;
	if (susfs_btf_layout_init()) {
		/* No BTF: the entry layer's values come out of the same code. */
		struct susfs_selinux_entry_layout e;
		unsigned long bs = hk_resolve("selinux_blob_sizes");
		int v;

		rc = susfs_code_selinux_entry(&e);
		if (rc) {
			SUSFS_LOGI("selinux_ctx: no BTF and the entry layout is not in the code (%d) - the inode label path stays off\n",
				   rc);
			return rc;
		}
		off_isec_sid = e.isec_sid;
		off_isec_sclass = e.isec_sclass;
		off_isec_init = e.isec_init;
		off_isec_lock = e.isec_lock;
		off_sbsec_flags = e.sbsec_flags;
		off_sbsec_sid = e.sbsec_sid;
		off_cred_security = e.cred_security;
		off_tsec_sid = e.tsec_sid;
		off_isec_base = 0;
		off_cred_base = 0;
		off_lbs_superblock = 0;
		rc = -EINVAL;
		if (!bs)
			SUSFS_LOGI("selinux_ctx: selinux_blob_sizes is not in kallsyms");
		else if (copy_from_kernel_nofault(&v, (char *)bs + e.lbs_cred, sizeof(v)) ||
			 v < 0 || v > 4096)
			SUSFS_LOGI("selinux_ctx: bad lbs_cred value");
		else if (copy_from_kernel_nofault(&v, (char *)bs + e.lbs_inode, sizeof(v)) ||
			 v < 0 || v > 4096)
			SUSFS_LOGI("selinux_ctx: bad lbs_inode value");
		else {
			off_cred_base = READ_ONCE(*(int *)((char *)bs + e.lbs_cred));
			off_isec_base = READ_ONCE(*(int *)((char *)bs + e.lbs_inode));
			off_lbs_superblock = READ_ONCE(*(int *)((char *)bs + e.lbs_superblock));
			rc = 0;
		}
		if (rc)
			return rc;
		goto have_entry_layout;
	}
	if (!rc && susfs_btf_member_offset("inode_security_struct", "sid",
					   "uint", &off_isec_sid)) {
		SUSFS_LOGI("selinux_ctx: no inode_security_struct.sid offset\n");
		rc = -EINVAL;
	}
	if (!rc && susfs_btf_member_offset_any("inode_security_struct",
					       "sclass", &off_isec_sclass)) {
		SUSFS_LOGI("selinux_ctx: no inode_security_struct.sclass offset\n");
		rc = -EINVAL;
	}
	if (!rc && susfs_btf_member_offset_any("inode_security_struct",
					       "initialized", &off_isec_init)) {
		SUSFS_LOGI("selinux_ctx: no inode_security_struct.initialized offset\n");
		rc = -EINVAL;
	}
	if (!rc && susfs_btf_member_offset_any("inode_security_struct",
					       "lock", &off_isec_lock)) {
		SUSFS_LOGI("selinux_ctx: no inode_security_struct.lock offset\n");
		rc = -EINVAL;
	}
	if (!rc && susfs_btf_member_offset_any("superblock_security_struct",
					       "flags", &off_sbsec_flags)) {
		SUSFS_LOGI("selinux_ctx: no superblock_security_struct.flags offset\n");
		rc = -EINVAL;
	}
	if (!rc && susfs_btf_member_offset_any("superblock_security_struct",
					       "sid", &off_sbsec_sid)) {
		SUSFS_LOGI("selinux_ctx: no superblock_security_struct.sid offset\n");
		rc = -EINVAL;
	}
	if (!rc) {
		if (susfs_btf_member_offset_any("policydb", "p_classes",
						&off_pclasses))
			off_pclasses = 0;
		if (susfs_btf_member_offset_any("symtab", "nprim",
						&off_nprim))
			off_nprim = 0;
	}
	if (!rc) {
		/* Android 5.15 allocates inode->i_security and cred->security as
		 * per-LSM blobs; the SELinux slots start at
		 * selinux_blob_sizes.lbs_inode / .lbs_cred.  A kernel without the
		 * symbol keeps both bases 0 (the older single-struct shape).  Not
		 * doing the inode base wrote the sid over list.next and panicked;
		 * not doing the cred base read the wrong slot of a mixed blob. */
		unsigned long blob_sizes = hk_resolve("selinux_blob_sizes");
		size_t lbs_off;
		int val;

		off_isec_base = 0;
		off_cred_base = 0;
		if (blob_sizes) {
			if (susfs_btf_member_offset("lsm_blob_sizes", "lbs_inode",
						    "int", &lbs_off)) {
				SUSFS_LOGI("selinux_ctx: no lsm_blob_sizes.lbs_inode offset\n");
				rc = -EINVAL;
			} else {
				val = READ_ONCE(*(int *)((char *)blob_sizes + lbs_off));
				if (val < 0 || val > 4096) {
					SUSFS_LOGI("selinux_ctx: bad lbs_inode %d\n", val);
					rc = -EINVAL;
				} else {
					off_isec_base = (size_t)val;
				}
			}
			if (!rc) {
				if (susfs_btf_member_offset("lsm_blob_sizes", "lbs_cred",
							    "int", &lbs_off)) {
					SUSFS_LOGI("selinux_ctx: no lsm_blob_sizes.lbs_cred offset\n");
					rc = -EINVAL;
				} else {
					val = READ_ONCE(*(int *)((char *)blob_sizes + lbs_off));
					if (val < 0 || val > 4096) {
						SUSFS_LOGI("selinux_ctx: bad lbs_cred %d\n", val);
						rc = -EINVAL;
					} else {
						off_cred_base = (size_t)val;
					}
				}
			}
			if (!rc) {
				if (susfs_btf_member_offset("lsm_blob_sizes",
							    "lbs_superblock",
							    "int", &lbs_off)) {
					SUSFS_LOGI("selinux_ctx: no lsm_blob_sizes.lbs_superblock offset\n");
					rc = -EINVAL;
				} else {
					val = READ_ONCE(*(int *)((char *)blob_sizes + lbs_off));
					if (val < 0 || val > 4096) {
						SUSFS_LOGI("selinux_ctx: bad lbs_superblock %d\n", val);
						rc = -EINVAL;
					} else {
						off_lbs_superblock = (size_t)val;
					}
				}
			}
		}
	}
	if (!rc && susfs_btf_member_offset_any("cred", "security",
					       &off_cred_security)) {
		SUSFS_LOGI("selinux_ctx: no cred.security offset\n");
		rc = -EINVAL;
	}
	if (!rc && susfs_btf_member_offset("task_security_struct", "sid",
					   "uint", &off_tsec_sid)) {
		/* 6.18 moved the fields into an anonymous avdcache struct:
		 * task_security_struct { struct { u32 sid; ... } avdcache; }. */
		if (susfs_btf_member_offset_nested("task_security_struct", "sid",
						   &off_tsec_sid)) {
			SUSFS_LOGI("selinux_ctx: no task_security_struct.sid offset (direct or nested)\n");
			rc = -EINVAL;
		}
	}
have_entry_layout:
	/* Once per load: the query layer resolves on every app write, and this
	 * line would otherwise be the loudest thing in dmesg. */
	if (!rc && !logged_offsets) {
		logged_offsets = true;
		SUSFS_LOGI("selinux_ctx: offsets state.policy=%zu po.sidtab=%zu "
			   "po.policydb=%zu ctx.len=%zu ctx.str=%zu size=%zu "
			   "isec.base=%zu isec.sid=%zu isec.sclass=%zu "
			   "isec.init=%zu isec.lock=%zu cred.security=%zu "
			   "cred.base=%zu tsec.sid=%zu sbsec.flags=%zu "
			   "sbsec.sid=%zu lbs.sb=%zu\n",
			   off_state_policy, off_policy_sidtab, off_policy_policydb,
			   off_ctx_len, off_ctx_str, ctx_size, off_isec_base,
			   off_isec_sid, off_isec_sclass, off_isec_init,
			   off_isec_lock, off_cred_security, off_cred_base,
			   off_tsec_sid, off_sbsec_flags, off_sbsec_sid,
			   off_lbs_superblock);
	}
	return rc;
}

typedef int (*susfs_string_to_context_fn)(void *policydb, void *sidtab,
					  char *scontext, void *ctx,
					  u32 def_sid);
typedef int (*susfs_sidtab_to_sid_fn)(void *sidtab, void *ctx, u32 *sid);

static int __nocfi
susfs_security_context_to_sid(const char *scontext, u32 len,
			      u32 def_sid, u32 *sid, bool force)
{
	susfs_string_to_context_fn string_to_context;
	susfs_sidtab_to_sid_fn sidtab_to_sid;
	struct selinux_policy {
		void *sidtab;
	} *policy;
	void *sidtab, *policydb;
	char *buf, *str = NULL;
	void *ctx;
	int rc;

	if (!scontext || !len || !sid)
		return -EINVAL;
	if (susfs_selinux_ctx_resolve_parse())
		return -ENOENT;

	string_to_context = (susfs_string_to_context_fn)pfn_string_to_context_struct;
	sidtab_to_sid = (susfs_sidtab_to_sid_fn)pfn_sidtab_context_to_sid;

	rcu_read_lock();
	policy = READ_ONCE(*(void **)(selinux_state_addr + off_state_policy));
	if (!policy) {
		rcu_read_unlock();
		return -ENOENT;
	}
	sidtab = READ_ONCE(*(void **)((char *)policy + off_policy_sidtab));
	policydb = (char *)policy + off_policy_policydb;

	buf = kmemdup_nul(scontext, len, GFP_ATOMIC);
	if (!buf) {
		rcu_read_unlock();
		return -ENOMEM;
	}

	ctx = kzalloc(ctx_size, GFP_ATOMIC);
	if (!ctx) {
		kfree(buf);
		rcu_read_unlock();
		return -ENOMEM;
	}

	rc = string_to_context(policydb, sidtab, buf, ctx, def_sid);
	if (rc == -EINVAL && force) {
		/* undefined context: store it as uninterpreted, exactly the
		 * force branch of the built-in helper. */
		str = kstrdup(buf, GFP_ATOMIC);
		if (!str) {
			rc = -ENOMEM;
			goto out;
		}
		*(u32 *)((char *)ctx + off_ctx_len) = strlen(buf) + 1;
		*(char **)((char *)ctx + off_ctx_str) = str;
		rc = 0;
	}
	if (rc)
		goto out;

	rc = sidtab_to_sid(sidtab, ctx, sid);
out:
	kfree(str);
	kfree(ctx);
	kfree(buf);
	rcu_read_unlock();
	return rc;
}

int __nocfi susfs_security_context_to_sid_force(const char *scontext, u32 len,
						u32 def_sid, u32 *sid)
{
	return susfs_security_context_to_sid(scontext, len, def_sid, sid, true);
}

/* Resolve a context against the real policy without the force branch.  The
 * query layer keeps the resulting sids in its hidden table, so the per-query
 * answer is a compare against that table instead of another policy walk. */
int __nocfi noinline susfs_security_context_sid(const char *scontext, u32 len,
						u32 *sid_out)
{
	if (!scontext || !len || !sid_out)
		return -EINVAL;
	if (susfs_selinux_ctx_resolve_parse())
		return -ENOENT;
	return susfs_security_context_to_sid(scontext, len, 0, sid_out, false);
}

static int selinux_ctx_probe_done;

void susfs_selinux_ctx_probe(void)
{
	static const char probe_ctx[] = "u:r:su:s0";
	u32 sid = 0;
	int rc;

	if (!selinux_ctx_test || selinux_ctx_probe_done)
		return;
	selinux_ctx_probe_done = 1;
	/* Exercise the whole layer, not only the parse step: with no BTF this is
	 * what runs the entry-layer derivation, and the offsets line below is the
	 * diagnostic for it. */
	(void)susfs_selinux_ctx_resolve();
	rc = susfs_security_context_to_sid_force(probe_ctx,
						 sizeof(probe_ctx) - 1, 0, &sid);
	SUSFS_LOGI("selinux_ctx: force parse '%s' rc=%d sid=%u\n",
		   probe_ctx, rc, sid);
}

/* The upstream 2.4.0 setprocattr replacement authorizes the change before it
 * commits it: self SETCURRENT, the bounded transition for a multi-threaded
 * process, the dynamic transition, and the ptracer's PTRACE permission.  The
 * kernel-patch form gets these from the security/ code it is built into; this
 * module resolves the two AVC entry points by name and keeps the same order.
 * The calls are indirect, so they must stay in __nocfi functions. */
static int __nocfi noinline
susfs_selinux_avc(u32 ssid, u32 tsid, u16 tclass, u32 requested)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	typedef int (*fn_t)(u32, u32, u16, u32, void *);

	return ((fn_t)pfn_avc_has_perm)(ssid, tsid, tclass, requested, NULL);
#else
	typedef int (*fn_t)(void *, u32, u32, u16, u32, void *);

	return ((fn_t)pfn_avc_has_perm)((void *)selinux_state_addr, ssid, tsid,
					tclass, requested, NULL);
#endif
}

static int __nocfi noinline
susfs_selinux_bounded_transition(u32 old_sid, u32 new_sid)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	typedef int (*fn_t)(u32, u32);

	return ((fn_t)pfn_security_bounded_transition)(old_sid, new_sid);
#else
	typedef int (*fn_t)(void *, u32, u32);

	return ((fn_t)pfn_security_bounded_transition)((void *)selinux_state_addr,
						       old_sid, new_sid);
#endif
}

static u32 susfs_selinux_cred_sid(const struct cred *cred)
{
	void *tsec;

	if (!cred)
		return 0;
	tsec = READ_ONCE(*(void **)((char *)cred + off_cred_security));
	if (!tsec)
		return 0;
	tsec = (char *)tsec + off_cred_base;
	/* task_security_struct.sid is a u32; a blob base that cannot carry a
	 * 4-byte load must not be dereferenced. */
	if (!IS_ALIGNED((unsigned long)tsec + off_tsec_sid, 4))
		return 0;
	return READ_ONCE(*(u32 *)((char *)tsec + off_tsec_sid));
}

/* The selinuxfs query layer runs the same permission checks the in-kernel
 * sel_write_* copies do, so it needs these three exported. */
u32 susfs_selinux_current_sid(void)
{
	if (susfs_selinux_ctx_resolve())
		return 0;
	return susfs_selinux_cred_sid(current_cred());
}

int susfs_selinux_avc_perm(u32 ssid, u32 tsid, u16 tclass, u32 requested)
{
	if (susfs_selinux_ctx_resolve())
		return -ENOENT;
	return susfs_selinux_avc(ssid, tsid, tclass, requested);
}

static u32 susfs_selinux_ptrace_sid(void)
{
	struct task_struct *tracer;
	u32 sid = 0;

	rcu_read_lock();
	tracer = ptrace_parent(current);
	if (tracer)
		sid = susfs_selinux_cred_sid(__task_cred(tracer));
	rcu_read_unlock();
	return sid;
}

/* setprocattr entry: the upstream order is self SETCURRENT, context->sid,
 * bounded transition (multi-threaded only), DYNTRANSITION, and the ptracer's
 * PTRACE permission; only then is tsec->sid written and commit_creds called. */
int __nocfi susfs_selinux_ctx_set_current_sid(const void *value, size_t size)
{
	struct cred *cred;
	void *tsec;
	u32 sid = 0, mysid, old_sid, ptsid;
	int rc;

	if (!value || !size)
		return -EINVAL;
	rc = susfs_selinux_ctx_resolve();
	if (rc)
		return rc;
	if (!pfn_avc_has_perm || !pfn_security_bounded_transition)
		return -ENOENT;
	mysid = susfs_selinux_cred_sid(current_cred());
	rc = susfs_selinux_avc(mysid, mysid, SUSFS_SECCLASS_PROCESS,
			       SUSFS_PROCESS__SETCURRENT);
	if (rc)
		return rc;
	rc = susfs_security_context_to_sid_force(value, size, 0, &sid);
	if (rc)
		return rc;
	if (!sid)
		return -EINVAL;
	cred = prepare_creds();
	if (!cred)
		return -ENOMEM;
	tsec = READ_ONCE(*(void **)((char *)cred + off_cred_security));
	if (!tsec) {
		put_cred(cred);
		return -ENOENT;
	}
	tsec = (char *)tsec + off_cred_base;
	old_sid = READ_ONCE(*(u32 *)((char *)tsec + off_tsec_sid));
	if (!current_is_single_threaded()) {
		rc = susfs_selinux_bounded_transition(old_sid, sid);
		if (rc)
			goto abort;
	}
	rc = susfs_selinux_avc(old_sid, sid, SUSFS_SECCLASS_PROCESS,
			       SUSFS_PROCESS__DYNTRANSITION);
	if (rc)
		goto abort;
	ptsid = susfs_selinux_ptrace_sid();
	if (ptsid) {
		rc = susfs_selinux_avc(ptsid, sid, SUSFS_SECCLASS_PROCESS,
				       SUSFS_PROCESS__PTRACE);
		if (rc)
			goto abort;
	}
	*(u32 *)((char *)tsec + off_tsec_sid) = sid;
	commit_creds(cred);
	return 0;
abort:
	put_cred(cred);
	return rc;
}

/* inode_setxattr/post_setxattr: the upstream 2.4.0 form copies
 * selinux_inode_setxattr/post_setxattr with susfs_security_context_to_sid(_
 * force); keep the same check order.  Only security.selinux reaches here. */
static int __nocfi noinline
susfs_selinux_owner_or_capable(const void *mnt, struct inode *inode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	typedef int (*fn_t)(struct mnt_idmap *, struct inode *);
	return ((fn_t)pfn_inode_owner_or_capable)((struct mnt_idmap *)mnt, inode);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	typedef int (*fn_t)(struct user_namespace *, struct inode *);
	return ((fn_t)pfn_inode_owner_or_capable)((struct user_namespace *)mnt, inode);
#else
	typedef int (*fn_t)(struct inode *);
	(void)mnt;
	return ((fn_t)pfn_inode_owner_or_capable)(inode);
#endif
}

static int __nocfi noinline
susfs_selinux_validate(u32 old_sid, u32 new_sid, u32 task_sid, u16 tclass)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	typedef int (*fn_t)(u32, u32, u32, u16);
	return ((fn_t)pfn_security_validate_transition)(old_sid, new_sid,
							task_sid, tclass);
#else
	typedef int (*fn_t)(void *, u32, u32, u32, u16);
	return ((fn_t)pfn_security_validate_transition)((void *)selinux_state_addr,
							old_sid, new_sid,
							task_sid, tclass);
#endif
}

static int __nocfi noinline susfs_selinux_capable(int cap)
{
	typedef int (*fn_t)(int);
	return ((fn_t)pfn_capable)(cap);
}

int __nocfi susfs_selinux_ctx_check_inode_setxattr(const void *mnt,
						   struct dentry *dentry,
						   const char *name,
						   const void *value,
						   size_t size, int flags)
{
	struct inode *inode;
	void *isec, *sbsec;
	u32 sid, newsid;
	u32 nclasses = 0;
	u16 sclass;
	int rc;

	(void)name;
	(void)flags;
	if (!dentry || !value || !size)
		return -EINVAL;
	rc = susfs_selinux_ctx_resolve();
	if (rc)
		return rc;
	if (!pfn_inode_owner_or_capable || !pfn_security_validate_transition ||
	    !pfn_capable)
		return -ENOENT;
	inode = d_backing_inode(dentry);
	if (!inode || !inode->i_security || !inode->i_sb)
		return -EINVAL;
	if (!selinux_state_addr ||
	    !READ_ONCE(*(void **)(selinux_state_addr + off_state_policy)))
		return susfs_selinux_owner_or_capable(mnt, inode) ? 0 : -EPERM;
	if (!inode->i_sb->s_security)
		return -EINVAL;
	sbsec = (char *)inode->i_sb->s_security + off_lbs_superblock;
	/* superblock_security_struct.flags is a u16 behind the three u32 sids
	 * (offset 14 with the lock following), so it has to be loaded 16 bits at
	 * a time.  A u32 load asks the CPU for a 4-byte access at a 2-byte
	 * aligned address and takes an alignment fault - that is the PJA110
	 * setxattr panic (check_inode_setxattr+0x118, FSC=0x21), not a bad
	 * offset.  Keep the load 16 bits wide and reject a base that cannot
	 * carry one. */
	if (!IS_ALIGNED((unsigned long)sbsec, 4) || (off_sbsec_flags & 1))
		return -EINVAL;
	if (!(READ_ONCE(*(u16 *)((char *)sbsec + off_sbsec_flags)) &
	      SUSFS_SBLABEL_MNT))
		return -EOPNOTSUPP;
	if (!susfs_selinux_owner_or_capable(mnt, inode))
		return -EPERM;
	isec = (char *)inode->i_security + off_isec_base;
	/* isec.sid/sclass are loaded as u32/u16 below. */
	if (!IS_ALIGNED((unsigned long)isec, 4))
		return -EINVAL;
	sid = susfs_selinux_cred_sid(current_cred());
	sclass = READ_ONCE(*(u16 *)((char *)isec + off_isec_sclass));
	if (off_pclasses && off_nprim) {
		void *policy = READ_ONCE(*(void **)(selinux_state_addr +
						    off_state_policy));
		if (policy) {
			nclasses = READ_ONCE(*(u32 *)((char *)policy +
					off_policy_policydb + off_pclasses +
					off_nprim));
			if (nclasses < 8 || nclasses > 256)
				nclasses = 0;
		}
	}
	if (off_isec_sclass > 0x1000 || off_sbsec_flags > 0x1000 ||
	    off_sbsec_sid > 0x1000 || off_lbs_superblock > 0x1000 ||
	    off_isec_lock > 0x1000 || !sclass ||
	    (nclasses ? sclass > nclasses : sclass > 256) ||
	    !sid || sid > 0x100000 ||
	    READ_ONCE(*(u32 *)((char *)isec + off_isec_sid)) > 0x100000 ||
	    READ_ONCE(*(u32 *)((char *)sbsec + off_sbsec_sid)) > 0x100000) {
		SUSFS_LOGI("selinux_ctx: setxattr guard sclass=%u sid=%u "
			   "isec=%u sbsec=%u offs sclass=%zu/%zu/%zu/%zu/%zu\n",
			   sclass, sid,
			   READ_ONCE(*(u32 *)((char *)isec + off_isec_sid)),
			   READ_ONCE(*(u32 *)((char *)sbsec + off_sbsec_sid)),
			   off_isec_sclass, off_sbsec_flags, off_sbsec_sid,
			   off_lbs_superblock, off_isec_lock);
		return -EINVAL;
	}
	rc = susfs_selinux_avc(sid,
			       READ_ONCE(*(u32 *)((char *)isec + off_isec_sid)),
			       sclass, SUSFS_FILE__RELABELFROM);
	if (rc)
		return rc;
	rc = susfs_security_context_to_sid(value, size, 0, &newsid, false);
	if (rc == -EINVAL) {
		if (!susfs_selinux_capable(SUSFS_CAP_MAC_ADMIN))
			return rc;
		rc = susfs_security_context_to_sid(value, size, 0, &newsid, true);
	}
	if (rc)
		return rc;
	rc = susfs_selinux_avc(sid, newsid, sclass, SUSFS_FILE__RELABELTO);
	if (rc)
		return rc;
	rc = susfs_selinux_validate(READ_ONCE(*(u32 *)((char *)isec + off_isec_sid)),
				    newsid, sid, sclass);
	if (rc)
		return rc;
	return susfs_selinux_avc(newsid,
				 READ_ONCE(*(u32 *)((char *)sbsec + off_sbsec_sid)),
				 SUSFS_SECCLASS_FILESYSTEM,
				 SUSFS_FILESYSTEM__ASSOCIATE);
}

int __nocfi susfs_selinux_ctx_post_inode_setxattr(struct dentry *dentry,
						  const void *value, size_t size)
{
	struct inode *inode;
	void *isec;
	u32 newsid;
	int rc;

	if (!dentry || !value || !size)
		return -EINVAL;
	rc = susfs_selinux_ctx_resolve();
	if (rc)
		return rc;
	inode = d_backing_inode(dentry);
	if (!inode || !inode->i_security)
		return -EINVAL;
	if (!selinux_state_addr ||
	    !READ_ONCE(*(void **)(selinux_state_addr + off_state_policy)))
		return 0;
	rc = susfs_security_context_to_sid(value, size, 0, &newsid, true);
	if (rc)
		return rc;
	if (!newsid || newsid > 0x100000 || off_isec_sid > 0x1000 ||
	    off_isec_init > 0x1000 || off_isec_lock > 0x1000)
		return -EINVAL;
	isec = (char *)inode->i_security + off_isec_base;
	/* The sid store below is a u32 and the lock is a spinlock_t, so the
	 * blob base has to be 4-byte aligned like the check side. */
	if (!IS_ALIGNED((unsigned long)isec, 4))
		return -EINVAL;
	spin_lock((spinlock_t *)((char *)isec + off_isec_lock));
	WRITE_ONCE(*(u32 *)((char *)isec + off_isec_sid), newsid);
	WRITE_ONCE(*(u8 *)((char *)isec + off_isec_init),
		   SUSFS_LABEL_INITIALIZED);
	spin_unlock((spinlock_t *)((char *)isec + off_isec_lock));
	return 0;
}
