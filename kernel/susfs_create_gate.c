/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_create_gate.c - answer the create family the way an absent name would
 *
 * Issue #115: sus_path hides a path on every read path, but the create family
 * (mkdirat/symlinkat/mknodat/linkat) used to answer EEXIST, because
 * filename_create() returns EEXIST as soon as the lookup finds a positive
 * dentry - before may_create() checks the parent's write permission.  Nothing
 * registered in the LSM chain can run first.
 *
 * These four entries are therefore replaced at the syscall table (the same
 * fp-hook layer the stat family uses).  When the name resolves to an inode
 * sus_path hides FROM THIS CALLER, the entry answers -EACCES, which is what an
 * absent name produces when the parent is not writable (the case the issue
 * measured).  Everything else - absent names, visible callers, missing
 * arguments - is handed to the kernel's own entry unchanged.
 *
 * It deliberately does not create anything: the dcache whiteout work (which
 * would make the kernel itself take the absent path) is not ready to carry
 * this, and a rule here must not be turned into a file on disk.
 *
 * Side channels considered:
 *  - errno: EACCES for a non-writable parent is what an absent name answers.
 *    A writable parent would make an absent name succeed; that difference is
 *    still there and is documented, not hidden.
 *  - time/cache: the hit path used to skip may_create()'s permission check, so
 *    it ran the same lookup parent permission check the absent path runs and
 *    throws the answer away.
 *  - linkat: the OLD path is checked too (an absent old name answers ENOENT);
 *    a hidden old path answering the new-path EACCES would let a caller link a
 *    hidden inode out of hiding.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/fcntl.h>
#include <asm/unistd.h>

#include "susfs_create_gate.h"
#include "susfs_fp_hook.h"
#include "susfs_hooks.h"
#include "susfs_create_data.h"
#include "susfs_create_policy.h"
#include "susfs_create_vfs.h"
#include "sus_path.h"
#include "sus_path_view.h"
#include "susfs_log.h"

/* The AArch32 table numbers (arch/arm/tools/syscall.tbl); the native ones come
 * from __NR_*.  Kept spelled out for the same reason susfs_fp_hook.h spells the
 * compat indexes out: the two tables do not share a numbering. */
#define COMPAT_MKNODAT_NR	324
#define COMPAT_MKDIRAT_NR	323
#define COMPAT_SYMLINKAT_NR	331
#define COMPAT_LINKAT_NR	330
#define COMPAT_UNLINKAT_NR	328
#define COMPAT_RENAMEAT2_NR	382
#define COMPAT_FACCESSAT_NR	334
#define COMPAT_FACCESSAT2_NR	439
#define COMPAT_READLINKAT_NR	332
#define COMPAT_EXECVE_NR	11
#define COMPAT_EXECVEAT_NR	387
#define COMPAT_STATFS_NR	99
#define COMPAT_RENAMEAT_NR	329
#define COMPAT_CHDIR_NR		12
#define COMPAT_FCHMODAT_NR	333
#define COMPAT_FCHOWNAT_NR	325
#define COMPAT_UTIMENSAT_NR	348
#define COMPAT_TRUNCATE_NR	92

static susfs_syscall_fn_t create_orig(enum susfs_create_syscall id)
{
	return READ_ONCE(*susfs_create_orig_slot(id));
}

static susfs_syscall_fn_t create_orig_compat(enum susfs_create_syscall id)
{
	return READ_ONCE(*susfs_create_orig_compat_slot(id));
}

static inline long create_post_enotdir(long ret, int dfd,
				       const char __user *upath)
{
	if (unlikely(ret == -ENOTDIR) &&
	    sus_path_enotdir_hidden_user(dfd, upath))
		return -ENOENT;
	return ret;
}

static __nocfi noinline long create_wrap_mkdirat(const struct pt_regs *regs)
{
	susfs_syscall_fn_t orig = create_orig(SUSFS_CREATE_MKDIRAT);
	long ret;
	int handled;

	if (!orig)
		return -ENOSYS;
	ret = susfs_create_name_hidden((int)regs->regs[0],
				       (const char __user *)regs->regs[1],
				       SUSFS_CREATE_VIEW_MKDIRAT, false);
	if (ret < 0)
		return ret;
	if (susfs_create_commit_enabled()) {
		ret = susfs_create_mkdirat_commit((int)regs->regs[0],
						  (const char __user *)regs->regs[1],
						  (umode_t)regs->regs[2], &handled);
		if (handled)
			return ret;
	}
	return create_post_enotdir(orig(regs), (int)regs->regs[0],
				   (const char __user *)regs->regs[1]);
}

static __nocfi noinline long create_wrap_mknodat(const struct pt_regs *regs)
{
	susfs_syscall_fn_t orig = create_orig(SUSFS_CREATE_MKNODAT);
	long ret;

	if (!orig)
		return -ENOSYS;
	ret = susfs_create_name_hidden((int)regs->regs[0],
				       (const char __user *)regs->regs[1],
				       SUSFS_CREATE_VIEW_MKNODAT, false);
	if (ret < 0)
		return ret;
	return create_post_enotdir(orig(regs), (int)regs->regs[0],
				   (const char __user *)regs->regs[1]);
}

static __nocfi noinline long create_wrap_symlinkat(const struct pt_regs *regs)
{
	/* symlinkat(oldname, newdfd, newname): the path created is regs[2]. */
	susfs_syscall_fn_t orig = create_orig(SUSFS_CREATE_SYMLINKAT);
	long ret;

	if (!orig)
		return -ENOSYS;
	ret = susfs_create_name_hidden((int)regs->regs[1],
				       (const char __user *)regs->regs[2],
				       SUSFS_CREATE_VIEW_SYMLINKAT, false);
	if (ret < 0)
		return ret;
	return create_post_enotdir(orig(regs), (int)regs->regs[1],
				   (const char __user *)regs->regs[2]);
}

static __nocfi noinline long create_wrap_linkat(const struct pt_regs *regs)
{
	/* linkat(olddfd, oldname, newdfd, newname, flags): both ends matter.  An
	 * absent old name answers ENOENT; a hidden old name must not let a caller
	 * link the hidden inode out under a visible name. */
	susfs_syscall_fn_t orig = create_orig(SUSFS_CREATE_LINKAT);
	long ret;

	if (!orig)
		return -ENOSYS;
	ret = susfs_create_name_hidden((int)regs->regs[0],
				       (const char __user *)regs->regs[1],
				       SUSFS_CREATE_VIEW_LINKAT, true);
	if (ret < 0)
		return ret;
	ret = susfs_create_name_hidden((int)regs->regs[2],
				       (const char __user *)regs->regs[3],
				       SUSFS_CREATE_VIEW_LINKAT, false);
	if (ret < 0)
		return ret;
	ret = orig(regs);
	if (unlikely(ret == -ENOTDIR) &&
	    (sus_path_enotdir_hidden_user((int)regs->regs[0],
					  (const char __user *)regs->regs[1]) ||
	     sus_path_enotdir_hidden_user((int)regs->regs[2],
					  (const char __user *)regs->regs[3])))
		return -ENOENT;
	return ret;
}

static __nocfi noinline long create_wrap_compat_mkdirat(const struct pt_regs *regs)
{
	susfs_syscall_fn_t orig = create_orig_compat(SUSFS_CREATE_MKDIRAT);
	long ret;
	int handled;

	if (!orig)
		return -ENOSYS;
	ret = susfs_create_name_hidden((int)regs->regs[0],
				       (const char __user *)regs->regs[1],
				       SUSFS_CREATE_VIEW_MKDIRAT, false);
	if (ret < 0)
		return ret;
	if (susfs_create_commit_enabled()) {
		ret = susfs_create_mkdirat_commit((int)regs->regs[0],
						  (const char __user *)regs->regs[1],
						  (umode_t)regs->regs[2], &handled);
		if (handled)
			return ret;
	}
	return create_post_enotdir(orig(regs), (int)regs->regs[0],
				   (const char __user *)regs->regs[1]);
}

static __nocfi noinline long create_wrap_compat_mknodat(const struct pt_regs *regs)
{
	susfs_syscall_fn_t orig = create_orig_compat(SUSFS_CREATE_MKNODAT);
	long ret;

	if (!orig)
		return -ENOSYS;
	ret = susfs_create_name_hidden((int)regs->regs[0],
				       (const char __user *)regs->regs[1],
				       SUSFS_CREATE_VIEW_MKNODAT, false);
	if (ret < 0)
		return ret;
	return create_post_enotdir(orig(regs), (int)regs->regs[0],
				   (const char __user *)regs->regs[1]);
}

static __nocfi noinline long create_wrap_compat_symlinkat(const struct pt_regs *regs)
{
	susfs_syscall_fn_t orig = create_orig_compat(SUSFS_CREATE_SYMLINKAT);
	long ret;

	if (!orig)
		return -ENOSYS;
	ret = susfs_create_name_hidden((int)regs->regs[1],
				       (const char __user *)regs->regs[2],
				       SUSFS_CREATE_VIEW_SYMLINKAT, false);
	if (ret < 0)
		return ret;
	return create_post_enotdir(orig(regs), (int)regs->regs[1],
				   (const char __user *)regs->regs[2]);
}

static __nocfi noinline long create_wrap_compat_linkat(const struct pt_regs *regs)
{
	susfs_syscall_fn_t orig = create_orig_compat(SUSFS_CREATE_LINKAT);
	long ret;

	if (!orig)
		return -ENOSYS;
	ret = susfs_create_name_hidden((int)regs->regs[0],
				       (const char __user *)regs->regs[1],
				       SUSFS_CREATE_VIEW_LINKAT, true);
	if (ret < 0)
		return ret;
	ret = susfs_create_name_hidden((int)regs->regs[2],
				       (const char __user *)regs->regs[3],
				       SUSFS_CREATE_VIEW_LINKAT, false);
	if (ret < 0)
		return ret;
	ret = orig(regs);
	if (unlikely(ret == -ENOTDIR) &&
	    (sus_path_enotdir_hidden_user((int)regs->regs[0],
					  (const char __user *)regs->regs[1]) ||
	     sus_path_enotdir_hidden_user((int)regs->regs[2],
					  (const char __user *)regs->regs[3])))
		return -ENOENT;
	return ret;
}

static __nocfi noinline long create_wrap_unlinkat(const struct pt_regs *regs)
{
	susfs_syscall_fn_t orig = create_orig(SUSFS_CREATE_UNLINKAT);

	if (!orig)
		return -ENOSYS;
	return create_post_enotdir(orig(regs), (int)regs->regs[0],
				   (const char __user *)regs->regs[1]);
}

static __nocfi noinline long create_wrap_compat_unlinkat(const struct pt_regs *regs)
{
	susfs_syscall_fn_t orig = create_orig_compat(SUSFS_CREATE_UNLINKAT);

	if (!orig)
		return -ENOSYS;
	return create_post_enotdir(orig(regs), (int)regs->regs[0],
				   (const char __user *)regs->regs[1]);
}

static __nocfi noinline long create_wrap_renameat2(const struct pt_regs *regs)
{
	susfs_syscall_fn_t orig = create_orig(SUSFS_CREATE_RENAMEAT2);
	long ret;

	if (!orig)
		return -ENOSYS;
	ret = orig(regs);
	if (unlikely(ret == -ENOTDIR) &&
	    (sus_path_enotdir_hidden_user((int)regs->regs[0],
					  (const char __user *)regs->regs[1]) ||
	     sus_path_enotdir_hidden_user((int)regs->regs[2],
					  (const char __user *)regs->regs[3])))
		return -ENOENT;
	return ret;
}

static __nocfi noinline long create_wrap_compat_renameat2(const struct pt_regs *regs)
{
	susfs_syscall_fn_t orig = create_orig_compat(SUSFS_CREATE_RENAMEAT2);
	long ret;

	if (!orig)
		return -ENOSYS;
	ret = orig(regs);
	if (unlikely(ret == -ENOTDIR) &&
	    (sus_path_enotdir_hidden_user((int)regs->regs[0],
					  (const char __user *)regs->regs[1]) ||
	     sus_path_enotdir_hidden_user((int)regs->regs[2],
					  (const char __user *)regs->regs[3])))
		return -ENOENT;
	return ret;
}

/* Explicit -ENOTDIR -> -ENOENT entries for the lookup-family syscalls whose
 * user_path_at_empty/user_path_at or filename_parentat hook may be inlined on
 * a given kernel (and for map-not-ready loads, where inline hooks are not
 * armed at all).  The common-entry hooks in sus_path/susfs_hooks remain the
 * broad face; these keep the named syscall set deterministic.  A syscall that
 * mount_mnt or another layer wraps later simply chains around us. */
enum errno_syscall_id {
	ES_FACCESSAT,
	ES_FACCESSAT2,
	ES_READLINKAT,
	ES_EXECVEAT,
	ES_EXECVE,
	ES_STATFS,
	ES_STATFS64,
	ES_CHDIR,
	ES_FCHMODAT,
	ES_FCHOWNAT,
	ES_UTIMENSAT,
	ES_TRUNCATE,
	ES_RENAMEAT,
	ES_COUNT,
};

static susfs_syscall_fn_t errno_orig[ES_COUNT];
static susfs_syscall_fn_t errno_orig_compat[ES_COUNT];

/* Keep the table-facing wrappers as small unconditional tail calls into these
 * helpers.  Clang shrink-wraps a function whose first block can return before
 * any stack use: an `if (!orig) return -ENOSYS;` directly at the top of the
 * wrapper moved paciasp after the check on 6.12, so the entry started with an
 * adrp instead of the PACIASP landing pad the syscall table requires.  The
 * helper owns the check and the work; the wrapper has no early return and
 * keeps its landing pad at the first instruction, the same shape that works
 * for mount_mnt's wrappers. */
static __nocfi noinline long errno_at_call(const struct pt_regs *regs,
					    int id, bool compat)
{
	susfs_syscall_fn_t orig;

	if (compat)
		orig = READ_ONCE(errno_orig_compat[id]);
	else
		orig = READ_ONCE(errno_orig[id]);
	if (!orig)
		return -ENOSYS;
	return create_post_enotdir(orig(regs), (int)regs->regs[0],
				   (const char __user *)regs->regs[1]);
}

static __nocfi noinline long errno_path_call(const struct pt_regs *regs,
					      int id, bool compat)
{
	susfs_syscall_fn_t orig;

	if (compat)
		orig = READ_ONCE(errno_orig_compat[id]);
	else
		orig = READ_ONCE(errno_orig[id]);
	if (!orig)
		return -ENOSYS;
	return create_post_enotdir(orig(regs), AT_FDCWD,
				   (const char __user *)regs->regs[0]);
}

static __nocfi noinline long errno_renameat_call(const struct pt_regs *regs,
						  int id, bool compat)
{
	susfs_syscall_fn_t orig;
	long ret;

	if (compat)
		orig = READ_ONCE(errno_orig_compat[id]);
	else
		orig = READ_ONCE(errno_orig[id]);
	if (!orig)
		return -ENOSYS;
	ret = orig(regs);
	if (unlikely(ret == -ENOTDIR) &&
	    (sus_path_enotdir_hidden_user((int)regs->regs[0],
					  (const char __user *)regs->regs[1]) ||
	     sus_path_enotdir_hidden_user((int)regs->regs[2],
					  (const char __user *)regs->regs[3])))
		return -ENOENT;
	return ret;
}

#define ERRNO_AT_WRAP(name, id)					\
static __nocfi noinline long errno_wrap_##name(const struct pt_regs *regs) \
{								\
	return errno_at_call(regs, id, false);			\
}								\
static __nocfi noinline long errno_wrap_compat_##name(const struct pt_regs *regs) \
{								\
	return errno_at_call(regs, id, true);			\
}

#define ERRNO_PATH_WRAP(name, id)				\
static __nocfi noinline long errno_wrap_##name(const struct pt_regs *regs) \
{								\
	return errno_path_call(regs, id, false);		\
}								\
static __nocfi noinline long errno_wrap_compat_##name(const struct pt_regs *regs) \
{								\
	return errno_path_call(regs, id, true);			\
}

ERRNO_AT_WRAP(faccessat, ES_FACCESSAT)
ERRNO_AT_WRAP(faccessat2, ES_FACCESSAT2)
ERRNO_AT_WRAP(readlinkat, ES_READLINKAT)
ERRNO_AT_WRAP(execveat, ES_EXECVEAT)
ERRNO_AT_WRAP(fchmodat, ES_FCHMODAT)
ERRNO_AT_WRAP(fchownat, ES_FCHOWNAT)
ERRNO_AT_WRAP(utimensat, ES_UTIMENSAT)
ERRNO_PATH_WRAP(execve, ES_EXECVE)
ERRNO_PATH_WRAP(statfs, ES_STATFS)
ERRNO_PATH_WRAP(statfs64, ES_STATFS64)
ERRNO_PATH_WRAP(chdir, ES_CHDIR)
ERRNO_PATH_WRAP(truncate, ES_TRUNCATE)

#define ERRNO_RENAMEAT_WRAP(name, id)				\
static __nocfi noinline long errno_wrap_##name(const struct pt_regs *regs) \
{								\
	return errno_renameat_call(regs, id, false);		\
}								\
static __nocfi noinline long errno_wrap_compat_##name(const struct pt_regs *regs) \
{								\
	return errno_renameat_call(regs, id, true);		\
}

ERRNO_RENAMEAT_WRAP(renameat, ES_RENAMEAT)

static struct susfs_fp_hook errno_hooks[] = {
	{ .nr = __NR_faccessat, .nr_compat = COMPAT_FACCESSAT_NR,
	  .name = "errno/faccessat", .sym = "__arm64_sys_faccessat",
	  .wrapper = errno_wrap_faccessat,
	  .wrapper_compat = errno_wrap_compat_faccessat,
	  .orig_slot = &errno_orig[ES_FACCESSAT],
	  .orig_slot_compat = &errno_orig_compat[ES_FACCESSAT] },
	{ .nr = __NR_faccessat2, .nr_compat = COMPAT_FACCESSAT2_NR,
	  .name = "errno/faccessat2", .sym = "__arm64_sys_faccessat2",
	  .wrapper = errno_wrap_faccessat2,
	  .wrapper_compat = errno_wrap_compat_faccessat2,
	  .orig_slot = &errno_orig[ES_FACCESSAT2],
	  .orig_slot_compat = &errno_orig_compat[ES_FACCESSAT2] },
	{ .nr = __NR_readlinkat, .nr_compat = COMPAT_READLINKAT_NR,
	  .name = "errno/readlinkat", .sym = "__arm64_sys_readlinkat",
	  .wrapper = errno_wrap_readlinkat,
	  .wrapper_compat = errno_wrap_compat_readlinkat,
	  .orig_slot = &errno_orig[ES_READLINKAT],
	  .orig_slot_compat = &errno_orig_compat[ES_READLINKAT] },
	{ .nr = __NR_execveat, .nr_compat = COMPAT_EXECVEAT_NR,
	  .name = "errno/execveat", .sym = "__arm64_sys_execveat",
	  .wrapper = errno_wrap_execveat,
	  .wrapper_compat = errno_wrap_compat_execveat,
	  .orig_slot = &errno_orig[ES_EXECVEAT],
	  .orig_slot_compat = &errno_orig_compat[ES_EXECVEAT] },
	{ .nr = __NR_execve, .nr_compat = COMPAT_EXECVE_NR,
	  .name = "errno/execve", .sym = "__arm64_sys_execve",
	  .wrapper = errno_wrap_execve,
	  .wrapper_compat = errno_wrap_compat_execve,
	  .orig_slot = &errno_orig[ES_EXECVE],
	  .orig_slot_compat = &errno_orig_compat[ES_EXECVE] },
	{ .nr = __NR_statfs, .nr_compat = COMPAT_STATFS_NR,
	  .name = "errno/statfs", .sym = "__arm64_sys_statfs",
	  .wrapper = errno_wrap_statfs,
	  .wrapper_compat = errno_wrap_compat_statfs,
	  .orig_slot = &errno_orig[ES_STATFS],
	  .orig_slot_compat = &errno_orig_compat[ES_STATFS] },
	/* AArch32-only: the 32-bit bionic uses statfs64 (266), which has no
	 * native arm64 entry. */
	{ .nr = -1, .nr_compat = 266,
	  .name = "errno/statfs64", .sym = "__arm64_compat_sys_statfs64",
	  .wrapper = errno_wrap_statfs64,
	  .wrapper_compat = errno_wrap_compat_statfs64,
	  .orig_slot = &errno_orig[ES_STATFS64],
	  .orig_slot_compat = &errno_orig_compat[ES_STATFS64] },
	{ .nr = __NR_chdir, .nr_compat = COMPAT_CHDIR_NR,
	  .name = "errno/chdir", .sym = "__arm64_sys_chdir",
	  .wrapper = errno_wrap_chdir,
	  .wrapper_compat = errno_wrap_compat_chdir,
	  .orig_slot = &errno_orig[ES_CHDIR],
	  .orig_slot_compat = &errno_orig_compat[ES_CHDIR] },
	{ .nr = __NR_fchmodat, .nr_compat = COMPAT_FCHMODAT_NR,
	  .name = "errno/fchmodat", .sym = "__arm64_sys_fchmodat",
	  .wrapper = errno_wrap_fchmodat,
	  .wrapper_compat = errno_wrap_compat_fchmodat,
	  .orig_slot = &errno_orig[ES_FCHMODAT],
	  .orig_slot_compat = &errno_orig_compat[ES_FCHMODAT] },
	{ .nr = __NR_fchownat, .nr_compat = COMPAT_FCHOWNAT_NR,
	  .name = "errno/fchownat", .sym = "__arm64_sys_fchownat",
	  .wrapper = errno_wrap_fchownat,
	  .wrapper_compat = errno_wrap_compat_fchownat,
	  .orig_slot = &errno_orig[ES_FCHOWNAT],
	  .orig_slot_compat = &errno_orig_compat[ES_FCHOWNAT] },
	{ .nr = __NR_utimensat, .nr_compat = COMPAT_UTIMENSAT_NR,
	  .name = "errno/utimensat", .sym = "__arm64_sys_utimensat",
	  .wrapper = errno_wrap_utimensat,
	  .wrapper_compat = errno_wrap_compat_utimensat,
	  .orig_slot = &errno_orig[ES_UTIMENSAT],
	  .orig_slot_compat = &errno_orig_compat[ES_UTIMENSAT] },
	{ .nr = __NR_truncate, .nr_compat = COMPAT_TRUNCATE_NR,
	  .name = "errno/truncate", .sym = "__arm64_sys_truncate",
	  .wrapper = errno_wrap_truncate,
	  .wrapper_compat = errno_wrap_compat_truncate,
	  .orig_slot = &errno_orig[ES_TRUNCATE],
	  .orig_slot_compat = &errno_orig_compat[ES_TRUNCATE] },
	{ .nr = __NR_renameat, .nr_compat = COMPAT_RENAMEAT_NR,
	  .name = "errno/renameat", .sym = "__arm64_sys_renameat",
	  .wrapper = errno_wrap_renameat,
	  .wrapper_compat = errno_wrap_compat_renameat,
	  .orig_slot = &errno_orig[ES_RENAMEAT],
	  .orig_slot_compat = &errno_orig_compat[ES_RENAMEAT] },
};

static struct susfs_hook errno_reg[ARRAY_SIZE(errno_hooks)];

/* Which common inline face covers each errno entry.  The mapping keys off
 * orig_slot so a table entry can be reordered without silently changing its
 * coverage; every entry has a distinct orig_slot. */
static enum sus_path_enotdir_cover
errno_cover_of(const struct susfs_fp_hook *h)
{
	if (h->orig_slot == &errno_orig[ES_EXECVE] ||
	    h->orig_slot == &errno_orig[ES_EXECVEAT])
		/* execve/execveat are not covered by a lookup/parentat face;
		 * keep their FP wrappers until a separate exec face is proven. */
		return SUS_PATH_ENOTDIR_COVER_NONE;
	if (h->orig_slot == &errno_orig[ES_RENAMEAT])
		return SUS_PATH_ENOTDIR_COVER_PARENTAT;
	/* faccessat/faccessat2/readlinkat/statfs/statfs64/chdir/fchmodat/
	 * fchownat/utimensat/truncate: all resolve through the lookup entry. */
	return SUS_PATH_ENOTDIR_COVER_USER_PATH;
}

static struct susfs_fp_hook create_hooks[] = {
	{ .nr = __NR_mkdirat, .nr_compat = COMPAT_MKDIRAT_NR,
	  .name = "create/mkdirat", .sym = "__arm64_sys_mkdirat",
	  .wrapper = create_wrap_mkdirat, .wrapper_compat = create_wrap_compat_mkdirat },
	{ .nr = __NR_mknodat, .nr_compat = COMPAT_MKNODAT_NR,
	  .name = "create/mknodat", .sym = "__arm64_sys_mknodat",
	  .wrapper = create_wrap_mknodat, .wrapper_compat = create_wrap_compat_mknodat },
	{ .nr = __NR_symlinkat, .nr_compat = COMPAT_SYMLINKAT_NR,
	  .name = "create/symlinkat", .sym = "__arm64_sys_symlinkat",
	  .wrapper = create_wrap_symlinkat, .wrapper_compat = create_wrap_compat_symlinkat },
	{ .nr = __NR_linkat, .nr_compat = COMPAT_LINKAT_NR,
	  .name = "create/linkat", .sym = "__arm64_sys_linkat",
	  .wrapper = create_wrap_linkat, .wrapper_compat = create_wrap_compat_linkat },
	{ .nr = __NR_unlinkat, .nr_compat = COMPAT_UNLINKAT_NR,
	  .name = "create/unlinkat", .sym = "__arm64_sys_unlinkat",
	  .wrapper = create_wrap_unlinkat, .wrapper_compat = create_wrap_compat_unlinkat },
	{ .nr = __NR_renameat2, .nr_compat = COMPAT_RENAMEAT2_NR,
	  .name = "create/renameat2", .sym = "__arm64_sys_renameat2",
	  .wrapper = create_wrap_renameat2, .wrapper_compat = create_wrap_compat_renameat2 },
};

static struct susfs_hook create_reg[ARRAY_SIZE(create_hooks)];

int susfs_create_gate_init(void)
{
	int installed = 0;
	int rc;
	int i;

	rc = susfs_create_vfs_init(susfs_create_commit_enabled());
	if (rc == SUSFS_HOOK_INSTALL_FAILED) {
		/* Not fatal: the create family then keeps the kernel's own answer
		 * (issue #232: the entries used to fault when the takeover was
		 * incomplete). */
		pr_warn("create_gate: not ready (%d) - the create family keeps the kernel's own answer\n", rc);
		return 0;
	}
	if (rc == SUSFS_HOOK_FALLBACK)
		pr_info("create_gate: lookup fallback in use (lookup_one_len)\n");

	BUILD_BUG_ON(ARRAY_SIZE(create_hooks) != SUSFS_CREATE_COUNT);
	for (i = 0; i < (int)ARRAY_SIZE(create_hooks); i++) {
		create_hooks[i].orig_slot =
			susfs_create_orig_slot((enum susfs_create_syscall)i);
		create_hooks[i].orig_slot_compat =
			susfs_create_orig_compat_slot((enum susfs_create_syscall)i);
	}

	for (i = 0; i < (int)ARRAY_SIZE(create_hooks); i++) {
		struct susfs_fp_hook *h = &create_hooks[i];

		create_reg[i].owner = "create_gate";
		create_reg[i].name = h->name;
		create_reg[i].target = SUSFS_HOOK_TARGET_FP;
		create_reg[i].fp = h;
		rc = susfs_hook_register(&create_reg[i]);
		if (rc < 0) {
			pr_warn("create_gate: %s not installed (%d) - that syscall answers the kernel's own way\n",
				h->name, rc);
			continue;
		}
		installed++;
	}
	if (!installed) {
		pr_warn("create_gate: none of the %u create entries could be installed\n",
			(unsigned int)ARRAY_SIZE(create_hooks));
		return -ENOENT;
	}
	if (installed < (int)ARRAY_SIZE(create_hooks))
		pr_warn("create_gate: %d of %u create entries installed (the log above names the rest)\n",
			installed, (unsigned int)ARRAY_SIZE(create_hooks));

	/* The errno entries do not carry a create rule: they only translate the
	 * -ENOTDIR a hidden non-directory leaves on its trailing slash/path walk
	 * into the -ENOENT a missing name answers.  When the common inline ret
	 * face covering a syscall is armed, that face already translates the
	 * error at the single path-lookup point; do not install the redundant
	 * per-syscall FP wrapper.  If the face is absent (map not ready,
	 * vfs_inline=0, symbol inlined on this KMI, legacy parentat) the
	 * wrapper remains the fallback so coverage matches the previous fix. */
	{
		unsigned int faces = sus_path_enotdir_inline_faces();
		int errno_installed = 0;
		int errno_skipped = 0;

		for (i = 0; i < (int)ARRAY_SIZE(errno_hooks); i++) {
			struct susfs_fp_hook *h = &errno_hooks[i];
			enum sus_path_enotdir_cover cover = errno_cover_of(h);

			if (sus_path_enotdir_cover_armed(cover, faces)) {
				errno_skipped++;
				SUSFS_LOGI("create_gate: %s covered by inline path face - no FP wrapper\n",
					   h->name);
				continue;
			}

			errno_reg[i].owner = "create_gate";
			errno_reg[i].name = h->name;
			errno_reg[i].target = SUSFS_HOOK_TARGET_FP;
			errno_reg[i].fp = h;
			rc = susfs_hook_register(&errno_reg[i]);
			if (rc < 0) {
				pr_warn("create_gate: %s not installed (%d) - that syscall keeps the kernel's ENOTDIR\n",
					h->name, rc);
				continue;
			}
			errno_installed++;
		}
		SUSFS_LOGI("create_gate: %d of %u errno entries armed (%d covered by inline faces=0x%x)\n",
			   errno_installed, (unsigned int)ARRAY_SIZE(errno_hooks),
			   errno_skipped, faces);
	}

	SUSFS_LOGI("create_gate armed: %d of %u create entries answer EACCES for hidden names\n",
		   installed, (unsigned int)ARRAY_SIZE(create_hooks));
	return 0;
}

void susfs_create_gate_exit(void)
{
	int armed = 0;
	int i;

	for (i = 0; i < (int)ARRAY_SIZE(create_hooks); i++) {
		if (create_reg[i].backend == SUSFS_HOOK_BACKEND_NONE)
			continue;
		susfs_hook_unregister(&create_reg[i]);
		armed++;
	}
	for (i = 0; i < (int)ARRAY_SIZE(errno_hooks); i++) {
		if (errno_reg[i].backend == SUSFS_HOOK_BACKEND_NONE)
			continue;
		susfs_hook_unregister(&errno_reg[i]);
		armed++;
	}
	if (armed)
		susfs_fp_drain();
}
