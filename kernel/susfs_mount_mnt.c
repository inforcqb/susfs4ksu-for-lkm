// SPDX-License-Identifier: GPL-2.0-only
/*
 * susfs_mount_mnt.c - SUS_MOUNT's path-resolution face (the __lookup_mnt
 * equivalent), independent of sus_path.
 *
 * Two landing points, preferred first:
 *
 *   lookup inline  the centre's ret hooks on path_lookupat / filename_lookup /
 *                  path_openat: the kernel already resolved the path, so the
 *                  decision runs on the real struct path and costs what the
 *                  lookup cost.  This is the exact __lookup_mnt position.
 *
 *   FP fallback    when the inline faces could not be installed (5.15 inlines
 *                  filename_lookup, so this is the live path there), each
 *                  path-shape syscall entry resolves the caller's path itself
 *                  through kern_path() and applies the same decision.  The
 *                  extra walk is the equal-cost answer: the syscall pays a real
 *                  lookup regardless of the outcome, and nothing user-writable
 *                  decides where it goes.
 *
 * Both land on sus_mount_path_hidden(), which owns the mount decision
 * (identity / mnt_id range / d_path learning) - this file only provides the
 * landing points.
 *
 * The FP entries cover the 32-bit table too: a 32-bit task never touches
 * sys_call_table, so without the compat entries the mount view would be hidden
 * from 64-bit processes only.  The AArch32 numbers are spelled out because the
 * two tables do not share a numbering.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/slab.h>	/* kmalloc()/kfree() */
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/preempt.h>
#include <linux/fcntl.h>
#include <linux/stat.h>
#include <linux/uaccess.h>

#include <asm/unistd.h>

#include "susfs_fp_hook.h"
#include "susfs_hooks.h"
#include "susfs_log.h"
#include "sus_mount.h"
#include "sus_path.h"	/* shared per-task lookup bypass for the gate probe */
#include "susfs_mount_mnt.h"

/* ---- getname_flags gate (preferred landing point) ---- */

static int mount_mnt_getname_pre(void *p)
{
	struct susfs_getname_ctx *ctx = p;
	struct path path;
	bool hidden, already_bypassed;
	int rc, slot = -1;

	if (!ctx || !ctx->name || !ctx->name->name || !ctx->name->name[0])
		return 0;
	/* Absolute paths only.  getname_flags knows neither the syscall's dirfd
	 * nor its lookup flags, so a relative name resolved against cwd can be a
	 * different object than the caller's dirfd-relative lookup; leaving those
	 * to the three lookup consumers keeps them decided on the path the kernel
	 * really resolved.  The gate adds the absolute-path cases the lookup
	 * targets do not see (e.g. syscalls outside filename_lookup /
	 * path_lookupat / path_openat).  Final symlinks are also decided by the
	 * consumers (this probe uses flags 0 and does not follow them). */
	if (ctx->name->name[0] != '/')
		return 0;
	/* Only an armed SUS_MOUNT that applies to this caller can hide anything;
	 * the common case (feature off or a non-app caller) returns before any
	 * path walk or allocation. */
	if (!sus_mount_path_check_needed())
		return 0;
	/* getname_flags is normally reached from syscall context, but a
	 * kernel-internal caller running under an app's creds while atomic must
	 * not fall into kern_path()/GFP_KERNEL. */
	if (in_interrupt() || in_atomic())
		return 0;
	/* Resolve under the shared per-task lookup bypass: without it the mount
	 * and sus_path lookup consumers would hide the probe path itself, making
	 * kern_path() return -ENOENT and leaving the gate blind to the hidden
	 * mount.  kern_path() copies with getname_kernel(), never getname_flags(),
	 * so it cannot re-enter this hook.
	 * If this task is already bypassed, reuse that outer guard: no second
	 * slot is taken and no leave is issued, so the outer window stays
	 * covered until its own owner leaves. */
	already_bypassed = sus_path_lookup_bypassed();
	if (!already_bypassed) {
		slot = sus_path_lookup_bypass_enter();
		if (slot < 0)
			return 0;	/* no guard slot: the consumers decide */
	}
	rc = kern_path(ctx->name->name, 0, &path);
	if (!already_bypassed)
		sus_path_lookup_bypass_leave(slot);
	if (rc)
		return 0;
	hidden = sus_mount_path_hidden(&path);
	path_put(&path);
	return hidden ? 1 : 0;
}

static struct susfs_hook mount_mnt_getname = {
	.owner = "mount_mnt",
	.name = "mnt:getname_flags",
	.target = SUSFS_HOOK_TARGET_GETNAME_FLAGS,
	.pre = mount_mnt_getname_pre,
};

static bool mount_mnt_getname_armed;

/* ---- lookup inline face ---- */

static int mount_mnt_lookup_pre(void *p)
{
	struct susfs_inode_ctx *ctx = p;

	if (ctx->path && sus_mount_path_hidden(ctx->path)) {
		ctx->ret = -ENOENT;
		return 1;
	}
	return 0;
}

static struct susfs_hook mount_mnt_lookup_file = {
	.owner = "mount_mnt",
	.name = "mnt:filename_lookup",
	.target = SUSFS_HOOK_TARGET_FILENAME_LOOKUP,
	.pre = mount_mnt_lookup_pre,
};

static struct susfs_hook mount_mnt_lookup_vfs = {
	.owner = "mount_mnt",
	.name = "mnt:path_lookupat",
	.target = SUSFS_HOOK_TARGET_PATH_LOOKUPAT,
	.pre = mount_mnt_lookup_pre,
};

static struct susfs_hook mount_mnt_openat = {
	.owner = "mount_mnt",
	.name = "mnt:path_openat",
	.target = SUSFS_HOOK_TARGET_PATH_OPENAT,
	.pre = mount_mnt_lookup_pre,
};

/* ---- FP fallback (syscall entries that reach a path lookup) ---- */

enum mount_mnt_syscall {
	MM_OPENAT,
	MM_OPENAT2,
	MM_NEWFSTATAT,
	MM_STATX,
	MM_READLINKAT,
	MM_FACCESSAT,
	MM_EXECVEAT,
	MM_COUNT,
};

/* AArch32 table numbers (arch/arm/tools/syscall.tbl).  The native ones come
 * from __NR_*; the two tables do not share a numbering. */
#define COMPAT_OPENAT_NR	322
#define COMPAT_OPENAT2_NR	437
#define COMPAT_NEWFSTATAT_NR	327	/* fstatat64 */
#define COMPAT_STATX_NR		397
#define COMPAT_READLINKAT_NR	332
#define COMPAT_FACCESSAT_NR	334
#define COMPAT_EXECVEAT_NR	387

#ifndef __O_TMPFILE
#define __O_TMPFILE (O_TMPFILE & ~O_DIRECTORY)
#endif
#ifndef O_TMPFILE_MASK
#define O_TMPFILE_MASK O_TMPFILE
#endif
#ifndef FASYNC
#define FASYNC O_ASYNC
#endif
#ifndef AT_STATX_SYNC_TYPE
#define AT_STATX_SYNC_TYPE 0x6000
#endif
#define MM_FMODE_NONOTIFY	0x4000000ULL
#define MM_O_PATH_FLAGS (O_DIRECTORY | O_NOFOLLOW | O_PATH | O_CLOEXEC)
#define MM_VALID_OPEN_FLAGS						\
	(O_RDONLY | O_WRONLY | O_RDWR | O_CREAT | O_EXCL | O_NOCTTY |	\
	 O_TRUNC | O_APPEND | O_NONBLOCK | O_DSYNC | FASYNC |		\
	 O_DIRECT | O_LARGEFILE | O_DIRECTORY | O_NOFOLLOW |		\
	 O_NOATIME | O_CLOEXEC | O_PATH | __O_TMPFILE |		\
	 (O_SYNC & ~O_DSYNC))
#define MM_AT_STATX_FLAGS						\
	(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT | AT_EMPTY_PATH |	\
	 AT_STATX_SYNC_TYPE)
#define MM_STATX_RESERVED	0x80000000U
#define MM_RESOLVE_NO_XDEV	0x01
#define MM_RESOLVE_NO_MAGICLINKS	0x02
#define MM_RESOLVE_NO_SYMLINKS	0x04
#define MM_RESOLVE_BENEATH	0x08
#define MM_RESOLVE_IN_ROOT	0x10
#define MM_RESOLVE_CACHED	0x20
#define MM_VALID_RESOLVE_FLAGS						\
	(MM_RESOLVE_NO_XDEV | MM_RESOLVE_NO_MAGICLINKS |		\
	 MM_RESOLVE_NO_SYMLINKS | MM_RESOLVE_BENEATH |			\
	 MM_RESOLVE_IN_ROOT | MM_RESOLVE_CACHED)

struct mm_open_how {
	u64 flags;
	u64 mode;
	u64 resolve;
};

static susfs_syscall_fn_t mm_slots[MM_COUNT];
static susfs_syscall_fn_t mm_slots_compat[MM_COUNT];

/*
 * Validate the syscall's own arguments before touching the pathname page.
 * The kernel validates these fields before it walks the path; a failed
 * pre-read here would otherwise fault in a pathname page for a call that
 * returns EINVAL/EFAULT without ever looking at it.
 *
 * This runs only on the active-rule app path.  The common path (no SUS_MOUNT
 * rules, or a non-app caller) still returns through sus_mount_path_check_needed()
 * before reaching this helper; validation itself adds no allocation.
 */
static inline bool mm_args_valid(const struct pt_regs *regs, int slot)
{
	u32 flags;

	switch (slot) {
	case MM_OPENAT:
		/* openat() masks unknown flags in build_open_how(). */
		flags = (u32)regs->regs[2] & (u32)MM_VALID_OPEN_FLAGS;
		if (flags & O_PATH)
			flags &= MM_O_PATH_FLAGS;
		if (flags & __O_TMPFILE) {
			if ((flags & O_TMPFILE_MASK) != O_TMPFILE)
				return false;
			if ((flags & O_ACCMODE) == O_RDONLY)
				return false;
		}
		return true;
	case MM_OPENAT2: {
		struct mm_open_how how;
		u64 oflags;

		/* NULL how, undersized how and unreadable how all fail before
		 * path resolution in do_sys_openat2(); let orig report them. */
		if (!regs->regs[2] || regs->regs[3] < sizeof(how))
			return false;
		if (copy_from_user(&how, (const void __user *)regs->regs[2],
				   sizeof(how)))
			return false;
		oflags = how.flags &
			 ~((u64)O_CLOEXEC | MM_FMODE_NONOTIFY);
		if (oflags & ~(u64)MM_VALID_OPEN_FLAGS)
			return false;
		if (how.resolve & ~(u64)MM_VALID_RESOLVE_FLAGS)
			return false;
		if ((how.resolve & MM_RESOLVE_BENEATH) &&
		    (how.resolve & MM_RESOLVE_IN_ROOT))
			return false;
		if (oflags & (O_CREAT | __O_TMPFILE)) {
			if (how.mode & ~07777ULL)
				return false;
		} else if (how.mode) {
			return false;
		}
		if (oflags & __O_TMPFILE) {
			if ((oflags & O_TMPFILE_MASK) != O_TMPFILE)
				return false;
			if ((oflags & O_ACCMODE) == O_RDONLY)
				return false;
		}
		if (oflags & O_PATH && (oflags & ~(u64)MM_O_PATH_FLAGS))
			return false;
		return true;
	}
	case MM_NEWFSTATAT:
		return !((u32)regs->regs[3] &
			 ~(u32)MM_AT_STATX_FLAGS);
	case MM_STATX:
		flags = (u32)regs->regs[2];
		if (flags & ~(u32)MM_AT_STATX_FLAGS)
			return false;
		if ((flags & AT_STATX_SYNC_TYPE) == AT_STATX_SYNC_TYPE)
			return false;
		return !((u32)regs->regs[3] & MM_STATX_RESERVED);
	case MM_READLINKAT:
		return (int)regs->regs[3] > 0;
	case MM_FACCESSAT:
		return !((int)regs->regs[2] & ~S_IRWXO);
	case MM_EXECVEAT:
		return !((int)regs->regs[4] &
			 ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW));
	default:
		return true;
	}
}

/* Resolve the caller's own path (its creds, its namespaces) and run the mount
 * decision on the result.  Failed walks fall through to the original: the
 * caller could not reach the path anyway.  The AArch32 entries keep their
 * arguments in the same pt_regs slots as the native ones (the compat wrappers
 * take a struct pt_regs too), so one body serves both tables; only the
 * original-slot table differs. */
static __nocfi noinline long mm_check_or_orig(const struct pt_regs *regs,
					      int slot, bool compat)
{
	susfs_syscall_fn_t orig;
	const char __user *upath;
	char *buf;
	struct path path;
	long rc;

	/* READ_ONCE needs an lvalue, so the two tables are read one at a time. */
	if (compat)
		orig = READ_ONCE(mm_slots_compat[slot]);
	else
		orig = READ_ONCE(mm_slots[slot]);

	if (!orig)
		return -ENOSYS;
	if (!sus_mount_path_check_needed())
		return orig(regs);
	if (!mm_args_valid(regs, slot))
		return orig(regs);
	upath = (const char __user *)regs->regs[1];
	if (!upath)
		return orig(regs);
	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf)
		return orig(regs);
	if (strncpy_from_user(buf, upath, PATH_MAX) <= 0) {
		kfree(buf);
		return orig(regs);
	}
	buf[PATH_MAX - 1] = '\0';
	rc = 0;
	if (!kern_path(buf, 0, &path)) {
		bool hidden = sus_mount_path_hidden(&path);

		path_put(&path);
		if (hidden)
			rc = -ENOENT;
	}
	kfree(buf);
	if (rc)
		return rc;
	return orig(regs);
}

#define MM_WRAPERS(nm, slot)						\
	static __nocfi noinline long mm_wrap_##nm(const struct pt_regs *regs) \
	{								\
		return mm_check_or_orig(regs, slot, false);		\
	}								\
	static __nocfi noinline long mm_wrap_compat_##nm(const struct pt_regs *regs) \
	{								\
		return mm_check_or_orig(regs, slot, true);		\
	}

MM_WRAPERS(openat, MM_OPENAT)
MM_WRAPERS(openat2, MM_OPENAT2)
MM_WRAPERS(newfstatat, MM_NEWFSTATAT)
MM_WRAPERS(statx, MM_STATX)
MM_WRAPERS(readlinkat, MM_READLINKAT)
MM_WRAPERS(faccessat, MM_FACCESSAT)
MM_WRAPERS(execveat, MM_EXECVEAT)

static struct susfs_fp_hook mm_hooks[] = {
	{ .nr = __NR_openat, .nr_compat = COMPAT_OPENAT_NR,
	  .name = "mount_mnt/openat",
	  .sym = "__arm64_sys_openat", .wrapper = mm_wrap_openat,
	  .wrapper_compat = mm_wrap_compat_openat,
	  .orig_slot = &mm_slots[MM_OPENAT],
	  .orig_slot_compat = &mm_slots_compat[MM_OPENAT] },
	{ .nr = __NR_openat2, .nr_compat = COMPAT_OPENAT2_NR,
	  .name = "mount_mnt/openat2",
	  .sym = "__arm64_sys_openat2", .wrapper = mm_wrap_openat2,
	  .wrapper_compat = mm_wrap_compat_openat2,
	  .orig_slot = &mm_slots[MM_OPENAT2],
	  .orig_slot_compat = &mm_slots_compat[MM_OPENAT2] },
	{ .nr = __NR_newfstatat, .nr_compat = COMPAT_NEWFSTATAT_NR,
	  .name = "mount_mnt/newfstatat",
	  .sym = "__arm64_sys_newfstatat", .wrapper = mm_wrap_newfstatat,
	  .wrapper_compat = mm_wrap_compat_newfstatat,
	  .orig_slot = &mm_slots[MM_NEWFSTATAT],
	  .orig_slot_compat = &mm_slots_compat[MM_NEWFSTATAT] },
	{ .nr = __NR_statx, .nr_compat = COMPAT_STATX_NR,
	  .name = "mount_mnt/statx",
	  .sym = "__arm64_sys_statx", .wrapper = mm_wrap_statx,
	  .wrapper_compat = mm_wrap_compat_statx,
	  .orig_slot = &mm_slots[MM_STATX],
	  .orig_slot_compat = &mm_slots_compat[MM_STATX] },
	{ .nr = __NR_readlinkat, .nr_compat = COMPAT_READLINKAT_NR,
	  .name = "mount_mnt/readlinkat",
	  .sym = "__arm64_sys_readlinkat", .wrapper = mm_wrap_readlinkat,
	  .wrapper_compat = mm_wrap_compat_readlinkat,
	  .orig_slot = &mm_slots[MM_READLINKAT],
	  .orig_slot_compat = &mm_slots_compat[MM_READLINKAT] },
	{ .nr = __NR_faccessat, .nr_compat = COMPAT_FACCESSAT_NR,
	  .name = "mount_mnt/faccessat",
	  .sym = "__arm64_sys_faccessat", .wrapper = mm_wrap_faccessat,
	  .wrapper_compat = mm_wrap_compat_faccessat,
	  .orig_slot = &mm_slots[MM_FACCESSAT],
	  .orig_slot_compat = &mm_slots_compat[MM_FACCESSAT] },
	{ .nr = __NR_execveat, .nr_compat = COMPAT_EXECVEAT_NR,
	  .name = "mount_mnt/execveat",
	  .sym = "__arm64_sys_execveat", .wrapper = mm_wrap_execveat,
	  .wrapper_compat = mm_wrap_compat_execveat,
	  .orig_slot = &mm_slots[MM_EXECVEAT],
	  .orig_slot_compat = &mm_slots_compat[MM_EXECVEAT] },
};

static struct susfs_hook mm_reg[ARRAY_SIZE(mm_hooks)];

int susfs_mount_mnt_init(void)
{
	int i, inline_ok, fp_ok = 0;
	bool gate_armed;

	/* Preferred landing point: the single getname_flags gate.  It only arms
	 * when the loader probe proved getname_flags out of line (hook-map slot
	 * GETNAME_FLAGS) and the inline backend works; there is no kprobe
	 * fallback for it.  The three lookup consumers stay in both modes,
	 * because they decide on the path the kernel really resolved (final
	 * symlink, dirfd relative), which a getname-time probe cannot know.
	 *
	 * The seven syscall FP wrappers are dropped only when the gate is armed
	 * *and* all three lookup consumers installed (inline_ok == 3).  With a
	 * partial lookup face the gate on its own is not a replacement: it only
	 * sees callers that actually reach getname_flags and only decides
	 * absolute paths, so the original FP fallback must stay for relative /
	 * symlink lookups and for call sites where getname_flags is inlined. */
	gate_armed = susfs_hook_register_assign(&mount_mnt_getname,
						SUSFS_HOOK_BACKEND_INLINE) == SUSFS_HOOK_OK;
	if (gate_armed) {
		mount_mnt_getname_armed = true;
		SUSFS_LOGI("mount_mnt: getname_flags gate armed (inline)\n");
	} else {
		SUSFS_LOGI("mount_mnt: getname_flags gate unavailable - falling back to lookup consumers + FP wrappers\n");
	}

	/* The three lookup consumer faces observe the resolved struct path; keep
	 * them in both modes so symlink/dirfd lookups are decided on the real
	 * lookup even when the gate is armed. */
	inline_ok = 0;
	inline_ok += susfs_hook_register(&mount_mnt_lookup_file) >= 0;
	inline_ok += susfs_hook_register(&mount_mnt_lookup_vfs) >= 0;
	inline_ok += susfs_hook_register(&mount_mnt_openat) >= 0;
	SUSFS_LOGI("mount_mnt: lookup inline %d/3\n", inline_ok);

	if (gate_armed && inline_ok == 3) {
		SUSFS_LOGI("mount_mnt: FP wrappers skipped (getname gate armed, lookup inline 3/3)\n");
		return 0;
	}
	if (gate_armed)
		SUSFS_LOGI("mount_mnt: getname gate armed but lookup inline %d/3 - keeping FP wrappers\n",
			   inline_ok);

	/* All three lookup consumers observe the resolved path; the FP fallback
	 * would only repeat the walk and add its own pathname read. */
	if (inline_ok == 3) {
		SUSFS_LOGI("mount_mnt: lookup inline 3/3 - FP fallback skipped\n");
		return 0;
	}

	/* Fallback: syscall entries that resolve the path themselves. */
	if (susfs_fp_init())
		return inline_ok ? 0 : -ENOENT;
	for (i = 0; i < (int)ARRAY_SIZE(mm_hooks); i++) {
		mm_reg[i].owner = "mount_mnt";
		mm_reg[i].name = mm_hooks[i].name;
		mm_reg[i].target = SUSFS_HOOK_TARGET_FP;
		mm_reg[i].fp = &mm_hooks[i];
		if (susfs_hook_register(&mm_reg[i]) < 0)
			continue;
		fp_ok++;
	}
	SUSFS_LOGI("mount_mnt: fp fallback %d/%d\n", fp_ok,
		   (int)ARRAY_SIZE(mm_hooks));
	return (inline_ok || fp_ok) ? 0 : -ENOENT;
}

void susfs_mount_mnt_exit(void)
{
	int i;

	if (mount_mnt_getname_armed) {
		susfs_hook_unregister(&mount_mnt_getname);
		mount_mnt_getname_armed = false;
	}
	if (mount_mnt_lookup_file.backend != SUSFS_HOOK_BACKEND_NONE)
		susfs_hook_unregister(&mount_mnt_lookup_file);
	if (mount_mnt_lookup_vfs.backend != SUSFS_HOOK_BACKEND_NONE)
		susfs_hook_unregister(&mount_mnt_lookup_vfs);
	if (mount_mnt_openat.backend != SUSFS_HOOK_BACKEND_NONE)
		susfs_hook_unregister(&mount_mnt_openat);
	for (i = 0; i < (int)ARRAY_SIZE(mm_hooks); i++)
		if (mm_reg[i].backend != SUSFS_HOOK_BACKEND_NONE)
			susfs_hook_unregister(&mm_reg[i]);
}
