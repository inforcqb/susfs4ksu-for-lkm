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

#include <asm/unistd.h>

#include "susfs_fp_hook.h"
#include "susfs_hooks.h"
#include "susfs_log.h"
#include "sus_mount.h"
#include "susfs_mount_mnt.h"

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

static susfs_syscall_fn_t mm_slots[MM_COUNT];
static susfs_syscall_fn_t mm_slots_compat[MM_COUNT];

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
	char sbuf[256];
	char *buf = sbuf;
	char *hbuf = NULL;
	struct path path;
	long n, rc;

	/* READ_ONCE needs an lvalue, so the two tables are read one at a time. */
	if (compat)
		orig = READ_ONCE(mm_slots_compat[slot]);
	else
		orig = READ_ONCE(mm_slots[slot]);

	if (!orig)
		return -ENOSYS;
	/* Fast path: when SUS_MOUNT hiding is off or the caller is not an app,
	 * skip user copy and extra path walk completely. */
	if (!sus_mount_hide_active())
		return orig(regs);
	if (__kuid_val(current_uid()) % 100000 < 10000)
		return orig(regs);
	upath = (const char __user *)regs->regs[1];
	if (!upath)
		return orig(regs);
	n = strncpy_from_user(sbuf, upath, sizeof(sbuf));
	if (n <= 0)
		return orig(regs);
	if (n >= (long)sizeof(sbuf)) {
		hbuf = kmalloc(PATH_MAX, GFP_KERNEL);
		if (!hbuf)
			return orig(regs);
		n = strncpy_from_user(hbuf, upath, PATH_MAX);
		if (n <= 0) {
			kfree(hbuf);
			return orig(regs);
		}
		hbuf[n < PATH_MAX ? n : PATH_MAX - 1] = '\0';
		buf = hbuf;
	}
	rc = 0;
	if (!kern_path(buf, 0, &path)) {
		bool hidden = sus_mount_path_hidden(&path);

		path_put(&path);
		if (hidden)
			rc = -ENOENT;
	}
	kfree(hbuf);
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
	bool file_ok, vfs_ok, lookup_ok, open_ok;

	/* Preferred landing point: the centre's lookup ret hooks. */
	file_ok = susfs_hook_register(&mount_mnt_lookup_file) >= 0;
	vfs_ok = susfs_hook_register(&mount_mnt_lookup_vfs) >= 0;
	open_ok = susfs_hook_register(&mount_mnt_openat) >= 0;
	/* Only trust path_lookupat to elide lookup FP fallbacks: filename_lookup
	 * alone can be partially LTO-inlined (e.g. stat/statx), leaving callers
	 * uncovered if path_lookupat did not arm. */
	lookup_ok = vfs_ok;
	inline_ok = (int)file_ok + (int)vfs_ok + (int)open_ok;
	SUSFS_LOGI("mount_mnt: lookup inline %d/3 (file=%d vfs=%d open=%d)\n",
		   inline_ok, (int)file_ok, (int)vfs_ok, (int)open_ok);

	/* When inline lookup and open faces are both armed, every path-shape
	 * syscall is already covered without double-walking in FP wrappers. */
	if (lookup_ok && open_ok)
		return 0;

	/* Fallback: only arm FP entries for the uncovered half.  execveat walks
	 * via do_open_execat -> path_openat, so it belongs to the open half. */
	if (susfs_fp_init())
		return inline_ok ? 0 : -ENOENT;
	for (i = 0; i < (int)ARRAY_SIZE(mm_hooks); i++) {
		bool is_open = (i == MM_OPENAT || i == MM_OPENAT2 ||
				i == MM_EXECVEAT);

		if (is_open ? open_ok : lookup_ok)
			continue;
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
