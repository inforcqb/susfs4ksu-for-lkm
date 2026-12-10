// SPDX-License-Identifier: GPL-2.0-only
/*
 * susfs_selinux_hide.c - selinux_hide entry layer, LSM replacement form.
 *
 * SUSFS 2.4.0 hides an app's su context at three SELinux entry points:
 *   selinux_inode_setxattr / selinux_inode_post_setxattr / selinux_setprocattr
 * by running a copy of the function with susfs_security_context_to_sid(_force).
 * A loadable module cannot replace the context parser inside security/selinux/ss,
 * so this layer replaces the three SELinux hook slots instead (ksu_lsm_hook) and:
 *   - app uid + hide enabled + value is a su context -> run the same
 *     SETCURRENT / bounded / DYNTRANSITION / PTRACE checks the upstream
 *     setprocattr form runs, then commit the sid only if they pass;
 *   - everything else -> call the saved original, so SELinux still decides.
 *     The su domain is trusted because the policy guards the transition, so
 *     this layer must never turn "an app tried" into "an app succeeded".
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/version.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/xattr.h>

#include "lsm_hook.h"
#include "symbol_resolver.h"
#include "susfs_selinux_ctx.h"
#include "susfs_selinux_hide.h"
#include "susfs_selinux_query.h"
#include "susfs_log.h"


#define SUSFS_SELINUX_HIDE_MIN_UID 10000
#define SUSFS_PER_USER_RANGE 100000

/* Default: follow KernelSU's own switch; selinux_hide_force=1 makes the layer
 * effective even when that variable is not resolvable (older managers). */
static bool susfs_selinux_hide_force;
module_param_named(selinux_hide_force, susfs_selinux_hide_force, bool, 0644);

static bool *pfn_ksu_selinux_hide_running;
static bool susfs_selinux_hide_setprocattr_ok;

static bool susfs_selinux_hide_enabled(void)
{
	if (susfs_selinux_hide_force)
		return true;
	return pfn_ksu_selinux_hide_running && *pfn_ksu_selinux_hide_running;
}

/* Exported to the query layer so both halves of selinux_hide answer to the
 * same switch and the same app id test. */
bool susfs_selinux_hide_armed(void)
{
	return susfs_selinux_hide_enabled();
}

bool susfs_selinux_app_id(void)
{
	return current_uid().val % SUSFS_PER_USER_RANGE >=
	       SUSFS_SELINUX_HIDE_MIN_UID;
}

/* The context names are fixed strings (u:r:su:, u:r:ksu:, u:r:magisk:,
 * u:r:zygisk:), so a bounded substring search is enough - no sid lookup. */
static bool susfs_selinux_is_su_context(const void *value, size_t size)
{
	static const char *const needles[] = {
		"u:r:su:", "u:r:ksu:", "u:r:magisk:", "u:r:zygisk:", "u:r:ksud:",
	};
	char buf[256];
	size_t n = size;
	size_t i;

	if (!value || !n)
		return false;
	if (n > sizeof(buf) - 1)
		n = sizeof(buf) - 1;
	memcpy(buf, value, n);
	buf[n] = 0;
	for (i = 0; i < ARRAY_SIZE(needles); i++)
		if (strstr(buf, needles[i]))
			return true;
	return false;
}

static bool susfs_selinux_should_spoof(const char *name, const void *value,
				       size_t size)
{
	uid_t uid = current_uid().val;

	/* The app id, not the raw uid: a secondary user's system uid (e.g.
	 * 1001000) is not an app caller, and the old raw comparison said it
	 * was. */
	if (uid % SUSFS_PER_USER_RANGE < SUSFS_SELINUX_HIDE_MIN_UID)
		return false;
	if (!susfs_selinux_hide_enabled())
		return false;
	if (!value || !size)
		return false;
	if (!name ||
	    (strcmp(name, XATTR_NAME_SELINUX) && strcmp(name, "current")))
		return false;
	if (!susfs_selinux_is_su_context(value, size))
		return false;
	/* The upstream form applies the checks to every app uid; the SELinux
	 * checks in the setter decide, so there is no extra trust gate here. */
	return true;
}

#ifndef SUS_XATTR_MNT_ID_DECL
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
#define SUS_XATTR_MNT_ID_DECL	struct mnt_idmap *idmap,
#define SUS_XATTR_MNT_ID_TYPE	struct mnt_idmap *,
#define SUS_XATTR_MNT_ID_ARG	idmap,
#define SUS_XATTR_MNT_ID_PTR	idmap
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
#define SUS_XATTR_MNT_ID_DECL	struct user_namespace *mnt_userns,
#define SUS_XATTR_MNT_ID_TYPE	struct user_namespace *,
#define SUS_XATTR_MNT_ID_ARG	mnt_userns,
#define SUS_XATTR_MNT_ID_PTR	mnt_userns
#else	/* before idmapped mounts (v5.12) the hook never received an id mapping */
#define SUS_XATTR_MNT_ID_DECL
#define SUS_XATTR_MNT_ID_TYPE
#define SUS_XATTR_MNT_ID_ARG
#define SUS_XATTR_MNT_ID_PTR	NULL
#endif
#endif

typedef int (*susfs_lsm_inode_setxattr_fn)(SUS_XATTR_MNT_ID_DECL
					   struct dentry *dentry,
					   const char *name,
					   const void *value, size_t size,
					   int flags);
typedef void (*susfs_lsm_inode_post_setxattr_fn)(struct dentry *dentry,
						 const char *name,
						 const void *value, size_t size,
						 int flags);
typedef int (*susfs_lsm_setprocattr_fn)(const char *name, void *value,
					size_t size);

/* The KSU_LSM_HOOK_INIT macros below name the replacements, so declare them
 * first. */
static noinline int __nocfi
susfs_selinux_hide_inode_setxattr(SUS_XATTR_MNT_ID_DECL
				  struct dentry *dentry,
				  const char *name,
				  const void *value,
				  size_t size, int flags);
static noinline void __nocfi
susfs_selinux_hide_inode_post_setxattr(struct dentry *dentry,
				       const char *name,
				       const void *value,
				       size_t size,
				       int flags);
static noinline int __nocfi
susfs_selinux_hide_setprocattr(const char *name, void *value,
			       size_t size);

static_assert(__builtin_types_compatible_p(LSM_HOOK_FN_TYPE(inode_setxattr),
					   typeof(&susfs_selinux_hide_inode_setxattr)),
	      "inode_setxattr hook signature mismatch");
static_assert(__builtin_types_compatible_p(LSM_HOOK_FN_TYPE(inode_post_setxattr),
					   typeof(&susfs_selinux_hide_inode_post_setxattr)),
	      "inode_post_setxattr hook signature mismatch");
static_assert(__builtin_types_compatible_p(LSM_HOOK_FN_TYPE(setprocattr),
					   typeof(&susfs_selinux_hide_setprocattr)),
	      "setprocattr hook signature mismatch");

static struct ksu_lsm_hook sh_setxattr =
	KSU_LSM_HOOK_INIT(inode_setxattr, "selinux_inode_setxattr",
			  susfs_selinux_hide_inode_setxattr, 0);
static struct ksu_lsm_hook sh_post_setxattr =
	KSU_LSM_HOOK_INIT(inode_post_setxattr, "selinux_inode_post_setxattr",
			  susfs_selinux_hide_inode_post_setxattr, 0);
/* setprocattr: no target_name on purpose.  The registered selinux_setprocattr
 * address can differ from its kallsyms symbol (LTO copy), and the slot is the
 * first entry of this head, so ksu_lsm_hook() takes it directly and stores the
 * displaced function as original. */
static struct ksu_lsm_hook sh_setprocattr = {
	.head_name = "setprocattr",
	.replacement = (void *)susfs_selinux_hide_setprocattr,
};

static noinline int __nocfi
susfs_selinux_hide_inode_setxattr(SUS_XATTR_MNT_ID_DECL
				  struct dentry *dentry,
				  const char *name, const void *value,
				  size_t size, int flags)
{
	susfs_lsm_inode_setxattr_fn orig =
		(susfs_lsm_inode_setxattr_fn)sh_setxattr.original;

	/* The upstream 2.4.0 form runs the relabel/validate/associate checks
	 * with the force-parse; only an app uid + su context takes that path. */
	if (susfs_selinux_should_spoof(name, value, size))
		return susfs_selinux_ctx_check_inode_setxattr(
			SUS_XATTR_MNT_ID_PTR, dentry, name, value, size, flags);
	return orig ? orig(SUS_XATTR_MNT_ID_ARG dentry, name, value, size, flags) : 0;
}

static noinline void __nocfi
susfs_selinux_hide_inode_post_setxattr(struct dentry *dentry, const char *name,
				       const void *value, size_t size, int flags)
{
	susfs_lsm_inode_post_setxattr_fn orig =
		(susfs_lsm_inode_post_setxattr_fn)sh_post_setxattr.original;

	/* The upstream 2.4.0 post force-parses and updates the inode's sid for
	 * the same callers the setxattr check admitted. */
	if (susfs_selinux_should_spoof(name, value, size)) {
		susfs_selinux_ctx_post_inode_setxattr(dentry, value, size);
		return;
	}
	if (orig)
		orig(dentry, name, value, size, flags);
}

static noinline int __nocfi
susfs_selinux_hide_setprocattr(const char *name, void *value, size_t size)
{
	susfs_lsm_setprocattr_fn orig =
		(susfs_lsm_setprocattr_fn)sh_setprocattr.original;

	if (name && !strcmp(name, "current") &&
	    susfs_selinux_should_spoof("current", value, size)) {
		/* force parse + tsec->sid = sid + commit_creds (the built-in
		 * helper's tsec update), then report the byte count. */
		int rc = susfs_selinux_ctx_set_current_sid(value, size);

		if (rc)
			return rc;
		return (int)size;
	}
	return orig ? orig(name, value, size) : -EINVAL;
}

int susfs_selinux_hide_init(void)
{
	int ret;

	/* _any: ksu_selinux_hide_running lives in the kernelsu module, and the
	 * plain lookup deliberately ignores module symbols.  Reading it lets the
	 * layer follow KernelSU's own switch instead of requiring the force
	 * parameter. */
	pfn_ksu_selinux_hide_running = (bool *)find_kernel_symbol_exact_any(
		"ksu_selinux_hide_running");
	if (!pfn_ksu_selinux_hide_running)
		SUSFS_LOGI("selinux_hide: ksu_selinux_hide_running not found; "
			   "enable with selinux_hide_force=1\n");

	ret = ksu_lsm_hook(&sh_setxattr);
	if (ret) {
		SUSFS_LOGI("selinux_hide: setxattr hook failed %d\n", ret);
		return ret;
	}
	ret = ksu_lsm_hook(&sh_post_setxattr);
	if (ret) {
		SUSFS_LOGI("selinux_hide: post_setxattr hook failed %d\n", ret);
		ksu_lsm_unhook(&sh_setxattr);
		return ret;
	}
	ret = ksu_lsm_hook(&sh_setprocattr);
	if (ret) {
		/* Keep the two setxattr slots armed; attr/current writes stay with
		 * KernelSU's own selinux_hide. */
		SUSFS_LOGI("selinux_hide: setprocattr hook unavailable %d; "
			   "setxattr slots stay armed\n", ret);
		susfs_selinux_hide_setprocattr_ok = false;
	} else {
		susfs_selinux_hide_setprocattr_ok = true;
		/* The first entry of this head is usually KernelSU's my_setprocattr;
		 * we take the slot anyway and call that function on the pass-through,
		 * so KernelSU's logic stays in place.  Say which symbol was displaced
		 * so the log makes the layering visible. */
		SUSFS_LOGI("selinux_hide: setprocattr slot taken; displaced %pSb "
			   "(pass-through calls it)\n", sh_setprocattr.original);
	}
	SUSFS_LOGI("selinux_hide: armed (app id >= %d, "
		   "checks=SETCURRENT/bounded/DYNTRANSITION/PTRACE, "
		   "force=%d, ksu flag=%s, setprocattr=%s)\n",
		   SUSFS_SELINUX_HIDE_MIN_UID, (int)susfs_selinux_hide_force,
		   pfn_ksu_selinux_hide_running ? "found" : "missing",
		   susfs_selinux_hide_setprocattr_ok ? "on" : "off");
	/* Prototype only: selinux_ctx_test=1 logs a forced context->sid parse. */
	susfs_selinux_ctx_probe();
	/* Query half: selinuxfs context/access/status.  It arms on its own
	 * after the gate above is settled, and a failure there must not undo
	 * the three slots. */
	susfs_selinux_query_init();
	return 0;
}

void susfs_selinux_hide_exit(void)
{
	susfs_selinux_query_exit();
	if (susfs_selinux_hide_setprocattr_ok)
		ksu_lsm_unhook(&sh_setprocattr);
	ksu_lsm_unhook(&sh_post_setxattr);
	ksu_lsm_unhook(&sh_setxattr);
}
