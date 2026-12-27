// SPDX-License-Identifier: GPL-2.0-only
/*
 * susfs_selinux_hide.c - selinux_hide parser ret hook + SID table registration.
 *
 * At install time a full sidtab scan fills the hidden-SID table.  Then two
 * ret hooks run: security_context_to_sid_core() compares the returned SID
 * against that table (with selinux_hide_sync_register=1, a miss classifies
 * the SID synchronously before returning; with 0 it wakes the worker), and
 * security_sid_to_context() suppresses canonical strings for hidden SIDs.
 * The worker periodically reverse-looks-up new sidtab entries, matches the
 * type name (ignoring MLS categories/range), and appends matched SIDs.  The
 * legacy LSM setxattr/post_setxattr/setprocattr replacements are retired.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/version.h>
#include <linux/string.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/workqueue.h>
#include <linux/mutex.h>
#include <linux/jiffies.h>
#include <linux/slab.h>
#include <linux/capability.h>
#include <linux/rcupdate.h>
#include <linux/atomic.h>

#include "symbol_resolver.h"
#include "susfs_selinux_ctx.h"
#include "susfs_selinux_hide.h"
#include "susfs_selinux_query.h"
#include "ksu_allow_gate.h"
#include "susfs_hooks.h"
#include "susfs_log.h"


#define SUSFS_SELINUX_HIDE_MIN_UID 10000
#define SUSFS_PER_USER_RANGE 100000
#define SUSFS_SELINUX_SID_SCAN_INTERVAL_MS 1000
#define SUSFS_SELINUX_SID_INITIAL_GAP 128
#define SUSFS_SELINUX_SID_NEG_CACHE 64

/* Default: follow KernelSU's own switch; selinux_hide_force=1 makes the layer
 * effective even when that variable is not resolvable (older managers). */
static bool susfs_selinux_hide_force;
module_param_named(selinux_hide_force, susfs_selinux_hide_force, bool, 0644);

/* Default: on a hidden-SID table miss, classify the just-created SID
 * synchronously before returning so the first occurrence is refused.  Set to
 * 0 to keep the original notify-only asynchronous behavior. */
static bool susfs_selinux_hide_sync_register = true;
module_param_named(selinux_hide_sync_register,
		   susfs_selinux_hide_sync_register, bool, 0644);

static bool *pfn_ksu_selinux_hide_running;

/* The hot decision path: the parser ret hook only compares the returned SID
 * against the shared hidden-SID table; misses wake the registration worker,
 * which reverse-looks-up new SIDs in the background. */
static struct susfs_hook susfs_selinux_sid_hook = {
	.owner = "selinux_hide",
	.name = "security_context_to_sid_core",
	.target = SUSFS_HOOK_TARGET_SELINUX_CTX_TO_SID,
};
static struct susfs_hook susfs_selinux_sid2ctx_hook = {
	.owner = "selinux_hide",
	.name = "security_sid_to_context",
	.target = SUSFS_HOOK_TARGET_SELINUX_SID_TO_CTX,
};

static DEFINE_MUTEX(susfs_selinux_sid_scan_lock);
static struct work_struct susfs_selinux_sid_notify_work;
static struct delayed_work susfs_selinux_sid_periodic_work;
static bool susfs_selinux_sid_worker_ready;
static bool susfs_selinux_sid_worker_inited;
static u32 susfs_selinux_sid_last_scanned;
static u32 susfs_selinux_sid_neg_cache[SUSFS_SELINUX_SID_NEG_CACHE];
static atomic_t susfs_selinux_sid_neg_next = ATOMIC_INIT(0);
static void *susfs_selinux_last_sidtab;
static void *pfn_security_sid_to_context;
static void *pfn_sidtab_search_entry;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
static void *pfn_selinux_state;
#endif

static bool susfs_selinux_has_effective_cap(void)
{
	const struct cred *cred = current_cred();
	int cap;

	for (cap = 0; cap <= CAP_LAST_CAP; cap++)
		if (cap_raised(cred->cap_effective, cap))
			return true;
	return false;
}

static __nocfi noinline int
susfs_selinux_sid_to_context(u32 sid, char **ctx, u32 *len)
{
	if (!pfn_security_sid_to_context)
		return -ENOENT;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
	{
		int (*fn)(void *, u32, char **, u32 *) =
			(int (*)(void *, u32, char **, u32 *))pfn_security_sid_to_context;

		return fn(pfn_selinux_state, sid, ctx, len);
	}
#else
	{
		int (*fn)(u32, char **, u32 *) =
			(int (*)(u32, char **, u32 *))pfn_security_sid_to_context;

		return fn(sid, ctx, len);
	}
#endif
}

static __nocfi noinline bool
susfs_selinux_sidtab_has_sid(void *sidtab, u32 sid)
{
	void *(*fn)(void *, u32) = (void *(*)(void *, u32))pfn_sidtab_search_entry;
	void *entry;

	if (!fn || !sidtab)
		return false;
	/* sidtab_search_entry() falls back to the unlabeled initial SID for an
	 * unknown SID, so compare entry->sid (the first field) with the asked
	 * SID instead of just testing non-NULL. */
	entry = fn(sidtab, sid);
	return entry && READ_ONCE(*(u32 *)entry) == sid;
}

static bool susfs_selinux_sid_neg_cached(u32 sid)
{
	unsigned int i;

	if (!sid)
		return false;
	for (i = 0; i < ARRAY_SIZE(susfs_selinux_sid_neg_cache); i++)
		if (READ_ONCE(susfs_selinux_sid_neg_cache[i]) == sid)
			return true;
	return false;
}

static void susfs_selinux_sid_neg_cache_add(u32 sid)
{
	unsigned int idx;

	if (!sid)
		return;
	idx = (unsigned int)atomic_inc_return(&susfs_selinux_sid_neg_next) &
	      (ARRAY_SIZE(susfs_selinux_sid_neg_cache) - 1);
	WRITE_ONCE(susfs_selinux_sid_neg_cache[idx], sid);
}

static void susfs_selinux_sid_neg_cache_clear(void)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(susfs_selinux_sid_neg_cache); i++)
		WRITE_ONCE(susfs_selinux_sid_neg_cache[i], 0);
	atomic_set(&susfs_selinux_sid_neg_next, 0);
}

/* Classify one SID synchronously.  Returns 1 when it matched a hidden type
 * (and was added to the table), 0 when it is a normal context, and a
 * negative errno when the primitive is not ready or conversion failed.  This
 * runs in the parser ret hook, so it must not sleep: security_sid_to_context()
 * uses GFP_ATOMIC and RCU internally. */
static int susfs_selinux_sid_register_one(u32 sid)
{
	char *ctx = NULL;
	u32 len = 0;
	bool hidden;
	int rc;

	if (!sid || !pfn_security_sid_to_context)
		return -ENOENT;
	rc = susfs_selinux_sid_to_context(sid, &ctx, &len);
	if (rc)
		return rc;
	hidden = ctx && susfs_selinux_context_type_hidden(ctx, (u32)strlen(ctx));
	if (hidden) {
		if (!susfs_selinux_sid_is_hidden(sid)) {
			susfs_selinux_sid_add(sid);
			SUSFS_LOGI("selinux_hide: sid=%u registered (%s)\n",
				   sid, ctx);
		}
	}
	kfree(ctx);
	return hidden ? 1 : 0;
}

static void susfs_selinux_sid_scan_locked(void)
{
	unsigned int i;
	void *sidtab;
	u32 sid;

	if (!pfn_security_sid_to_context)
		return;
	sidtab = susfs_selinux_live_sidtab();
	if (!sidtab)
		return;
	if (sidtab != susfs_selinux_last_sidtab) {
		susfs_selinux_last_sidtab = sidtab;
		susfs_selinux_sid_last_scanned = 0;
		susfs_selinux_sid_neg_cache_clear();
	}

	/* Initial SIDs are not contiguous: ids with no initial_sid_to_string
	 * entry are unset, and sidtab_search_entry() then returns the
	 * unlabeled fallback.  Skip those holes while we are still in the
	 * initial range; after it, a missing SID means the tail is reached. */
	sid = susfs_selinux_sid_last_scanned + 1;
	for (i = 0; i < 4096; i++, sid++) {
		bool present;
		int rc;

		if (!sid)
			break;
		rcu_read_lock();
		present = susfs_selinux_sidtab_has_sid(sidtab, sid);
		rcu_read_unlock();
		if (!present) {
			if (sid <= SUSFS_SELINUX_SID_INITIAL_GAP)
				continue;
			break;
		}
		rc = susfs_selinux_sid_register_one(sid);
		if (rc < 0)
			break;
		susfs_selinux_sid_last_scanned = sid;
	}
}

static void susfs_selinux_sid_notify_work_fn(struct work_struct *work)
{
	mutex_lock(&susfs_selinux_sid_scan_lock);
	if (susfs_selinux_hide_armed())
		susfs_selinux_sid_scan_locked();
	mutex_unlock(&susfs_selinux_sid_scan_lock);
}

static void
susfs_selinux_sid_periodic_work_fn(struct work_struct *work)
{
	mutex_lock(&susfs_selinux_sid_scan_lock);
	if (susfs_selinux_hide_armed())
		susfs_selinux_sid_scan_locked();
	mutex_unlock(&susfs_selinux_sid_scan_lock);
	if (READ_ONCE(susfs_selinux_sid_worker_ready))
		schedule_delayed_work(&susfs_selinux_sid_periodic_work,
				      msecs_to_jiffies(SUSFS_SELINUX_SID_SCAN_INTERVAL_MS));
}

static void susfs_selinux_sid_notify(void)
{
	if (READ_ONCE(susfs_selinux_sid_worker_ready))
		schedule_work(&susfs_selinux_sid_notify_work);
}

long __visible __nocfi noinline
susfs_selinux_sid_decide(unsigned long *saved)
{
	long ret = (long)saved[20];
	void *sidp;
	u32 sid;
	unsigned long force;

	if (ret)
		return ret;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
	sidp = (void *)saved[3];
	force = saved[6];
#else
	sidp = (void *)saved[2];
	force = saved[5];
#endif
	if (!sidp || force || !susfs_selinux_hide_armed() ||
	    !susfs_selinux_app_id())
		return ret;
	sid = READ_ONCE(*(u32 *)sidp);
	if (susfs_selinux_sid_is_hidden(sid)) {
		if (susfs_selinux_has_effective_cap())
			return ret;
		return -EINVAL;
	}
	if (READ_ONCE(susfs_selinux_hide_sync_register)) {
		if (sid > READ_ONCE(susfs_selinux_sid_last_scanned) &&
		    !susfs_selinux_sid_neg_cached(sid)) {
			int rc = susfs_selinux_sid_register_one(sid);

			if (rc > 0) {
				if (susfs_selinux_has_effective_cap())
					return ret;
				return -EINVAL;
			}
			if (!rc)
				susfs_selinux_sid_neg_cache_add(sid);
			else
				susfs_selinux_sid_notify();
		}
		return ret;
	}
	susfs_selinux_sid_notify();
	return ret;
}

/* Reverse lookup (sid -> context): hide a canonical string for a hidden SID,
 * including a SID that was just created by the forward parser.  This covers
 * selinuxfs /context and procattr reads and lets the worker keep using the
 * unhooked security_sid_to_context_force() path. */
long __visible __nocfi noinline
susfs_selinux_sid2ctx_decide(unsigned long *saved)
{
	long ret = (long)saved[20];
	char **ctxp;
	u32 *lenp;
	u32 sid;
	char *ctx;
	bool known;
	bool added = false;

	if (ret || !susfs_selinux_hide_armed() ||
	    !susfs_selinux_app_id())
		return ret;
	if (susfs_selinux_has_effective_cap())
		return ret;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
	sid = (u32)saved[1];
	ctxp = (char **)saved[2];
	lenp = (u32 *)saved[3];
#else
	sid = (u32)saved[0];
	ctxp = (char **)saved[1];
	lenp = (u32 *)saved[2];
#endif
	known = susfs_selinux_sid_is_hidden(sid);
	if (!known) {
		if (!ctxp || !*ctxp ||
		    !susfs_selinux_context_type_hidden(*ctxp,
						       (u32)strlen(*ctxp)))
			return ret;
		susfs_selinux_sid_add(sid);
		known = true;
		added = true;
	}
	ctx = (ctxp && *ctxp) ? *ctxp : NULL;
	if (ctxp)
		*ctxp = NULL;
	if (lenp)
		*lenp = 0;
	kfree(ctx);
	if (added)
		SUSFS_LOGI("selinux_hide: sid=%u registered by reverse lookup\n",
			   sid);
	return -EINVAL;
}

static int susfs_selinux_sid_worker_init(void)
{
	pfn_security_sid_to_context = (void *)find_kernel_symbol_exact_any(
		"security_sid_to_context_force");
	pfn_sidtab_search_entry = (void *)find_kernel_symbol_exact_any(
		"sidtab_search_entry");
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
	pfn_selinux_state = (void *)find_kernel_symbol_exact_any(
		"selinux_state");
	if (pfn_security_sid_to_context && !pfn_selinux_state)
		pfn_security_sid_to_context = NULL;
#endif
	if (!pfn_security_sid_to_context || !pfn_sidtab_search_entry) {
		SUSFS_LOGI("selinux_hide: sid scan primitives unavailable; "
			   "sid scan worker off\n");
		return 0;
	}
	INIT_WORK(&susfs_selinux_sid_notify_work,
		  susfs_selinux_sid_notify_work_fn);
	INIT_DELAYED_WORK(&susfs_selinux_sid_periodic_work,
			  susfs_selinux_sid_periodic_work_fn);
	susfs_selinux_sid_worker_inited = true;

	mutex_lock(&susfs_selinux_sid_scan_lock);
	/* Full initial scan at install time, independent of the late-armed
	 * hide switch, so the table is ready for the reverse hook too. */
	susfs_selinux_sid_scan_locked();
	mutex_unlock(&susfs_selinux_sid_scan_lock);

	WRITE_ONCE(susfs_selinux_sid_worker_ready, true);
	schedule_delayed_work(&susfs_selinux_sid_periodic_work,
			      msecs_to_jiffies(SUSFS_SELINUX_SID_SCAN_INTERVAL_MS));
	return 0;
}

static void susfs_selinux_sid_worker_exit(void)
{
	WRITE_ONCE(susfs_selinux_sid_worker_ready, false);
	if (!susfs_selinux_sid_worker_inited)
		return;
	cancel_work_sync(&susfs_selinux_sid_notify_work);
	cancel_delayed_work_sync(&susfs_selinux_sid_periodic_work);
	susfs_selinux_sid_worker_inited = false;
}

bool susfs_selinux_ksu_hide_running(void)
{
	return pfn_ksu_selinux_hide_running &&
	       READ_ONCE(*pfn_ksu_selinux_hide_running);
}

static bool susfs_selinux_hide_enabled(void)
{
	if (susfs_selinux_hide_force)
		return true;
	return susfs_selinux_ksu_hide_running();
}

/* Exported to the query layer so both halves of selinux_hide answer to the
 * same switch and the same app/trusted-uid gate.  A caller is hidden when it
 * has an app uid (per-user 10000..99999) and KernelSU does not allow it; the
 * manager and su-granted apps pass through with the real context. */
bool susfs_selinux_hide_armed(void)
{
	return susfs_selinux_hide_enabled();
}

bool susfs_selinux_app_id(void)
{
	uid_t uid = current_uid().val;

	return uid % SUSFS_PER_USER_RANGE >= SUSFS_SELINUX_HIDE_MIN_UID &&
	       !susfs_ksu_allow_current();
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

	/* Registration worker first so the synchronous miss path has its
	 * reverse-lookup primitive resolved before the parser ret hook arms. */
	susfs_selinux_sid_worker_init();

	/* The SID table is the hot decision; the parser ret hook only compares
	 * the SID the default parser returned.  A miss either classifies the new
	 * SID synchronously (default) or wakes the background worker. */
	ret = susfs_hook_register(&susfs_selinux_sid_hook);
	if (ret) {
		SUSFS_LOGI("selinux_hide: sid parser hook failed %d\n", ret);
		susfs_selinux_sid_worker_exit();
		return ret;
	}
	ret = susfs_hook_register(&susfs_selinux_sid2ctx_hook);
	if (ret) {
		SUSFS_LOGI("selinux_hide: sid2ctx hook failed %d\n", ret);
		susfs_hook_unregister(&susfs_selinux_sid_hook);
		susfs_selinux_sid_worker_exit();
		return ret;
	}
	SUSFS_LOGI("selinux_hide: armed (parser sid table, trusted-uid gate, "
		   "force=%d, sync=%d, ksu flag=%s)\n",
		   (int)susfs_selinux_hide_force,
		   (int)susfs_selinux_hide_sync_register,
		   pfn_ksu_selinux_hide_running ? "found" : "missing");
	/* Prototype only: selinux_ctx_test=1 logs a forced context->sid parse. */
	susfs_selinux_ctx_probe();
	/* Query half: selinuxfs context/access/status. */
	susfs_selinux_query_init();
	return 0;
}

void susfs_selinux_hide_exit(void)
{
	susfs_selinux_sid_worker_exit();
	susfs_hook_unregister(&susfs_selinux_sid2ctx_hook);
	susfs_hook_unregister(&susfs_selinux_sid_hook);
	susfs_selinux_query_exit();
}
