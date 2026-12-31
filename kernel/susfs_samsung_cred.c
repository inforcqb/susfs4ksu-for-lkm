// SPDX-License-Identifier: GPL-2.0
/*
 * susfs_samsung_cred.c - credential references through Samsung's KDP helpers.
 *
 * A Samsung kernel keeps a cred's usecount and non_rcu flag in memory protected at EL2, so
 * the plain inline get_cred()/put_cred() write to a protected page - the fault behind the
 * original S25U panic.
 * Samsung's <linux/cred.h> answers those two fields with the kdp_* helpers, which are in kallsyms,
 * so resolving them by name through symbol_resolver.h is enough and nothing has to be exported.
 *
 * sus_path is the only place here that takes or drops its own reference; everywhere else the inline
 * pair is right, and a kernel without the helpers falls back to it, i.e. upstream's behaviour.
 * All-or-nothing: a get through KDP with a put inline would leave the counter somewhere neither
 * implementation agrees on.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/cred.h>
#include <linux/version.h>

#include "symbol_resolver.h"
#include "susfs_log.h"
#include "susfs_samsung_cred.h"

typedef void (*kdp_usecount_inc_t)(struct cred *cred);
typedef void (*kdp_set_cred_non_rcu_t)(struct cred *cred, int val);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
typedef unsigned int (*kdp_usecount_sub_and_test_t)(int nr, struct cred *cred);
#else
typedef unsigned int (*kdp_usecount_dec_and_test_t)(struct cred *cred);
#endif
typedef int (*kernel_text_address_t)(unsigned long addr);

static kdp_usecount_inc_t kdp_usecount_inc_fn;
static kdp_set_cred_non_rcu_t kdp_set_cred_non_rcu_fn;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
static kdp_usecount_sub_and_test_t kdp_usecount_dec_fn;
#else
static kdp_usecount_dec_and_test_t kdp_usecount_dec_fn;
#endif
static kernel_text_address_t kernel_text_address_fn;

static bool samsung_cred_ready;

/* noinline __nocfi, like every other call through a runtime-resolved kernel symbol: a data symbol
 * would be called as code, and __nocfi keeps kCFI from catching that. */
static __nocfi noinline bool susfs_kernel_text_address(unsigned long addr)
{
	return kernel_text_address_fn(addr) != 0;
}

void susfs_samsung_cred_init(void)
{
	if (READ_ONCE(samsung_cred_ready))
		return;

	kdp_usecount_inc_fn = (kdp_usecount_inc_t)find_kernel_symbol_exact("kdp_usecount_inc");
	kdp_set_cred_non_rcu_fn =
		(kdp_set_cred_non_rcu_t)find_kernel_symbol_exact("kdp_set_cred_non_rcu");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	kdp_usecount_dec_fn = (kdp_usecount_sub_and_test_t)find_kernel_symbol_exact(
		"kdp_usecount_sub_and_test");
#else
	kdp_usecount_dec_fn = (kdp_usecount_dec_and_test_t)find_kernel_symbol_exact(
		"kdp_usecount_dec_and_test");
#endif
	/* Resolved rather than linked: the check is optional, so it stays off every variant's import
	 * list.  Without it the KDP path cannot be told apart from a data symbol, and the standard
	 * path is the safe fallback. */
	kernel_text_address_fn =
		(kernel_text_address_t)find_kernel_symbol_exact("kernel_text_address");

	/* A data symbol would be called as code, and __nocfi keeps kCFI from catching that. */
	if (kernel_text_address_fn) {
		if (kdp_usecount_inc_fn &&
		    !susfs_kernel_text_address((unsigned long)kdp_usecount_inc_fn))
			kdp_usecount_inc_fn = NULL;
		if (kdp_set_cred_non_rcu_fn &&
		    !susfs_kernel_text_address((unsigned long)kdp_set_cred_non_rcu_fn))
			kdp_set_cred_non_rcu_fn = NULL;
		if (kdp_usecount_dec_fn &&
		    !susfs_kernel_text_address((unsigned long)kdp_usecount_dec_fn))
			kdp_usecount_dec_fn = NULL;
	} else {
		kdp_usecount_inc_fn = NULL;
		kdp_set_cred_non_rcu_fn = NULL;
		kdp_usecount_dec_fn = NULL;
	}

	if (!kdp_usecount_inc_fn || !kdp_set_cred_non_rcu_fn || !kdp_usecount_dec_fn) {
		/* Not a degradation worth warning about: this is what upstream does. */
		SUSFS_LOGI("samsung_cred: Samsung KDP credential helpers absent (%px/%px/%px) - using the standard credential path\n",
			   (void *)kdp_usecount_inc_fn, (void *)kdp_set_cred_non_rcu_fn,
			   (void *)kdp_usecount_dec_fn);
		return;
	}

	/* WRITE_ONCE pairs with the READ_ONCE in get/put_cred below: this flag publishes the three
	 * addresses resolved above.
	 */
	WRITE_ONCE(samsung_cred_ready, true);
	SUSFS_LOGI("samsung_cred: Samsung KDP credential helpers resolved (inc=%px non_rcu=%px dec=%px)\n",
		   (void *)kdp_usecount_inc_fn, (void *)kdp_set_cred_non_rcu_fn,
		   (void *)kdp_usecount_dec_fn);
}

/*
 * __nocfi, and noinline so LTO cannot fold the wrapper into an instrumented caller: a CFI-checked
 * indirect call to a helper compiled without a type id is a panic, not a failed call.
 */
static __nocfi noinline void susfs_kdp_usecount_inc(struct cred *cred)
{
	kdp_usecount_inc_fn(cred);
}

static __nocfi noinline void susfs_kdp_set_cred_non_rcu(struct cred *cred, int val)
{
	kdp_set_cred_non_rcu_fn(cred, val);
}

static __nocfi noinline bool susfs_kdp_usecount_dec_and_test(struct cred *cred)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	return kdp_usecount_dec_fn(1, cred) != 0;
#else
	return kdp_usecount_dec_fn(cred) != 0;
#endif
}

const struct cred *susfs_samsung_get_cred(const struct cred *cred)
{
	struct cred *c = (struct cred *)cred;

	if (!c || !READ_ONCE(samsung_cred_ready))
		return get_cred(cred);

	/* get_cred() is get_new_cred() plus non_rcu = 0, and both fields are the protected ones. */
	susfs_kdp_set_cred_non_rcu(c, 0);
	susfs_kdp_usecount_inc(c);
	return c;
}

void susfs_samsung_put_cred(const struct cred *cred)
{
	struct cred *c = (struct cred *)cred;

	if (!c)
		return;

	if (!READ_ONCE(samsung_cred_ready)) {
		put_cred(cred);
		return;
	}

	/* __put_cred() only at zero, as put_cred() does - freeing is the half KDP does not replace. */
	if (susfs_kdp_usecount_dec_and_test(c))
		__put_cred(c);
}
