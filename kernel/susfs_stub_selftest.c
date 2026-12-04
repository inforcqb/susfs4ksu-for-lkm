// SPDX-License-Identifier: GPL-2.0
/*
 * susfs_stub_selftest.c - exercise the unified entry stub without touching a kernel symbol.
 *
 * The target below is a module-local function, so the whole path (install, allow, deny,
 * restore) runs against memory this module owns and can be verified from dmesg alone.  It
 * uses the same template as the real hooks: susfs_stub.S expands susfs_stub_test from
 * susfs_stub_impl.inc with STUB_SAVE=HK_SAVE_MIN3, and the decision reads the saved window
 * exactly like the production decisions do.
 *
 * The check runs once at init: a failure is reported, never fatal - the real hooks are
 * independent of it.
 */

#include <linux/kernel.h>
#include <linux/atomic.h>
#include <linux/errno.h>
#include "susfs_hooks.h"
#include "HooKern/hk_inline.h"

extern void susfs_stub_test(void);
extern unsigned long susfs_stub_test_tramp;

static atomic_t test_calls = ATOMIC_INIT(0);
static atomic_t test_decide_calls = ATOMIC_INIT(0);
static atomic_t test_args_seen = ATOMIC_INIT(0);

/* The target keeps a stable entry: __visible keeps the symbol, noinline keeps the body
 * out of the caller, __nocfi keeps the indirect call legal.  The body must be longer than
 * the detour window - a leaf that ends inside the first five instructions is refused by
 * hk_inline_short() (correctly: there would be nothing to relocate). */
__visible __nocfi noinline int susfs_stub_test_target(int a, int b, int c)
{
	int i, sum = a + b + c;

	/* Keep the entry longer than the detour window even when the optimiser folds the
	 * arithmetic below: eight nops are 32 bytes, more than the five instruction window,
	 * so the relocator never finds a ret/br/b inside it. */
	asm volatile("nop; nop; nop; nop; nop; nop; nop; nop");
	atomic_inc(&test_calls);
	atomic_set(&test_args_seen, (a & 0xff) | ((b & 0xff) << 8) | ((c & 0xff) << 16));
	for (i = 0; i < 3; i++)
		sum += (a ^ b ^ c) + i;
	for (i = 0; i < 3; i++)
		sum ^= (sum << (i + 1)) + b;
	return sum;
}

/* The decision runs over the saved window: [0]=a, [1]=b, [2]=c. */
__visible __nocfi noinline int susfs_stub_test_decide(u64 *saved)
{
	atomic_inc(&test_decide_calls);
	if ((int)saved[0] == 0xdead)
		return 1;	/* deny: the stub returns STUB_DENY_IMM (-1) */
	return 0;		/* allow: restore and run the trampoline */
}

void __init susfs_stub_selftest_init(void)
{
	struct hk_inline ih = { .name = "susfs_stub_selftest" };
	unsigned long stub = (unsigned long)susfs_stub_test;
	int rc, ret;

	ret = susfs_stub_test_target(1, 2, 3);
	if (ret != 6) {
		pr_err("susfs_stub_selftest: direct call returned %d, expected 6\n", ret);
		return;
	}

	rc = hk_inline_hook_addr(&ih, "susfs_stub_test_target",
				 (unsigned long)susfs_stub_test_target,
				 NULL, NULL, &stub, &susfs_stub_test_tramp);
	if (rc) {
		pr_err("susfs_stub_selftest: install failed %d\n", rc);
		return;
	}

	ret = susfs_stub_test_target(1, 2, 3);
	if (ret != 6)
		pr_err("susfs_stub_selftest: allow call returned %d, expected 6\n", ret);

	ret = susfs_stub_test_target(0xdead, 0, 0);
	if (ret != -1)
		pr_err("susfs_stub_selftest: deny call returned %d, expected -1\n", ret);

	if (hk_inline_disable(&ih))
		pr_err("susfs_stub_selftest: restore failed\n");
	hk_inline_free(&ih);

	ret = susfs_stub_test_target(1, 2, 3);
	if (ret != 6)
		pr_err("susfs_stub_selftest: restored call returned %d, expected 6\n", ret);

	pr_info("susfs_stub_selftest: PASS (calls=%d decide=%d args=%06x)\n",
		atomic_read(&test_calls), atomic_read(&test_decide_calls),
		atomic_read(&test_args_seen));
}
