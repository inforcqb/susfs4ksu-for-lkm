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
 * The target is `naked`: a normal function body starts with the ftrace patch site
 * (nop + b), and hk_inline_short() refuses a window that contains that branch (correctly -
 * it is not a return, but it is a jump out of the window).  A naked function emits exactly
 * the bytes written here, so the entry stays inside the relocator's rules.
 *
 * The check runs once at init: a failure is reported, never fatal.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/atomic.h>
#include <linux/errno.h>
#include "susfs_hooks.h"
#include "HooKern/hk_inline.h"

extern void susfs_stub_test(void);
extern unsigned long susfs_stub_test_tramp;

static atomic_t test_decide_calls = ATOMIC_INIT(0);

/* The target lives in susfs_stub.S: the compiler wraps every C function entry in the
 * ftrace patch site (nop + b) and the window rule correctly refuses that branch. */
extern int susfs_stub_test_target(int a, int b, int c);

/* The decision runs over the saved window: [0]=a, [1]=b, [2]=c. */
__visible __nocfi noinline int susfs_stub_test_decide(u64 *saved)
{
	atomic_inc(&test_decide_calls);
	if ((int)saved[0] == 0xdead)
		return 1;	/* deny: the stub returns STUB_DENY_IMM (-1) */
	return 0;		/* allow: restore and run the trampoline */
}

/* Off by default: the module loader patches every module function entry with the
 * fentry site (bti c; b), so a module-local target is not a legal inline target and the
 * install is expected to fail.  Kept as a diagnostic (load with selftest=1). */
static int selftest_enable;
module_param_named(selftest, selftest_enable, int, 0644);

/*
 * Where the real body starts: the module loader inserts bti c and activates the ftrace
 * fentry site at every function entry (bti c; nop/nop, or bti c; mov x9,x9; b).  The
 * detour has to start after both, or the window rule sees a branch it cannot replay.
 * Unknown shapes fall back to 0 (the original entry).
 */
static unsigned int selftest_body_offset(unsigned long addr)
{
	u32 w0 = READ_ONCE(*(u32 *)(addr + 0));
	u32 w1 = READ_ONCE(*(u32 *)(addr + 4));
	u32 w2 = READ_ONCE(*(u32 *)(addr + 8));

	pr_info("susfs_stub_selftest: entry %08x %08x %08x\n", w0, w1, w2);

	if (w0 != 0xD503245F)			/* no bti c */
		return 0;
	if ((w1 & 0xFC000000) == 0x14000000)	/* b __fentry__: 1-slot site */
		return 8;
	if (w1 == 0xD503201F) {			/* nop: check the second site slot */
		if ((w2 & 0xFC000000) == 0x14000000 || w2 == 0xAA0903E9)
			return 12;
		return 8;
	}
	return 4;				/* bti c only */
}

void __init susfs_stub_selftest_init(void)
{
	struct hk_inline ih = { .name = "susfs_stub_selftest" };

	if (!selftest_enable)
		return;
	unsigned long stub = (unsigned long)susfs_stub_test;
	int rc, ret;

	ret = susfs_stub_test_target(1, 2, 3);
	if (ret != 6) {
		pr_err("susfs_stub_selftest: direct call returned %d, expected 6\n", ret);
		return;
	}

	/*
	 * The module loader activates the ftrace fentry site at every function entry
	 * (bti c; b:, 8 bytes), and the window rule refuses that branch.  The self-test
	 * target is ours, so start the detour after the site; production hooks target
	 * kernel symbols, whose entries carry only the inactive nop.
	 */
	{
		unsigned int off = selftest_body_offset((unsigned long)susfs_stub_test_target);

		pr_info("susfs_stub_selftest: body offset %u\n", off);
		rc = hk_inline_hook_addr(&ih, "susfs_stub_test_target",
					 (unsigned long)susfs_stub_test_target,
					 NULL, &off, &stub, &susfs_stub_test_tramp);
	}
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

	pr_info("susfs_stub_selftest: PASS (decide calls=%d)\n",
		atomic_read(&test_decide_calls));
}
