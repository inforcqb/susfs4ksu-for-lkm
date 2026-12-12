// SPDX-License-Identifier: GPL-2.0
/*
 * susfs_stub_selftest.c - exercise the unified entry stub through a kernel structure.
 *
 * A module function's symbol address is not its body: the loader gives every function a
 * KCFI entry stub (bti c; b <body>), so (unsigned long)func points at the stub.  The
 * self-test resolves the body from that b, installs susfs_stub_test on it, and drives the
 * stub from a proc_ops show callback:
 *
 *   read /proc/stub_selftest -> single_open's show = stub
 *     -> save/decide -> allow -> trampoline (hk-generated replay of the body entry)
 *     -> selftest_orig_show body -> "body reached"
 *
 * The `deny` parameter makes the decision refuse and the read returns -1.
 *
 * Off by default (selftest=1); exit removes the node and disables the hook.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/atomic.h>
#include <linux/errno.h>
#include "susfs_hooks.h"
#include "HooKern/hk_inline.h"

extern int susfs_stub_test(struct seq_file *m, void *v);
extern unsigned long susfs_stub_test_tramp;
extern void susfs_stub_test_ret(void);
extern unsigned long susfs_stub_test_ret_tramp;
extern int susfs_stub_test_ret_target(int a, int b);

static atomic_t test_decide_calls = ATOMIC_INIT(0);
static int selftest_enable;
static int selftest_deny;
module_param_named(selftest, selftest_enable, int, 0644);
module_param_named(deny, selftest_deny, int, 0644);

static struct proc_dir_entry *selftest_node;
static struct hk_inline selftest_hook = { .name = "susfs_stub_selftest" };
static struct hk_inline selftest_ret_hook = { .name = "susfs_stub_selftest_ret" };
static int selftest_ret_installed;

/* The trampoline target: the real show callback.  hk replays this function's body entry,
 * so the stub's allow path lands in the body below. */
static int selftest_orig_show(struct seq_file *m, void *v)
{
	pr_info("susfs_stub_selftest: body entered\n");
	seq_puts(m, "susfs_stub_selftest: body reached\n");
	return 0;
}

/* The decision runs over the saved window: [0]=seq_file*, [1]=v. */
__visible __nocfi noinline int susfs_stub_test_decide(u64 *saved)
{
	atomic_inc(&test_decide_calls);
	pr_info("susfs_stub_selftest: decide entered (deny=%d)\n", selftest_deny);
	if (selftest_deny)
		return 1;	/* deny: the stub returns STUB_DENY_IMM (-1) */
	return 0;		/* allow: restore and run the trampoline */
}

/* The RET stub's decision: saved[20] is the original return value (a + b).  The
 * +1000 makes "the decide's value reached the caller" observable; a stub that
 * reloads saved[20] returns a + b instead and the test fails below. */
__visible __nocfi noinline long susfs_stub_test_ret_decide(u64 *saved)
{
	return (long)saved[20] + 1000;
}

/* Resolve the body from the KCFI entry stub: at +4 there is b <body>. */
static unsigned long selftest_body_addr(unsigned long addr)
{
	u32 w = READ_ONCE(*(u32 *)(addr + 4));

	if ((w & 0xFC000000) != 0x14000000)
		return addr;	/* not a stub, use the address as is */
	return (unsigned long)(addr + 4 + (long)((s32)(w << 6) >> 6) * 4);
}

static int selftest_open(struct inode *inode, struct file *file)
{
	int rc;

	pr_info("susfs_stub_selftest: open entered\n");
	rc = single_open(file, susfs_stub_test, NULL);
	pr_info("susfs_stub_selftest: single_open -> %d\n", rc);
	return rc;
}

static const struct proc_ops selftest_ops = {
	.proc_open = selftest_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

void __init susfs_stub_selftest_init(void)
{
	unsigned long stub = (unsigned long)susfs_stub_test;
	unsigned long body;
	int rc;

	if (!selftest_enable)
		return;

	body = selftest_body_addr((unsigned long)selftest_orig_show);
	pr_info("susfs_stub_selftest: thunk %px -> body %px\n",
		(void *)selftest_orig_show, (void *)body);

	rc = hk_inline_hook_addr(&selftest_hook, "selftest_orig_show", body,
				 NULL, NULL, &stub, &susfs_stub_test_tramp);
	if (rc) {
		pr_err("susfs_stub_selftest: hook failed %d\n", rc);
		return;
	}

	/* RET contract: hook the assembly target through the template RET stub and
	 * check that the decision's value (a + b + 1000), not the raw body return,
	 * comes back.  The target has its own window, so it does not collide with
	 * the ENTRY hook above. */
	{
		unsigned long rstub = (unsigned long)susfs_stub_test_ret;
		unsigned long rbody =
			selftest_body_addr((unsigned long)susfs_stub_test_ret_target);

		rc = hk_inline_hook_addr(&selftest_ret_hook, "selftest_ret_target",
					 rbody, NULL, NULL, &rstub,
					 &susfs_stub_test_ret_tramp);
		if (rc)
			pr_err("susfs_stub_selftest: ret hook failed %d\n", rc);
		else
			selftest_ret_installed = 1;
	}

	selftest_node = proc_create("stub_selftest", 0444, NULL, &selftest_ops);
	if (!selftest_node) {
		pr_err("susfs_stub_selftest: proc_create failed\n");
		return;
	}
	if (selftest_ret_installed) {
		int got = susfs_stub_test_ret_target(1, 2);

		pr_info("susfs_stub_selftest: ret stub got %d (expect 1003) %s\n",
			got, got == 1003 ? "ok" : "FAIL");
	}
	pr_info("susfs_stub_selftest: /proc/stub_selftest ready (deny=%d)\n", selftest_deny);
}

void __exit susfs_stub_selftest_exit(void)
{
	if (selftest_node) {
		proc_remove(selftest_node);
		selftest_node = NULL;
	}
	hk_inline_disable(&selftest_hook);
	hk_inline_free(&selftest_hook);
	if (selftest_ret_installed) {
		hk_inline_disable(&selftest_ret_hook);
		hk_inline_free(&selftest_ret_hook);
		selftest_ret_installed = 0;
	}
}
