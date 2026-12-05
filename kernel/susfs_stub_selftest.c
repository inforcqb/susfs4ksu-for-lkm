// SPDX-License-Identifier: GPL-2.0
/*
 * susfs_stub_selftest.c - exercise the unified entry stub through a kernel structure.
 *
 * A module-local function cannot be an inline target: the loader thunk-ises every module
 * function entry (bti c; b __fentry__) and the entry address no longer points at a body
 * that can be patched (measured on the 5.15 device).  So the stub is reached the other
 * way - as a function pointer in a structure, which is how the TABLE backend hooks
 * seq_operations: /proc/susfs_stub_selftest is created with its show callback pointing at
 * susfs_stub_test, and the trampoline is set by hand to our own show function.
 *
 * Reading the node then runs: kernel -> ops.show = stub -> save/decide/restore -> trampoline
 * (our show).  The `deny` module parameter makes the decision refuse, which must turn the
 * read into -1 instead of reaching the body.
 *
 * Off by default (selftest=1).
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

static atomic_t test_decide_calls = ATOMIC_INIT(0);
static int selftest_enable;
static int selftest_deny;
module_param_named(selftest, selftest_enable, int, 0644);
module_param_named(deny, selftest_deny, int, 0644);

static struct proc_dir_entry *selftest_node;

/* the trampoline target: the real show callback */
static int selftest_orig_show(struct seq_file *m, void *v)
{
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

/* single_open takes the show callback as a function pointer: hand it the stub, with the
 * trampoline (the real show) set by hand - the same shape as a TABLE hook on seq_ops. */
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
	if (!selftest_enable)
		return;

	susfs_stub_test_tramp = (unsigned long)selftest_orig_show;
	selftest_node = proc_create("stub_selftest", 0444, NULL, &selftest_ops);
	if (!selftest_node) {
		pr_err("susfs_stub_selftest: proc_create failed\n");
		return;
	}
	pr_info("susfs_stub_selftest: /proc/susfs_stub_selftest ready (cat it; deny=%d)\n",
		selftest_deny);
}

void __exit susfs_stub_selftest_exit(void)
{
	if (selftest_node) {
		proc_remove(selftest_node);
		selftest_node = NULL;
	}
}
