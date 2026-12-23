// SPDX-License-Identifier: GPL-2.0
/*
 * susfs_stub_selftest.c - exercise the unified entry stub through a kernel structure.
 *
 * A module function's symbol address is not always its body: the loader gives it a
 * CFI entry slot (either "b <body>" or "bti c; b <body>"), so (unsigned long)func can
 * point at that slot.  The self-test resolves the body from the b, installs
 * susfs_stub_test on it, and drives the stub from a proc_ops show callback:
 *
 *   read /proc/stub_selftest -> single_open's show = selftest_show -> susfs_stub_test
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
#include "sus_path.h"
#include "HooKern/hk_inline.h"

extern int susfs_stub_test(struct seq_file *m, void *v);
extern unsigned long susfs_stub_test_tramp;
extern int susfs_stub_test_ret(void);
extern unsigned long susfs_stub_test_ret_tramp;
extern int susfs_stub_test_ret_body(void);

static atomic_t test_decide_calls = ATOMIC_INIT(0);
static int selftest_enable;
static int selftest_deny;
module_param_named(selftest, selftest_enable, int, 0644);
module_param_named(deny, selftest_deny, int, 0644);

static struct proc_dir_entry *selftest_node;
static struct hk_inline selftest_hook = { .name = "susfs_stub_selftest" };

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

/* The asm stub has no KCFI hash; a direct call from a __nocfi wrapper keeps the
 * call site free of a CFI check (and a plain bl needs no BTI landing pad). */
static __nocfi noinline int selftest_call_ret_stub(void)
{
	return susfs_stub_test_ret();
}

/* Resolve the body behind a CFI entry slot.  A slot is either "b <body>" (some
 * newer builds) or "bti c; b <body>" (older ones); probe +0 before +4. */
static unsigned long selftest_branch(unsigned long at, u32 w)
{
	if ((w & 0xFC000000) != 0x14000000)
		return 0;
	return (unsigned long)(at + (long)((s32)(w << 6) >> 6) * 4);
}

static unsigned long selftest_body_addr(unsigned long addr)
{
	unsigned long target;

	target = selftest_branch(addr, READ_ONCE(*(u32 *)addr));
	if (target)
		return target;
	target = selftest_branch(addr + 4, READ_ONCE(*(u32 *)(addr + 4)));
	if (target)
		return target;
	return addr;	/* not a thunk, use the address as is */
}

/* KCFI kernels check the type hash of the indirect show callback; the asm stub
 * has no hash, so call it through a C function of the right prototype.  The
 * direct call still exercises the stub's entry allow/deny path and x30. */
static noinline int selftest_show(struct seq_file *m, void *v)
{
	return susfs_stub_test(m, v);
}

static int selftest_open(struct inode *inode, struct file *file)
{
	int rc;

	pr_info("susfs_stub_selftest: open entered\n");
	rc = single_open(file, selftest_show, NULL);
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

	/* RET contract, without depending on hk's relocator: point the template stub's
	 * trampoline at a module-local asm body (returns 3) and call the stub directly.
	 * The decide returns saved[20] + 1000, so the caller must observe 1003; a stub
	 * that reloads saved[20] observes 3. */
	{
		int got;

		WRITE_ONCE(susfs_stub_test_ret_tramp,
			   (unsigned long)susfs_stub_test_ret_body);
		got = selftest_call_ret_stub();
		pr_info("susfs_stub_selftest: ret stub got %d (expect 1003) %s\n",
			got, got == 1003 ? "ok" : "FAIL");
	}

	if (sus_path_no_extra()) {
		pr_info("susfs_stub_selftest: /proc/stub_selftest not created (no_extra=1)\n");
		return;
	}
	selftest_node = proc_create("stub_selftest", 0444, NULL, &selftest_ops);
	if (!selftest_node) {
		pr_err("susfs_stub_selftest: proc_create failed\n");
		return;
	}
	if (sus_path_add_self_hidden("/proc/stub_selftest"))
		pr_warn("susfs_stub_selftest: failed to self-hide /proc/stub_selftest\n");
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
}
