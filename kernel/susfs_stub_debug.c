// SPDX-License-Identifier: GPL-2.0
/*
 * susfs_stub_debug.c - a debug interface for trying an entry-stub hook on any kernel
 * symbol without rebuilding the module.
 *
 *   echo <symbol> > /proc/stub_debug   install (replaces any previous target)
 *   cat /proc/stub_debug              "<symbol> <calls>", or "none"
 *   echo rm > /proc/stub_debug        remove
 *
 * The stub is the unified template with the FULL save set (the target's entry shape is
 * unknown, so nothing is assumed), its decision only counts calls and allows.  The
 * trampoline is the one hk generates, so the target keeps running normally between the
 * counter and its own body.
 *
 * This is a diagnostic surface: with no symbol installed it does nothing, and every
 * install goes through hk's normal window checks (a short or branchy entry is refused).
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/string.h>
#include <linux/errno.h>
#include "susfs_hooks.h"
#include "sus_path.h"
#include "HooKern/hk_inline.h"

extern int susfs_stub_debug(void);
extern unsigned long susfs_stub_debug_tramp;

#define DEBUG_SYM_MAX 128

static char debug_sym[DEBUG_SYM_MAX];	/* "" = none installed */
static atomic_t debug_hits = ATOMIC_INIT(0);
static struct hk_inline debug_ih = { .name = "susfs_stub_debug" };
static DEFINE_MUTEX(debug_lock);
static struct proc_dir_entry *debug_node;

__visible __nocfi noinline int susfs_stub_debug_decide(u64 *saved)
{
	atomic_inc(&debug_hits);
	return 0;	/* always allow: the target keeps running */
}

static int debug_install(const char *sym)
{
	unsigned long stub = (unsigned long)susfs_stub_debug;
	int rc;

	rc = hk_inline_hook(&debug_ih, sym, NULL, NULL, &stub,
			    &susfs_stub_debug_tramp);
	if (rc)
		return rc;
	strscpy(debug_sym, sym, sizeof(debug_sym));
	atomic_set(&debug_hits, 0);
	pr_info("susfs_stub_debug: installed on %s\n", sym);
	return 0;
}

static void debug_remove(void)
{
	if (!debug_sym[0])
		return;
	hk_inline_disable(&debug_ih);
	hk_inline_free(&debug_ih);
	pr_info("susfs_stub_debug: removed %s (%d calls)\n", debug_sym,
		atomic_read(&debug_hits));
	debug_sym[0] = 0;
}

static ssize_t debug_write(struct file *file, const char __user *buf,
			   size_t len, loff_t *off)
{
	char cmd[DEBUG_SYM_MAX];
	int rc;

	if (len == 0 || len >= sizeof(cmd))
		return -EINVAL;
	if (copy_from_user(cmd, buf, len))
		return -EFAULT;
	cmd[len] = 0;
	/* trim the newline an echo leaves behind */
	{
		size_t n = strlen(cmd);

	while (n && (cmd[n - 1] == '\n' || cmd[n - 1] == '\r'))
		cmd[--n] = 0;
	}
	/* The header documents `echo rm`; accept it as the remove command too. */
	if (!strcmp(cmd, "rm"))
		cmd[0] = 0;

	mutex_lock(&debug_lock);
	debug_remove();
	if (cmd[0]) {
		rc = debug_install(cmd);
		if (rc) {
			mutex_unlock(&debug_lock);
			return rc;
		}
	}
	mutex_unlock(&debug_lock);
	return len;
}

static ssize_t debug_read(struct file *file, char __user *buf,
			  size_t len, loff_t *off)
{
	char out[DEBUG_SYM_MAX + 32];
	int n;

	mutex_lock(&debug_lock);
	n = scnprintf(out, sizeof(out), "%s %d\n",
		      debug_sym[0] ? debug_sym : "none",
		      atomic_read(&debug_hits));
	mutex_unlock(&debug_lock);
	return simple_read_from_buffer(buf, len, off, out, n);
}

static const struct proc_ops debug_ops = {
	.proc_read = debug_read,
	.proc_write = debug_write,
};

void __init susfs_stub_debug_init(void)
{
	if (sus_path_no_extra()) {
		pr_info("susfs_stub_debug: /proc/stub_debug not created (no_extra=1)\n");
		return;
	}
	debug_node = proc_create("stub_debug", 0644, NULL, &debug_ops);
	if (!debug_node)
		pr_err("susfs_stub_debug: proc_create failed\n");
	else if (sus_path_add_self_hidden("/proc/stub_debug"))
		pr_warn("susfs_stub_debug: failed to self-hide /proc/stub_debug\n");
}

void __exit susfs_stub_debug_exit(void)
{
	mutex_lock(&debug_lock);
	debug_remove();
	mutex_unlock(&debug_lock);
	if (debug_node) {
		proc_remove(debug_node);
		debug_node = NULL;
	}
}
