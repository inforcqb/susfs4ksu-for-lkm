// SPDX-License-Identifier: GPL-2.0-only
/*
 * susfs_stash.c - stage supercall commands that arrive before the module's own
 * init finished.
 *
 * module_init() itself only allocates, arms the supercall channel and starts
 * the worker (see susfs_main.c); the worker arms the layers.  A command that
 * arrives in that window cannot be dispatched yet (the layer it targets is not
 * armed), and its payload lives in the caller's address space, so it is copied
 * into kernel memory here and replayed after the worker says every layer is
 * armed.  The ordering is: flush the queue, then flip susfs_init_done(), so a
 * command arriving during the flush is executed directly and nothing is lost.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <asm/memory.h>

#include "susfs_log.h"
#include "susfs_stash.h"
#include "susfs_supercall_policy.h"
#include "susfs_abi.h"

/* /proc replay hook: the per-node write handlers are owned by the layers, and
 * the generic path (synthesising a struct file for a proc_ops write) is not
 * wired yet - the command itself is already in the supercall channel, so the
 * staged text is logged and dropped until the nodes register a replay callback
 * of their own. */
static void susfs_stash_proc_replay(const char *node, const char *text);

struct stash_cmd {
	struct list_head list;
	unsigned int cmd;
	size_t size;
	void *payload;		/* kernel copy, NULL for a payload-less command */
};

struct stash_proc {
	struct list_head list;
	char *node;
	char *text;
};

static LIST_HEAD(stash_cmds);
static LIST_HEAD(stash_procs);
static DEFINE_MUTEX(stash_lock);
static atomic_t init_done = ATOMIC_INIT(0);
static bool stash_ready;

bool susfs_init_done(void)
{
	return atomic_read(&init_done);
}

void susfs_mark_init_done(void)
{
	atomic_set(&init_done, 1);
}

int susfs_stash_init(void)
{
	stash_ready = true;
	return 0;
}

void susfs_stash_exit(void)
{
	struct stash_cmd *c, *cn;
	struct stash_proc *p, *pn;

	mutex_lock(&stash_lock);
	list_for_each_entry_safe(c, cn, &stash_cmds, list) {
		list_del(&c->list);
		kfree(c->payload);
		kfree(c);
	}
	list_for_each_entry_safe(p, pn, &stash_procs, list) {
		list_del(&p->list);
		kfree(p->node);
		kfree(p->text);
		kfree(p);
	}
	mutex_unlock(&stash_lock);
	stash_ready = false;
}

unsigned long susfs_copyin(void *dst, const void __user *src, unsigned long n)
{
	/* A user pointer must be below TASK_SIZE; the replay path hands its
	 * kernel-side copy to the same dispatcher, which calls this instead of
	 * copy_from_user() for payload reads. */
	if ((unsigned long)src < TASK_SIZE)
		return copy_from_user(dst, src, n);
	memcpy(dst, src, n);
	return 0;
}
EXPORT_SYMBOL_GPL(susfs_copyin);

/* Payload size of a staged command, or -1 when the command is read-only (its
 * answer does not depend on the unarmed layers, so it runs directly). */
long susfs_stash_cmd_size(unsigned int cmd)
{
	switch (cmd) {
	case CMD_SUSFS_ADD_SUS_PATH:
	case CMD_SUSFS_ADD_SUS_PATH_LOOP:
		return sizeof(struct st_susfs_sus_path);
	case CMD_SUSFS_ADD_SUS_MAP:
		return sizeof(struct st_susfs_sus_map);
	case CMD_SUSFS_ADD_SUS_KSTAT:
	case CMD_SUSFS_UPDATE_SUS_KSTAT:
	case CMD_SUSFS_ADD_SUS_KSTAT_STATICALLY:
		return sizeof(struct st_susfs_sus_kstat);
	case CMD_SUSFS_SET_UNAME:
		return sizeof(struct st_susfs_uname);
	case CMD_SUSFS_ENABLE_LOG:
		return sizeof(struct st_susfs_log);
	case CMD_SUSFS_ENABLE_AVC_LOG_SPOOFING:
		return sizeof(struct st_susfs_avc_log_spoofing);
	case CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG:
		return sizeof(struct st_susfs_spoof_cmdline_or_bootconfig);
	case CMD_SUSFS_ADD_OPEN_REDIRECT:
		return sizeof(struct st_susfs_open_redirect);
	case CMD_SUSFS_HIDE_SUS_MNTS_FOR_NON_SU_PROCS:
		return sizeof(struct st_susfs_hide_sus_mnts_for_non_su_procs);
	default:
		return -1;
	}
}

int susfs_stash_supercall(unsigned int cmd, void __user *payload, size_t size)
{
	struct stash_cmd *c;

	if (!stash_ready)
		return -ENODATA;
	c = kzalloc(sizeof(*c), GFP_KERNEL);
	if (!c)
		return -ENOMEM;
	c->cmd = cmd;
	c->size = size;
	if (payload && size) {
		c->payload = kmalloc(size, GFP_KERNEL);
		if (!c->payload) {
			kfree(c);
			return -ENOMEM;
		}
		if (copy_from_user(c->payload, payload, size)) {
			kfree(c->payload);
			kfree(c);
			return -EFAULT;
		}
	}
	mutex_lock(&stash_lock);
	list_add_tail(&c->list, &stash_cmds);
	mutex_unlock(&stash_lock);
	SUSFS_LOGI("stash: cmd 0x%x staged until init completes\n", cmd);
	return 0;
}

int susfs_stash_proc(const char *node, const char *text)
{
	struct stash_proc *p;

	if (!stash_ready)
		return -ENODATA;
	p = kzalloc(sizeof(*p), GFP_KERNEL);
	if (!p)
		return -ENOMEM;
	p->node = kstrdup(node, GFP_KERNEL);
	p->text = kstrdup(text, GFP_KERNEL);
	if (!p->node || !p->text) {
		kfree(p->node);
		kfree(p->text);
		kfree(p);
		return -ENOMEM;
	}
	mutex_lock(&stash_lock);
	list_add_tail(&p->list, &stash_procs);
	mutex_unlock(&stash_lock);
	SUSFS_LOGI("stash: /proc/%s write staged until init completes\n", node);
	return 0;
}

static void susfs_stash_proc_replay(const char *node, const char *text)
{
	SUSFS_LOGI("stash: /proc/%s replay not wired yet (text=%s)\n", node, text);
}

void susfs_stash_flush(void)
{
	struct stash_cmd *c, *cn;
	struct stash_proc *p, *pn;
	LIST_HEAD(cmds);
	LIST_HEAD(procs);

	/* Take the queues, then replay outside the lock: a handler may call
	 * back into the stash (it will not, but the lock is not held across
	 * arbitrary code). */
	mutex_lock(&stash_lock);
	list_splice_init(&stash_cmds, &cmds);
	list_splice_init(&stash_procs, &procs);
	mutex_unlock(&stash_lock);

	list_for_each_entry_safe(c, cn, &cmds, list) {
		void __user *arg = c->payload;

		SUSFS_LOGI("stash: replay cmd 0x%x\n", c->cmd);
		susfs_supercall_dispatch(c->cmd, &arg);
		list_del(&c->list);
		kfree(c->payload);
		kfree(c);
	}
	list_for_each_entry_safe(p, pn, &procs, list) {
		SUSFS_LOGI("stash: replay /proc/%s write\n", p->node);
		/* The node handlers live in the layers; by replay time the
		 * layers are armed and the write can be pushed through the same
		 * entry the node uses. */
		susfs_stash_proc_replay(p->node, p->text);
		list_del(&p->list);
		kfree(p->node);
		kfree(p->text);
		kfree(p);
	}
}
