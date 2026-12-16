/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * spoof_cmdline_phys.c - bootconfig pointer publication (P layer)
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>

#include "spoof_cmdline_data.h"
#include "spoof_cmdline_phys.h"
#include "patch_memory.h"
#include "susfs_core.h"

/* unexported static var; ksud insmod relocates it via kallsyms */
extern char *saved_boot_config;
/* /proc/cmdline's source (init/main.c, global).  Upstream's
 * CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG covers both files with the same fake
 * string; leaving this one alone kept the real bootloader cmdline visible. */
extern char *saved_command_line;

/* Free what nobody can still be reading.  Retiring without ever freeing leaked
 * up to 8 KB per set() for the module's lifetime, unbounded over repeated
 * supercalls and unreachable after unload. */
static void spoof_drain_retired(void)
{
	struct retired_str *r, *tmp;
	LIST_HEAD(doomed);

	mutex_lock(&spoof_cmdline_lock);
	list_splice_init(&spoof_cmdline_retired, &doomed);
	mutex_unlock(&spoof_cmdline_lock);

	if (list_empty(&doomed))
		return;

	susfs_wait_for_readers();

	list_for_each_entry_safe(r, tmp, &doomed, list) {
		list_del(&r->list);
		kfree(r->s);
		kfree(r);
	}
}

static void spoof_retire(char *s)
{
	struct retired_str *r;

	if (!s)
		return;
	r = kmalloc(sizeof(*r), GFP_KERNEL);
	if (!r)
		return;		/* leak rather than free: never free a published string */
	r->s = s;
	list_add_tail(&r->list, &spoof_cmdline_retired);
}

/* 6.18 puts saved_command_line in .data..ro_after_init.  A plain store there is
 * a permission fault that panics the kernel (measured on
 * 6.18.21-android17-5); the same physical page has to be reached through the
 * fixmap helper the text patcher uses.  saved_boot_config is writable today,
 * but the pair is patched through the same path so a future move of either
 * symbol into ro_after_init does not bring the panic back. */
static int spoof_write_pointer(char **slot, char *value)
{
	return ksu_patch_text((void *)slot, &value, sizeof(value),
			      KSU_PATCH_TEXT_FLUSH_DCACHE);
}

int spoof_cmdline_publish(char *dup)
{
	char *restore0 = NULL, *restore1 = NULL, *retired = NULL;
	int rc;

	mutex_lock(&spoof_cmdline_lock);
	if (!spoof_cmdline_active) {
		spoof_cmdline_orig = saved_boot_config;
		spoof_cmdline_cmdline_orig = saved_command_line;
		restore0 = spoof_cmdline_orig;
		restore1 = spoof_cmdline_cmdline_orig;
	} else {
		restore0 = spoof_cmdline_live;
		restore1 = spoof_cmdline_live;
	}

	rc = spoof_write_pointer(&saved_boot_config, dup);
	if (!rc)
		rc = spoof_write_pointer(&saved_command_line, dup);
	if (rc) {
		/* Roll back whichever half did land.  A partially rewritten
		 * command line is worse than no change, and the caller must
		 * not report success. */
		(void)spoof_write_pointer(&saved_boot_config, restore0);
		(void)spoof_write_pointer(&saved_command_line, restore1);
		if (!spoof_cmdline_active) {
			spoof_cmdline_orig = NULL;
			spoof_cmdline_cmdline_orig = NULL;
		}
		mutex_unlock(&spoof_cmdline_lock);
		return rc;
	}

	if (spoof_cmdline_active)
		retired = spoof_cmdline_live;
	spoof_cmdline_live = dup;
	spoof_cmdline_active = true;
	mutex_unlock(&spoof_cmdline_lock);

	/* Outside the lock: the wait is unbounded and only the list needs serialising. */
	if (retired)
		spoof_retire(retired);
	/* Outside the lock: the wait is unbounded and only the list needs serialising. */
	spoof_drain_retired();
	return 0;
}

void spoof_cmdline_restore(void)
{
	char *live = NULL;

	mutex_lock(&spoof_cmdline_lock);
	if (spoof_cmdline_active) {
		int rc;

		rc = spoof_write_pointer(&saved_boot_config,
					 spoof_cmdline_orig);
		if (!rc)
			rc = spoof_write_pointer(&saved_command_line,
						 spoof_cmdline_cmdline_orig);
		if (rc) {
			/* Do not drop the last reference to the published
			 * buffer while a global may still point at it. */
			pr_err("spoof_cmdline: restore write failed %d, keeping the live buffer\n",
			       rc);
			mutex_unlock(&spoof_cmdline_lock);
			return;
		}
		spoof_cmdline_active = false;
		spoof_cmdline_orig = NULL;
		spoof_cmdline_cmdline_orig = NULL;
		live = spoof_cmdline_live;
	}
	spoof_cmdline_live = NULL;
	if (live)
		spoof_retire(live);
	mutex_unlock(&spoof_cmdline_lock);

	/* The pointer is unpublished now, so wait out whoever may still hold it
	 * and then free everything this feature allocated - the live buffer
	 * included, which used to be dropped on the floor at unload along with
	 * the whole retired list. */
	spoof_drain_retired();
}
