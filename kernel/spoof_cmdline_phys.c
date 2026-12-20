/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * spoof_cmdline_phys.c - bootconfig pointer publication (P layer)
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#include "spoof_cmdline_data.h"
#include "spoof_cmdline_phys.h"
#include "patch_memory.h"
#include "symbol_resolver.h"
#include "susfs_core.h"
#include "susfs_log.h"

/* /proc/cmdline's source (init/main.c, global).  Upstream's
 * CMD_SUSFS_SET_CMDLINE_OR_BOOTCONFIG covers both files with the same fake
 * string; leaving this one alone kept the real bootloader cmdline visible. */
extern char *saved_command_line;

/* saved_boot_config is a static in fs/proc/bootconfig.c; its name was not
 * resolvable via kallsyms on 6.18.65, and a strong SHN_UNDEF import failed the
 * whole load.  Resolve its pointer slot at runtime: scan boot_config_proc_show,
 * then fall back to exact kallsyms.  Failure only disables this non-fatal layer. */
static char **bootconfig_slot;
static bool bootconfig_slot_tried;
static DEFINE_MUTEX(spoof_bootconfig_lock);

#define BC_INSNS		64
#define BC_MAX_CANDIDATES	4
#define BC_KERNEL_ADDR_MIN	0xff00000000000000UL

static bool bc_insn_is_adrp(u32 i) { return (i & 0x9f000000) == 0x90000000; }
static bool bc_insn_is_add64_imm(u32 i) { return (i & 0xffc00000) == 0x91000000; }
static bool bc_insn_is_ldr64(u32 i) { return (i & 0xffc00000) == 0xf9400000; }
static bool bc_insn_is_bl(u32 i) { return (i & 0xfc000000) == 0x94000000; }
static bool bc_insn_is_blr(u32 i) { return (i & 0xfffffc1f) == 0xd63f0000; }

static s64 bc_adrp_imm(u32 i)
{
	s64 imm = (((i >> 5) & 0x7ffff) << 2) | ((i >> 29) & 0x3);

	if (imm & (1LL << 20))
		imm -= (1LL << 21);
	return imm;
}

static u32 bc_imm12(u32 i) { return (i >> 10) & 0xfff; }

static bool bc_insn_writes_rd(u32 i, u32 *rd)
{
	u32 rt = i & 0x1f;

	if ((i & 0x3b000000) == 0x39000000 ||	/* ldr/str, unsigned offset */
	    (i & 0x3b000000) == 0x38000000 ||	/* ldr/str, unscaled/pre/post/register */
	    (i & 0x3b000000) == 0x18000000) {	/* ldr literal */
		*rd = rt;
		return true;
	}
	if ((i & 0x1f000000) == 0x11000000 ||	/* add/sub immediate */
	    (i & 0x1f200000) == 0x0b000000) {	/* add/sub shifted register */
		*rd = rt;
		return true;
	}
	if ((i & 0x1f800000) == 0x12800000 ||	/* movn */
	    (i & 0x1f800000) == 0x52800000 ||	/* movz */
	    (i & 0x1f800000) == 0x72800000 ||	/* movk */
	    (i & 0x7fe0ffe0) == 0x2a0003e0) {	/* mov Rd, Rm (orr with xzr) */
		*rd = rt;
		return true;
	}
	return false;
}

/* Does @ptr point at something that can be a /proc/bootconfig buffer?  The
 * bootconfig text has key = value lines, so a printable prefix with '=' or a
 * newline is enough to distinguish it from a stack canary or random data. */
static bool bc_pointer_looks_bootconfig(unsigned long ptr)
{
	char buf[64];
	unsigned int i;

	if (copy_from_kernel_nofault(buf, (void *)ptr, sizeof(buf)))
		return false;
	for (i = 0; i < sizeof(buf); i++) {
		if (!buf[i])
			break;
		if (buf[i] == '\n' || buf[i] == '=')
			return true;
		if ((unsigned char)buf[i] < 0x20 &&
		    buf[i] != '\t' && buf[i] != '\r')
			return false;
	}
	return false;
}

static bool bc_slot_is_plausible(unsigned long slot, bool *strong)
{
	unsigned long val;

	*strong = false;
	if (copy_from_kernel_nofault(&val, (void *)slot, sizeof(val)))
		return false;
	if (!val)
		return true;	/* unset bootconfig: a weak but valid candidate */
	if (val < BC_KERNEL_ADDR_MIN)
		return false;
	if (!bc_pointer_looks_bootconfig(val))
		return false;
	*strong = true;
	return true;
}

/* Scan boot_config_proc_show() for its ADRP(+ADD)+LDR of saved_boot_config. */
static char **bc_scan_bootconfig_slot(void)
{
	u32 insns[BC_INSNS];
	unsigned long regs[32];
	bool valid[32];
	unsigned long candidates[BC_MAX_CANDIDATES];
	unsigned int ncand = 0, nstrong = 0, nweak = 0;
	unsigned long strong_slot = 0, weak_slot = 0;
	unsigned long fn;
	int n, i;

	fn = find_kernel_symbol_exact("boot_config_proc_show");
	if (!fn) {
		SUSFS_LOGI("spoof_cmdline: boot_config_proc_show not found, cannot scan\n");
		return NULL;
	}
	if (copy_from_kernel_nofault(insns, (void *)fn, sizeof(insns))) {
		SUSFS_LOGI("spoof_cmdline: cannot read boot_config_proc_show at %px\n",
			   (void *)fn);
		return NULL;
	}

	memset(valid, 0, sizeof(valid));
	memset(regs, 0, sizeof(regs));

	for (n = 0; n < BC_INSNS; n++) {
		u32 in = insns[n];
		u32 rd = in & 0x1f;
		u32 rn = (in >> 5) & 0x1f;
		unsigned long pc = fn + (unsigned long)n * 4UL;

		if ((in & 0xfffffc1f) == 0xd65f0000)	/* ret / ret xN */
			break;
		if (bc_insn_is_adrp(in)) {
			unsigned long page = pc & ~0xfffUL;

			if (rd < 31) {
				regs[rd] = page + (unsigned long)bc_adrp_imm(in) * 4096UL;
				valid[rd] = true;
			}
			continue;
		}
		if (bc_insn_is_add64_imm(in)) {
			if (rd < 31 && rn < 31 && valid[rn]) {
				regs[rd] = regs[rn] + (unsigned long)bc_imm12(in);
				valid[rd] = true;
			} else if (rd < 31) {
				valid[rd] = false;
			}
			continue;
		}
		if (bc_insn_is_ldr64(in)) {
			unsigned long slot =
				regs[rn] + (unsigned long)bc_imm12(in) * 8UL;

			if (rn < 31 && valid[rn]) {
				bool dup = false;

				for (i = 0; i < (int)ncand; i++)
					if (candidates[i] == slot)
						dup = true;
				if (!dup && ncand < BC_MAX_CANDIDATES)
					candidates[ncand++] = slot;
			}
			if (rd < 31)
				valid[rd] = false;
			continue;
		}
		if ((in & 0x3a000000) == 0x28000000) {	/* ldp/stp: write Rt, Rt2 */
			u32 rt2 = (in >> 10) & 0x1f;

			if (rd < 31)
				valid[rd] = false;
			if (rt2 < 31)
				valid[rt2] = false;
			continue;
		}
		if ((in & 0x9f000000) == 0x10000000) {	/* adr */
			if (rd < 31)
				valid[rd] = false;
			continue;
		}
		if ((in & 0xffc00000) == 0xb9800000) {	/* ldrsw */
			if (rd < 31)
				valid[rd] = false;
			continue;
		}
		if (bc_insn_is_bl(in) || bc_insn_is_blr(in)) {
			/* Caller-saved registers no longer hold our ADRP value. */
			for (i = 0; i <= 18; i++)
				valid[i] = false;
			continue;
		}
		{
			u32 wr;

			if (bc_insn_writes_rd(in, &wr) && wr < 31)
				valid[wr] = false;
		}
	}

	for (i = 0; i < (int)ncand; i++) {
		bool strong;

		if (!bc_slot_is_plausible(candidates[i], &strong))
			continue;
		if (strong) {
			nstrong++;
			strong_slot = candidates[i];
		} else {
			nweak++;
			weak_slot = candidates[i];
		}
	}
	if (nstrong == 1)
		return (char **)strong_slot;
	if (nstrong == 0 && nweak == 1)
		return (char **)weak_slot;
	SUSFS_LOGI("spoof_cmdline: boot_config_proc_show scan fn=%px candidates=%u strong=%u weak=%u\n",
		   (void *)fn, ncand, nstrong, nweak);
	return NULL;
}

static char **spoof_bootconfig_slot(void)
{
	char **slot;

	mutex_lock(&spoof_bootconfig_lock);
	if (!bootconfig_slot_tried) {
		unsigned long sym;

		bootconfig_slot = bc_scan_bootconfig_slot();
		if (bootconfig_slot) {
			SUSFS_LOGI("spoof_cmdline: bootconfig slot from boot_config_proc_show code scan\n");
		} else {
			sym = find_kernel_symbol_exact("saved_boot_config");
			if (sym) {
				bootconfig_slot = (char **)sym;
				SUSFS_LOGI("spoof_cmdline: bootconfig slot from kallsyms saved_boot_config\n");
			} else {
				pr_warn("spoof_cmdline: cannot locate saved_boot_config (code scan and kallsyms both failed)\n");
			}
		}
		bootconfig_slot_tried = true;
	}
	slot = bootconfig_slot;
	mutex_unlock(&spoof_bootconfig_lock);
	return slot;
}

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
	char *orig0;
	char **bootconfig;
	int rc;

	bootconfig = spoof_bootconfig_slot();
	if (!bootconfig)
		return -ENOENT;

	mutex_lock(&spoof_cmdline_lock);
	if (!spoof_cmdline_active) {
		if (copy_from_kernel_nofault(&orig0, bootconfig, sizeof(orig0))) {
			mutex_unlock(&spoof_cmdline_lock);
			return -EFAULT;
		}
		spoof_cmdline_orig = orig0;
		spoof_cmdline_cmdline_orig = saved_command_line;
		restore0 = spoof_cmdline_orig;
		restore1 = spoof_cmdline_cmdline_orig;
	} else {
		restore0 = spoof_cmdline_live;
		restore1 = spoof_cmdline_live;
	}

	rc = spoof_write_pointer(bootconfig, dup);
	if (!rc)
		rc = spoof_write_pointer(&saved_command_line, dup);
	if (rc) {
		/* Roll back whichever half did land.  A partially rewritten
		 * command line is worse than no change, and the caller must
		 * not report success. */
		(void)spoof_write_pointer(bootconfig, restore0);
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
	char **bootconfig;

	mutex_lock(&spoof_cmdline_lock);
	if (!spoof_cmdline_active) {
		mutex_unlock(&spoof_cmdline_lock);
		return;
	}
	bootconfig = spoof_bootconfig_slot();
	if (!bootconfig) {
		mutex_unlock(&spoof_cmdline_lock);
		return;
	}
	{
		int rc;

		rc = spoof_write_pointer(bootconfig,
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
