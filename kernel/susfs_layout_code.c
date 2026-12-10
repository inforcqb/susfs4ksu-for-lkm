// SPDX-License-Identifier: GPL-2.0-only
/*
 * susfs_layout_code.c - read the LSM hook layout out of the kernel's code.
 *
 * See susfs_layout_code.h for why.  The recipes here are deliberately narrow:
 * a dispatcher either shows the whole pattern or the layer closes, and a value
 * that does not fit the pattern's own arithmetic is refused.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/string.h>
#include <linux/types.h>

#include "symbol_resolver.h"
#include "susfs_layout_code.h"
#include "susfs_log.h"

#define SUSFS_CODE_INSNS		384
#define SUSFS_CODE_MAX_REGS		32	/* 31 GPRs + "unknown" */

/* adrp Rd, label */
static bool insn_is_adrp(u32 i) { return (i & 0x9f000000) == 0x90000000; }
/* ldr Xt, [Xn, #imm12 * 8] */
static bool insn_is_ldr64(u32 i) { return (i & 0xffc00000) == 0xf9400000; }
/* add Xd, Xn, #imm12 */
static bool insn_is_add64(u32 i) { return (i & 0xffc00000) == 0x91000000; }
/* sub Xd, Xn, #imm12 */
static bool insn_is_sub64(u32 i) { return (i & 0xffc00000) == 0xd1000000; }

static u32 insn_rd(u32 i) { return i & 0x1f; }
static u32 insn_rn(u32 i) { return (i >> 5) & 0x1f; }
static u32 insn_imm12(u32 i) { return (i >> 10) & 0xfff; }

/* adr/adrp immediate, sign extended, in instruction units */
static s64 insn_adr_imm(u32 i)
{
	s64 imm = (((i >> 5) & 0x7ffff) << 2) | ((i >> 29) & 0x3);

	if (imm & (1LL << 20))
		imm -= (1LL << 21);
	return imm;
}

/* Walk @sym's first instructions and fill @out.  Every value comes from the
 * code; a register is only followed while it provably holds what we think
 * (adrp of the heads symbol, then adds to it), so an unrelated ldr cannot be
 * mistaken for the hook word. */
int susfs_code_hook_layout(const char *hook_name,
			   struct susfs_code_hook_layout *out)
{
	char sym[64];
	unsigned long fn, heads;
	s64 reg_base[SUSFS_CODE_MAX_REGS];	/* security_hook_heads + add */
	s64 hook_off = -1, list_off = -1, head_off = -1;
	u32 insns[SUSFS_CODE_INSNS];
	int n, i, got;

	if (!hook_name || !out)
		return -EINVAL;
	if (snprintf(sym, sizeof(sym), "security_%s", hook_name) >= (int)sizeof(sym))
		return -EINVAL;

	fn = find_kernel_symbol_exact_any(sym);
	heads = find_kernel_symbol_exact_any("security_hook_heads");
	if (!fn || !heads)
		return -ENOENT;
	if (copy_from_kernel_nofault(insns, (void *)fn, sizeof(insns)))
		return -EFAULT;

	for (i = 0; i < SUSFS_CODE_MAX_REGS; i++)
		reg_base[i] = -1;

	for (n = 0; n < SUSFS_CODE_INSNS; n++) {
		u32 in = insns[n];

		if (insn_is_adrp(in)) {
			unsigned long page = (fn + (unsigned long)n * 4) & ~0xfffUL;
			unsigned long target = page + (unsigned long)(insn_adr_imm(in) * 4096);

			/* Only the heads page is interesting; everything else
			 * clears the register so a later ldr is not attributed
			 * to the heads object. */
			reg_base[insn_rd(in)] = (target == (heads & ~0xfffUL)) ? 0 : -1;
			continue;
		}
		if (insn_is_add64(in) && reg_base[insn_rn(in)] >= 0) {
			reg_base[insn_rd(in)] = reg_base[insn_rn(in)] + insn_imm12(in);
			continue;
		}
		if (insn_is_ldr64(in) && reg_base[insn_rn(in)] >= 0) {
			/* A ldr off the heads object is the head pointer; its
			 * displacement names the member. */
			head_off = reg_base[insn_rn(in)] + (s64)insn_imm12(in) * 8;
			continue;
		}
		if (insn_is_sub64(in) && list_off < 0 && insn_imm12(in)) {
			/* container_of(): the entry minus the hlist_node. */
			list_off = insn_imm12(in);
			continue;
		}
		if (insn_is_ldr64(in) && reg_base[insn_rn(in)] < 0 &&
		    hook_off < 0 && insn_imm12(in) && n + 2 < SUSFS_CODE_INSNS) {
			/* Only a word that is called counts as the hook: the
			 * dispatcher loads it and branches to it in the next
			 * couple of instructions (blr Xt). */
			u32 rt = insn_rd(in);

			if (((insns[n + 1] & 0xfffffc1f) == 0xd63f0000 &&
			     insn_rn(insns[n + 1]) == rt) ||
			    ((insns[n + 2] & 0xfffffc1f) == 0xd63f0000 &&
			     insn_rn(insns[n + 2]) == rt)) {
				hook_off = (s64)insn_imm12(in) * 8;
			}
		}
	}

	if (head_off >= 0 && hook_off >= 0 && list_off < 0) {
		/* container_of() with a zero member compiles to nothing, so a
		 * window with no subtraction says the node is the first
		 * member.  Say so instead of leaving it silent. */
		list_off = 0;
		SUSFS_LOGI("layout_code: %s: no subtraction in the dispatch loop, "
			   "the hlist_node is the first member\n", sym);
	}
	got = (head_off >= 0) + (hook_off >= 0) + (list_off >= 0);
	if (got < 3) {
		SUSFS_LOGI("layout_code: %s: head=%lld hook=%lld list=%lld - ",
			   sym, head_off, hook_off, list_off);
		SUSFS_LOGI("pattern incomplete, refusing\n");
		return -ENOENT;
	}
	if (head_off < 0 || head_off > 0x800 || hook_off > 0x80 ||
	    list_off > 0x80) {
		SUSFS_LOGI("layout_code: %s: out-of-range head=%lld hook=%lld "
			   "list=%lld, refusing\n", sym, head_off, hook_off,
			   list_off);
		return -EINVAL;
	}

	out->head_off = (size_t)head_off;
	out->hook_off = (size_t)hook_off;
	out->list_off = (size_t)list_off;
	SUSFS_LOGI("layout_code: %s: head=%zu hook=%zu list=%zu (from code)\n",
		   sym, out->head_off, out->hook_off, out->list_off);
	return 0;
}
