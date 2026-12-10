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
/* blr Xn */
static bool insn_is_blr(u32 i) { return (i & 0xfffffc1f) == 0xd63f0000; }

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

/* Does @i write a general-purpose register, and which one?
 *
 * A register is only followed while it provably still holds security_hook_heads
 * + an added displacement, so every write to it has to end that tracking.  The
 * case that made this necessary: the dispatcher loads the list head's first
 * entry into the register that held the head address, and without the write the
 * entry pointer kept being treated as heads-relative - the hook word was then
 * read as another head (measured on android12-5.10: head=1984, which is no hook
 * list at all). */
static bool insn_writes_rd(u32 i, u32 *rd)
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

/* Walk @sym's first instructions and fill @out.  Every value comes from the
 * code; a register is only followed while it provably holds what we think
 * (adrp of the heads page, then adds to it), and every other write to it ends
 * the tracking, so an unrelated ldr cannot be mistaken for the hook word. */
int susfs_code_hook_layout(const char *hook_name,
			   struct susfs_code_hook_layout *out)
{
	char sym[64];
	unsigned long fn, heads;
	bool reg_ok[SUSFS_CODE_MAX_REGS];	/* still exactly heads + add? */
	s64 reg_base[SUSFS_CODE_MAX_REGS];	/* ... then this is the offset */
	s64 hook_off = -1, head_off = -1;
	u32 insns[SUSFS_CODE_INSNS];
	int n, i;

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

	for (i = 0; i < SUSFS_CODE_MAX_REGS; i++) {
		reg_ok[i] = false;
		reg_base[i] = 0;
	}

	for (n = 0; n < SUSFS_CODE_INSNS; n++) {
		u32 in = insns[n];
		u32 rd, rn, rt;

		if (insn_is_adrp(in)) {
			unsigned long page = (fn + (unsigned long)n * 4) & ~0xfffUL;
			unsigned long target = page +
				(unsigned long)(insn_adr_imm(in) * 4096);

			/* adrp yields the page base, not the symbol: track
			 * the value relative to security_hook_heads itself, so
			 * a "ldr [x8, #imm]" straight off the page still
			 * lands on the right member.  Any other page clears
			 * the register. */
			rd = insn_rd(in);
			reg_ok[rd] = (target == (heads & ~0xfffUL));
			/* Relative to security_hook_heads, not to the page the
			 * instruction itself sits on: the add/ldr below use the
			 * adrp target, and the symbol is usually not page aligned
			 * (base measured on android12-5.10: -0x5c8). */
			reg_base[rd] = (s64)target - (s64)heads;
			continue;
		}

		rd = insn_rd(in);
		rn = insn_rn(in);
		rt = insn_rd(in);

		if (insn_is_add64(in) && reg_ok[rn]) {
			reg_base[rd] = reg_base[rn] + insn_imm12(in);
			reg_ok[rd] = true;
			continue;
		}

		if (insn_is_ldr64(in)) {
			if (reg_ok[rn]) {
				/* The list head - the only load taken off
				 * security_hook_heads itself.  The register now
				 * holds a node address, not the head. */
				if (head_off < 0) {
					s64 cand = reg_base[rn] +
						   (s64)insn_imm12(in) * 8;

					if (cand >= 0 && cand <= 0x1000)
						head_off = cand;
				}
			} else if (hook_off < 0 && insn_imm12(in)) {
				/* The hook word: a load that is called.  The
				 * call can sit several instructions later - the
				 * arguments are moved in between (measured on
				 * android12-5.10: ldr at +21, blr at +31) - so
				 * walk forward until the register is called or
				 * written again. */
				int j;

				for (j = n + 1;
				     j < SUSFS_CODE_INSNS && j <= n + 12; j++) {
					u32 nxt = insns[j];
					u32 wr;

					if (insn_is_blr(nxt) &&
					    insn_rn(nxt) == rt) {
						hook_off = (s64)insn_imm12(in) * 8;
						break;
					}
					if (insn_writes_rd(nxt, &wr) && wr == rt)
						break;
				}
			}
			reg_ok[rt] = false;
			continue;
		}

		if (insn_writes_rd(in, &rd))
			reg_ok[rd] = false;
	}

	if (head_off < 0 || hook_off < 0) {
		SUSFS_LOGI("layout_code: %s: head=%lld hook=%lld - pattern "
			   "incomplete, refusing\n", sym, head_off, hook_off);
		return -ENOENT;
	}
	if (head_off > 0x1000 || hook_off == 0 || hook_off > 0x80) {
		SUSFS_LOGI("layout_code: %s: out-of-range head=%lld hook=%lld, "
			   "refusing\n", sym, head_off, hook_off);
		return -EINVAL;
	}

	/* container_of() around the hlist_node is a subtraction only when the
	 * node is not the first member, and every kernel this path serves
	 * (5.10 - 6.1) has it first - so there is nothing to look for and the
	 * entry starts at the node.  A "sub" in the window is the frame
	 * adjustment instead (measured on android12-5.10: sub sp, sp, #64). */
	out->head_off = (size_t)head_off;
	out->hook_off = (size_t)hook_off;
	out->list_off = 0;
	SUSFS_LOGI("layout_code: %s: head=%zu hook=%zu list=%zu (from code)\n",
		   sym, out->head_off, out->hook_off, out->list_off);
	return 0;
}
