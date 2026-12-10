// SPDX-License-Identifier: GPL-2.0-only
/*
 * susfs_layout_selinux.c - read SELinux's layout out of the kernel's own code.
 *
 * A kernel without vmlinux BTF (android12-5.10) still has to answer "what is
 * the sid of this context string".  Nothing here comes from the tree the module
 * was compiled against: every value is decoded from instructions of a named
 * kernel function, and the caller proves the result by using it.
 *
 * Two functions carry the whole group:
 *
 *   security_context_to_sid_core:
 *       add  x8, x24, #<state.policy>
 *       ldar x0, [x8]
 *       ldr  x27, [x0], #8        ; sidtab at +0, embedded policydb at +8
 *       bl   string_to_context_struct
 *
 *   string_to_context_struct:
 *       mov  x19, x3              ; the ctx argument
 *       stp  xzr, xzr, [x3, #0x38] ... str xzr, [x3]   ; memset(ctx, 0, size)
 *       ...
 *       str  wzr, [x19, #0xc]     ; ctx->len
 *       str  xzr, [x19, #0x40]    ; ctx->str
 *
 * The memset run is the size of struct context: the compiler zeroes it whole.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>		/* copy_from_kernel_nofault */

#include "symbol_resolver.h"
#include "susfs_layout_selinux.h"
#include "susfs_log.h"

#define SELINUX_CODE_INSNS	640

/* add Xd, Xn, #imm12 */
static bool insn_is_add_imm(u32 i) { return (i & 0xffc00000) == 0x91000000; }
/* ldr Xt, [Xn, #imm12 * 8] */
static bool insn_is_ldr_imm(u32 i) { return (i & 0xffc00000) == 0xf9400000; }
/* ldr Xt, [Xn], #imm9 (post-index) */
static bool insn_is_ldr_post(u32 i) { return (i & 0xffe00c00) == 0xf8400400; }
/* ldar Xt, [Xn], or the rcpc form ldapr the arm64 alternatives patch into it at
 * boot on cores with LSE RCpc (measured in the QEMU bed: 0xc8dffd00 in the Image
 * becomes 0xf8bfc100 at runtime). */
static bool insn_is_ldar(u32 i)
{
	return (i & 0xfffffc00) == 0xc8dffc00 ||
	       (i & 0xfffffc00) == 0xf8bfc000;
}
/* str Xzr, [Xn, #imm12 * 8] */
static bool insn_is_str_zr(u32 i)
{
	return (i & 0xffc00000) == 0xf9000000 && (i & 0x1f) == 31;
}
/* str Wzr, [Xn, #imm12 * 4] */
static bool insn_is_str_wzr(u32 i)
{
	return (i & 0xffc00000) == 0xb9000000 && (i & 0x1f) == 31;
}
/* stp Xzr, Xzr, [Xn, #imm7 * 8] */
static bool insn_is_stp_zr(u32 i)
{
	return (i & 0xffc00000) == 0xa9000000 && (i & 0x1f) == 31 &&
	       ((i >> 10) & 0x1f) == 31;
}
/* mov Xd, Xm */
static bool insn_is_mov(u32 i) { return (i & 0xffe0ffe0) == 0xaa0003e0; }

static u32 insn_rd(u32 i) { return i & 0x1f; }
static u32 insn_rn(u32 i) { return (i >> 5) & 0x1f; }
static u32 insn_rm(u32 i) { return (i >> 16) & 0x1f; }
static u32 insn_imm12(u32 i) { return (i >> 10) & 0xfff; }
static u32 insn_post_imm(u32 i) { return (i >> 12) & 0x1ff; }
static u32 insn_stp_off(u32 i) { return ((i >> 15) & 0x7f) * 8; }

/* One buffer per function, file scope: the kernel's stack limit is 2 KB and a
 * window here is 2.5 KB.  A concurrent fill writes the same bytes from the same
 * function, so two callers cannot observe different content. */
static u32 selinux_ins_policy[SELINUX_CODE_INSNS];
static u32 selinux_ins_context[SELINUX_CODE_INSNS];

static int copy_code(unsigned long addr, u32 *out, size_t bytes)
{
	memset(out, 0, bytes);
	if (!addr)
		return -ENOENT;
	return copy_from_kernel_nofault(out, (void *)addr, bytes) ? -EFAULT : 0;
}

/* security_context_to_sid_core: state.policy, policy.sidtab, policy.policydb. */
static int selinux_derive_policy(struct susfs_selinux_code_layout *out)
{
	unsigned long fn = find_kernel_symbol_exact_any("security_context_to_sid_core");
	unsigned long s2c = find_kernel_symbol_exact_any("string_to_context_struct");
	u32 *ins = selinux_ins_policy;
	int n, i;

	if (!fn || !s2c) {
		SUSFS_LOGI("selinux_layout: symbols core=%px s2c=%px\n",
			   (void *)fn, (void *)s2c);
		return -ENOENT;
	}
	if (copy_code(fn, ins, SELINUX_CODE_INSNS * sizeof(*ins))) {
		SUSFS_LOGI("selinux_layout: cannot read %px\n", (void *)fn);
		return -EFAULT;
	}

	for (n = 0; n < SELINUX_CODE_INSNS; n++) {
		u32 in = ins[n];

		if ((in & 0xfc000000) != 0x94000000)	/* not bl */
			continue;
		/* The arguments in front of the call are what name the offsets:
		 * policydb is passed by pointer (embedded in policy), sidtab by
		 * value out of the policy's first word. */
		for (i = n - 1; i >= 0 && i >= n - 24; i--) {
			u32 post = ins[i];

			if (!insn_is_ldr_post(post) || insn_post_imm(post) != 8)
				continue;
			{
				u32 policy_reg = insn_rn(post);
				int j;

				for (j = i - 1; j >= 0 && j >= i - 12; j--) {
					u32 p = ins[j];

					if (insn_is_ldar(p) && insn_rd(p) == policy_reg) {
						/* ldar xP, [xB]; xB = state + policy_off */
						u32 base = insn_rn(p);
						int k;

						for (k = j - 1; k >= 0 && k >= j - 12; k--) {
							u32 a = ins[k];

							/* add xB, xState, #imm: the base is
							 * the destination, its source is the
							 * state argument (any register). */
							if (!insn_is_add_imm(a) ||
							    insn_rd(a) != base)
								continue;
							out->state_policy = insn_imm12(a);
							out->policy_sidtab = 0;
							out->policy_policydb = 8;
							return out->state_policy ? 0 : -EINVAL;
						}
					}
					if (insn_is_ldr_imm(p) && insn_rd(p) == policy_reg &&
					    insn_rn(p) == 0) {
						/* ldr xP, [xState, #imm] */
						out->state_policy = insn_imm12(p) * 8;
						out->policy_sidtab = 0;
						out->policy_policydb = 8;
						return out->state_policy ? 0 : -EINVAL;
					}
				}
			}
		}
	}

	SUSFS_LOGI("selinux_layout: core=%px: no policy load/sidtab sequence\n",
		   (void *)fn);
	return -ENOENT;
}

/* string_to_context_struct: ctx.len, ctx.str, sizeof(struct context). */
static int selinux_derive_context(struct susfs_selinux_code_layout *out)
{
	unsigned long fn = find_kernel_symbol_exact_any("string_to_context_struct");
	u32 *ins = selinux_ins_context;
	bool alias[32];
	size_t size = 0, str_off = 0, len_off = 0;
	bool progress;
	int i;

	if (!fn)
		return -ENOENT;
	if (copy_code(fn, ins, SELINUX_CODE_INSNS * sizeof(*ins)))
		return -EFAULT;

	/* ctx arrives in x3, and the compiler keeps using x3 for the zeroing stores
	 * while reading the fields back through a copy (mov xD, x3).  Follow the
	 * copies so both count as the same object. */
	memset(alias, 0, sizeof(alias));
	alias[3] = true;
	for (i = 0; i < 48; i++) {
		if (insn_is_mov(ins[i])) {
			u32 d = insn_rd(ins[i]), m = insn_rm(ins[i]);

			if (alias[m])
				alias[d] = true;
		}
	}

	/* The compiler zeroes the whole structure at entry; the contiguous run
	 * from offset 0 is its size. */
	do {
		progress = false;
		for (i = 0; i < 48; i++) {
			u32 in = ins[i];
			size_t off, len;

			if (!alias[insn_rn(in)])
				continue;
			if (insn_is_stp_zr(in)) {
				off = insn_stp_off(in);
				len = 16;
			} else if (insn_is_str_zr(in)) {
				off = insn_imm12(in) * 8;
				len = 8;
			} else if (insn_is_str_wzr(in)) {
				off = insn_imm12(in) * 4;
				len = 4;
			} else {
				continue;
			}
			if (off == size && size + len <= 256) {
				size += len;
				progress = true;
			}
		}
	} while (progress);

	for (i = 0; i < 96; i++) {
		u32 in = ins[i];
		size_t off;

		if (!alias[insn_rn(in)] || !insn_is_str_zr(in))
			continue;
		off = insn_imm12(in) * 8;
		if (off + 8 <= size && off > str_off)
			str_off = off;
	}
	for (i = 0; i < 96; i++) {
		u32 in = ins[i];
		size_t off;

		if (!alias[insn_rn(in)] || !insn_is_str_wzr(in))
			continue;
		/* len follows user/role/type: the 4-byte slot right after the
		 * first 16 bytes.  The range is zeroed in pieces too, which is
		 * why only the head is considered here. */
		off = insn_imm12(in) * 4;
		if (off < 16 && off + 4 <= str_off && off > len_off)
			len_off = off;
	}

	if (size < 32 || size > 128 || !str_off || !len_off ||
	    str_off + 8 > size || len_off + 4 > str_off)
		return -EINVAL;

	out->ctx_len = len_off;
	out->ctx_str = str_off;
	out->ctx_size = size;
	return 0;
}

int susfs_code_selinux_layout(struct susfs_selinux_code_layout *out)
{
	struct susfs_selinux_code_layout l;
	int rc;

	if (!out)
		return -EINVAL;
	memset(&l, 0, sizeof(l));

	rc = selinux_derive_policy(&l);
	if (rc) {
		SUSFS_LOGI("selinux_layout: policy triple not in the code (%d)\n", rc);
		return rc;
	}
	rc = selinux_derive_context(&l);
	if (rc) {
		SUSFS_LOGI("selinux_layout: struct context not in the code (%d)\n", rc);
		return rc;
	}

	SUSFS_LOGI("selinux_layout: state.policy=%zu sidtab=%zu policydb=%zu "
		   "ctx.len=%zu ctx.str=%zu size=%zu (from code)\n",
		   l.state_policy, l.policy_sidtab, l.policy_policydb,
		   l.ctx_len, l.ctx_str, l.ctx_size);
	*out = l;
	return 0;
}
