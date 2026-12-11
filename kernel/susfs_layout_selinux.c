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
#include <linux/slab.h>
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

/* ---- the entry layer -------------------------------------------------------
 *
 * selinux_inode_setxattr() carries most of it:
 *
 *   ldr  x8, [current, #<cred.security>]
 *   ldrsw x11, [x9]            ; selinux_blob_sizes.lbs_cred (member offset 0)
 *   ldrsw x9, [x9, #8]         ; selinux_blob_sizes.lbs_inode
 *   add  x8, x8, x11           ; cred blob
 *   add  x9, x10, x9           ; inode blob (x10 = inode->i_security)
 *   ldr  w1, [x8, #4]          ; task_security_struct.sid
 *   ldr  w2, [x9, #0x1c]       ; inode_security_struct.sid
 *   ldrh w3, [x9, #0x20]       ; .sclass
 *   ldrb w8, [x9, #0x22]       ; .initialized
 *   ldrb w8, [sbsec, #0x16]    ; .flags, then tbnz #4 -> SBLABEL_MNT
 *
 * inode_doinit_with_dentry() reads superblock_security_struct.sid right after
 * loading sb->s_security, which is where its offset comes from.  isec.lock is
 * the 4-byte-aligned slot right after .initialized (checked against every BTF
 * kernel in the matrix: 5.15/6.1/6.12/6.18 all have lock = init + 2).
 * selinux_blob_sizes.lbs_superblock is folded to 0 by LTO (no instruction reads
 * it), so the module reads a 0-valued slot instead; the value is verified here.
 */

#define ENTRY_INSNS	512

static bool insn_is_ldrsw(u32 i) { return (i & 0xffc00000) == 0xb9800000; }
static bool insn_is_ldr_w(u32 i) { return (i & 0xffc00000) == 0xb9400000; }
static bool insn_is_ldrh(u32 i) { return (i & 0xffc00000) == 0x79400000; }
static bool insn_is_ldrb(u32 i) { return (i & 0xffc00000) == 0x39400000; }
static bool insn_is_str_w(u32 i) { return (i & 0xffc00000) == 0xb9000000; }
static bool insn_is_tbnz(u32 i) { return (i & 0x7f000000) == 0x37000000; }
static bool insn_is_add_reg(u32 i) { return (i & 0xffe00000) == 0x8b000000; }

static u32 insn_tbz_bit(u32 i) { return (i >> 19) & 0x1f; }
static u32 insn_rm_sh(u32 i) { return (i >> 16) & 0x1f; }

static u32 *selinux_ins_entry;


/* adrp Rd, label: the immediate is in 4 KiB units, relative to the page of
 * the instruction. */
static bool insn_is_adrp_insn(u32 i) { return (i & 0x9f000000) == 0x90000000; }
static s64 insn_adrp_imm(u32 i)
{
	s64 imm = (((i >> 5) & 0x7ffff) << 2) | ((i >> 29) & 0x3);

	if (imm & (1LL << 20))
		imm -= (1LL << 21);
	return imm;
}
/* Does @i write GPR @r?  Loads, adds, moves and selects do; stores do not. */
static bool insn_writes_gpr(u32 i, u32 r)
{
	if (insn_rd(i) != r)
		return false;
	return insn_is_ldr_imm(i) || insn_is_ldr_w(i) || insn_is_ldrh(i) ||
	       insn_is_ldrb(i) || insn_is_ldrsw(i) || insn_is_add_imm(i) ||
	       insn_is_add_reg(i) || insn_is_mov(i) ||
	       (i & 0xffe00c00) == 0x9a800000;	/* csel */
}

int susfs_code_selinux_entry(struct susfs_selinux_entry_layout *out)
{
	unsigned long fn = find_kernel_symbol_exact_any("selinux_inode_setxattr");
	unsigned long fn2 = find_kernel_symbol_exact_any("inode_doinit_with_dentry");
	unsigned long blob = find_kernel_symbol_exact_any("selinux_blob_sizes");
	struct susfs_selinux_entry_layout l;
	u32 *ins;
	u32 cred_regs[4], isec_regs[4];
	int ncred = 0, nisec = 0;
	struct {
		size_t off;
		size_t src_off;
		u32 val_reg;
		u32 base_reg;
		u32 alias_reg;
		int load_pos;
		int add_pos;
		bool inode;
	} cand[8];
	int ncand = 0;
	size_t sbsec_load = 0, sb_off = 0;
	int n, i;

	if (!out)
		return -EINVAL;
	if (!fn || !fn2 || !blob)
		return -ENOENT;
	memset(&l, 0, sizeof(l));

	ins = selinux_ins_entry;
	if (!ins) {
		ins = kzalloc(ENTRY_INSNS * sizeof(*ins), GFP_KERNEL);
		if (!ins)
			return -ENOMEM;
		selinux_ins_entry = ins;
	}
	if (copy_code(fn, ins, ENTRY_INSNS * sizeof(*ins)))
		return -EFAULT;

	/* Find &selinux_blob_sizes and the ldrsw loads taken off it.  The
	 * register is followed from its adrp, through any add, and the walk
	 * ends at the first write to it: a load in the same window that is not
	 * based on that register is not a blob member. */
	for (n = 0; n < ENTRY_INSNS && ncand < 4; n++) {
		u32 in = ins[n];
		u32 r;
		s64 known;
		unsigned long pc_page;
		int j;

		if (!insn_is_adrp_insn(in))
			continue;
		pc_page = (fn + (unsigned long)n * 4) & ~0xfffUL;
		if ((s64)pc_page + insn_adrp_imm(in) * 4096 !=
		    (s64)(blob & ~0xfffUL))
			continue;
		r = insn_rd(in);
		known = (s64)(blob & ~0xfffUL);
		for (j = n + 1; j < ENTRY_INSNS && j <= n + 24; j++) {
			u32 a = ins[j];

			if (insn_is_add_imm(a) && insn_rd(a) == r &&
			    insn_rn(a) == r) {
				known += insn_imm12(a);
				continue;
			}
			if (insn_is_ldrsw(a) && insn_rn(a) == r) {
				s64 off = known + (s64)insn_imm12(a) * 4 -
					  (s64)blob;

				if (off >= 0 && off <= 0x40 && !(off & 3)) {
					cand[ncand].off = (size_t)off;
					cand[ncand].val_reg = insn_rd(a);
					cand[ncand].load_pos = j;
					ncand++;
				}
				if (insn_rd(a) == r)
					break;	/* the base itself was reused */
				continue;
			}
			if (insn_writes_gpr(a, r))
				break;
		}
	}

	/* Each loaded member offset is added to a blob pointer; the add's source
	 * is where the module's own cred/inode pointer came from, and its dest
	 * is the register the fields are read off. */
	for (i = 0; i < ncand; i++) {
		int k;

		for (k = cand[i].load_pos + 1;
		     k < ENTRY_INSNS && k <= cand[i].load_pos + 12; k++) {
			u32 a = ins[k];
			u32 d, m, s;
			int q;

			if (!insn_is_add_reg(a)) {
				if (insn_writes_gpr(a, cand[i].val_reg))
					break;
				continue;
			}
			m = insn_rm_sh(a);
			if (m != cand[i].val_reg)
				continue;
			d = insn_rd(a);
			s = insn_rn(a);
			cand[i].base_reg = d;
			cand[i].add_pos = k;
			/* The blob pointer can be copied before its fields are
			 * read: "csel x8, xzr, x9, eq" on both 5.10 KMIs. */
			{
				int q2;

				for (q2 = k + 1; q2 < ENTRY_INSNS && q2 <= k + 8; q2++) {
					u32 c = ins[q2];

					if ((c & 0xffe00c00) == 0x9a800000 &&
					    insn_rn(c) == 31 &&
					    insn_rm_sh(c) == d) {
						cand[i].alias_reg = insn_rd(c);
						break;
					}
				}
			}
			/* cred.security is the load that produced the source */
			for (q = k - 1; q >= 0 && q >= k - 8; q--) {
				if (insn_is_ldr_imm(ins[q]) &&
				    insn_rd(ins[q]) == s) {
					cand[i].src_off = insn_imm12(ins[q]) * 8;
					break;
				}
			}
			break;
		}
	}

	/* Classify by the fields its own add is immediately followed by: the
	 * inode blob has half/byte fields, the cred blob only the u32 sid. */
	for (i = 0; i < ncand; i++) {
		int q;

		if (!cand[i].base_reg)
			continue;
		for (q = cand[i].add_pos + 1;
		     q < ENTRY_INSNS && q <= cand[i].add_pos + 10; q++) {
			u32 a = ins[q];
			u32 rn = insn_rn(a);

			if (rn != cand[i].base_reg && rn != cand[i].alias_reg)
				continue;
			if (insn_is_ldrh(a) || insn_is_ldrb(a)) {
				cand[i].inode = true;
				break;
			}
		}
	}

	for (i = 0; i < ncand; i++) {
		if (!cand[i].base_reg)
			continue;
		if (cand[i].inode) {
			if (!nisec) {
				l.lbs_inode = cand[i].off;
				isec_regs[nisec++] = cand[i].base_reg;
				if (cand[i].alias_reg)
					isec_regs[nisec++] = cand[i].alias_reg;
			} else if (cand[i].off == l.lbs_inode) {
				/* 5.10.245 reads initialized off a second copy of
				 * the same blob pointer; keep the extra register. */
				if (nisec < (int)ARRAY_SIZE(isec_regs))
					isec_regs[nisec++] = cand[i].base_reg;
				if (cand[i].alias_reg &&
				    nisec < (int)ARRAY_SIZE(isec_regs))
					isec_regs[nisec++] = cand[i].alias_reg;
			}
		} else if (!ncred) {
			l.lbs_cred = cand[i].off;
			cred_regs[ncred++] = cand[i].base_reg;
			l.cred_security = cand[i].src_off;
		}
	}

	if (!nisec || !ncred) {
		SUSFS_LOGI("selinux_layout: blob chains inode=%d cred=%d\n",
			   nisec, ncred);
		return -ENOENT;
	}

	/* Fields off the blobs. */
	for (n = 0; n < ENTRY_INSNS; n++) {
		u32 in = ins[n];
		u32 rn = insn_rn(in);

		for (i = 0; i < ncred; i++) {
			if (rn != cred_regs[i])
				continue;
			if (insn_is_ldr_w(in) && !l.tsec_sid &&
			    insn_imm12(in) * 4 < 0x10)
				l.tsec_sid = insn_imm12(in) * 4;
		}
		for (i = 0; i < nisec; i++) {
			if (rn != isec_regs[i])
				continue;
			/* The inode blob's fields sit after its two pointers, so
			 * anything below 0x10 belongs to the cred blob sharing
			 * this register. */
			if (insn_is_ldr_w(in) && !l.isec_sid &&
			    insn_imm12(in) * 4 >= 0x10 && insn_imm12(in) * 4 < 0x40)
				l.isec_sid = insn_imm12(in) * 4;
			if (insn_is_ldrh(in) && !l.isec_sclass &&
			    insn_imm12(in) * 2 >= 0x10 && insn_imm12(in) * 2 < 0x40)
				l.isec_sclass = insn_imm12(in) * 2;
			if (insn_is_ldrb(in) && !l.isec_init &&
			    insn_imm12(in) >= 0x10 && insn_imm12(in) < 0x40)
				l.isec_init = insn_imm12(in);
		}
		/* .initialized is "if (isec->initialized == 1)": on 5.10.245
		 * the check runs on a second copy of the blob pointer, so the
		 * pattern rather than the register identifies it. */
		if (!l.isec_init && insn_is_ldrb(in) && insn_imm12(in) < 0x40 &&
		    n + 1 < ENTRY_INSNS) {
			u32 c = ins[n + 1];

			if ((c & 0xffc00000) == 0x71000000 && (c & 0x1f) == 31 &&
			    insn_rn(c) == insn_rd(in) && insn_imm12(c) == 1)
				l.isec_init = insn_imm12(in);
		}
	}
	if (!l.tsec_sid || !l.isec_sid || !l.isec_sclass || !l.isec_init) {
		SUSFS_LOGI("selinux_layout: blob fields tsec=%zu sid=%zu sclass=%zu init=%zu\n",
			   l.tsec_sid, l.isec_sid, l.isec_sclass, l.isec_init);
		return -EINVAL;
	}

	/* sbsec.flags: a byte/halfword load followed by tbnz #4 (SBLABEL_MNT).
	 * 5.10.252 reads it as a byte, 5.10.245 as a u16 (immediate scaled by 2). */
	for (n = 0; n + 1 < ENTRY_INSNS; n++) {
		u32 in = ins[n];
		u32 rd = insn_rd(in);
		u32 fl;

		if (insn_is_ldrb(in))
			fl = insn_imm12(in);
		else if (insn_is_ldrh(in))
			fl = insn_imm12(in) * 2;
		else
			continue;
		if (fl > 0x40)
			continue;
		if (insn_is_tbnz(ins[n + 1]) && insn_rd(ins[n + 1]) == rd &&
		    insn_tbz_bit(ins[n + 1]) == 4) {
			u32 rn = insn_rn(in);
			int j;

			l.sbsec_flags = fl;
			/* Where sbsec came from (sb->s_security), and where that sb
			 * came from (inode->i_sb): inode_doinit_with_dentry reads
			 * sid through the same two loads. */
			for (j = n - 1; j >= 0 && j >= n - 6; j--) {
				if (insn_is_ldr_imm(ins[j]) && insn_rd(ins[j]) == rn) {
					u32 sbreg = insn_rn(ins[j]);
					int j2;

					sbsec_load = insn_imm12(ins[j]) * 8;
					for (j2 = j - 1; j2 >= 0 && j2 >= j - 6; j2--) {
						if (insn_is_ldr_imm(ins[j2]) &&
						    insn_rd(ins[j2]) == sbreg) {
							sb_off = insn_imm12(ins[j2]) * 8;
							break;
						}
					}
					break;
				}
			}
			break;
		}
	}
	if (!l.sbsec_flags) {
		SUSFS_LOGI("selinux_layout: no sbsec.flags (SBLABEL check not found)\n");
		return -EINVAL;
	}

	/* sbsec.sid: superblock_security_struct is written by
	 * selinux_set_mnt_opts(), and the only word store to it is the sid.
	 * The read-based walk below is a fallback for kernels where that
	 * function is not in kallsyms. */
	if (sbsec_load) {
		unsigned long fn3 =
			find_kernel_symbol_exact_any("selinux_set_mnt_opts");

		if (fn3 && !copy_code(fn3, ins, ENTRY_INSNS * sizeof(*ins))) {
			for (n = 0; n < ENTRY_INSNS; n++) {
				u32 in = ins[n];
				u32 rd = insn_rd(in);
				int k;

				if (!insn_is_ldr_imm(in) ||
				    insn_imm12(in) * 8 != sbsec_load)
					continue;
				for (k = n + 1; k < ENTRY_INSNS && k <= n + 480; k++) {
					u32 b = ins[k];

					if (insn_is_str_w(b) && insn_rn(b) == rd &&
					    insn_imm12(b) * 4 < 0x20) {
						l.sbsec_sid = insn_imm12(b) * 4;
						break;
					}
					if (insn_writes_gpr(b, rd))
						break;
				}
				if (l.sbsec_sid)
					break;
			}
		}
	}

	if (!l.sbsec_sid && sbsec_load) {
		if (copy_code(fn2, ins, ENTRY_INSNS * sizeof(*ins)))
			return -EFAULT;
		for (n = 0; n + 1 < ENTRY_INSNS; n++) {
			u32 in = ins[n];
			u32 rd = insn_rd(in);
			int k;

			/* the inode->i_sb load ... */
			if (!sb_off || !insn_is_ldr_imm(in) ||
			    insn_imm12(in) * 8 != sb_off)
				continue;
			/* ... then the s_security load off it ... */
			for (k = n + 1; k <= n + 8 && k < ENTRY_INSNS; k++) {
				u32 b = ins[k];
				u32 rd2;

				if (!insn_is_ldr_imm(b) || insn_rn(b) != rd ||
				    insn_imm12(b) * 8 != sbsec_load)
					continue;
				rd2 = insn_rd(b);
				/* ... then the word read far below. */
				{
					int m;

					for (m = k + 1; m < ENTRY_INSNS && m <= k + 300; m++) {
						u32 c = ins[m];

						if (insn_is_ldr_w(c) && insn_rn(c) == rd2 &&
						    insn_imm12(c) * 4 < 0x20) {
							l.sbsec_sid = insn_imm12(c) * 4;
							break;
						}
					}
				}
				if (l.sbsec_sid)
					break;
			}
			if (l.sbsec_sid)
				break;
		}
	}
	if (!l.sbsec_sid) {
		SUSFS_LOGI("selinux_layout: no sbsec.sid (flags=%zu load=%zu)\n",
			   l.sbsec_flags, sbsec_load);
		return -EINVAL;
	}

	l.isec_lock = ALIGN(l.isec_init + 1, 4);
	/* LTO folded lbs_superblock to 0; read a slot whose value is 0 and verify. */
	l.lbs_superblock = l.lbs_cred;
	{
		int val;

		if (copy_from_kernel_nofault(&val, (void *)(blob + l.lbs_superblock),
					     sizeof(val)) || val != 0) {
			SUSFS_LOGI("selinux_layout: lbs slot %zu does not read 0\n",
				   l.lbs_superblock);
			return -EINVAL;
		}
	}

	if (!l.cred_security || !l.tsec_sid || !l.isec_sid ||
	    l.isec_sclass <= l.isec_sid || l.isec_init <= l.isec_sclass ||
	    l.isec_lock <= l.isec_init) {
		SUSFS_LOGI("selinux_layout: entry incomplete cred=%zu tsec=%zu "
			   "isec=%zu sclass=%zu init=%zu lock=%zu\n",
			   l.cred_security, l.tsec_sid, l.isec_sid,
			   l.isec_sclass, l.isec_init, l.isec_lock);
		return -EINVAL;
	}

	SUSFS_LOGI("selinux_layout: entry cred=%zu tsec.sid=%zu isec.sid=%zu "
		   "sclass=%zu init=%zu lock=%zu sbsec.flags=%zu sid=%zu "
		   "lbs.cred=%zu inode=%zu sb=%zu (from code)\n",
		   l.cred_security, l.tsec_sid, l.isec_sid, l.isec_sclass,
		   l.isec_init, l.isec_lock, l.sbsec_flags, l.sbsec_sid,
		   l.lbs_cred, l.lbs_inode, l.lbs_superblock);
	*out = l;
	return 0;
}
