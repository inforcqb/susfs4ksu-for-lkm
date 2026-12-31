/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __SUSFS_ARM64_H
#define __SUSFS_ARM64_H

/*
 * The AArch64 instructions this module has to recognise.
 *
 * Two different questions are asked about the word at a function's entry: whether an indirect call
 * may branch here (only 'bti c', 'bti jc' and the PAC words - a wrapper on anything else raises a
 * branch-type exception), and where a branch may be written without taking that pad away (also a
 * plain 'bti' and 'bti j', which restrict nothing but must not be overwritten).  Overwriting one of
 * those is what raised the BTI violation this module shipped once.
 */

#include <linux/compiler.h>
#include <linux/types.h>

#define SUSFS_ARM64_BTI		0xd503241fu
#define SUSFS_ARM64_BTI_C	0xd503245fu
#define SUSFS_ARM64_BTI_J	0xd503249fu
#define SUSFS_ARM64_BTI_JC	0xd50324dfu
#define SUSFS_ARM64_PACIASP	0xd503233fu
#define SUSFS_ARM64_PACIBSP	0xd503237fu

/* Neither is a landing pad: the first ends a function body so a scan cannot walk into the next
 * one, the second is the single `blr x20` invoke_syscall() reaches every __arm64_sys_* through.
 */
#define SUSFS_ARM64_RET		0xd65f03c0u
#define SUSFS_ARM64_BLR_X20	0xd63f0280u

/* Pointer authentication, i.e. an instruction that signs the return address. */
static inline bool susfs_arm64_is_pac(u32 insn)
{
	return insn == SUSFS_ARM64_PACIASP || insn == SUSFS_ARM64_PACIBSP;
}

/* The four words an indirect CALL may branch to, as upstream's fp_has_landing_pad().  A mask would
 * also accept plain 'bti' and 'bti j', and a BLR onto those raises a branch-type exception.
 */
static inline bool susfs_arm64_insn_is_landing_pad(u32 insn)
{
	switch (insn) {
	case SUSFS_ARM64_BTI_C:
	case SUSFS_ARM64_BTI_JC:
		return true;
	default:
		return susfs_arm64_is_pac(insn);
	}
}

/* The words a branch has to step over: the set above plus plain 'bti' and 'bti j'. */
static inline bool susfs_arm64_insn_is_pad(u32 insn)
{
	return insn == SUSFS_ARM64_BTI || insn == SUSFS_ARM64_BTI_J ||
	       susfs_arm64_insn_is_landing_pad(insn);
}

/* The same test against the word at a function's entry, without dereferencing NULL. */
static inline bool susfs_arm64_fn_has_landing_pad(const void *fn)
{
	return fn && susfs_arm64_insn_is_landing_pad(READ_ONCE(*(const u32 *)fn));
}

#ifdef CONFIG_ARM64

#include <asm/cpufeature.h>	/* system_supports_address_auth() */
#include <asm/cputype.h>	/* read_cpuid(ID_AA64ISAR1_EL1) */

/*
 * Take a PAC signature off @addr, using @sp as the signing instruction did.
 *
 * AUTIA recomputes the signature from the modifier and the address, so a value that was never
 * signed comes back mixed rather than unchanged - callers must check the result (see
 * susfs_kp_skip_call()).  The modifier travels in a register instead of moving sp, so an interrupt
 * taken here still sees the stack it interrupted.
 *
 * The instructions are .inst words, not mnemonics: ThinLTO assembles inline asm without
 * -mbranch-protection, so "autia" is refused there even on an image built with
 * CONFIG_ARM64_PTR_AUTH_KERNEL=y.  Signing is 0xDAC10xxx, authenticating 0xDAC11xxx - one bit
 * apart, and swapping them once shipped a "strip" that re-signed the pointer instead.
 * autia x9,x10 = 0xdac11149, autib x9,x10 = 0xdac11549.
 */
static __always_inline unsigned long susfs_arm64_pac_strip_key_a(unsigned long addr,
							 unsigned long sp)
{
	/* Modifier into x10 before the pointer into x9, so neither move can clobber the other. */
	asm volatile("mov\tx10, %1\n"
		     "mov\tx9, %0\n"
		     ".inst\t0xdac11149\n"	/* autia x9, x10 */
		     "mov\t%0, x9"
		     : "+r" (addr), "+r" (sp)
		     :
		     : "x9", "x10", "memory");
	return addr;
}

static __always_inline unsigned long susfs_arm64_pac_strip_key_b(unsigned long addr,
							 unsigned long sp)
{
	asm volatile("mov\tx10, %1\n"
		     "mov\tx9, %0\n"
		     ".inst\t0xdac11549\n"	/* autib x9, x10 */
		     "mov\t%0, x9"
		     : "+r" (addr), "+r" (sp)
		     :
		     : "x9", "x10", "memory");
	return addr;
}

/* The signing words: pacia x9,x10 = 0xdac10149, pacib x9,x10 = 0xdac10549. */
static __always_inline unsigned long susfs_arm64_pac_sign_key_a(unsigned long addr,
							 unsigned long sp)
{
	asm volatile("mov\tx10, %1\n"
		     "mov\tx9, %0\n"
		     ".inst\t0xdac10149\n"	/* pacia x9, x10 */
		     "mov\t%0, x9"
		     : "+r" (addr), "+r" (sp)
		     :
		     : "x9", "x10", "memory");
	return addr;
}

static __always_inline unsigned long susfs_arm64_pac_sign_key_b(unsigned long addr,
							 unsigned long sp)
{
	asm volatile("mov\tx10, %1\n"
		     "mov\tx9, %0\n"
		     ".inst\t0xdac10549\n"	/* pacib x9, x10 */
		     "mov\t%0, x9"
		     : "+r" (addr), "+r" (sp)
		     :
		     : "x9", "x10", "memory");
	return addr;
}

/*
 * Sign one pointer with each key and require the original back - the check that catches a swapped
 * encoding at load.  The register-form PAC words are not in the HINT space, so unlike
 * paciasp/autiasp they are not NOPs on a CPU without FEAT_PAuth: they raise Undefined
 * Instruction (measured on SM-A556E Exynos 1480: "Undefined instruction ... (dac10149)" at the
 * pacia x9, x10 below).  Skip the test unless the CPU reports address authentication through
 * both the kernel capability and ID_AA64ISAR1_EL1.  Returning false leaves the strip paths out
 * of service, which degrades safely.
 */
static __always_inline bool susfs_arm64_pac_selftest(void)
{
	unsigned long sample = (unsigned long)&sample;
	u64 isar1;

	if (!system_supports_address_auth())
		return false;
	isar1 = read_cpuid(ID_AA64ISAR1_EL1);
	if (((isar1 >> 4) & 0xf) == 0 && ((isar1 >> 8) & 0xf) == 0)
		return false;

	return susfs_arm64_pac_strip_key_a(
			susfs_arm64_pac_sign_key_a(sample, sample), sample) == sample &&
	       susfs_arm64_pac_strip_key_b(
			susfs_arm64_pac_sign_key_b(sample, sample), sample) == sample;
}

#else /* !CONFIG_ARM64 */

static __always_inline bool susfs_arm64_pac_selftest(void)
{
	return false;
}

#endif /* CONFIG_ARM64 */

/*
 * Whether this kernel was built with BTI - a property of the build, measured in .text by
 * susfs_rkp.c.  Answers "yes" when the text bounds cannot be resolved.
 */
bool susfs_arm64_kernel_has_bti(void);

#endif /* __SUSFS_ARM64_H */
