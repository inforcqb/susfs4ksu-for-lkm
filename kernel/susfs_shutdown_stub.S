/* SPDX-License-Identifier: GPL-2.0 */
/*
 * susfs_shutdown_stub.S - PAC-safe entry stub for the generic_shutdown_super hook.
 *
 * generic_shutdown_super starts with a PAC prologue on the DDK trees, and the entry is
 * also shared with a kprobe on some devices: a C wrapper would replay paciasp with its
 * own SP/LR (measured elsewhere as "Oops - FPAC"), and it cannot be installed after a
 * BRK either.  The stub is entered with the target's own SP and LR, saves every
 * caller-saved register, runs the C consumers (which are allowed to sleep - that is the
 * whole point of not using a kprobe here), restores them and jumps into the trampoline,
 * which replays the original prologue.
 */

#define SUSFS_SAVE_REGS()					\
	sub	sp, sp, #160;					\
	stp	x0,  x1,  [sp, #0];				\
	stp	x2,  x3,  [sp, #16];				\
	stp	x4,  x5,  [sp, #32];				\
	stp	x6,  x7,  [sp, #48];				\
	stp	x8,  x9,  [sp, #64];				\
	stp	x10, x11, [sp, #80];				\
	stp	x12, x13, [sp, #96];				\
	stp	x14, x15, [sp, #112];				\
	stp	x16, x17, [sp, #128];				\
	stp	x18, x30, [sp, #144]

#define SUSFS_RESTORE_REGS()					\
	ldp	x0,  x1,  [sp, #0];				\
	ldp	x2,  x3,  [sp, #16];				\
	ldp	x4,  x5,  [sp, #32];				\
	ldp	x6,  x7,  [sp, #48];				\
	ldp	x8,  x9,  [sp, #64];				\
	ldp	x10, x11, [sp, #80];				\
	ldp	x12, x13, [sp, #96];				\
	ldp	x14, x15, [sp, #112];				\
	ldp	x16, x17, [sp, #128];				\
	ldp	x18, x30, [sp, #144];				\
	add	sp, sp, #160

	.text

	.globl	susfs_shutdown_super_stub
	.type	susfs_shutdown_super_stub, %function
susfs_shutdown_super_stub:
	SUSFS_SAVE_REGS()
	ldr	x0, [sp, #0]		/* the saved sb argument */
	bl	susfs_shutdown_super_decide
	SUSFS_RESTORE_REGS()
	ldr	x16, =susfs_shutdown_super_tramp
	ldr	x16, [x16]
	ret	x16
	.size	susfs_shutdown_super_stub, . - susfs_shutdown_super_stub

	.bss
	.align	3
	.globl	susfs_shutdown_super_tramp
susfs_shutdown_super_tramp:
	.quad	0
