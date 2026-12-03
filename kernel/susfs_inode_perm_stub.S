/* SPDX-License-Identifier: GPL-2.0 */
/*
 * susfs_inode_perm_stub.S - PAC-safe entry stub for the inode_permission hook.
 *
 * The entry signs its return address (paciasp) on the DDK trees, and sus_path has to
 * answer -ENOENT for a hidden inode before the LSM chain runs.  A C wrapper would replay
 * paciasp with its own SP/LR (FPAC); this stub keeps the caller's SP/LR and only passes
 * the saved arguments to the C decision.  The allow path restores every register and
 * jumps into the trampoline; the deny path returns the decision's value directly (w0).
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

	.globl	susfs_inode_perm_stub
	.type	susfs_inode_perm_stub, %function
susfs_inode_perm_stub:
	SUSFS_SAVE_REGS()
	mov	x0, sp			/* the saved argument window */
	bl	susfs_inode_perm_decide
	cbz	w0, .Lallow		/* 0 = no opinion, run the original */
	/* deny: w0 already carries the answer (e.g. -ENOENT), only LR/SP need fixing */
	ldr	x30, [sp, #144]
	add	sp, sp, #160
	ret
.Lallow:
	SUSFS_RESTORE_REGS()
	ldr	x16, =susfs_inode_perm_tramp
	ldr	x16, [x16]
	ret	x16
	.size	susfs_inode_perm_stub, . - susfs_inode_perm_stub

	.bss
	.align	3
	.globl	susfs_inode_perm_tramp
susfs_inode_perm_tramp:
	.quad	0
