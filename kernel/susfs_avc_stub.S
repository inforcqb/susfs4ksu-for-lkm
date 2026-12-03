/* SPDX-License-Identifier: GPL-2.0 */
/*
 * susfs_avc_stub.S - PAC-safe entry stub for the slow_avc_audit hook.
 *
 * The entry signs its return address (paciasp) and the audit report is built from the
 * actor fields the caller passed in x0-x7.  A C wrapper would build its own frame and
 * the autiasp in the body would then authenticate the wrapper's frame (the FPAC class of
 * panic); the wrapper also cannot hand the consumer's field changes back to the original
 * call.  This stub keeps the caller's SP/LR: it saves x0-x18/x30 into its own window,
 * runs the C decision over the saved arguments, and either returns directly (deny) or
 * jumps into the trampoline (allow).  The decision writes its (possibly adjusted) fields
 * back into the saved window, so the restore hands the original call the consumer's view.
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

	.globl	susfs_avc_stub
	.type	susfs_avc_stub, %function
susfs_avc_stub:
	SUSFS_SAVE_REGS()
	mov	x0, sp			/* the saved argument window */
	bl	susfs_avc_decide
	cbnz	w0, .Ldeny
	SUSFS_RESTORE_REGS()
	ldr	x16, =susfs_avc_tramp
	ldr	x16, [x16]
	ret	x16
.Ldeny:
	/* deny: no need to restore the arguments, only LR and the stack */
	ldr	x30, [sp, #144]
	add	sp, sp, #160
	ret
	.size	susfs_avc_stub, . - susfs_avc_stub

	.bss
	.align	3
	.globl	susfs_avc_tramp
susfs_avc_tramp:
	.quad	0
