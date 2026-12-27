/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Return-hook stubs: run the original body first, store its return value in saved[20],
 * then let the C decide return the value the caller receives.  The decide's return value
 * is the contract (the same one susfs_stub_impl.inc's RET branch implements); saved[20]
 * is the input, not the output, so a stub must not reload it after the decide returns.
 */

	.macro	SUSFS_SAVE_ARGS
	sub	sp, sp, #176
	stp	x0,  x1,  [sp, #0]
	stp	x2,  x3,  [sp, #16]
	stp	x4,  x5,  [sp, #32]
	stp	x6,  x7,  [sp, #48]
	stp	x8,  x9,  [sp, #64]
	stp	x10, x11, [sp, #80]
	stp	x12, x13, [sp, #96]
	stp	x14, x15, [sp, #112]
	stp	x16, x17, [sp, #128]
	stp	x18, x30, [sp, #144]
	.endm

	.text

	.globl	susfs_path_lookupat_stub
	.type	susfs_path_lookupat_stub, %function
susfs_path_lookupat_stub:
	SUSFS_SAVE_ARGS
	ldr	x16, =susfs_path_lookupat_tramp
	ldr	x16, [x16]
	blr	x16
	str	x0, [sp, #160]
	mov	x0, sp
	bl	susfs_path_lookupat_decide
	ldr	x30, [sp, #152]
	add	sp, sp, #176
	ret
	.size	susfs_path_lookupat_stub, . - susfs_path_lookupat_stub

	.globl	susfs_filename_lookup_stub
	.type	susfs_filename_lookup_stub, %function
susfs_filename_lookup_stub:
	SUSFS_SAVE_ARGS
	ldr	x16, =susfs_filename_lookup_tramp
	ldr	x16, [x16]
	blr	x16
	str	x0, [sp, #160]
	mov	x0, sp
	bl	susfs_filename_lookup_decide
	ldr	x30, [sp, #152]
	add	sp, sp, #176
	ret
	.size	susfs_filename_lookup_stub, . - susfs_filename_lookup_stub

	.globl	susfs_path_openat_stub
	.type	susfs_path_openat_stub, %function
susfs_path_openat_stub:
	SUSFS_SAVE_ARGS
	ldr	x16, =susfs_path_openat_tramp
	ldr	x16, [x16]
	blr	x16
	str	x0, [sp, #160]
	mov	x0, sp
	bl	susfs_path_openat_decide
	ldr	x30, [sp, #152]
	add	sp, sp, #176
	ret
	.size	susfs_path_openat_stub, . - susfs_path_openat_stub

	/* user_path_at_empty()/user_path_at() and filename_parentat()/
	 * __filename_parentat() return int on the trees this hook serves; the
	 * decide narrows the low 32 bits and translates -ENOTDIR to -ENOENT
	 * only when the path names a hidden inode. */
	.globl	susfs_user_path_at_empty_stub
	.type	susfs_user_path_at_empty_stub, %function
susfs_user_path_at_empty_stub:
	SUSFS_SAVE_ARGS
	ldr	x16, =susfs_user_path_at_empty_tramp
	ldr	x16, [x16]
	blr	x16
	str	x0, [sp, #160]
	mov	x0, sp
	bl	susfs_user_path_at_empty_decide
	ldr	x30, [sp, #152]
	add	sp, sp, #176
	ret
	.size	susfs_user_path_at_empty_stub, . - susfs_user_path_at_empty_stub

	.globl	susfs_user_path_at_stub
	.type	susfs_user_path_at_stub, %function
susfs_user_path_at_stub:
	SUSFS_SAVE_ARGS
	ldr	x16, =susfs_user_path_at_tramp
	ldr	x16, [x16]
	blr	x16
	str	x0, [sp, #160]
	mov	x0, sp
	bl	susfs_user_path_at_decide
	ldr	x30, [sp, #152]
	add	sp, sp, #176
	ret
	.size	susfs_user_path_at_stub, . - susfs_user_path_at_stub

	.globl	susfs_filename_parentat_stub
	.type	susfs_filename_parentat_stub, %function
susfs_filename_parentat_stub:
	SUSFS_SAVE_ARGS
	ldr	x16, =susfs_filename_parentat_tramp
	ldr	x16, [x16]
	blr	x16
	str	x0, [sp, #160]
	mov	x0, sp
	bl	susfs_filename_parentat_decide
	ldr	x30, [sp, #152]
	add	sp, sp, #176
	ret
	.size	susfs_filename_parentat_stub, . - susfs_filename_parentat_stub

	.globl	susfs_filename_parentat7_stub
	.type	susfs_filename_parentat7_stub, %function
susfs_filename_parentat7_stub:
	SUSFS_SAVE_ARGS
	ldr	x16, =susfs_filename_parentat7_tramp
	ldr	x16, [x16]
	blr	x16
	str	x0, [sp, #160]
	mov	x0, sp
	bl	susfs_filename_parentat7_decide
	ldr	x30, [sp, #152]
	add	sp, sp, #176
	ret
	.size	susfs_filename_parentat7_stub, . - susfs_filename_parentat7_stub

	.globl	susfs_do_open_execat_stub
	.type	susfs_do_open_execat_stub, %function
susfs_do_open_execat_stub:
	SUSFS_SAVE_ARGS
	ldr	x16, =susfs_do_open_execat_tramp
	ldr	x16, [x16]
	blr	x16
	str	x0, [sp, #160]
	mov	x0, sp
	bl	susfs_do_open_execat_decide
	ldr	x30, [sp, #152]
	add	sp, sp, #176
	ret
	.size	susfs_do_open_execat_stub, . - susfs_do_open_execat_stub

	/* __arm64_sys_newuname is a PAC entry too; the C wrapper form cannot be
	 * used on it, so the uname spoof takes the same return-hook route: run
	 * the original, then rewrite the user buffer from the decision. */
	.globl	susfs_uname_stub
	.type	susfs_uname_stub, %function
susfs_uname_stub:
	SUSFS_SAVE_ARGS
	ldr	x16, =susfs_uname_tramp
	ldr	x16, [x16]
	blr	x16
	str	x0, [sp, #160]
	mov	x0, sp
	bl	susfs_uname_decide
	ldr	x30, [sp, #152]
	add	sp, sp, #176
	ret
	.size	susfs_uname_stub, . - susfs_uname_stub

	.bss
	.align	3
	.globl	susfs_path_lookupat_tramp
susfs_path_lookupat_tramp:
	.quad	0
	.globl	susfs_filename_lookup_tramp
susfs_filename_lookup_tramp:
	.quad	0
	.globl	susfs_path_openat_tramp
susfs_path_openat_tramp:
	.quad	0
	.globl	susfs_uname_tramp
susfs_uname_tramp:
	.quad	0
	.globl	susfs_user_path_at_empty_tramp
susfs_user_path_at_empty_tramp:
	.quad	0
	.globl	susfs_user_path_at_tramp
susfs_user_path_at_tramp:
	.quad	0
	.globl	susfs_filename_parentat_tramp
susfs_filename_parentat_tramp:
	.quad	0
	.globl	susfs_filename_parentat7_tramp
susfs_filename_parentat7_tramp:
	.quad	0
	.globl	susfs_do_open_execat_tramp
susfs_do_open_execat_tramp:
	.quad	0
