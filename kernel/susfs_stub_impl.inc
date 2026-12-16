/* SPDX-License-Identifier: GPL-2.0 */
/*
 * susfs_stub_impl.inc - the one entry-stub body, expanded once per hook by susfs_stub.S.
 *
 * The caller defines the parameters below, #includes this file, and #undefs them.  The
 * preprocessor turns the STUB_SAVE bitmap into stores/loads for exactly those registers,
 * so the runtime never tests a bitmap and each hook pays only for what it declared.
 *
 * Parameters:
 *   STUB_NAME      symbol to emit
 *   STUB_KIND      STUB_KIND_ENTRY | STUB_KIND_RET
 *   STUB_DECIDE    C decision function
 *   STUB_TRAMP     trampoline pointer variable (defined here in .bss)
 *   STUB_SAVE      save-set template (HK_SAVE_*)
 *   STUB_DENY      DENY_W0 (return the decision's value) | DENY_IMM (return a constant)
 *   STUB_DENY_IMM  constant for DENY_IMM
 *
 * Decision contract (the template and the hand-written susfs_lookup_stub.S must agree):
 *   - ENTRY: the decision runs before the body with the saved arguments; 0 restores them
 *     and jumps into the trampoline, non-zero denies and the stub returns the decision's
 *     value (DENY_W0) or STUB_DENY_IMM.
 *   - RET: the body already ran; saved[20] holds its return value, and the decision's
 *     return value becomes the caller's.  The stub never reloads saved[20] afterwards.
 *
 * Layout: xN is always saved at offset N*8 (x30 at 152), so a template never changes the
 * offsets; the entry window is 160 bytes, the ret window 176 (the extra 16 hold the
 * original return value at 160).  Only the number of instructions varies with the set.
 */

/* .L labels are file scoped in the assembler, so every expansion needs its own */
#define CAT_(a, b) a##b
#define CAT(a, b) CAT_(a, b)
#define DENY_LABEL CAT(STUB_NAME, _deny)
#define ALLOW_LABEL CAT(STUB_NAME, _allow)

	.text
	.globl	STUB_NAME
	.type	STUB_NAME, %function
STUB_NAME:
#if STUB_KIND == STUB_KIND_ENTRY
	sub	sp, sp, #160
#if STUB_SAVE & HK_REG_X0
	str	x0, [sp, #0]
#endif
#if STUB_SAVE & HK_REG_X1
	str	x1, [sp, #8]
#endif
#if STUB_SAVE & HK_REG_X2
	str	x2, [sp, #16]
#endif
#if STUB_SAVE & HK_REG_X3
	str	x3, [sp, #24]
#endif
#if STUB_SAVE & HK_REG_X4
	str	x4, [sp, #32]
#endif
#if STUB_SAVE & HK_REG_X5
	str	x5, [sp, #40]
#endif
#if STUB_SAVE & HK_REG_X6
	str	x6, [sp, #48]
#endif
#if STUB_SAVE & HK_REG_X7
	str	x7, [sp, #56]
#endif
#if STUB_SAVE & HK_REG_X8
	str	x8, [sp, #64]
#endif
#if STUB_SAVE & HK_REG_X9
	str	x9, [sp, #72]
#endif
#if STUB_SAVE & HK_REG_X10
	str	x10, [sp, #80]
#endif
#if STUB_SAVE & HK_REG_X11
	str	x11, [sp, #88]
#endif
#if STUB_SAVE & HK_REG_X12
	str	x12, [sp, #96]
#endif
#if STUB_SAVE & HK_REG_X13
	str	x13, [sp, #104]
#endif
#if STUB_SAVE & HK_REG_X14
	str	x14, [sp, #112]
#endif
#if STUB_SAVE & HK_REG_X15
	str	x15, [sp, #120]
#endif
#if STUB_SAVE & HK_REG_X16
	str	x16, [sp, #128]
#endif
#if STUB_SAVE & HK_REG_X17
	str	x17, [sp, #136]
#endif
#if STUB_SAVE & HK_REG_X18
	str	x18, [sp, #144]
#endif
	str	x30, [sp, #152]
	mov	x0, sp
	bl	STUB_DECIDE
	/* Test the decision's answer BEFORE applying a deny constant: DENY_IMM=0
	 * is a valid deny value (s_show/m_show) and must not turn into "allow". */
	cbz	w0, ALLOW_LABEL
#if STUB_DENY == DENY_IMM
	mov	w0, #STUB_DENY_IMM
#endif
	b	DENY_LABEL
ALLOW_LABEL:
#if STUB_SAVE & HK_REG_X0
	ldr	x0, [sp, #0]
#endif
#if STUB_SAVE & HK_REG_X1
	ldr	x1, [sp, #8]
#endif
#if STUB_SAVE & HK_REG_X2
	ldr	x2, [sp, #16]
#endif
#if STUB_SAVE & HK_REG_X3
	ldr	x3, [sp, #24]
#endif
#if STUB_SAVE & HK_REG_X4
	ldr	x4, [sp, #32]
#endif
#if STUB_SAVE & HK_REG_X5
	ldr	x5, [sp, #40]
#endif
#if STUB_SAVE & HK_REG_X6
	ldr	x6, [sp, #48]
#endif
#if STUB_SAVE & HK_REG_X7
	ldr	x7, [sp, #56]
#endif
#if STUB_SAVE & HK_REG_X8
	ldr	x8, [sp, #64]
#endif
#if STUB_SAVE & HK_REG_X9
	ldr	x9, [sp, #72]
#endif
#if STUB_SAVE & HK_REG_X10
	ldr	x10, [sp, #80]
#endif
#if STUB_SAVE & HK_REG_X11
	ldr	x11, [sp, #88]
#endif
#if STUB_SAVE & HK_REG_X12
	ldr	x12, [sp, #96]
#endif
#if STUB_SAVE & HK_REG_X13
	ldr	x13, [sp, #104]
#endif
#if STUB_SAVE & HK_REG_X14
	ldr	x14, [sp, #112]
#endif
#if STUB_SAVE & HK_REG_X15
	ldr	x15, [sp, #120]
#endif
#if STUB_SAVE & HK_REG_X16
	ldr	x16, [sp, #128]
#endif
#if STUB_SAVE & HK_REG_X17
	ldr	x17, [sp, #136]
#endif
#if STUB_SAVE & HK_REG_X18
	ldr	x18, [sp, #144]
#endif
	/* The trampoline replays the target and returns through x30, so restore the
	 * caller's LR that bl STUB_DECIDE overwrote, exactly like the deny path. */
	ldr	x30, [sp, #152]
	ldr	x16, =STUB_TRAMP
	ldr	x16, [x16]
	add	sp, sp, #160
	ret	x16
DENY_LABEL:
	ldr	x30, [sp, #152]
	add	sp, sp, #160
	ret
#else /* STUB_KIND_RET */
	sub	sp, sp, #176
#if STUB_SAVE & HK_REG_X0
	str	x0, [sp, #0]
#endif
#if STUB_SAVE & HK_REG_X1
	str	x1, [sp, #8]
#endif
#if STUB_SAVE & HK_REG_X2
	str	x2, [sp, #16]
#endif
#if STUB_SAVE & HK_REG_X3
	str	x3, [sp, #24]
#endif
#if STUB_SAVE & HK_REG_X4
	str	x4, [sp, #32]
#endif
#if STUB_SAVE & HK_REG_X5
	str	x5, [sp, #40]
#endif
#if STUB_SAVE & HK_REG_X6
	str	x6, [sp, #48]
#endif
#if STUB_SAVE & HK_REG_X7
	str	x7, [sp, #56]
#endif
#if STUB_SAVE & HK_REG_X18
	str	x18, [sp, #144]
#endif
	str	x30, [sp, #152]
	ldr	x16, =STUB_TRAMP
	ldr	x16, [x16]
	blr	x16
	/* The decision runs over the saved window with the original return value in
	 * saved[20], and its own return value is what the caller gets: this is the same
	 * contract as the hand-written stubs in susfs_lookup_stub.S, so one decide works
	 * with either stub.  Do not reload saved[20] here: that would silently discard
	 * the rewrite and make the ret hook a pass-through. */
	str	x0, [sp, #160]
	mov	x0, sp
	bl	STUB_DECIDE
	ldr	x30, [sp, #152]
	add	sp, sp, #176
	ret
#endif
	.size	STUB_NAME, . - STUB_NAME

	.bss
	.align	3
	.globl	STUB_TRAMP
STUB_TRAMP:
	.quad	0
