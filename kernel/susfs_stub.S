/* SPDX-License-Identifier: GPL-2.0 */
/*
 * susfs_stub.S - every inline entry stub, expanded from one template (susfs_stub_impl.inc).
 *
 * The table below is the whole contract: one line per hook names the decision function,
 * the trampoline variable and the save-set template (hk_inline.h).  The preprocessor
 * expands only the stores/loads the template declares, so each hook pays exactly for the
 * registers it declared and the runtime never tests a bitmap.
 *
 * RET stubs hand the decision the original return value in saved[20] and return the
 * decision's value to the caller - the same contract as the hand-written stubs in
 * susfs_lookup_stub.S.  A decide that returns the unchanged value is therefore a
 * pass-through, and one that returns a replacement rewrites the result.
 *
 * This file emits the new-generation symbols (*_stub_<hook>); the call sites still use
 * the old per-hook .S files until they are switched over.
 */

/* Save-set bitmaps are shared with the C side; the .S cannot include hk_inline.h
 * (it pulls <linux/types.h>), so the macro-only header is what makes HK_SAVE_* visible
 * to the preprocessor here.  Without it the #if tests below are all false and the
 * stubs save nothing but x30. */
#include "HooKern/hk_inline_regs.h"

#define STUB_KIND_ENTRY	1
#define STUB_KIND_RET	0
#define DENY_W0		0xffff	/* return the decision's value in w0 */
#define DENY_IMM	0x10000	/* return STUB_DENY_IMM instead */

/* ---- entry stubs: decision first, deny returns, allow jumps into the trampoline ---- */

#define STUB_NAME	susfs_stub_avc
#define STUB_KIND	STUB_KIND_ENTRY
#define STUB_DECIDE	susfs_avc_decide
#define STUB_TRAMP	susfs_stub_avc_tramp
#define STUB_SAVE	HK_SAVE_C_AS_SHADOW
#define STUB_DENY	DENY_W0
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE
#undef STUB_DENY

#define STUB_NAME	susfs_stub_inode_perm
#define STUB_KIND	STUB_KIND_ENTRY
#define STUB_DECIDE	susfs_inode_perm_decide
#define STUB_TRAMP	susfs_stub_inode_perm_tramp
#define STUB_SAVE	HK_SAVE_MIN3
#define STUB_DENY	DENY_W0
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE
#undef STUB_DENY

#define STUB_NAME	susfs_stub_hide_s
#define STUB_KIND	STUB_KIND_ENTRY
#define STUB_DECIDE	hide_syms_s_show_decide
#define STUB_TRAMP	susfs_stub_hide_s_tramp
#define STUB_SAVE	HK_SAVE_MIN2
#define STUB_DENY	DENY_IMM
#define STUB_DENY_IMM	0
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE
#undef STUB_DENY
#undef STUB_DENY_IMM

#define STUB_NAME	susfs_stub_hide_m
#define STUB_KIND	STUB_KIND_ENTRY
#define STUB_DECIDE	hide_syms_m_show_decide
#define STUB_TRAMP	susfs_stub_hide_m_tramp
#define STUB_SAVE	HK_SAVE_MIN2
#define STUB_DENY	DENY_IMM
#define STUB_DENY_IMM	0
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE
#undef STUB_DENY
#undef STUB_DENY_IMM

/* ---- ret stubs: run the original first, then let the decision rewrite the result ---- */

#define STUB_NAME	susfs_stub_path_lookupat
#define STUB_KIND	STUB_KIND_RET
#define STUB_DECIDE	susfs_path_lookupat_decide
#define STUB_TRAMP	susfs_stub_path_lookupat_tramp
/* the decide reads the out path at saved[2] (x2), so x2 has to be saved */
#define STUB_SAVE	HK_SAVE_MIN3
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE

#define STUB_NAME	susfs_stub_filename_lookup
#define STUB_KIND	STUB_KIND_RET
#define STUB_DECIDE	susfs_filename_lookup_decide
#define STUB_TRAMP	susfs_stub_filename_lookup_tramp
/* the decide reads dfd/name at saved[0..1] and the out path at saved[3] (x3) */
#define STUB_SAVE	HK_SAVE_MIN4
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE

#define STUB_NAME	susfs_stub_path_openat
#define STUB_KIND	STUB_KIND_RET
#define STUB_DECIDE	susfs_path_openat_decide
#define STUB_TRAMP	susfs_stub_path_openat_tramp
#define STUB_SAVE	HK_SAVE_MIN4
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE

#define STUB_NAME	susfs_stub_uname
#define STUB_KIND	STUB_KIND_RET
#define STUB_DECIDE	susfs_uname_decide
#define STUB_TRAMP	susfs_stub_uname_tramp
#define STUB_SAVE	HK_SAVE_MIN
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE

#define STUB_NAME	susfs_stub_map_files_get_link
#define STUB_KIND	STUB_KIND_RET
#define STUB_DECIDE	susfs_map_files_get_link_decide
#define STUB_TRAMP	susfs_stub_map_files_get_link_tramp
/* the decide reads the output struct path * at saved[1] (x1) */
#define STUB_SAVE	HK_SAVE_MIN2
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE

#define STUB_NAME	susfs_stub_proc_fd_link
#define STUB_KIND	STUB_KIND_RET
#define STUB_DECIDE	susfs_proc_fd_link_decide
#define STUB_TRAMP	susfs_stub_proc_fd_link_tramp
/* the decide reads the output struct path * at saved[1] (x1) */
#define STUB_SAVE	HK_SAVE_MIN2
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE

/* selinux_hide: security_context_to_sid_core() ret.  The saved window keeps
 * the argument registers the decide reads for the version-specific sid
 * out-pointer and force argument (5.x: x3/x6; 6.6+: x2/x5). */
#define STUB_NAME	susfs_selinux_sid_stub
#define STUB_KIND	STUB_KIND_RET
#define STUB_DECIDE	susfs_selinux_sid_decide
#define STUB_TRAMP	susfs_selinux_sid_tramp
#define STUB_SAVE	HK_SAVE_C_ONLY
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE

/* selinux_hide: security_sid_to_context() ret.  The decide rewrites the
 * canonical string returned for a hidden SID to -EINVAL and frees it. */
#define STUB_NAME	susfs_selinux_sid2ctx_stub
#define STUB_KIND	STUB_KIND_RET
#define STUB_DECIDE	susfs_selinux_sid2ctx_decide
#define STUB_TRAMP	susfs_selinux_sid2ctx_tramp
#define STUB_SAVE	HK_SAVE_MIN4
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE

/* ---- self-test target: a module-local function, used by susfs_stub_selftest ---- */

#define STUB_NAME	susfs_stub_test
#define STUB_KIND	STUB_KIND_ENTRY
#define STUB_DECIDE	susfs_stub_test_decide
#define STUB_TRAMP	susfs_stub_test_tramp
#define STUB_SAVE	HK_SAVE_MIN3
#define STUB_DENY	DENY_IMM
#define STUB_DENY_IMM	-1
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE
#undef STUB_DENY
#undef STUB_DENY_IMM

/* ---- self-test target: assembly, so the compiler never wraps the entry in the
 * ftrace patch site (nop + b), which the window rule would have to refuse ---- */

	.text
	.globl	susfs_stub_test_target
	.type	susfs_stub_test_target, %function
susfs_stub_test_target:
	bti	c
	nop
	nop
	nop
	nop
	nop
	nop
	nop
	nop
	add	w0, w0, w1
	add	w0, w0, w2
	ret
	.size	susfs_stub_test_target, . - susfs_stub_test_target

/* ---- RET self-test: the trampoline is pointed at susfs_stub_test_ret_body (returns
 * 3) and the stub is called directly; the decide returns saved[20] + 1000, so the
 * caller must observe 1003.  A stub that reloads saved[20] observes 3 and fails. ---- */

#define STUB_NAME	susfs_stub_test_ret
#define STUB_KIND	STUB_KIND_RET
#define STUB_DECIDE	susfs_stub_test_ret_decide
#define STUB_TRAMP	susfs_stub_test_ret_tramp
#define STUB_SAVE	HK_SAVE_MIN
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE

	.text
	/* The body the RET self-test's trampoline points at.  It is called with blr from
	 * the stub, so it needs the BTI landing pad; it returns 3 and the decide turns
	 * that into 1003 when the contract is honoured. */
	.globl	susfs_stub_test_ret_body
	.type	susfs_stub_test_ret_body, %function
susfs_stub_test_ret_body:
	bti	c
	mov	w0, #3
	ret
	.size	susfs_stub_test_ret_body, . - susfs_stub_test_ret_body

/* ---- debug surface: hook any kernel symbol, count its calls ---- */

#define STUB_NAME	susfs_stub_debug
#define STUB_KIND	STUB_KIND_ENTRY
#define STUB_DECIDE	susfs_stub_debug_decide
#define STUB_TRAMP	susfs_stub_debug_tramp
#define STUB_SAVE	HK_SAVE_FULL
#define STUB_DENY	DENY_W0
#include "susfs_stub_impl.inc"
#undef STUB_NAME
#undef STUB_KIND
#undef STUB_DECIDE
#undef STUB_TRAMP
#undef STUB_SAVE
#undef STUB_DENY
