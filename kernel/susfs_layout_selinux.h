/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_layout_selinux.h - recover SELinux's sid-parse layout from the kernel's code
 *
 * Kernels without vmlinux BTF (android12-5.10) still have to turn a context
 * string into a sid.  These are the values that path needs; the entry layer's
 * offsets are separate and not part of this structure.
 */

#ifndef __SUSFS_LAYOUT_SELINUX_H
#define __SUSFS_LAYOUT_SELINUX_H

#include <linux/types.h>

struct susfs_selinux_code_layout {
	size_t state_policy;	/* offset of selinux_state.policy */
	size_t policy_sidtab;	/* selinux_policy.sidtab */
	size_t policy_policydb;	/* selinux_policy.policydb (embedded) */
	size_t ctx_len;		/* struct context.len */
	size_t ctx_str;		/* struct context.str */
	size_t ctx_size;	/* sizeof(struct context) */
};

/*
 * Derive the layout from security_context_to_sid_core() and
 * string_to_context_struct().  Returns 0 only when every value was read out of
 * the code and survived its own consistency checks; -ENOENT when the pattern is
 * absent, -EINVAL when it is present but does not add up.  No value is guessed.
 */
int susfs_code_selinux_layout(struct susfs_selinux_code_layout *out);

#endif /* __SUSFS_LAYOUT_SELINUX_H */
