/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_layout_code.h - recover struct offsets from the kernel's own code
 *
 * Kernels that ship no BTF (android12-5.10 builds one) still have to be
 * supported, and the offsets the LSM layer needs are not something the module
 * may take from its own build headers: those describe the tree the module was
 * compiled against, not the tree that is running.  What the running kernel does
 * describe is its instruction stream, so the offsets are read from there:
 * security_inode_setxattr() and friends carry the whole picture -
 *
 *     adrp x8, security_hook_heads
 *     add  x8, x8, #<head offset of THIS hook>
 *     ...
 *     ldr  x9, [x21, #<hook field of security_hook_list>]
 *     blr  x9
 *
 * A derivation that cannot find both numbers is a refusal, never a guess.
 */

#ifndef __SUSFS_LAYOUT_CODE_H
#define __SUSFS_LAYOUT_CODE_H

#include <linux/types.h>

/* What a dispatcher function says about the hook table it walks.  All fields
 * are filled in only when the whole recipe matched. */
struct susfs_code_hook_layout {
	size_t head_off;	/* offset of this hook inside security_hook_heads */
	size_t hook_off;	/* offset of the hook word inside security_hook_list */
	size_t list_off;	/* offset of the hlist_node inside security_hook_list */
};

/*
 * Derive the layout for @hook_name (the LSM hook member name, e.g.
 * "inode_setxattr") from the kernel's security_<hook> dispatcher.
 *
 * Returns 0 on success, -ENOENT when the dispatcher or the pattern is absent,
 * -EINVAL when the pattern is present but self-inconsistent (for example a head
 * offset outside security_hook_heads).  No fallback value is produced on error.
 */
int susfs_code_hook_layout(const char *hook_name,
			   struct susfs_code_hook_layout *out);

#endif /* __SUSFS_LAYOUT_CODE_H */
