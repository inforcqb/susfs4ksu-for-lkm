/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_selinux_ctx.h - SELinux context -> sid force parse (prototype)
 */

#ifndef __SUSFS_SELINUX_CTX_H
#define __SUSFS_SELINUX_CTX_H

#include <linux/types.h>

struct dentry;

/* 0 on success, -errno when the policy/struct layout is unavailable.  On
 * success *sid holds a sid the sidtab accepted for the context (an
 * uninterpreted one when the policy does not define it). */
int susfs_security_context_to_sid_force(const char *scontext, u32 len,
					u32 def_sid, u32 *sid);

/* selinux_ctx_test module parameter: run one probe at load and log the result. */
void susfs_selinux_ctx_probe(void);

/* inode_setxattr/post_setxattr: the upstream 2.4.0 copy of
 * selinux_inode_setxattr/post_setxattr.  The check runs the relabel/validate/
 * associate checks (the caller passes the mnt/idmap pointer as @mnt); the post
 * force-parses the value and updates the inode's SELinux blob. */
int susfs_selinux_ctx_check_inode_setxattr(const void *mnt,
					   struct dentry *dentry,
					   const char *name,
					   const void *value,
					   size_t size, int flags);
int susfs_selinux_ctx_post_inode_setxattr(struct dentry *dentry,
					  const void *value, size_t size);

/* setprocattr entry: force-parse the context and commit the resulting sid
 * after the upstream permission checks.  0 on success, -errno otherwise. */
int susfs_selinux_ctx_set_current_sid(const void *value, size_t size);

#endif /* __SUSFS_SELINUX_CTX_H */
