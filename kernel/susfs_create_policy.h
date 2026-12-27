/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_create_policy.h - create gate policy
 */

#ifndef __SUSFS_CREATE_POLICY_H
#define __SUSFS_CREATE_POLICY_H

#include <linux/types.h>

#include "susfs_create_view.h"

int susfs_create_name_hidden(int dfd, const char __user *path,
			     enum susfs_create_kind kind, bool link_old);
long susfs_create_post_eexist(long ret, int dfd, const char __user *path,
			      enum susfs_create_kind kind, bool link_old);
long susfs_create_post_link_err(long ret, int olddfd,
				const char __user *oldpath, int newdfd,
				const char __user *newpath);
int susfs_create_mkdirat_commit(int dfd, const char __user *path, umode_t mode,
				int *handled);
bool susfs_create_commit_enabled(void);

#endif /* __SUSFS_CREATE_POLICY_H */
