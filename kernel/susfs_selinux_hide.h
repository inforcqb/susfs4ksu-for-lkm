/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_selinux_hide.h - selinux_hide parser ret hook + SID table
 */

#ifndef __SUSFS_SELINUX_HIDE_H
#define __SUSFS_SELINUX_HIDE_H

#include <linux/types.h>

int susfs_selinux_hide_init(void);
void susfs_selinux_hide_exit(void);

/* The query layer (selinuxfs context/access/status) shares this layer's gate:
 * app uid outside KernelSU's allowlist, and either selinux_hide_force or
 * KernelSU's switch. */
bool susfs_selinux_hide_armed(void);
bool susfs_selinux_ksu_hide_running(void);
bool susfs_selinux_app_id(void);

#endif /* __SUSFS_SELINUX_HIDE_H */
