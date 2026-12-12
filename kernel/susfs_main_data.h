/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_main_data.h - module entry data (D layer)
 */

#ifndef __SUSFS_MAIN_DATA_H
#define __SUSFS_MAIN_DATA_H

#include <linux/types.h>

#include "susfs_hooks.h"

/* Default-0 capability map: the user-space loader writes the probed bits and
 * ready last; ksud leaves ready 0, so every slot keeps the current fallback. */
extern struct susfs_hook_map susfs_hook_map;
extern bool susfs_expose_proc;

/* Debug-only attribution knob: a bitmask of hook faces to leave UNREGISTERED, so one
 * build can measure what each face costs per call (default 0 = normal module).  The
 * bits are a debug ABI, not a user-facing interface. */
extern unsigned int susfs_perf_off;
#define SUSFS_PERF_OFF_FILENAME_LOOKUP	(1u << 0)
#define SUSFS_PERF_OFF_PATH_LOOKUPAT	(1u << 1)
#define SUSFS_PERF_OFF_PATH_OPENAT	(1u << 2)
#define SUSFS_PERF_OFF_VFS_OPEN		(1u << 3)
#define SUSFS_PERF_OFF_GETATTR		(1u << 4)
#define SUSFS_PERF_OFF_PERM		(1u << 5)
#define SUSFS_PERF_OFF_KSTAT		(1u << 6)
#define SUSFS_PERF_OFF_OPATH		(1u << 7)
extern const char *const susfs_self_hide_paths[];
extern const unsigned int susfs_self_hide_paths_count;

#endif /* __SUSFS_MAIN_DATA_H */
