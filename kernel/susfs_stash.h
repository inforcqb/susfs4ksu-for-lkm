/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_stash.h - hold supercall commands received before the module finished
 * its own init.
 *
 * module_init only allocates, arms the supercall channel and the /proc entry
 * points, then schedules the rest (the heavy layer arming) on a workqueue -
 * the 2 s module_init watchdog of issue #218 killed loads that did everything
 * synchronously.  Commands that arrive while that worker is still running are
 * copied into kernel memory here (the caller's payload may disappear with its
 * process) and replayed once the worker reports completion.
 */
#ifndef __SUSFS_STASH_H
#define __SUSFS_STASH_H

#include <linux/types.h>

struct susfs_stash;

/* Allocate the staging area.  Called first thing in module_init, before any
 * command can arrive; NULL means the caller must fail the load. */
int susfs_stash_init(void);
void susfs_stash_exit(void);

/* True once the worker finished: from then on commands are executed directly. */
bool susfs_init_done(void);
void susfs_mark_init_done(void);

/* Copy a command's user payload into kernel memory and queue it.  0 on
 * success, -ENOMEM when the staging area is full (the caller answers the
 * supercall with -ENOMEM) and -ENODATA when a payload size is unknown. */
int susfs_stash_supercall(unsigned int cmd, void __user *payload, size_t size);
long susfs_stash_cmd_size(unsigned int cmd);

/* Copy the text a /proc control node received. */
int susfs_stash_proc(const char *node, const char *text);

/* Replay everything, oldest first.  Called by the worker after every layer is
 * armed and before susfs_mark_init_done(), so no command is lost between the
 * flush and the flag. */
void susfs_stash_flush(void);

/* A copy_from_user that also accepts kernel addresses: the replay passes
 * kernel-side payloads where the dispatcher expects a __user pointer. */
unsigned long susfs_copyin(void *dst, const void __user *src, unsigned long n);

#endif /* __SUSFS_STASH_H */
