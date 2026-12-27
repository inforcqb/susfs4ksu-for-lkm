/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_selinux_query.h - selinuxfs query/status spoofing (selinux_hide 2.4.0)
 */

#ifndef __SUSFS_SELINUX_QUERY_H
#define __SUSFS_SELINUX_QUERY_H

#include <linux/types.h>

/* 0 when at least one of the three sub-features is armed; a negative errno only
 * when nothing could be armed at all.  Each sub-feature resolves its own
 * symbols, so a missing one narrows the layer instead of disabling it. */
int susfs_selinux_query_init(void);
/* Resolve the contexts a manager is expected to have injected into the hidden
 * table (sid).  Runs in process context; safe to call twice. */
void susfs_selinux_sus_type_register(void);
void susfs_selinux_query_exit(void);

/* Shared SID table for the parser ret hook (the query half still triggers the
 * one-time registration, which no longer includes platform types such as su). */
bool susfs_selinux_sid_is_hidden(u32 sid);
void susfs_selinux_sid_add(u32 sid);
/* True when the context's type is one of the hidden manager types (the _file
 * companion included).  MLS categories/range do not change the answer. */
bool susfs_selinux_context_type_hidden(const char *ctx, u32 len);

#endif /* __SUSFS_SELINUX_QUERY_H */
