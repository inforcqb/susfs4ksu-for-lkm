/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __SUSFS_SELINUX_VIEW_H
#define __SUSFS_SELINUX_VIEW_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/string.h>
#else
#include <stdbool.h>
#include <string.h>
#endif

/* Types injected/managed by the root manager that selinux_hide covers.  The
 * platform's own "su" type is intentionally absent: it exists in the base
 * policy, so hiding it changes what a stock kernel reports to app queries. */
static const char *const susfs_selinux_hidden_type_names[] = {
	"ksu", "ksud", "magisk", "zygisk", "susfs",
};

static inline bool susfs_selinux_view_type_hidden(const char *type, size_t len)
{
	unsigned int i;
	size_t nlen;

	for (i = 0; i < sizeof(susfs_selinux_hidden_type_names) /
			     sizeof(susfs_selinux_hidden_type_names[0]); i++) {
		const char *name = susfs_selinux_hidden_type_names[i];

		nlen = strlen(name);
		if (len == nlen && !strncmp(type, name, nlen))
			return true;
		if (len == nlen + 5 && !strncmp(type, name, nlen) &&
		    !strncmp(type + nlen, "_file", 5))
			return true;
	}
	return false;
}

/* The third colon-separated component is the type; any MLS categories or
 * range after it must not change the answer.  A string without a complete
 * user:role:type prefix is left to the original node. */
static inline bool susfs_selinux_view_context_hidden(const char *ctx, size_t len)
{
	size_t i, start = 0;
	unsigned int colons = 0;

	if (!ctx || !len)
		return false;
	for (i = 0; i < len; i++) {
		if (!ctx[i])
			break;
		if (ctx[i] != ':')
			continue;
		colons++;
		if (colons == 2)
			start = i + 1;
		else if (colons == 3)
			return susfs_selinux_view_type_hidden(ctx + start,
							      i - start);
	}
	if (colons == 2)
		return susfs_selinux_view_type_hidden(ctx + start, i - start);
	return false;
}

#endif /* __SUSFS_SELINUX_VIEW_H */
