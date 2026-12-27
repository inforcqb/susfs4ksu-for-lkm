/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * sus_path_view.h - value-only view for the sus_path decision layer
 *
 * F/P fill the view; L reads only these values.  The two faces are kept
 * explicit: the inode face knows the owner, the dirent face does not.
 */

#ifndef __SUS_PATH_VIEW_H
#define __SUS_PATH_VIEW_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/errno.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
typedef uint64_t u64;
typedef uint32_t u32;
typedef uint32_t uid_t;
#endif

#define SUS_PATH_VIEW_NAME_MAX 256

enum sus_path_face {
	SUS_PATH_FACE_INODE,
	SUS_PATH_FACE_DIRENT,
};

enum sus_path_decision {
	SUS_PATH_PASS,
	SUS_PATH_HIDE,
};

struct sus_path_view {
	enum sus_path_face face;

	u64 ino;
	u64 s_dev;
	uid_t i_uid;
	u32 sb_magic;
	char name[SUS_PATH_VIEW_NAME_MAX];

	bool pending;
	bool user_rules_present;
	bool rule_matched;
	bool self_protect;
	bool user_rule;

	bool is_resolver;
	uid_t caller_uid;
	bool caller_is_app;
	bool caller_is_su;
	bool hide_from_apps;
	bool control_visible;
};

static inline enum sus_path_decision
sus_path_decide_core(const struct sus_path_view *v)
{
	if (!v || v->is_resolver)
		return SUS_PATH_PASS;
	if (!v->rule_matched)
		return SUS_PATH_PASS;

	if (v->self_protect && !v->control_visible)
		return SUS_PATH_HIDE;

	if (!v->user_rule)
		return SUS_PATH_PASS;

	if (!v->hide_from_apps)
		return SUS_PATH_HIDE;

	if (v->face == SUS_PATH_FACE_INODE)
		return (v->caller_is_app && v->caller_uid != v->i_uid)
			? SUS_PATH_HIDE : SUS_PATH_PASS;

	/* The dirent filter has no inode, so it cannot apply the owner exception. */
	return v->caller_is_app ? SUS_PATH_HIDE : SUS_PATH_PASS;
}

/* What a hidden path should answer to open(..., O_CREAT): match the error a
 * missing name in the same parent would produce.  A filesystem whose lookup
 * fails for a missing name (procfs, securityfs, ...) reports that lookup error
 * before the create permission is considered; otherwise a read-only mount is
 * EROFS and a parent the caller may not create in is its inode_permission
 * error.  When the parent is writable and creation would succeed there is no
 * error to copy: the hidden name must not be created (or opened), and -ENOENT
 * is the absence answer that does not advertise the hidden inode. */
static inline int
sus_path_open_creat_errno(bool fs_lookup_err, int lookup_err, bool parent_ro,
			  int perm_err)
{
	if (fs_lookup_err)
		return lookup_err;
	if (parent_ro)
		return -EROFS;
	if (perm_err)
		return perm_err;
	return -ENOENT;
}

/* Which inline ret faces are armed in sus_path.  A syscall's dedicated FP
 * wrapper is only needed when the common path entry that covers it does not
 * translate -ENOTDIR itself.  The bits are produced by
 * sus_path_enotdir_inline_faces(); this header keeps the policy pure so host
 * tests can cover the matrix. */
#define SUS_PATH_ENOTDIR_FACE_USER_PATH	(1u << 0)	/* user_path_at_empty / user_path_at */
#define SUS_PATH_ENOTDIR_FACE_PARENTAT	(1u << 1)	/* filename_parentat / __filename_parentat */
#define SUS_PATH_ENOTDIR_FACE_EXEC	(1u << 2)	/* do_open_execat */

enum sus_path_enotdir_cover {
	SUS_PATH_ENOTDIR_COVER_NONE = 0,
	SUS_PATH_ENOTDIR_COVER_USER_PATH,
	SUS_PATH_ENOTDIR_COVER_PARENTAT,
	SUS_PATH_ENOTDIR_COVER_EXEC,
};

static inline bool
sus_path_enotdir_cover_armed(enum sus_path_enotdir_cover cover, unsigned int faces)
{
	switch (cover) {
	case SUS_PATH_ENOTDIR_COVER_USER_PATH:
		return (faces & SUS_PATH_ENOTDIR_FACE_USER_PATH) != 0;
	case SUS_PATH_ENOTDIR_COVER_PARENTAT:
		return (faces & SUS_PATH_ENOTDIR_FACE_PARENTAT) != 0;
	case SUS_PATH_ENOTDIR_COVER_EXEC:
		return (faces & SUS_PATH_ENOTDIR_FACE_EXEC) != 0;
	case SUS_PATH_ENOTDIR_COVER_NONE:
	default:
		return false;
	}
}

#endif /* __SUS_PATH_VIEW_H */
