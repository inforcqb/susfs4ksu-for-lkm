/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_create_parentat.h - ABI-typed adapter for filename_parentat/__filename_parentat
 *
 * Physical-layer private helper shared by kernel/susfs_create_vfs.c and host
 * contract tests.
 *
 * Linux < 5.15 (android12-5.10, android13-5.10):
 *   static struct filename *filename_parentat(int dfd, struct filename *name,
 *       unsigned int flags, struct path *parent, struct qstr *last, int *type);
 *   Returns `name` on success (caller still owns it); on failure, consumes
 *   `name` via putname() and returns ERR_PTR(errno).
 *
 * Linux >= 5.15 (android13-5.15 .. android17-6.18):
 *   static int filename_parentat(int dfd, struct filename *name,
 *       unsigned int flags, struct path *parent, struct qstr *last, int *type);
 *   static int __filename_parentat(int dfd, struct filename *name,
 *       unsigned int flags, struct path *parent, struct qstr *last, int *type,
 *       const struct path *root);
 *   Returns 0 on success or -errno on failure; NEVER calls putname(name), so
 *   the caller retains ownership of `name` on both success and failure.
 */

#ifndef __SUSFS_CREATE_PARENTAT_H
#define __SUSFS_CREATE_PARENTAT_H

#ifdef __KERNEL__
#include <linux/compiler.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/path.h>
#include <linux/types.h>
#include <linux/version.h>
#ifndef SUSFS_PARENTAT_USE_LEGACY
#define SUSFS_PARENTAT_USE_LEGACY (LINUX_VERSION_CODE < KERNEL_VERSION(5, 15, 0))
#endif
#define SUSFS_PARENTAT_CALL_ATTR static __always_inline __nocfi
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#ifndef SUSFS_PARENTAT_USE_LEGACY
#define SUSFS_PARENTAT_USE_LEGACY 0
#endif
#define SUSFS_PARENTAT_CALL_ATTR static inline
struct vfsmount;
struct dentry;
struct path {
	struct vfsmount *mnt;
	struct dentry *dentry;
};
#endif

struct filename;
struct qstr;

typedef struct filename *(*susfs_parentat_legacy_fn_t)(
	int dfd, struct filename *name, unsigned int flags,
	struct path *parent, struct qstr *last, int *type);

typedef int (*susfs_parentat_int6_fn_t)(
	int dfd, struct filename *name, unsigned int flags,
	struct path *parent, struct qstr *last, int *type);

typedef int (*susfs_parentat_int7_fn_t)(
	int dfd, struct filename *name, unsigned int flags,
	struct path *parent, struct qstr *last, int *type,
	const struct path *root);

enum susfs_parentat_kind {
	SUSFS_PARENTAT_NONE = 0,
	SUSFS_PARENTAT_LEGACY_6,
	SUSFS_PARENTAT_INT_6,
	SUSFS_PARENTAT_INT_7,
};

struct susfs_parentat_target {
	enum susfs_parentat_kind kind;
	const char *symbol;
	susfs_parentat_legacy_fn_t legacy_fn;
	susfs_parentat_int6_fn_t int6_fn;
	susfs_parentat_int7_fn_t int7_fn;
};

struct susfs_parentat_btf_spec {
	const char *result;
	const char *const *params;
	size_t param_count;
};

enum susfs_parentat_btf_decision {
	SUSFS_PARENTAT_BTF_MATCHED = 0,
	SUSFS_PARENTAT_BTF_UNAVAILABLE,
	SUSFS_PARENTAT_BTF_REJECTED,
};

enum susfs_parentat_init_state {
	SUSFS_PARENTAT_INIT_OK = 0,
	SUSFS_PARENTAT_INIT_FALLBACK,
	SUSFS_PARENTAT_INIT_FAILED,
};

struct susfs_parentat_init_inputs {
	bool has_getname;
	bool has_putname;
	enum susfs_parentat_kind parentat_kind;
	bool has_lookup_excl;
	bool has_lookup_len;
	bool has_done_path_create;
	bool has_vfs_mkdir;
	enum susfs_parentat_btf_decision btf_decision;
};

struct susfs_parentat_result {
	int err;
	bool caller_owns_name;
	bool parent_held;
	bool contract_violation;
	uintptr_t bad_raw;
};

struct susfs_parentat_end_plan {
	bool put_parent;
	struct filename *put_name;
};

#ifdef __KERNEL__
static inline bool susfs_parentat_is_err(const void *ptr)
{
	return IS_ERR(ptr);
}

static inline int susfs_parentat_ptr_err(const void *ptr)
{
	return (int)PTR_ERR(ptr);
}
#else
static inline bool susfs_parentat_is_err(const void *ptr)
{
	return (uintptr_t)ptr >= (uintptr_t)(-(intptr_t)4095);
}

static inline int susfs_parentat_ptr_err(const void *ptr)
{
	return (int)(intptr_t)ptr;
}
#endif

static inline enum susfs_parentat_kind
susfs_parentat_select(void *fn6, void *fn7, struct susfs_parentat_target *out)
{
	if (!out)
		return SUSFS_PARENTAT_NONE;

	out->kind = SUSFS_PARENTAT_NONE;
	out->symbol = NULL;
	out->legacy_fn = NULL;
	out->int6_fn = NULL;
	out->int7_fn = NULL;

#if SUSFS_PARENTAT_USE_LEGACY
	(void)fn7;
	if (fn6) {
		out->kind = SUSFS_PARENTAT_LEGACY_6;
		out->symbol = "filename_parentat";
		out->legacy_fn = (susfs_parentat_legacy_fn_t)fn6;
	}
#else
	if (fn6) {
		out->kind = SUSFS_PARENTAT_INT_6;
		out->symbol = "filename_parentat";
		out->int6_fn = (susfs_parentat_int6_fn_t)fn6;
	} else if (fn7) {
		out->kind = SUSFS_PARENTAT_INT_7;
		out->symbol = "__filename_parentat";
		out->int7_fn = (susfs_parentat_int7_fn_t)fn7;
	}
#endif
	return out->kind;
}

static inline bool
susfs_parentat_btf_spec_for(enum susfs_parentat_kind kind,
			    struct susfs_parentat_btf_spec *spec)
{
	static const char *const params6[] = {
		"int", "filename*", "uint", "path*", "qstr*", "int*",
	};
	static const char *const params7[] = {
		"int", "filename*", "uint", "path*", "qstr*", "int*", "path*",
	};

	if (!spec)
		return false;

	spec->result = NULL;
	spec->params = NULL;
	spec->param_count = 0;

	switch (kind) {
	case SUSFS_PARENTAT_LEGACY_6:
		spec->result = "filename*";
		spec->params = params6;
		spec->param_count = 6;
		return true;
	case SUSFS_PARENTAT_INT_6:
		spec->result = "int";
		spec->params = params6;
		spec->param_count = 6;
		return true;
	case SUSFS_PARENTAT_INT_7:
		spec->result = "int";
		spec->params = params7;
		spec->param_count = 7;
		return true;
	default:
		return false;
	}
}

/*
 * BTF is optional: -EOPNOTSUPP from susfs_btf_layout_init() (e.g. kernels
 * without vmlinux BTF) or -ENOENT from susfs_btf_check_function() (static
 * helper omitted from BTF) falls back to the compiled-in KMI contract.
 * Any prototype mismatch or BTF type-table failure rejects takeover.
 */
static inline enum susfs_parentat_btf_decision
susfs_parentat_btf_decide(int init_rc, int check_rc)
{
	if (init_rc == -EOPNOTSUPP)
		return SUSFS_PARENTAT_BTF_UNAVAILABLE;
	if (init_rc != 0)
		return SUSFS_PARENTAT_BTF_REJECTED;
	if (check_rc == 0)
		return SUSFS_PARENTAT_BTF_MATCHED;
	if (check_rc == -ENOENT)
		return SUSFS_PARENTAT_BTF_UNAVAILABLE;
	return SUSFS_PARENTAT_BTF_REJECTED;
}

static inline enum susfs_parentat_init_state
susfs_parentat_decide_init(const struct susfs_parentat_init_inputs *in)
{
	if (!in)
		return SUSFS_PARENTAT_INIT_FAILED;
	if (!in->has_getname || !in->has_putname)
		return SUSFS_PARENTAT_INIT_FAILED;
	if (in->parentat_kind == SUSFS_PARENTAT_NONE)
		return SUSFS_PARENTAT_INIT_FAILED;
	if (!in->has_lookup_excl && !in->has_lookup_len)
		return SUSFS_PARENTAT_INIT_FAILED;
	if (!in->has_done_path_create || !in->has_vfs_mkdir)
		return SUSFS_PARENTAT_INIT_FAILED;
	if (in->btf_decision == SUSFS_PARENTAT_BTF_REJECTED)
		return SUSFS_PARENTAT_INIT_FAILED;
	return in->has_lookup_excl ? SUSFS_PARENTAT_INIT_OK
				   : SUSFS_PARENTAT_INIT_FALLBACK;
}

/*
 * Apply the parentat call outcome to op ownership fields.
 * Clears *pname iff the callee already released (or invalidated) ownership;
 * sets *parent_held only when the call succeeded with a complete struct path.
 */
static inline int
susfs_parentat_apply_result(const struct susfs_parentat_result *res,
			    struct filename **pname,
			    const struct path *parent,
			    bool *parent_held)
{
	int err;

	if (!res || !pname || !parent || !parent_held)
		return -EINVAL;

	if (!res->caller_owns_name)
		*pname = NULL;

	err = res->err;
	if (!err && (!res->parent_held || !parent->mnt || !parent->dentry))
		err = -EINVAL;

	*parent_held = (err == 0);
	return err;
}

/*
 * Compute the exact VFS cleanup actions for susfs_create_vfs_end():
 * only path_put() a held, complete path, and only putname() a still-owned name.
 */
static inline struct susfs_parentat_end_plan
susfs_parentat_plan_end(bool parent_held, const struct path *parent,
			struct filename *name)
{
	struct susfs_parentat_end_plan plan = {
		.put_parent = parent_held && parent && parent->mnt &&
			      parent->dentry,
		.put_name = (name && !susfs_parentat_is_err(name)) ? name : NULL,
	};

	return plan;
}

SUSFS_PARENTAT_CALL_ATTR struct susfs_parentat_result
susfs_parentat_call(const struct susfs_parentat_target *target, int dfd,
		    struct filename *orig_name, struct path *parent,
		    struct qstr *last, int *type)
{
	struct susfs_parentat_result res = {
		.err = -EINVAL,
		.caller_owns_name = orig_name && !susfs_parentat_is_err(orig_name),
		.parent_held = false,
		.contract_violation = false,
		.bad_raw = 0,
	};

	if (!parent)
		return res;

	parent->mnt = NULL;
	parent->dentry = NULL;

	if (!target || !orig_name || !last || !type)
		return res;
	if (susfs_parentat_is_err(orig_name)) {
		res.err = susfs_parentat_ptr_err(orig_name);
		res.caller_owns_name = false;
		return res;
	}

#if SUSFS_PARENTAT_USE_LEGACY
	if (target->kind != SUSFS_PARENTAT_LEGACY_6 || !target->legacy_fn) {
		res.err = -ENOENT;
		res.caller_owns_name = true;
		return res;
	}
	{
		struct filename *ret = target->legacy_fn(dfd, orig_name, 0,
							 parent, last, type);

		if (ret == orig_name) {
			/* Legacy success: caller still owns orig_name. */
			res.caller_owns_name = true;
			if (parent->mnt && parent->dentry) {
				res.err = 0;
				res.parent_held = true;
			} else {
				res.err = -EINVAL;
				res.parent_held = false;
				res.contract_violation = true;
				res.bad_raw = (uintptr_t)ret;
			}
			return res;
		}
		if (susfs_parentat_is_err(ret)) {
			/* Legacy failure: kernel already putname()'d orig_name. */
			res.err = susfs_parentat_ptr_err(ret);
			res.caller_owns_name = false;
			res.parent_held = false;
			return res;
		}
		/* Out-of-contract return (e.g. NULL, 32-bit errno, or foreign ptr):
		 * ownership is unknown, so do not putname() or path_put() it. */
		res.err = -EINVAL;
		res.caller_owns_name = false;
		res.parent_held = false;
		res.contract_violation = true;
		res.bad_raw = (uintptr_t)ret;
		return res;
	}
#else
	{
		int rc;

		if (target->kind == SUSFS_PARENTAT_INT_6 && target->int6_fn) {
			rc = target->int6_fn(dfd, orig_name, 0, parent, last,
					     type);
		} else if (target->kind == SUSFS_PARENTAT_INT_7 &&
			   target->int7_fn) {
			rc = target->int7_fn(dfd, orig_name, 0, parent, last,
					     type, NULL);
		} else {
			res.err = -ENOENT;
			res.caller_owns_name = true;
			return res;
		}

		/* Modern >= 5.15 ABI never consumes orig_name on success or failure. */
		res.caller_owns_name = true;
		if (rc == 0) {
			if (parent->mnt && parent->dentry) {
				res.err = 0;
				res.parent_held = true;
			} else {
				res.err = -EINVAL;
				res.parent_held = false;
				res.contract_violation = true;
				res.bad_raw = 0;
			}
			return res;
		}
		if (rc < 0) {
			res.err = rc;
			res.parent_held = false;
			return res;
		}
		res.err = -EINVAL;
		res.parent_held = false;
		res.contract_violation = true;
		res.bad_raw = (uintptr_t)(unsigned int)rc;
		return res;
	}
#endif
}

#endif /* __SUSFS_CREATE_PARENTAT_H */
