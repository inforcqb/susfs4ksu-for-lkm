/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_create_vfs.c - VFS primitives for the create gate
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/dcache.h>
#include <linux/path.h>
#include <linux/mount.h>
#include <linux/security.h>

#include "susfs_hooks.h"	/* SUSFS_HOOK_OK/FALLBACK/INSTALL_FAILED */
#include <linux/sched.h>
#include <linux/err.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
#include <linux/mnt_idmapping.h>
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
#include <linux/user_namespace.h>
#endif

#include "btf_layout.h"
#include "symbol_resolver.h"
#include "susfs_log.h"
#include "susfs_create_parentat.h"
#include "susfs_create_vfs.h"
#include "susfs_create_op.h"
#include "susfs_create_view.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 11, 0)
static struct filename *(*create_getname_fn)(const char __user *name, int flags);
#else
static struct filename *(*create_getname_fn)(const char __user *name, int flags, int *empty);
#endif
static_assert(__builtin_types_compatible_p(typeof(&getname_flags),
					   typeof(create_getname_fn)),
	      "getname_flags prototype mismatch");
static void (*create_putname_fn)(struct filename *name);
static struct susfs_parentat_target create_parentat_target;
static struct dentry *(*create_lookup_one_qstr_excl_fn)(const struct qstr *name,
                                                        struct dentry *base,
                                                        unsigned int flags);
/* 5.15 and older may not export lookup_one_qstr_excl (issue #232: the pointer
 * stayed NULL and create() took the fault).  lookup_one_len() is the same
 * single-component lookup through the exported helper and is present on every
 * supported tree, so it is the fallback - the qstr fields are all it needs. */
static struct dentry *(*create_lookup_one_len_fn)(const char *name,
                                                  struct dentry *base, int len);
static char *(*create_d_path_fn)(const struct path *path, char *buf, int buflen);
static int (*create_security_path_mkdir_fn)(const struct path *path,
                                            struct dentry *dentry, umode_t mode);
static void (*create_done_path_create_fn)(struct path *path, struct dentry *dentry);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int (*create_vfs_mkdir_fn)(struct mnt_idmap *idmap, struct inode *dir,
                                  struct dentry *dentry, umode_t mode);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int (*create_vfs_mkdir_fn)(struct user_namespace *mnt_userns,
                                  struct inode *dir, struct dentry *dentry,
                                  umode_t mode);
#else
static int (*create_vfs_mkdir_fn)(struct inode *dir, struct dentry *dentry,
                                  umode_t mode);
#endif
static bool create_takeover_ready;

static enum susfs_parentat_btf_decision
create_verify_parentat_btf(const struct susfs_parentat_target *target)
{
	struct susfs_parentat_btf_spec spec;
	enum susfs_parentat_btf_decision decision;
	int init_rc;
	int check_rc = 0;

	if (!susfs_parentat_btf_spec_for(target->kind, &spec))
		return SUSFS_PARENTAT_BTF_REJECTED;

	init_rc = susfs_btf_layout_init();
	if (init_rc == 0)
		check_rc = susfs_btf_check_function(target->symbol, spec.result,
						    spec.params, spec.param_count);

	decision = susfs_parentat_btf_decide(init_rc, check_rc);
	if (decision == SUSFS_PARENTAT_BTF_REJECTED)
		pr_warn("create_gate: BTF rejected %s (expected %s with %zu args, init_rc=%d check_rc=%d) - the create family keeps answering the kernel's own way\n",
			target->symbol, spec.result, spec.param_count,
			init_rc, check_rc);
	else if (decision == SUSFS_PARENTAT_BTF_MATCHED)
		SUSFS_LOGI("create_gate: BTF verified %s (%s, %zu args)\n",
			   target->symbol, spec.result, spec.param_count);
	return decision;
}

int susfs_create_vfs_init(bool commit_enabled)
{
	struct susfs_parentat_init_inputs init_in = {
		.btf_decision = SUSFS_PARENTAT_BTF_UNAVAILABLE,
	};
	enum susfs_parentat_init_state state;
	void *parentat_fn6 = NULL;
	void *parentat_fn7 = NULL;

	create_takeover_ready = false;
	memset(&create_parentat_target, 0, sizeof(create_parentat_target));
	create_lookup_one_qstr_excl_fn = NULL;
	create_lookup_one_len_fn = NULL;
	create_d_path_fn = NULL;
	create_security_path_mkdir_fn = NULL;
	create_done_path_create_fn = NULL;
	create_vfs_mkdir_fn = NULL;

	create_getname_fn = (void *)find_kernel_symbol_exact("getname_flags");
	create_putname_fn = (void *)find_kernel_symbol_exact("putname");
	init_in.has_getname = create_getname_fn != NULL;
	init_in.has_putname = create_putname_fn != NULL;
	if (!init_in.has_getname || !init_in.has_putname) {
		pr_warn("create_gate: missing getname_flags/putname - the create family keeps answering the kernel's own way\n");
		goto decide;
	}

	parentat_fn6 = (void *)find_kernel_symbol_exact("filename_parentat");
#if !SUSFS_PARENTAT_USE_LEGACY
	if (!parentat_fn6)
		parentat_fn7 = (void *)find_kernel_symbol_exact("__filename_parentat");
#endif
	init_in.parentat_kind = susfs_parentat_select(parentat_fn6, parentat_fn7,
						      &create_parentat_target);

	create_lookup_one_qstr_excl_fn = (void *)find_kernel_symbol_exact("lookup_one_qstr_excl");
	if (!create_lookup_one_qstr_excl_fn)
		create_lookup_one_len_fn = (void *)find_kernel_symbol_exact("lookup_one_len");
	init_in.has_lookup_excl = create_lookup_one_qstr_excl_fn != NULL;
	init_in.has_lookup_len = create_lookup_one_len_fn != NULL;
	if (!init_in.has_lookup_excl && !init_in.has_lookup_len) {
		pr_warn("create_gate: neither lookup_one_qstr_excl nor lookup_one_len resolved - the create family keeps answering the kernel's own way\n");
		goto decide;
	}

	create_d_path_fn = (void *)find_kernel_symbol_exact("d_path");
	create_security_path_mkdir_fn = (void *)find_kernel_symbol_exact("security_path_mkdir");
	create_done_path_create_fn = (void *)find_kernel_symbol_exact("done_path_create");
	create_vfs_mkdir_fn = (void *)find_kernel_symbol_exact("vfs_mkdir");
	init_in.has_done_path_create = create_done_path_create_fn != NULL;
	init_in.has_vfs_mkdir = create_vfs_mkdir_fn != NULL;
	/* done_path_create() disappeared from 6.18's fs/namei.c (its body was
	 * folded into the callers).  It is only used by the opt-in mkdirat
	 * commit path (create_commit=1); without that switch the syscall wrappers
	 * use only getname/putname/filename_parentat/lookup_one_qstr_excl and
	 * vfs_mkdir is not called at all.  Requiring the symbol unconditionally
	 * disabled the whole create gate on 6.18 (measured: hidden mkdir answered
	 * EEXIST and hidden unlink/rename succeeded).  Keep the hard requirement
	 * when the commit path is requested; omit it otherwise. */
	if (!commit_enabled) {
		init_in.has_done_path_create = true;
		init_in.has_vfs_mkdir = true;
	}

	if (susfs_parentat_decide_init(&init_in) == SUSFS_PARENTAT_INIT_FAILED) {
		pr_warn("create_gate: mkdirat takeover unavailable (parentat6=%px parentat7=%px lookup_one=%px lookup_one_len=%px done_path_create=%px vfs_mkdir=%px)\n",
			parentat_fn6, parentat_fn7, create_lookup_one_qstr_excl_fn,
			create_lookup_one_len_fn,
			create_done_path_create_fn, create_vfs_mkdir_fn);
		goto decide;
	}

	init_in.btf_decision = create_verify_parentat_btf(&create_parentat_target);

decide:
	state = susfs_parentat_decide_init(&init_in);
	if (state == SUSFS_PARENTAT_INIT_FAILED) {
		memset(&create_parentat_target, 0, sizeof(create_parentat_target));
		return SUSFS_HOOK_INSTALL_FAILED;
	}

	create_takeover_ready = true;
	SUSFS_LOGI("create_gate: mkdirat takeover armed (parentat=%s path_mkdir=%s)\n",
		   create_parentat_target.symbol,
		   create_security_path_mkdir_fn ? "yes" : "no");
	/* The centre's convention: OK = all native, FALLBACK = the lookup_one_len
	 * fallback answers, INSTALL_FAILED = nothing usable. */
	if (state == SUSFS_PARENTAT_INIT_FALLBACK) {
		SUSFS_LOGI("create_gate: lookup_one_qstr_excl absent - the lookup_one_len fallback is in use\n");
		return SUSFS_HOOK_FALLBACK;
	}
	return SUSFS_HOOK_OK;
}

static __nocfi noinline struct filename *create_getname(const char __user *name)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 11, 0)
	return create_getname_fn(name, 0);
#else
	return create_getname_fn(name, 0, NULL);
#endif
}

static __nocfi noinline void create_putname(struct filename *name)
{
	create_putname_fn(name);
}

static int susfs_create_vfs_parent_permission(struct inode *dir)
{
	if (!dir)
		return 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return inode_permission(&nop_mnt_idmap, dir, MAY_WRITE | MAY_EXEC);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return inode_permission(&init_user_ns, dir, MAY_WRITE | MAY_EXEC);
#else
	return inode_permission(dir, MAY_WRITE | MAY_EXEC);
#endif
}

enum susfs_create_op_state {
	CREATE_OP_NEW,
	CREATE_OP_GETNAME,
	CREATE_OP_PARENTAT,
	CREATE_OP_NOT_NAME,
	CREATE_OP_LOCKED,
	CREATE_OP_COMMITTED,
	CREATE_OP_COMMITTED_ERROR,
	CREATE_OP_ERROR,
};

struct susfs_create_op {
	struct filename *name;
	struct path parent;
	struct qstr last;
	int type;
	struct dentry *dentry;
	enum susfs_create_op_state state;
	int err;
	bool parent_held;
	bool parent_ro;
	bool write_held;
	bool lock_held;
	bool dentry_held;
};

static void create_op_unlock(struct susfs_create_op *op)
{
	if (op->dentry_held) {
		dput(op->dentry);
		op->dentry = NULL;
		op->dentry_held = false;
	}
	if (op->lock_held) {
		inode_unlock(d_inode(op->parent.dentry));
		op->lock_held = false;
	}
	if (op->write_held) {
		mnt_drop_write(op->parent.mnt);
		op->write_held = false;
	}
}

/* Linux < 5.15 returns struct filename * from 6-arg filename_parentat() and
 * calls putname() on failure.  Linux >= 5.15 returns int from 6-arg
 * filename_parentat() or 7-arg __filename_parentat(..., root) and never
 * consumes `name`.  susfs_parentat_call() keeps the ABI, argument shape, and
 * ownership contract separated per KMI while staying inside __nocfi. */
static __nocfi noinline struct susfs_parentat_result
create_parentat(int dfd, struct filename *name, struct path *parent,
		struct qstr *last, int *type)
{
	return susfs_parentat_call(&create_parentat_target, dfd, name, parent,
				   last, type);
}

static __nocfi noinline struct dentry *create_lookup_excl(const struct qstr *last,
							  struct dentry *parent)
{
	if (create_lookup_one_qstr_excl_fn)
		return create_lookup_one_qstr_excl_fn(last, parent,
						      LOOKUP_CREATE | LOOKUP_EXCL);
	/* Fallback: lookup_one_len() resolves the same single component through
	 * the exported helper; on a local filesystem the flags only steer the
	 * dcache fast path, and the caller already holds the parent's i_mutex. */
	if (create_lookup_one_len_fn)
		return create_lookup_one_len_fn(last->name, parent,
						(int)last->len);
	return ERR_PTR(-ENOENT);
}

struct susfs_create_op *susfs_create_vfs_begin(int dfd, const char __user *path,
					       int *err)
{
	struct susfs_parentat_result res;
	struct susfs_create_op *op;

	if (err)
		*err = 0;
	if (!create_takeover_ready || !create_getname_fn || !create_putname_fn) {
		if (err)
			*err = -ENOENT;
		return NULL;
	}
	op = kzalloc(sizeof(*op), GFP_KERNEL);
	if (!op) {
		if (err)
			*err = -ENOMEM;
		return NULL;
	}
	op->state = CREATE_OP_NEW;
	op->name = create_getname(path);
	if (IS_ERR_OR_NULL(op->name)) {
		int rc = IS_ERR(op->name) ? PTR_ERR(op->name) : -EINVAL;

		op->name = NULL;
		kfree(op);
		if (err)
			*err = rc;
		return NULL;
	}
	op->state = CREATE_OP_GETNAME;

	res = create_parentat(dfd, op->name, &op->parent, &op->last, &op->type);
	if (res.contract_violation)
		pr_warn_once("create_gate: %s returned out-of-contract result (raw=0x%lx mnt=%px dentry=%px)\n",
			     create_parentat_target.symbol ? create_parentat_target.symbol : "parentat",
			     (unsigned long)res.bad_raw,
			     op->parent.mnt, op->parent.dentry);
	op->err = susfs_parentat_apply_result(&res, &op->name, &op->parent,
					      &op->parent_held);
	if (op->err) {
		op->state = CREATE_OP_ERROR;
	} else {
		op->state = (op->type == LAST_NORM) ? CREATE_OP_PARENTAT
						    : CREATE_OP_NOT_NAME;
	}
	if (err)
		*err = op->err;
	return op;
}

bool susfs_create_vfs_is_name(struct susfs_create_op *op)
{
	return op && op->state == CREATE_OP_PARENTAT;
}

static int create_vfs_lock_common(struct susfs_create_op *op, bool want_write)
{
	int rc;

	if (!op)
		return -EINVAL;
	if (op->state != CREATE_OP_PARENTAT)
		return op->err ? op->err : -EINVAL;
	/* Belt and braces: mnt_want_write() dereferences the mount, so a parent that was not
	 * filled (see susfs_create_vfs_begin()) must fail here instead of faulting. */
	if (!op->parent.mnt || !op->parent.dentry) {
		op->err = -EINVAL;
		op->state = CREATE_OP_ERROR;
		return -EINVAL;
	}

	rc = mnt_want_write(op->parent.mnt);
	if (rc == 0) {
		op->parent_ro = false;
		if (want_write)
			op->write_held = true;
		else
			mnt_drop_write(op->parent.mnt);
	} else if (!want_write && rc == -EROFS) {
		/* Read-only mount or superblock: lookup still needs to inspect the
		 * dentry so hidden names answer -EROFS instead of falling through
		 * to filename_create()'s pre-write -EEXIST check. */
		op->parent_ro = true;
	} else {
		op->err = rc;
		op->state = CREATE_OP_ERROR;
		return rc;
	}

	inode_lock_nested(d_inode(op->parent.dentry), I_MUTEX_PARENT);
	op->lock_held = true;

	op->dentry = create_lookup_excl(&op->last, op->parent.dentry);
	if (IS_ERR(op->dentry)) {
		rc = PTR_ERR(op->dentry);
		op->dentry = NULL;
		op->err = rc;
		op->state = CREATE_OP_ERROR;
		create_op_unlock(op);
		return rc;
	}
	op->dentry_held = true;
	op->state = CREATE_OP_LOCKED;
	return 0;
}

int susfs_create_vfs_lock(struct susfs_create_op *op)
{
	return create_vfs_lock_common(op, true);
}

int susfs_create_vfs_lookup(struct susfs_create_op *op)
{
	return create_vfs_lock_common(op, false);
}

int susfs_create_vfs_status(struct susfs_create_op *op,
			    struct susfs_create_view *view)
{
	struct inode *inode;

	if (!op || !view)
		return -EINVAL;
	if (op->state == CREATE_OP_NOT_NAME) {
		memset(view, 0, sizeof(*view));
		view->state = SUSFS_CREATE_ST_NOT_NAME;
		return 1;
	}
	if (op->state != CREATE_OP_LOCKED)
		return op->err ? op->err : 0;
	if (!d_is_positive(op->dentry)) {
		memset(view, 0, sizeof(*view));
		view->state = SUSFS_CREATE_ST_ABSENT;
		view->parent_ro = op->parent_ro;
		return 0;
	}

	inode = d_inode(op->dentry);
	if (!inode) {
		memset(view, 0, sizeof(*view));
		view->state = SUSFS_CREATE_ST_ABSENT;
		view->parent_ro = op->parent_ro;
		return 0;
	}
	memset(view, 0, sizeof(*view));
	view->state = SUSFS_CREATE_ST_EXISTS;
	view->parent_ro = op->parent_ro;
	view->ino = inode->i_ino;
	view->s_dev = inode->i_sb->s_dev;
	view->i_uid = inode->i_uid.val;
	view->sb_magic = inode->i_sb->s_magic;
	strscpy(view->name, op->dentry->d_name.name, sizeof(view->name));
	return 1;
}

int susfs_create_vfs_parent_permission_op(struct susfs_create_op *op)
{
	if (!op || !op->parent_held)
		return 0;
	return susfs_create_vfs_parent_permission(d_inode(op->parent.dentry));
}

static __nocfi noinline char *create_d_path(const struct path *path, char *buf,
					   int buflen)
{
	return create_d_path_fn(path, buf, buflen);
}

int susfs_create_vfs_path(struct susfs_create_op *op, char *buf, size_t len)
{
	char tmp[SUSFS_CREATE_PATH_MAX];
	char *p;
	size_t n;

	if (!op || !buf || !len || !create_d_path_fn)
		return -EOPNOTSUPP;
	if (op->state != CREATE_OP_PARENTAT && op->state != CREATE_OP_LOCKED)
		return -EINVAL;
	if (len > sizeof(tmp))
		len = sizeof(tmp);
	p = create_d_path(&op->parent, tmp, (int)len);
	if (IS_ERR_OR_NULL(p))
		return -EIO;
	if (p != tmp) {
		n = strlen(p);
		if (n + 1 > sizeof(tmp))
			return -ENAMETOOLONG;
		memmove(tmp, p, n + 1);
	}
	n = strlen(tmp);
	if (n && tmp[n - 1] != '/') {
		if (n + 1 >= sizeof(tmp))
			return -ENAMETOOLONG;
		tmp[n++] = '/';
	}
	if (n + op->last.len >= sizeof(tmp))
		return -ENAMETOOLONG;
	memcpy(tmp + n, op->last.name, op->last.len);
	n += op->last.len;
	tmp[n] = 0;
	if (n >= len)
		return -ENAMETOOLONG;
	memcpy(buf, tmp, n + 1);
	return 0;
}

void susfs_create_vfs_end(struct susfs_create_op *op)
{
	struct susfs_parentat_end_plan plan;

	if (!op)
		return;
	create_op_unlock(op);
	/* path_put() on a path that was never filled would put a NULL mount; the flag alone
	 * is not proof that filename_parentat() filled it (see susfs_create_vfs_begin()). */
	plan = susfs_parentat_plan_end(op->parent_held, &op->parent, op->name);
	if (plan.put_parent)
		path_put(&op->parent);
	if (plan.put_name)
		create_putname(plan.put_name);
	kfree(op);
}

static umode_t create_strip_umask(struct inode *dir, umode_t mode)
{
	if (!IS_POSIXACL(dir))
		mode &= ~current_umask();
	return mode;
}

static __nocfi noinline int create_security_mkdir(const struct path *path,
                                                  struct dentry *dentry, umode_t mode)
{
	if (!create_security_path_mkdir_fn)
		return 0;
	return create_security_path_mkdir_fn(path, dentry, mode);
}

static __nocfi noinline int create_vfs_mkdir(struct path *path,
                                             struct dentry *dentry, umode_t mode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return create_vfs_mkdir_fn(mnt_idmap(path->mnt), d_inode(path->dentry),
				   dentry, mode);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return create_vfs_mkdir_fn(mnt_user_ns(path->mnt), d_inode(path->dentry),
				   dentry, mode);
#else
	return create_vfs_mkdir_fn(d_inode(path->dentry), dentry, mode);
#endif
}

static __nocfi noinline void create_done_path(struct path *path, struct dentry *dentry)
{
	create_done_path_create_fn(path, dentry);
}

/* Commit only the mkdir shape for now.  The security hook runs first, then vfs_mkdir();
 * done_path_create() consumes the parent lock, mount write reference and dentry, so
 * those held bits are cleared here even when the mkdir itself failed. */
int susfs_create_vfs_commit(struct susfs_create_op *op, umode_t mode)
{
	int rc;

	if (!op || op->state != CREATE_OP_LOCKED || !op->dentry_held ||
	    d_is_positive(op->dentry))
		return -EINVAL;
	if (!create_takeover_ready)
		return -EOPNOTSUPP;

	mode = create_strip_umask(d_inode(op->parent.dentry), mode);
	rc = create_security_mkdir(&op->parent, op->dentry, mode);
	if (!rc)
		rc = create_vfs_mkdir(&op->parent, op->dentry, mode);

	create_done_path(&op->parent, op->dentry);
	op->dentry = NULL;
	op->dentry_held = false;
	op->lock_held = false;
	op->write_held = false;
	op->state = rc ? CREATE_OP_COMMITTED_ERROR : CREATE_OP_COMMITTED;
	return rc;
}
