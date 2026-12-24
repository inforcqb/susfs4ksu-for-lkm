/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * susfs_create_policy.c - create gate policy
 */

#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/err.h>
#include <linux/cred.h>
#include <linux/string.h>
#include <linux/module.h>

#include "sus_path.h"
#include "susfs_create_op.h"
#include "susfs_create_policy.h"
#include "susfs_create_view.h"
#include "sus_path_match.h"
#include "ksu_umount_gate.h"
#include "ksu_allow_gate.h"

/* P2d opt-in: take the absent mkdir through the op commit instead of the
 * kernel entry.  Default off until the hidden-absent rules are defined. */
static int create_commit;
module_param(create_commit, int, 0644);

bool susfs_create_commit_enabled(void)
{
	return READ_ONCE(create_commit);
}

static void create_view_fill_caller(struct susfs_create_view *v)
{
	v->caller_uid = current_uid().val;
	v->caller_is_app = susfs_is_current_proc_umounted_app();
	v->caller_is_su = susfs_control_visible();
	v->control_visible = susfs_control_visible();
	v->hide_from_apps = sus_path_hide_from_apps();
}

static int create_view_decide(struct susfs_create_view *v,
			      struct susfs_create_decision *d)
{
	struct sus_path_match m;
	int rc;

	rc = sus_path_rule_match(v, &m);
	if (rc)
		return rc;
	v->rule_matched = m.rule_matched;
	v->ordinary_rule = m.ordinary_rule;
	v->self_protect = m.self_protect;
	v->pending = m.pending;
	*d = susfs_create_decide_core(v);
	/* Keep the create view interface unchanged; a rule marked procfs at
	 * write/resolve time maps a hidden create to ENOENT at this layer. */
	if (m.procfs &&
	    (d->action == SUSFS_CREATE_HIDE ||
	     d->action == SUSFS_CREATE_HIDE_NEW)) {
		d->err = -ENOENT;
		d->need_parent_permission = false;
	}
	return 0;
}

int susfs_create_mkdirat_commit(int dfd, const char __user *path, umode_t mode,
				 int *handled)
{
	struct susfs_create_op *op;
	struct susfs_create_view v;
	int rc;

	*handled = 0;
	op = susfs_create_vfs_begin(dfd, path, &rc);
	if (!op)
		return 0;
	if (!susfs_create_vfs_is_name(op)) {
		susfs_create_vfs_end(op);
		return 0;
	}
	rc = susfs_create_vfs_lock(op);
	if (rc) {
		susfs_create_vfs_end(op);
		return 0;
	}
	rc = susfs_create_vfs_status(op, &v);
	if (rc != 0) {
		/* Positive dentry: the caller's existing-name path handles it. */
		susfs_create_vfs_end(op);
		return 0;
	}
	rc = susfs_create_vfs_commit(op, mode);
	if (rc == -EOPNOTSUPP) {
		susfs_create_vfs_end(op);
		return 0;
	}
	*handled = 1;
	susfs_create_vfs_end(op);
	return rc;
}

int susfs_create_name_hidden(int dfd, const char __user *path,
			     enum susfs_create_kind kind, bool link_old)
{
	struct susfs_create_view v;
	struct susfs_create_decision d;
	struct susfs_create_op *op;
	int err = 0;
	int rc;

	/* The create gate exists for the app-visible answer on a hidden name.
	 * Init/zygote/system_server (and every caller below the app uid range)
	 * create during boot: a permanently registered self-protect rule must not
	 * turn each of their mkdirat/mknodat/symlinkat/linkat into a path lookup. */
	if (current_uid().val < 10000)
		return 0;

	/* Self-protect rules (the module's own proc nodes) also need the create
	 * family to answer ENOENT instead of filename_create()'s EEXIST. */
	if (!sus_path_rules_present())
		return 0;

	op = susfs_create_vfs_begin(dfd, path, &rc);
	if (!op)
		return 0;

	memset(&v, 0, sizeof(v));
	if (!susfs_create_vfs_is_name(op)) {
		rc = susfs_create_vfs_status(op, &v);	/* NOT_NAME */
		goto out;
	}
	rc = susfs_create_vfs_lookup(op);
	if (rc)
		goto out;
	rc = susfs_create_vfs_status(op, &v);
	if (rc < 0)
		goto out;

	v.kind = kind;
	v.link_old = link_old;
	create_view_fill_caller(&v);
	susfs_create_vfs_path(op, v.path, sizeof(v.path));

	rc = create_view_decide(&v, &d);
	if (rc)
		goto out;
	if (d.need_parent_permission) {
		int perm_rc = susfs_create_vfs_parent_permission_op(op);

		if (perm_rc == -EROFS &&
		    (d.action == SUSFS_CREATE_HIDE ||
		     d.action == SUSFS_CREATE_HIDE_NEW))
			d.err = -EROFS;
	}

	if (d.action == SUSFS_CREATE_HIDE ||
	    d.action == SUSFS_CREATE_HIDE_OLD ||
	    d.action == SUSFS_CREATE_HIDE_NEW)
		err = d.err ? d.err : -EACCES;
out:
	susfs_create_vfs_end(op);
	return err;
}
