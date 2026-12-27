/* SPDX-License-Identifier: GPL-2.0-only */
/* Host contract test for susfs_create_view.h. */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "susfs_create_view.h"

static struct susfs_create_view base_view(enum susfs_create_state state)
{
	struct susfs_create_view v;

	memset(&v, 0, sizeof(v));
	v.kind = SUSFS_CREATE_VIEW_MKDIRAT;
	v.state = state;
	v.rule_matched = true;
	v.ordinary_rule = true;
	v.hide_from_apps = true;
	v.caller_is_app = true;
	v.caller_uid = 10000;
	v.i_uid = 0;
	return v;
}

int main(void)
{
	struct susfs_create_view v;
	struct susfs_create_decision d;

	d = susfs_create_decide_core(NULL);
	assert(d.action == SUSFS_CREATE_ERROR);

	v = base_view(SUSFS_CREATE_ST_ABSENT);
	assert(susfs_create_decide_core(&v).action == SUSFS_CREATE_PASS);

	v = base_view(SUSFS_CREATE_ST_ABSENT);
	v.pending = true;
	assert(susfs_create_decide_core(&v).action == SUSFS_CREATE_HIDE);

	v = base_view(SUSFS_CREATE_ST_ABSENT);
	v.pending = true;
	v.caller_is_app = false;
	assert(susfs_create_decide_core(&v).action == SUSFS_CREATE_PASS);

	v = base_view(SUSFS_CREATE_ST_ABSENT);
	v.pending = true;
	v.hide_from_apps = false;
	assert(susfs_create_decide_core(&v).action == SUSFS_CREATE_HIDE);

	v = base_view(SUSFS_CREATE_ST_ABSENT);
	v.pending = true;
	v.ordinary_rule = false;
	v.self_protect = true;
	v.control_visible = true;
	assert(susfs_create_decide_core(&v).action == SUSFS_CREATE_PASS);

	v = base_view(SUSFS_CREATE_ST_ABSENT);
	v.pending = true;
	v.ordinary_rule = false;
	v.self_protect = true;
	v.control_visible = false;
	assert(susfs_create_decide_core(&v).action == SUSFS_CREATE_HIDE);

	v = base_view(SUSFS_CREATE_ST_NOT_NAME);
	assert(susfs_create_decide_core(&v).action == SUSFS_CREATE_NOT_NAME);

	v = base_view(SUSFS_CREATE_ST_ERROR);
	assert(susfs_create_decide_core(&v).action == SUSFS_CREATE_ERROR);

	v = base_view(SUSFS_CREATE_ST_EXISTS);
	v.rule_matched = false;
	assert(susfs_create_decide_core(&v).action == SUSFS_CREATE_PASS);

	v = base_view(SUSFS_CREATE_ST_EXISTS);
	v.hide_from_apps = false;
	assert(susfs_create_decide_core(&v).action == SUSFS_CREATE_HIDE);

	v = base_view(SUSFS_CREATE_ST_EXISTS);
	v.caller_is_app = false;
	assert(susfs_create_decide_core(&v).action == SUSFS_CREATE_PASS);

	v = base_view(SUSFS_CREATE_ST_EXISTS);
	v.caller_uid = v.i_uid;
	assert(susfs_create_decide_core(&v).action == SUSFS_CREATE_PASS);

	v = base_view(SUSFS_CREATE_ST_EXISTS);
	v.ordinary_rule = false;
	v.self_protect = true;
	v.control_visible = true;
	assert(susfs_create_decide_core(&v).action == SUSFS_CREATE_PASS);

	v = base_view(SUSFS_CREATE_ST_EXISTS);
	v.ordinary_rule = false;
	v.self_protect = true;
	v.control_visible = false;
	assert(susfs_create_decide_core(&v).action == SUSFS_CREATE_HIDE);

	v = base_view(SUSFS_CREATE_ST_EXISTS);
	d = susfs_create_decide_core(&v);
	assert(d.action == SUSFS_CREATE_HIDE);
	assert(d.need_parent_permission);
	assert(d.err == -EACCES);

	v = base_view(SUSFS_CREATE_ST_EXISTS);
	v.parent_ro = true;
	d = susfs_create_decide_core(&v);
	assert(d.action == SUSFS_CREATE_HIDE);
	assert(d.err == -EROFS);

	v = base_view(SUSFS_CREATE_ST_ABSENT);
	v.pending = true;
	v.parent_ro = true;
	d = susfs_create_decide_core(&v);
	assert(d.action == SUSFS_CREATE_HIDE);
	assert(d.err == -EROFS);

	v = base_view(SUSFS_CREATE_ST_EXISTS);
	v.kind = SUSFS_CREATE_VIEW_LINKAT;
	v.link_old = true;
	v.parent_ro = true;
	d = susfs_create_decide_core(&v);
	assert(d.action == SUSFS_CREATE_HIDE_OLD);
	assert(d.err == -ENOENT);

	v.link_old = false;
	v.parent_ro = false;
	d = susfs_create_decide_core(&v);
	assert(d.action == SUSFS_CREATE_HIDE_NEW);
	assert(d.err == -EACCES);

	v.parent_ro = true;
	d = susfs_create_decide_core(&v);
	assert(d.action == SUSFS_CREATE_HIDE_NEW);
	assert(d.err == -EROFS);

	/* Cheap gates: only a pending (unresolved) rule needs the pre-read; resolved
	 * rules and self-protect entries leave successful creates alone and are
	 * resolved from the kernel's error answer. */
	assert(!susfs_create_pre_needed(9999, true));
	assert(!susfs_create_pre_needed(10000, false));
	assert(susfs_create_pre_needed(10000, true));

	assert(!susfs_create_post_eexist_needed(10000, false, true, 0));
	assert(!susfs_create_post_eexist_needed(10000, false, true, -ENOENT));
	assert(!susfs_create_post_eexist_needed(10000, false, false, -EEXIST));
	assert(!susfs_create_post_eexist_needed(10000, true, true, -EEXIST));
	assert(!susfs_create_post_eexist_needed(9999, false, true, -EEXIST));
	/* Resolved operator rules (no pending rule) use the post answer. */
	assert(susfs_create_post_eexist_needed(10000, false, true, -EEXIST));

	/* linkat's old path hidden on another filesystem answers EXDEV before the
	 * kernel's create lookup; any negative answer is re-resolved for hidden ends. */
	assert(!susfs_create_post_err_needed(10000, false, true, 0));
	assert(susfs_create_post_err_needed(10000, false, true, -EXDEV));
	assert(susfs_create_post_err_needed(10000, false, true, -EPERM));
	assert(susfs_create_post_err_needed(10000, false, true, -ENOENT));
	assert(susfs_create_post_err_needed(10000, false, true, -EEXIST));
	assert(!susfs_create_post_err_needed(10000, true, true, -EXDEV));
	assert(!susfs_create_post_err_needed(10000, false, false, -EXDEV));
	assert(!susfs_create_post_err_needed(9999, false, true, -EXDEV));

	/* A hidden procfs entry answers ENOENT whatever the parent permission would
	 * have said, and that answer does not need the parent permission check. */
	v = base_view(SUSFS_CREATE_ST_EXISTS);
	v.ordinary_rule = false;
	v.self_protect = true;
	v.control_visible = false;
	d = susfs_create_decide_for_rule(&v, true);
	assert(d.action == SUSFS_CREATE_HIDE);
	assert(d.err == -ENOENT);
	assert(!d.need_parent_permission);
	v.control_visible = true;
	d = susfs_create_decide_for_rule(&v, true);
	assert(d.action == SUSFS_CREATE_PASS);

	v = base_view(SUSFS_CREATE_ST_EXISTS);
	v.ordinary_rule = false;
	v.self_protect = true;
	v.control_visible = false;
	v.kind = SUSFS_CREATE_VIEW_LINKAT;
	v.link_old = false;
	d = susfs_create_decide_for_rule(&v, true);
	assert(d.action == SUSFS_CREATE_HIDE_NEW);
	assert(d.err == -ENOENT);
	assert(!d.need_parent_permission);
	d = susfs_create_decide_for_rule(&v, false);
	assert(d.action == SUSFS_CREATE_HIDE_NEW);
	assert(d.err == -EACCES);
	assert(d.need_parent_permission);

	v = base_view(SUSFS_CREATE_ST_EXISTS);
	v.ordinary_rule = false;
	v.self_protect = true;
	v.control_visible = false;
	v.kind = SUSFS_CREATE_VIEW_LINKAT;
	v.link_old = true;
	d = susfs_create_decide_for_rule(&v, true);
	/* This is the errno the linkat old-path post-error answer returns for EXDEV
	 * (and EPERM/ENOENT/EEXIST) when the proc node is hidden from the caller. */
	assert(d.action == SUSFS_CREATE_HIDE_OLD);
	assert(d.err == -ENOENT);

	puts("susfs_create_view: ok");
	return 0;
}
