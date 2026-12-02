/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Host contract test for susfs_create_parentat.h.
 *
 * Build twice to exercise both ABI configurations:
 *   cc -std=c11 -Wall -Wextra -Werror -I kernel -DPARENTAT_TEST_LEGACY=1 tools/susfs_create_parentat_test.c
 *   cc -std=c11 -Wall -Wextra -Werror -I kernel -DPARENTAT_TEST_LEGACY=0 tools/susfs_create_parentat_test.c
 */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifndef PARENTAT_TEST_LEGACY
#error "define PARENTAT_TEST_LEGACY to 0 or 1"
#endif

#define SUSFS_PARENTAT_USE_LEGACY PARENTAT_TEST_LEGACY
#include "susfs_create_parentat.h"

#define TEST_LAST_NORM 0
#define TEST_LAST_ROOT 1
#define TEST_LAST_DOT 2
#define TEST_LAST_DOTDOT 3

struct vfsmount {
	int id;
	int refcnt;
};

struct dentry {
	int id;
	int refcnt;
};

struct filename {
	const char *text;
	int refcnt;
};

struct qstr {
	const char *name;
	unsigned int len;
};

static void *test_err_ptr(int err)
{
	return (void *)(intptr_t)err;
}

static int g_putname_calls;
static struct filename *g_last_putname_arg;
static int g_path_put_calls;

static void fake_putname(struct filename *name)
{
	assert(name != NULL);
	assert(!susfs_parentat_is_err(name));
	assert(name->refcnt > 0);
	name->refcnt--;
	g_putname_calls++;
	g_last_putname_arg = name;
}

static void fake_path_put(struct path *p)
{
	assert(p != NULL);
	assert(p->mnt != NULL);
	assert(p->dentry != NULL);
	assert(p->mnt->refcnt > 0);
	assert(p->dentry->refcnt > 0);
	p->mnt->refcnt--;
	p->dentry->refcnt--;
	g_path_put_calls++;
}

struct fake_parentat_cfg {
	int mode;
	int err_rc;
	struct filename *custom_ptr;
	struct vfsmount *out_mnt;
	struct dentry *out_dentry;
	int out_type;
	const char *out_last;
	bool scribble_parent_on_fail;
	bool take_parent_refs;
};

struct fake_parentat_obs {
	int calls_legacy6;
	int calls_int6;
	int calls_int7;
	int dfd;
	struct filename *name;
	unsigned int flags;
	struct path *parent;
	struct qstr *last;
	int *type;
	const struct path *root;
	bool root_seen;
};

static struct fake_parentat_cfg g_cfg;
static struct fake_parentat_obs g_obs;

static void reset_obs(void)
{
	memset(&g_obs, 0, sizeof(g_obs));
	g_putname_calls = 0;
	g_last_putname_arg = NULL;
	g_path_put_calls = 0;
}

enum {
	CFG_OK = 0,
	CFG_ERR,
	CFG_CUSTOM_PTR,
	CFG_POSITIVE_INT,
};

#if PARENTAT_TEST_LEGACY
static struct filename *fake_legacy_parentat(int dfd, struct filename *name,
					     unsigned int flags,
					     struct path *parent,
					     struct qstr *last, int *type)
{
	g_obs.calls_legacy6++;
	g_obs.dfd = dfd;
	g_obs.name = name;
	g_obs.flags = flags;
	g_obs.parent = parent;
	g_obs.last = last;
	g_obs.type = type;

	if (g_cfg.mode == CFG_OK) {
		parent->mnt = g_cfg.out_mnt;
		parent->dentry = g_cfg.out_dentry;
		if (g_cfg.take_parent_refs && parent->mnt && parent->dentry) {
			parent->mnt->refcnt++;
			parent->dentry->refcnt++;
		}
		last->name = g_cfg.out_last;
		last->len = g_cfg.out_last ? (unsigned int)strlen(g_cfg.out_last) : 0;
		*type = g_cfg.out_type;
		return name;
	}
	if (g_cfg.mode == CFG_ERR) {
		if (g_cfg.scribble_parent_on_fail) {
			parent->mnt = g_cfg.out_mnt;
			parent->dentry = g_cfg.out_dentry;
		}
		/* < 5.15 filename_parentat() calls putname(name) before returning ERR_PTR. */
		fake_putname(name);
		return (struct filename *)test_err_ptr(g_cfg.err_rc);
	}
	if (g_cfg.scribble_parent_on_fail) {
		parent->mnt = g_cfg.out_mnt;
		parent->dentry = g_cfg.out_dentry;
	}
	return g_cfg.custom_ptr;
}
#else
static int fake_int6_parentat(int dfd, struct filename *name,
			      unsigned int flags, struct path *parent,
			      struct qstr *last, int *type)
{
	g_obs.calls_int6++;
	g_obs.dfd = dfd;
	g_obs.name = name;
	g_obs.flags = flags;
	g_obs.parent = parent;
	g_obs.last = last;
	g_obs.type = type;

	if (g_cfg.mode == CFG_OK) {
		parent->mnt = g_cfg.out_mnt;
		parent->dentry = g_cfg.out_dentry;
		if (g_cfg.take_parent_refs && parent->mnt && parent->dentry) {
			parent->mnt->refcnt++;
			parent->dentry->refcnt++;
		}
		last->name = g_cfg.out_last;
		last->len = g_cfg.out_last ? (unsigned int)strlen(g_cfg.out_last) : 0;
		*type = g_cfg.out_type;
		return 0;
	}
	if (g_cfg.scribble_parent_on_fail) {
		parent->mnt = g_cfg.out_mnt;
		parent->dentry = g_cfg.out_dentry;
	}
	return g_cfg.err_rc;
}

static int fake_int7_parentat(int dfd, struct filename *name,
			      unsigned int flags, struct path *parent,
			      struct qstr *last, int *type,
			      const struct path *root)
{
	g_obs.calls_int7++;
	g_obs.dfd = dfd;
	g_obs.name = name;
	g_obs.flags = flags;
	g_obs.parent = parent;
	g_obs.last = last;
	g_obs.type = type;
	g_obs.root = root;
	g_obs.root_seen = true;

	if (g_cfg.mode == CFG_OK) {
		parent->mnt = g_cfg.out_mnt;
		parent->dentry = g_cfg.out_dentry;
		if (g_cfg.take_parent_refs && parent->mnt && parent->dentry) {
			parent->mnt->refcnt++;
			parent->dentry->refcnt++;
		}
		last->name = g_cfg.out_last;
		last->len = g_cfg.out_last ? (unsigned int)strlen(g_cfg.out_last) : 0;
		*type = g_cfg.out_type;
		return 0;
	}
	if (g_cfg.scribble_parent_on_fail) {
		parent->mnt = g_cfg.out_mnt;
		parent->dentry = g_cfg.out_dentry;
	}
	return g_cfg.err_rc;
}
#endif

/* Thin harness around the production helpers in susfs_create_parentat.h. */
enum test_op_state {
	OP_NEW = 0,
	OP_PARENTAT,
	OP_NOT_NAME,
	OP_LOCKED,
	OP_ERROR,
};

struct test_op {
	struct filename *name;
	struct path parent;
	struct qstr last;
	int type;
	enum test_op_state state;
	int err;
	bool parent_held;
	bool write_held;
	bool lock_held;
};

static bool run_begin(struct test_op *op, const struct susfs_parentat_target *t,
		      int dfd, struct filename *getname_ret, int *err_out)
{
	struct susfs_parentat_result res;

	memset(op, 0, sizeof(*op));
	if (err_out)
		*err_out = 0;

	if (!getname_ret || susfs_parentat_is_err(getname_ret)) {
		if (err_out)
			*err_out = susfs_parentat_is_err(getname_ret)
					   ? susfs_parentat_ptr_err(getname_ret)
					   : -EINVAL;
		return false;
	}
	op->name = getname_ret;

	res = susfs_parentat_call(t, dfd, op->name, &op->parent, &op->last,
				  &op->type);
	op->err = susfs_parentat_apply_result(&res, &op->name, &op->parent,
					      &op->parent_held);
	op->state = op->err ? OP_ERROR
			    : ((op->type == TEST_LAST_NORM) ? OP_PARENTAT
							    : OP_NOT_NAME);
	if (err_out)
		*err_out = op->err;
	return true;
}

static int run_lock(struct test_op *op, int lookup_rc)
{
	if (op->state != OP_PARENTAT)
		return op->err ? op->err : -EINVAL;
	if (!op->parent.mnt || !op->parent.dentry) {
		op->err = -EINVAL;
		op->state = OP_ERROR;
		return -EINVAL;
	}
	op->write_held = true;
	op->lock_held = true;
	if (lookup_rc < 0) {
		op->lock_held = false;
		op->write_held = false;
		op->err = lookup_rc;
		op->state = OP_ERROR;
		return lookup_rc;
	}
	op->state = OP_LOCKED;
	return 0;
}

static void run_end(struct test_op *op)
{
	struct susfs_parentat_end_plan plan;

	op->lock_held = false;
	op->write_held = false;
	plan = susfs_parentat_plan_end(op->parent_held, &op->parent, op->name);
	if (plan.put_parent)
		fake_path_put(&op->parent);
	if (plan.put_name)
		fake_putname(plan.put_name);
}

static enum susfs_parentat_init_state
run_vfs_init(bool has_getname, bool has_putname, void *fn6, void *fn7,
	     bool has_lookup_excl, bool has_lookup_len,
	     bool has_done, bool has_mkdir,
	     int btf_init_rc, int btf_check_rc,
	     struct susfs_parentat_target *out_target,
	     bool *btf_checked_out, int *gate_hooks_registered)
{
	struct susfs_parentat_init_inputs in = {
		.has_getname = has_getname,
		.has_putname = has_putname,
		.has_lookup_excl = has_lookup_excl,
		.has_lookup_len = has_lookup_len,
		.has_done_path_create = has_done,
		.has_vfs_mkdir = has_mkdir,
		.btf_decision = SUSFS_PARENTAT_BTF_UNAVAILABLE,
	};
	struct susfs_parentat_btf_spec spec;
	enum susfs_parentat_init_state state;

	memset(out_target, 0, sizeof(*out_target));
	if (btf_checked_out)
		*btf_checked_out = false;
	if (gate_hooks_registered)
		*gate_hooks_registered = 0;

	if (has_getname && has_putname)
		in.parentat_kind = susfs_parentat_select(fn6, fn7, out_target);

	if (susfs_parentat_decide_init(&in) != SUSFS_PARENTAT_INIT_FAILED) {
		assert(susfs_parentat_btf_spec_for(out_target->kind, &spec));
		if (btf_init_rc == 0 && btf_checked_out)
			*btf_checked_out = true;
		in.btf_decision = susfs_parentat_btf_decide(btf_init_rc,
							    btf_check_rc);
	}

	state = susfs_parentat_decide_init(&in);
	if (state == SUSFS_PARENTAT_INIT_FAILED) {
		memset(out_target, 0, sizeof(*out_target));
	} else if (gate_hooks_registered) {
		*gate_hooks_registered = 4;
	}
	return state;
}

static void test_btf_and_init_contracts(void)
{
	struct susfs_parentat_btf_spec spec;
	struct susfs_parentat_end_plan plan;
	struct vfsmount mnt = { .id = 1, .refcnt = 1 };
	struct dentry dentry = { .id = 2, .refcnt = 1 };
	struct path full = { .mnt = &mnt, .dentry = &dentry };
	struct path partial_mnt = { .mnt = &mnt, .dentry = NULL };
	struct path partial_dentry = { .mnt = NULL, .dentry = &dentry };
	struct filename fn = { .text = "/a", .refcnt = 1 };

	assert(susfs_parentat_btf_decide(0, 0) == SUSFS_PARENTAT_BTF_MATCHED);
	assert(susfs_parentat_btf_decide(-EOPNOTSUPP, -EINVAL) ==
	       SUSFS_PARENTAT_BTF_UNAVAILABLE);
	assert(susfs_parentat_btf_decide(0, -ENOENT) ==
	       SUSFS_PARENTAT_BTF_UNAVAILABLE);
	assert(susfs_parentat_btf_decide(0, -EINVAL) ==
	       SUSFS_PARENTAT_BTF_REJECTED);
	assert(susfs_parentat_btf_decide(-EINVAL, 0) ==
	       SUSFS_PARENTAT_BTF_REJECTED);
	assert(susfs_parentat_btf_decide(-E2BIG, 0) ==
	       SUSFS_PARENTAT_BTF_REJECTED);

	assert(susfs_parentat_decide_init(NULL) == SUSFS_PARENTAT_INIT_FAILED);

	assert(!susfs_parentat_btf_spec_for(SUSFS_PARENTAT_NONE, &spec));
	assert(!susfs_parentat_btf_spec_for(SUSFS_PARENTAT_INT_6, NULL));

	assert(susfs_parentat_btf_spec_for(SUSFS_PARENTAT_LEGACY_6, &spec));
	assert(strcmp(spec.result, "filename*") == 0);
	assert(spec.param_count == 6);
	assert(strcmp(spec.params[0], "int") == 0);
	assert(strcmp(spec.params[1], "filename*") == 0);
	assert(strcmp(spec.params[2], "uint") == 0);
	assert(strcmp(spec.params[3], "path*") == 0);
	assert(strcmp(spec.params[4], "qstr*") == 0);
	assert(strcmp(spec.params[5], "int*") == 0);

	assert(susfs_parentat_btf_spec_for(SUSFS_PARENTAT_INT_6, &spec));
	assert(strcmp(spec.result, "int") == 0);
	assert(spec.param_count == 6);

	assert(susfs_parentat_btf_spec_for(SUSFS_PARENTAT_INT_7, &spec));
	assert(strcmp(spec.result, "int") == 0);
	assert(spec.param_count == 7);
	assert(strcmp(spec.params[6], "path*") == 0);

	/* Direct tests of production end-cleanup planner. */
	plan = susfs_parentat_plan_end(true, &full, &fn);
	assert(plan.put_parent && plan.put_name == &fn);

	plan = susfs_parentat_plan_end(false, &full, &fn);
	assert(!plan.put_parent && plan.put_name == &fn);

	plan = susfs_parentat_plan_end(true, &partial_mnt, &fn);
	assert(!plan.put_parent && plan.put_name == &fn);

	plan = susfs_parentat_plan_end(true, &partial_dentry, NULL);
	assert(!plan.put_parent && plan.put_name == NULL);

	plan = susfs_parentat_plan_end(false, &full,
				       (struct filename *)test_err_ptr(-ENOENT));
	assert(!plan.put_parent && plan.put_name == NULL);
}

#if PARENTAT_TEST_LEGACY
static void test_legacy_abi(void)
{
	struct susfs_parentat_target t;
	struct vfsmount mnt = { .id = 1, .refcnt = 0 };
	struct dentry dentry = { .id = 2, .refcnt = 0 };
	struct filename fn, other_fn;
	struct path parent;
	struct qstr last;
	int type = -1;
	struct susfs_parentat_result res;
	bool btf_checked = false;
	int hooks = 0;

	/* Selection & init matrix for < 5.15: missing any prerequisite -> 0 hooks registered. */
	assert(susfs_parentat_select(NULL, (void *)(uintptr_t)0x1234, &t) ==
	       SUSFS_PARENTAT_NONE);
	assert(susfs_parentat_select((void *)fake_legacy_parentat,
				     (void *)(uintptr_t)0x1234, &t) ==
	       SUSFS_PARENTAT_LEGACY_6);
	assert(strcmp(t.symbol, "filename_parentat") == 0);
	assert(t.legacy_fn == fake_legacy_parentat);
	assert(t.int6_fn == NULL && t.int7_fn == NULL);

	assert(run_vfs_init(false, true, (void *)fake_legacy_parentat, NULL,
			    true, true, true, true, 0, 0, &t, &btf_checked,
			    &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && !btf_checked && t.kind == SUSFS_PARENTAT_NONE);

	assert(run_vfs_init(true, false, (void *)fake_legacy_parentat, NULL,
			    true, true, true, true, 0, 0, &t, &btf_checked,
			    &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && !btf_checked && t.kind == SUSFS_PARENTAT_NONE);

	assert(run_vfs_init(true, true, NULL, (void *)(uintptr_t)0x1234,
			    true, true, true, true, 0, 0, &t, &btf_checked,
			    &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && !btf_checked);

	assert(run_vfs_init(true, true, (void *)fake_legacy_parentat, NULL,
			    false, false, true, true, 0, 0, &t, &btf_checked,
			    &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && !btf_checked);

	assert(run_vfs_init(true, true, (void *)fake_legacy_parentat, NULL,
			    true, true, false, true, 0, 0, &t, &btf_checked,
			    &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && !btf_checked);

	assert(run_vfs_init(true, true, (void *)fake_legacy_parentat, NULL,
			    true, true, true, false, 0, 0, &t, &btf_checked,
			    &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && !btf_checked);

	assert(run_vfs_init(true, true, (void *)fake_legacy_parentat, NULL,
			    false, true, true, true, -EOPNOTSUPP, 0, &t,
			    &btf_checked, &hooks) == SUSFS_PARENTAT_INIT_FALLBACK);
	assert(hooks == 4 && !btf_checked && t.kind == SUSFS_PARENTAT_LEGACY_6);

	assert(run_vfs_init(true, true, (void *)fake_legacy_parentat, NULL,
			    true, true, true, true, 0, -EINVAL, &t,
			    &btf_checked, &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && btf_checked && t.kind == SUSFS_PARENTAT_NONE);

	assert(run_vfs_init(true, true, (void *)fake_legacy_parentat, NULL,
			    true, true, true, true, 0, 0, &t, &btf_checked,
			    &hooks) == SUSFS_PARENTAT_INIT_OK);
	assert(hooks == 4 && btf_checked && t.kind == SUSFS_PARENTAT_LEGACY_6);

	/* 1. Normal success: returns exact orig_name with complete parent. */
	reset_obs();
	fn = (struct filename){ .text = "/data/foo", .refcnt = 1 };
	g_cfg = (struct fake_parentat_cfg){
		.mode = CFG_OK,
		.out_mnt = &mnt,
		.out_dentry = &dentry,
		.out_type = TEST_LAST_NORM,
		.out_last = "foo",
		.take_parent_refs = true,
	};
	res = susfs_parentat_call(&t, -100, &fn, &parent, &last, &type);
	assert(g_obs.calls_legacy6 == 1);
	assert(g_obs.dfd == -100 && g_obs.name == &fn && g_obs.flags == 0);
	assert(g_obs.parent == &parent && g_obs.last == &last && g_obs.type == &type);
	assert(res.err == 0 && res.caller_owns_name && res.parent_held &&
	       !res.contract_violation);
	assert(parent.mnt == &mnt && parent.dentry == &dentry);
	assert(mnt.refcnt == 1 && dentry.refcnt == 1 && fn.refcnt == 1);
	fake_path_put(&parent);
	fake_putname(&fn);
	assert(mnt.refcnt == 0 && dentry.refcnt == 0 && fn.refcnt == 0);

	/* 2. Normal errors (-ENOENT, -EACCES): kernel consumes name once; caller end() 0 times. */
	{
		const int errs[] = { -ENOENT, -EACCES };
		size_t i;

		for (i = 0; i < sizeof(errs) / sizeof(errs[0]); i++) {
			struct test_op op;
			int err = 0;

			reset_obs();
			fn = (struct filename){ .text = "/no/such", .refcnt = 1 };
			g_cfg = (struct fake_parentat_cfg){
				.mode = CFG_ERR,
				.err_rc = errs[i],
				.out_mnt = &mnt,
				.out_dentry = &dentry,
				.scribble_parent_on_fail = true,
			};
			assert(run_begin(&op, &t, -100, &fn, &err));
			assert(err == errs[i] && op.state == OP_ERROR);
			assert(op.name == NULL && !op.parent_held);
			assert(fn.refcnt == 0 && g_putname_calls == 1);
			run_end(&op);
			/* Caller must NOT double-put! Total putname stays 1 (from kernel). */
			assert(g_putname_calls == 1 && g_path_put_calls == 0);
		}
	}

	/* 3. Out-of-contract returns: NULL, 32-bit -ENOENT (0x00000000fffffffe), foreign ptr. */
	{
		struct filename *bad_rets[3];
		size_t i;

		other_fn = (struct filename){ .text = "/other", .refcnt = 1 };
		bad_rets[0] = NULL;
		bad_rets[1] = (struct filename *)(uintptr_t)0x00000000fffffffeULL;
		bad_rets[2] = &other_fn;

		for (i = 0; i < 3; i++) {
			struct test_op op;
			int err = 0;

			reset_obs();
			fn = (struct filename){ .text = "/bad", .refcnt = 1 };
			g_cfg = (struct fake_parentat_cfg){
				.mode = CFG_CUSTOM_PTR,
				.custom_ptr = bad_rets[i],
				.out_mnt = &mnt,
				.out_dentry = &dentry,
				.scribble_parent_on_fail = true,
			};
			assert(run_begin(&op, &t, -100, &fn, &err));
			assert(err == -EINVAL && op.state == OP_ERROR);
			assert(op.name == NULL && !op.parent_held);
			run_end(&op);
			assert(g_putname_calls == 0 && g_path_put_calls == 0);
			assert(other_fn.refcnt == 1);
		}
	}

	/* 4. Legacy success (ret == orig_name) with missing parent fields: free name once, no path_put. */
	{
		struct vfsmount *mnts[3] = { NULL, &mnt, NULL };
		struct dentry *dentries[3] = { NULL, NULL, &dentry };
		size_t i;

		for (i = 0; i < 3; i++) {
			struct test_op op;
			int err = 0;

			reset_obs();
			fn = (struct filename){ .text = "/nullparent", .refcnt = 1 };
			g_cfg = (struct fake_parentat_cfg){
				.mode = CFG_OK,
				.out_mnt = mnts[i],
				.out_dentry = dentries[i],
				.out_type = TEST_LAST_NORM,
				.out_last = "x",
				.take_parent_refs = false,
			};
			assert(run_begin(&op, &t, -100, &fn, &err));
			assert(err == -EINVAL && op.state == OP_ERROR && !op.parent_held);
			assert(op.name == &fn);
			assert(run_lock(&op, 0) == -EINVAL);
			run_end(&op);
			assert(fn.refcnt == 0 && g_putname_calls == 1 &&
			       g_last_putname_arg == &fn && g_path_put_calls == 0);
		}
	}

	/* 5. NOT_NAME (ROOT/DOT/DOTDOT), lock failure, getname error/NULL, interleaved ops. */
	{
		const int types[] = { TEST_LAST_ROOT, TEST_LAST_DOT, TEST_LAST_DOTDOT };
		size_t i;

		for (i = 0; i < 3; i++) {
			struct test_op op;
			int err = 0;

			reset_obs();
			fn = (struct filename){ .text = "/", .refcnt = 1 };
			g_cfg = (struct fake_parentat_cfg){
				.mode = CFG_OK,
				.out_mnt = &mnt,
				.out_dentry = &dentry,
				.out_type = types[i],
				.out_last = "",
				.take_parent_refs = true,
			};
			assert(run_begin(&op, &t, -100, &fn, &err));
			assert(err == 0 && op.state == OP_NOT_NAME && op.parent_held);
			run_end(&op);
			assert(mnt.refcnt == 0 && dentry.refcnt == 0 &&
			       fn.refcnt == 0 && g_path_put_calls == 1 &&
			       g_putname_calls == 1);
		}
	}

	{
		struct test_op op1, op2;
		struct filename fn1 = { .text = "/a", .refcnt = 1 };
		struct filename fn2 = { .text = "/b", .refcnt = 1 };
		int err1 = 0, err2 = 0;

		reset_obs();
		assert(!run_begin(&op1, &t, -100,
				  (struct filename *)test_err_ptr(-EFAULT), &err1));
		assert(err1 == -EFAULT && g_obs.calls_legacy6 == 0 && g_putname_calls == 0);
		assert(!run_begin(&op1, &t, -100, NULL, &err1));
		assert(err1 == -EINVAL && g_obs.calls_legacy6 == 0 && g_putname_calls == 0);

		g_cfg = (struct fake_parentat_cfg){
			.mode = CFG_OK,
			.out_mnt = &mnt,
			.out_dentry = &dentry,
			.out_type = TEST_LAST_NORM,
			.out_last = "a",
			.take_parent_refs = true,
		};
		assert(run_begin(&op1, &t, -100, &fn1, &err1));
		assert(run_begin(&op2, &t, -100, &fn2, &err2));
		assert(err1 == 0 && err2 == 0 && mnt.refcnt == 2 && dentry.refcnt == 2);
		assert(run_lock(&op1, -EACCES) == -EACCES && op1.state == OP_ERROR);
		assert(run_lock(&op2, 0) == 0 && op2.state == OP_LOCKED);
		run_end(&op1);
		assert(mnt.refcnt == 1 && dentry.refcnt == 1 && fn1.refcnt == 0 &&
		       fn2.refcnt == 1);
		run_end(&op2);
		assert(mnt.refcnt == 0 && dentry.refcnt == 0 && fn2.refcnt == 0);
	}
}
#else
static void run_modern_matrix(const struct susfs_parentat_target *t,
			      bool expect_seven_args)
{
	struct vfsmount mnt = { .id = 10, .refcnt = 0 };
	struct dentry dentry = { .id = 20, .refcnt = 0 };
	struct filename fn;
	struct path parent;
	struct qstr last;
	int type = -1;
	struct susfs_parentat_result res;

	/* 1. Normal success (int 0) with complete parent. */
	reset_obs();
	fn = (struct filename){ .text = "/data/modern", .refcnt = 1 };
	g_cfg = (struct fake_parentat_cfg){
		.mode = CFG_OK,
		.out_mnt = &mnt,
		.out_dentry = &dentry,
		.out_type = TEST_LAST_NORM,
		.out_last = "modern",
		.take_parent_refs = true,
	};
	res = susfs_parentat_call(t, 42, &fn, &parent, &last, &type);
	if (expect_seven_args) {
		assert(g_obs.calls_int7 == 1 && g_obs.calls_int6 == 0);
		assert(g_obs.root_seen && g_obs.root == NULL);
	} else {
		assert(g_obs.calls_int6 == 1 && g_obs.calls_int7 == 0);
		assert(!g_obs.root_seen);
	}
	assert(g_obs.dfd == 42 && g_obs.name == &fn && g_obs.flags == 0);
	assert(g_obs.parent == &parent && g_obs.last == &last && g_obs.type == &type);
	assert(res.err == 0 && res.caller_owns_name && res.parent_held &&
	       !res.contract_violation);
	assert(mnt.refcnt == 1 && dentry.refcnt == 1 && fn.refcnt == 1);
	fake_path_put(&parent);
	fake_putname(&fn);
	assert(mnt.refcnt == 0 && dentry.refcnt == 0 && fn.refcnt == 0 &&
	       g_last_putname_arg == &fn);

	/* 2. Normal errors (-ENOENT, -ENOTDIR): caller MUST still own & free original name once. */
	{
		const int errs[] = { -ENOENT, -ENOTDIR };
		size_t i;

		for (i = 0; i < 2; i++) {
			struct test_op op;
			int err = 0;

			reset_obs();
			fn = (struct filename){ .text = "/missing/dir", .refcnt = 1 };
			g_cfg = (struct fake_parentat_cfg){
				.mode = CFG_ERR,
				.err_rc = errs[i],
				.out_mnt = &mnt,
				.out_dentry = &dentry,
				.scribble_parent_on_fail = true,
			};
			assert(run_begin(&op, t, -100, &fn, &err));
			assert(err == errs[i] && op.state == OP_ERROR);
			assert(op.name == &fn && !op.parent_held);
			run_end(&op);
			assert(fn.refcnt == 0 && g_putname_calls == 1 &&
			       g_last_putname_arg == &fn && g_path_put_calls == 0);
		}
	}

	/* 3. Unexpected positive int: converted to -EINVAL, original name still freed once. */
	{
		struct test_op op;
		int err = 0;

		reset_obs();
		fn = (struct filename){ .text = "/weird", .refcnt = 1 };
		g_cfg = (struct fake_parentat_cfg){
			.mode = CFG_POSITIVE_INT,
			.err_rc = 7,
			.out_mnt = &mnt,
			.out_dentry = &dentry,
			.scribble_parent_on_fail = true,
		};
		assert(run_begin(&op, t, -100, &fn, &err));
		assert(err == -EINVAL && op.state == OP_ERROR && !op.parent_held);
		assert(op.name == &fn);
		run_end(&op);
		assert(fn.refcnt == 0 && g_putname_calls == 1 &&
		       g_last_putname_arg == &fn && g_path_put_calls == 0);
	}

	/* 4. Return 0 with missing parent fields: -EINVAL, no path_put, name freed once. */
	{
		struct vfsmount *mnts[3] = { NULL, &mnt, NULL };
		struct dentry *dentries[3] = { NULL, NULL, &dentry };
		size_t i;

		for (i = 0; i < 3; i++) {
			struct test_op op;
			int err = 0;

			reset_obs();
			fn = (struct filename){ .text = "/empty", .refcnt = 1 };
			g_cfg = (struct fake_parentat_cfg){
				.mode = CFG_OK,
				.out_mnt = mnts[i],
				.out_dentry = dentries[i],
				.out_type = TEST_LAST_NORM,
				.out_last = "empty",
				.take_parent_refs = false,
			};
			assert(run_begin(&op, t, -100, &fn, &err));
			assert(err == -EINVAL && op.state == OP_ERROR && !op.parent_held);
			assert(op.name == &fn);
			assert(run_lock(&op, 0) == -EINVAL);
			run_end(&op);
			assert(fn.refcnt == 0 && g_putname_calls == 1 &&
			       g_last_putname_arg == &fn && g_path_put_calls == 0);
		}
	}

	/* 5. NOT_NAME (ROOT/DOT/DOTDOT), lock failure, getname failure, interleaved ops. */
	{
		const int types[] = { TEST_LAST_ROOT, TEST_LAST_DOT, TEST_LAST_DOTDOT };
		size_t i;

		for (i = 0; i < 3; i++) {
			struct test_op op;
			int err = 0;

			reset_obs();
			fn = (struct filename){ .text = "/", .refcnt = 1 };
			g_cfg = (struct fake_parentat_cfg){
				.mode = CFG_OK,
				.out_mnt = &mnt,
				.out_dentry = &dentry,
				.out_type = types[i],
				.out_last = "",
				.take_parent_refs = true,
			};
			assert(run_begin(&op, t, -100, &fn, &err));
			assert(err == 0 && op.state == OP_NOT_NAME && op.parent_held);
			assert(op.name == &fn);
			run_end(&op);
			assert(mnt.refcnt == 0 && dentry.refcnt == 0 &&
			       fn.refcnt == 0 && g_path_put_calls == 1 &&
			       g_putname_calls == 1);
		}
	}

	{
		struct test_op op1, op2;
		struct filename fn1 = { .text = "/x", .refcnt = 1 };
		struct filename fn2 = { .text = "/y", .refcnt = 1 };
		int err1 = 0, err2 = 0;

		reset_obs();
		assert(!run_begin(&op1, t, -100,
				  (struct filename *)test_err_ptr(-ENAMETOOLONG), &err1));
		assert(err1 == -ENAMETOOLONG && g_obs.calls_int6 == 0 &&
		       g_obs.calls_int7 == 0 && g_putname_calls == 0);
		assert(!run_begin(&op1, t, -100, NULL, &err1));
		assert(err1 == -EINVAL && g_obs.calls_int6 == 0 &&
		       g_obs.calls_int7 == 0 && g_putname_calls == 0);

		g_cfg = (struct fake_parentat_cfg){
			.mode = CFG_OK,
			.out_mnt = &mnt,
			.out_dentry = &dentry,
			.out_type = TEST_LAST_NORM,
			.out_last = "x",
			.take_parent_refs = true,
		};
		assert(run_begin(&op1, t, -100, &fn1, &err1));
		assert(run_begin(&op2, t, -100, &fn2, &err2));
		assert(err1 == 0 && err2 == 0 && mnt.refcnt == 2 && dentry.refcnt == 2);
		assert(run_lock(&op1, -ENOENT) == -ENOENT && op1.state == OP_ERROR);
		assert(run_lock(&op2, 0) == 0 && op2.state == OP_LOCKED);
		run_end(&op1);
		assert(mnt.refcnt == 1 && dentry.refcnt == 1 && fn1.refcnt == 0 &&
		       fn2.refcnt == 1);
		run_end(&op2);
		assert(mnt.refcnt == 0 && dentry.refcnt == 0 && fn2.refcnt == 0);
	}
}

static void test_modern_abi(void)
{
	struct susfs_parentat_target t6, t7, t;
	bool btf_checked = false;
	int hooks = 0;

	/* Prefer 6-arg filename_parentat when both exist; fall back to 7-arg __filename_parentat. */
	assert(susfs_parentat_select((void *)fake_int6_parentat,
				     (void *)fake_int7_parentat, &t6) ==
	       SUSFS_PARENTAT_INT_6);
	assert(strcmp(t6.symbol, "filename_parentat") == 0);
	assert(t6.int6_fn == fake_int6_parentat && t6.int7_fn == NULL);

	assert(susfs_parentat_select(NULL, (void *)fake_int7_parentat, &t7) ==
	       SUSFS_PARENTAT_INT_7);
	assert(strcmp(t7.symbol, "__filename_parentat") == 0);
	assert(t7.int7_fn == fake_int7_parentat && t7.int6_fn == NULL);

	assert(susfs_parentat_select(NULL, NULL, &t) == SUSFS_PARENTAT_NONE);

	/* Init & BTF rejection gates: missing any prerequisite or BTF mismatch -> 0 hooks registered. */
	reset_obs();
	assert(run_vfs_init(false, true, NULL, (void *)fake_int7_parentat,
			    true, true, true, true, 0, 0, &t, &btf_checked,
			    &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && !btf_checked);

	assert(run_vfs_init(true, false, NULL, (void *)fake_int7_parentat,
			    true, true, true, true, 0, 0, &t, &btf_checked,
			    &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && !btf_checked);

	assert(run_vfs_init(true, true, NULL, NULL,
			    true, true, true, true, 0, 0, &t, &btf_checked,
			    &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && !btf_checked);

	assert(run_vfs_init(true, true, NULL, (void *)fake_int7_parentat,
			    false, false, true, true, 0, 0, &t, &btf_checked,
			    &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && !btf_checked);

	assert(run_vfs_init(true, true, NULL, (void *)fake_int7_parentat,
			    true, true, false, true, 0, 0, &t, &btf_checked,
			    &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && !btf_checked);

	assert(run_vfs_init(true, true, NULL, (void *)fake_int7_parentat,
			    true, true, true, false, 0, 0, &t, &btf_checked,
			    &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && !btf_checked);

	assert(run_vfs_init(true, true, NULL, (void *)fake_int7_parentat,
			    true, true, true, true, 0, -EINVAL, &t,
			    &btf_checked, &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && btf_checked && t.kind == SUSFS_PARENTAT_NONE &&
	       g_obs.calls_int7 == 0);

	assert(run_vfs_init(true, true, NULL, (void *)fake_int7_parentat,
			    true, true, true, true, -E2BIG, 0, &t,
			    &btf_checked, &hooks) == SUSFS_PARENTAT_INIT_FAILED);
	assert(hooks == 0 && !btf_checked && t.kind == SUSFS_PARENTAT_NONE);

	assert(run_vfs_init(true, true, NULL, (void *)fake_int7_parentat,
			    false, true, true, true, 0, -ENOENT, &t,
			    &btf_checked, &hooks) == SUSFS_PARENTAT_INIT_FALLBACK);
	assert(hooks == 4 && btf_checked && t.kind == SUSFS_PARENTAT_INT_7);

	assert(run_vfs_init(true, true, (void *)fake_int6_parentat,
			    (void *)fake_int7_parentat, true, true, true, true,
			    0, 0, &t, &btf_checked, &hooks) == SUSFS_PARENTAT_INIT_OK);
	assert(hooks == 4 && btf_checked && t.kind == SUSFS_PARENTAT_INT_6);

	run_modern_matrix(&t6, false);
	run_modern_matrix(&t7, true);
}
#endif

int main(void)
{
	test_btf_and_init_contracts();
#if PARENTAT_TEST_LEGACY
	test_legacy_abi();
	puts("susfs_create_parentat (legacy <5.15): ok");
#else
	test_modern_abi();
	puts("susfs_create_parentat (modern >=5.15): ok");
#endif
	return 0;
}
