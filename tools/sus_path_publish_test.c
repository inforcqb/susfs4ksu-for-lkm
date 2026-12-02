/* SPDX-License-Identifier: GPL-2.0-only */
/* Host contract and lifecycle model tests for sus_path_publish.h. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sus_path_publish.h"

#define TEST_PATH_MAX 256
#define TEST_MAX_ENTRIES 8192

struct fake_inode {
	unsigned int id;
	unsigned int sb_id;
	int refcount;
	unsigned int mode;
	/* Optional one-shot concurrent chmod injection triggered right between
	 * READ_ONCE(mode) and cmpxchg(&mode, cur, desired) to test CAS races. */
	bool inject_chmod_once;
	unsigned int inject_chmod_mode;
	bool iop_armed;
	unsigned int arm_count;
	unsigned int restore_iop_count;
	unsigned int relax_mode_count;
	unsigned int restore_mode_count;
};

enum ev_kind {
	EV_RESTORE_MODE,
	EV_UNLOCK_VISIBLE,
	EV_SYNC_RCU,
	EV_RESTORE_IOP,
	EV_IPUT,
	EV_RELAX_MODE,
	EV_ARM_IOP,
};

struct ev_rec {
	enum ev_kind kind;
	unsigned int inode_id;
};

#define EV_CAP 128

struct test_entry {
	char path[TEST_PATH_MAX];
	struct fake_inode *inode;
	unsigned int sb_id;
	bool self_protect;
	unsigned int orig_mode;
	bool iop_owned;
	bool alive;
	bool retiring;
};

struct test_table {
	struct test_entry *entries;
	size_t cap;
	size_t len;
	unsigned int total_count;
	unsigned int user_count;
	int n_pending;
	unsigned int max_entries;
	uint64_t key_gen[SUS_PATH_KEY_GEN_BUCKETS];
	unsigned int gp_count;
	bool stopping;
	bool watch_fail;
	struct ev_rec events[EV_CAP];
	size_t ev_len;
};

static void ev_push(struct test_table *t, enum ev_kind kind, unsigned int inode_id)
{
	if (t->ev_len < EV_CAP) {
		t->events[t->ev_len].kind = kind;
		t->events[t->ev_len].inode_id = inode_id;
		t->ev_len++;
	}
}

static void inode_init(struct fake_inode *in, unsigned int id, unsigned int sb_id,
		       unsigned int mode)
{
	memset(in, 0, sizeof(*in));
	in->id = id;
	in->sb_id = sb_id;
	in->mode = mode;
}

static void table_init(struct test_table *t, unsigned int max_entries)
{
	memset(t, 0, sizeof(*t));
	t->cap = (size_t)max_entries + 256;
	t->entries = calloc(t->cap, sizeof(*t->entries));
	assert(t->entries != NULL);
	t->max_entries = max_entries;
}

static void table_free(struct test_table *t)
{
	free(t->entries);
	t->entries = NULL;
}

static uint64_t table_key_gen_now(const struct test_table *t, const char *path)
{
	return t->key_gen[sus_path_key_bucket(path)];
}

static unsigned int fake_cmpxchg_mode(struct fake_inode *in,
				      unsigned int expected,
				      unsigned int desired)
{
	unsigned int actual;

	if (in->inject_chmod_once) {
		/* Simulate external VFS chmod landing between read and CAS. */
		in->mode = in->inject_chmod_mode;
		in->inject_chmod_once = false;
	}
	actual = in->mode;
	if (actual == expected)
		in->mode = desired;
	return actual;
}

static void model_relax(struct test_table *t, struct test_entry *e)
{
	unsigned int cur, desired, prev;

	if (!e->inode)
		return;
	cur = e->inode->mode;
	for (;;) {
		if (!sus_path_mode_relax_next(cur, &desired))
			return;
		prev = fake_cmpxchg_mode(e->inode, cur, desired);
		if (prev == cur) {
			e->orig_mode = cur;
			e->inode->relax_mode_count++;
			ev_push(t, EV_RELAX_MODE, e->inode->id);
			return;
		}
		cur = prev;
	}
}

static void model_restore_mode(struct test_table *t, struct test_entry *e)
{
	unsigned int cur, desired, prev;

	if (!e->inode || !e->orig_mode)
		return;
	cur = e->inode->mode;
	for (;;) {
		if (!sus_path_mode_restore_next(cur, e->orig_mode, &desired))
			break;
		prev = fake_cmpxchg_mode(e->inode, cur, desired);
		if (prev == cur) {
			e->inode->restore_mode_count++;
			ev_push(t, EV_RESTORE_MODE, e->inode->id);
			break;
		}
		cur = prev;
	}
	e->orig_mode = 0;
}

static void model_arm_iop(struct test_table *t, struct test_entry *e)
{
	if (!e->inode || e->iop_owned || e->inode->iop_armed)
		return;
	e->inode->iop_armed = true;
	e->iop_owned = true;
	e->inode->arm_count++;
	ev_push(t, EV_ARM_IOP, e->inode->id);
}

static void model_restore_iop(struct test_table *t, struct test_entry *e)
{
	if (!e->inode || !e->iop_owned)
		return;
	assert(e->inode->refcount > 0);
	e->inode->iop_armed = false;
	e->iop_owned = false;
	e->inode->restore_iop_count++;
	ev_push(t, EV_RESTORE_IOP, e->inode->id);
}

static bool model_inode_retiring(const struct test_table *t, const struct fake_inode *in)
{
	size_t i;

	if (!in)
		return false;
	for (i = 0; i < t->len; i++) {
		if (t->entries[i].retiring && t->entries[i].inode == in)
			return true;
	}
	return false;
}

static bool model_releases_pending(const struct test_table *t, unsigned int sb_id)
{
	size_t i;

	for (i = 0; i < t->len; i++) {
		if (!t->entries[i].retiring)
			continue;
		if (sb_id == 0 || t->entries[i].sb_id == sb_id)
			return true;
	}
	return false;
}

static void model_finish_batch(struct test_table *t, const size_t *indices, size_t n)
{
	size_t i;

	if (n == 0)
		return;
	t->gp_count++;
	ev_push(t, EV_SYNC_RCU, 0);
	for (i = 0; i < n; i++) {
		struct test_entry *e = &t->entries[indices[i]];

		if (!e->retiring)
			continue;
		if (e->inode) {
			model_restore_iop(t, e);
			e->inode->refcount--;
			assert(e->inode->refcount >= 0);
			ev_push(t, EV_IPUT, e->inode->id);
		}
		e->retiring = false;
	}
}

static void model_finish_all_retiring(struct test_table *t)
{
	size_t *indices;
	size_t i, n = 0;

	indices = calloc(t->len + 1, sizeof(*indices));
	assert(indices != NULL);
	for (i = 0; i < t->len; i++) {
		if (t->entries[i].retiring)
			indices[n++] = i;
	}
	model_finish_batch(t, indices, n);
	free(indices);
}

static void table_check_invariants(const struct test_table *t)
{
	unsigned int total = 0, user = 0;
	int pending = 0;
	size_t i, j;

	for (i = 0; i < t->len; i++) {
		const struct test_entry *e = &t->entries[i];

		if (!e->alive)
			continue;
		total++;
		if (!e->self_protect)
			user++;
		if (!e->inode)
			pending++;
		for (j = i + 1; j < t->len; j++) {
			const struct test_entry *o = &t->entries[j];

			if (!o->alive)
				continue;
			if (e->inode && o->inode)
				assert(e->inode != o->inode);
		}
	}
	assert(total == t->total_count);
	assert(user == t->user_count);
	assert(pending == t->n_pending);
}

/* Raw table append for constructing arbitrary initial list permutations. */
static size_t table_seed_raw(struct test_table *t, const char *path,
			     struct fake_inode *in, bool self_protect)
{
	char norm[TEST_PATH_MAX];
	size_t idx = t->len++;
	struct test_entry *e = &t->entries[idx];

	assert(idx < t->cap);
	assert(sus_path_normalize_key(path, norm, sizeof(norm), NULL) == SUS_PATH_NORM_OK);
	memset(e, 0, sizeof(*e));
	strcpy(e->path, norm);
	e->inode = in;
	e->sb_id = in ? in->sb_id : 0;
	e->self_protect = self_protect;
	e->alive = true;
	t->total_count++;
	if (!self_protect) {
		t->user_count++;
		t->key_gen[sus_path_key_bucket(norm)]++;
	}
	if (in) {
		in->refcount++;
		model_relax(t, e);
		model_arm_iop(t, e);
	} else {
		t->n_pending++;
	}
	return idx;
}

/* Publish mirroring sus_path_publish_entry() / sus_path_resolve_pending(). */
static int table_publish_gen(struct test_table *t, const char *raw_path,
			     struct fake_inode *in, bool self_protect,
			     int target_slot_idx, uint64_t lookup_gen,
			     bool defer_finish,
			     struct sus_path_publish_plan *plan_out)
{
	char norm[TEST_PATH_MAX];
	enum sus_path_norm_rc nrc;
	unsigned int bucket;
	struct sus_path_publish_req req;
	struct sus_path_publish_scan scan;
	struct sus_path_publish_plan plan;
	size_t i;
	size_t *doomed_idx = NULL;
	size_t n_doomed = 0;

	nrc = sus_path_normalize_key(raw_path, norm, sizeof(norm), NULL);
	if (nrc == SUS_PATH_NORM_EMPTY)
		return -22;
	if (nrc == SUS_PATH_NORM_TOO_LONG)
		return -36;
	bucket = sus_path_key_bucket(norm);

	if (t->stopping)
		return -108;
	if (in && t->watch_fail)
		return -12;

	/* Mirror sus_path_publish_entry's wait on sus_path_retiring for same inode. */
	if (in && model_inode_retiring(t, in)) {
		if (target_slot_idx >= 0)
			return -11; /* resolver defers rather than waiting */
		model_finish_all_retiring(t);
		if (t->stopping)
			return -108;
	}

	req.cand_resolved = (in != NULL);
	req.cand_self_protect = self_protect;
	req.has_target_slot = (target_slot_idx >= 0);
	req.key_gen_changed = (!self_protect && t->key_gen[bucket] != lookup_gen);
	req.cur_total = t->total_count;
	req.cur_user = t->user_count;
	req.max_entries = t->max_entries;

	sus_path_publish_scan_init(&scan);
	for (i = 0; i < t->len; i++) {
		const struct test_entry *cur = &t->entries[i];
		struct sus_path_publish_entry_info info;

		if (!cur->alive)
			continue;
		info.same_slot = (target_slot_idx >= 0 && (size_t)target_slot_idx == i);
		info.same_path = (strcmp(cur->path, norm) == 0);
		info.same_inode = (in != NULL && cur->inode == in);
		info.resolved = (cur->inode != NULL);
		info.self_protect = cur->self_protect;
		sus_path_publish_scan_step(&scan, &req, &info);
	}
	sus_path_publish_decide(&req, &scan, &plan);
	if (plan_out)
		*plan_out = plan;

	if (plan.action == SUS_PATH_PUB_ENOSPC)
		return -28;
	if (plan.action == SUS_PATH_PUB_CONFLICT)
		return -16;
	if (plan.action == SUS_PATH_PUB_RETRY_LOOKUP)
		return -11;

	if (plan.retire_total > 0) {
		doomed_idx = calloc(plan.retire_total, sizeof(*doomed_idx));
		assert(doomed_idx != NULL);
		for (i = 0; i < t->len; i++) {
			struct test_entry *cur = &t->entries[i];
			struct sus_path_publish_entry_info info;

			if (!cur->alive)
				continue;
			info.same_slot = (target_slot_idx >= 0 && (size_t)target_slot_idx == i);
			info.same_path = (strcmp(cur->path, norm) == 0);
			info.same_inode = (in != NULL && cur->inode == in);
			info.resolved = (cur->inode != NULL);
			info.self_protect = cur->self_protect;
			if (sus_path_publish_should_retire(plan.action, in != NULL,
							   self_protect, &info)) {
				cur->alive = false;
				cur->retiring = true; /* both resolved and pending track retiring for RCU GP */
				assert(n_doomed < plan.retire_total);
				doomed_idx[n_doomed++] = i;
			}
		}
		assert(n_doomed == plan.retire_total);
		/* Restore modes INSIDE spinlock before readers see rule gone. */
		for (i = 0; i < n_doomed; i++)
			model_restore_mode(t, &t->entries[doomed_idx[i]]);
	}

	if (plan.action == SUS_PATH_PUB_INSERT || plan.action == SUS_PATH_PUB_PROMOTE_SLOT) {
		size_t idx = t->len++;
		struct test_entry *e;

		assert(idx < t->cap);
		e = &t->entries[idx];
		memset(e, 0, sizeof(*e));
		strcpy(e->path, norm);
		e->inode = in;
		e->sb_id = in ? in->sb_id : 0;
		e->self_protect = self_protect;
		e->alive = true;
		if (in) {
			in->refcount++;
			model_relax(t, e);
			model_arm_iop(t, e);
		}
	}

	if (!self_protect)
		t->key_gen[bucket]++;

	t->total_count = plan.new_total;
	t->user_count = plan.new_user;
	t->n_pending += plan.pending_delta;
	ev_push(t, EV_UNLOCK_VISIBLE, in ? in->id : 0);

	if (!defer_finish && n_doomed > 0)
		model_finish_batch(t, doomed_idx, n_doomed);

	free(doomed_idx);
	return (plan.action == SUS_PATH_PUB_KEEP_EXISTING) ? 1 : 0;
}

enum test_owner_filter {
	TEST_OWNER_ALL = 0,
	TEST_OWNER_ORDINARY,
	TEST_OWNER_SELF,
};

static unsigned int table_release_batch(struct test_table *t, unsigned int sb_id,
					const char *path,
					enum test_owner_filter filter,
					bool defer_finish)
{
	size_t *doomed_idx;
	size_t i, n_doomed = 0;
	unsigned int removed_user = 0;
	int removed_pending = 0;

	doomed_idx = calloc(t->len + 1, sizeof(*doomed_idx));
	assert(doomed_idx != NULL);
	for (i = 0; i < t->len; i++) {
		struct test_entry *e = &t->entries[i];

		if (!e->alive)
			continue;
		if ((sb_id && e->sb_id != sb_id) ||
		    (path && strcmp(e->path, path) != 0) ||
		    (filter == TEST_OWNER_ORDINARY && e->self_protect) ||
		    (filter == TEST_OWNER_SELF && !e->self_protect))
			continue;
		e->alive = false;
		e->retiring = true;
		model_restore_mode(t, e);
		if (!e->self_protect) {
			t->key_gen[sus_path_key_bucket(e->path)]++;
			removed_user++;
		}
		if (!e->inode)
			removed_pending++;
		doomed_idx[n_doomed++] = i;
	}
	if (n_doomed > 0) {
		t->total_count -= (unsigned int)n_doomed;
		t->user_count -= removed_user;
		t->n_pending -= removed_pending;
		if (!defer_finish)
			model_finish_batch(t, doomed_idx, n_doomed);
	}
	free(doomed_idx);
	return (unsigned int)n_doomed;
}

static int table_publish(struct test_table *t, const char *raw_path,
			 struct fake_inode *in, bool self_protect,
			 int target_slot_idx, bool defer_finish,
			 struct sus_path_publish_plan *plan_out)
{
	return table_publish_gen(t, raw_path, in, self_protect, target_slot_idx,
				 table_key_gen_now(t, raw_path),
				 defer_finish, plan_out);
}

static size_t table_count_alive_for_path(const struct test_table *t, const char *path)
{
	size_t i, n = 0;

	for (i = 0; i < t->len; i++) {
		if (t->entries[i].alive && strcmp(t->entries[i].path, path) == 0)
			n++;
	}
	return n;
}

/* Group 1: P:I1 -> P:I2, 8,192 full-table replacement, true 8,193 -ENOSPC, and >64 batch retire. */
static void test_replace_and_capacity_boundary(void)
{
	struct test_table t;
	struct fake_inode i1, i2, inew;
	struct fake_inode *pool;
	struct sus_path_publish_plan plan;
	unsigned int k;
	int rc;

	table_init(&t, TEST_MAX_ENTRIES);
	inode_init(&i1, 1, 10, 0100600);
	inode_init(&i2, 2, 10, 0100644);
	inode_init(&inew, 99999, 20, 0100600);

	/* Single-entry replacement keeps total=1, user=1 and cleans up I1. */
	assert(table_publish(&t, "/proc/sys/net/ipv4/conf/tun0", &i1, false, -1, false, &plan) == 0);
	assert(t.total_count == 1 && t.user_count == 1 && t.n_pending == 0);
	assert(i1.refcount == 1 && (i1.mode & 0777u) == 0777u && i1.iop_armed);

	rc = table_publish(&t, "/proc/sys/net/ipv4/conf/tun0", &i2, false, -1, false, &plan);
	assert(rc == 0);
	assert(plan.action == SUS_PATH_PUB_INSERT);
	assert(plan.retire_resolved == 1 && plan.retire_total == 1);
	assert(plan.new_total == 1 && plan.new_user == 1 && plan.pending_delta == 0);
	assert(i1.refcount == 0 && i1.mode == 0100600 && !i1.iop_armed);
	assert(i1.restore_mode_count == 1 && i1.restore_iop_count == 1);
	assert(i2.refcount == 1 && (i2.mode & 0777u) == 0777u && i2.iop_armed);
	table_check_invariants(&t);
	table_free(&t);

	/* Bulk retirement of 128 historical stale entries for the same path in one commit. */
	table_init(&t, 256);
	pool = calloc(128, sizeof(*pool));
	assert(pool != NULL);
	for (k = 0; k < 128; k++) {
		inode_init(&pool[k], k + 1, 1, 0100600);
		table_seed_raw(&t, "/proc/sys/net/ipv4/conf/tun0", &pool[k], false);
	}
	assert(t.total_count == 128 && t.user_count == 128);
	rc = table_publish(&t, "/proc/sys/net/ipv4/conf/tun0", &inew, false, -1, false, &plan);
	assert(rc == 0 && plan.retire_resolved == 128 && plan.new_total == 1 && plan.new_user == 1);
	for (k = 0; k < 128; k++)
		assert(pool[k].refcount == 0 && !pool[k].iop_armed && pool[k].mode == 0100600);
	assert(inew.refcount == 1 && inew.iop_armed);
	table_check_invariants(&t);
	free(pool);
	table_free(&t);

	/* Fill table to exact 8,192 capacity. */
	table_init(&t, TEST_MAX_ENTRIES);
	pool = calloc(TEST_MAX_ENTRIES, sizeof(*pool));
	assert(pool != NULL);
	for (k = 0; k < TEST_MAX_ENTRIES; k++) {
		char p[64];

		inode_init(&pool[k], k + 1, 1, 0100600);
		snprintf(p, sizeof(p), "/proc/sys/net/ipv4/conf/if%u", k);
		assert(table_publish(&t, p, &pool[k], false, -1, false, NULL) == 0);
	}
	assert(t.total_count == TEST_MAX_ENTRIES && t.user_count == TEST_MAX_ENTRIES);

	/* 8,192 -> 1-for-1 replacement on an existing path MUST succeed. */
	inode_init(&inew, 99998, 20, 0100600);
	rc = table_publish(&t, "/proc/sys/net/ipv4/conf/if0", &inew, false, -1, false, &plan);
	assert(rc == 0);
	assert(plan.action == SUS_PATH_PUB_INSERT);
	assert(plan.retire_resolved == 1 && plan.new_total == TEST_MAX_ENTRIES);
	assert(pool[0].refcount == 0 && !pool[0].iop_armed && pool[0].mode == 0100600);
	assert(inew.refcount == 1 && inew.iop_armed);

	/* 8,192 -> brand-new path MUST return -ENOSPC without mutating table. */
	inode_init(&i1, 50000, 2, 0100644);
	rc = table_publish(&t, "/proc/sys/net/ipv4/conf/brand_new", &i1, false, -1, false, &plan);
	assert(rc == -28 && plan.action == SUS_PATH_PUB_ENOSPC);
	assert(t.total_count == TEST_MAX_ENTRIES && i1.refcount == 0 && !i1.iop_armed);

	/* 8,192 -> LOOP pending add on existing resolved path needs a new slot -> -ENOSPC. */
	rc = table_publish(&t, "/proc/sys/net/ipv4/conf/if1", NULL, false, -1, false, &plan);
	assert(rc == -28 && plan.action == SUS_PATH_PUB_ENOSPC);
	assert(t.total_count == TEST_MAX_ENTRIES && t.n_pending == 0);
	assert(pool[1].refcount == 1);

	/* 8,192 -> duplicate of already-owned inode succeeds idempotently. */
	rc = table_publish(&t, "/proc/sys/net/ipv4/conf/if1", &pool[1], false, -1, false, &plan);
	assert(rc == 1 && plan.action == SUS_PATH_PUB_KEEP_EXISTING);
	assert(t.total_count == TEST_MAX_ENTRIES && pool[1].refcount == 1);

	table_check_invariants(&t);
	free(pool);
	table_free(&t);
}

/* Group 2: All 6 permutations of stale resolved + pending + live inode yield identical results. */
static void test_list_permutations(void)
{
	static const int perms[6][3] = {
		{0, 1, 2}, {0, 2, 1}, {1, 0, 2},
		{1, 2, 0}, {2, 0, 1}, {2, 1, 0},
	};
	int p, mode;

	for (mode = 0; mode < 3; mode++) {
		for (p = 0; p < 6; p++) {
			struct test_table t;
			struct fake_inode s1, s2, target;
			struct sus_path_publish_plan plan;
			int pending_slot = -1;
			int k, rc;

			table_init(&t, 32);
			inode_init(&s1, 10, 1, 0100600);
			inode_init(&s2, 11, 1, 0100640);
			inode_init(&target, 12, 1, 0100644);

			for (k = 0; k < 3; k++) {
				int item = perms[p][k];

				if (item == 0) {
					table_seed_raw(&t, "/p", &s1, false);
				} else if (item == 1) {
					if (mode == 2)
						table_seed_raw(&t, "/p", &target, false);
					else
						table_seed_raw(&t, "/p", &s2, false);
				} else {
					pending_slot = (int)table_seed_raw(&t, "/p", NULL, false);
				}
			}

			if (mode == 0) {
				rc = table_publish(&t, "/p", &target, false, -1, false, &plan);
				assert(rc == 0 && plan.action == SUS_PATH_PUB_INSERT);
				assert(t.total_count == 1 && t.user_count == 1 && t.n_pending == 0);
				assert(s1.refcount == 0 && !s1.iop_armed && s1.mode == 0100600);
				assert(s2.refcount == 0 && !s2.iop_armed && s2.mode == 0100640);
				assert(target.refcount == 1 && target.iop_armed);
			} else if (mode == 1) {
				rc = table_publish(&t, "/p", &target, false, pending_slot, false, &plan);
				assert(rc == 0 && plan.action == SUS_PATH_PUB_PROMOTE_SLOT);
				assert(t.total_count == 1 && t.user_count == 1 && t.n_pending == 0);
				assert(s1.refcount == 0 && !s1.iop_armed);
				assert(s2.refcount == 0 && !s2.iop_armed);
				assert(target.refcount == 1 && target.iop_armed);
			} else {
				rc = table_publish(&t, "/p", &target, false, -1, false, &plan);
				assert(rc == 1 && plan.action == SUS_PATH_PUB_KEEP_EXISTING);
				assert(t.total_count == 1 && t.user_count == 1 && t.n_pending == 0);
				assert(s1.refcount == 0 && !s1.iop_armed && s1.mode == 0100600);
				assert(target.refcount == 1 && target.iop_armed && target.arm_count == 1);
				assert(target.restore_iop_count == 0);
			}
			assert(table_count_alive_for_path(&t, "/p") == 1);
			table_check_invariants(&t);
			table_free(&t);
		}
	}
}

/* Group 3: Cross-path same-inode dedup and self_protect isolation in BOTH registration orders. */
static void test_cross_path_and_self_protect(void)
{
	struct test_table t;
	struct fake_inode i1, i2, iself, iother;
	struct sus_path_publish_plan plan;
	int slot;

	/* Q:I2 exists alongside P:I1 and P:pending; publishing P:I2 keeps Q:I2 untouched
	 * and retires both P:I1 and P:pending. */
	table_init(&t, 32);
	inode_init(&i1, 1, 1, 0100600);
	inode_init(&i2, 2, 1, 0100644);
	table_seed_raw(&t, "/q", &i2, false);
	table_seed_raw(&t, "/p", &i1, false);
	slot = (int)table_seed_raw(&t, "/p", NULL, false);

	assert(table_publish(&t, "/p", &i2, false, slot, false, &plan) == 1);
	assert(plan.action == SUS_PATH_PUB_KEEP_EXISTING);
	assert(t.total_count == 1 && t.user_count == 1 && t.n_pending == 0);
	assert(table_count_alive_for_path(&t, "/q") == 1);
	assert(table_count_alive_for_path(&t, "/p") == 0);
	assert(i1.refcount == 0 && !i1.iop_armed && i1.mode == 0100600);
	assert(i2.refcount == 1 && i2.iop_armed && i2.arm_count == 1 && i2.restore_iop_count == 0);
	table_check_invariants(&t);
	table_free(&t);

	/* Order A: self_protect first, then ordinary on same inode / same path. */
	table_init(&t, 32);
	inode_init(&iself, 100, 1, 0100777);
	inode_init(&i1, 101, 1, 0100600);
	inode_init(&i2, 102, 1, 0100644);
	inode_init(&iother, 103, 1, 0100777);

	assert(table_publish(&t, "/proc/susfs_path", &iself, true, -1, false, &plan) == 0);
	assert(t.total_count == 1 && t.user_count == 0);

	assert(table_publish(&t, "/proc/susfs_path", &iself, true, -1, false, &plan) == 1);
	assert(plan.action == SUS_PATH_PUB_KEEP_EXISTING);
	assert(t.total_count == 1 && t.user_count == 0 && iself.refcount == 1);

	assert(table_publish(&t, "/proc/susfs_path", &iself, false, -1, false, &plan) == 1);
	assert(plan.action == SUS_PATH_PUB_KEEP_EXISTING);
	assert(t.total_count == 1 && t.user_count == 0 && iself.refcount == 1);

	assert(table_publish(&t, "/proc/susfs_path", &i1, false, -1, false, &plan) == 0);
	assert(t.total_count == 2 && t.user_count == 1 && iself.refcount == 1 && i1.refcount == 1);

	assert(table_publish(&t, "/proc/susfs_path", &i2, false, -1, false, &plan) == 0);
	assert(t.total_count == 2 && t.user_count == 1);
	assert(iself.refcount == 1 && iself.restore_iop_count == 0);
	assert(i1.refcount == 0 && i1.restore_iop_count == 1);
	assert(i2.refcount == 1 && i2.iop_armed);

	assert(table_publish(&t, "/proc/susfs_path", &iother, true, -1, false, &plan) == 0);
	assert(t.total_count == 3 && t.user_count == 1);
	assert(i2.refcount == 1 && iother.refcount == 1);
	table_check_invariants(&t);
	table_free(&t);

	/* Order B: ordinary owns inode FIRST; later self_protect MUST return CONFLICT (-16). */
	table_init(&t, 32);
	inode_init(&iself, 200, 1, 0100777);
	assert(table_publish(&t, "/proc/susfs_path", &iself, false, -1, false, &plan) == 0);
	assert(t.total_count == 1 && t.user_count == 1);

	assert(table_publish(&t, "/proc/susfs_path", &iself, true, -1, false, &plan) == -16);
	assert(plan.action == SUS_PATH_PUB_CONFLICT);
	assert(t.total_count == 1 && t.user_count == 1 && iself.refcount == 1);
	table_check_invariants(&t);
	table_free(&t);
}

/* Group 4: Resolver + ALL four stale-lookup interleavings (insert, keep-existing,
 * alias-satisfied retire, and newer pending). */
static void test_resolver_and_stale_lookup_races(void)
{
	struct test_table t;
	struct fake_inode a, b;
	struct sus_path_publish_plan plan;
	uint64_t t1_gen;
	size_t i;
	int slot = -1;

	/* Resolver + LOOP coexistence */
	table_init(&t, 32);
	inode_init(&a, 1, 1, 0100600);
	inode_init(&b, 2, 1, 0100644);

	assert(table_publish(&t, "/dyn/tun0", &a, false, -1, false, &plan) == 0);
	assert(table_publish(&t, "/dyn/tun0", NULL, false, -1, false, &plan) == 0);
	assert(t.total_count == 2 && t.user_count == 2 && t.n_pending == 1);
	assert(table_publish(&t, "/dyn/tun0", NULL, false, -1, false, &plan) == 1);

	for (i = 0; i < t.len; i++) {
		if (t.entries[i].alive && !t.entries[i].inode)
			slot = (int)i;
	}
	assert(slot >= 0);
	assert(table_publish(&t, "/dyn/tun0", &b, false, slot, false, &plan) == 0);
	assert(plan.action == SUS_PATH_PUB_PROMOTE_SLOT);
	assert(t.total_count == 1 && t.user_count == 1 && t.n_pending == 0);
	assert(a.refcount == 0 && !a.iop_armed && a.mode == 0100600);
	assert(b.refcount == 1 && b.iop_armed);
	table_check_invariants(&t);
	table_free(&t);

	/* Stale race 1 (T2 newly inserts P -> B): T1 with stale P -> A gets RETRY_LOOKUP. */
	table_init(&t, 32);
	inode_init(&a, 10, 1, 0100600);
	inode_init(&b, 20, 1, 0100644);
	t1_gen = table_key_gen_now(&t, "/p");
	assert(table_publish(&t, "/p", &b, false, -1, false, &plan) == 0);
	assert(table_publish_gen(&t, "/p", &a, false, -1, t1_gen, false, &plan) == -11);
	assert(plan.action == SUS_PATH_PUB_RETRY_LOOKUP);
	assert(b.refcount == 1 && a.refcount == 0);

	/* Even when Q owns A, stale T1 (P -> A) MUST NOT retire T2's newer P -> B. */
	table_seed_raw(&t, "/q", &a, false);
	assert(table_publish_gen(&t, "/p", &a, false, -1, t1_gen, false, &plan) == -11);
	assert(plan.action == SUS_PATH_PUB_RETRY_LOOKUP);
	assert(t.total_count == 2 && b.refcount == 1 && a.refcount == 1);
	table_check_invariants(&t);
	table_free(&t);

	/* Stale race 2 (P -> B pre-existed; T1 got stale A; T2 re-adds P -> B via KEEP_EXISTING):
	 * T2 bumps key_gen so T1 MUST get RETRY_LOOKUP instead of retiring B! */
	table_init(&t, 32);
	inode_init(&a, 11, 1, 0100600);
	inode_init(&b, 21, 1, 0100644);
	assert(table_publish(&t, "/p", &b, false, -1, false, NULL) == 0);
	t1_gen = table_key_gen_now(&t, "/p");
	/* T2 confirms P -> B (idempotent KEEP_EXISTING). */
	assert(table_publish(&t, "/p", &b, false, -1, false, &plan) == 1);
	assert(plan.action == SUS_PATH_PUB_KEEP_EXISTING);
	/* Now T1 arrives with stale A -> MUST retry, leaving B pinned (0, 1). */
	assert(table_publish_gen(&t, "/p", &a, false, -1, t1_gen, false, &plan) == -11);
	assert(plan.action == SUS_PATH_PUB_RETRY_LOOKUP);
	assert(a.refcount == 0 && b.refcount == 1);
	/* Meanwhile a concurrent identical T3 holding B (no-op) succeeds without retry! */
	assert(table_publish_gen(&t, "/p", &b, false, -1, t1_gen, false, &plan) == 1);
	assert(plan.action == SUS_PATH_PUB_KEEP_EXISTING);
	assert(b.refcount == 1);
	table_check_invariants(&t);
	table_free(&t);

	/* Stale race 3 (P -> A & Q -> B exist; T1 got stale P -> A; P changes to B;
	 * T2 registers P -> B satisfied by Q -> B and retires P -> A):
	 * T1 MUST get RETRY_LOOKUP instead of re-inserting stale P -> A! */
	table_init(&t, 32);
	inode_init(&a, 12, 1, 0100600);
	inode_init(&b, 22, 1, 0100644);
	assert(table_publish(&t, "/p", &a, false, -1, false, NULL) == 0);
	assert(table_publish(&t, "/q", &b, false, -1, false, NULL) == 0);
	t1_gen = table_key_gen_now(&t, "/p");
	/* T2 registers P -> B: satisfied by Q -> B, retires P -> A. */
	assert(table_publish(&t, "/p", &b, false, -1, false, &plan) == 1);
	assert(plan.action == SUS_PATH_PUB_KEEP_EXISTING && plan.retire_resolved == 1);
	assert(a.refcount == 0 && b.refcount == 1 && t.total_count == 1);
	/* T1 arrives with stale P -> A -> MUST NOT re-insert A! */
	assert(table_publish_gen(&t, "/p", &a, false, -1, t1_gen, false, &plan) == -11);
	assert(plan.action == SUS_PATH_PUB_RETRY_LOOKUP);
	assert(a.refcount == 0 && b.refcount == 1 && t.total_count == 1);
	table_check_invariants(&t);
	table_free(&t);

	/* Stale race 4 (T1 got stale P -> A; P disappears; T2 registers pending P -> NULL):
	 * T1 MUST get RETRY_LOOKUP instead of consuming T2's newer pending slot! */
	table_init(&t, 32);
	inode_init(&a, 13, 1, 0100600);
	t1_gen = table_key_gen_now(&t, "/p");
	assert(table_publish(&t, "/p", NULL, false, -1, false, &plan) == 0);
	assert(t.total_count == 1 && t.n_pending == 1);
	assert(table_publish_gen(&t, "/p", &a, false, -1, t1_gen, false, &plan) == -11);
	assert(plan.action == SUS_PATH_PUB_RETRY_LOOKUP);
	assert(t.total_count == 1 && t.n_pending == 1 && a.refcount == 0);
	table_check_invariants(&t);
	table_free(&t);

	/* Stale race 5 (resolver): P has pending slot; resolver picks slot at t1_gen
	 * and walks P -> A; P vanishes and user re-issues ADD_SUS_PATH_LOOP(P)
	 * (-ENOENT -> KEEP_EXISTING bumps key_gen).  Resolver MUST defer instead of
	 * promoting stale A, leaving pending=1, A unpinned, and next pass resolving B! */
	table_init(&t, 32);
	inode_init(&a, 14, 1, 0100600);
	inode_init(&b, 24, 1, 0100644);
	slot = (int)table_seed_raw(&t, "/p", NULL, false);
	t1_gen = table_key_gen_now(&t, "/p");
	assert(table_publish(&t, "/p", NULL, false, -1, false, &plan) == 1);
	assert(plan.action == SUS_PATH_PUB_KEEP_EXISTING);
	assert(table_key_gen_now(&t, "/p") > t1_gen);
	assert(table_publish_gen(&t, "/p", &a, false, slot, t1_gen, false, &plan) == -11);
	assert(plan.action == SUS_PATH_PUB_RETRY_LOOKUP);
	assert(t.total_count == 1 && t.n_pending == 1 && a.refcount == 0);
	/* Next resolver pass samples fresh gen and resolves P -> B cleanly. */
	assert(table_publish(&t, "/p", &b, false, slot, false, &plan) == 0);
	assert(plan.action == SUS_PATH_PUB_PROMOTE_SLOT);
	assert(t.total_count == 1 && t.n_pending == 0 && b.refcount == 1 && a.refcount == 0);
	table_check_invariants(&t);
	table_free(&t);
}

/* Group 5: A -> B -> A restore-before-arm, in-lock CAS mode restore, concurrent chmod, failures. */
static void test_aba_ordering_mode_and_failures(void)
{
	struct test_table t;
	struct fake_inode i1, i2, ichmod, isuid, irelax;
	struct sus_path_publish_plan plan;
	int slot;
	size_t idx_restore_mode = 999, idx_unlock = 999;
	size_t idx_restore_iop = 999, idx_iput = 999, idx_rearm = 999, k;

	table_init(&t, 32);
	inode_init(&i1, 1, 1, 0104600); /* setuid + 0600 */
	inode_init(&i2, 2, 1, 0100644);
	inode_init(&ichmod, 3, 1, 0100600);
	inode_init(&isuid, 4, 1, 0100644);
	inode_init(&irelax, 5, 1, 0100600);

	/* A: add P -> I1. */
	assert(table_publish(&t, "/p", &i1, false, -1, false, NULL) == 0);
	assert(i1.mode == 0104777);

	/* B: replace P -> I2, pausing right before finish_retiring(I1). */
	t.ev_len = 0;
	assert(table_publish(&t, "/p", &i2, false, -1, true, NULL) == 0);
	assert(model_inode_retiring(&t, &i1));
	for (k = 0; k < t.ev_len; k++) {
		if (t.events[k].kind == EV_RESTORE_MODE && t.events[k].inode_id == 1)
			idx_restore_mode = k;
		else if (t.events[k].kind == EV_UNLOCK_VISIBLE)
			idx_unlock = k;
	}
	assert(idx_restore_mode < idx_unlock);
	assert(i1.mode == 0104600);
	assert(i1.iop_armed);

	/* Resolver seeing retiring I1 defers (-11). */
	slot = (int)table_seed_raw(&t, "/other", NULL, false);
	assert(table_publish(&t, "/other", &i1, false, slot, false, NULL) == -11);
	assert(t.entries[slot].alive && !t.entries[slot].inode);

	/* Direct add A again (P -> I1) MUST wait for EV_SYNC_RCU -> RESTORE_IOP(I1) -> IPUT(I1)
	 * BEFORE running new ARM_IOP(I1). */
	assert(table_publish(&t, "/p", &i1, false, -1, false, &plan) == 0);
	{
		size_t idx_sync_rcu = 999;

		for (k = 0; k < t.ev_len; k++) {
			if (t.events[k].kind == EV_SYNC_RCU && idx_sync_rcu == 999)
				idx_sync_rcu = k;
			if (t.events[k].inode_id != 1)
				continue;
			if (t.events[k].kind == EV_RESTORE_IOP)
				idx_restore_iop = k;
			else if (t.events[k].kind == EV_IPUT)
				idx_iput = k;
			else if (t.events[k].kind == EV_ARM_IOP)
				idx_rearm = k;
		}
		assert(idx_sync_rcu < idx_restore_iop);
		assert(idx_restore_iop < idx_iput);
		assert(idx_iput < idx_rearm);
	}
	assert(i1.refcount == 1 && i1.iop_armed && i1.mode == 0104777);
	assert(i2.refcount == 0 && !i2.iop_armed && i2.mode == 0100644);

	/* Concurrent chmod race 1: restore reads 0100777, then external chmod writes
	 * 0100640 right before CAS -> CAS retries, sees 0640 != 0777, preserves 0100640. */
	assert(table_publish(&t, "/chmod1", &ichmod, false, -1, false, NULL) == 0);
	assert(ichmod.mode == 0100777);
	ichmod.inject_chmod_once = true;
	ichmod.inject_chmod_mode = 0100640;
	assert(table_publish(&t, "/chmod1", &i2, false, -1, false, NULL) == 0);
	assert(!ichmod.inject_chmod_once);
	assert(ichmod.refcount == 0 && ichmod.mode == 0100640 && ichmod.restore_mode_count == 0);

	/* Concurrent chmod race 2: restore reads 0100777, then external chmod sets S_ISUID
	 * (0104777) right before CAS -> CAS retries and writes 0104644 (keeping S_ISUID!). */
	assert(table_publish(&t, "/chmod2", &isuid, false, -1, false, NULL) == 0);
	assert(isuid.mode == 0100777);
	isuid.inject_chmod_once = true;
	isuid.inject_chmod_mode = 0104777;
	assert(table_publish(&t, "/chmod2", &ichmod, false, -1, false, NULL) == 0);
	assert(!isuid.inject_chmod_once);
	assert(isuid.refcount == 0 && isuid.mode == 0104644 && isuid.restore_mode_count == 1);

	/* Concurrent chmod race 3: relax reads 0100600, then external chmod writes 0100640
	 * right before CAS -> CAS retries, relaxes 0100640 -> 0100777, and saves 0100640
	 * so later restore recovers 0100640 (not stale 0100600). */
	irelax.inject_chmod_once = true;
	irelax.inject_chmod_mode = 0100640;
	assert(table_publish(&t, "/chmod3", &irelax, false, -1, false, NULL) == 0);
	assert(!irelax.inject_chmod_once && irelax.mode == 0100777);
	assert(table_publish(&t, "/chmod3", &isuid, false, -1, false, NULL) == 0);
	assert(irelax.refcount == 0 && irelax.mode == 0100640);

	/* Watch failure leaves existing table and inode untouched. */
	t.watch_fail = true;
	assert(table_publish(&t, "/p", &irelax, false, -1, false, NULL) == -12);
	assert(i1.refcount == 1 && i1.iop_armed);
	assert(irelax.refcount == 0 && !irelax.iop_armed);
	t.watch_fail = false;

	/* Stopping leaves existing table and inode untouched. */
	t.stopping = true;
	assert(table_publish(&t, "/p", &irelax, false, -1, false, NULL) == -108);
	assert(i1.refcount == 1 && i1.iop_armed);
	assert(irelax.refcount == 0 && !irelax.iop_armed);

	table_check_invariants(&t);
	table_free(&t);
}

/* Group 6: Path normalization boundaries (255/256 bytes, shared prefix, '/', trailing '/') & bucket hash. */
static void test_path_normalization(void)
{
	char buf[TEST_PATH_MAX];
	char p255[256];
	char p255_slashes[260];
	char p256_a[257];
	char p256_b[257];
	char p256_slash[258];
	unsigned int len = 0;

	assert(sus_path_normalize_key(NULL, buf, sizeof(buf), &len) == SUS_PATH_NORM_EMPTY);
	assert(sus_path_normalize_key("", buf, sizeof(buf), &len) == SUS_PATH_NORM_EMPTY);

	assert(sus_path_normalize_key("/", buf, sizeof(buf), &len) == SUS_PATH_NORM_OK);
	assert(len == 1 && strcmp(buf, "/") == 0);

	assert(sus_path_normalize_key("///", buf, sizeof(buf), &len) == SUS_PATH_NORM_OK);
	assert(len == 1 && strcmp(buf, "/") == 0);

	assert(sus_path_normalize_key("/a/b///", buf, sizeof(buf), &len) == SUS_PATH_NORM_OK);
	assert(len == 4 && strcmp(buf, "/a/b") == 0);

	/* Bucket hash strips trailing slashes identically to normalization. */
	assert(sus_path_key_bucket("/a/b///") == sus_path_key_bucket("/a/b"));
	assert(sus_path_key_bucket("///") == sus_path_key_bucket("/"));
	assert(sus_path_key_bucket("/a/b") < SUS_PATH_KEY_GEN_BUCKETS);

	strcpy(buf, "/foo/bar//");
	assert(sus_path_normalize_key(buf, buf, sizeof(buf), &len) == SUS_PATH_NORM_OK);
	assert(len == 8 && strcmp(buf, "/foo/bar") == 0);

	p255[0] = '/';
	memset(p255 + 1, 'x', 254);
	p255[255] = '\0';
	assert(sus_path_normalize_key(p255, buf, sizeof(buf), &len) == SUS_PATH_NORM_OK);
	assert(len == 255 && strcmp(buf, p255) == 0);

	memcpy(p255_slashes, p255, 255);
	memcpy(p255_slashes + 255, "///", 4);
	assert(sus_path_normalize_key(p255_slashes, buf, sizeof(buf), &len) == SUS_PATH_NORM_OK);
	assert(len == 255 && strcmp(buf, p255) == 0);

	memcpy(p256_a, p255, 255);
	p256_a[255] = 'a';
	p256_a[256] = '\0';
	memcpy(p256_b, p255, 255);
	p256_b[255] = 'b';
	p256_b[256] = '\0';
	assert(sus_path_normalize_key(p256_a, buf, sizeof(buf), &len) == SUS_PATH_NORM_TOO_LONG);
	assert(sus_path_normalize_key(p256_b, buf, sizeof(buf), &len) == SUS_PATH_NORM_TOO_LONG);
	assert(sus_path_normalize_key(p256_a, NULL, TEST_PATH_MAX, NULL) == SUS_PATH_NORM_TOO_LONG);

	memcpy(p256_slash, p256_a, 256);
	p256_slash[256] = '/';
	p256_slash[257] = '\0';
	assert(sus_path_normalize_key(p256_slash, buf, sizeof(buf), &len) == SUS_PATH_NORM_TOO_LONG);
}

/* Group 7: Batch retirement (0 / 1 / 8,192), single RCU GP per non-empty batch,
 * mixed owners/sb isolation, and pending-only retiring visibility to exit vs sb_release. */
static void test_batch_retirement_and_rcu_gp(void)
{
	struct test_table t;
	struct fake_inode *pool;
	struct fake_inode s1_ord, s1_self, s2_ord;
	unsigned int k, gp_before;

	/* Empty batch pays 0 synchronize_rcu(). */
	table_init(&t, 32);
	assert(table_release_batch(&t, 0, NULL, TEST_OWNER_ORDINARY, false) == 0);
	assert(t.gp_count == 0);

	/* Single-entry batch pays exactly 1 synchronize_rcu(). */
	inode_init(&s1_ord, 1, 10, 0100600);
	assert(table_publish(&t, "/one", &s1_ord, false, -1, false, NULL) == 0);
	assert(table_release_batch(&t, 0, "/one", TEST_OWNER_ORDINARY, false) == 1);
	assert(t.gp_count == 1 && t.total_count == 0 && s1_ord.refcount == 0 && s1_ord.mode == 0100600);
	table_free(&t);

	/* Mixed sb + mixed owner + pending-only retiring checks. */
	table_init(&t, 32);
	inode_init(&s1_ord, 10, 1, 0100600);
	inode_init(&s1_self, 11, 1, 0100777);
	inode_init(&s2_ord, 12, 2, 0100644);
	assert(table_publish(&t, "/sb1/ord", &s1_ord, false, -1, false, NULL) == 0);
	assert(table_publish(&t, "/sb1/self", &s1_self, true, -1, false, NULL) == 0);
	assert(table_publish(&t, "/sb2/ord", &s2_ord, false, -1, false, NULL) == 0);
	assert(table_publish(&t, "/pend_only", NULL, false, -1, false, NULL) == 0);
	assert(t.total_count == 4 && t.user_count == 3 && t.n_pending == 1);

	/* Deferred pending-only detach: exit (sb=0) MUST wait, unrelated sb_release (sb=1/2) MUST NOT! */
	assert(table_release_batch(&t, 0, "/pend_only", TEST_OWNER_ORDINARY, true) == 1);
	assert(model_releases_pending(&t, 0));
	assert(!model_releases_pending(&t, 1));
	assert(!model_releases_pending(&t, 2));
	model_finish_all_retiring(&t);
	assert(!model_releases_pending(&t, 0));

	/* Deferred sb=1 release: sb=1 and exit wait, sb=2 does NOT; removes both ordinary and self on sb=1. */
	gp_before = t.gp_count;
	assert(table_release_batch(&t, 1, NULL, TEST_OWNER_ALL, true) == 2);
	assert(model_releases_pending(&t, 0));
	assert(model_releases_pending(&t, 1));
	assert(!model_releases_pending(&t, 2));
	assert(t.total_count == 1 && t.user_count == 1 && s2_ord.refcount == 1);
	model_finish_all_retiring(&t);
	assert(t.gp_count == gp_before + 1);
	assert(s1_ord.refcount == 0 && !s1_ord.iop_armed && s1_ord.mode == 0100600);
	assert(s1_self.refcount == 0 && !s1_self.iop_armed);
	assert(s2_ord.refcount == 1 && s2_ord.iop_armed);
	table_check_invariants(&t);
	table_free(&t);

	/* Full 8,192-entry batch clear/exit pays exactly ONE synchronize_rcu() and releases all 8,192. */
	table_init(&t, TEST_MAX_ENTRIES);
	pool = calloc(TEST_MAX_ENTRIES, sizeof(*pool));
	assert(pool != NULL);
	for (k = 0; k < TEST_MAX_ENTRIES; k++) {
		char p[64];

		inode_init(&pool[k], k + 1, (k % 4) + 1, 0100600);
		snprintf(p, sizeof(p), "/full/f%u", k);
		assert(table_publish(&t, p, &pool[k], false, -1, false, NULL) == 0);
	}
	assert(t.total_count == TEST_MAX_ENTRIES && t.gp_count == 0);
	assert(table_release_batch(&t, 0, NULL, TEST_OWNER_ALL, false) == TEST_MAX_ENTRIES);
	assert(t.gp_count == 1);
	assert(t.total_count == 0 && t.user_count == 0 && t.n_pending == 0);
	assert(!model_releases_pending(&t, 0));
	for (k = 0; k < TEST_MAX_ENTRIES; k++)
		assert(pool[k].refcount == 0 && !pool[k].iop_armed && pool[k].mode == 0100600);
	table_check_invariants(&t);
	free(pool);
	table_free(&t);

	/* Resolver retry-budget model with 2 pending entries:
	 * Tick 60: walk finds p1, but allocation fails -> deferred=true, tries stays 60,
	 *          timer stays scheduled.
	 * Tick 61: allocation succeeds for p1 while p2 remains pending -> resolved=1,
	 *          n_pending==1, tries resets to 0 and timer stays scheduled.
	 * Tick 62 (at tries=60): p2 lookup fails (-ENOENT) -> resolved=0, deferred=false,
	 *          tries hits 61 and timer stops. */
	{
		unsigned int tries = 60;
		int pending_left = 2;
		bool timer_running = true;
		bool alloc_fail = true;
		int resolved = 0;
		bool deferred = false;

		/* Tick 60: alloc failure injects deferred. */
		if (alloc_fail)
			deferred = true;
		if (pending_left > 0) {
			if (resolved > 0)
				tries = 0;
			else if (!deferred && ++tries > 60)
				timer_running = false;
		}
		assert(timer_running && tries == 60 && pending_left == 2);

		/* Tick 61: p1 resolves, p2 still pending -> resets tries to 0. */
		alloc_fail = false;
		resolved = 1;
		deferred = false;
		pending_left--;
		if (pending_left > 0) {
			if (resolved > 0)
				tries = 0;
			else if (!deferred && ++tries > 60)
				timer_running = false;
		}
		assert(timer_running && tries == 0 && pending_left == 1);

		/* Pure lookup failure at tries=60 -> stops timer. */
		tries = 60;
		resolved = 0;
		deferred = false;
		if (pending_left > 0) {
			if (resolved > 0)
				tries = 0;
			else if (!deferred && ++tries > 60)
				timer_running = false;
		}
		assert(!timer_running && tries == 61);
	}
}

int main(void)
{
	test_replace_and_capacity_boundary();
	test_list_permutations();
	test_cross_path_and_self_protect();
	test_resolver_and_stale_lookup_races();
	test_aba_ordering_mode_and_failures();
	test_path_normalization();
	test_batch_retirement_and_rcu_gp();
	puts("sus_path_publish: ok");
	return 0;
}
