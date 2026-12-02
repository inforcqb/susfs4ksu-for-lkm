/* SPDX-License-Identifier: GPL-2.0-only */
/* Differential oracle & snapshot visibility tests for sus_path_index.h (PR 2). */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sus_path_index.h"

struct fake_fs_type {
	const char *name;
};

struct fake_inode_obj {
	u64 ino;
	u64 dev;
	const struct fake_fs_type *fs_type;
};

struct idx_entry {
	const struct fake_inode_obj *inode;
	const struct fake_fs_type *fs_type;
	u64 dev;
	u64 ino;
	char name[64];
	char path[256];
	bool self_protect;
	bool alive;
	/* Intrusive bucket chains mirroring sus_path_ptr_ht / sus_path_ino_ht / pending_list */
	struct idx_entry *ptr_next;
	struct idx_entry *ino_next;
	struct idx_entry *pend_next;
};

struct facts_out {
	bool matched;
	bool self_protect;
	bool user_rule;
	bool pending;
	bool by_identity;
};

struct match_out {
	bool rule_matched;
	bool ordinary_rule;
	bool self_protect;
	bool pending;
};

struct create_query {
	u64 ino;
	u64 s_dev;
	char path[256];
};

struct dual_index {
	struct idx_entry *all[512];
	size_t n_all;
	struct idx_entry *ptr_ht[SUS_PATH_HASH_BUCKETS];
	struct idx_entry *ino_ht[SUS_PATH_HASH_BUCKETS];
	struct idx_entry *pending_head;
	unsigned int total_count;
	unsigned int n_pending;
	unsigned int seq;
};

static void idx_init(struct dual_index *d)
{
	memset(d, 0, sizeof(*d));
}

static void idx_add(struct dual_index *d, struct idx_entry *e)
{
	assert(d->n_all < 512);
	e->alive = true;
	d->all[d->n_all++] = e;
	if (e->inode) {
		unsigned int pb = sus_path_ptr_bucket(e->inode);

		e->ptr_next = d->ptr_ht[pb];
		d->ptr_ht[pb] = e;
		if (e->ino) {
			unsigned int ib = sus_path_ino_bucket(e->ino);

			e->ino_next = d->ino_ht[ib];
			d->ino_ht[ib] = e;
		}
	} else {
		e->pend_next = d->pending_head;
		d->pending_head = e;
		d->n_pending++;
	}
	d->total_count++;
}

static void idx_del(struct dual_index *d, struct idx_entry *e)
{
	struct idx_entry **pp;

	e->alive = false;
	if (e->inode) {
		unsigned int pb = sus_path_ptr_bucket(e->inode);

		for (pp = &d->ptr_ht[pb]; *pp; pp = &(*pp)->ptr_next) {
			if (*pp == e) {
				*pp = e->ptr_next;
				break;
			}
		}
		if (e->ino) {
			unsigned int ib = sus_path_ino_bucket(e->ino);

			for (pp = &d->ino_ht[ib]; *pp; pp = &(*pp)->ino_next) {
				if (*pp == e) {
					*pp = e->ino_next;
					break;
				}
			}
		}
	} else {
		for (pp = &d->pending_head; *pp; pp = &(*pp)->pend_next) {
			if (*pp == e) {
				*pp = e->pend_next;
				break;
			}
		}
		d->n_pending--;
	}
	d->total_count--;
}

/* ---- PR 1 linear oracle implementations (verbatim semantics of fe13688) ---- */
static int oracle_facts_inode(const struct dual_index *d,
			      const struct fake_inode_obj *inode,
			      struct facts_out *facts)
{
	size_t i;

	if (!facts)
		return -22;
	memset(facts, 0, sizeof(*facts));
	if (!inode || !d->total_count)
		return 0;

	for (i = 0; i < d->n_all; i++) {
		const struct idx_entry *e = d->all[i];
		bool hit = false, identity = false;

		if (!e->alive)
			continue;
		if (e->inode == inode) {
			hit = true;
		} else if (e->ino && e->ino == inode->ino) {
			if (e->dev == inode->dev) {
				hit = true;
				identity = true;
			} else if (e->self_protect && e->inode &&
				   e->inode->fs_type == inode->fs_type) {
				hit = true;
				identity = true;
			}
		}
		if (!hit)
			continue;
		facts->matched = true;
		facts->by_identity |= identity;
		if (e->self_protect)
			facts->self_protect = true;
		else
			facts->user_rule = true;
		if (!e->inode)
			facts->pending = true;
	}
	return 0;
}

static int oracle_facts_dirent(const struct dual_index *d, u64 ino,
			       const char *name, struct facts_out *facts)
{
	size_t i;

	if (!facts)
		return -22;
	memset(facts, 0, sizeof(*facts));
	if (!ino || !name || !d->total_count)
		return 0;

	for (i = 0; i < d->n_all; i++) {
		const struct idx_entry *e = d->all[i];

		if (!e->alive)
			continue;
		if (!e->ino || e->ino != ino || strcmp(e->name, name))
			continue;
		facts->matched = true;
		if (e->self_protect)
			facts->self_protect = true;
		else
			facts->user_rule = true;
		if (!e->inode)
			facts->pending = true;
	}
	return 0;
}

static int oracle_rule_match(const struct dual_index *d,
			     const struct create_query *v,
			     struct match_out *out)
{
	size_t i;

	if (!v || !out)
		return -22;
	memset(out, 0, sizeof(*out));
	if (!d->total_count)
		return 0;

	if (!v->ino || !v->s_dev) {
		if (!v->path[0])
			return 0;
		for (i = 0; i < d->n_all; i++) {
			const struct idx_entry *e = d->all[i];

			if (!e->alive)
				continue;
			if (e->inode || !e->path[0] || strcmp(e->path, v->path))
				continue;
			out->rule_matched = true;
			out->pending = true;
			if (e->self_protect)
				out->self_protect = true;
			else
				out->ordinary_rule = true;
		}
		return 0;
	}
	for (i = 0; i < d->n_all; i++) {
		const struct idx_entry *e = d->all[i];

		if (!e->alive)
			continue;
		if (!e->inode || !e->ino)
			continue;
		if (e->dev != v->s_dev || e->ino != v->ino)
			continue;
		out->rule_matched = true;
		if (e->self_protect)
			out->self_protect = true;
		else
			out->ordinary_rule = true;
	}
	return 0;
}

/* ---- PR 2 indexed implementations (using kernel/sus_path_index.h) ---- */
static int indexed_facts_inode(const struct dual_index *d,
			       const struct fake_inode_obj *inode,
			       struct facts_out *facts)
{
	const struct idx_entry *e;
	unsigned int pb, ib;

	if (!facts)
		return -22;
	memset(facts, 0, sizeof(*facts));
	if (!inode || !d->total_count)
		return 0;

	pb = sus_path_ptr_bucket(inode);
	for (e = d->ptr_ht[pb]; e; e = e->ptr_next) {
		if (!sus_path_inode_ptr_matches(e->inode, inode))
			continue;
		facts->matched = true;
		if (e->self_protect)
			facts->self_protect = true;
		else
			facts->user_rule = true;
	}
	if (inode->ino) {
		ib = sus_path_ino_bucket(inode->ino);
		for (e = d->ino_ht[ib]; e; e = e->ino_next) {
			if (!sus_path_inode_identity_matches(e->inode, e->ino, e->dev,
							     e->fs_type, e->self_protect,
							     inode, inode->ino,
							     inode->dev, inode->fs_type))
				continue;
			facts->matched = true;
			facts->by_identity = true;
			if (e->self_protect)
				facts->self_protect = true;
			else
				facts->user_rule = true;
		}
	}
	return 0;
}

static int indexed_facts_dirent(const struct dual_index *d, u64 ino,
				const char *name, struct facts_out *facts)
{
	const struct idx_entry *e;
	unsigned int ib;

	if (!facts)
		return -22;
	memset(facts, 0, sizeof(*facts));
	if (!ino || !name || !d->total_count)
		return 0;

	ib = sus_path_ino_bucket(ino);
	for (e = d->ino_ht[ib]; e; e = e->ino_next) {
		if (!sus_path_dirent_entry_matches(e->ino, e->name, ino, name))
			continue;
		facts->matched = true;
		if (e->self_protect)
			facts->self_protect = true;
		else
			facts->user_rule = true;
	}
	return 0;
}

static int indexed_rule_match(const struct dual_index *d,
			      const struct create_query *v,
			      struct match_out *out)
{
	const struct idx_entry *e;
	unsigned int ib;

	if (!v || !out)
		return -22;
	memset(out, 0, sizeof(*out));
	if (!d->total_count)
		return 0;

	if (!v->ino || !v->s_dev) {
		if (!v->path[0] || !d->n_pending)
			return 0;
		for (e = d->pending_head; e; e = e->pend_next) {
			if (!sus_path_create_pending_matches(e->inode, e->path, v->path))
				continue;
			out->rule_matched = true;
			out->pending = true;
			if (e->self_protect)
				out->self_protect = true;
			else
				out->ordinary_rule = true;
		}
		return 0;
	}

	ib = sus_path_ino_bucket(v->ino);
	for (e = d->ino_ht[ib]; e; e = e->ino_next) {
		if (!sus_path_create_resolved_matches(e->inode, e->dev, e->ino,
						      v->s_dev, v->ino))
			continue;
		out->rule_matched = true;
		if (e->self_protect)
			out->self_protect = true;
		else
			out->ordinary_rule = true;
	}
	return 0;
}

static void assert_facts_eq(const struct facts_out *a, const struct facts_out *b)
{
	assert(a->matched == b->matched);
	assert(a->self_protect == b->self_protect);
	assert(a->user_rule == b->user_rule);
	assert(a->pending == b->pending);
	assert(a->by_identity == b->by_identity);
}

static void assert_match_eq(const struct match_out *a, const struct match_out *b)
{
	assert(a->rule_matched == b->rule_matched);
	assert(a->ordinary_rule == b->ordinary_rule);
	assert(a->self_protect == b->self_protect);
	assert(a->pending == b->pending);
}

static void check_inode_query(const struct dual_index *d,
			      const struct fake_inode_obj *q)
{
	struct facts_out o, n;
	int r1 = oracle_facts_inode(d, q, &o);
	int r2 = indexed_facts_inode(d, q, &n);

	assert(r1 == r2);
	assert_facts_eq(&o, &n);
}

static void check_dirent_query(const struct dual_index *d, u64 ino, const char *name)
{
	struct facts_out o, n;
	int r1 = oracle_facts_dirent(d, ino, name, &o);
	int r2 = indexed_facts_dirent(d, ino, name, &n);

	assert(r1 == r2);
	assert_facts_eq(&o, &n);
}

static void check_create_query(const struct dual_index *d, const struct create_query *q)
{
	struct match_out o, n;
	int r1 = oracle_rule_match(d, q, &o);
	int r2 = indexed_rule_match(d, q, &n);

	assert(r1 == r2);
	assert_match_eq(&o, &n);
}

static void test_differential_edge_cases(void)
{
	struct dual_index d;
	struct fake_fs_type procfs = { "proc" };
	struct fake_fs_type ext4 = { "ext4" };
	struct fake_fs_type fuse = { "fuse" };
	struct fake_inode_obj in_ptr = { 1001, 20, &ext4 };
	struct fake_inode_obj in_alias_same_dev = { 1001, 20, &ext4 };
	struct fake_inode_obj in_proc_main = { 4026535268ULL, 20, &procfs };
	struct fake_inode_obj in_proc_cont = { 4026535268ULL, 1048754, &procfs };
	struct fake_inode_obj in_proc_other_fs = { 4026535268ULL, 999, &ext4 };
	struct fake_inode_obj in_zero = { 0, 20, &ext4 };
	struct fake_inode_obj in_zero_other = { 0, 20, &ext4 };
	struct fake_inode_obj in_fuse = { 555, 30, &fuse };
	struct fake_inode_obj in_ord_proc = { 7777, 20, &procfs };
	struct fake_inode_obj in_ord_proc_cont = { 7777, 1048754, &procfs };
	struct fake_inode_obj in_miss = { 999999, 77, &ext4 };
	struct idx_entry e_ptr, e_self_same_ino, e_proc, e_zero, e_fuse, e_ord_proc, e_pend1, e_pend2;
	struct facts_out f;
	struct match_out m;
	struct create_query cq;

	idx_init(&d);
	memset(&cq, 0, sizeof(cq));

	/* NULL / -EINVAL & empty-table checks. */
	assert(indexed_facts_inode(&d, &in_ptr, NULL) == -22);
	assert(indexed_facts_dirent(&d, 1001, "x", NULL) == -22);
	assert(indexed_rule_match(&d, NULL, &m) == -22);
	assert(indexed_rule_match(&d, &cq, NULL) == -22);
	check_inode_query(&d, NULL);
	check_inode_query(&d, &in_ptr);
	check_dirent_query(&d, 0, "x");
	check_dirent_query(&d, 1001, NULL);
	check_dirent_query(&d, 1001, "x");
	check_create_query(&d, &cq);

	/* Populate diverse rules covering every predicate branch. */
	memset(&e_ptr, 0, sizeof(e_ptr));
	e_ptr.inode = &in_ptr; e_ptr.fs_type = in_ptr.fs_type;
	e_ptr.dev = in_ptr.dev; e_ptr.ino = in_ptr.ino;
	strcpy(e_ptr.name, "tun0"); strcpy(e_ptr.path, "/a/tun0");
	idx_add(&d, &e_ptr);

	/* Second rule (self_protect) sharing ino=1001 on same dev with different inode obj ->
	 * tests combined pointer hit (user_rule) + identity hit (self_protect, by_identity=true)! */
	memset(&e_self_same_ino, 0, sizeof(e_self_same_ino));
	e_self_same_ino.inode = &in_alias_same_dev; e_self_same_ino.fs_type = in_alias_same_dev.fs_type;
	e_self_same_ino.dev = in_alias_same_dev.dev; e_self_same_ino.ino = in_alias_same_dev.ino;
	strcpy(e_self_same_ino.name, "tun0"); strcpy(e_self_same_ino.path, "/proc/susfs_x");
	e_self_same_ino.self_protect = true;
	idx_add(&d, &e_self_same_ino);

	/* Self-protect /proc node tested against container /proc (different dev, same fs_type). */
	memset(&e_proc, 0, sizeof(e_proc));
	e_proc.inode = &in_proc_main; e_proc.fs_type = in_proc_main.fs_type;
	e_proc.dev = in_proc_main.dev; e_proc.ino = in_proc_main.ino;
	strcpy(e_proc.name, "susfs_path"); strcpy(e_proc.path, "/proc/susfs_path");
	e_proc.self_protect = true;
	idx_add(&d, &e_proc);

	/* Ordinary /proc rule: must NOT match another mount of procfs with different dev! */
	memset(&e_ord_proc, 0, sizeof(e_ord_proc));
	e_ord_proc.inode = &in_ord_proc; e_ord_proc.fs_type = in_ord_proc.fs_type;
	e_ord_proc.dev = in_ord_proc.dev; e_ord_proc.ino = in_ord_proc.ino;
	strcpy(e_ord_proc.name, "ordinary_proc"); strcpy(e_ord_proc.path, "/proc/ordinary");
	idx_add(&d, &e_ord_proc);

	/* Zero-ino resolved inode: matches ONLY by exact pointer, never by identity or dirent! */
	memset(&e_zero, 0, sizeof(e_zero));
	e_zero.inode = &in_zero; e_zero.fs_type = in_zero.fs_type;
	e_zero.dev = in_zero.dev; e_zero.ino = 0;
	strcpy(e_zero.name, "zero"); strcpy(e_zero.path, "/zero");
	idx_add(&d, &e_zero);

	/* FUSE inode whose i_ino changes AFTER registration! */
	memset(&e_fuse, 0, sizeof(e_fuse));
	e_fuse.inode = &in_fuse; e_fuse.fs_type = in_fuse.fs_type;
	e_fuse.dev = in_fuse.dev; e_fuse.ino = in_fuse.ino; /* registered as 555 */
	strcpy(e_fuse.name, "fusefile"); strcpy(e_fuse.path, "/sdcard/fusefile");
	idx_add(&d, &e_fuse);

	/* Pending entries (different directories, same basename). */
	memset(&e_pend1, 0, sizeof(e_pend1));
	strcpy(e_pend1.name, "tun0"); strcpy(e_pend1.path, "/dir1/tun0");
	idx_add(&d, &e_pend1);

	memset(&e_pend2, 0, sizeof(e_pend2));
	strcpy(e_pend2.name, "other"); strcpy(e_pend2.path, "/dir2/other");
	idx_add(&d, &e_pend2);

	/* 1. Combined pointer + identity hit aggregates both flags AND by_identity=true. */
	check_inode_query(&d, &in_ptr);
	assert(indexed_facts_inode(&d, &in_ptr, &f) == 0);
	assert(f.matched && f.user_rule && f.self_protect && f.by_identity && !f.pending);

	/* 2. Cross-mount /proc self_protect matches same fs_type, NOT different fs_type. */
	check_inode_query(&d, &in_proc_main);
	check_inode_query(&d, &in_proc_cont);
	assert(indexed_facts_inode(&d, &in_proc_cont, &f) == 0);
	assert(f.matched && f.self_protect && !f.user_rule && f.by_identity);
	check_inode_query(&d, &in_proc_other_fs);
	assert(indexed_facts_inode(&d, &in_proc_other_fs, &f) == 0);
	assert(!f.matched);

	/* 3. Ordinary rule on procfs must NOT match different dev even with same fs_type. */
	check_inode_query(&d, &in_ord_proc);
	check_inode_query(&d, &in_ord_proc_cont);
	assert(indexed_facts_inode(&d, &in_ord_proc_cont, &f) == 0);
	assert(!f.matched);

	/* 4. ino == 0 matches exact pointer, misses different inode with ino == 0. */
	check_inode_query(&d, &in_zero);
	assert(indexed_facts_inode(&d, &in_zero, &f) == 0);
	assert(f.matched && f.user_rule && !f.by_identity);
	check_inode_query(&d, &in_zero_other);
	assert(indexed_facts_inode(&d, &in_zero_other, &f) == 0);
	assert(!f.matched);

	/* 5. FUSE inode changes i_ino from 555 -> 88888 (different ino bucket!):
	 * pointer tier MUST still match identically to PR 1! */
	in_fuse.ino = 88888;
	assert(sus_path_ino_bucket(555) != sus_path_ino_bucket(88888));
	check_inode_query(&d, &in_fuse);
	assert(indexed_facts_inode(&d, &in_fuse, &f) == 0);
	assert(f.matched && f.user_rule && !f.by_identity);

	/* 6. Miss query returns all zeros. */
	check_inode_query(&d, &in_miss);

	/* 7. Dirent queries: aggregation across ordinary+self_protect, wrong name miss, ino 0 miss. */
	check_dirent_query(&d, 1001, "tun0");
	assert(indexed_facts_dirent(&d, 1001, "tun0", &f) == 0);
	assert(f.matched && f.user_rule && f.self_protect && !f.pending);
	check_dirent_query(&d, 1001, "wrong_name");
	check_dirent_query(&d, 0, "zero");
	check_dirent_query(&d, 4026535268ULL, "susfs_path");
	check_dirent_query(&d, 999999, "tun0");

	/* 8. Create-gate queries: ino==0 only, dev==0 only, both==0, trailing slash (no extra norm),
	 * same basename in other dir, resolved exact (dev,ino), resolved wrong dev (no fs_type fallback!). */
	memset(&cq, 0, sizeof(cq));
	strcpy(cq.path, "/dir1/tun0");
	check_create_query(&d, &cq); /* both 0 -> pending hit */
	assert(indexed_rule_match(&d, &cq, &m) == 0 && m.rule_matched && m.pending && m.ordinary_rule);

	cq.ino = 1001; cq.s_dev = 0; /* dev==0 only -> pending branch */
	check_create_query(&d, &cq);
	cq.ino = 0; cq.s_dev = 20; /* ino==0 only -> pending branch */
	check_create_query(&d, &cq);

	strcpy(cq.path, "/dir1/tun0/"); /* trailing slash -> NOT normalized, must miss */
	check_create_query(&d, &cq);
	assert(indexed_rule_match(&d, &cq, &m) == 0 && !m.rule_matched);

	strcpy(cq.path, "/dir2/tun0"); /* different directory, same basename -> must miss */
	check_create_query(&d, &cq);

	cq.path[0] = '\0'; /* empty path -> miss */
	check_create_query(&d, &cq);

	cq.ino = 1001; cq.s_dev = 20; /* resolved hit aggregating ordinary + self_protect */
	check_create_query(&d, &cq);
	assert(indexed_rule_match(&d, &cq, &m) == 0 && m.rule_matched && m.ordinary_rule && m.self_protect && !m.pending);

	/* Resolved create-gate has NO fs_type fallback for self_protect! */
	cq.ino = 4026535268ULL; cq.s_dev = 1048754;
	check_create_query(&d, &cq);
	assert(indexed_rule_match(&d, &cq, &m) == 0 && !m.rule_matched);
}

/* Stress hash-bucket collisions: many distinct entries hashing into the same ino bucket. */
static void test_hash_collisions(void)
{
	struct dual_index d;
	struct fake_fs_type ext4 = { "ext4" };
	struct fake_inode_obj objs[64];
	struct idx_entry entries[64];
	u64 target_bucket = sus_path_ino_bucket(42);
	u64 candidate = 1;
	size_t n = 0, i;

	idx_init(&d);
	while (n < 64) {
		if (sus_path_ino_bucket(candidate) == target_bucket) {
			objs[n].ino = candidate;
			objs[n].dev = 10 + (n % 3);
			objs[n].fs_type = &ext4;
			memset(&entries[n], 0, sizeof(entries[n]));
			entries[n].inode = &objs[n];
			entries[n].fs_type = &ext4;
			entries[n].dev = objs[n].dev;
			entries[n].ino = candidate;
			snprintf(entries[n].name, sizeof(entries[n].name), "f%zu", n);
			snprintf(entries[n].path, sizeof(entries[n].path), "/c/f%zu", n);
			entries[n].self_protect = (n % 5 == 0);
			idx_add(&d, &entries[n]);
			n++;
		}
		candidate++;
	}

	/* Every inserted entry and a non-member colliding ino match the oracle. */
	for (i = 0; i < 64; i++) {
		struct create_query cq;

		check_inode_query(&d, &objs[i]);
		check_dirent_query(&d, objs[i].ino, entries[i].name);
		check_dirent_query(&d, objs[i].ino, "wrong");
		memset(&cq, 0, sizeof(cq));
		cq.ino = objs[i].ino;
		cq.s_dev = objs[i].dev;
		check_create_query(&d, &cq);
	}
	/* Delete half and re-verify differential equality. */
	for (i = 0; i < 64; i += 2)
		idx_del(&d, &entries[i]);
	for (i = 0; i < 64; i++) {
		check_inode_query(&d, &objs[i]);
		check_dirent_query(&d, objs[i].ino, entries[i].name);
	}
}

/* Snapshot visibility test: replacing old with new sharing (dev, ino, name) MUST NOT
 * expose a transient miss to a reader that verifies the even/odd commit sequence. */
static void test_atomic_snapshot_visibility(void)
{
	struct dual_index d;
	struct fake_fs_type ext4 = { "ext4" };
	struct fake_inode_obj in_old = { 5000, 20, &ext4 };
	struct fake_inode_obj in_new = { 5000, 20, &ext4 };
	struct idx_entry e_old, e_new;
	struct facts_out f;
	unsigned int seq_before;

	idx_init(&d);
	memset(&e_old, 0, sizeof(e_old));
	e_old.inode = &in_old; e_old.fs_type = &ext4;
	e_old.dev = 20; e_old.ino = 5000;
	strcpy(e_old.name, "tun0"); strcpy(e_old.path, "/p");
	idx_add(&d, &e_old);

	memset(&e_new, 0, sizeof(e_new));
	e_new.inode = &in_new; e_new.fs_type = &ext4;
	e_new.dev = 20; e_new.ino = 5000;
	strcpy(e_new.name, "tun0"); strcpy(e_new.path, "/p");

	/* Reader begins before replacement. */
	seq_before = d.seq;
	assert((seq_before & 1u) == 0u);

	/* Writer begins commit (seq becomes odd), removes e_old (intermediate gap!). */
	d.seq++;
	idx_del(&d, &e_old);
	/* Mid-commit read sees empty bucket, MUST detect odd/changed seq and retry! */
	assert(indexed_facts_dirent(&d, 5000, "tun0", &f) == 0 && !f.matched);
	assert(d.seq != seq_before && (d.seq & 1u) == 1u);

	/* Writer finishes inserting e_new and closes commit (seq becomes even). */
	idx_add(&d, &e_new);
	d.seq++;
	assert((d.seq & 1u) == 0u && d.seq != seq_before);

	/* Reader retries at the new even seq -> sees complete new snapshot (matched=true). */
	assert(indexed_facts_dirent(&d, 5000, "tun0", &f) == 0 && f.matched && f.user_rule);
}

/* Regression for Finding #1 & #2:
 * 1. If Q.i_ino changes (11 -> 22) and a writer publishes another rule for (dev, 11)
 *    causing a seq retry, re-sampling Q.i_ino inside the seq loop MUST return matched=0
 *    (never pairing stale ino=11 with the new snapshot).
 * 2. Sampling inode->i_ino at commit time (before index insertion) indexes the new
 *    value 22 rather than a pre-lock stale value 11. */
static void test_fuse_ino_mutation_on_retry_and_commit(void)
{
	struct dual_index d;
	struct fake_fs_type fuse = { "fuse" };
	struct fake_inode_obj seed_inode = { 9999, 99, &fuse };
	struct fake_inode_obj q = { 11, 30, &fuse };
	struct fake_inode_obj other = { 11, 30, &fuse };
	struct fake_inode_obj promoted = { 11, 30, &fuse };
	struct idx_entry e_seed, e_other, e_promoted;
	struct facts_out f;
	unsigned int seq;
	u64 sampled[2] = { 0, 0 };
	int attempts = 0;

	idx_init(&d);
	/* Seed one unrelated rule with its own distinct inode so total_count > 0. */
	memset(&e_seed, 0, sizeof(e_seed));
	e_seed.inode = &seed_inode;
	e_seed.fs_type = &fuse;
	e_seed.dev = 99; e_seed.ino = 9999;
	strcpy(e_seed.name, "seed"); strcpy(e_seed.path, "/seed");
	idx_add(&d, &e_seed);

	memset(&e_other, 0, sizeof(e_other));
	e_other.inode = &other; e_other.fs_type = &fuse;
	e_other.dev = 30; e_other.ino = 11;
	strcpy(e_other.name, "other"); strcpy(e_other.path, "/other");

	/* Simulate sus_path_rule_facts_inode() seq-retry loop: attempt 0 samples
	 * q.ino == 11, then FUSE mutates q.ino to 22 and a writer publishes e_other
	 * (ino == 11), forcing retry; attempt 1 MUST re-sample q.ino == 22. */
	do {
		const struct idx_entry *e;
		unsigned int pb = sus_path_ptr_bucket(&q);
		u64 ino;

		seq = d.seq;
		assert((seq & 1u) == 0u);
		memset(&f, 0, sizeof(f));
		for (e = d.ptr_ht[pb]; e; e = e->ptr_next) {
			if (!sus_path_inode_ptr_matches(e->inode, &q))
				continue;
			f.matched = true;
			if (e->self_protect)
				f.self_protect = true;
			else
				f.user_rule = true;
		}
		ino = q.ino;
		assert(attempts < 2);
		sampled[attempts] = ino;
		if (attempts == 0) {
			/* FUSE updates q.ino from 11 -> 22, then writer publishes ino=11. */
			q.ino = 22;
			d.seq++;
			idx_add(&d, &e_other);
			d.seq++;
		}
		if (ino) {
			unsigned int ib = sus_path_ino_bucket(ino);

			for (e = d.ino_ht[ib]; e; e = e->ino_next) {
				if (!sus_path_inode_identity_matches(e->inode, e->ino, e->dev,
								     e->fs_type, e->self_protect,
								     &q, ino, q.dev, q.fs_type))
					continue;
				f.matched = true;
				f.by_identity = true;
			}
		}
		attempts++;
	} while (d.seq != seq);
	assert(attempts == 2);
	assert(sampled[0] == 11 && sampled[1] == 22);
	assert(!f.matched && !f.by_identity);
	check_inode_query(&d, &q);

	/* Finding #2: promoted inode mutates 11 -> 22 before commit; commit-time sampling
	 * indexes it under 22, so dirent(22, "prom") hits and dirent(11, "prom") misses. */
	memset(&e_promoted, 0, sizeof(e_promoted));
	e_promoted.inode = &promoted; e_promoted.fs_type = &fuse;
	e_promoted.dev = 30;
	strcpy(e_promoted.name, "prom"); strcpy(e_promoted.path, "/prom");
	/* FUSE refreshes i_ino before commit lock is entered. */
	promoted.ino = 22;
	/* Commit-time sample before sus_path_index_add_rcu(). */
	e_promoted.ino = promoted.ino;
	idx_add(&d, &e_promoted);
	check_dirent_query(&d, 22, "prom");
	assert(indexed_facts_dirent(&d, 22, "prom", &f) == 0 && f.matched && f.user_rule);
	check_dirent_query(&d, 11, "prom");
	assert(indexed_facts_dirent(&d, 11, "prom", &f) == 0 && !f.matched);
}

int main(void)
{
	test_differential_edge_cases();
	test_hash_collisions();
	test_atomic_snapshot_visibility();
	test_fuse_ino_mutation_on_retry_and_commit();
	puts("sus_path_index: ok");
	return 0;
}
