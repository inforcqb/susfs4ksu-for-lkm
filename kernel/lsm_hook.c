/* SPDX-License-Identifier: GPL-2.0 */
/*
 * lsm_hook.c - runtime LSM hook installation (ported from KernelSU/SukiSU hook/lsm_hook.c).
 * Both mechanisms write through ksu_patch_text(): every word they touch is read-only text, and the
 * replacement lives in module .text, so a patch has to go through stop_machine.
 *
 *   replace  - find the struct security_hook_list whose function slot equals a symbol
 *              resolved by name and overwrite that slot; the old pointer is kept in
 *              hook->original and the replacement has to call it for pass-through.  The
 *              slot sits in someone else's (SELinux's) entry, so the hook runs at
 *              SELinux's position and a caller LSM that returns non-zero first masks it.
 *   insert   - add our OWN struct security_hook_list node at the HEAD of the same hlist
 *              (hook->insert, see KSU_LSM_HOOK_INSERT).  No symbol is resolved, no
 *              original exists to call, and the node runs before every registered LSM,
 *              so it can only add a denial - never suppress one.  On 6.12+ there is no
 *              hlist to insert into, so insert takes over SELinux's slot of the hook in
 *              static_calls_table instead (see ksu_lsm_hook_insert_scall()) and reaches
 *              the displaced function through hook->original.
 *
 * The 6.12+ static-call dispatch is a different mechanism and BOTH shapes are implemented
 * for it: replace patches the entry's hook word and then switches the static call, and
 * insert scans static_calls_table for the SELinux slot of the hook and takes it over -
 * found by the address kallsyms has for `selinux_<member>`, because offsetof() into the
 * table names the right element only while the kernel's MAX_LSM_COUNT and hook order match
 * the tree this module was compiled against.
 */
#include <linux/compiler.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/kallsyms.h>		/* KSYM_SYMBOL_LEN: kallsyms_lookup() needs KSYM_NAME_LEN bytes */
#include <linux/lsm_hooks.h>
#include <linux/mutex.h>
#include <linux/delay.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <linux/uaccess.h>		/* copy_from_kernel_nofault() - ksu_lsm_read_ptr() is used by BOTH version paths, so this include is not gated */
#include <linux/version.h>		/* LINUX_VERSION_CODE for the gates below (do not rely on a transitive include) */

#include "symbol_resolver.h"
#include "btf_layout.h"
#include "susfs_layout_code.h"

/* Every static-call layout field is taken from the device BTF; a missing one refuses the
 * install.  The compile-time struct only describes the tree the module was built against:
 * the kernel's MAX_LSM_COUNT/hook order come from its SECURITY_* set, and r7's 6.12 oops
 * walked past static_calls_table with exactly such a guess. */
struct ksu_lsm_scall_layout {
    size_t elem_size;
    size_t key;
    size_t trampoline;
    size_t hl;
    size_t hl_scalls;
    size_t hl_lsmid;
    size_t hl_list;
    size_t hl_hook;
    size_t lsmid_name;
    size_t sck_func;
    size_t table_size;
    size_t count;
    u32 members;
    size_t slots_per_hook;
};

static struct ksu_lsm_scall_layout ksu_lsm_layout;
static bool ksu_lsm_layout_ready;

static int ksu_lsm_probe_scall_layout(void)
{
    struct ksu_lsm_scall_layout *l = &ksu_lsm_layout;

    if (ksu_lsm_layout_ready)
        return 0;
    if (susfs_btf_layout_init() ||
        susfs_btf_struct_size("lsm_static_call", &l->elem_size) ||
        susfs_btf_struct_size("lsm_static_calls_table", &l->table_size) ||
        susfs_btf_member_offset_any("lsm_static_call", "key", &l->key) ||
        susfs_btf_member_offset_any("lsm_static_call", "trampoline", &l->trampoline) ||
        susfs_btf_member_offset_any("lsm_static_call", "hl", &l->hl) ||
        susfs_btf_member_offset_any("security_hook_list", "scalls", &l->hl_scalls) ||
        susfs_btf_member_offset_any("security_hook_list", "lsmid", &l->hl_lsmid) ||
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
        /* From 6.12 on the entry has no hlist_node: lsm_static_call.hl points straight at
         * it, so that member is not part of this layout and hl_list stays 0. */
        susfs_btf_member_offset_any("security_hook_list", "list", &l->hl_list) ||
#endif
        susfs_btf_member_offset_any("security_hook_list", "hook", &l->hl_hook) ||
        susfs_btf_member_offset_any("lsm_id", "name", &l->lsmid_name) ||
        susfs_btf_member_offset_any("static_call_key", "func", &l->sck_func) ||
        susfs_btf_struct_member_count("lsm_static_calls_table", &l->members) ||
        !l->elem_size || !l->table_size || l->table_size % l->elem_size ||
        !l->members || (l->table_size / l->elem_size) % l->members) {
        pr_err("lsm_hook: static-call layout is not described by this device's BTF - refusing to guess it\n");
        return -EOPNOTSUPP;
    }
    l->count = l->table_size / l->elem_size;
    l->slots_per_hook = l->count / l->members;
    if (!l->count || !l->slots_per_hook)
        return -EOPNOTSUPP;
    ksu_lsm_layout_ready = true;
    return 0;
}

#define ksu_lsm_elem_size()    (ksu_lsm_layout.elem_size)
#define ksu_lsm_hl(hl, field)  ((const char *)(hl) + ksu_lsm_layout.field)
#define ksu_lsm_scall_key(s)   (*(void **)((char *)(s) + ksu_lsm_layout.key))
#define ksu_lsm_scall_tramp(s) (*(void **)((char *)(s) + ksu_lsm_layout.trampoline))
#define ksu_lsm_hl_of(p) ((p) ? (struct security_hook_list *)((char *)(p) - ksu_lsm_layout.hl_list) : NULL)

#include "lsm_hook.h"
#include "patch_memory.h"
#include "susfs_log.h"
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/static_call.h>		/* __static_call_update() - EXPORT_SYMBOL_GPL */
#include <linux/static_call_types.h>	/* struct static_call_key */
#include <linux/lsm_count.h>		/* MAX_LSM_COUNT = the slots each hook has */
#endif

struct ksu_lsm_hook_entry {
    struct ksu_lsm_hook *hook;
};

/* Defined below; called from ksu_unregister_lsm_hook(). */
static void ksu_lsm_hook_drain(void);

static DEFINE_MUTEX(ksu_lsm_hook_lock);
static struct ksu_lsm_hook_entry ksu_lsm_hook_entries[16];
static int ksu_lsm_hook_count;

static bool ksu_lsm_hook_is_tracked(struct ksu_lsm_hook *hook)
{
    int i;

    for (i = 0; i < ksu_lsm_hook_count; i++) {
        if (ksu_lsm_hook_entries[i].hook == hook)
            return true;
    }

    return false;
}

static int ksu_lsm_hook_track(struct ksu_lsm_hook *hook)
{
    if (ksu_lsm_hook_is_tracked(hook))
        return 0;

    if (ksu_lsm_hook_count >= ARRAY_SIZE(ksu_lsm_hook_entries)) {
        pr_err("lsm_hook: tracking table full, cannot record %s\n", hook->head_name ?: "unknown");
        return -ENOSPC;
    }

    ksu_lsm_hook_entries[ksu_lsm_hook_count++].hook = hook;
    return 0;
}

static void ksu_lsm_hook_untrack(struct ksu_lsm_hook *hook)
{
    int i;

    for (i = 0; i < ksu_lsm_hook_count; i++) {
        if (ksu_lsm_hook_entries[i].hook != hook)
            continue;

        ksu_lsm_hook_entries[i] = ksu_lsm_hook_entries[--ksu_lsm_hook_count];
        return;
    }
}

static int ksu_lsm_hook_patch_slot(void **slot, void *value)
{
    void *patched = value;
    int ret;

    ret = ksu_patch_text(slot, &patched, sizeof(patched), KSU_PATCH_TEXT_FLUSH_DCACHE);
    if (!ret)
        smp_wmb();

    return ret;
}

/* Both version paths below read kernel pointers they did not place themselves: the >= 6.12 one
 * walks static_calls_table, the < 6.12 one walks security_hook_heads.  A pointer that is not a
 * kernel address is refused, and every read goes through copy_from_kernel_nofault(), so a damaged
 * structure is skipped rather than faulted on.
 *
 * The identity scan walks lists this module never touched before, so a pointer that is not a
 * kernel address stops the walk instead of being dereferenced. */
#define KSU_LSM_KPTR_MIN	0xff00000000000000UL

static bool ksu_lsm_kptr_plausible(const void *p)
{
    return (unsigned long)p >= KSU_LSM_KPTR_MIN;
}

static int ksu_lsm_read_ptr(const void *addr, void *out)
{
    memset(out, 0, sizeof(void *));
    return (int)copy_from_kernel_nofault(out, addr, sizeof(void *));
}

/* How many addresses kallsyms may have for one hook implementation. */
#define KSU_LSM_TARGET_ADDRS    8

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
/* Every address this kernel has for the function it registered for @hook: the ones the consumer
 * named (->original, ->target_name) and the `selinux_<member>` spelling the LSM layer uses.
 *
 * Under LLVM CFI (< 6.1) a function-table slot holds the ".cfi_jt" stub rather than the body of
 * the function, so the address ksu_resolve_symbol_for_functable_hook() answers for the name is
 * added too - comparing with the exact kallsyms name alone is why the first no-BTF scan never
 * matched on 5.10/5.15.  Nothing here is a layout assumption: these are names resolved on the
 * running kernel. */
static int ksu_lsm_hook_addrs(const struct ksu_lsm_hook *hook, unsigned long *addrs, int max)
{
    char want[64];
    const char *names[2];
    int n_names = 0, n = 0, i;

    if (hook->original && n < max)
        addrs[n++] = (unsigned long)hook->original;
    if (hook->head_name) {
        snprintf(want, sizeof(want), "selinux_%s", hook->head_name);
        names[n_names++] = want;
    }
    if (hook->target_name)
        names[n_names++] = hook->target_name;

    for (i = 0; i < n_names; i++) {
        void *fn;
        int j, dup;

        n += ksu_find_symbol_all(names[i], addrs + n, max - n);
        fn = ksu_resolve_symbol_for_functable_hook(names[i]);
        if (!fn || n >= max)
            continue;
        for (dup = 0, j = 0; j < n; j++) {
            if (addrs[j] == (unsigned long)fn) {
                dup = 1;
                break;
            }
        }
        if (!dup)
            addrs[n++] = (unsigned long)fn;
    }

    return n;
}
#endif /* < 6.12 - the scan and the verify below are the pre-6.12 code path */

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
/* ---- insertion into a hook list (hook->insert) -------------------------------
 * SELinux's node lives in selinux_hooks[] __lsm_ro_after_init, hence ksu_patch_text()
 * below; our node is writable and becomes reachable only once head->first is patched, so
 * no walk can observe a half-initialised node. */

/* How many entries of a list are looked at while identifying it; a list is short and this only
 * bounds the walk of a list that was already proven to belong to the head. */
#define KSU_LSM_HEAD_SCAN_ENTRIES	64

/* How many words of a struct security_hook_list are inspected when its `head` back pointer or
 * its hook slot is looked for.  Both are found by value, never by offsetof: the member layout
 * is LSM ABI, but the offsets are still kernel-specific, and a wrong one reads unrelated
 * memory.  8 words covers list/head/hook in every tree this module targets. */
#define KSU_LSM_ENTRY_WORDS		8

/* How many consecutive empty list heads end the scan of security_hook_heads.  The size of that
 * struct is NOT usable: it is the number of hook members, which differs per kernel config, so a
 * build-time sizeof() both stops short and - the measured failure - walks past the end of the
 * structure into the globals behind it, where a word that is not a list head was followed as
 * one.  The end of the member array is recognised by an empty run instead, which no kernel can
 * misinterpret: every hook member after the last non-empty one is NULL. */
#define KSU_LSM_EMPTY_RUN_STOP		64

/* Does @entry name @head anywhere in its first KSU_LSM_ENTRY_WORDS words?  This is what makes a
 * scanned word self-consistent: only a real security_hook_list carries its own list head's
 * address back, so a word that merely looks like a kernel pointer is skipped instead of walked. */
static bool ksu_lsm_entry_belongs(const void *head, const void *entry)
{
    const void *const *word = entry;
    int i;

    for (i = 0; i < KSU_LSM_ENTRY_WORDS; i++) {
        void *v = NULL;

        if (ksu_lsm_read_ptr(word + i, &v))
            return false;
        if (v == head)
            return true;
    }
    return false;
}

/* Does @entry hold any of @n_addrs?  The hook slot is located by value, so neither the union's
 * member offset nor hook->hook_offset is needed. */
static bool ksu_lsm_entry_has_fn(const void *entry, const unsigned long *addrs, int n)
{
    const void *const *word = entry;
    int i, j;

    for (i = 0; i < KSU_LSM_ENTRY_WORDS; i++) {
        void *v = NULL;

        if (ksu_lsm_read_ptr(word + i, &v))
            return false;
        for (j = 0; j < n; j++) {
            if (v == (void *)addrs[j])
                return true;
        }
    }
    return false;
}

/* The address of the word inside @entry that holds @target, or NULL.  Same reason as above: the
 * slot is the word whose value is the function that was resolved by name. */
static void **ksu_lsm_entry_slot(const void *entry, void *target)
{
    const void *const *word = entry;
    int i;

    for (i = 0; i < KSU_LSM_ENTRY_WORDS; i++) {
        void *v = NULL;

        if (ksu_lsm_read_ptr(word + i, &v))
            return NULL;
        if (v == target)
            return (void **)(word + i);
    }
    return NULL;
}

/* The next entry of the same list, or NULL.  Found by value too: a word of @entry that is a
 * kernel pointer and whose target names @head back.  The walk therefore cannot leave the list -
 * a word that is not a member of it fails ksu_lsm_entry_belongs() and ends the walk. */
static void *ksu_lsm_entry_next(const void *head, const void *entry)
{
    const void *const *word = entry;
    int i;

    for (i = 0; i < KSU_LSM_ENTRY_WORDS; i++) {
        void *v = NULL;

        if (ksu_lsm_read_ptr(word + i, &v))
            return NULL;
        if (v == entry || v == head || !ksu_lsm_kptr_plausible(v))
            continue;
        if (ksu_lsm_entry_belongs(head, v))
            return v;
    }
    return NULL;
}

/* The address of the word inside @entry that holds one of @addrs, or NULL.  Same reason as
 * ksu_lsm_entry_slot(): the slot is found by value, never by offsetof. */
static void **ksu_lsm_entry_slot_any(const void *entry, const unsigned long *addrs, int n)
{
    const void *const *word = entry;
    int i, j;

    for (i = 0; i < KSU_LSM_ENTRY_WORDS; i++) {
        void *v = NULL;

        if (ksu_lsm_read_ptr(word + i, &v))
            return NULL;
        for (j = 0; j < n; j++) {
            if (v == (void *)addrs[j])
                return (void **)(word + i);
        }
    }
    return NULL;
}

/* Prove a layout read out of the dispatcher's own instructions against the running kernel
 * before any offset from it is used: the head it names must hold a list whose first entry points
 * back at it, and the word at @hook_off must be an address this kernel has for the hook's
 * implementation.  A pattern that matched something else therefore closes the layer instead of
 * writing through a wrong offset.  Nothing in here comes from the tree the module was built
 * against. */
static int ksu_lsm_layout_verify(struct ksu_lsm_hook *hook, size_t head_off, size_t hook_off)
{
    unsigned long heads = find_kernel_symbol_exact("security_hook_heads");
    unsigned long addrs[KSU_LSM_TARGET_ADDRS];
    struct hlist_head *head;
    void *first = NULL, *fn = NULL;
    int n_addrs, i;

    if (!heads)
        return -ENOENT;
    head = (struct hlist_head *)(heads + head_off);
    if (ksu_lsm_read_ptr(&head->first, &first) || !first ||
        !ksu_lsm_kptr_plausible(first) || !ksu_lsm_entry_belongs(head, first)) {
        pr_err("lsm_hook: %s: the derived head (offset %#zx) holds no list that names it back - refusing\n",
                hook->head_name, head_off);
        return -EINVAL;
    }
    if (ksu_lsm_read_ptr((const char *)first + hook_off, &fn) || !fn ||
        !ksu_lsm_kptr_plausible(fn)) {
        pr_err("lsm_hook: %s: no function word at the derived offset %#zx - refusing\n",
                hook->head_name, hook_off);
        return -EINVAL;
    }

    n_addrs = ksu_lsm_hook_addrs(hook, addrs, (int)ARRAY_SIZE(addrs));
    if (n_addrs) {
        for (i = 0; i < n_addrs; i++) {
            if (fn == (void *)addrs[i])
                return 0;
        }
        pr_err("lsm_hook: %s: the derived hook word %px is not one of the %d address(es) this kernel has for its implementation - refusing\n",
                hook->head_name, fn, n_addrs);
        return -EINVAL;
    }

    /* No name to compare against: the word still has to be the hook's own function, which
     * kallsyms can say by name. */
    {
        char buf[KSYM_SYMBOL_LEN];
        char want[64];
        char *mod = NULL;
        int len;

        snprintf(want, sizeof(want), "selinux_%s", hook->head_name);
        len = ksu_symbol_name_of((unsigned long)fn, buf, &mod);
        if (len > 0 && !mod && (!strncmp(buf, want, strlen(want)) ||
                                strstr(buf, hook->head_name)))
            return 0;
        pr_err("lsm_hook: %s: the derived hook word %px is not this hook's implementation (%s) - refusing\n",
                hook->head_name, fn, len > 0 ? buf : "no symbol");
        return -EINVAL;
    }
}

/* No BTF: find the list head and the hook word by the function the kernel itself registered.
 * A word only counts as the hook when it is one of the addresses kallsyms has for the
 * implementation (the ".cfi_jt" stub under LLVM CFI), and an entry is only read or walked when
 * it names its own list head back - so a wrong size or offset costs a return value, not a
 * fault.  Both values are then runtime facts of this device. */
static int ksu_lsm_scan_layout(struct ksu_lsm_hook *hook)
{
    unsigned long heads = find_kernel_symbol_exact("security_hook_heads");
    unsigned long addrs[KSU_LSM_TARGET_ADDRS];
    int n_addrs, miss_run;
    size_t off;

    if (!heads)
        return -ENOENT;
    n_addrs = ksu_lsm_hook_addrs(hook, addrs, (int)ARRAY_SIZE(addrs));
    if (!n_addrs) {
        pr_warn("lsm_hook: %s: kallsyms has no address for its implementation, so no list can be identified\n",
                hook->head_name);
        return -ENOENT;
    }

    /* < 6.12: the hlist_node is the first member of struct security_hook_list, so the entry
     * starts at the node. */
    ksu_lsm_layout.hl_list = 0;

    for (off = 0, miss_run = 0; miss_run < KSU_LSM_EMPTY_RUN_STOP;
         off += sizeof(struct hlist_head)) {
        struct hlist_head *head = (struct hlist_head *)(heads + off);
        void *first = NULL;
        struct security_hook_list *e;
        int seen = 0;

        if (ksu_lsm_read_ptr(&head->first, &first) || !first ||
            !ksu_lsm_kptr_plausible(first) || !ksu_lsm_entry_belongs(head, first)) {
            miss_run++;
            continue;
        }
        miss_run = 0;
        for (e = ksu_lsm_hl_of(first);
             e && seen < KSU_LSM_HEAD_SCAN_ENTRIES; seen++) {
            void **slot;
            void *next;

            if (!ksu_lsm_kptr_plausible(e) || !ksu_lsm_entry_belongs(head, e))
                break;			/* not this list's entry: stop, do not follow */
            slot = ksu_lsm_entry_slot_any(e, addrs, n_addrs);
            if (slot) {
                hook->head_offset = off;
                hook->hook_offset = (size_t)((char *)slot - (char *)e);
                pr_warn("lsm_hook: %s: no BTF - head at %#zx, hook word at %zu found by scan (%d address(es))\n",
                        hook->head_name, off, hook->hook_offset, n_addrs);
                return 0;
            }
            next = ksu_lsm_entry_next(head, e);
            if (!next)
                break;
            e = ksu_lsm_hl_of(next);
        }
    }

    return -EOPNOTSUPP;
}

/* Find the list head for @hook by IDENTITY instead of by the build-time offset: the offset is
 * only this hook's list when the kernel's hook order matches the tree this module was compiled
 * against, and the offset path below cannot tell - a list belonging to ANOTHER hook reports the
 * computed address back, because its entries were linked to it.  Inserting the replacement there
 * means the kernel calls it with another hook's prototype.  What identifies a list is which
 * implementation of `selinux_<member>` its entries hold.  A second matching list is reported
 * through @ambiguous_out: the name then does not identify one list, and guessing is not allowed. */
static int ksu_lsm_hook_head_by_identity(unsigned long heads_addr, struct ksu_lsm_hook *hook,
                                        struct hlist_head **out, struct hlist_head **ambiguous_out)
{
    unsigned long addrs[8];
    char want[64];
    int n_addrs, i;
    unsigned long off;
    int miss_run;
    void *functable;

    *out = NULL;
    *ambiguous_out = NULL;

    snprintf(want, sizeof(want), "selinux_%s", hook->head_name);

    n_addrs = ksu_find_symbol_all(want, addrs, (int)ARRAY_SIZE(addrs));
    if (n_addrs == (int)ARRAY_SIZE(addrs))
        pr_warn("lsm_hook: %s: more than %d addresses are named %s - only the first %d are considered\n",
                hook->head_name, (int)ARRAY_SIZE(addrs), want, n_addrs);

    /* The funtable spelling of the same name as well: under LLVM CFI (< 6.1) a hook table slot
     * holds the ".cfi_jt" stub rather than the function body, so the exact name alone would never
     * match on 5.10/5.15.  kCFI has no such stub, and there the two resolve to one address. */
    functable = ksu_resolve_symbol_for_functable_hook(want);
    if (functable) {
        for (i = 0; i < n_addrs; i++) {
            if ((void *)addrs[i] == functable)
                break;
        }
        if (i == n_addrs && n_addrs < (int)ARRAY_SIZE(addrs))
            addrs[n_addrs++] = (unsigned long)functable;
    }

    if (!n_addrs) {
        pr_warn("lsm_hook: %s: kallsyms has no address named %s, so its list cannot be identified\n",
                hook->head_name, want);
        return -ENOENT;
    }

    /* The scan boundary is NOT sizeof(struct security_hook_heads): that is the number of hook
     * members, which every kernel config can change, and a build-time size walks past the end
     * of the member array into the globals behind it (measured: the word 0x1000000018 was
     * followed as a list entry).  The array is instead walked word by word and stopped by a run
     * of words that are not a list head, which is what the tail of the member array looks like
     * on any kernel.  A word only counts as a head when the entry it points at names it back, so
     * the globals behind the array are skipped, not misinterpreted. */
    for (off = 0, miss_run = 0; miss_run < KSU_LSM_EMPTY_RUN_STOP;
         off += sizeof(struct hlist_head)) {
        struct hlist_head *head = (struct hlist_head *)(heads_addr + off);
        void *first = NULL;
        struct security_hook_list *e;
        int seen = 0;

        if (ksu_lsm_read_ptr(&head->first, &first) || !first ||
            !ksu_lsm_kptr_plausible(first) || !ksu_lsm_entry_belongs(head, first)) {
            miss_run++;
            continue;
        }
        miss_run = 0;

        for (e = ksu_lsm_hl_of(first);
             e && seen < KSU_LSM_HEAD_SCAN_ENTRIES; seen++) {
            void *next = NULL;

            if (!ksu_lsm_kptr_plausible(e) || !ksu_lsm_entry_belongs(head, e))
                break;			/* not this list's entry: stop, do not follow */
            if (ksu_lsm_entry_has_fn(e, addrs, n_addrs)) {
                if (*out) {
                    *ambiguous_out = head;
                    return 0;
                }
                *out = head;
                break;
            }
            next = ksu_lsm_entry_next(head, e);
            if (!next)
                break;
            e = next;
        }
    }

    SUSFS_LOGI("lsm_hook: %s: %d address(es) named %s (functable spelling included) - %s\n",
            hook->head_name, n_addrs, want, *out ? "list identified" : "no list found");

    return *out ? 0 : -ENOENT;
}

/* Locate the list head for hook->head_name: by identity first (above), then - and only then - by
 * offsetof(struct security_hook_heads, member), a __randomize_layout struct (RANDSTRUCT is off in
 * every GKI build this module targets).  The offset path also cross-checks that the first entry at
 * that address points back at it, and an offset that lands on no list is -ENOENT (as in replace);
 * what it cannot see is an offset that lands on ANOTHER hook's list, which is why identity goes
 * first and says so when the two disagree. */
static int ksu_lsm_hook_head_at(unsigned long heads_addr, struct ksu_lsm_hook *hook,
                                struct hlist_head **out)
{
    struct hlist_head *head = NULL;
    struct hlist_head *ambiguous = NULL;
    void *first_ptr = NULL;
    int ret;

    ret = ksu_lsm_hook_head_by_identity(heads_addr, hook, &head, &ambiguous);
    if (ambiguous) {
        pr_err("lsm_hook: %s: the lists at %px and %px both hold a function named selinux_%s - the name does not identify one list on this kernel, so inserting could put the replacement in another hook's list, refusing\n",
                hook->head_name ?: "unknown", head, ambiguous, hook->head_name);
        return -EINVAL;
    }
    if (ret == 0 && head) {
        /* Same rule as the scan: pointers are read nofault, and an entry only counts when it
         * names this head back. */
        if (ksu_lsm_read_ptr(&head->first, &first_ptr) || !first_ptr) {
            pr_err("lsm_hook: %s: the list identified by identity (%px) is empty - refusing\n",
                    hook->head_name ?: "unknown", head);
            return -ENOENT;
        }
        if (!ksu_lsm_kptr_plausible(first_ptr) || !ksu_lsm_entry_belongs(head, first_ptr)) {
            pr_err("lsm_hook: %s: the entry at the identified head %px does not name it back - refusing\n",
                    hook->head_name ?: "unknown", head);
            return -EINVAL;
        }
        if ((unsigned long)head != heads_addr + hook->head_offset) {
            pr_warn("lsm_hook: %s: its list is at offset %#lx of security_hook_heads while offsetof() names %#lx - this kernel's hook order differs from the tree this module was built against\n",
                    hook->head_name ?: "unknown",
                    (unsigned long)((char *)head - (char *)heads_addr),
                    (unsigned long)hook->head_offset);
        }
        SUSFS_LOGI("lsm_hook: %s: list head found by identity at offset %#lx\n",
                hook->head_name ?: "unknown",
                (unsigned long)((char *)head - (char *)heads_addr));
        *out = head;
        return 0;
    }

    {
        size_t btf_off = 0, btf_size = 0;

        if (hook->head_name &&
            !susfs_btf_layout_init() &&
            !susfs_btf_struct_size("security_hook_heads", &btf_size) &&
            !susfs_btf_member_offset("security_hook_heads", hook->head_name,
                                     "hlist_head", &btf_off) &&
            btf_off + sizeof(struct hlist_head) <= btf_size) {
            head = (struct hlist_head *)(heads_addr + btf_off);
            if (ksu_lsm_read_ptr(&head->first, &first_ptr) || !first_ptr ||
                !ksu_lsm_kptr_plausible(first_ptr) ||
                !ksu_lsm_entry_belongs(head, first_ptr)) {
                pr_err("lsm_hook: %s: BTF head (%px, offset %#lx) has no valid first entry: refusing\n",
                        hook->head_name, head, (unsigned long)btf_off);
                return -ENOENT;
            }
            if (btf_off != hook->head_offset) {
                pr_warn("lsm_hook: %s: resolved via vmlinux BTF at offset %#lx (build offsetof() was %#lx)\n",
                        hook->head_name, (unsigned long)btf_off,
                        (unsigned long)hook->head_offset);
            } else {
                SUSFS_LOGI("lsm_hook: %s: list head resolved via vmlinux BTF at offset %#lx\n",
                        hook->head_name, (unsigned long)btf_off);
            }
            *out = head;
            return 0;
        }
    }

    // using compile time offset causes crash
    pr_err("lsm_hook: %s: identity scan and vmlinux BTF lookup both failed: refusing offsetof() fallback\n",
            hook->head_name ?: "unknown");
    return -ENOENT;
}

/* Insert our node at the head of the list; lock held, head already validated. */
static int ksu_lsm_hook_insert_head(struct ksu_lsm_hook *hook, struct hlist_head *head)
{
    struct security_hook_list *node = &hook->list;
    struct hlist_node *first = READ_ONCE(head->first);
    struct security_hook_list *first_entry;
    int ret;

    first_entry = ksu_lsm_hl_of(first);
    if (!first_entry || first_entry->head != head) {
        pr_err("lsm_hook: %s: head %px changed under us, refusing to insert\n",
                hook->head_name ?: "unknown", head);
        return -EAGAIN;
    }

    /* Set the hook word through the offset the slot path uses (the per-hook initialiser
     * need not name the union member); `lsm` is char * on 5.10/5.15, const char * on 6.1. */
    memset(node, 0, sizeof(*node));
    *(void **)((char *)node + hook->hook_offset) = hook->replacement;
    node->head = head;
    node->lsm = "susfs";
    node->list.next = first;
    node->list.pprev = &head->first;

    /* 1. head->first, in __lsm_ro_after_init memory: this write publishes the node. */
    ret = ksu_lsm_hook_patch_slot((void **)&head->first, node);
    if (ret)
        return ret;

    /* 2. the displaced node's back pointer, inside selinux_hooks[] (also RO after init):
     *    a later removal of THAT node must not unlink from a stale pointer into ours. */
    ret = ksu_lsm_hook_patch_slot((void **)&first->pprev, &node->list.next);
    if (ret) {
        /* Roll back the publication - a wrong-way neighbour corrupts the list. */
        if (ksu_lsm_hook_patch_slot((void **)&head->first, first))
            pr_err("lsm_hook: %s: failed to roll back head->first after a failed insert\n",
                    hook->head_name ?: "unknown");
        /* Leave ->next alone for the same reason as in the unlink path below: a walker can still
         * be inside this node, and a NULL there ends its walk early - every LSM after us
         * (SELinux included) goes unasked. */
        node->list.pprev = NULL;
        return ret;
    }

    hook->entry = node;
    SUSFS_LOGI("lsm_hook: inserted %s as the first node of its list (head %px, before %px, replacement %px)\n",
            hook->head_name ?: "unknown", head, first, hook->replacement);
    return 0;
}

/* Unlink our node; the words it writes live in memory only ksu_patch_text() may touch. */
static int ksu_lsm_hook_remove_head(struct ksu_lsm_hook *hook)
{
    struct hlist_node **pprev = hook->list.list.pprev;
    struct hlist_node *next = READ_ONCE(hook->list.list.next);
    int ret;

    if (!pprev || READ_ONCE(*pprev) != &hook->list.list) {
        pr_err("lsm_hook: %s: back pointer %px does not point at our node - refusing to unlink\n",
                hook->head_name ?: "unknown", pprev);
        return -EINVAL;
    }

    ret = ksu_lsm_hook_patch_slot((void **)pprev, next);
    if (ret)
        return ret;

    /* 2. the successor's back pointer: not needed for the walk, but a later removal of
     *    THAT node must not write through a pointer into this module's memory. */
    if (next) {
        ret = ksu_lsm_hook_patch_slot((void **)&next->pprev, pprev);
        if (ret) {
            /* Our node is already out; re-link rather than leave a stale back pointer. */
            if (ksu_lsm_hook_patch_slot((void **)pprev, &hook->list.list))
                pr_err("lsm_hook: %s: failed to re-link our node after a failed unlink\n",
                        hook->head_name ?: "unknown");
            return ret;
        }
    }

    /* The node's own forward pointer is deliberately left alone - hlist removal does not clear
     * it either, and the dispatch loop reads pos->member.next AFTER the callee returns: a walker
     * still inside our node would read NULL, end the walk, and leave every LSM after us
     * (SELinux included) unasked, with call_int_hook() returning our own LSM_RET_DEFAULT.
     * Re-publishing does not need it: ksu_lsm_hook_insert_head() memsets the node first. */
    hook->list.list.pprev = NULL;
    hook->entry = NULL;
    SUSFS_LOGI("lsm_hook: removed %s node from its list\n", hook->head_name ?: "unknown");
    return 0;
}
#else /* >= 6.12 */
/* From 6.12 on an LSM hook is reached through a static call and the entry through
 * lsm_static_call.hl, so there is no security_hook_list list to scan here: the scan above
 * exists for the pre-6.12 shape, and the >= 6.12 layout comes from BTF. */
static int ksu_lsm_scan_layout(struct ksu_lsm_hook *hook)
{
    pr_warn("lsm_hook: %s: no BTF describes its hook list, and this kernel reaches hooks through a static call, so there is no list to scan\n",
            hook->head_name ?: "unknown");
    return -EOPNOTSUPP;
}
#endif /* < 6.12 */

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)

static void (*ksu_static_call_update_fn)(struct static_call_key *key, void *tramp, void *func);

static __nocfi void ksu_lsm_call_scall_update(struct static_call_key *key, void *tramp, void *func)
{
    ksu_static_call_update_fn(key, tramp, func);
}

static unsigned long ksu_lsm_scan_end;


static int ksu_lsm_hook_update_scall(struct lsm_static_call *scall, void *value)
{
    if (ksu_static_call_update_fn) {
        ksu_lsm_call_scall_update(ksu_lsm_scall_key(scall), ksu_lsm_scall_tramp(scall), value);
        smp_wmb();
        return 0;
    }

    __static_call_update(ksu_lsm_scall_key(scall), ksu_lsm_scall_tramp(scall), value);
    smp_wmb();
    return 0;
}


static unsigned long ksu_lsm_scalls_addr;

/* Same implementation as @want?  Allows the ".clone"/".constprop.0" suffix a compiler adds. */
static bool ksu_lsm_name_is(const char *name, const char *want)
{
    size_t n = strlen(want);

    if (strncmp(name, want, n) != 0)
        return false;

    return name[n] == '\0' || name[n] == '.';
}

/* Is @fn one of the addresses kallsyms has for @name?
 *
 * The identity test cannot lean on the name kallsyms reports for an ADDRESS.  A lookup by
 * address names one symbol per address, so when two functions end up at the same address
 * (identical code folded together, or a vendor alias) that name is whichever symbol comes
 * first - and it can be the other one.  Measured on a 6.12.23 vendor kernel: the address
 * SELinux registered for inode_getattr resolves to `selinux_current_getsecid_subj`, which
 * is a symbol at that very address; the slot was right, the reported name was not, and the
 * module refused to load over it.
 *
 * So the question is asked the other way round: does kallsyms have ANY address called
 * @name that equals this pointer?  @n_addrs receives how many addresses the name has at
 * all, so a caller can log "this kernel has no such name" rather than "it is another name".
 * The enumeration is the same one the multi-match fdinfo probe uses. */
static bool ksu_lsm_addr_is_named(void *fn, const char *name, int *n_addrs)
{
    unsigned long addrs[8];
    int n, i;

    n = ksu_find_symbol_all(name, addrs, (int)ARRAY_SIZE(addrs));
    if (n_addrs)
        *n_addrs = n;

    for (i = 0; i < n; i++) {
        if (addrs[i] == (unsigned long)fn)
            return true;
    }

    return false;
}

static int ksu_lsm_fn_is_selinux_hook(void *fn, const char *member, void *expect)
{
    char buf[KSYM_SYMBOL_LEN];
    char want[64];
    char *mod = NULL;
    int len, n_addrs = 0;

    snprintf(want, sizeof(want), "selinux_%s", member);

    len = ksu_symbol_name_of((unsigned long)fn, buf, &mod);

    /* The name of the address, when it is SELinux's own symbol (a module-owned one is
     * somebody else's function and is refused below whatever it is called). */
    if (len > 0 && !mod) {
        if (ksu_lsm_name_is(buf, want))
            return 0;
        if (strstr(buf, member)) {
            pr_warn("lsm_hook: %s: %px is not %s but its name contains it (%s) - accepting\n",
                    member, fn, want, buf);
            return 0;
        }
    }

    /* The address itself, when it is one kallsyms has for the name we want.  This is what
     * covers the folded/aliased case above, and it is still a real identity check: the name
     * has to resolve to this exact pointer. */
    if (!mod && ksu_lsm_addr_is_named(fn, want, &n_addrs)) {
        pr_warn("lsm_hook: %s: %px is %s by address - kallsyms names that address %s; accepting\n",
                member, fn, want, buf[0] ? buf : "(nothing)");
        return 0;
    }

    if (mod) {
        pr_warn("lsm_hook: %s: %px resolves to %s [%s], which is neither %s nor contains \"%s\"\n",
                member, fn, buf, mod, want, member);
        return -EINVAL;
    }

    if (len > 0) {
        pr_warn("lsm_hook: %s: %px resolves to %s, which is neither %s nor contains \"%s\" (%d address(es) are named %s, none of them this one)\n",
                member, fn, buf, want, member, n_addrs, want);
        return -EINVAL;
    }

    if (n_addrs == 0)
        pr_warn("lsm_hook: %s: %px cannot be named, and this kernel has no address named %s at all\n",
                member, fn, want);

    /* Nothing named that address, so the identity of the name could not be checked above -
     * this is the path this function has always had: compare against the address resolved
     * for `selinux_<member>`, and with nothing to compare against, refuse. */
    if (expect)
        return (fn == expect) ? 0 : -EINVAL;

    return -ENOSYS;
}

/* Locating this hook's slot in static_calls_table without trusting offsetof(): that offset is
 * only right when the kernel's hook order and MAX_LSM_COUNT match the tree this module was built
 * against, and an array belonging to ANOTHER hook passes every structural check - its `scalls`
 * points back at itself, and `hl->hook.<member>` is the same word for all 13 hooks because `hook`
 * is a union whose members all sit at offset 0.  So the slot is found by the one thing that does
 * identify it: the address kallsyms has for `selinux_<member>`. */
static unsigned long ksu_lsm_scalls_end(void)
{
    /* The table's extent comes from the device BTF (table size / element size); the old
     * "next symbol is lsm_active_cnt" guess only bounded the walk and still let a
     * mis-sized element step past the array. */
    if (!ksu_lsm_scan_end && ksu_lsm_scalls_addr)
        ksu_lsm_scan_end = ksu_lsm_scalls_addr +
                           ksu_lsm_layout.count * ksu_lsm_elem_size();
    return ksu_lsm_scan_end;
}

/* Is @s an occupied slot whose SELinux entry is worth looking at?  Scan-friendly: anything that
 * does not look like a slot is skipped rather than reported, because the scan walks elements the
 * previous code never touched.  It does NOT identify the hook - that is the caller's address
 * test. */
static void ksu_lsm_slot_selinux(struct lsm_static_call *s, struct ksu_lsm_hook *hook,
                                 struct security_hook_list **hl_out, void **cur_out)
{
    unsigned long end = ksu_lsm_scalls_end();
    struct security_hook_list *hl;
    void *key, *tramp, *scalls, *lsmid, *namep, *hookfn, *cur;
    char namebuf[16];

    *hl_out = NULL;
    *cur_out = NULL;

    if (ksu_lsm_read_ptr((const char *)s + ksu_lsm_layout.key, &key) ||
        ksu_lsm_read_ptr((const char *)s + ksu_lsm_layout.trampoline, &tramp) ||
        ksu_lsm_read_ptr((const char *)s + ksu_lsm_layout.hl, &hl))
        return;
    if (!key || !hl)
        return;			/* empty: no LSM implements this hook in this slot */
    if (!ksu_lsm_kptr_plausible(key) || !ksu_lsm_kptr_plausible(hl) ||
        (tramp && !ksu_lsm_kptr_plausible(tramp)))
        return;

    if (ksu_lsm_read_ptr((const char *)hl + ksu_lsm_layout.hl_scalls, &scalls))
        return;
    if ((unsigned long)scalls < ksu_lsm_scalls_addr || (unsigned long)scalls >= end ||
        ((unsigned long)scalls & (sizeof(void *) - 1)))
        return;			/* not an array inside the table: not a slot we can reason about */

    if (ksu_lsm_read_ptr((const char *)hl + ksu_lsm_layout.hl_lsmid, &lsmid) ||
        !ksu_lsm_kptr_plausible(lsmid) ||
        ksu_lsm_read_ptr((const char *)lsmid + ksu_lsm_layout.lsmid_name, &namep) ||
        !ksu_lsm_kptr_plausible(namep) ||
        copy_from_kernel_nofault(namebuf, namep, 8))
        return;
    namebuf[8] = '\0';
    if (strncmp(namebuf, "selinux", 8) != 0)
        return;			/* capability, safesetid, landlock, bpf-lsm, ... */

    if (ksu_lsm_read_ptr((const char *)key + ksu_lsm_layout.sck_func, &cur) ||
        ksu_lsm_read_ptr((const char *)hl + hook->hook_offset, &hookfn) ||
        !cur || !hookfn || cur != hookfn)
        return;			/* mid-update, or not the shape of a static call */

    *hl_out = hl;
    *cur_out = cur;
}

/* Scan the table for the slot whose SELinux entry registered one of @addrs.
 *
 * A SECOND element holding the same address means the name does not identify one slot on this
 * kernel (two hooks registered the same implementation - folded code, or a vendor alias), and
 * taking over the first match could patch another hook's static call: that hook would then call
 * our function with its own prototype and kCFI would kill the device on its next invocation.  So
 * the second match is reported through @ambiguous_out and the caller refuses instead. */
static void ksu_lsm_scan_slot(struct ksu_lsm_hook *hook, const unsigned long *addrs, int n_addrs,
                              struct lsm_static_call **chosen_out,
                              struct security_hook_list **hl_out, void **orig_out,
                              struct lsm_static_call **ambiguous_out, unsigned long *scanned_out)
{
    unsigned long end = ksu_lsm_scalls_end();
    unsigned long p;
    int i;

    *chosen_out = NULL;
    *hl_out = NULL;
    *orig_out = NULL;
    *ambiguous_out = NULL;
    *scanned_out = 0;

    for (p = ksu_lsm_scalls_addr; p + ksu_lsm_elem_size() <= end;
         p += ksu_lsm_elem_size()) {
        struct security_hook_list *hl;
        bool hit = false;
        void *cur;

        (*scanned_out)++;
        ksu_lsm_slot_selinux((struct lsm_static_call *)p, hook, &hl, &cur);
        if (!hl)
            continue;

        for (i = 0; i < n_addrs; i++) {
            if (cur == (void *)addrs[i]) {
                hit = true;
                break;
            }
        }
        if (!hit)
            continue;

        if (*chosen_out) {
            *ambiguous_out = (struct lsm_static_call *)p;
            return;
        }
        *chosen_out = (struct lsm_static_call *)p;
        *hl_out = hl;
        *orig_out = cur;
    }
}

/* Lock held; success sets ->scall/->entry/->original and the static call to the replacement. */
static int ksu_lsm_hook_insert_scall(struct ksu_lsm_hook *hook)
{
    struct lsm_static_call *chosen = NULL;
    struct security_hook_list *chosen_hl = NULL;
    void *chosen_orig = NULL;
    unsigned long addrs[8];
    unsigned long scanned = 0;
    void *expect = NULL;
    char want[64];
    int i, n_addrs, ret;

    if (!hook->head_name) {
        pr_err("lsm_hook: insert: hook has no head_name, cannot identify its static calls\n");
        return -EINVAL;
    }

    if (!ksu_lsm_scalls_addr) {
        ksu_lsm_scalls_addr = find_kernel_symbol_exact("static_calls_table");
        if (!ksu_lsm_scalls_addr) {
            pr_err("lsm_hook: insert: static_calls_table not resolved\n");
            return -ENOENT;
        }
        SUSFS_LOGI("lsm_hook: static_calls_table at %px (%d slots per hook)\n",
                (void *)ksu_lsm_scalls_addr, (int)ksu_lsm_layout.slots_per_hook);
    }

    snprintf(want, sizeof(want), "selinux_%s", hook->head_name);
    expect = ksu_resolve_symbol_for_functable_hook(want);

    /* Resolve the addresses kallsyms has for `selinux_<member>` (normally one) and let the scan
     * below match against them: what the kernel registered is what identifies the slot. */
    n_addrs = ksu_find_symbol_all(want, addrs, (int)ARRAY_SIZE(addrs));
    if (n_addrs == (int)ARRAY_SIZE(addrs))
        pr_warn("lsm_hook: %s: more than %d addresses are named %s - only the first %d are considered\n",
                hook->head_name, (int)ARRAY_SIZE(addrs), want, n_addrs);
    if (n_addrs == 0 && expect) {
        addrs[0] = (unsigned long)expect;
        n_addrs = 1;
    }

    if (n_addrs) {
        struct lsm_static_call *ambiguous = NULL;

        ksu_lsm_scan_slot(hook, addrs, n_addrs, &chosen, &chosen_hl, &chosen_orig, &ambiguous,
                          &scanned);
        if (ambiguous) {
            pr_err("lsm_hook: insert: %s: elements %lu and %lu both hold a function named %s - the name does not identify one slot here, so taking one over could patch another hook's static call, refusing\n",
                    hook->head_name,
                    (unsigned long)(chosen - (struct lsm_static_call *)ksu_lsm_scalls_addr),
                    (unsigned long)(ambiguous - (struct lsm_static_call *)ksu_lsm_scalls_addr),
                    want);
            return -EINVAL;
        }
        if (chosen) {
            static bool off_mismatch_reported;
            unsigned long idx = (unsigned long)(chosen -
                                  (struct lsm_static_call *)ksu_lsm_scalls_addr);
            unsigned long off = hook->head_offset / ksu_lsm_elem_size();

            /* Expected on a kernel whose MAX_LSM_COUNT or hook order differs from the tree this
             * module was built against - which is the whole reason for the scan - so it is said
             * once rather than once per hook. */
            if (idx != off) {
                if (!off_mismatch_reported)
                    pr_warn("lsm_hook: %s: its slot is element %lu of static_calls_table while offsetof() names %lu - this kernel's MAX_LSM_COUNT or hook order differs from the tree this module was built against (%d slots per hook assumed); the scan handles it, this is informational for every hook\n",
                            hook->head_name, idx, off, (int)ksu_lsm_layout.slots_per_hook);
                else
                    SUSFS_LOGI("lsm_hook: %s: slot at element %lu, offsetof() says %lu\n",
                            hook->head_name, idx, off);
                off_mismatch_reported = true;
            }
            SUSFS_LOGI("lsm_hook: %s: slot found by identity at element %lu (%d address(es) named %s, %lu elements scanned)\n",
                    hook->head_name, idx, n_addrs, want, scanned);
        }
    }

    if (!chosen) {
        pr_err("lsm_hook: insert: %s: no slot for it among the %lu scanned elements of static_calls_table, and the element offsetof() names (%lu) is not it either (%d address(es) named %s) - refusing\n",
                hook->head_name, scanned,
                (unsigned long)(hook->head_offset / ksu_lsm_elem_size()),
                n_addrs, want);
        return -ENOENT;
    }

    for (i = 0; i < ksu_lsm_hook_count; i++) {
        if (ksu_lsm_hook_entries[i].hook->scall == chosen) {
            pr_err("lsm_hook: insert: %s: that static-call slot is already taken over by %s\n",
                    hook->head_name, ksu_lsm_hook_entries[i].hook->head_name ?: "another hook");
            return -EALREADY;
        }
    }

    ret = ksu_lsm_hook_track(hook);
    if (ret) {
        pr_err("lsm_hook: too many hooks to track: %d\n", ret);
        return ret;
    }

    hook->scall = chosen;
    hook->entry = chosen_hl;
    hook->original = chosen_orig;
    smp_wmb();
    ksu_lsm_hook_update_scall(chosen, hook->replacement);

    SUSFS_LOGI("lsm_hook: insert via static call slot (selinux, element %lu, %s static call) %s: %px -> %px\n",
            (unsigned long)(chosen - (struct lsm_static_call *)ksu_lsm_scalls_addr),
            chosen->trampoline ? "trampolined" : "key->func",
            hook->head_name, chosen_orig, hook->replacement);
    return 0;
}
#endif

/*
 * Fill in the layout fields - in this order, and refusing when none of them answers:
 *
 *   1. the device's own BTF, when it describes the members;
 *   2. the kernel's own instructions (susfs_code_hook_layout()), proven against the running
 *      kernel before any offset is used.  No BTF is not an environment fault to be worked
 *      around: android12-5.10 ships without vmlinux BTF, so the layout has to come from
 *      somewhere that describes THIS kernel;
 *   3. a scan of security_hook_heads for the function the kernel registered for the hook.
 *
 * The module was built against one tree's headers, and a kernel it loads into may lay the same
 * structures out differently (MAX_LSM_COUNT follows the kernel's SECURITY_* set).  So there is
 * no compile-time fallback anywhere in here: a guessed offset is exactly what made r7's 6.12
 * build walk past static_calls_table, and a refused install is the safe answer.
 */
static int ksu_lsm_probe_layout(struct ksu_lsm_hook *hook)
{
    size_t off;

    if (!hook || !hook->head_name)
        return -EINVAL;

    /* 1. BTF. */
    if (!susfs_btf_layout_init() &&
        !susfs_btf_member_offset_any(KSU_LSM_HOOK_HEADS_TYPE_NAME,
                                     hook->head_name, &off)) {
        hook->head_offset = off;
        if (!susfs_btf_member_offset_any("security_hook_list", "hook", &off)) {
            hook->hook_offset = off;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
            /* struct security_hook_list has no hlist_node from 6.12 on: the entry is reached
             * through lsm_static_call.hl, so there is no list offset to look up. */
            ksu_lsm_layout.hl_list = 0;
            return 0;
#else
            if (!susfs_btf_member_offset_any("security_hook_list", "list", &off)) {
                ksu_lsm_layout.hl_list = off;
                return 0;
            }
#endif
        }
    }

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
    /* 2. The dispatcher's instructions.  From 6.12 on the hook is reached through a static
     * call, so there is no list pattern in its dispatcher to read there. */
    {
        struct susfs_code_hook_layout code;

        if (!susfs_code_hook_layout(hook->head_name, &code) &&
            !ksu_lsm_layout_verify(hook, code.head_off, code.hook_off)) {
            hook->head_offset = code.head_off;
            hook->hook_offset = code.hook_off;
            ksu_lsm_layout.hl_list = code.list_off;
            SUSFS_LOGI("lsm_hook: %s: layout from its dispatcher - head %#zx, hook %#zx, list %#zx\n",
                    hook->head_name, code.head_off, code.hook_off, code.list_off);
            return 0;
        }
    }
#endif

    /* 3. Last resort: identify the list by the function its entries hold. */
    pr_warn("lsm_hook: %s: %s does not describe its hook list - scanning\n",
            hook->head_name, KSU_LSM_HOOK_HEADS_TYPE_NAME);
    return ksu_lsm_scan_layout(hook);
}

int ksu_lsm_hook(struct ksu_lsm_hook *hook)
{
    int ret = 0;
    struct security_hook_list *entry;
    void *target;
    const char *target_name;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    static unsigned long scalls_addr = 0;
    struct lsm_static_call *scalls = NULL;
    static size_t scalls_count = 0;
    struct security_hook_list *selected_entry = NULL;
    struct lsm_static_call *selected_scall = NULL;
    void **selected_slot = NULL;
    void *selected_origin = NULL;
    size_t i;
#else
    unsigned long heads_addr;
    struct hlist_head *head;
    struct security_hook_list *selected_entry = NULL;
    void **selected_slot = NULL;
    void *selected_origin = NULL;
#endif

    if (!hook || !hook->replacement)
        return -EINVAL;

    ret = ksu_lsm_probe_layout(hook);
    if (ret)
        return ret;

    mutex_lock(&ksu_lsm_hook_lock);

    if (hook->entry) {
        ret = -EALREADY;
        goto out_unlock;
    }

    if (hook->insert) {
        /* Insertion needs no symbol: there is no original to find and no slot to match.
         * Everything it does is validated before the first patched write - in
         * ksu_lsm_hook_head_at() on < 6.12, in ksu_lsm_hook_insert_scall() on >= 6.12,
         * whose scan identifies the SELinux slot of the hook by the address kallsyms
         * has for `selinux_<member>`. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
        ret = ksu_lsm_probe_scall_layout();
        if (ret) {
            pr_err("lsm_hook: %s: no usable static_calls_table layout on this device\n",
                    hook->head_name);
            goto out_unlock;
        }
        ret = ksu_lsm_hook_insert_scall(hook);
        goto out_unlock;
#else
        heads_addr = find_kernel_symbol_exact("security_hook_heads");
        if (!heads_addr) {
            pr_err("lsm_hook: failed to resolve security_hook_heads\n");
            ret = -ENOENT;
            goto out_unlock;
        }

        ret = ksu_lsm_hook_head_at(heads_addr, hook, &head);
        if (ret)
            goto out_unlock;

        ret = ksu_lsm_hook_track(hook);
        if (ret) {
            pr_err("lsm_hook: too many hooks to track: %d\n", ret);
            goto out_unlock;
        }

        ret = ksu_lsm_hook_insert_head(hook, head);
        if (ret) {
            pr_err("lsm_hook: failed to insert %s at the head of its list: %d\n",
                    hook->head_name ?: "unknown", ret);
            ksu_lsm_hook_untrack(hook);
            goto out_unlock;
        }
        goto out_unlock;
#endif
    }

    /* ---- replace path: find the entry whose function slot holds the resolved symbol. ---- */
    target_name = hook->target_name;
    target = hook->original;
    if (!target && target_name)
        target = ksu_resolve_symbol_for_functable_hook(target_name);
    if (!target) {
        /* An LTO copy can have a different address than the kallsyms symbol (the
         * registered selinux_setprocattr is one example).  The replace path knows
         * the head, so fall back to its first entry: original becomes whatever
         * function is installed there, and the wrapper still calls it for the
         * pass-through.  Android runs SELinux as the only provider in these
         * lists, so the first entry is the SELinux one.  target_name may also be
         * NULL on purpose: the consumer wants the first entry, not a symbol. */
        SUSFS_LOGI("lsm_hook: target %s not resolvable; falling back to the first entry of head %s\n",
                target_name ?: "(none)", hook->head_name ?: "unknown");
    } else {
        SUSFS_LOGI("target: 0x%lx %pSb\n", (unsigned long)target, target);
    }

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    if (!scalls_addr) {
        scalls_addr = find_kernel_symbol_exact("static_calls_table");
    }
    if (!scalls_addr) {
        pr_err("lsm_hook: failed to resolve static_calls_table\n");
        ret = -ENOSYS;
        goto out_unlock;
    }

    if (scalls_count == 0) {
        /* Both the table's extent and the element layout come from the device BTF.  The old
         * sizeof(struct lsm_static_calls_table) described only the tree this module was built
         * against, and r7's 6.12 device laid the table out with a different MAX_LSM_COUNT -
         * the scan then read past the array.  No BTF, no install. */
        if (ksu_lsm_probe_scall_layout()) {
            ret = -EOPNOTSUPP;
            goto out_unlock;
        }
        scalls_count = ksu_lsm_layout.count;
        SUSFS_LOGI("scalls_count = %zu (device BTF, element %zu bytes)\n",
                scalls_count, ksu_lsm_elem_size());
    }

    if (scalls_count == 0) {
        pr_err("no scalls_count found!\n");
        ret = -ENOSYS;
        goto out_unlock;
    }

    scalls = (struct lsm_static_call *)scalls_addr;
    for (i = 0; i < scalls_count; i++) {
        struct lsm_static_call *scall = &scalls[i];
        void **slot;
        void *current_origin;

        entry = READ_ONCE(scall->hl);
        if (!entry)
            continue;

        slot = (void **)((char *)entry + hook->hook_offset);
        current_origin = READ_ONCE(*slot);

        int j;
        for (j = 0; j < ksu_lsm_hook_count; j++) {
            if (ksu_lsm_hook_entries[j].hook->replacement == current_origin) {
                current_origin = ksu_lsm_hook_entries[j].hook->original;
                break;
            }
        }

        if (current_origin == hook->replacement) {
            ret = -EALREADY;
            goto out_unlock;
        }

        if (current_origin != target) {
            continue;
        }

        SUSFS_LOGI("found slot %ld orig %pSb\n", i, current_origin);

        if (!hook->offset) {
            selected_entry = entry;
            selected_scall = scall;
            selected_slot = slot;
            selected_origin = current_origin;
        } else {
            size_t hook_idx = (i / ksu_lsm_layout.slots_per_hook + hook->offset) * ksu_lsm_layout.slots_per_hook;
            if (hook_idx >= scalls_count) {
                pr_err("last lsm hook reached\n");
                ret = -EINVAL;
                goto out_unlock;
            }
            scall = &scalls[hook_idx];
            entry = READ_ONCE(scall->hl);
            if (entry) {
                slot = (void **)((char *)entry + hook->hook_offset);
                current_origin = READ_ONCE(*slot);
            } else {
                current_origin = NULL;
            }
            SUSFS_LOGI("found real slot %ld orig %pSb\n", i, current_origin);

            if (current_origin == hook->replacement) {
                ret = -EALREADY;
                goto out_unlock;
            }
            selected_entry = entry;
            selected_scall = scall;
            selected_slot = slot;
            selected_origin = current_origin;
        }
        break;
    }

    if (!selected_scall) {
        pr_err("lsm_hook: target %s not found in head %s\n", target_name, hook->head_name ?: "unknown");
        ret = -ENOENT;
        goto out_unlock;
    }

    ret = ksu_lsm_hook_track(hook);
    if (ret) {
        pr_err("lsm_hook: too many hooks to track: %d\n", ret);
        goto out_unlock;
    }

    if (ksu_lsm_hook_patch_slot(selected_slot, hook->replacement)) {
        pr_err("lsm_hook: failed to patch %s\n", hook->head_name ?: "unknown");
        ret = -EFAULT;
        goto out_untrack;
    }

    hook->entry = selected_entry;
    hook->scall = selected_scall;
    hook->original = selected_origin;
    smp_wmb();

    if (ksu_lsm_hook_update_scall(selected_scall, hook->replacement)) {

        hook->entry = NULL;
        hook->scall = NULL;
        hook->original = NULL;
        if (ksu_lsm_hook_patch_slot(selected_slot, selected_origin)) {
            pr_err("lsm_hook: failed to roll back %s after static call update failure\n", hook->head_name ?: "unknown");
        }
        ret = -EFAULT;
        goto out_untrack;
    }

    if (!selected_origin)
        static_branch_enable(selected_scall->active);

    SUSFS_LOGI("lsm_hook: patched %s hook slot %px from %px to %px\n", hook->head_name ?: "unknown", selected_slot,
            selected_origin, hook->replacement);
#else
    heads_addr = find_kernel_symbol_exact("security_hook_heads");
    if (!heads_addr) {
        pr_err("lsm_hook: failed to resolve security_hook_heads\n");
        ret = -ENOENT;
        goto out_unlock;
    }
    SUSFS_LOGI("heads_addr 0x%lx head_offset 0x%lx hook_offset 0x%lx\n", (unsigned long)heads_addr,
            hook->head_offset, hook->hook_offset);

    if (!target) {
        /* An LTO copy (or a vendor rename) can hide the symbol the slot was asked for.
         * The list is then identified the same way the insert path does it - by the
         * SELinux implementation its entries hold - instead of trusting
         * heads_addr + offsetof(struct security_hook_heads, member).  That trusted
         * offset used to be dereferenced unchecked: on android12-5.10 the word at that
         * address is not a hook list, so hlist_entry() produced a non-kernel pointer and
         * the fault landed inside ksu_lsm_hook (5.10.149 device).  target_name may also
         * be NULL on purpose: the consumer wants the first entry, not a symbol. */
        ret = ksu_lsm_hook_head_at(heads_addr, hook, &head);
        if (ret)
            goto out_unlock;

        entry = ksu_lsm_hl_of(READ_ONCE(head->first));
        if (!entry) {
            pr_err("lsm_hook: %s has no entries to replace\n",
                    hook->head_name ?: "unknown");
            ret = -ENOENT;
            goto out_unlock;
        }
        selected_entry = entry;
        selected_slot = (void **)((char *)entry + hook->hook_offset);
        selected_origin = READ_ONCE(*selected_slot);
        if (selected_origin == hook->replacement) {
            ret = -EALREADY;
            goto out_unlock;
        }
        SUSFS_LOGI("lsm_hook: fallback %s first entry orig %pSb\n",
                hook->head_name ?: "unknown", selected_origin);
        pr_warn("lsm_hook: WARNING: %s slot being taken by %s; displaced function %pSb (continuing install)\n",
                hook->head_name ?: "unknown", "the first entry", selected_origin);
        goto fallback_found;
    }

    /* The list is identified first and only that list is walked.  Locating the target by
     * scanning every member of security_hook_heads needs that struct's member count, which is a
     * per-kernel config value: a build-time sizeof() either stops short or walks past the array
     * into the globals behind it, and on 5.10 one of those words (0x1000000018) was followed as
     * a list entry.  ksu_lsm_hook_head_at() finds the list by the `selinux_<member>` address its
     * entries hold, so this walk only touches a list that was proven to be this hook's. */
    if (hook->offset) {
        /* On the build tree this shifted to a neighbouring member's list; the list is now
         * identified by its contents, so there is no neighbour to shift to. */
        pr_err("lsm_hook: %s: hook->offset is not supported by the identity path - refusing\n",
                hook->head_name ?: "unknown");
        ret = -EINVAL;
        goto out_unlock;
    }
    {
        struct hlist_head *hook_head = NULL;
        void *first = NULL;
        struct security_hook_list *e;
        int seen = 0;

        ret = ksu_lsm_hook_head_at(heads_addr, hook, &hook_head);
        if (ret)
            goto out_unlock;

        if (ksu_lsm_read_ptr(&hook_head->first, &first) || !first ||
            !ksu_lsm_kptr_plausible(first) || !ksu_lsm_entry_belongs(hook_head, first)) {
            pr_err("lsm_hook: %s: the identified list has no valid first entry - refusing\n",
                    hook->head_name ?: "unknown");
            ret = -ENOENT;
            goto out_unlock;
        }

        for (e = ksu_lsm_hl_of(first);
             e && seen < KSU_LSM_HEAD_SCAN_ENTRIES; seen++) {
            void **slot;
            void *current_origin = NULL;
            void *next;
            int j;

            if (!ksu_lsm_kptr_plausible(e) || !ksu_lsm_entry_belongs(hook_head, e))
                break;			/* not this list's entry: stop, do not follow */
            slot = ksu_lsm_entry_slot(e, target);
            if (!slot || ksu_lsm_read_ptr(slot, &current_origin)) {
                next = ksu_lsm_entry_next(hook_head, e);
                if (!next)
                    break;
                e = ksu_lsm_hl_of(next);
                continue;
            }
            for (j = 0; j < ksu_lsm_hook_count; j++) {
                if (ksu_lsm_hook_entries[j].hook->replacement == current_origin) {
                    current_origin = ksu_lsm_hook_entries[j].hook->original;
                    break;
                }
            }
            if (current_origin == hook->replacement) {
                ret = -EALREADY;
                goto out_unlock;
            }
            if (current_origin == target) {
                SUSFS_LOGI("found %s (target %s) in the list identified by identity\n",
                        hook->head_name, hook->target_name);
                selected_entry = e;
                selected_slot = slot;
                selected_origin = current_origin;
                break;
            }
            next = ksu_lsm_entry_next(hook_head, e);
            if (!next)
                break;
            e = ksu_lsm_hl_of(next);
        }
    }

fallback_found:
    if (!selected_entry) {
        pr_err("lsm_hook: target %s not found in head %s\n", target_name, hook->head_name ?: "unknown");
        ret = -ENOENT;
        goto out_unlock;
    }

    ret = ksu_lsm_hook_track(hook);
    if (ret) {
        pr_err("lsm_hook: too many hooks to track: %d\n", ret);
        goto out_unlock;
    }

    if (selected_origin) {
        SUSFS_LOGI("patch func addr\n");
        ret = ksu_lsm_hook_patch_slot(selected_slot, hook->replacement);
    } else {
        SUSFS_LOGI("patch head->first\n");
        ret = ksu_lsm_hook_patch_slot(selected_slot, &hook->list);
    }

    if (ret) {
        pr_err("lsm_hook: failed to patch %s\n", hook->head_name ?: "unknown");
        ret = -EFAULT;
        goto out_untrack;
    }

    hook->entry = selected_entry;
    hook->original = selected_origin;
    SUSFS_LOGI("lsm_hook: patched %s hook slot %px from %px to %px\n", hook->head_name ?: "unknown", selected_slot,
            selected_origin, hook->replacement);
#endif
    goto out_unlock;
out_untrack:
    ksu_lsm_hook_untrack(hook);

out_unlock:
    mutex_unlock(&ksu_lsm_hook_lock);
    return ret;
}

int ksu_lsm_unhook(struct ksu_lsm_hook *hook)
{
    void **slot;

    if (!hook)
        return -EINVAL;
    mutex_lock(&ksu_lsm_hook_lock);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    if (!hook->entry || !hook->scall) {
        mutex_unlock(&ksu_lsm_hook_lock);
        return 0;
    }
    if (hook->insert) {

        if (ksu_lsm_hook_update_scall(hook->scall, hook->original)) {
            pr_err("lsm_hook: failed to restore the static call for %s\n", hook->head_name ?: "unknown");
            mutex_unlock(&ksu_lsm_hook_lock);
            return -EIO;
        }
        SUSFS_LOGI("lsm_hook: insert static call slot (selinux) for %s restored to %px\n",
                hook->head_name ?: "unknown", hook->original);
    } else {
        slot = (void **)((char *)hook->entry + hook->hook_offset);
        if (ksu_lsm_hook_patch_slot(slot, hook->original)) {
            pr_err("lsm_hook: failed to restore %s\n", hook->head_name ?: "unknown");
            mutex_unlock(&ksu_lsm_hook_lock);
            return -EFAULT;
        }
        if (ksu_lsm_hook_update_scall(hook->scall, hook->original)) {
            if (ksu_lsm_hook_patch_slot(slot, hook->replacement))
                pr_err("lsm_hook: failed to reapply %s after static call restore failure\n", hook->head_name ?: "unknown");
            mutex_unlock(&ksu_lsm_hook_lock);
            return -EIO;
        }
        SUSFS_LOGI("lsm_hook: restored %s hook slot %px to %px\n", hook->head_name ?: "unknown", slot, hook->original);
    }
#else
    if (!hook->entry) {
        mutex_unlock(&ksu_lsm_hook_lock);
        return 0;
    }

    if (hook->entry == &hook->list) {
        /* Our own security_hook_list node is in the list: an insert node, or (legacy) a
         * replace-mode hook that found its head empty; both unlink through list.pprev. */
        if (ksu_lsm_hook_remove_head(hook)) {
            mutex_unlock(&ksu_lsm_hook_lock);
            return -EIO;
        }
    } else {
        slot = (void **)((char *)hook->entry + hook->hook_offset);
        SUSFS_LOGI("unhook patch slot\n");
        if (ksu_lsm_hook_patch_slot(slot, hook->original)) {
            pr_err("lsm_hook: failed to restore %s\n", hook->head_name ?: "unknown");
            mutex_unlock(&ksu_lsm_hook_lock);
            return -EFAULT;
        }
        SUSFS_LOGI("lsm_hook: restored %s hook slot %px to %px\n", hook->head_name ?: "unknown", slot, hook->original);
    }
#endif

    ksu_lsm_hook_untrack(hook);
    hook->entry = NULL;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    hook->scall = NULL;
#endif
    mutex_unlock(&ksu_lsm_hook_lock);

    /* Drained after the lock is released: the wait is unbounded (a quiescent state for every
     * task, or the 50 ms fallback) and holding ksu_lsm_hook_lock across it serialises every
     * other hook operation, while the node/slot is already unlinked above and only a task
     * already inside the replacement can still be there. */
    ksu_lsm_hook_drain();
    return 0;
}

/* Wait until nothing can still be inside a replacement function.
 * synchronize_rcu() is not enough: the LSM call sites walk their hook list with a plain
 * hlist_for_each_entry (security/security.c), not through an RCU read-side section, so a task already
 * inside the replacement is invisible to that barrier and would still be there when the module text is
 * unmapped - a use-after-free on the next instruction.  synchronize_rcu_tasks() waits for every task to
 * pass a context switch, which does cover it; it is resolved at runtime and reached through a __nocfi
 * wrapper (kCFI checks the type hash at the call site), with a 50 ms delay if it cannot be resolved. */
static void (*ksu_lsm_sync_rcu_tasks_fn)(void);
static bool ksu_lsm_sync_looked_up;

static __nocfi void ksu_lsm_call_drain(void (*fn)(void))
{
    fn();
}

static void ksu_lsm_hook_drain(void)
{
    if (!ksu_lsm_sync_looked_up) {
        ksu_lsm_sync_rcu_tasks_fn =
            (void *)find_kernel_symbol_exact("synchronize_rcu_tasks");
        if (ksu_lsm_sync_rcu_tasks_fn) {
            /* Cache SUCCESS only - caching a failure keeps the 50 ms fallback forever. */
            ksu_lsm_sync_looked_up = true;
        } else {
            pr_warn("lsm_hook: synchronize_rcu_tasks not found, using a delay\n");
        }
    }

    synchronize_rcu();
    if (ksu_lsm_sync_rcu_tasks_fn)
        ksu_lsm_call_drain(ksu_lsm_sync_rcu_tasks_fn);
    else
        msleep(50);
}

/* The same wait, for the other features that publish a pointer readers reach with no RCU
 * read-side section of their own: spoof_cmdline's saved_boot_config (read by seq_puts() in
 * boot_config_proc_show()) and open_redirect's rule slots (read by kprobe handlers).  It
 * lives here because this file already resolves synchronize_rcu_tasks() and owns the __nocfi
 * wrapper the indirect call needs.  Sleeps; process context only. */
void susfs_wait_for_readers(void)
{
    ksu_lsm_hook_drain();
}

int ksu_register_lsm_hook(struct ksu_lsm_hook *hook)
{
    return ksu_lsm_hook(hook);
}

int ksu_unregister_lsm_hook(struct ksu_lsm_hook *hook)
{
    return ksu_lsm_unhook(hook);
}

/* Whether the table the hook insertion actually walks can be resolved at all: the < 6.12
 * path inserts into security_hook_heads, the >= 6.12 path into static_calls_table.  The init
 * below only reports; refusing the load is the layer table's call, because only the caller
 * can turn a missing symbol into a failed module load. */
bool ksu_lsm_hook_ready(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    return find_kernel_symbol_exact("static_calls_table") != 0;
#else
    return find_kernel_symbol_exact("security_hook_heads") != 0;
#endif
}

/* No __init/__exit annotation on these two on purpose: the layer table (susfs_main.c) holds their
 * addresses and calls the exit from the rollback path of a FAILED load, i.e. from plain .text. */
void ksu_lsm_hook_init(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    /* Load-time self-check carried over from the stride derivation this file used before the
     * >= 6.12 slot arithmetic was switched to the compiled-in KSU_LSM_SLOTS_PER_HOOK
     * (MAX_LSM_COUNT).  lsm_active_cnt is the number of LSMs the kernel ENABLED, not the
     * table stride, so it is not used as an index any more - these checks only report a table
     * whose size does not agree with the count the kernel reports, or a count that cannot be
     * one (symbol missing, or nonsense like 0 or 200), so a wrong assumption about this
     * kernel is visible in dmesg at load instead of only in a failed hook later.
     *
     * A disagreement is NOT fatal: the >= 6.12 insert path finds its slot by name and the
     * replace path reports the element offsetof() names next to the one the scan found, so a
     * stride that differs from this build is handled rather than refused - hence pr_warn. */
    /* Only informational now: the table extent, element size and hook stride all come from
     * the device BTF at first use (ksu_lsm_probe_scall_layout()), so this just reports what
     * the kernel says it enabled. */
    {
        unsigned long addr = find_kernel_symbol_exact("lsm_active_cnt");

        if (addr)
            SUSFS_LOGI("lsm_active_cnt = %d\n", (int)*(u32 *)addr);
        else
            pr_warn("lsm_hook: lsm_active_cnt is not resolvable; layout probing still happens at install\n");
    }
    ksu_static_call_update_fn = (void *)find_kernel_symbol_exact("__static_call_update");
    SUSFS_LOGI("lsm_hook: static-call switch via %s\n",
            ksu_static_call_update_fn ? "the kernel's __static_call_update() symbol" :
            "the compiled-in __static_call_update() (no such symbol on this kernel)");
#endif
    SUSFS_LOGI("lsm_hook: init, tracked hooks=%d\n", READ_ONCE(ksu_lsm_hook_count));
}

void ksu_lsm_hook_exit(void)
{
    struct ksu_lsm_hook *hooks[ARRAY_SIZE(ksu_lsm_hook_entries)];
    int count, live;
    int i;

    for (;;) {
        mutex_lock(&ksu_lsm_hook_lock);
        count = ksu_lsm_hook_count;
        for (i = 0; i < count; i++)
            hooks[i] = ksu_lsm_hook_entries[i].hook;
        mutex_unlock(&ksu_lsm_hook_lock);
        if (!count)
            break;

        live = 0;
        for (i = count - 1; i >= 0; i--)
            if (ksu_lsm_unhook(hooks[i]))
                live++;
        if (!live)
            break;
        pr_warn("lsm_hook: %d hook(s) still tracked, retrying\n", live);
        ssleep(60);
    }
}
