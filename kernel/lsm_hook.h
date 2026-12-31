/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __SUSFS_LSM_HOOK_H
#define __SUSFS_LSM_HOOK_H

#include <linux/kprobes.h>
#include <linux/lsm_hooks.h>
#include <linux/ptrace.h>
#include <linux/stddef.h>
#include <linux/version.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#define KSU_LSM_HOOK_HEADS_TYPE struct lsm_static_calls_table
#else
#define KSU_LSM_HOOK_HEADS_TYPE struct security_hook_heads
#endif

struct ksu_lsm_hook;

/* The per-hook decision for the Samsung kprobe path: it runs the hook's own replacement
 * (through its exact LSM type, so kCFI is satisfied) and answers what the dispatcher should
 * return, 0 meaning "no opinion, run the real chain".  Defined next to the replacement it
 * calls - sus_path.c - because that is the only place the exact type is in scope. */
typedef int (*susfs_lsm_kprobe_fn)(struct ksu_lsm_hook *hook, struct pt_regs *regs);

struct ksu_lsm_hook {
    const char *head_name;
    const char *target_name;
    size_t head_offset;
    size_t hook_offset;
    void *replacement;
    void *original;
    struct security_hook_list *entry;
    /* Samsung (RKP): the hook is installed as a kprobe on the LSM implementation/security
     * dispatcher instead of by rewriting the hook list, so the object carries the probe and
     * its decision function.  See lsm_hook.c.
     */
    struct kprobe kp;
    susfs_lsm_kprobe_fn kprobe_fn;
    /* The symbol the probe is actually placed on.  NULL means the hook's own
     * `security_<member>()` dispatcher; a name means the LSM implementation (or the VFS
     * function that calls it).  CONFIG_LTO_CLANG_FULL inlines the small dispatchers into
     * their callers and leaves the out-of-line copy unreferenced, so a probe on the
     * dispatcher arms and never fires - see lsm_kprobe_install_one() in lsm_hook.c.
     */
    const char *probe_name;
    /* true = INSERT our own hook instead of overwriting the slot of an entry resolved by
     * symbol name (see lsm_hook.c).  Nothing is resolved by name, so target_name stays
     * unused, and what happens depends on the version:
     *
     *   < 6.12  our own struct security_hook_list node goes at the HEAD of the hook's
     *           list, so it runs BEFORE every registered LSM (SELinux included): it can
     *           only ADD a denial and can never suppress another LSM's decision, and
     *           `original` stays NULL - the replacement returns 0 on the pass-through
     *           path and must not call anything.
     *   >= 6.12 the SELinux slot of the hook in static_calls_table is taken over (found
     *           by identity, see ksu_lsm_hook_insert_scall()), so the replacement runs
     *           at SELinux's position: `original` IS set to the function that was
     *           there, and a pass-through has to call it or SELinux's decision for that
     *           hook is dropped for every call. */
    bool insert;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
    struct lsm_static_call *scall;
#else
    struct security_hook_list list;
#endif
    /* the offset from target_name to the real hook target */
    int offset;
};

#define KSU_LSM_HOOK_INIT(member, target_symbol, replacement_fn, off)                                                  \
    {                                                                                                                  \
        .head_name = #member, .target_name = target_symbol, .head_offset = offsetof(KSU_LSM_HOOK_HEADS_TYPE, member),  \
        .hook_offset = offsetof(struct security_hook_list, hook.member), .replacement = (void *)(replacement_fn),      \
        .offset = off,                                                                                                 \
    }

/* Insert-shaped initialiser: no symbol is resolved by name (nothing to find), so there
 * is no target_name and `original` starts as NULL.  head_offset comes from
 * KSU_LSM_HOOK_HEADS_TYPE, i.e. from the member of whichever dispatch table the kernel
 * uses on that version - struct security_hook_heads (< 6.12, where it names the hook's
 * hlist_head and is cross-checked against the kernel's own registration by
 * ksu_lsm_hook_head_at() in lsm_hook.c) and struct lsm_static_calls_table (>= 6.12,
 * where each member is `struct lsm_static_call <member>[MAX_LSM_COUNT]`, so the offset
 * names the first slot of that hook's array and is only the fallback of the identity
 * scan) - which is why one macro serves both dispatch types. */
#define KSU_LSM_HOOK_INSERT(member, replacement_fn)                                          \
    {                                                                                        \
        .head_name = #member, .head_offset = offsetof(KSU_LSM_HOOK_HEADS_TYPE, member),       \
        .hook_offset = offsetof(struct security_hook_list, hook.member),                      \
        .replacement = (void *)(replacement_fn), .insert = true,                              \
    }

/* Same insert shape, reached with a kprobe instead of a rewritten hook list.  The kprobe
 * target is built from head_name ("security_<member>") unless probe_name overrides it.
 * The parameter is `kfn` and not `kprobe_fn`: the preprocessor replaces a parameter wherever
 * its token appears, and the designator `.kprobe_fn` in the body would then have its name
 * substituted by the argument instead of naming the field.
 */
#define KSU_LSM_HOOK_INSERT_KPROBE(member, replacement_fn, kfn)                              \
    {                                                                                        \
        .head_name = #member, .head_offset = offsetof(KSU_LSM_HOOK_HEADS_TYPE, member),       \
        .hook_offset = offsetof(struct security_hook_list, hook.member),                      \
        .replacement = (void *)(replacement_fn), .insert = true,                              \
        .kprobe_fn = (kfn),                                                                   \
    }

/* Same as KSU_LSM_HOOK_INSERT_KPROBE, but the probe sits on `probe` instead of on the
 * dispatcher named by `member`.  The decision function still has to match the LSM hook
 * type, and it reads its arguments from the registers of the *probed* function - the two
 * agree only where the caller passes the same value in the same register, so every site
 * has to be checked by hand.
 */
#define KSU_LSM_HOOK_INSERT_KPROBE_AT(member, probe, replacement_fn, kfn)                    \
    {                                                                                        \
        .head_name = #member, .head_offset = offsetof(KSU_LSM_HOOK_HEADS_TYPE, member),       \
        .hook_offset = offsetof(struct security_hook_list, hook.member),                      \
        .replacement = (void *)(replacement_fn), .insert = true,                              \
        .kprobe_fn = (kfn), .probe_name = (probe),                                            \
    }

/* Whether the hook is installed by whichever carrier this build uses.  The Samsung kprobe
 * path leaves .entry NULL, so callers that used to test .entry alone left their probe behind.
 */
static inline bool ksu_lsm_hook_live(const struct ksu_lsm_hook *hook)
{
    return hook->entry || hook->kp.addr;
}

/* The address this hook is actually installed at, for logs: the probed function on the
 * Samsung kprobe path, the hook-list node (or patched slot) on the other.
 */
static inline const void *susfs_lsm_hook_target(const struct ksu_lsm_hook *hook)
{
    return hook->kp.addr ? (const void *)hook->kp.addr : (const void *)hook->entry;
}

/* Runtime patching of existing LSM hook slots (workaround for out-of-tree modules; the normal
 * path is security_add_hooks()), made coherent by text patching + RCU synchronization. */

int ksu_lsm_hook(struct ksu_lsm_hook *hook);
void ksu_lsm_unhook(struct ksu_lsm_hook *hook);

int ksu_register_lsm_hook(struct ksu_lsm_hook *hook);
void ksu_unregister_lsm_hook(struct ksu_lsm_hook *hook);

void ksu_lsm_hook_init(void);
void ksu_lsm_hook_exit(void);

/* Whether the table hook insertion walks (security_hook_heads below 6.12, static_calls_table
 * from 6.12) is resolvable on this kernel.  The layer table makes lsm_hook fatal: without it no
 * sus_path/LSM layer can be inserted, so the module would load but apply nothing. */
bool ksu_lsm_hook_ready(void);

/* Deliveries the kprobe carrier actually saw, and the one-shot answer to "is it called at
 * all on this kernel": 1 fires, 0 registered but never called, -1 no answer (the check
 * could not run, or this build/kernel uses the hook-list carrier instead).
 */
unsigned int ksu_lsm_hit_count(void);
int ksu_lsm_selfcheck(void);

#endif
