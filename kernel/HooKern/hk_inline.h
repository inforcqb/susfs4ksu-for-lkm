// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#ifndef LKMHOOK_HK_INLINE_H
#define LKMHOOK_HK_INLINE_H

#include <linux/types.h>

#define HK_INLINE_ENTRY_MAX 5

/* bytes the detour overwrites at the entry, the exposure hk_inline_probe reports */
#define HK_INLINE_PATCH_LEN (HK_INLINE_ENTRY_MAX * 4)

/*
 * Save-set bitmaps for the entry stubs.  A stub keeps the caller's SP and LR, so every
 * register the original function reads on its way in (or the decision needs to see) has
 * to be preserved in the stub's own window.  The set is chosen per hook at compile time:
 * the source picks a template below, the preprocessor expands only those stores, and the
 * runtime never tests a bitmap.  x30 is mandatory in every template (the stub's `bl`
 * overwrites LR) and x18 is only listed where the platform register semantics are part
 * of the hook's contract - the kernel builds with -ffixed-x18, so a normal C decision
 * never writes it, and a template without it leaves the caller's value untouched.
 */
#define HK_REG_X0	(1UL << 0)
#define HK_REG_X1	(1UL << 1)
#define HK_REG_X2	(1UL << 2)
#define HK_REG_X3	(1UL << 3)
#define HK_REG_X4	(1UL << 4)
#define HK_REG_X5	(1UL << 5)
#define HK_REG_X6	(1UL << 6)
#define HK_REG_X7	(1UL << 7)
#define HK_REG_X8	(1UL << 8)
#define HK_REG_X9	(1UL << 9)
#define HK_REG_X10	(1UL << 10)
#define HK_REG_X11	(1UL << 11)
#define HK_REG_X12	(1UL << 12)
#define HK_REG_X13	(1UL << 13)
#define HK_REG_X14	(1UL << 14)
#define HK_REG_X15	(1UL << 15)
#define HK_REG_X16	(1UL << 16)
#define HK_REG_X17	(1UL << 17)
#define HK_REG_X18	(1UL << 18)
#define HK_REG_X30	(1UL << 30)

/* templates: named save sets, the only thing a stub chooses */
#define HK_SAVE_FULL		(HK_REG_X0 | HK_REG_X1 | HK_REG_X2 | HK_REG_X3 | \
				 HK_REG_X4 | HK_REG_X5 | HK_REG_X6 | HK_REG_X7 | \
				 HK_REG_X8 | HK_REG_X9 | HK_REG_X10 | HK_REG_X11 | \
				 HK_REG_X12 | HK_REG_X13 | HK_REG_X14 | HK_REG_X15 | \
				 HK_REG_X16 | HK_REG_X17 | HK_REG_X18 | HK_REG_X30)
#define HK_SAVE_C_ONLY		(HK_REG_X0 | HK_REG_X1 | HK_REG_X2 | HK_REG_X3 | \
				 HK_REG_X4 | HK_REG_X5 | HK_REG_X6 | HK_REG_X7 | \
				 HK_REG_X8 | HK_REG_X30)
#define HK_SAVE_C_AS_SHADOW	(HK_SAVE_C_ONLY | HK_REG_X18)
#define HK_SAVE_MIN		(HK_REG_X0 | HK_REG_X30)
#define HK_SAVE_MIN_AS_SHADOW	(HK_REG_X0 | HK_REG_X18 | HK_REG_X30)
#define HK_SAVE_MIN2		(HK_REG_X0 | HK_REG_X1 | HK_REG_X30)
#define HK_SAVE_MIN2_AS_SHADOW	(HK_REG_X0 | HK_REG_X1 | HK_REG_X18 | HK_REG_X30)
#define HK_SAVE_MIN3		(HK_REG_X0 | HK_REG_X1 | HK_REG_X2 | HK_REG_X30)
#define HK_SAVE_MIN3_AS_SHADOW	(HK_REG_X0 | HK_REG_X1 | HK_REG_X2 | HK_REG_X18 | HK_REG_X30)
#define HK_SAVE_MIN4		(HK_REG_X0 | HK_REG_X1 | HK_REG_X2 | HK_REG_X3 | HK_REG_X30)
#define HK_SAVE_MIN4_AS_SHADOW	(HK_REG_X0 | HK_REG_X1 | HK_REG_X2 | HK_REG_X3 | \
				 HK_REG_X18 | HK_REG_X30)
#define HK_SAVE_MIN6		(HK_REG_X0 | HK_REG_X1 | HK_REG_X2 | HK_REG_X3 | \
				 HK_REG_X4 | HK_REG_X5 | HK_REG_X30)
#define HK_SAVE_MIN6_AS_SHADOW	(HK_SAVE_MIN6 | HK_REG_X18)


/* pages whose BTI guarded attribute is cleared for a BR X17 continuation */
#define HK_INLINE_GUARD_MAX 8

struct hk_inline_guard {
	unsigned long page;
	unsigned long *ptep;	/* the entry itself, the value alone is not writable */
	unsigned long pte;	/* what the entry held before the bit was cleared */
	bool had_gp;
	bool active;
};

struct hk_inline {
	const char *name;
	unsigned long addr;
	unsigned long orig;
	void *mem;
	size_t mem_size;
	u32 window;
	bool disabled;
	bool pending;
	bool use_br_x17;
	struct hk_inline_guard guard[HK_INLINE_GUARD_MAX];
	u32 guard_count;
	u8 saved[HK_INLINE_ENTRY_MAX * 4];
};

/*
 * installs are serialized by a mutex held across trampoline allocation, relocation
 * and the text writes, so two hooks cannot interleave and a restore cannot run inside
 * an install. the write itself is still not atomic: the detour is several instructions
 * long, its length is reported by the p3 count line at install time, so a core that
 * executes the target while the write happens can run a half written instruction stream
 * the lock takes the second writer out, not the reader
 *
 * a target that is executing during installation, a device_add style hot path, is
 * therefore still not safe to hook. use the kprobe entries there. the entry window is
 * written with one call, so a multi instruction detour is written from a stop_machine
 * callback and only a single word goes through the direct path
 *
 * the detour covers HK_INLINE_PATCH_LEN bytes from the entry, so a target whose symbol is
 * shorter than that shares its window with the next function. the library records the
 * window of every live hook and refuses an install that overlaps one, -EBUSY names both
 * symbols, hk_inline_probe reports the length it would write and the same collision
 */
/*
 * one entry point for all three forms:
 *
 *   @offset (may be NULL) installs the detour at symbol+offset instead of at the entry.
 *     A kprobe owns the first instruction of its target and returns to entry+4 after its
 *     single step, so a hook that has to share that entry starts there; the byte the kprobe
 *     owns is never written.
 *   @stub (may be NULL) selects the entry-stub form: the detour jumps to that assembly stub
 *     with the target's SP/LR untouched (PAC-safe), and *tramp_out receives the trampoline
 *     address the stub must jump to on its allow path.
 *   @wrapper_sym (used when @stub is NULL) names the C wrapper; the entry must not sign its
 *     return address (hk_inline_hook refuses such an entry, see the PAC note above).
 *
 * Exactly one of @wrapper_sym/@stub is used; passing both is -EINVAL, as is an offset that
 * is not 4-aligned inside the patch window.
 *
 * the detour covers HK_INLINE_PATCH_LEN bytes from the entry, so a target whose symbol is
 * shorter than that shares its window with the next function. the library records the
 * window of every live hook and refuses an install that overlaps one, -EBUSY names both
 * symbols, hk_inline_probe reports the length it would write and the same collision
 */
/*
 * the same install with the entry address given directly: for targets this module owns
 * (self-test functions, internal callbacks) that have no kallsyms name to resolve.
 */
int hk_inline_hook_addr(struct hk_inline *h, const char *name,
			unsigned long addr,
			const char *wrapper_sym,
			const unsigned int *offset,
			const unsigned long *stub,
			unsigned long *tramp_out);

int hk_inline_hook(struct hk_inline *h, const char *sym,
		   const char *wrapper_sym,
		   const unsigned int *offset,
		   const unsigned long *stub,
		   unsigned long *tramp_out);
/* restore the entry, -EIO when the write fails and the hook stays live. the
 * window is released with the restore, a later install may take it */
int hk_inline_disable(struct hk_inline *h);
void hk_inline_free(struct hk_inline *h);

/*
 * reconcile the relocator's length table with the emitters that write the
 * trampoline. the library never runs it by itself: an emitter and the table are
 * written next to each other, and a build that wants them proven calls this. it
 * allocates nothing and does not sleep, 0 when every class agrees, -EIO when one
 * does not, and the notice names the class
 */
int hk_relo_check(void);
/*
 * the three stage unload: disable the entry, wait one RCU tasks grace period so
 * a core that already fetched the detour is out of the trampoline, then free it.
 * a hook whose entry could not be restored stays live and pending, and
 * hk_inline_exit retries it
 */
void hk_inline_unhook(struct hk_inline *h);

/*
 * what a consumer compiles in is its own build decision. setting the flag leaves
 * this module out of the link, and the calls the core makes into it become
 * nothing, while the entry points of the module itself stay declared: calling one
 * of those without its object is a link error, never a silent no op
 */
#ifdef HK_NO_INLINE
static inline void hk_inline_exit(void) { }
static inline unsigned int hk_inline_pending(void) { return 0; }
#else
void hk_inline_exit(void);
unsigned int hk_inline_pending(void);
#endif


/*
 * what the entry of a probe target looks like from the outside. everything
 * except plain means the window should not be patched as it stands
 */
enum hk_inline_state {
	HK_INLINE_UNRESOLVED = 0,	/* the symbol did not resolve */
	HK_INLINE_UNREADABLE,		/* the entry window could not be read */
	HK_INLINE_UNSUPPORTED,		/* the relocator refuses the window */
	HK_INLINE_HOOKED,		/* a branch stub sits in the window */
	HK_INLINE_PATCHSITE,		/* an ftrace patch site, the entry is live */
	HK_INLINE_BRANCHED,		/* a direct b in the entry, see target */
	HK_INLINE_PLAIN,		/* no known stub, relocator accepts */
	HK_INLINE_COLLISION,		/* a live hook owns part of the window */
};

struct hk_inline_probe {
	unsigned long addr;	/* resolver result, 0 when unresolved */
	unsigned long target;	/* entry a hook would patch, branch chain followed */
	u32 patch_len;		/* bytes the detour overwrites there, HK_INLINE_PATCH_LEN */
	enum hk_inline_state state;
	const char *reason;	/* static string, the caller never owns it */
	unsigned long collide_addr;	/* start of the window in the way, 0 when free */
};

/*
 * read only half of hk_inline_hook: resolve the symbol, follow the same branch
 * chain, read the entry window through the nofault helper and run the relocator
 * over a copy of it. nothing is written, nothing is allocated and it does not
 * sleep, so a live hot path can be judged before it is patched.
 *
 * the prologue answer is signature based. a known stub comes back hooked, an
 * ftrace patch site comes back patchsite, a direct b comes back branched, and
 * target is the entry a hook would write to: the end of the branch chain when
 * the entry is a thunk the library follows, the entry itself otherwise. an adrp
 * add br stub and a patch that leaves the first instructions alone are not
 * recognised, so plain means no known stub was found, it is not proof of an
 * untouched prologue.
 *
 * collision means another live hook owns part of the window, the install would
 * return -EBUSY, and collide_addr is the start of that window. the probe reads
 * the installed window table, a hook installed after the probe is not in it
 *
 * 0 when the report was filled, -EINVAL on a NULL argument.
 */
int hk_inline_probe(const char *sym, struct hk_inline_probe *out);
#endif
