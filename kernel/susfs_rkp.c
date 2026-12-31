// SPDX-License-Identifier: GPL-2.0-only
/*
 * Samsung RKP-aware function replacement.
 *
 * At EL2, text and rodata are taken away, so ksu_patch_text()'s fixmap write to a table entry is
 * refused.  This writes the *function* instead - one B at its entry - which the kernel's own
 * text-patching path (aarch64_insn_patch_text(), the one kprobes use) does allow.  A stub keeps
 * the original callable; it lives in an unowned page, so callers reach it with a plain call and
 * are marked __nocfi.
 *
 * Deliberately a copy of KernelSU's samsung_rkp.c rather than a shared symbol: its API has no
 * chain mode, and a second request would silently replace the first.  Here the second one is
 * refused with -EINVAL (a branch at fn+0 is PC-relative).
 */

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/moduleloader.h>
#include <linux/set_memory.h>
#include <linux/sizes.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/vmalloc.h>

#include "symbol_resolver.h"
#include "susfs_rkp.h"
#include "susfs_arm64.h"
#include "susfs_log.h"

/*
 * Is this kernel built with BTI?  It decides whether a kretprobe may sit at +0 of a function
 * that signs the link register, and it is a property of the *build*, not the CPU - so neither
 * /proc/cpuinfo nor the CPU feature bits answer it.
 *
 * -mbranch-protection=bti puts a `bti j` at every compiler jump-table target.  Measured over the
 * whole .text of the three retail images: S9180 60,084, S9280 0, S9380 34 (all KVM hyp vectors).
 * A BTI build averages 2.6 hits per KiB, so 500 arrive within 200 KiB while a non-BTI build
 * cannot reach 500 anywhere; the window is 8 MiB so that the 34 hand-written ones (540 KiB in)
 * cannot.  Unknown bounds answer "yes": refusing a probe costs a feature, arming one on a BTI
 * kernel costs the machine.
 *
 * A .c file, not a static inline, because the scan needs a 4 KiB buffer and the callers already
 * run against -Wframe-larger-than=2048.
 */
#define SUSFS_BTI_SCAN_BYTES	(8UL << 20)
#define SUSFS_BTI_SCAN_HITS	500

bool susfs_arm64_kernel_has_bti(void)
{
	static int cached = -1;
	unsigned long st, et, off, end;
	u32 buf[128];
	unsigned int seen = 0;

	if (cached >= 0)
		return cached != 0;

	st = find_kernel_symbol_exact("_stext");
	if (!st)
		st = find_kernel_symbol_exact("_text");
	if (!st) {
		cached = 1;	/* unknown text bounds keep the conservative answer */
		return true;
	}
	et = find_kernel_symbol_exact("_etext");

	end = st + SUSFS_BTI_SCAN_BYTES;
	if (et && et > st && et < end)
		end = et;
	for (off = st; off + sizeof(buf) <= end; off += sizeof(buf)) {
		unsigned int i;

		if (copy_from_kernel_nofault(buf, (void *)off, sizeof(buf)))
			break;
		for (i = 0; i < ARRAY_SIZE(buf); i++) {
			if (buf[i] != SUSFS_ARM64_BTI_J && buf[i] != SUSFS_ARM64_BTI_JC)
				continue;
			if (++seen < SUSFS_BTI_SCAN_HITS)
				continue;
			SUSFS_LOGI("rkp: %u bti j in the first %lu KiB of text - this kernel is built with BTI\n",
				   seen, (off + sizeof(buf) - st) >> 10);
			cached = 1;
			return true;
		}
	}
	cached = 0;
	SUSFS_LOGI("rkp: no bti j in %lu KiB of text - this kernel is not built with BTI\n",
		   (off - st) >> 10);
	return false;
}

#ifdef __aarch64__

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
#include <linux/execmem.h>
#define susfs_rkp_alloc(sz) execmem_alloc(EXECMEM_MODULE_TEXT, (sz))
#define susfs_rkp_free(p) execmem_free(p)
#else
#define susfs_rkp_alloc(sz) module_alloc(sz)
#define susfs_rkp_free(p) vfree(p)
#endif

/* One entry per branch site, not per hook - a hook with a native and a 32-bit entry installs two
 * (30 today, 35 once the five kretprobes move here).  An overflow is a pr_warn and nothing else,
 * so the table stays well ahead of the sites.  The stub page is the second ceiling.
 */
#define SUSFS_RKP_MAX_SITES 64

/* One stub, entry at +4: [0] kCFI hash copied from fn-4, [4] the landing pad from fn+0 or BTI C,
 * [8] the displaced instruction, [12] B back past it.
 */
#define SUSFS_RKP_STUB_SIZE 16
#define SUSFS_RKP_STUBS_PER_PAGE (PAGE_SIZE / SUSFS_RKP_STUB_SIZE)

#define SUSFS_RKP_INSN_B_OPC 0x14000000u

typedef int (*susfs_rkp_insn_patch_t)(void *addrs[], u32 insns[], int cnt);

struct rkp_site {
	void *fn;
	u32 insn_at_patch; /* what the branch displaced, put back on restore */
	u32 insn_at_fn0;   /* the PAC instruction at fn+0 that was replaced, or 0 */
	unsigned int stub_idx;
	unsigned int preamble_skip;
};

static susfs_rkp_insn_patch_t rkp_insn_patch;
/* kernel_text_address(), optional: keeps an 8-byte slot write from being treated as a function
 * when the slot holds data.  Missing only costs the check, never the route.
 */
static int (*rkp_kernel_text)(unsigned long addr);

/* The kernel's own prototype is int(unsigned long); a shim that exports the symbol may
 * have declared it bool, and CFI rejects the call when the two disagree even though both
 * answers mean the same thing.  The call is type-check free for that reason: nothing here
 * depends on CFI, the argument is an address and the answer is yes or no.
 */
static __nocfi noinline bool susfs_rkp_is_kernel_text(unsigned long addr)
{
	return rkp_kernel_text(addr) != 0;
}

/* The single indirect call through the resolved kernel patcher.  Kept out of line and __nocfi so
 * LTO cannot re-instrument it inside a caller without the attribute.
 */
static __nocfi noinline int susfs_rkp_patch_text(void *addrs[], u32 insns[], int cnt)
{
	if (!rkp_insn_patch)
		return -EOPNOTSUPP;
	return rkp_insn_patch(addrs, insns, cnt);
}

static struct rkp_site rkp_sites[SUSFS_RKP_MAX_SITES];
static unsigned int rkp_site_count;
static DEFINE_MUTEX(rkp_site_lock);
static void *rkp_stub_page;
static unsigned int rkp_stub_next;
static bool rkp_armed;		/* the patcher resolved: the branch route is usable */
static bool rkp_present;	/* this kernel actually has RKP */

bool susfs_rkp_active(void)
{
	return READ_ONCE(rkp_present);
}

/* A B instruction, or 0 when @to is out of the +/-128 MB a B can reach. */
static u32 susfs_rkp_encode_b(void *from, void *to)
{
	s64 delta = (s64)(unsigned long)to - (s64)(unsigned long)from;
	s64 imm26 = delta >> 2;

	if (delta & 0x3)
		return 0;
	if (imm26 < -(1LL << 25) || imm26 > (1LL << 25) - 1)
		return 0;

	return SUSFS_RKP_INSN_B_OPC | ((u32)imm26 & 0x3FFFFFFu);
}

/* Address-dependent instructions cannot move into a stub: they would compute against it. */
static bool susfs_rkp_is_pc_relative(u32 insn)
{
	return ((insn & 0x1F000000u) == 0x10000000u) || /* ADR / ADRP        */
	       ((insn & 0x3B000000u) == 0x18000000u) || /* LDR literal       */
	       ((insn & 0x7C000000u) == 0x14000000u) || /* B / BL            */
	       ((insn & 0xFE000000u) == 0x54000000u) || /* B.cond / BC.cond  */
	       ((insn & 0x7E000000u) == 0x34000000u) || /* CBZ / CBNZ        */
	       ((insn & 0x7E000000u) == 0x36000000u);	/* TBZ / TBNZ        */
}

static struct rkp_site *susfs_rkp_find_site(void *fn)
{
	unsigned int i;

	for (i = 0; i < rkp_site_count; i++) {
		if (rkp_sites[i].fn == fn)
			return &rkp_sites[i];
	}

	return NULL;
}

/*
 * Both words go back in one patch, the way they went in.  Restoring them separately leaves a
 * window where fn+0 is the original while the branch is still there, and a caller arriving then
 * runs the function without its PAC sign.
 */
int susfs_kernel_insn_patch(void *dst, const void *src, size_t len)
{
	void *addrs[4];
	u32 insns[4];
	unsigned int count, i;

	if (!rkp_insn_patch)
		return -EOPNOTSUPP;
	if (!dst || !src || !len || (len & (sizeof(u32) - 1)) || len > sizeof(insns))
		return -EINVAL;

	count = len / sizeof(u32);
	for (i = 0; i < count; i++) {
		addrs[i] = (u8 *)dst + i * sizeof(u32);
		memcpy(&insns[i], (const u8 *)src + i * sizeof(u32), sizeof(u32));
	}

	return susfs_rkp_patch_text(addrs, insns, count);
}

static int susfs_rkp_restore_site(struct rkp_site *site)
{
	void *patch_addr = (u8 *)site->fn + site->preamble_skip * 4;
	int ret;

	if (site->insn_at_fn0) {
		void *addrs[2] = {patch_addr, site->fn};
		u32 insns[2] = {site->insn_at_patch, site->insn_at_fn0};

		ret = susfs_rkp_patch_text(addrs, insns, 2);
	} else {
		u32 insn = site->insn_at_patch;

		ret = susfs_rkp_patch_text(&patch_addr, &insn, 1);
	}

	if (ret)
		pr_err("rkp: restore at %pS failed: %d\n", site->fn, ret);

	return ret;
}

/*
 * The page is RX, so the words go in through the patcher (which also does the cache work a bare
 * store would need), all four at once so a stub is never reachable half-written.
 */
static int susfs_rkp_fill_stub(void *stub, void *fn, void *resume, u32 displaced, u32 landing)
{
	void *addrs[4];
	u32 insns[4];
	u32 b_resume = susfs_rkp_encode_b((u8 *)stub + 12, resume);
	unsigned int i;

	if (!b_resume) {
		pr_err("rkp: stub for %pS cannot reach %pS\n", fn, resume);
		return -ERANGE;
	}

	/* The kCFI hash at fn-4 may be unmapped; a fault here, with the site lock held and a stub
	 * half-built, is not survivable.
	 */
	if (copy_from_kernel_nofault(&insns[0], (u8 *)fn - sizeof(u32), sizeof(insns[0]))) {
		pr_err("rkp: cannot read the kCFI word at %pS-4\n", fn);
		return -EFAULT;
	}
	insns[1] = landing;
	insns[2] = displaced;
	insns[3] = b_resume;

	for (i = 0; i < ARRAY_SIZE(insns); i++)
		addrs[i] = (u8 *)stub + i * sizeof(u32);

	return susfs_rkp_patch_text(addrs, insns, ARRAY_SIZE(insns));
}

static int susfs_rkp_ensure_stub_page(void)
{
	int ret;

	if (rkp_stub_page)
		return 0;

	rkp_stub_page = susfs_rkp_alloc(PAGE_SIZE);
	if (!rkp_stub_page)
		return -ENOMEM;

	/* A page that is still writable must not be handed out as code. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	ret = set_memory_rox((unsigned long)rkp_stub_page, 1);
#else
	ret = set_memory_ro((unsigned long)rkp_stub_page, 1);
	if (!ret)
		ret = set_memory_x((unsigned long)rkp_stub_page, 1);
#endif
	if (ret) {
		susfs_rkp_free(rkp_stub_page);
		rkp_stub_page = NULL;
	}

	return ret;
}

/* The callable entry: +4 into the stub.  One definition so restore and get_stub() agree. */
static void *rkp_site_stub(const struct rkp_site *site)
{
	if (!site || !rkp_stub_page || site->stub_idx >= SUSFS_RKP_STUBS_PER_PAGE)
		return NULL;

	return (u8 *)rkp_stub_page + site->stub_idx * SUSFS_RKP_STUB_SIZE + 4;
}

/* Replace the function @dst points at with @src's.  Both are pointers to function pointers -
 * ksu_patch_text()'s shape - which is what lets patch_memory.c forward an 8-byte slot write
 * without knowing who is calling.
 */
int susfs_rkp_branch_patch_callthru(void *dst, void *src, void **callthru)
{
	void *fn;
	void *new_fn;
	struct rkp_site *site;
	void *patch_addr;
	void *resume;
	void *stub;
	u32 fn0_insn;
	u32 displaced;
	u32 landing;
	u32 branch;
	unsigned int preamble_skip;
	bool restoring;
	int ret;

	/* rkp_armed, not susfs_rkp_active(): the route only needs a text patcher, which every
	 * kernel has.  RKP is why the route exists, not what makes it work.
	 */
	if (!READ_ONCE(rkp_armed) || !dst || !src)
		return -EOPNOTSUPP;

	fn = *(void **)dst;
	new_fn = *(void **)src;
	if (!fn || !new_fn)
		return -EINVAL;

	/* ksu_patch_text() forwards any 8-byte write here, so the slot's target is only known
	 * at run time.  A data address would be read as a function pointer and then patched as
	 * if its first word were an instruction.  kernel_text_address() is the kernel's own
	 * predicate for this and is resolved optionally (see susfs_rkp_init()).
	 */
	if (rkp_kernel_text && !susfs_rkp_is_kernel_text((unsigned long)fn)) {
		pr_err("rkp: %pS is not kernel text, not installing\n", fn);
		return -EINVAL;
	}

	/* The branch lands on new_fn.  Every caller passes a wrapper of ours or the original it
	 * saved, so this cannot fire today; it is the one place where a data pointer handed in as
	 * a replacement would become an instruction in a page that is not code.
	 */
	if (rkp_kernel_text && !susfs_rkp_is_kernel_text((unsigned long)new_fn)) {
		pr_err("rkp: %pS is not kernel text, refusing to branch to it\n", new_fn);
		return -EINVAL;
	}

	mutex_lock(&rkp_site_lock);

	/* susfs_rkp_exit() frees the stub page and then clears the flag, both under this lock,
	 * so a caller that passed the unlocked check above has to look again: it would
	 * otherwise publish a stub pointer into a page that is already gone.
	 */
	if (!READ_ONCE(rkp_armed)) {
		mutex_unlock(&rkp_site_lock);
		return -EOPNOTSUPP;
	}

	site = susfs_rkp_find_site(fn);
	if (site) {
		/* Handing back the stub this site published is a restore, not a retarget: a caller
		 * that restores through ksu_patch_text() passes whatever it saved, and on this
		 * route what it saved is the stub.  Read before the site slot is overwritten.
		 */
		restoring = new_fn == fn || new_fn == rkp_site_stub(site);

		ret = susfs_rkp_restore_site(site);
		if (ret) {
			mutex_unlock(&rkp_site_lock);
			return ret;
		}

		*site = rkp_sites[--rkp_site_count];
		SUSFS_LOGI("rkp: branch site at %pS removed\n", fn);
		if (restoring) {
			mutex_unlock(&rkp_site_lock);
			return 0;
		}
	}

	if (fn == new_fn) {
		mutex_unlock(&rkp_site_lock);
		return 0;
	}

	if (rkp_site_count >= SUSFS_RKP_MAX_SITES) {
		mutex_unlock(&rkp_site_lock);
		pr_err("rkp: branch site table is full\n");
		return -ENOMEM;
	}

	ret = susfs_rkp_ensure_stub_page();
	if (ret) {
		mutex_unlock(&rkp_site_lock);
		pr_err("rkp: no executable page for stubs: %d\n", ret);
		return ret;
	}

	if (rkp_stub_next >= SUSFS_RKP_STUBS_PER_PAGE) {
		mutex_unlock(&rkp_site_lock);
		pr_err("rkp: stub page is full\n");
		return -ENOMEM;
	}

	/* Shortcut: stub slots are never handed back, so a site toggled 64 times (one selinux_hide
	 * toggle is four sites) runs the page out and the install fails with -ENOMEM.  Reclaiming
	 * a slot needs a grace period for callers still inside the old stub.
	 */
	fn0_insn = *(u32 *)fn;
	displaced = fn0_insn;

	/* Step over the BTI/PAC preamble (at most two words) so the branch does not clobber the
	 * landing pad: an indirect call arrives with BLR and a fn+0 that no longer takes it raises
	 * a BTI violation instead of running.
	 */
	preamble_skip = 0;
	while (preamble_skip < 2 && susfs_arm64_insn_is_pad(displaced)) {
		/* Only fn+0 may be stepped over.  A PAC beyond it ("bti c" then "paciasp", what
		 * -mbranch-protection=standard emits) signs LR in place, so a branch after it reaches the
		 * replacement with LR signed and the replacement's own paciasp makes the epilogue's autiasp
		 * restore a poisoned LR.  Stopping here also keeps the stub re-executing it, so a call
		 * through the stub is signed exactly once.
		 */
		if (preamble_skip > 0 && susfs_arm64_is_pac(displaced))
			break;
		preamble_skip++;
		displaced = *(u32 *)((u8 *)fn + preamble_skip * 4);
	}

	/* With nothing to step over, fn+0 is the word an indirect call lands on and a BLR onto a
	 * branch raises a BTI violation - so an entry without a landing pad cannot host a site.
	 */
	if (preamble_skip == 0) {
		mutex_unlock(&rkp_site_lock);
		/* Print the words, not the conclusion: a device showed this on __arm64_sys_reboot while
		 * every other entry in that table carried a pad, and a word that is itself a breakpoint
		 * (another module got there first) reads the same here.
		 */
		pr_err("rkp: %pS: no landing pad at the entry (0x%08x 0x%08x), not installing\n",
		       fn, fn0_insn, *(u32 *)((u8 *)fn + 4));
		return -EINVAL;
	}

	patch_addr = (u8 *)fn + preamble_skip * 4;
	resume = (u8 *)fn + (preamble_skip + 1) * 4;

	if (susfs_rkp_is_pc_relative(displaced)) {
		mutex_unlock(&rkp_site_lock);
		pr_err("rkp: %pS: instruction at +%u is PC-relative, not installing\n", fn, preamble_skip * 4);
		return -EINVAL;
	}

	/* PACIASP/PACIBSP at fn+0 signs LR in place; left there it signs before the branch and a
	 * replacement that signs again makes its epilogue's AUTXSP fail (fatal FPAC).  BTI C keeps
	 * the pad without signing.
	 */
	landing = SUSFS_ARM64_BTI_C;
	if (preamble_skip > 0 && susfs_arm64_is_pac(fn0_insn))
		landing = fn0_insn;

	branch = susfs_rkp_encode_b(patch_addr, new_fn);
	if (!branch) {
		mutex_unlock(&rkp_site_lock);
		pr_err("rkp: %pS -> %pS is out of branch range\n", fn, new_fn);
		return -ERANGE;
	}

	stub = (u8 *)rkp_stub_page + rkp_stub_next * SUSFS_RKP_STUB_SIZE;
	ret = susfs_rkp_fill_stub(stub, fn, resume, displaced, landing);
	if (ret) {
		mutex_unlock(&rkp_site_lock);
		return ret;
	}

	/*
	 * Publish the callable entry BEFORE the branch goes live.  A caller arriving in between must
	 * reach the stub (the original) and not the entry about to become the branch; the other order
	 * is not a window but permanent infinite recursion on whatever path the caller saved its
	 * original from - the one failure this parameter exists to prevent.
	 *
	 * The stub is a valid entry in both states, so a caller that keeps it never has to learn that
	 * the write below failed.
	 */
	if (callthru)
		WRITE_ONCE(*callthru, (void *)((u8 *)stub + 4));

	/* fn+0 and the branch go in together: a CPU that saw one without the other would either
	 * lose the landing pad or branch from a signed frame.
	 */
	if (landing == fn0_insn && fn0_insn) {
		void *addrs[2] = {fn, patch_addr};
		u32 insns[2] = {SUSFS_ARM64_BTI_C, branch};

		ret = susfs_rkp_patch_text(addrs, insns, 2);
	} else {
		ret = susfs_rkp_patch_text(&patch_addr, &branch, 1);
	}

	if (ret) {
		mutex_unlock(&rkp_site_lock);
		pr_err("rkp: patching %pS failed: %d\n", fn, ret);
		return ret;
	}

	rkp_sites[rkp_site_count].fn = fn;
	rkp_sites[rkp_site_count].insn_at_patch = displaced;
	rkp_sites[rkp_site_count].insn_at_fn0 = (landing == fn0_insn && fn0_insn) ? fn0_insn : 0;
	rkp_sites[rkp_site_count].stub_idx = rkp_stub_next;
	rkp_sites[rkp_site_count].preamble_skip = preamble_skip;
	rkp_site_count++;
	rkp_stub_next++;

	SUSFS_LOGI("rkp: %pS -> %pS (stub %u, branch at +%u)\n", fn, new_fn,
		   rkp_sites[rkp_site_count - 1].stub_idx,
		   preamble_skip * 4);

	mutex_unlock(&rkp_site_lock);
	return 0;
}

int susfs_rkp_branch_patch(void *dst, void *src)
{
	return susfs_rkp_branch_patch_callthru(dst, src, NULL);
}

void *susfs_rkp_get_stub(void *fn)
{
	struct rkp_site *site;
	void *stub = NULL;

	if (!READ_ONCE(rkp_armed) || !fn)
		return NULL;

	mutex_lock(&rkp_site_lock);
	site = susfs_rkp_find_site(fn);
	if (site && rkp_stub_page)
		stub = rkp_site_stub(site);
	mutex_unlock(&rkp_site_lock);

	return stub;
}

int susfs_rkp_init(void)
{
	rkp_insn_patch = (susfs_rkp_insn_patch_t)find_kernel_symbol_exact("aarch64_insn_patch_text");

	if (!rkp_insn_patch) {
		SUSFS_LOGI("rkp: instruction patching is not reachable, staying off\n");
		return 0;
	}

	/* Optional: ksu_patch_text() forwards any 8-byte write here, so the slot's target is
	 * only known at run time (see susfs_rkp_branch_patch_callthru()).
	 */
	rkp_kernel_text = (int (*)(unsigned long))find_kernel_symbol_exact("kernel_text_address");
	if (!rkp_kernel_text)
		SUSFS_LOGI("rkp: kernel_text_address is not reachable, slot targets are not checked\n");

	/* Armed whenever the patcher resolved, not only under RKP: the branch route is a text
	 * write through the kernel's own patcher, so a caller with no table slot to rewrite (the
	 * kallsyms probes) can use it anywhere.  rkp_present is the separate answer to "does this
	 * kernel have RKP", and it is what ksu_patch_text()'s router asks - without RKP the plain
	 * and better tested slot route stays in charge of table patches.
	 */
	WRITE_ONCE(rkp_armed, true);

	if (!find_kernel_symbol_exact("rkp_started")) {
		SUSFS_LOGI("rkp: no RKP on this kernel, table patches keep the plain route\n");
		return 0;
	}

	WRITE_ONCE(rkp_present, true);
	SUSFS_LOGI("rkp: RKP detected, function slots are served by branch patching\n");
	return 0;
}

void susfs_rkp_exit(void)
{
	struct rkp_site *site;
	bool restored = true;

	mutex_lock(&rkp_site_lock);

	while (rkp_site_count > 0) {
		site = &rkp_sites[rkp_site_count - 1];
		/* Two attempts, then keep the record: a branch that is still installed must
		 * stay known, because dropping it is what turns "cannot restore" into
		 * "restored" and lets the stub page be freed under a live jump.  Keeping it
		 * also keeps the page.
		 */
		if (susfs_rkp_restore_site(site) && susfs_rkp_restore_site(site)) {
			pr_err("rkp: %pS keeps its branch; unloading this module would leave a jump into freed text\n",
			       site->fn);
			restored = false;
			break;
		}
		rkp_site_count--;
	}

	/* A branch that is still installed reaches into the stub page, so the page has to
	 * outlive the module in that case; the alternative is a jump into freed memory.
	 */
	if (rkp_stub_page && restored) {
		/* The page goes back to the allocator.  Handing it over read-only means the
		 * next vmalloc that is given it faults in clear_page(): measured as an
		 * "Unable to handle kernel write to read-only memory" Oops on the reload
		 * right after this module was removed.
		 */
		if (set_memory_rw((unsigned long)rkp_stub_page, 1)) {
			pr_err("rkp: the stub page would not go back to RW, keeping it\n");
		} else {
			set_memory_nx((unsigned long)rkp_stub_page, 1);
			susfs_rkp_free(rkp_stub_page);
			rkp_stub_page = NULL;
			rkp_stub_next = 0;
		}
	} else if (rkp_stub_page) {
		pr_err("rkp: a branch is still installed, keeping the stub page\n");
	}

	WRITE_ONCE(rkp_armed, false);
	WRITE_ONCE(rkp_present, false);
	mutex_unlock(&rkp_site_lock);
}

#else /* !__aarch64__ */

bool susfs_rkp_active(void)
{
	return false;
}

int susfs_rkp_branch_patch(void *dst, void *src)
{
	return -EOPNOTSUPP;
}

int susfs_rkp_branch_patch_callthru(void *dst, void *src, void **callthru)
{
	return -EOPNOTSUPP;
}

void *susfs_rkp_get_stub(void *fn)
{
	return NULL;
}

int susfs_kernel_insn_patch(void *dst, const void *src, size_t len)
{
	return -EOPNOTSUPP;
}

int susfs_rkp_init(void)
{
	return 0;
}

void susfs_rkp_exit(void)
{
}

#endif /* __aarch64__ */
