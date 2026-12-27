// SPDX-License-Identifier: GPL-2.0
/*
 * susfs_insmod - load susfs_guard_lkm.ko on a stock vendor kernel, without ksud.
 *
 * The problem
 * -----------
 * A vendor kernel's loader refuses this module for three reasons, and all three of
 * them live in the same place: the SHN_UNDEF branch of simplify_symbols().
 *
 *   1. unexported symbols (kallsyms_lookup_name, init_mm,
 *      task_work_add, ...) are not in the kernel's export table at all, so
 *      resolve_symbol() fails and the loader prints "Unknown symbol ... (err -22)";
 *   2. namespaced symbols (kern_path, ihold, override_creds, ...) additionally have
 *      to be imported by name - verify_namespace_is_imported() is the
 *      "VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver" refusal that a
 *      plain `insmod` hits;
 *   3. symbol CRCs (check_version()) and the Android KMI whitelist are checked
 *      there too.
 *
 * `case SHN_ABS:` does nothing but break (kernel/module.c, ~2342 in 5.15) and
 * relocation uses st_value verbatim for such a symbol.  So an undefined symbol that
 * has already been rewritten to st_shndx = SHN_ABS / st_value = <runtime address>
 * before the image reaches the kernel never enters any of those checks.  That is
 * exactly what ksud's userspace loader (SukiSU-Ultra userspace/ksuinit/src/lib.rs,
 * load_module()) does, and what this tool does:
 *
 *   1. map the .ko MAP_PRIVATE|PROT_WRITE (writes stay in this process' memory);
 *   2. walk .symtab: for every SHN_UNDEF entry with a non-empty name, look the name
 *      up in /proc/kallsyms and rewrite that Elf64_Sym in place to
 *      st_shndx = SHN_ABS, st_value = <address> (last kallsyms occurrence wins).
 *      Only the kernel's own symbols are eligible: a record followed by " [module]"
 *      is skipped whole, because its address belongs to another module's image, and
 *      the same name there can mean something unrelated to what we linked against;
 *   3. init_module(2) the patched buffer with the joined module parameters;
 *   4. if that fails and /dev/kmsg says the vermagic is wrong, patch the .modinfo
 *      "vermagic=" value in place and retry once.
 *
 * What it deliberately does NOT do
 * --------------------------------
 *   * no finit_module(2) (no fd, so no signature step at open), no KernelSU
 *     supercall, no /data/adb/ksu or ksud binary dependency;
 *   * no section is resized: the vermagic fixup keeps the .modinfo bytes exactly as
 *     long as they were.  The kernel's next_string() skips NUL padding, so a shorter
 *     required value is NUL-padded in place and a longer one is truncated - and
 *     that truncation is reported, never silent;
 *   * no address guessing: if /proc/kallsyms only prints zeroes (kptr_restrict),
 *     the load is refused rather than attempted with SHN_ABS/0 symbols;
 *   * no vermagic "fix" that the kernel did not ask for: the patch runs only after
 *     the kernel itself printed "version magic '...' should be '...'".
 *
 * Build (this is the recipe the CI tools job uses):
 *
 *   clang --target=aarch64-linux-gnu -O2 -nostdlib -static-pie \
 *         -fno-stack-protector -fno-builtin -fuse-ld=lld -Wl,-e,_start \
 *         -o susfs_insmod tools/susfs_insmod.c
 *
 * Usage: susfs_insmod [-v] <module.ko> [module-params ...]
 * Exit:  0 on a successful load, else the failing syscall's errno (2 for usage).
 */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long s64;

/* Shared with the kernel map ABI.  The slot list is the same macro the module
 * includes, so the loader cannot drift from the bit order. */
#include "../kernel/susfs_hook_slots.h"

enum {
#define SUSFS_HOOK_ENUM(name, sym)	SUSFS_HOOK_##name,
	SUSFS_HOOK_SLOTS(SUSFS_HOOK_ENUM)
#undef SUSFS_HOOK_ENUM
	SUSFS_HOOK_SLOT_COUNT
};
#define SUSFS_HOOK_WORDS	((SUSFS_HOOK_SLOT_COUNT + 31) / 32)
#define SUSFS_HOOK_MAP_ABI	1u
#define SUSFS_HOOK_MAP_READY	0x53484650u

struct loader_hook_map {
	u32 ready;
	u32 abi;
	u32 nbits;
	u32 bits[SUSFS_HOOK_WORDS];
};

/* The type a syscall number, argument and return value travels in: pointer-sized.
 * On the target it is plain `long`; a host build (SUSFS_INSMOD_HOSTTEST) must also
 * be able to hand a pointer through it, so it is spelled the compiler's way. */
typedef __INTPTR_TYPE__ sysarg;

/* -------------------------------------------------------------------------- *
 * syscalls (aarch64, asm-generic numbering)                                   *
 * -------------------------------------------------------------------------- */

#define SYS_exit	93
#define SYS_read	63
#define SYS_write	64
#define SYS_openat	56
#define SYS_close	57
#define SYS_lseek	62
#define SYS_mmap	222
#define SYS_init_module	105
#define SYS_mkdirat	34
#define SYS_unlinkat	35
#define SYS_symlinkat	36
#define SYS_linkat	37
#define SYS_renameat	38
#define SYS_umount2	39
#define SYS_mount	40
#define SYS_statfs	43
#define SYS_faccessat	48
#define SYS_fchmodat	53
#define SYS_newfstatat	79
#define SYS_setxattr	5
#define SYS_getxattr	8
#define SYS_listxattr	11
#define SYS_removexattr	14
#define SYS_readlinkat	78
#define SYS_execveat	281
#define SYS_unshare	97
#define SYS_clone	220
#define SYS_wait4	260
#define SIGCHLD		17
#define SYS_uname	160
#define SYS_getpid	172
#define SYS_process_vm_readv	270
#define SYS_statx	291
#define CLONE_NEWNS	0x00020000

#define AT_FDCWD	(-100)
#define AT_REMOVEDIR	0x200
#define O_RDONLY	0
#define O_WRONLY	1
#define O_CREAT		0x40
#define O_NONBLOCK	0x800
#define O_TRUNC		0x200
#define SEEK_END	2
#define PROT_READ	1
#define PROT_WRITE	2
#define MAP_PRIVATE	2
#define MAP_SHARED	1

/* The only host-dependent line in this file: the actual svc on the target, a shim
 * when the ELF/kallsyms/vermagic logic is exercised off-device
 * (-DSUSFS_INSMOD_HOSTTEST; nothing else is conditional except the _start block). */
#if defined(SUSFS_INSMOD_HOSTTEST)
extern sysarg sys6(sysarg n, sysarg a, sysarg b, sysarg c, sysarg d, sysarg e, sysarg f);
#else
static sysarg sys6(sysarg n, sysarg a, sysarg b, sysarg c, sysarg d, sysarg e, sysarg f)
{
	register sysarg x0 __asm__("x0") = a;
	register sysarg x1 __asm__("x1") = b;
	register sysarg x2 __asm__("x2") = c;
	register sysarg x3 __asm__("x3") = d;
	register sysarg x4 __asm__("x4") = e;
	register sysarg x5 __asm__("x5") = f;
	register sysarg x8 __asm__("x8") = n;

	__asm__ volatile("svc #0"
			 : "+r"(x0)
			 : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
			 : "memory", "cc");
	return x0;
}
#endif

/* -------------------------------------------------------------------------- *
 * output (one line at a time, so a failing load still prints its diagnostics)  *
 * -------------------------------------------------------------------------- */

#define OUT_MAX 8192
static char out_buf[OUT_MAX];
static u64 out_len;

static int verbose;

/* Defined below.  o_flush() must go through it instead of calling SYS_exit directly: a failed
 * stdout write (EPIPE - `susfs_insmod x.ko | head`, a reader that went away, a closed fd)
 * would otherwise leave /proc/sys/kernel/kptr_restrict at the 0 this tool wrote, i.e. kernel
 * addresses readable by every process on the device until the next reboot. */
static void finish(int code);

static void o_flush(void)
{
	if (!out_len)
		return;
	if (sys6(SYS_write, 1, (sysarg)out_buf, (sysarg)out_len, 0, 0, 0) < 0)
		finish(9);		/* EBADF: nowhere to talk to - restore, then exit */
	out_len = 0;
}

static void o_put(const char *s)
{
	if (out_len > OUT_MAX - 512)
		o_flush();
	while (*s && out_len < OUT_MAX)
		out_buf[out_len++] = *s++;
}

static void o_putn(const char *s, u64 n)
{
	u64 i;

	if (out_len > OUT_MAX - 512)
		o_flush();
	for (i = 0; i < n && out_len < OUT_MAX; i++)
		out_buf[out_len++] = s[i];
}

static void o_dec(u64 v)
{
	char tmp[24];
	int n = 0, i;

	if (v == 0) {
		if (out_len < OUT_MAX)
			out_buf[out_len++] = '0';
		return;
	}
	while (v) {
		tmp[n++] = (char)('0' + (int)(v % 10));
		v /= 10;
	}
	for (i = n - 1; i >= 0; i--)
		if (out_len < OUT_MAX)
			out_buf[out_len++] = tmp[i];
}

static void o_hex(u64 v)
{
	char tmp[17];
	int n = 0, i;

	if (v == 0) {
		o_put("0x0");
		return;
	}
	while (v) {
		tmp[n++] = "0123456789abcdef"[v & 0xf];
		v >>= 4;
	}
	o_put("0x");
	for (i = n - 1; i >= 0; i--)
		if (out_len < OUT_MAX)
			out_buf[out_len++] = tmp[i];
}

static void o_nl(void)
{
	if (out_len < OUT_MAX)
		out_buf[out_len++] = '\n';
	o_flush();
}

/* Every line this tool prints starts with this, so adb output is greppable. */
#define P "susfs_insmod: "

static const char *errname(long e)
{
	switch (e) {
	case 1: return "EPERM";
	case 2: return "ENOENT";
	case 7: return "E2BIG";
	case 8: return "ENOEXEC";
	case 9: return "EBADF";
	case 12: return "ENOMEM";
	case 13: return "EACCES";
	case 14: return "EFAULT";
	case 17: return "EEXIST";
	case 21: return "EISDIR";
	case 22: return "EINVAL";
	case 38: return "ENOSYS";
	case 89: return "ECANCELED";
	case 126: return "ENOKEY";
	case 129: return "EKEYREJECTED";
	default: return "";
	}
}

static int kptr_saved;
static char kptr_orig[16];
static u64 kptr_orig_len;

/* Put /proc/sys/kernel/kptr_restrict back the way we found it and exit. */
static void finish(int code)
{
	sysarg fd;

	if (kptr_saved) {
		fd = sys6(SYS_openat, AT_FDCWD, (sysarg)"/proc/sys/kernel/kptr_restrict",
			  O_WRONLY, 0, 0, 0);
		if (fd >= 0) {
			sys6(SYS_write, fd, (sysarg)kptr_orig, (sysarg)kptr_orig_len, 0, 0, 0);
			sys6(SYS_close, fd, 0, 0, 0, 0, 0);
		}
		kptr_saved = 0;
	}
	sys6(SYS_exit, code, 0, 0, 0, 0, 0);
}

/* errno < 0 as returned by a syscall; err 0 means "no syscall involved". */
static void die(const char *msg, sysarg err)
{
	sysarg e = err < 0 ? -err : 0;

	o_put(P);
	o_put(msg);
	if (e) {
		o_put(": errno ");
		o_dec((u64)e);
		if (errname(e)[0]) {
			o_put(" (");
			o_put(errname(e));
			o_put(")");
		}
	}
	o_nl();
	finish((int)(e ? e : 1));
}

static void die2(const char *msg, const char *what, sysarg err)
{
	o_put(P);
	o_put(msg);
	if (what) {
		o_put(" '");
		o_put(what);
		o_put("'");
	}
	o_put(": errno ");
	o_dec((u64)(-err));
	if (errname(-err)[0]) {
		o_put(" (");
		o_put(errname(-err));
		o_put(")");
	}
	o_nl();
	finish((int)(-err));
}

/* -------------------------------------------------------------------------- *
 * tiny string helpers (no libc: the build is -nostdlib)                       *
 * -------------------------------------------------------------------------- */

static u64 s_len(const char *s)
{
	u64 n = 0;

	while (s[n])
		n++;
	return n;
}

static int s_eq_n(const char *a, const char *b, u64 n)
{
	u64 i;

	for (i = 0; i < n; i++)
		if (a[i] != b[i])
			return 0;
	return 1;
}

static void copy_n(char *dst, const char *src, u64 n)
{
	u64 i;

	for (i = 0; i < n; i++)
		dst[i] = src[i];
}

/* "haystack[0..hlen)" contains needle?  Returns the first offset or -1. */
static sysarg find_sub(const char *hay, u64 hlen, const char *needle, u64 nlen)
{
	u64 i;

	if (!nlen || hlen < nlen)
		return -1;
	for (i = 0; i + nlen <= hlen; i++) {
		if (hay[i] != needle[0])
			continue;
		if (s_eq_n(hay + i, needle, nlen))
			return (sysarg)i;
	}
	return -1;
}

/* -------------------------------------------------------------------------- *
 * ELF64 little-endian                                                     *
 * -------------------------------------------------------------------------- */

#define EI_CLASS	4
#define EI_DATA		5
#define ELFCLASS64	2
#define ELFDATA2LSB	1
#define EM_AARCH64	183

#define SHT_NOBITS	8
#define SHT_PROGBITS	1
#define SHT_SYMTAB	2
#define SHT_STRTAB	3

#define SHN_UNDEF	0
#define SHN_ABS		0xfff1

#define STB_WEAK	2

struct elf64_ehdr {
	u8  e_ident[16];
	u16 e_type;
	u16 e_machine;
	u32 e_version;
	u64 e_entry;
	u64 e_phoff;
	u64 e_shoff;
	u32 e_flags;
	u16 e_ehsize;
	u16 e_phentsize;
	u16 e_phnum;
	u16 e_shentsize;
	u16 e_shnum;
	u16 e_shstrndx;
};

struct elf64_shdr {
	u32 sh_name;
	u32 sh_type;
	u64 sh_flags;
	u64 sh_addr;
	u64 sh_offset;
	u64 sh_size;
	u32 sh_link;
	u32 sh_info;
	u64 sh_addralign;
	u64 sh_entsize;
};

struct elf64_sym {
	u32 st_name;
	u8  st_info;
	u8  st_other;
	u16 st_shndx;
	u64 st_value;
	u64 st_size;
};

/* Is this section's [sh_offset, sh_offset + sh_size) inside the mapped image?  Bounding the
 * offset first keeps `sh_offset + sh_size` from wrapping in u64 and reporting a section far
 * past the end of the file as "inside". */
static int sec_in_image(const struct elf64_shdr *s, u64 size)
{
	return s->sh_offset <= size && s->sh_size <= size - s->sh_offset;
}

/* The three layouts above are the ABI the kernel parses; a silent padding change
 * would move every field this tool writes, so fail the build instead. */
typedef char assert_ehdr_size[(sizeof(struct elf64_ehdr) == 64) ? 1 : -1];
typedef char assert_shdr_size[(sizeof(struct elf64_shdr) == 64) ? 1 : -1];
typedef char assert_sym_size[(sizeof(struct elf64_sym) == 24) ? 1 : -1];

/* -------------------------------------------------------------------------- *
 * kallsyms                                                                    *
 * -------------------------------------------------------------------------- */

/* How many undefined symbols this tool is willing to carry.  The module has ~100;
 * 4096 leaves room for a much bigger module and still fits in .bss. */
#define MAX_UNDEF 4096
#define MAX_LISTED 10

struct undef {
	const char *name;		/* into the mapped image (its string table) */
	struct elf64_sym *sym;		/* the entry to rewrite, also in the image */
	u32 len;
	u8 bind;
	u8 resolved;
};

static struct undef undefs[MAX_UNDEF];
static u32 nundef;

static u64 ks_lines;		/* usable "<addr> <type> <name>" records read */
static u64 ks_zero;		/* records whose address printed as 0 */
static u64 ks_addr;		/* records with a real address (any type) */
static u64 ks_dotted;		/* names with a '.' - not matchable by this tool */
static u64 ks_abs_type;		/* type a/A: absolute symbols, not addresses */
static u64 ks_module;		/* module symbols: another module's image, not the kernel's */

/* Save kptr_restrict and set it to 0, the way ksud does (it writes 1; root sees
 * real addresses at both values, the kernel's kallsyms_show_value() falls through
 * to the CAP_SYSLOG test).  Called before the first kallsyms read. */
static void kptr_relax(void)
{
	sysarg fd;
	sysarg n;

	fd = sys6(SYS_openat, AT_FDCWD, (sysarg)"/proc/sys/kernel/kptr_restrict",
		  O_RDONLY, 0, 0, 0);
	if (fd < 0) {
		o_put(P "note: cannot read /proc/sys/kernel/kptr_restrict (errno ");
		o_dec((u64)(-fd));
		o_put(") - continuing, addresses will be checked\n");
		o_flush();
		return;
	}
	n = sys6(SYS_read, fd, (sysarg)kptr_orig, (sysarg)sizeof(kptr_orig) - 1, 0, 0, 0);
	sys6(SYS_close, fd, 0, 0, 0, 0, 0);
	if (n <= 0) {
		o_put(P "note: /proc/sys/kernel/kptr_restrict is empty - continuing\n");
		o_flush();
		return;
	}
	kptr_orig_len = (u64)n;
	kptr_orig[n] = 0;
	kptr_saved = 1;

	fd = sys6(SYS_openat, AT_FDCWD, (sysarg)"/proc/sys/kernel/kptr_restrict",
		  O_WRONLY, 0, 0, 0);
	if (fd < 0) {
		o_put(P "note: cannot write /proc/sys/kernel/kptr_restrict (errno ");
		o_dec((u64)(-fd));
		o_put(") - continuing without relaxing it\n");
		o_flush();
		return;
	}
	if (sys6(SYS_write, fd, (sysarg)"0", 1, 0, 0, 0) < 0) {
		o_put(P "note: writing 0 to kptr_restrict failed - continuing\n");
		o_flush();
	}
	sys6(SYS_close, fd, 0, 0, 0, 0, 0);

	if (verbose) {
		o_put(P "kptr_restrict was \"");
		o_putn(kptr_orig, kptr_orig_len);
		while (kptr_orig_len && (kptr_orig[kptr_orig_len - 1] == '\n' ||
					 kptr_orig[kptr_orig_len - 1] == ' '))
			kptr_orig[--kptr_orig_len] = 0;
		o_put("\"; set to 0 for this run (restored on exit)\n");
		o_flush();
	}
}

/* One "<hex-address> <type> <name>" kallsyms line.  The type letter is the 2nd
 * field; 'a'/'A' means an absolute symbol whose printed value is NOT a runtime
 * address, so it is skipped.  A name containing '.' is skipped too: kallsyms is
 * full of compiler-generated names (.cold, .llvm.<hash>, $local aliases) and none
 * of them can be the undefined name of a linkable module symbol - matching is
 * exact, so a dotted undefined name would still match a dotted kallsyms name. */
static void ks_record(const char *s, u64 len, u32 *matched, u32 *zero_addr)
{
	u64 i = 0;
	u64 addr = 0;
	u64 nlen, j;
	u32 digits = 0;
	char type;

	while (i < len && (s[i] == ' ' || s[i] == '\t'))
		i++;
	for (; i < len; i++) {
		char c = s[i];
		u64 d;

		if (c >= '0' && c <= '9')
			d = (u64)(c - '0');
		else if (c >= 'a' && c <= 'f')
			d = (u64)(c - 'a') + 10;
		else if (c >= 'A' && c <= 'F')
			d = (u64)(c - 'A') + 10;
		else
			break;
		addr = (addr << 4) | d;
		digits++;
	}
	if (!digits || digits > 16 || i >= len || s[i] != ' ')
		return;			/* not a kallsyms record */

	while (i < len && s[i] == ' ')
		i++;
	if (i >= len)
		return;
	type = s[i++];
	while (i < len && s[i] == ' ')
		i++;
	if (i >= len)
		return;

	nlen = len - i;
	while (nlen && (s[i + nlen - 1] == ' ' || s[i + nlen - 1] == '\t' ||
			s[i + nlen - 1] == '\r'))
		nlen--;
	/* kallsyms prints its own symbols first and the module ones after them, and a module
	 * record carries a fourth field: " [module]".  That address lives in another module's
	 * image, so adopting it would resolve our import to a stranger's symbol - same name,
	 * unrelated meaning - and the load would succeed into the wrong thing instead of
	 * failing.  Only the kernel's symbols are ours to take, which is where ksud's walk
	 * ends too (it stops at the first module record). */
	for (j = 0; j < nlen; j++) {
		if (s[i + j] == ' ' || s[i + j] == '\t') {
			ks_module++;
			return;
		}
	}
	if (!nlen)
		return;

	ks_lines++;
	if (addr == 0) {
		ks_zero++;
		if (zero_addr)
			(*zero_addr)++;
		return;
	}
	if (!zero_addr && type != 'a' && type != 'A')
		ks_addr++;		/* real-address evidence, used for the kptr check */

	if (type == 'a' || type == 'A') {
		ks_abs_type++;
		return;
	}
	for (j = 0; j < nlen; j++) {
		if (s[i + j] == '.') {
			ks_dotted++;
			return;
		}
	}

	for (j = 0; j < nundef; j++) {
		struct undef *u = &undefs[j];

		if (u->len != nlen || u->name[0] != s[i])
			continue;
		if (!s_eq_n(u->name, s + i, nlen))
			continue;
		/* Last occurrence wins: a name may be defined more than once (a static
		 * inline that the compiler emitted in several TUs); the last one is the
		 * one a module link would have taken. */
		u->sym->st_shndx = SHN_ABS;
		u->sym->st_value = addr;
		u->resolved = 1;
		if (matched)
			(*matched)++;
	}
}

/* Stream /proc/kallsyms and rewrite the symbol entries as matches arrive.  The
 * file is ~10 MB on a GKI kernel, so it is read in chunks with a line assembler
 * instead of being slurped whole. */
static sysarg resolve_symbols(void)
{
	static char rbuf[65536];
	static char line[512];
	u64 llen = 0;
	sysarg fd, n;
	u64 i;
	u32 matched = 0;

	fd = sys6(SYS_openat, AT_FDCWD, (sysarg)"/proc/kallsyms", O_RDONLY, 0, 0, 0);
	if (fd < 0)
		return fd;

	for (;;) {
		n = sys6(SYS_read, fd, (sysarg)rbuf, (sysarg)sizeof(rbuf), 0, 0, 0);
		if (n < 0) {
			sys6(SYS_close, fd, 0, 0, 0, 0, 0);
			return n;
		}
		if (n == 0)
			break;
		for (i = 0; i < (u64)n; i++) {
			char c = rbuf[i];

			if (c == '\n') {
				ks_record(line, llen, &matched, 0);
				llen = 0;
			} else if (llen < sizeof(line) - 1) {
				line[llen++] = c;
			} else {
				llen = 0;	/* absurdly long line: not a symbol */
			}
		}
	}
	sys6(SYS_close, fd, 0, 0, 0, 0, 0);
	return (sysarg)matched;
}

/* -------------------------------------------------------------------------- *
 * kernel log (/dev/kmsg, /proc/kmsg)                                          *
 * -------------------------------------------------------------------------- */

#define KMSG_MAX 32768
static char kbuf[KMSG_MAX];
static u64 kbuf_len;

/* Open the record device *before* the load attempt: /proc/kmsg is a read-once
 * stream, and /dev/kmsg needs a seek to the end to mean "only new records". */
static sysarg kmsg_open(void)
{
	sysarg fd;

	fd = sys6(SYS_openat, AT_FDCWD, (sysarg)"/dev/kmsg", O_RDONLY | O_NONBLOCK, 0, 0, 0);
	if (fd >= 0) {
		sys6(SYS_lseek, fd, 0, SEEK_END, 0, 0, 0);
		if (verbose) {
			o_put(P "kernel log: /dev/kmsg (seeked to end)\n");
			o_flush();
		}
		return fd;
	}
	fd = sys6(SYS_openat, AT_FDCWD, (sysarg)"/proc/kmsg", O_RDONLY | O_NONBLOCK, 0, 0, 0);
	if (fd >= 0) {
		if (verbose) {
			o_put(P "kernel log: /proc/kmsg (unseekable, reading what is there)\n");
			o_flush();
		}
		return fd;
	}
	return fd;
}

static void kmsg_read_new(sysarg fd)
{
	sysarg n;

	kbuf_len = 0;
	if (fd < 0)
		return;
	for (;;) {
		n = sys6(SYS_read, fd, (sysarg)(kbuf + kbuf_len),
			 (sysarg)(KMSG_MAX - kbuf_len - 1), 0, 0, 0);
		if (n <= 0)
			break;		/* 0: no more records; <0: EAGAIN etc. */
		kbuf_len += (u64)n;
		if (kbuf_len >= KMSG_MAX - 1)
			break;
	}
	kbuf[kbuf_len] = 0;
}

/* Do NOT make this an array of pointers.  This tool is a -nostdlib static PIE
 * loaded by the kernel, and the kernel does not apply ELF RELATIVE relocations;
 * an array of pointers therefore starts as eight NULLs and kmsg_report() faults
 * on the first load failure - before it can read the kernel's vermagic message.
 * A 2-D char array is addressed PC-relatively and has no relocations. */
static const char kmsg_interesting[][32] = {
	"Unknown symbol",
	"version magic",
	"does not import it",
	"disagrees about version",
	"no symbol version",
	"verification failed",
	"invalid module format",
	"module_layout",
};

static void kmsg_report(void)
{
	u64 pos = 0, shown = 0;

	if (!kbuf_len)
		return;
	while (pos < kbuf_len) {
		u64 end = pos;
		u64 len;
		u64 k;
		int keep = verbose;

		while (end < kbuf_len && kbuf[end] != '\n')
			end++;
		len = end - pos;
		if (len > 300)
			len = 300;
		for (k = 0; !keep && k < sizeof(kmsg_interesting) / sizeof(*kmsg_interesting); k++) {
			if (find_sub(kbuf + pos, len, kmsg_interesting[k],
				     s_len(kmsg_interesting[k])) >= 0)
				keep = 1;
		}
		if (keep && shown < 40) {
			o_put(P "  kmsg| ");
			o_putn(kbuf + pos, len);
			o_nl();
			shown++;
		}
		pos = end + 1;
	}
	if (!shown)
		o_put(P "kernel log: no load-related records in the new kmsg data\n");
}

/* The kernel's own message is
 *     <name>: version magic '<module magic>' should be '<kernel magic>'
 * and the value we must install is the second one.  Last occurrence wins. */
static const char *kmsg_required_vermagic(u64 *out_len)
{
	static const char pfx[] = "version magic '";
	static const char sep[] = "' should be '";
	const char *end = kbuf + kbuf_len;
	const char *p = kbuf;
	const char *hit = 0;
	sysarg off;

	while (p < end) {
		off = find_sub(p, (u64)(end - p), pfx, sizeof(pfx) - 1);
		if (off < 0)
			break;
		hit = p + off + (sizeof(pfx) - 1);
		p = hit;
	}
	if (!hit)
		return 0;

	off = find_sub(hit, (u64)(end - hit), sep, sizeof(sep) - 1);
	if (off < 0)
		return 0;
	hit += off + (sizeof(sep) - 1);

	off = find_sub(hit, (u64)(end - hit), "'", 1);
	if (off <= 0)
		return 0;
	*out_len = (u64)off;
	return hit;
}

/* -------------------------------------------------------------------------- *
 * .modinfo                                                                    *
 * -------------------------------------------------------------------------- */

/* Walk the NUL-separated entries the kernel's next_string() walks.  Returns the
 * value of "vermagic=" with its own (unterminated) length. */
static int modinfo_lookup(char *base, u64 size, const char *key, char **val, u64 *vlen)
{
	u64 klen = s_len(key);
	u64 pos = 0;

	while (pos < size) {
		u64 end = pos;
		u64 len;

		while (end < size && base[end])
			end++;
		len = end - pos;
		if (len > klen && s_eq_n(base + pos, key, klen) && base[pos + klen] == '=') {
			*val = base + pos + klen + 1;
			*vlen = len - klen - 1;
			return 0;
		}
		if (end >= size)
			break;
		pos = end + 1;		/* skip the NUL; empty entries are skipped too */
	}
	return -1;
}

/* -------------------------------------------------------------------------- *
 * optional pre-load hit probe                                                *
 * -------------------------------------------------------------------------- *
 * The loader is a user-space program, so it can drive tracefs before the
 * module exists.  This is the C equivalent of tools/probe_hits.py: it installs
 * kprobes on unique kernel symbols, runs a few opens, and reports how many
 * times each out-of-line entry executed.  It deliberately does not patch the
 * module yet; -p is the bring-up mode for the bitmap design.
 */

struct hit_probe {
	char symbol[40];
	char event[40];
	u32 count;
};

/* Fixed arrays, not pointers into .rodata: this is a freestanding static PIE
 * with a custom _start, so no startup code applies R_AARCH64_RELATIVE.  A pointer
 * table here would be an unrelocated link-time address on device. */
#define PROBE_ROW(name, sym) { #sym, "sp_" #name, 0 },
static struct hit_probe hit_probes[] = {
	SUSFS_HOOK_SLOTS(PROBE_ROW)
};
#undef PROBE_ROW

static u32 probe_bits[SUSFS_HOOK_WORDS];
/* One trigger round is enough to answer "did this entry run at all"; 100 rounds
 * keeps a marginal entry visible without the 1000-round bring-up cost.  -p may
 * override it: -p N. */
#define PROBE_ROUNDS_DEFAULT 100
static u32 probe_rounds = PROBE_ROUNDS_DEFAULT;

/* A pure decimal, bounded so a typo cannot turn into a long probe run.  Returns
 * 0 for anything that is not one. */
#define PROBE_SLOT_COUNT (sizeof(hit_probes) / sizeof(hit_probes[0]))

static u32 parse_rounds(const char *s)
{
	u32 v = 0;

	if (!*s)
		return 0;
	while (*s) {
		if (*s < '0' || *s > '9')
			return 0;
		v = v * 10 + (u32)(*s - '0');
		if (v > 1000000u)
			return 0;
		s++;
	}
	return v;
}

#define TRACE_ROOT "/sys/kernel/tracing/"
#define TRACE_ALT  "/sys/kernel/debug/tracing/"

static sysarg xopen(const char *path, int flags)
{
	return sys6(SYS_openat, AT_FDCWD, (sysarg)path, flags, 0, 0, 0);
}

static int xwrite_all(sysarg fd, const char *s, u64 n)
{
	u64 off = 0;

	while (off < n) {
		sysarg r = sys6(SYS_write, fd, (sysarg)(s + off), (sysarg)(n - off), 0, 0, 0);

		if (r <= 0)
			return -1;
		off += (u64)r;
	}
	return 0;
}


static int write_path(const char *path, const char *s)
{
	sysarg fd = xopen(path, O_WRONLY);
	int ret;

	if (fd < 0)
		return -1;
	ret = xwrite_all(fd, s, s_len(s));
	sys6(SYS_close, fd, 0, 0, 0, 0, 0);
	return ret;
}

static int clear_path(const char *path)
{
	sysarg fd = xopen(path, O_WRONLY | O_TRUNC);

	if (fd < 0)
		return -1;
	sys6(SYS_close, fd, 0, 0, 0, 0, 0);
	return 0;
}

static u64 count_sub(const char *hay, u64 hlen, const char *needle, u64 nlen)
{
	u64 i, n = 0;

	for (i = 0; i + nlen <= hlen; i++)
		if (s_eq_n(hay + i, needle, nlen))
			n++;
	return n;
}

static int probe_root(char *root, u64 cap)
{
	const char *p = TRACE_ROOT;
	u64 n = s_len(p);

	if (n + 1 > cap)
		return -1;
	copy_n(root, p, n + 1);
	{
		sysarg fd = xopen(TRACE_ROOT "kprobe_events", O_RDONLY);

		if (fd >= 0) {
			sys6(SYS_close, fd, 0, 0, 0, 0, 0);
			return 0;
		}
	}
	n = s_len(TRACE_ALT);
	if (n + 1 > cap)
		return -1;
	copy_n(root, TRACE_ALT, n + 1);
	{
		sysarg fd = xopen(TRACE_ALT "kprobe_events", O_RDONLY);

		if (fd >= 0) {
			sys6(SYS_close, fd, 0, 0, 0, 0, 0);
			return 0;
		}
	}
	return -1;
}

static void probe_path(char *dst, u64 cap, const char *root, const char *tail)
{
	u64 n = 0, i;

	for (i = 0; root[i] && n + 1 < cap; i++)
		dst[n++] = root[i];
	for (i = 0; tail[i] && n + 1 < cap; i++)
		dst[n++] = tail[i];
	dst[n] = 0;
}

static void event_path(char *dst, u64 cap, const char *root, const char *event,
		       const char *tail)
{
	u64 n = 0, i;

	for (i = 0; root[i] && n + 1 < cap; i++) dst[n++] = root[i];
	for (i = 0; "events/kprobes/"[i] && n + 1 < cap; i++)
		dst[n++] = "events/kprobes/"[i];
	for (i = 0; event[i] && n + 1 < cap; i++) dst[n++] = event[i];
	for (i = 0; tail[i] && n + 1 < cap; i++) dst[n++] = tail[i];
	dst[n] = 0;
}

static int probe_prepare(struct hit_probe *p, const char *root)
{
	char path[256], cmd[128];
	u64 n = 0, i;

	probe_path(path, sizeof(path), root, "kprobe_events");
	/* remove a stale event, ignoring failure */
	n = 0;
	cmd[n++] = '-'; cmd[n++] = ':';
	for (i = 0; p->event[i]; i++) cmd[n++] = p->event[i];
	cmd[n++] = '\n'; cmd[n] = 0;
	(void)write_path(path, cmd);

	n = 0;
	cmd[n++] = 'p'; cmd[n++] = ':';
	for (i = 0; p->event[i]; i++) cmd[n++] = p->event[i];
	cmd[n++] = ' ';
	for (i = 0; p->symbol[i]; i++) cmd[n++] = p->symbol[i];
	cmd[n++] = '\n'; cmd[n] = 0;
	if (write_path(path, cmd))
		return -1;

	event_path(path, sizeof(path), root, p->event, "/enable");
	return write_path(path, "1\n");
}

static void probe_finish(struct hit_probe *p, const char *root)
{
	char path[256], cmd[128];
	u64 n = 0, i;

	event_path(path, sizeof(path), root, p->event, "/enable");
	(void)write_path(path, "0\n");

	probe_path(path, sizeof(path), root, "kprobe_events");
	n = 0;
	cmd[n++] = '-'; cmd[n++] = ':';
	for (i = 0; p->event[i]; i++) cmd[n++] = p->event[i];
	cmd[n++] = '\n'; cmd[n] = 0;
	(void)write_path(path, cmd);
}

static char trigger_buf[8192];
static char map_buf[4096];

static void trigger_read_into(const char *path, char *buf, u64 cap)
{
	sysarg fd = xopen(path, O_RDONLY);
	u64 off = 0;

	if (fd < 0)
		return;
	while (off < cap) {
		sysarg r = sys6(SYS_read, fd, (sysarg)(buf + off),
				(sysarg)(cap - off), 0, 0, 0);
		if (r <= 0)
			break;
		off += (u64)r;
	}
	sys6(SYS_close, fd, 0, 0, 0, 0, 0);
}

static void trigger_read(const char *path)
{
	trigger_read_into(path, trigger_buf, sizeof(trigger_buf));
}

static void trigger_write(const char *path, const char *s)
{
	sysarg fd = xopen(path, O_WRONLY);

	if (fd < 0)
		return;
	(void)xwrite_all(fd, s, s_len(s));
	sys6(SYS_close, fd, 0, 0, 0, 0, 0);
}

static void trigger_readlink(const char *path)
{
	char buf[256];

	sys6(SYS_readlinkat, AT_FDCWD, (sysarg)path, (sysarg)buf,
	     (sysarg)(sizeof(buf) - 1), 0, 0);
}

static void trigger_uname(void)
{
	char uts[390];	/* struct new_utsname: 6 * 65, rounded */

	sys6(SYS_uname, (sysarg)uts, 0, 0, 0, 0, 0);
}

static void trigger_statx(void)
{
	char stx[256];	/* struct statx */

	sys6(SYS_statx, AT_FDCWD, (sysarg)"/system", 0, 0x7ff,
	     (sysarg)stx, 0);
}

static void trigger_statfs(void)
{
	char st[128];	/* struct statfs */

	sys6(SYS_statfs, (sysarg)"/system", (sysarg)st, 0, 0, 0, 0);
}

/* A failing execveat reaches do_open_execat() (the common exec-file open
 * entry) and returns ENOENT without replacing this process, so the loader
 * can prove that ret-hook entry out of line too. */
static void trigger_exec_probe(void)
{
	sys6(SYS_execveat, AT_FDCWD,
	     (sysarg)"/proc/self/susfs_exec_probe_absent", 0, 0, 0, 0);
}

static void trigger_process_vm(void)
{
	struct trigger_iov {
		void *base;
		u64 len;
	} local, remote;
	char page[16];
	sysarg pid = sys6(SYS_getpid, 0, 0, 0, 0, 0, 0);

	local.base = page;
	local.len = sizeof(page);
	remote.base = page;
	remote.len = sizeof(page);
	sys6(SYS_process_vm_readv, pid, (sysarg)&local, 1,
	     (sysarg)&remote, 1, 0);
}

static void trigger_map_files(void)
{
	char path[128];
	u64 n = 0, i;
	const char prefix[] = "/proc/self/map_files/";

	trigger_read_into("/proc/self/maps", map_buf, sizeof(map_buf));
	if (!map_buf[0])
		return;
	while (n + 1 < sizeof(path) && prefix[n])
		path[n] = prefix[n], n++;
	for (i = 0; map_buf[i] && map_buf[i] != '-' &&
		    map_buf[i] != ' ' && map_buf[i] != '\n'; i++) {
		if (n + 1 < sizeof(path))
			path[n++] = map_buf[i];
	}
	if (!i || n + 1 >= sizeof(path) || map_buf[i] != '-')
		return;
	path[n++] = '-';
	i++;
	for (; map_buf[i] && map_buf[i] != '-' && map_buf[i] != ' ' &&
	       map_buf[i] != '\n'; i++) {
		if (n + 1 < sizeof(path))
			path[n++] = map_buf[i];
	}
	path[n] = 0;
	trigger_readlink(path);
}

static int trigger_unshare(void);
static void trigger_mount(void);

static void trigger_open(const char *path)
{
	sysarg fd = xopen(path, O_RDONLY);

	if (fd >= 0)
		sys6(SYS_close, fd, 0, 0, 0, 0, 0);
}

/* sus_path VFS slots: stat -> vfs_getattr, faccessat -> inode_permission, the
 * xattr family -> vfs_*xattr, chmod -> notify_change, link/rename/unlink/rmdir
 * -> their vfs_* entry, readlink -> vfs_readlink.  Everything is rooted under
 * /data/local/tmp; an operation the filesystem or SELinux refuses still passes
 * the VFS entry the probe counts. */
#define PROBE_VFS_DIR	"/data/local/tmp/.susfs_probe_dir"
#define PROBE_VFS_FILE	"/data/local/tmp/.susfs_probe_dir/f"
#define PROBE_VFS_FILE2	"/data/local/tmp/.susfs_probe_dir/f2"
#define PROBE_VFS_LINK	"/data/local/tmp/.susfs_probe_dir/l"

static void trigger_stat_path(const char *path)
{
	char st[256];	/* struct stat, 128 bytes on arm64 */

	sys6(SYS_newfstatat, AT_FDCWD, (sysarg)path, (sysarg)st, 0, 0, 0);
}

static void trigger_access_path(const char *path)
{
	sys6(SYS_faccessat, AT_FDCWD, (sysarg)path, 4 /* R_OK */, 0, 0, 0);
}

static void trigger_mkdir_path(const char *path)
{
	sys6(SYS_mkdirat, AT_FDCWD, (sysarg)path, 0700, 0, 0, 0);
}

static void trigger_unlink_path(const char *path, int flags)
{
	sys6(SYS_unlinkat, AT_FDCWD, (sysarg)path, flags, 0, 0, 0);
}

static void trigger_xattr_suite(const char *path)
{
	static const char name[] = "user.susfs_probe";
	char val[4] = "v";
	char out[64];

	sys6(SYS_setxattr, (sysarg)path, (sysarg)name, (sysarg)val, 1, 0, 0);
	sys6(SYS_getxattr, (sysarg)path, (sysarg)name, (sysarg)out,
	     (sysarg)sizeof(out), 0, 0);
	sys6(SYS_listxattr, (sysarg)path, (sysarg)out, (sysarg)sizeof(out), 0, 0, 0);
	sys6(SYS_removexattr, (sysarg)path, (sysarg)name, 0, 0, 0, 0);
}

/* One pass: creates the tree, exercises every write-side entry, then removes it
 * again.  Part of the repeated cheap loop, so every VFS slot gets the same
 * 1000-round floor as the read-side triggers. */
static void probe_trigger_vfs(void)
{
	sysarg fd;

	trigger_mkdir_path(PROBE_VFS_DIR);
	fd = sys6(SYS_openat, AT_FDCWD, (sysarg)PROBE_VFS_FILE,
		  O_WRONLY | O_CREAT | O_TRUNC, 0600, 0, 0);
	if (fd >= 0)
		sys6(SYS_close, fd, 0, 0, 0, 0, 0);

	trigger_stat_path(PROBE_VFS_FILE);
	trigger_access_path(PROBE_VFS_FILE);
	trigger_xattr_suite(PROBE_VFS_FILE);

	/* notify_change: chmod on the temp file, never on a system path. */
	sys6(SYS_fchmodat, AT_FDCWD, (sysarg)PROBE_VFS_FILE, 0600, 0, 0, 0);

	sys6(SYS_symlinkat, (sysarg)PROBE_VFS_FILE, AT_FDCWD,
	     (sysarg)PROBE_VFS_LINK, 0, 0, 0);
	trigger_readlink(PROBE_VFS_LINK);
	trigger_unlink_path(PROBE_VFS_LINK, 0);

	sys6(SYS_linkat, AT_FDCWD, (sysarg)PROBE_VFS_FILE, AT_FDCWD,
	     (sysarg)PROBE_VFS_FILE2, 0, 0);
	sys6(SYS_renameat, AT_FDCWD, (sysarg)PROBE_VFS_FILE2, AT_FDCWD,
	     (sysarg)PROBE_VFS_LINK, 0, 0);
	trigger_unlink_path(PROBE_VFS_LINK, 0);

	trigger_unlink_path(PROBE_VFS_FILE, 0);
	trigger_unlink_path(PROBE_VFS_DIR, AT_REMOVEDIR);
}

static void probe_trigger_cheap(void)
{
	/* open family: vfs_open, path_openat, d_path */
	trigger_open("/system/build.prop");
	trigger_open("/proc/version");
	trigger_open("/system");

	/* seq/proc family: show_map_vma, show_smap, show_map, show_vfs* */
	trigger_read("/proc/self/maps");
	trigger_read("/proc/self/smaps");
	trigger_read("/proc/self/numa_maps");
	trigger_read("/proc/self/mountinfo");
	trigger_read("/proc/self/mounts");
	trigger_read("/proc/self/mountstats");
	trigger_read("/proc/self/pagemap");
	trigger_write("/proc/self/clear_refs", "1\n");

	/* syscall family: uname, statx, statfs, readlink, gup */
	trigger_uname();
	trigger_statx();
	trigger_statfs();
	trigger_exec_probe();
	trigger_readlink("/proc/self/fd/0");
	trigger_readlink("/proc/self/exe");
	trigger_process_vm();
	trigger_map_files();

	/* sus_path VFS: vfs_getattr, inode_permission */
	trigger_stat_path("/system/build.prop");
	trigger_access_path("/system/build.prop");
	probe_trigger_vfs();
}

static int trigger_unshare(void)
{
	sysarg r = sys6(SYS_unshare, CLONE_NEWNS, 0, 0, 0, 0, 0);

	return r == 0 ? 0 : -1;
}

static void trigger_mount(void)
{
	const char mnt[] = "/data/local/tmp/.susfs_probe_mnt";

	sys6(SYS_mkdirat, AT_FDCWD, (sysarg)mnt, 0700, 0, 0, 0);
	(void)sys6(SYS_mount, (sysarg)"none", (sysarg)mnt, (sysarg)"tmpfs",
		   0, (sysarg)"size=4k", 0);
	(void)sys6(SYS_umount2, (sysarg)mnt, 2, 0, 0, 0, 0);
	(void)sys6(SYS_unlinkat, AT_FDCWD, (sysarg)mnt, 0, 0, 0, 0);
}

static void probe_trigger_ns(void)
{
	if (!trigger_unshare())
		trigger_mount();
}

/* ---- SHA-256 (freestanding: no libc) ------------------------------------
 * The probe cache is bound to one device + one kernel build; the digest over
 * the whole file is what tells "this cache is intact" from "this file was
 * edited by hand". */
struct sha256_ctx {
	u32 h[8];
	u64 len;
	u8 buf[64];
	u32 n;
};

static const u32 sha256_k[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
	0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
	0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
	0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
	0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
	0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(struct sha256_ctx *c, const u8 *p)
{
	u32 w[64], a, b, d, e, f, g, h, t1, t2, cc;
	u32 i;

	for (i = 0; i < 16; i++)
		w[i] = ((u32)p[i * 4] << 24) | ((u32)p[i * 4 + 1] << 16) |
		       ((u32)p[i * 4 + 2] << 8) | (u32)p[i * 4 + 3];
	for (i = 16; i < 64; i++) {
		u32 s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^
			 (w[i - 15] >> 3);
		u32 s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^
			 (w[i - 2] >> 10);

		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}
	a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
	e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
	for (i = 0; i < 64; i++) {
		u32 s1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
		u32 ch = (e & f) ^ (~e & g);
		u32 s0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
		u32 mj = (a & b) ^ (a & cc) ^ (b & cc);

		t1 = h + s1 + ch + sha256_k[i] + w[i];
		t2 = s0 + mj;
		h = g; g = f; f = e; e = d + t1;
		d = cc; cc = b; b = a; a = t1 + t2;
	}
	c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d;
	c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha256_init(struct sha256_ctx *c)
{
	c->h[0] = 0x6a09e667; c->h[1] = 0xbb67ae85;
	c->h[2] = 0x3c6ef372; c->h[3] = 0xa54ff53a;
	c->h[4] = 0x510e527f; c->h[5] = 0x9b05688c;
	c->h[6] = 0x1f83d9ab; c->h[7] = 0x5be0cd19;
	c->len = 0;
	c->n = 0;
}

static void sha256_update(struct sha256_ctx *c, const void *data, u64 len)
{
	const u8 *p = data;

	c->len += len;
	while (len--) {
		c->buf[c->n++] = *p++;
		if (c->n == 64) {
			sha256_block(c, c->buf);
			c->n = 0;
		}
	}
}

static void sha256_final(struct sha256_ctx *c, u8 out[32])
{
	u64 bits = c->len * 8;
	u8 pad = 0x80;
	u8 zero = 0;
	u32 i;

	sha256_update(c, &pad, 1);
	while (c->n != 56)
		sha256_update(c, &zero, 1);
	for (i = 0; i < 8; i++) {
		u8 b = (u8)(bits >> (56 - i * 8));

		sha256_update(c, &b, 1);
	}
	for (i = 0; i < 8; i++) {
		out[i * 4] = (u8)(c->h[i] >> 24);
		out[i * 4 + 1] = (u8)(c->h[i] >> 16);
		out[i * 4 + 2] = (u8)(c->h[i] >> 8);
		out[i * 4 + 3] = (u8)c->h[i];
	}
}

/* ---- probe cache ---------------------------------------------------------
 * The map is bound to one device, one kernel build AND the slot list, so a
 * valid cache is reused instead of probing again: the file carries the kernel
 * release, the slot count and a SHA-256 over itself.  A missing file, a format
 * error, a bad digest, a different release or a different slot count all mean
 * "probe again and overwrite".  (A slot append keeps SUSFS_HOOK_WORDS at the
 * same value whenever it stays inside the last word - without the slot-count
 * check such a cache would validate with the new bit clear and silently keep
 * the fallback backend.) */
#define PROBE_CACHE_PATH "/data/adb/susfs_probe_map"
#define PROBE_MAP_VERSION 2

struct probe_map_file {
	char magic[8];
	u32 version;
	u32 words;
	u32 kver_len;
	u32 reserved;
	char kver[64];
	u32 bits[SUSFS_HOOK_WORDS];
	u8 sha[32];
};

static int str_eq(const char *a, const char *b)
{
	u64 n = 0;

	while (a[n] && a[n] == b[n])
		n++;
	return a[n] == b[n];
}

/* struct new_utsname: sysname[65], nodename[65], release[65], version[65],
 * machine[65], domainname[65]; release starts at offset 130. */
static int probe_kver(char *out, u64 cap)
{
	char uts[390];
	u64 i;

	if (sys6(SYS_uname, (sysarg)uts, 0, 0, 0, 0, 0) < 0)
		return -1;
	for (i = 0; i + 1 < cap && i < 64 && uts[130 + i]; i++)
		out[i] = uts[130 + i];
	out[i] = 0;
	return 0;
}

/* @verify_sha = 0 is the user-supplied -P map: format-checked only. */
static int probe_map_load(const char *path, u32 *bits, char *kver,
			  u64 kver_cap, int verify_sha)
{
	struct probe_map_file m;
	static const char magic[8] = { 'S', 'U', 'S', 'F', 'S', 'M', 'A', 'P' };
	sysarg fd, r;
	u64 got = 0, i;

	fd = xopen(path, O_RDONLY);
	if (fd < 0)
		return -1;
	while (got < sizeof(m)) {
		r = sys6(SYS_read, fd, (sysarg)((u8 *)&m + got),
			 (sysarg)(sizeof(m) - got), 0, 0, 0);
		if (r <= 0)
			break;
		got += (u64)r;
	}
	sys6(SYS_close, fd, 0, 0, 0, 0, 0);
	if (got != sizeof(m))
		return -1;
	for (i = 0; i < 8; i++)
		if (m.magic[i] != magic[i])
			return -1;
	if (m.version != PROBE_MAP_VERSION || m.words != SUSFS_HOOK_WORDS ||
	    m.reserved != SUSFS_HOOK_SLOT_COUNT || m.kver_len > 64)
		return -1;
	if (verify_sha) {
		struct sha256_ctx c;
		u8 d[32];

		sha256_init(&c);
		sha256_update(&c, &m, sizeof(m) - 32);
		sha256_final(&c, d);
		for (i = 0; i < 32; i++)
			if (d[i] != m.sha[i])
				return -1;
	}
	for (i = 0; i < SUSFS_HOOK_WORDS; i++)
		bits[i] = m.bits[i];
	if (kver && kver_cap) {
		for (i = 0; i + 1 < kver_cap && i < 64 && m.kver[i]; i++)
			kver[i] = m.kver[i];
		kver[i] = 0;
	}
	return 0;
}

/* @with_sha = 0 leaves the digest zero: that is the ZIP-side map, sealed
 * later by the install step (-P without a path). */
static int probe_map_store(const char *path, const u32 *bits, const char *kver,
			   int with_sha)
{
	struct probe_map_file m;
	struct sha256_ctx c;
	static const char magic[8] = { 'S', 'U', 'S', 'F', 'S', 'M', 'A', 'P' };
	u8 d[32];
	u64 i, n = 0;
	sysarg fd;

	for (i = 0; i < sizeof(m); i++)
		((u8 *)&m)[i] = 0;
	for (i = 0; i < 8; i++)
		m.magic[i] = magic[i];
	m.version = PROBE_MAP_VERSION;
	m.words = SUSFS_HOOK_WORDS;
	m.reserved = SUSFS_HOOK_SLOT_COUNT;
	while (kver[n] && n < 64) {
		m.kver[n] = kver[n];
		n++;
	}
	m.kver_len = (u32)n;
	for (i = 0; i < SUSFS_HOOK_WORDS; i++)
		m.bits[i] = bits[i];
	sha256_init(&c);
	sha256_update(&c, &m, sizeof(m) - 32);
	sha256_final(&c, d);
	if (with_sha) {
		for (i = 0; i < 32; i++)
			m.sha[i] = d[i];
	}
	fd = sys6(SYS_openat, AT_FDCWD, (sysarg)path,
		  O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0);
	if (fd < 0)
		return -1;
	n = 0;
	while (n < sizeof(m)) {
		sysarg w = sys6(SYS_write, fd, (sysarg)((u8 *)&m + n),
				(sysarg)(sizeof(m) - n), 0, 0, 0);

		if (w <= 0)
			break;
		n += (u64)w;
	}
	sys6(SYS_close, fd, 0, 0, 0, 0, 0);
	return n == sizeof(m) ? 0 : -1;
}

/* Read a tracefs trace file and add its hits to the slot counters.  A whole parallel run is
 * larger than one chunk, so read until EOF and parse each chunk for every slot
 * (one read serves all slots, not one read per slot). */
static int count_trace_path(const char *trace_path)
{
	char needle[64];
	static char trace[65536];
	u64 i, n, j;
	sysarg fd;

	fd = xopen(trace_path, O_RDONLY);
	if (fd < 0)
		return -1;
	for (;;) {
		sysarg r = sys6(SYS_read, fd, (sysarg)trace, sizeof(trace),
				0, 0, 0);

		if (r <= 0)
			break;
		for (i = 0; i < PROBE_SLOT_COUNT; i++) {
			n = 0;
			for (j = 0; hit_probes[i].event[j]; j++)
				needle[n++] = hit_probes[i].event[j];
			needle[n++] = ':';
			needle[n] = 0;
			hit_probes[i].count +=
				(u32)count_sub(trace, (u64)r, needle, n);
		}
	}
	sys6(SYS_close, fd, 0, 0, 0, 0, 0);
	return 0;
}

#define PROBE_MAX_THREADS 12
#define PROBE_THREAD_STACK 16384

static u32 probe_threads = 1;	/* -t; 1 = single-threaded */
static u32 probe_worker_rounds = 1;	/* per-worker trigger rounds */

static u8 probe_thread_stacks[PROBE_MAX_THREADS][PROBE_THREAD_STACK]
	__attribute__((aligned(16)));
static volatile u32 probe_threads_done;
static const char *probe_thread_root;

/* clone(CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD): the child
 * starts on the new stack, i.e. its own C locals would be uninitialised stack,
 * so the entry is reached from this naked trampoline through x5 and ends with
 * exit(); the parent returns the clone result.  x5 survives the syscall (only
 * x0 carries the result). */
#if defined(__aarch64__)
static long __attribute__((naked))
probe_thread_start(void *stack_top, void (*entry)(void))
{
	__asm__ volatile(
		"mov x5, x1\n"
		"mov x1, x0\n"
		"mov x0, #0x0f00\n"		/* VM|FS|FILES|SIGHAND */
		"movk x0, #0x1, lsl #16\n"	/* ...|THREAD = 0x10f00 */
		"mov x2, xzr\n"
		"mov x3, xzr\n"
		"mov x4, xzr\n"
		"mov x8, #220\n"		/* __NR_clone */
		"svc #0\n"
		"cbnz x0, 1f\n"			/* parent: return the tid */
		"mov x29, xzr\n"
		"mov x30, xzr\n"
		"blr x5\n"			/* child: run the entry on its stack */
		"mov x0, xzr\n"
		"mov x8, #93\n"			/* __NR_exit: end this thread */
		"svc #0\n"
		"1: ret\n");
}
#else	/* host test build (tools/insmod_match_test.c includes this file) */
static long probe_thread_start(void *stack_top, void (*entry)(void))
{
	(void)stack_top;
	(void)entry;
	return -1;	/* no threads on the host build */
}
#endif

static void probe_worker(const char *root, u32 wid);

/* The thread's own stack identifies its slot range: clone() gives it that stack
 * and nothing else distinguishes the workers. */
#if defined(__aarch64__)
static u32 probe_current_wid(void)
{
	unsigned long sp;
	u32 i;

	__asm__ volatile("mov %0, sp" : "=r"(sp));
	for (i = 0; i < PROBE_MAX_THREADS; i++) {
		unsigned long lo = (unsigned long)&probe_thread_stacks[i][0];
		unsigned long hi = (unsigned long)&probe_thread_stacks[i][PROBE_THREAD_STACK];

		if (sp > lo && sp <= hi)
			return i;
	}
	return 0;
}
#else	/* host test build: no threads, no stack to identify */
static u32 probe_current_wid(void)
{
	return 0;
}
#endif

static void probe_thread_entry(void)
{
	u32 wid = probe_current_wid();

	probe_worker(probe_thread_root, wid);
	__sync_fetch_and_add(&probe_threads_done, 1);
	sys6(SYS_exit, 0, 0, 0, 0, 0, 0);
	for (;;)
		;
}

/* instances/pw<wid>/<leaf>; leaf "" gives the instance directory itself. */
static void probe_inst_path(char *dst, u64 cap, const char *root, u32 wid,
			    const char *leaf)
{
	char num[8];
	u64 n = 0, k = 0, i;
	u32 v = wid;
	const char *p;

	if (v == 0) {
		num[n++] = '0';
	} else {
		char tmp[8];
		u64 t = 0;

		while (v) {
			tmp[t++] = (char)('0' + v % 10);
			v /= 10;
		}
		for (i = 0; i < t; i++)
			num[n++] = tmp[t - 1 - i];
	}
	while (*root && k + 1 < cap)
		dst[k++] = *root++;
	p = "instances/pw";
	while (*p && k + 1 < cap)
		dst[k++] = *p++;
	for (i = 0; i < n && k + 1 < cap; i++)
		dst[k++] = num[i];
	if (k + 1 < cap)
		dst[k++] = '/';
	while (*leaf && k + 1 < cap)
		dst[k++] = *leaf++;
	if (k < cap)
		dst[k] = 0;
}

/* instances/pwN/events/kprobes/<event>/enable */
static void probe_inst_event(char *dst, u64 cap, const char *root, u32 wid,
			     const char *event)
{
	u64 k, i;
	const char *p = "/enable";

	probe_inst_path(dst, cap, root, wid, "events/kprobes/");
	for (k = 0; dst[k] && k + 1 < cap; k++)
		;
	for (i = 0; event[i] && k + 1 < cap; i++)
		dst[k++] = event[i];
	for (i = 0; p[i] && k + 1 < cap; i++)
		dst[k++] = p[i];
	if (k < cap)
		dst[k] = 0;
}

/* Arm a private instance (pw0) for the phases that trigger from one thread: it starts
 * with an empty buffer and its own tracing_on, so the system's trace and tracing_on are
 * never touched. */
static int probe_inst_arm(const char *root)
{
	char path[256], ep[320];
	u64 idx;

	probe_inst_path(path, sizeof(path), root, 0, "");
	(void)sys6(SYS_unlinkat, AT_FDCWD, (sysarg)path, AT_REMOVEDIR, 0, 0, 0);
	if (sys6(SYS_mkdirat, AT_FDCWD, (sysarg)path, 0755, 0, 0, 0) < 0)
		return -1;
	probe_inst_path(path, sizeof(path), root, 0, "trace");
	(void)clear_path(path);
	for (idx = 0; idx < PROBE_SLOT_COUNT; idx++) {
		probe_inst_event(ep, sizeof(ep), root, 0, hit_probes[idx].event);
		(void)write_path(ep, "1\n");
	}
	probe_inst_path(path, sizeof(path), root, 0, "tracing_on");
	(void)write_path(path, "1\n");
	return 0;
}

/* Stop and read the instance, optionally add its hits to the counters, then remove it. */
static void probe_inst_release(const char *root, int count)
{
	char path[256];

	probe_inst_path(path, sizeof(path), root, 0, "tracing_on");
	(void)write_path(path, "0\n");
	if (count) {
		probe_inst_path(path, sizeof(path), root, 0, "trace");
		(void)count_trace_path(path);
	}
	probe_inst_path(path, sizeof(path), root, 0, "");
	(void)sys6(SYS_unlinkat, AT_FDCWD, (sysarg)path, AT_REMOVEDIR, 0, 0, 0);
}

/* One read buffer per worker: the workers read different instances at the
 * same time, so a shared static buffer would race with itself. */

/* Each worker owns one tracefs instance (instances/pwN) with its own trace
 * buffer and tracing_on, so there is no global lock: workers trigger and read
 * their own instance in parallel.  The kprobe events are registered once in the
 * global kprobe_events; the instance enables the events of its slot range. */
/* A worker only triggers: every instance enables every slot's event, all
 * instances have tracing_on=1, so each worker's hits land in all instances and
 * the parent reads instance 0 once after the join (that buffer already covers
 * every trigger).  That is the "attach them all, trigger once" shape, made
 * parallel over the trigger rounds. */
static void probe_worker(const char *root, u32 wid)
{
	u32 r;

	(void)root;
	(void)wid;
	for (r = 0; r < probe_worker_rounds; r++)
		probe_trigger_cheap();
}

static int probe_hits(void)
{
	char root[128], path[256];
	u64 i, armed = 0;
	int rc = -1;

	if (probe_root(root, sizeof(root))) {
		o_put(P "probe: tracefs is not mounted; fallback stays the default\n");
		return -1;
	}
	o_put(P "probe: rounds=");
	o_dec(probe_rounds);
	o_put(" threads=");
	o_dec(probe_threads);
	o_put("\n");

	/* A slot that cannot be armed is not a probe failure: its bit simply stays 0
	 * while the other slots are still measured.  Only when nothing at all could be
	 * armed is the whole map dropped (fallback). */
	for (i = 0; i < sizeof(hit_probes) / sizeof(hit_probes[0]); i++) {
		if (probe_prepare(&hit_probes[i], root)) {
			o_put(P "probe: cannot install ");
			o_put(hit_probes[i].symbol);
			o_put("; slot stays 0\n");
			continue;
		}
		armed++;
	}
	if (!armed) {
		o_put(P "probe: no slot could be armed; fallback stays the default\n");
		goto out;
	}

	if (probe_threads > 1) {
		u32 i, started = 0, idx;
		char ep[320];

		/* Attach them all, trigger in parallel: every instance enables
		 * every slot's event and keeps tracing_on for the whole phase, so
		 * every worker's hits land in all instances; one read of
		 * instance 0 afterwards covers the whole run. */
		probe_worker_rounds = probe_rounds / probe_threads;
		if (!probe_worker_rounds)
			probe_worker_rounds = 1;
		probe_thread_root = root;
		probe_threads_done = 0;
		for (i = 0; i < probe_threads && i < PROBE_MAX_THREADS; i++) {
			probe_inst_path(path, sizeof(path), root, i, "");
			(void)sys6(SYS_unlinkat, AT_FDCWD, (sysarg)path,
				   AT_REMOVEDIR, 0, 0, 0);
			(void)sys6(SYS_mkdirat, AT_FDCWD, (sysarg)path, 0755,
				   0, 0, 0);
			probe_inst_path(path, sizeof(path), root, i, "trace");
			(void)clear_path(path);
			for (idx = 0; idx < PROBE_SLOT_COUNT; idx++) {
				probe_inst_event(ep, sizeof(ep), root, i,
						 hit_probes[idx].event);
				(void)write_path(ep, "1\n");
			}
			probe_inst_path(path, sizeof(path), root, i, "tracing_on");
			(void)write_path(path, "1\n");
		}
		for (i = 1; i < probe_threads; i++) {
			if (probe_thread_start(&probe_thread_stacks[i][PROBE_THREAD_STACK],
					       probe_thread_entry) < 0)
				break;
			started++;
		}
		probe_worker(root, 0);
		while (probe_threads_done < started)
			__sync_synchronize();
		for (i = 0; i < probe_threads && i < PROBE_MAX_THREADS; i++) {
			probe_inst_path(path, sizeof(path), root, i, "tracing_on");
			(void)write_path(path, "0\n");
		}
		/* Every instance holds the same triggers; read instance 0 once
		 * (one read serves every slot, not one read per slot). */
		probe_inst_path(path, sizeof(path), root, 0, "trace");
		(void)count_trace_path(path);
		o_put(P "probe: trigger threads=");
		o_dec(started + 1);
		o_put("\n");
		for (i = 0; i < probe_threads && i < PROBE_MAX_THREADS; i++) {
			probe_inst_path(path, sizeof(path), root, i, "");
			(void)sys6(SYS_unlinkat, AT_FDCWD, (sysarg)path,
				   AT_REMOVEDIR, 0, 0, 0);
		}
	}
	if (probe_threads <= 1) {
		u64 round;

		if (probe_inst_arm(root))
			goto out;
		for (round = 0; round < probe_rounds; round++) {
			probe_inst_path(path, sizeof(path), root, 0, "trace");
			(void)clear_path(path);
			probe_trigger_cheap();
			probe_inst_path(path, sizeof(path), root, 0, "trace");
			(void)count_trace_path(path);
		}
		probe_inst_release(root, 0);
	}

	/* Namespace/mount triggers are destructive to a private mount namespace
	 * only, so run them once after the repeated cheap triggers.  They too go
	 * through a private instance, never the system trace. */
	if (probe_inst_arm(root))
		goto out;
	probe_trigger_ns();
	probe_inst_release(root, 1);

	for (i = 0; i < sizeof(hit_probes) / sizeof(hit_probes[0]); i++) {
		o_put(P "probe ");
		o_put(hit_probes[i].symbol);
		o_put("=");
		o_dec(hit_probes[i].count);
		o_put("\n");
	}
	for (i = 0; i < SUSFS_HOOK_WORDS; i++)
		probe_bits[i] = 0;
	for (i = 0; i < sizeof(hit_probes) / sizeof(hit_probes[0]); i++) {
		u64 word = i / 32, bit = i % 32;

		if (!hit_probes[i].count)
			continue;
		if (word >= SUSFS_HOOK_WORDS)
			break;
		probe_bits[word] |= (u32)1 << bit;
	}
	o_flush();
	rc = 0;

out:
	for (i = 0; i < sizeof(hit_probes) / sizeof(hit_probes[0]); i++)
		probe_finish(&hit_probes[i], root);
	return rc;
}
/* Write probe_bits into the module's .data.susfs_hook_map.  The symbol lookup is
 * the same ELF .symtab the loader already validates; the map is in an allocated
 * PROGBITS section, so its file offset is section->sh_offset + (st_value - sh_addr).
 * ready is written last: a failed or partial patch leaves the default-0 map and
 * the module falls back to the current mechanisms. */
static int patch_hook_map(char *img, u64 size, struct elf64_shdr *shdrs,
			  u64 shnum, struct elf64_shdr *symtab,
			  struct elf64_shdr *strtab)
{
	const char name[] = "susfs_hook_map";
	u64 nsyms = symtab->sh_size / sizeof(struct elf64_sym);
	u64 i;

	for (i = 1; i < nsyms; i++) {
		struct elf64_sym *sym = (struct elf64_sym *)(img + symtab->sh_offset) + i;
		struct elf64_shdr *sec;
		struct loader_hook_map *map;
		u64 off, nlen = 0, j;

		if (sym->st_shndx == SHN_UNDEF || sym->st_shndx >= shnum ||
		    sym->st_name >= strtab->sh_size)
			continue;
		if (!s_eq_n(img + strtab->sh_offset + sym->st_name, name, sizeof(name) - 1))
			continue;
		j = strtab->sh_size - sym->st_name;
		while (nlen < j && img[strtab->sh_offset + sym->st_name + nlen])
			nlen++;
		if (nlen != sizeof(name) - 1)
			continue;
		sec = &shdrs[sym->st_shndx];
		if (sec->sh_type == SHT_NOBITS || !sec_in_image(sec, size))
			return -1;
		off = sec->sh_offset + (sym->st_value - sec->sh_addr);
		if (off > size || sizeof(*map) > size - off)
			return -1;
		map = (struct loader_hook_map *)(img + off);
		map->abi = SUSFS_HOOK_MAP_ABI;
		map->nbits = SUSFS_HOOK_SLOT_COUNT;
		for (j = 0; j < SUSFS_HOOK_WORDS; j++)
			map->bits[j] = probe_bits[j];
		__sync_synchronize();
		map->ready = SUSFS_HOOK_MAP_READY;
		o_put(P "hook map patched: ");
		for (j = SUSFS_HOOK_WORDS; j > 0; j--) {
			if (j != SUSFS_HOOK_WORDS)
				o_put(" ");
			o_hex(probe_bits[j - 1]);
		}
		o_put(" -> ");
		o_put(name);
		o_put("\n");
		o_flush();
		return 0;
	}
	return -1;
}

/* -------------------------------------------------------------------------- *
 * main                                                                        *
 * -------------------------------------------------------------------------- */

static void usage(void)
{
	o_put(P "usage: susfs_insmod [-v] <module.ko> [module-params ...]\n");
	o_put(P "       susfs_insmod -p [rounds] [-t [threads]] <module.ko> [module-params ...]\n");
	o_put(P "       susfs_insmod -P [map-file]\n");
	o_put(P "       -p probes every slot before the load (rounds default 100); a valid\n");
	o_put(P "          cache for this kernel release is reused, -t forces a fresh probe\n");
	o_put(P "       -t splits the probe triggers over threads (default 4, max 12; needs -p)\n");
	o_put(P "       -P only makes a map: with a path it probes and writes that file without\n");
	o_put(P "          a digest (ZIP side), without one it refreshes the cached map\n");
	o_flush();
	finish(2);
}

void insmod_main(long argc, char **argv);

void insmod_main(long argc, char **argv)
{
	static char params[4096];
	static char modname[256];
	static char modpath[320];
	struct elf64_ehdr *eh;
	struct elf64_shdr *shdrs;
	struct elf64_shdr *symtab = 0;
	struct elf64_shdr *strtab = 0;
	struct elf64_shdr *modinfo = 0;
	const char *shstr = 0;
	u64 shstr_size = 0;
	const char *path;
	char *img;
	sysarg size, img_ret, fd, ret;
	sysarg kmsg_fd = -1;
	u64 plen = 0;
	u64 u, nsyms, i;
	u32 resolved = 0, unresolved = 0, unresolved_weak = 0, unresolved_hard = 0;
	u32 listed = 0, bad_sym = 0;
	int retried = 0;
	int do_probe = 0;
	int probe_force = 0;
	const char *pn_path = 0;
	int pn_fill_sha = 0;

	/* ---- argv ---- */
	u = 1;
	/* -P [file]: map only, no module.  A path writes that map without a digest
	 * (ZIP side, sealed at install); no path refreshes the cached map. */
	if (u < (u64)argc && argv[u][0] == '-' && argv[u][1] == 'P' && argv[u][2] == 0) {
		u++;
		if (u < (u64)argc && argv[u][0] != '-')
			pn_path = argv[u++];
		else
			pn_fill_sha = 1;
		if (pn_fill_sha && u < (u64)argc)
			die("-P without a map file takes no further arguments", -22);
	}
	if (u < (u64)argc && argv[u][0] == '-' && argv[u][1] == 'p' && argv[u][2] == 0) {
		u32 rounds;

		do_probe = 1;
		u++;
		/* Optional count: -p N.  A module path that starts with digits still
		 * carries a '.' or '/', so parse_rounds() cannot swallow it. */
		if (u < (u64)argc && (rounds = parse_rounds(argv[u])) != 0) {
			probe_rounds = rounds;
			u++;
		}
	}
	if (u < (u64)argc && argv[u][0] == '-' && argv[u][1] == 'v' && argv[u][2] == 0) {
		verbose = 1;
		u++;
	}
	if (u < (u64)argc && argv[u][0] == '-' && argv[u][1] == 't' && argv[u][2] == 0) {
		u32 n;

		if (!do_probe)
			die("-t needs -p (the probe mode)", -22);
		probe_force = 1;
		u++;
		/* Optional count: -t [threads].  Without one, 4 threads; capped at
		 * PROBE_MAX_THREADS. */
		if (u < (u64)argc && (n = parse_rounds(argv[u])) != 0) {
			u++;
			if (n > PROBE_MAX_THREADS)
				n = PROBE_MAX_THREADS;
			probe_threads = n;
		} else {
			probe_threads = 4;
		}
	}
	if (pn_path || pn_fill_sha) {
		char kver[64];

		if (probe_hits()) {
			o_put(P "-P: probe failed\n");
			o_flush();
			finish(1);
		}
		if (probe_kver(kver, sizeof(kver)))
			kver[0] = 0;
		if (pn_path) {
			/* ZIP-side map: written without a digest, sealed at
			 * install time. */
			if (probe_map_store(pn_path, probe_bits, kver, 0)) {
				o_put(P "-P: cannot write the map file\n");
				o_flush();
				finish(1);
			}
			o_put(P "-P: wrote ");
			o_put(pn_path);
			o_put(" (no digest)\n");
		} else {
			/* -p without the module load: refresh the local cache. */
			if (probe_map_store(PROBE_CACHE_PATH, probe_bits, kver,
					    1)) {
				o_put(P "-P: cannot write the cache\n");
				o_flush();
				finish(1);
			}
			o_put(P "-P: refreshed " PROBE_CACHE_PATH "\n");
		}
		o_flush();
		finish(0);
	}
	if (u >= (u64)argc)
		usage();
	path = argv[u++];

	for (; u < (u64)argc; u++) {
		u64 alen = s_len(argv[u]);

		if (plen + (plen ? 1 : 0) + alen >= sizeof(params))
			die("module parameters too long (the kernel caps them at 4096 bytes)", -7);
		if (plen)
			params[plen++] = ' ';
		copy_n(params + plen, argv[u], alen);
		plen += alen;
	}
	params[plen] = 0;
	/* ---- map the module image read/write private ---- */
	fd = sys6(SYS_openat, AT_FDCWD, (sysarg)path, O_RDONLY, 0, 0, 0);
	if (fd < 0)
		die2("cannot open module", path, fd);
	size = sys6(SYS_lseek, fd, 0, SEEK_END, 0, 0, 0);
	if (size <= 0) {
		sys6(SYS_close, fd, 0, 0, 0, 0, 0);
		if (size == 0)
			die2("module is empty", path, -22);
		die2("cannot size module (lseek)", path, size);
	}
	img_ret = sys6(SYS_mmap, 0, size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
	sys6(SYS_close, fd, 0, 0, 0, 0, 0);
	if (img_ret < 0)
		die2("cannot mmap module", path, img_ret);
	img = (char *)img_ret;

	o_put(P "image ");
	o_put(path);
	o_put(" (");
	o_dec((u64)size);
	o_put(" bytes)\n");
	o_flush();

	/* ---- ELF header + section table ---- */
	eh = (struct elf64_ehdr *)img;
	if (size < (sysarg)sizeof(*eh) || eh->e_ident[0] != 0x7f || eh->e_ident[1] != 'E' ||
	    eh->e_ident[2] != 'L' || eh->e_ident[3] != 'F')
		die2("not an ELF file", path, -8);
	if (eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_ident[EI_DATA] != ELFDATA2LSB)
		die2("not ELF64 little-endian", path, -8);
	if (eh->e_machine != EM_AARCH64)
		die2("not an aarch64 module", path, -8);
	if (eh->e_shentsize != sizeof(struct elf64_shdr) || eh->e_shnum == 0 ||
	    eh->e_shoff == 0)
		die2("no usable section table", path, -8);
	/* Bound e_shoff first, then the table size: `e_shoff + shnum * 64 > size` wraps in u64 (a
	 * file with e_shoff = 2^64 - 64 and e_shnum = 1 passes it), and shdrs would then point
	 * outside the mapping - a read *and*, once the symbol table is rewritten, a write. */
	if (eh->e_shoff > (u64)size ||
	    (u64)eh->e_shnum > ((u64)size - eh->e_shoff) / sizeof(struct elf64_shdr))
		die2("section table outside the image", path, -8);
	shdrs = (struct elf64_shdr *)(img + eh->e_shoff);

	if (eh->e_shstrndx < eh->e_shnum) {
		struct elf64_shdr *s = &shdrs[eh->e_shstrndx];

		if (sec_in_image(s, (u64)size)) {
			shstr = img + s->sh_offset;
			shstr_size = s->sh_size;
		}
	}
	if (!shstr_size)
		die2("no section-name string table", path, -8);

	/* ---- locate .symtab (its sh_link is the string table) and .modinfo ---- */
	for (i = 0; i < eh->e_shnum; i++) {
		struct elf64_shdr *s = &shdrs[i];
		const char *name;

		if (s->sh_name >= shstr_size)
			continue;
		name = shstr + s->sh_name;
		if (s->sh_type == SHT_SYMTAB && !symtab)
			symtab = s;
		if (s->sh_type == SHT_PROGBITS && !modinfo && s_eq_n(name, ".modinfo", 9))
			modinfo = s;
	}
	if (!symtab)
		die2("no .symtab (stripped module?)", path, -8);
	if (symtab->sh_link >= eh->e_shnum)
		die2(".symtab has no string table (bad sh_link)", path, -8);
	strtab = &shdrs[symtab->sh_link];
	if (strtab->sh_type != SHT_STRTAB)
		die2(".symtab's sh_link is not a string table", path, -8);
	if (!sec_in_image(strtab, (u64)size) || !sec_in_image(symtab, (u64)size))
		die2("symbol table outside the image", path, -8);
	if (modinfo && !sec_in_image(modinfo, (u64)size))
		die2(".modinfo outside the image", path, -8);

	nsyms = symtab->sh_size / sizeof(struct elf64_sym);
	if (verbose) {
		o_put(P "ELF64 aarch64, ");
		o_dec(eh->e_shnum);
		o_put(" sections, .symtab holds ");
		o_dec(nsyms);
		o_put(" symbols (string table ");
		o_dec(strtab->sh_size);
		o_put(" bytes)\n");
		o_flush();
	}

	if (do_probe) {
		char cur[64] = "", cached[64] = "";
		int reuse = 0;

		if (probe_kver(cur, sizeof(cur)))
			cur[0] = 0;
		if (!probe_force &&
		    !probe_map_load(PROBE_CACHE_PATH, probe_bits, cached,
				    sizeof(cached), 1) &&
		    cur[0] && str_eq(cached, cur)) {
			o_put(P "probe: reusing the cached map for kernel ");
			o_put(cur);
			o_put("\n");
			reuse = 1;
		}
		if (!reuse) {
			int pr = probe_hits();

			if (pr) {
				o_put(P "probe failed; module map stays default-0 (fallback)\n");
				o_flush();
			} else if (probe_map_store(PROBE_CACHE_PATH, probe_bits,
						   cur, 1) == 0) {
				o_put(P "probe: map cached for kernel ");
				o_put(cur);
				o_put("\n");
			}
		}
		o_flush();
		{
			u32 w, any = 0;

			for (w = 0; w < SUSFS_HOOK_WORDS; w++)
				any |= probe_bits[w];
			if (!reuse && !any) {
				o_put(P "probe produced an empty map; module falls back\n");
				o_flush();
			}
		}
		if (patch_hook_map(img, (u64)size, shdrs, eh->e_shnum,
				   symtab, strtab)) {
			o_put(P "hook map symbol not found; module map stays default-0\n");
			o_flush();
		}
	}

	/* ---- collect the undefined symbols ---- */
	for (i = 1; i < nsyms; i++) {
		struct elf64_sym *sym = (struct elf64_sym *)(img + symtab->sh_offset) + i;
		const char *name;
		u64 nlen = 0;

		if (sym->st_shndx != SHN_UNDEF || sym->st_name == 0 ||
		    sym->st_name >= strtab->sh_size)
			continue;
		name = img + strtab->sh_offset + sym->st_name;
		while (nlen < strtab->sh_size - sym->st_name && name[nlen])
			nlen++;
		if (!nlen)
			continue;
		if (nundef >= MAX_UNDEF)
			die("too many undefined symbols for this tool", -7);
		undefs[nundef].name = name;
		undefs[nundef].sym = sym;
		undefs[nundef].len = (u32)nlen;
		undefs[nundef].bind = (u8)(sym->st_info >> 4);
		undefs[nundef].resolved = 0;
		/* A duplicate name in .symtab would resolve both entries through the
		 * same name lookup, so there is nothing to deduplicate here. */
		nundef++;
	}

	o_put(P "undefined symbols: ");
	o_dec(nundef);
	o_put("\n");
	o_flush();
	if (!nundef) {
		o_put(P "nothing to resolve; the kernel will look the symbols up itself\n");
		o_flush();
	}

	/* ---- rewrite them from /proc/kallsyms ---- */
	kptr_relax();
	if (nundef) {
		sysarg m = resolve_symbols();

		if (m < 0)
			die("cannot read /proc/kallsyms", m);
		if (!ks_lines)
			die("no symbol records parsed from /proc/kallsyms", -8);
		if (!ks_addr) {
			o_put(P "all ");
			o_dec(ks_zero);
			o_put(" kallsyms records printed a zero address (kptr_restrict); "
			      "refusing to load a module with zero addresses\n");
			o_flush();
			finish(13);	/* EACCES */
		}
		if (verbose) {
			o_put(P "kallsyms: ");
			o_dec(ks_lines);
			o_put(" records, ");
			o_dec(ks_addr);
			o_put(" with a real address, ");
			o_dec(ks_zero);
			o_put(" zero, ");
			o_dec(ks_abs_type);
			o_put(" absolute (a/A, skipped), ");
			o_dec(ks_dotted);
			o_put(" dotted names (skipped), ");
			o_dec(ks_module);
			o_put(" module symbols (skipped)\n");
			o_flush();
		}

		for (i = 0; i < nundef; i++) {
			if (!undefs[i].resolved) {
				bad_sym++;
				continue;
			}
			if (verbose) {
				o_put(P "  ");
				o_putn(undefs[i].name, undefs[i].len);
				o_put(" = ");
				o_hex(undefs[i].sym->st_value);
				o_put("  (SHN_ABS)\n");
				o_flush();
			}
		}
	}

	resolved = nundef - bad_sym;
	for (i = 0; i < nundef; i++) {
		if (undefs[i].resolved)
			continue;
		unresolved++;
		if (undefs[i].bind == STB_WEAK)
			unresolved_weak++;
		else
			unresolved_hard++;
	}

	o_put(P "resolved ");
	o_dec(resolved);
	o_put("/");
	o_dec(nundef);
	o_put("; unresolved ");
	o_dec(unresolved);
	if (unresolved) {
		o_put(" (");
		o_dec(unresolved_hard);
		o_put(" strong -> the load will fail with \"Unknown symbol\", ");
		o_dec(unresolved_weak);
		o_put(" weak -> tolerated by the kernel)");
	}
	o_put("\n");
	o_flush();

	if (unresolved) {
		o_put(P "unresolved names:");
		for (i = 0; i < nundef && listed < MAX_LISTED; i++) {
			if (undefs[i].resolved)
				continue;
			o_put(" ");
			o_putn(undefs[i].name, undefs[i].len);
			listed++;
		}
		if (unresolved > listed)
			o_put(" ...");
		o_put("\n");
		o_flush();
	}

	/* ---- module name, for the /sys/module check after the load ---- */
	{
		char *val;
		u64 vlen = 0;

		if (modinfo && modinfo_lookup(img + modinfo->sh_offset, modinfo->sh_size,
					      "name", &val, &vlen) == 0) {
			if (vlen >= sizeof(modname))
				vlen = sizeof(modname) - 1;
			copy_n(modname, val, vlen);
			modname[vlen] = 0;
		} else {
			/* fall back to the file's basename minus ".ko" */
			u64 n = 0, start = 0, l = s_len(path);

			for (i = 0; i < l; i++) {
				if (path[i] == '/')
					start = i + 1;
			}
			for (i = start; i < l && n < sizeof(modname) - 1; i++)
				modname[n++] = path[i];
			if (n > 3 && modname[n - 3] == '.' && modname[n - 2] == 'k' &&
			    modname[n - 1] == 'o')
				n -= 3;
			modname[n] = 0;
		}
	}

	/* ---- open the record device before the first attempt ---- */
	kmsg_fd = kmsg_open();
	if (kmsg_fd < 0) {
		o_put(P "note: no /dev/kmsg or /proc/kmsg (errno ");
		o_dec((u64)(-kmsg_fd));
		o_put(") - a failed load will not show the kernel's reason\n");
		o_flush();
	}

	/* init_module(2) ---- */
	o_put(P "init_module(");
	o_dec((u64)size);
	o_put(" bytes, ");
	o_dec(resolved);
	o_put(" symbols absolutized, params \"");
	o_put(params);
	o_put("\")\n");
	o_flush();

	/* param_values is NEVER NULL, not even with no parameters: load_module() calls
	 * strndup_user(uargs, ...) unconditionally (5.15 kernel/module.c:4046), and
	 * strndup_user(NULL) is -EFAULT.  ksud passes a CStr for the same reason.  The
	 * buffer below is static and always NUL-terminated, so "" is a valid argument. */
	ret = sys6(SYS_init_module, (sysarg)img, (sysarg)size,
		   (sysarg)params, 0, 0, 0);

	if (ret < 0) {
		u64 vlen = 0;
		const char *req;
		sysarg e = -ret;

		o_put(P "init_module failed: errno ");
		o_dec((u64)e);
		if (errname(e)[0]) {
			o_put(" (");
			o_put(errname(e));
			o_put(")");
		}
		o_put("\n");
		o_flush();
		if (resolved < nundef) {
			o_put(P "the kernel will report the names it could not resolve\n");
			o_flush();
		}
		kmsg_read_new(kmsg_fd);
		kmsg_report();

		req = kmsg_required_vermagic(&vlen);
		if (!req) {
			/* No vermagic complaint: do not invent one.  The kernel's own
			 * records above are the reason. */
			o_put(P "no \"version magic ... should be ...\" in the kernel log: "
			      "not patching the vermagic\n");
			o_flush();
			if (kmsg_fd >= 0)
				sys6(SYS_close, kmsg_fd, 0, 0, 0, 0, 0);
			finish((int)e);
		}

		{
			char *val = 0;
			u64 vlen_old = 0;
			u64 j;

			o_put(P "kernel requires vermagic \"");
			o_putn(req, vlen);
			o_put("\"\n");
			o_flush();

			if (!modinfo ||
			    modinfo_lookup(img + modinfo->sh_offset, modinfo->sh_size,
					   "vermagic", &val, &vlen_old) < 0 || !val) {
				o_put(P "no vermagic= entry in .modinfo: cannot patch it\n");
				o_flush();
				if (kmsg_fd >= 0)
					sys6(SYS_close, kmsg_fd, 0, 0, 0, 0, 0);
				finish((int)e);
			}

			o_put(P "vermagic slot is ");
			o_dec(vlen_old);
			o_put(" bytes, required value is ");
			o_dec(vlen);
			o_put(" bytes\n");
			o_flush();

			if (vlen <= vlen_old) {
				copy_n(val, req, vlen);
				for (j = vlen; j < vlen_old; j++)
					val[j] = 0;	/* next_string() skips NUL padding */
			} else {
				/* The value does not fit and the section must not grow.
				 * Keep the REQUIRED value's tail: with CONFIG_MODVERSIONS
				 * the kernel compares only the part after the first space
				 * (same_magic()), and the version prefix is exactly the
				 * part that legitimately differs between builds. */
				copy_n(val, req + (vlen - vlen_old), vlen_old);
				o_put(P "warning: required vermagic is longer than the slot; "
				      "truncated its head, kept the tail\n");
				o_flush();
			}

			o_put(P "patched .modinfo vermagic in place (");
			o_dec(vlen_old);
			o_put(" bytes, section length unchanged); retrying\n");
			o_flush();
		}

		retried = 1;
		ret = sys6(SYS_init_module, (sysarg)img, (sysarg)size,
			   (sysarg)params, 0, 0, 0);
		if (ret < 0) {
			sysarg e2 = -ret;

			o_put(P "init_module failed again after the vermagic fixup: errno ");
			o_dec((u64)e2);
			if (errname(e2)[0]) {
				o_put(" (");
				o_put(errname(e2));
				o_put(")");
			}
			o_put("\n");
			o_flush();
			kmsg_read_new(kmsg_fd);
			kmsg_report();
			if (kmsg_fd >= 0)
				sys6(SYS_close, kmsg_fd, 0, 0, 0, 0, 0);
			finish((int)e2);
		}
	}

	if (kmsg_fd >= 0)
		sys6(SYS_close, kmsg_fd, 0, 0, 0, 0, 0);

	/* ---- self-check: is the module there? ---- */
	{
		sysarg d;
		u64 n = 0;

		for (i = 0; i < sizeof("/sys/module/") - 1; i++)
			modpath[n++] = "/sys/module/"[i];
		for (i = 0; modname[i] && n < sizeof(modpath) - 1; i++)
			modpath[n++] = modname[i];
		modpath[n] = 0;

		o_put(P "loaded (vermagic fixup ");
		o_put(retried ? "used" : "not needed");
		o_put("); checking ");
		o_put(modpath);
		o_put("\n");
		o_flush();

		d = sys6(SYS_openat, AT_FDCWD, (sysarg)modpath, O_RDONLY, 0, 0, 0);
		if (d >= 0) {
			sys6(SYS_close, d, 0, 0, 0, 0, 0);
			o_put(P "OK: ");
			o_put(modpath);
			o_put(" exists\n");
		} else {
			o_put(P "WARNING: init_module returned 0 but ");
			o_put(modpath);
			o_put(" is not openable (errno ");
			o_dec((u64)(-d));
			o_put(")\n");
		}
		o_flush();
	}

	finish(0);
}

#if !defined(SUSFS_INSMOD_HOSTTEST)
/* Built with the NDK now, so the C runtime owns the entry point: keep the
 * hand-written syscall helpers, but let bionic's crt call main(). */
int main(int argc, char **argv)
{
	insmod_main((long)argc, argv);
	return 0;
}
#endif
