// SPDX-License-Identifier: GPL-2.0-only
/* High-concurrency mount_mnt path-syscall stress, freestanding for QEMU/device. */
typedef unsigned long u64;
typedef long s64;

#define SYS_write 64
#define SYS_exit 93
#define SYS_close 57
#define SYS_openat 56
#define SYS_openat2 437
#define SYS_newfstatat 79
#define SYS_statx 291
#define SYS_readlinkat 78
#define SYS_faccessat 48
#define SYS_execveat 281
#define SYS_clone 220
#define SYS_wait4 260
#define SYS_getpid 172
#define SYS_setuid 146
#define SYS_setgid 144
#define SYS_reboot 142

#define AT_FDCWD (-100)
#define SIGCHLD 17
#define O_RDONLY 0
#define R_OK 4
#define ENOENT 2
#define EINVAL 22
#define EFAULT 14

struct open_how { u64 flags, mode, resolve; };

static s64 sc6(s64 n, s64 a, s64 b, s64 c, s64 d, s64 e, s64 f)
{
	register s64 x0 asm("x0") = a;
	register s64 x1 asm("x1") = b;
	register s64 x2 asm("x2") = c;
	register s64 x3 asm("x3") = d;
	register s64 x4 asm("x4") = e;
	register s64 x5 asm("x5") = f;
	register s64 x8 asm("x8") = n;

	asm volatile("svc #0" : "+r"(x0)
		     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
		     : "memory");
	return x0;
}

static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void puts(const char *s) { sc6(SYS_write, 1, (s64)s, (s64)slen(s), 0, 0, 0); }

/* Separate writer to avoid the tiny buffer above being altered by puts(). */
static void dec(long v)
{
	char b[32]; int i = 0;
	if (v < 0) { sc6(SYS_write, 1, (s64)"-", 1, 0, 0, 0); v = -v; }
	if (!v) { sc6(SYS_write, 1, (s64)"0", 1, 0, 0, 0); return; }
	while (v && i < 30) { b[i++] = '0' + (v % 10); v /= 10; }
	while (i) { char c = b[--i]; sc6(SYS_write, 1, (s64)&c, 1, 0, 0, 0); }
}

static long atoi2(const char *s)
{
	long v = 0;
	while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
	return v;
}

static int worker_loop(long loops)
{
	int fail = 0;
	struct open_how how = { 0, 0, 0 };
	char st[256], stx[256], link[256];
	long i, rc;

	for (i = 0; i < loops; i++) {
		rc = sc6(SYS_openat, AT_FDCWD, (s64)"/init", O_RDONLY, 0, 0, 0);
		if (rc < 0) fail++; else sc6(SYS_close, rc, 0, 0, 0, 0, 0);

		rc = sc6(SYS_newfstatat, AT_FDCWD, (s64)"/init", (s64)st, 0, 0, 0);
		if (rc) fail++;

		rc = sc6(SYS_statx, AT_FDCWD, (s64)"/init", 0, 0x7ff, (s64)stx, 0);
		if (rc) fail++;

		rc = sc6(SYS_faccessat, AT_FDCWD, (s64)"/init", R_OK, 0, 0, 0);
		if (rc) fail++;

		rc = sc6(SYS_readlinkat, AT_FDCWD, (s64)"/proc/self/exe",
			 (s64)link, 256, 0, 0);
		if (rc < 0) fail++;

		rc = sc6(SYS_openat2, AT_FDCWD, (s64)"/init", (s64)&how, 24, 0, 0);
		if (rc < 0) fail++; else sc6(SYS_close, rc, 0, 0, 0, 0, 0);

		/* Failing execveat probe: must return ENOENT, never hang. */
		rc = sc6(SYS_execveat, AT_FDCWD,
			 (s64)"/proc/self/susfs_stress_absent", 0, 0, 0, 0);
		if (rc != -ENOENT) fail++;

		/* Invalid-argument paths: exercise arg validation, no page touch. */
		rc = sc6(SYS_openat, AT_FDCWD, (s64)"/init", 0x410000, 0600, 0, 0);
		if (rc != -EINVAL) fail++;
		rc = sc6(SYS_statx, AT_FDCWD, (s64)"/init", 0x80000000L, 0,
			 (s64)stx, 0);
		if (rc != -EINVAL) fail++;
		rc = sc6(SYS_faccessat, AT_FDCWD, (s64)"/init", 0x80000000L, 0, 0, 0);
		if (rc != -EINVAL) fail++;
		rc = sc6(SYS_readlinkat, AT_FDCWD, (s64)"/init", (s64)link, 0, 0, 0);
		if (rc != -EINVAL) fail++;
		rc = sc6(SYS_openat2, AT_FDCWD, (s64)"/init", 0, 24, 0, 0);
		if (rc != -EFAULT) fail++;
	}
	return fail;
}

__attribute__((used)) int stress_main(long argc, char **argv)
{
	long workers = argc > 1 ? atoi2(argv[1]) : 64;
	long loops = argc > 2 ? atoi2(argv[2]) : 2000;
	long i, pids[256], active = 0, fail = 0;
	struct { unsigned char enabled; int err; } hm = { 1, 0 };
	long rc;

	if (workers < 1) workers = 1;
	if (workers > 256) workers = 256;
	if (loops < 1) loops = 1;

	/* Enable SUS_MOUNT hide for app callers, like preread_rules. */
	rc = sc6(SYS_reboot, 0xDEADBEEF, 0xFAFAFAFA, 0x55561, (s64)&hm, 0, 0);
	puts("stress: sus_mount enable rc="); dec(rc);
	puts(" err="); dec(hm.err); puts("\n");

	(void)sc6(SYS_setgid, 10000, 0, 0, 0, 0, 0);
	(void)sc6(SYS_setuid, 10000, 0, 0, 0, 0, 0);

	for (i = 0; i < workers; i++) {
		rc = sc6(SYS_clone, SIGCHLD, 0, 0, 0, 0, 0);
		if (rc == 0) {
			int wf = worker_loop(loops);
			sc6(SYS_exit, wf ? 1 : 0, 0, 0, 0, 0, 0);
		}
		if (rc > 0) pids[active++] = rc;
	}
	for (i = 0; i < active; i++) {
		int status = 0;
		long got = sc6(SYS_wait4, -1, (s64)&status, 0, 0, 0, 0);
		(void)got;
		if (status) fail++;
	}
	puts("STRESS workers="); dec(workers);
	puts(" loops="); dec(loops);
	puts(" children="); dec(active);
	puts(" failed_children="); dec(fail);
	puts("\n");
	return fail ? 1 : 0;
}

__asm__(
".text\n"
".global _start\n"
".type _start,%function\n"
"_start:\n"
"	mov	x29, #0\n"
"	ldr	x0, [sp]\n"
"	add	x1, sp, #8\n"
"	bl	stress_main\n"
"	mov	x8, #93\n"
"	svc	#0\n"
);
