// SPDX-License-Identifier: GPL-2.0-only
/*
 * Minimal keepalive writer for susfs_watchdog.ko, no libc.
 * Usage: susfs_watchdog_hit [seconds] [interval_ms]
 */
typedef long s64;
#define SYS_openat 56
#define SYS_write 64
#define SYS_close 57
#define SYS_nanosleep 101
#define SYS_exit 93
#define AT_FDCWD (-100)
#define O_WRONLY 1

static long sc4(long n, long a, long b, long c, long d)
{
	register long x8 __asm__("x8") = n;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory", "cc");
	return x0;
}

static long atoi_s(const char *s)
{
	long v = 0;
	while (*s >= '0' && *s <= '9')
		v = v * 10 + (*s++ - '0');
	return v;
}

int hit_main(long argc, char **argv)
{
	long secs = argc > 1 ? atoi_s(argv[1]) : 10;
	long ms = argc > 2 ? atoi_s(argv[2]) : 1000;
	long fd, i;
	long ts[2];

	if (secs <= 0) secs = 10;
	if (ms <= 0) ms = 1000;
	fd = sc4(SYS_openat, AT_FDCWD, (long)"/proc/susfs_strict_watchdog_hit", O_WRONLY, 0);
	if (fd < 0)
		return 2;
	ts[0] = ms / 1000;
	ts[1] = (ms % 1000) * 1000000L;
	for (i = 0; i < secs * 1000 / ms; i++) {
		sc4(SYS_write, fd, (long)"1\n", 2, 0);
		sc4(SYS_nanosleep, (long)ts, 0, 0, 0);
	}
	sc4(SYS_close, fd, 0, 0, 0);
	return 0;
}

__asm__(
".text\n"
".global _start\n"
".type _start,%function\n"
"_start:\n"
"	mov	x29, #0\n"
"	ldr	x0, [sp]\n"
"	add	x1, sp, #8\n"
"	bl	hit_main\n"
"	mov	x8, #93\n"
"	svc	#0\n"
);
