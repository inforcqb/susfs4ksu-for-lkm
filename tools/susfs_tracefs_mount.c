// SPDX-License-Identifier: GPL-2.0-only
/* Minimal tracefs mount helper for QEMU bring-up (no libc). */
typedef long s64;
#define SYS_mkdirat 34
#define SYS_mount 40
#define SYS_exit 93
#define AT_FDCWD (-100)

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

static long sc5(long n, long a, long b, long c, long d, long e)
{
	register long x8 __asm__("x8") = n;
	register long x0 __asm__("x0") = a;
	register long x1 __asm__("x1") = b;
	register long x2 __asm__("x2") = c;
	register long x3 __asm__("x3") = d;
	register long x4 __asm__("x4") = e;
	__asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory", "cc");
	return x0;
}

int mount_main(long argc, char **argv)
{
	/* mount(const char *source, const char *target, const char *fstype,
	 *       unsigned long flags, const void *data) */
	sc4(SYS_mkdirat, AT_FDCWD, (long)"/sys/kernel/tracing", 0755, 0);
	return sc5(SYS_mount, (long)"tracefs", (long)"/sys/kernel/tracing",
		   (long)"tracefs", 0, 0) < 0 ? 1 : 0;
}

__asm__(
".text\n"
".global _start\n"
".type _start,%function\n"
"_start:\n"
"	mov	x29, #0\n"
"	ldr	x0, [sp]\n"
"	add	x1, sp, #8\n"
"	bl	mount_main\n"
"	mov	x8, #93\n"
"	svc	#0\n"
);
