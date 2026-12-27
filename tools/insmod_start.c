/* Minimal raw entry for the freestanding susfs_insmod.c (QEMU/Linux test). */
extern int main(int argc, char **argv);

__asm__(
".text\n"
".global _start\n"
".type _start,%function\n"
"_start:\n"
"	mov	x29, #0\n"
"	ldr	x0, [sp]\n"
"	add	x1, sp, #8\n"
"	bl	main\n"
"	mov	x8, #93\n"
"	svc	#0\n"
);
