// SPDX-License-Identifier: GPL-2.0-only
/*
 * susfs_debug_dump.c - debug build diagnostics for the mount_mnt branch.
 *
 * Every debug_dump_interval_ms it writes the complete kernel log ring buffer,
 * all online CPUs' pt_regs (x0..x30, pc, sp, pstate), and kernel memory stats
 * to a pre-opened file.  It does not dump physical RAM: copying gigabytes of
 * RAM to /sdcard every 10 seconds would make the device unusable.  The log
 * buffer + per-CPU registers are the periodic snapshot; a physical-RAM dump
 * needs a panic/ramoops/crashdump backend.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/version.h>
#include <linux/kthread.h>
#include <linux/sched.h>
#include <linux/smp.h>
#include <linux/irq_work.h>
#include <linux/delay.h>
#include <linux/ktime.h>
#include <linux/jiffies.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/namei.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <linux/slab.h>
#include <linux/kmsg_dump.h>
#include <linux/kmod.h>
#include <linux/fcntl.h>
#include <linux/stat.h>
#include <asm/irq_regs.h>
#include <asm/ptrace.h>

#include "susfs_debug_dump.h"

#define DBG_KBUF_SIZE (1024 * 1024)

static int debug_dump_enabled = 1;
module_param(debug_dump_enabled, int, 0644);

static int debug_dump_interval_ms = 10000;
module_param(debug_dump_interval_ms, int, 0644);

static char *debug_dump_path = "/sdcard/xxx/xxx.log";
module_param(debug_dump_path, charp, 0444);

static struct task_struct *dbg_task;
static struct file *dbg_filp;
static char *dbg_kbuf;
static struct kmsg_dumper dbg_dumper;
static bool dbg_dumper_registered;

struct dbg_cap {
	struct pt_regs regs;
	call_single_data_t csd;
	int ready;
	int valid;
};
static struct dbg_cap dbg_caps[NR_CPUS];
static struct irq_work dbg_self_work;

static void dbg_kmsg_cb(struct kmsg_dumper *dumper, enum kmsg_dump_reason reason)
{
	(void)dumper;
	(void)reason;
}

static void dbg_write(const void *buf, size_t len)
{
	loff_t pos;

	if (!dbg_filp || !len)
		return;
	pos = i_size_read(file_inode(dbg_filp));
	(void)kernel_write(dbg_filp, buf, len, &pos);
}

static void dbg_write_str(const char *s)
{
	dbg_write(s, strlen(s));
}

static void dbg_capture_ipi(void *info)
{
	struct dbg_cap *c = info;
	struct pt_regs *regs = get_irq_regs();

	if (regs) {
		memcpy(&c->regs, regs, sizeof(c->regs));
		WRITE_ONCE(c->valid, 1);
	}
	smp_store_release(&c->ready, 1);
}

static void dbg_self_work_fn(struct irq_work *work)
{
	int cpu = smp_processor_id();

	(void)work;
	dbg_capture_ipi(&dbg_caps[cpu]);
}

static void dbg_print_regs(int cpu, const struct pt_regs *r)
{
	char line[256];

	scnprintf(line, sizeof(line),
		  "regs cpu%d pc=%016llx pstate=%016llx sp=%016llx\n",
		  cpu, (unsigned long long)r->pc,
		  (unsigned long long)r->pstate,
		  (unsigned long long)r->sp);
	dbg_write_str(line);
	scnprintf(line, sizeof(line),
		  "regs cpu%d x0=%016llx x1=%016llx x2=%016llx x3=%016llx x4=%016llx x5=%016llx x6=%016llx x7=%016llx\n",
		  cpu, (unsigned long long)r->regs[0],
		  (unsigned long long)r->regs[1],
		  (unsigned long long)r->regs[2],
		  (unsigned long long)r->regs[3],
		  (unsigned long long)r->regs[4],
		  (unsigned long long)r->regs[5],
		  (unsigned long long)r->regs[6],
		  (unsigned long long)r->regs[7]);
	dbg_write_str(line);
	scnprintf(line, sizeof(line),
		  "regs cpu%d x8=%016llx x9=%016llx x10=%016llx x11=%016llx x12=%016llx x13=%016llx x14=%016llx x15=%016llx\n",
		  cpu, (unsigned long long)r->regs[8],
		  (unsigned long long)r->regs[9],
		  (unsigned long long)r->regs[10],
		  (unsigned long long)r->regs[11],
		  (unsigned long long)r->regs[12],
		  (unsigned long long)r->regs[13],
		  (unsigned long long)r->regs[14],
		  (unsigned long long)r->regs[15]);
	dbg_write_str(line);
	scnprintf(line, sizeof(line),
		  "regs cpu%d x16=%016llx x17=%016llx x18=%016llx x19=%016llx x20=%016llx x21=%016llx x22=%016llx x23=%016llx\n",
		  cpu, (unsigned long long)r->regs[16],
		  (unsigned long long)r->regs[17],
		  (unsigned long long)r->regs[18],
		  (unsigned long long)r->regs[19],
		  (unsigned long long)r->regs[20],
		  (unsigned long long)r->regs[21],
		  (unsigned long long)r->regs[22],
		  (unsigned long long)r->regs[23]);
	dbg_write_str(line);
	scnprintf(line, sizeof(line),
		  "regs cpu%d x24=%016llx x25=%016llx x26=%016llx x27=%016llx x28=%016llx x29=%016llx x30=%016llx\n",
		  cpu, (unsigned long long)r->regs[24],
		  (unsigned long long)r->regs[25],
		  (unsigned long long)r->regs[26],
		  (unsigned long long)r->regs[27],
		  (unsigned long long)r->regs[28],
		  (unsigned long long)r->regs[29],
		  (unsigned long long)r->regs[30]);
	dbg_write_str(line);
}

static void dbg_dump_regs(void)
{
	int cpu;

	for_each_online_cpu(cpu) {
		struct dbg_cap *c = &dbg_caps[cpu];
		unsigned long deadline;

		memset(c, 0, sizeof(*c));
		c->csd.func = dbg_capture_ipi;
		c->csd.info = c;
		if (cpu == smp_processor_id()) {
			init_irq_work(&dbg_self_work, dbg_self_work_fn);
			if (!irq_work_queue_on(&dbg_self_work, cpu))
				continue;
		} else {
			if (smp_call_function_single_async(cpu, &c->csd) != 0)
				continue;
		}
		deadline = jiffies + msecs_to_jiffies(100);
		while (!smp_load_acquire(&c->ready) &&
		       time_before(jiffies, deadline))
			cpu_relax();
		if (smp_load_acquire(&c->ready) && READ_ONCE(c->valid))
			dbg_print_regs(cpu, &c->regs);
		else
			dbg_write_str("regs unavailable\n");
	}
}

static void dbg_dump_proc_file(const char *path)
{
	struct file *f;
	char *buf;
	loff_t pos = 0;
	ssize_t n;

	f = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(f))
		return;
	buf = kmalloc(4096, GFP_KERNEL);
	if (!buf) {
		filp_close(f, NULL);
		return;
	}
	while ((n = kernel_read(f, buf, 4096, &pos)) > 0)
		dbg_write(buf, (size_t)n);
	kfree(buf);
	filp_close(f, NULL);
}

static void dbg_dump_once(void)
{
	char head[128];
	size_t len = 0;

	scnprintf(head, sizeof(head),
		  "\n===== susfs debug dump %llu ns =====\n",
		  (unsigned long long)ktime_get_ns());
	dbg_write_str(head);

	/* Complete kernel log ring buffer. */
	if (dbg_kbuf) {
		kmsg_dump_rewind(&dbg_dumper);
		len = 0;
		if (kmsg_dump_get_buffer(&dbg_dumper, true, dbg_kbuf,
					 DBG_KBUF_SIZE, &len) && len)
			dbg_write(dbg_kbuf, len);
	}

	/* All online CPUs: x0..x30, pc, sp, pstate. */
	dbg_write_str("\n--- per-cpu registers ---\n");
	dbg_dump_regs();

	/* Kernel memory / slab statistics. */
	dbg_write_str("\n--- /proc/meminfo ---\n");
	dbg_dump_proc_file("/proc/meminfo");
	dbg_write_str("\n--- /proc/vmstat ---\n");
	dbg_dump_proc_file("/proc/vmstat");
	dbg_write_str("\n--- /proc/slabinfo ---\n");
	dbg_dump_proc_file("/proc/slabinfo");
	dbg_write_str("\n===== end debug dump =====\n");

	if (dbg_filp)
		(void)vfs_fsync(dbg_filp, 0);
}

static int dbg_thread_fn(void *data)
{
	(void)data;
	while (!kthread_should_stop()) {
		dbg_dump_once();
		if (kthread_should_stop())
			break;
		msleep_interruptible(debug_dump_interval_ms);
	}
	return 0;
}

static void dbg_mkdir_parent(void)
{
	char *argv[] = { (char *)"/system/bin/mkdir", (char *)"mkdir",
			 (char *)"-p", (char *)"/sdcard/xxx", NULL };
	char *envp[] = { (char *)"PATH=/system/bin:/system/xbin:/sbin", NULL };

	(void)call_usermodehelper(argv[0], argv, envp, UMH_WAIT_PROC);
}

int susfs_debug_dump_start(void)
{
	if (!debug_dump_enabled)
		return 0;
	if (debug_dump_interval_ms < 1000)
		debug_dump_interval_ms = 1000;

	dbg_kbuf = vmalloc(DBG_KBUF_SIZE);
	if (!dbg_kbuf)
		pr_warn("susfs_guard_lkm: debug dump kbuf alloc failed\n");

	dbg_dumper.dump = dbg_kmsg_cb;
	if (kmsg_dump_register(&dbg_dumper))
		pr_warn("susfs_guard_lkm: debug kmsg_dumper register failed\n");
	else
		dbg_dumper_registered = true;

	dbg_mkdir_parent();
	dbg_filp = filp_open(debug_dump_path,
			     O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (IS_ERR(dbg_filp)) {
		pr_warn("susfs_guard_lkm: debug log open %s failed (%ld)\n",
			debug_dump_path, PTR_ERR(dbg_filp));
		dbg_filp = NULL;
		return -EIO;
	}
	init_irq_work(&dbg_self_work, dbg_self_work_fn);

	dbg_task = kthread_run(dbg_thread_fn, NULL, "susfs_debug_dump");
	if (IS_ERR(dbg_task)) {
		dbg_task = NULL;
		pr_warn("susfs_guard_lkm: debug dump thread failed\n");
		filp_close(dbg_filp, NULL);
		dbg_filp = NULL;
		return -EIO;
	}
	pr_info("susfs_guard_lkm: debug dump -> %s every %dms\n",
		debug_dump_path, debug_dump_interval_ms);
	return 0;
}

void susfs_debug_dump_stop(void)
{
	if (dbg_task) {
		kthread_stop(dbg_task);
		dbg_task = NULL;
	}
	if (dbg_filp) {
		filp_close(dbg_filp, NULL);
		dbg_filp = NULL;
	}
	if (dbg_kbuf) {
		vfree(dbg_kbuf);
		dbg_kbuf = NULL;
	}
	if (dbg_dumper_registered) {
		kmsg_dump_unregister(&dbg_dumper);
		dbg_dumper_registered = false;
	}
}
