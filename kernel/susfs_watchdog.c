// SPDX-License-Identifier: GPL-2.0-only
/*
 * susfs_watchdog.c - independent strict hit watchdog for SUSFS bring-up.
 *
 * This module is deliberately separate from susfs_guard_lkm: a lockup inside
 * the target module's loader/init path happens before that module could start
 * a watchdog thread of its own.  Load this module first, then start the
 * userspace keepalive writer (tools/susfs_strict_watchdog.sh).
 *
 * The watchdog is best-effort recovery.  A normal kernel thread cannot run if
 * its own CPU is stuck with interrupts disabled; the hardware watchdog/NMI is
 * the final fallback.  It never tries to delete_module() itself.
 */
#include <linux/kernel.h>
#include <linux/version.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/kthread.h>
#include <linux/sched.h>
#include <uapi/linux/sched/types.h>
#include <linux/sched/rt.h>
#include <linux/cpu.h>
#include <linux/cpumask.h>
#include <linux/delay.h>
#include <linux/ktime.h>
#include <linux/jiffies.h>
#include <linux/atomic.h>
#include <linux/completion.h>
#include <linux/wait.h>
#include <linux/smp.h>
#include <linux/irq_work.h>
#include <asm/irq_regs.h>
#include <asm/ptrace.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/namei.h>
#include <linux/kmsg_dump.h>
#include <linux/kmod.h>
#include <linux/fcntl.h>
#include <linux/stat.h>

#define WD_NODE_NAME "susfs_strict_watchdog_hit"
#define WD_VERSION "strict-watchdog-v1"

/* cpu_down/cpu_up are internal CPU-hotplug entry points in the GKI trees;
 * they are present in kallsyms and filled by the loader. */
extern int cpu_down(unsigned int cpu);
extern int cpu_up(unsigned int cpu);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) && \
    LINUX_VERSION_CODE < KERNEL_VERSION(6, 2, 0)
struct device;
extern struct device *get_cpu_device(unsigned int cpu);
extern int cpu_device_up(struct device *dev);
#endif

static int watchdog_cpu = -1;
module_param(watchdog_cpu, int, 0644);
MODULE_PARM_DESC(watchdog_cpu, "CPU for the watchdog; -1 selects the highest online CPU");

static int watchdog_timeout_ms = 30000;
module_param(watchdog_timeout_ms, int, 0644);
MODULE_PARM_DESC(watchdog_timeout_ms, "miss tolerance in milliseconds (default 30000)");

static int watchdog_panic = 0;
module_param(watchdog_panic, int, 0644);
MODULE_PARM_DESC(watchdog_panic, "panic on recovery failure (default 0 for bring-up)");

static int watchdog_offline_cpus = 1;
module_param(watchdog_offline_cpus, int, 0644);
MODULE_PARM_DESC(watchdog_offline_cpus, "offline non-watchdog CPUs on timeout (0 skips hotplug)");

static int watchdog_test_mode = 0;
module_param(watchdog_test_mode, int, 0644);
MODULE_PARM_DESC(watchdog_test_mode, "QEMU bring-up: offline=0, panic=1, timeout=5000ms");

static int watchdog_helper_timeout_ms = 5000;
module_param(watchdog_helper_timeout_ms, int, 0644);
MODULE_PARM_DESC(watchdog_helper_timeout_ms, "bounded wait for cpu_down/cpu_up/rmmod helper");

static char *watchdog_target = "susfs_guard_lkm";
module_param(watchdog_target, charp, 0444);
MODULE_PARM_DESC(watchdog_target, "target module name passed to rmmod");

static char *watchdog_log_path = "/data/local/tmp/susfs_strict_watchdog.log";
module_param(watchdog_log_path, charp, 0444);
MODULE_PARM_DESC(watchdog_log_path, "pre-opened diagnostic log file");

static atomic64_t wd_last_hit_ns = ATOMIC64_INIT(0);
static atomic_t wd_fired = ATOMIC_INIT(0);
static atomic64_t wd_hits = ATOMIC64_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(wd_wait);
static struct task_struct *wd_task;
static struct proc_dir_entry *wd_proc;
static struct file *wd_filp;
static u64 wd_timeout_ns;
static int wd_cpu = -1;

static int wd_cpu_cmd;
#define WD_CPU_CMD_NONE 0
#define WD_CPU_CMD_DOWN 1
#define WD_CPU_CMD_UP   2
static DECLARE_WAIT_QUEUE_HEAD(wd_cpu_wait);
static DECLARE_COMPLETION(wd_cpu_done);
static struct task_struct *wd_cpu_task;
static atomic_t wd_cpu_fail = ATOMIC_INIT(0);
static atomic_t wd_cpu_busy = ATOMIC_INIT(0);
static cpumask_t wd_downed_mask;

static int wd_unload_cmd;
static DECLARE_WAIT_QUEUE_HEAD(wd_unload_wait);
static DECLARE_COMPLETION(wd_unload_done);
static struct task_struct *wd_unload_task;
static int wd_unload_ret;
static atomic_t wd_unload_busy = ATOMIC_INIT(0);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
extern void arch_trigger_cpumask_backtrace(const cpumask_t *mask, int exclude_cpu);
static DECLARE_WAIT_QUEUE_HEAD(wd_nmi_wait);
static DECLARE_COMPLETION(wd_nmi_done);
static struct task_struct *wd_nmi_task;
static atomic_t wd_nmi_cmd = ATOMIC_INIT(0);
static atomic_t wd_nmi_busy = ATOMIC_INIT(0);

static int wd_nmi_helper_fn(void *data)
{
	while (!kthread_should_stop()) {
		wait_event_interruptible(wd_nmi_wait,
					 atomic_read(&wd_nmi_cmd) || kthread_should_stop());
		if (kthread_should_stop())
			break;
		if (!atomic_xchg(&wd_nmi_cmd, 0))
			continue;
		arch_trigger_cpumask_backtrace(cpu_online_mask, wd_cpu);
		atomic_set(&wd_nmi_busy, 0);
		complete(&wd_nmi_done);
	}
	return 0;
}

static int wd_try_nmi(int timeout_ms)
{
	unsigned long left;

	if (atomic_cmpxchg(&wd_nmi_busy, 0, 1))
		return -EBUSY;
	reinit_completion(&wd_nmi_done);
	atomic_set(&wd_nmi_cmd, 1);
	wake_up_interruptible(&wd_nmi_wait);
	left = wait_for_completion_timeout(&wd_nmi_done,
					   msecs_to_jiffies(timeout_ms));
	if (!left)
		return -ETIMEDOUT;
	atomic_set(&wd_nmi_busy, 0);
	return 0;
}
#else
static int wd_try_nmi(int timeout_ms)
{
	return -EOPNOTSUPP;
}
#endif

struct wd_reg_capture {
	struct pt_regs regs;
	call_single_data_t csd;
	int ready;
	int valid;
};
static struct wd_reg_capture wd_caps[NR_CPUS];
static struct irq_work wd_self_work;

static void wd_capture_ipi(void *info)
{
	struct wd_reg_capture *c = info;
	struct pt_regs *regs = get_irq_regs();

	if (!regs)
		regs = task_pt_regs(current);
	if (regs) {
		memcpy(&c->regs, regs, sizeof(c->regs));
		WRITE_ONCE(c->valid, 1);
	}
	smp_store_release(&c->ready, 1);
}

static void wd_print_regs(int cpu, const struct pt_regs *r)
{
	pr_emerg("susfs_watchdog: regs cpu%d pc=%016llx pstate=%016llx sp=%016llx\n",
		 cpu, (unsigned long long)r->pc, (unsigned long long)r->pstate,
		 (unsigned long long)r->sp);
	pr_emerg("susfs_watchdog: regs cpu%d x0=%016llx x1=%016llx x2=%016llx x3=%016llx x4=%016llx x5=%016llx x6=%016llx x7=%016llx\n",
		 cpu, (unsigned long long)r->regs[0], (unsigned long long)r->regs[1],
		 (unsigned long long)r->regs[2], (unsigned long long)r->regs[3],
		 (unsigned long long)r->regs[4], (unsigned long long)r->regs[5],
		 (unsigned long long)r->regs[6], (unsigned long long)r->regs[7]);
	pr_emerg("susfs_watchdog: regs cpu%d x8=%016llx x9=%016llx x10=%016llx x11=%016llx x12=%016llx x13=%016llx x14=%016llx x15=%016llx\n",
		 cpu, (unsigned long long)r->regs[8], (unsigned long long)r->regs[9],
		 (unsigned long long)r->regs[10], (unsigned long long)r->regs[11],
		 (unsigned long long)r->regs[12], (unsigned long long)r->regs[13],
		 (unsigned long long)r->regs[14], (unsigned long long)r->regs[15]);
	pr_emerg("susfs_watchdog: regs cpu%d x16=%016llx x17=%016llx x18=%016llx x19=%016llx x20=%016llx x21=%016llx x22=%016llx x23=%016llx\n",
		 cpu, (unsigned long long)r->regs[16], (unsigned long long)r->regs[17],
		 (unsigned long long)r->regs[18], (unsigned long long)r->regs[19],
		 (unsigned long long)r->regs[20], (unsigned long long)r->regs[21],
		 (unsigned long long)r->regs[22], (unsigned long long)r->regs[23]);
	pr_emerg("susfs_watchdog: regs cpu%d x24=%016llx x25=%016llx x26=%016llx x27=%016llx x28=%016llx x29=%016llx x30=%016llx\n",
		 cpu, (unsigned long long)r->regs[24], (unsigned long long)r->regs[25],
		 (unsigned long long)r->regs[26], (unsigned long long)r->regs[27],
		 (unsigned long long)r->regs[28], (unsigned long long)r->regs[29],
		 (unsigned long long)r->regs[30]);
}

static void wd_self_work_fn(struct irq_work *work)
{
	wd_capture_ipi(&wd_caps[wd_cpu]);
}

static void wd_capture_regs(void)
{
	int cpu;

	for_each_online_cpu(cpu) {
		struct wd_reg_capture *c = &wd_caps[cpu];
		unsigned long deadline;

		memset(c, 0, sizeof(*c));
		c->csd.func = wd_capture_ipi;
		c->csd.info = c;
		smp_wmb();
		if (cpu == wd_cpu) {
			if (!irq_work_queue_on(&wd_self_work, (unsigned int)cpu)) {
				pr_emerg("susfs_watchdog: regs cpu%d no self irq_work\n", cpu);
				continue;
			}
			goto wait_ready;
		}
		if (smp_call_function_single_async((unsigned int)cpu, &c->csd) != 0) {
			pr_emerg("susfs_watchdog: regs cpu%d no IPI (queue failed)\n", cpu);
			continue;
		}
wait_ready:
		deadline = jiffies + msecs_to_jiffies(200);
		while (!smp_load_acquire(&c->ready) && time_before(jiffies, deadline))
			cpu_relax();
		if (!smp_load_acquire(&c->ready))
			pr_emerg("susfs_watchdog: regs cpu%d no IPI response\n", cpu);
	}
	for_each_online_cpu(cpu) {
		if (READ_ONCE(wd_caps[cpu].valid))
			wd_print_regs(cpu, &wd_caps[cpu].regs);
		else
			pr_emerg("susfs_watchdog: regs cpu%d unavailable\n", cpu);
	}
}

/* ---- keepalive node ---- */

static ssize_t wd_hit_write(struct file *file, const char __user *buf,
			    size_t count, loff_t *ppos)
{
	char c;

	if (!count)
		return -EINVAL;
	if (copy_from_user(&c, buf, 1))
		return -EFAULT;
	if (c != '1')
		return -EINVAL;
	atomic64_set(&wd_last_hit_ns, (s64)ktime_get_ns());
	atomic64_inc(&wd_hits);
	wake_up_interruptible_all(&wd_wait);
	return count;
}

static const struct proc_ops wd_proc_ops = {
	.proc_write = wd_hit_write,
};

/* ---- CPU hotplug helper: bounded wait in the watchdog thread ---- */

static int wd_cpu_helper_fn(void *data)
{
	int cpu;

	while (!kthread_should_stop()) {
		int cmd;

		wait_event_interruptible(wd_cpu_wait,
					 READ_ONCE(wd_cpu_cmd) || kthread_should_stop());
		if (kthread_should_stop())
			break;
		cmd = READ_ONCE(wd_cpu_cmd);
		if (!cmd)
			continue;
		WRITE_ONCE(wd_cpu_cmd, WD_CPU_CMD_NONE);

		if (cmd == WD_CPU_CMD_DOWN) {
			if (!watchdog_offline_cpus) {
				pr_warn("susfs_watchdog: cpu_down skipped by parameter\n");
				complete(&wd_cpu_done);
				continue;
			}
			for_each_online_cpu(cpu) {
				int rc;

				if (cpu == wd_cpu || cpu == 0)
					continue;
				rc = cpu_down((unsigned int)cpu);
				if (rc) {
					/* CPU0 is normally not offlinable: expected, not fatal. */
					pr_warn("susfs_watchdog: cpu_down(%d) = %d\n",
						cpu, rc);
					atomic_set(&wd_cpu_fail, 1);
				} else {
					cpumask_set_cpu(cpu, &wd_downed_mask);
				}
			}
		} else if (cmd == WD_CPU_CMD_UP) {
			if (!watchdog_offline_cpus) {
				complete(&wd_cpu_done);
				continue;
			}
			for_each_cpu(cpu, &wd_downed_mask) {
				int rc;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) && \
    LINUX_VERSION_CODE < KERNEL_VERSION(6, 2, 0)
				{
					struct device *dev = get_cpu_device((unsigned int)cpu);
					rc = dev ? cpu_device_up(dev) : -ENODEV;
				}
#else
				rc = cpu_up((unsigned int)cpu);
#endif

				if (rc) {
					pr_err("susfs_watchdog: cpu_up(%d) = %d\n", cpu, rc);
					atomic_set(&wd_cpu_fail, 1);
				}
			}
			cpumask_clear(&wd_downed_mask);
		}
		atomic_set(&wd_cpu_busy, 0);
		complete(&wd_cpu_done);
	}
	return 0;
}

static int wd_run_cpu_cmd(int cmd, int timeout_ms)
{
	unsigned long left;

	if (atomic_cmpxchg(&wd_cpu_busy, 0, 1))
		return -EBUSY;
	atomic_set(&wd_cpu_fail, 0);
	if (cmd == WD_CPU_CMD_DOWN)
		cpumask_clear(&wd_downed_mask);
	reinit_completion(&wd_cpu_done);
	WRITE_ONCE(wd_cpu_cmd, cmd);
	wake_up_interruptible(&wd_cpu_wait);
	left = wait_for_completion_timeout(&wd_cpu_done,
					   msecs_to_jiffies(timeout_ms));
	if (!left)
		return -ETIMEDOUT;
	left = atomic_read(&wd_cpu_fail) ? -EIO : 0;
	atomic_set(&wd_cpu_busy, 0);
	return left;
}

/* ---- target module unload helper ---- */

static int wd_unload_helper_fn(void *data)
{
	while (!kthread_should_stop()) {
		char *argv[4];
		char *envp[2];

		wait_event_interruptible(wd_unload_wait,
					 READ_ONCE(wd_unload_cmd) || kthread_should_stop());
		if (kthread_should_stop())
			break;
		if (!READ_ONCE(wd_unload_cmd))
			continue;
		WRITE_ONCE(wd_unload_cmd, 0);

		argv[0] = (char *)"/system/bin/rmmod";
		argv[1] = watchdog_target;
		argv[2] = NULL;
		envp[0] = (char *)"PATH=/sbin:/system/bin:/system/xbin";
		envp[1] = NULL;
		wd_unload_ret = call_usermodehelper(argv[0], argv, envp,
						    UMH_WAIT_PROC);
		if (!wd_unload_ret && find_module(watchdog_target))
			wd_unload_ret = -EBUSY;
		atomic_set(&wd_unload_busy, 0);
		complete(&wd_unload_done);
	}
	return 0;
}

static int wd_run_unload(int timeout_ms)
{
	unsigned long left;

	if (atomic_cmpxchg(&wd_unload_busy, 0, 1))
		return -EBUSY;
	reinit_completion(&wd_unload_done);
	WRITE_ONCE(wd_unload_cmd, 1);
	wake_up_interruptible(&wd_unload_wait);
	left = wait_for_completion_timeout(&wd_unload_done,
					   msecs_to_jiffies(timeout_ms));
	if (!left)
		return -ETIMEDOUT;
	left = wd_unload_ret ? wd_unload_ret : 0;
	atomic_set(&wd_unload_busy, 0);
	return (int)left;
}

/* ---- timeout handling ---- */

static void wd_handle_timeout(void)
{
	int fail = 0;
	int cpu_down_rc;
	int unload_rc;
	int cpu_up_rc;

	if (atomic_cmpxchg(&wd_fired, 0, 1))
		return;
	pr_emerg("susfs_watchdog: keepalive timeout on CPU%d, hits=%llu\n",
		 wd_cpu, (unsigned long long)atomic64_read(&wd_hits));

	if (wd_try_nmi(watchdog_helper_timeout_ms))
		pr_warn("susfs_watchdog: NMI backtrace unavailable/failed\n");
	wd_capture_regs();
	/* Preserve the kernel log first: CPU hotplug and rmmod may block. */
	kmsg_dump(KMSG_DUMP_PANIC);

	if (wd_filp) {
		loff_t pos = 0;
		static const char msg[] =
			"susfs_watchdog: keepalive timeout; dumping kernel log\n";
		ssize_t n = kernel_write(wd_filp, msg, sizeof(msg) - 1, &pos);

		if (n <= 0 || vfs_fsync(wd_filp, 0)) {
			pr_err("susfs_watchdog: log write/fsync failed (%zd)\n", n);
			fail = 1;
		} else {
			msleep(2000);
		}
	} else {
		pr_err("susfs_watchdog: log file unavailable\n");
		fail = 1;
	}

	cpu_down_rc = wd_run_cpu_cmd(WD_CPU_CMD_DOWN, watchdog_helper_timeout_ms);
	if (cpu_down_rc) {
		pr_err("susfs_watchdog: cpu_down helper rc=%d\n", cpu_down_rc);
		fail = 1;
	}

	unload_rc = wd_run_unload(watchdog_helper_timeout_ms);
	if (unload_rc) {
		pr_err("susfs_watchdog: rmmod %s helper rc=%d\n",
		       watchdog_target, unload_rc);
		fail = 1;
	}

	/* Do not signal UP while a DOWN helper may still own wd_downed_mask. */
	if (cpu_down_rc != -ETIMEDOUT && cpu_down_rc != -EBUSY) {
		cpu_up_rc = wd_run_cpu_cmd(WD_CPU_CMD_UP, watchdog_helper_timeout_ms);
		if (cpu_up_rc) {
			pr_err("susfs_watchdog: cpu_up helper rc=%d\n", cpu_up_rc);
			fail = 1;
		}
	} else {
		cpu_up_rc = -ETIMEDOUT;
		fail = 1;
	}

	if (fail) {
		pr_emerg("susfs_watchdog: recovery failed (panic=%d)\n", watchdog_panic);
		if (watchdog_panic)
			panic("susfs_watchdog: recovery failed (cpu_down=%d unload=%d cpu_up=%d)\n",
			      cpu_down_rc, unload_rc, cpu_up_rc);
	}
	/* Start a new grace period; do not retrigger immediately with the old
	 * timestamp while panic=0. A future timeout still requires another miss. */
	atomic64_set(&wd_last_hit_ns, (s64)ktime_get_ns());
	atomic_set(&wd_fired, 0);
}

/* ---- watchdog thread: pinned to wd_cpu, RT FIFO ---- */

static int wd_thread_fn(void *data)
{
	struct sched_param sp = { .sched_priority = MAX_RT_PRIO - 1 };
	int rc;
	extern int sysctl_sched_rt_runtime;

	rc = sched_setscheduler_nocheck(current, SCHED_FIFO, &sp);
	if (rc)
		pr_warn("susfs_watchdog: sched_setscheduler_nocheck rc=%d\n", rc);
	rc = set_cpus_allowed_ptr(current, cpumask_of(wd_cpu));
	if (rc)
		pr_warn("susfs_watchdog: set_cpus_allowed_ptr(%d) rc=%d\n", wd_cpu, rc);
	if (READ_ONCE(sysctl_sched_rt_runtime) != -1)
		pr_warn("susfs_watchdog: sched_rt_runtime_us=%d; set -1 to disable RT throttling\n",
			READ_ONCE(sysctl_sched_rt_runtime));
	pr_info("susfs_watchdog: thread cpu=%d timeout_ms=%d panic=%d target=%s\n",
		wd_cpu, watchdog_timeout_ms, watchdog_panic, watchdog_target);

	while (!kthread_should_stop()) {
		u64 last = (u64)atomic64_read(&wd_last_hit_ns);
		u64 deadline = last + wd_timeout_ns;
		u64 now = ktime_get_ns();

		if (now >= deadline) {
			wd_handle_timeout();
			continue;
		}
		wait_event_interruptible_hrtimeout(wd_wait,
			kthread_should_stop() ||
			(u64)atomic64_read(&wd_last_hit_ns) != last,
			ns_to_ktime(deadline - now));
	}
	return 0;
}

static int wd_pick_cpu(void)
{
	int cpu;

	if (watchdog_cpu >= 0) {
		if (watchdog_cpu >= nr_cpu_ids || !cpu_online((unsigned int)watchdog_cpu))
			return -EINVAL;
		return watchdog_cpu;
	}
	for (cpu = nr_cpu_ids - 1; cpu > 0; cpu--) {
		if (cpu_online((unsigned int)cpu))
			return cpu;
	}
	return cpu_online(0) ? 0 : -ENODEV;
}

static int __init susfs_watchdog_init(void)
{
	int rc;

	if (watchdog_test_mode) {
		watchdog_offline_cpus = 0;
		watchdog_panic = 1;
		watchdog_timeout_ms = 5000;
	}
	if (watchdog_timeout_ms < 1000)
		watchdog_timeout_ms = 1000;
	if (watchdog_timeout_ms > 600000)
		watchdog_timeout_ms = 600000;
	wd_timeout_ns = (u64)watchdog_timeout_ms * 1000000ULL;

	wd_cpu = wd_pick_cpu();
	if (wd_cpu < 0) {
		pr_err("susfs_watchdog: no online watchdog CPU\n");
		return wd_cpu;
	}
	atomic64_set(&wd_last_hit_ns, (s64)ktime_get_ns());
	cpumask_clear(&wd_downed_mask);
	init_irq_work(&wd_self_work, wd_self_work_fn);

	wd_proc = proc_create(WD_NODE_NAME, 0600, NULL, &wd_proc_ops);
	if (!wd_proc) {
		pr_err("susfs_watchdog: proc_create failed\n");
		return -ENOMEM;
	}
	wd_filp = filp_open(watchdog_log_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (IS_ERR(wd_filp)) {
		pr_warn("susfs_watchdog: cannot open %s (%ld), trying /tmp fallback\n",
			watchdog_log_path, PTR_ERR(wd_filp));
		wd_filp = filp_open("/tmp/susfs_strict_watchdog.log",
				    O_WRONLY | O_CREAT | O_APPEND, 0644);
		if (IS_ERR(wd_filp)) {
			pr_warn("susfs_watchdog: fallback log open failed (%ld)\n",
				PTR_ERR(wd_filp));
			wd_filp = NULL;
		}
	}

	wd_cpu_task = kthread_run(wd_cpu_helper_fn, NULL, "susfs_wd_cpu");
	if (IS_ERR(wd_cpu_task)) {
		rc = PTR_ERR(wd_cpu_task);
		wd_cpu_task = NULL;
		goto fail;
	}
	wd_unload_task = kthread_run(wd_unload_helper_fn, NULL, "susfs_wd_unload");
	if (IS_ERR(wd_unload_task)) {
		rc = PTR_ERR(wd_unload_task);
		wd_unload_task = NULL;
		goto fail;
	}
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	wd_nmi_task = kthread_run(wd_nmi_helper_fn, NULL, "susfs_wd_nmi");
	if (IS_ERR(wd_nmi_task)) {
		rc = PTR_ERR(wd_nmi_task);
		wd_nmi_task = NULL;
		goto fail;
	}
#endif
	wd_task = kthread_create_on_cpu(wd_thread_fn, NULL, (unsigned int)wd_cpu,
					"susfs_watchdog");
	if (IS_ERR(wd_task)) {
		rc = PTR_ERR(wd_task);
		wd_task = NULL;
		goto fail;
	}
	wake_up_process(wd_task);
	pr_info("susfs_watchdog: armed (%s), node /proc/%s\n", WD_VERSION, WD_NODE_NAME);
	return 0;

fail:
	if (wd_task)
		kthread_stop(wd_task);
	if (wd_unload_task)
		kthread_stop(wd_unload_task);
	if (wd_cpu_task)
		kthread_stop(wd_cpu_task);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	if (wd_nmi_task)
		kthread_stop(wd_nmi_task);
#endif
	if (wd_filp)
		filp_close(wd_filp, NULL);
	if (wd_proc)
		proc_remove(wd_proc);
	return rc;
}

static void __exit susfs_watchdog_exit(void)
{
	if (wd_proc)
		proc_remove(wd_proc);
	if (wd_task)
		kthread_stop(wd_task);
	if (wd_unload_task)
		kthread_stop(wd_unload_task);
	if (wd_cpu_task)
		kthread_stop(wd_cpu_task);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	if (wd_nmi_task)
		kthread_stop(wd_nmi_task);
#endif
	if (wd_filp)
		filp_close(wd_filp, NULL);
	pr_info("susfs_watchdog: exited\n");
}

module_init(susfs_watchdog_init);
module_exit(susfs_watchdog_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Independent strict hit watchdog for SUSFS bring-up");
