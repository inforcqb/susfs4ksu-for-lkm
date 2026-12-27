#!/system/bin/sh
# Run as root:  sh /data/local/tmp/susfs-strict-watchdog.sh
# Open the proc fd once (no per-hit openat through the target's path hooks),
# then write "1" every 20 seconds.
# Before starting, disable RT throttling on the target:
#   echo -1 > /proc/sys/kernel/sched_rt_runtime_us
NODE="${1:-/proc/susfs_strict_watchdog_hit}"
INTERVAL="${2:-20}"

while true; do
    if exec 3>"$NODE" 2>/dev/null; then
        break
    fi
    sleep 1
done

while true; do
    printf '1\n' >&3 2>/dev/null || true
    sleep "$INTERVAL"
done
