#!/usr/bin/env python3
"""Write a SYNTHETIC file in /proc/syscall_monitor format (for testing / demo
when the kernel module can't be loaded). Not real data - say so if you show it.

    python3 gen_demo.py                       # -> demo_proc.txt
    python3 collector.py --source demo_proc.txt --once --db demo.db
"""
import random
import time

random.seed(7)
MINUTES = 40
NORMAL = ["/etc/ld.so.cache", "/usr/lib64/libc.so.6", "/etc/localtime",
          "/home/user/project/main.c", "/home/user/project/Makefile",
          "/usr/share/locale/locale.alias", "/proc/self/maps", "/etc/nsswitch.conf"]
EXECS = ["/usr/bin/ls", "/usr/bin/git", "/usr/bin/gcc", "/usr/bin/python3", "/usr/bin/make"]
PIDS = [2101, 2150, 2188, 2203, 2240, 2299, 2310, 2377]

now_ms = int(time.time() * 1000)
start = now_ms - MINUTES * 60_000
events = []  # (ts, pid, uid, syscall, path)

for m in range(MINUTES):
    t0 = start + m * 60_000
    for _ in range(random.randint(20, 60)):
        events.append((t0 + random.randint(0, 59_999), random.choice(PIDS), 1000,
                       "openat", random.choice(NORMAL)))
    for _ in range(random.randint(1, 6)):
        events.append((t0 + random.randint(0, 59_999), random.choice(PIDS), 1000,
                       "execve", random.choice(EXECS)))

# Injected anomaly at minute 30: dropper in /tmp, then reads secrets.
t0 = start + 30 * 60_000
for i in range(40):
    pid = 5000 + i
    t = t0 + i * 1200
    events.append((t, pid, 1000, "execve", f"/tmp/.x{i}/payload"))
    events.append((t + 200, pid, 1000, "openat", "/etc/shadow"))
    events.append((t + 400, pid, 1000, "openat", "/home/user/.ssh/id_rsa"))
    for k in range(8):
        events.append((t + 500 + k, pid, 1000, "openat", f"/tmp/.x{i}/chunk{k}"))

events.sort()
with open("demo_proc.txt", "w") as f:
    f.write(f"{'TIMESTAMP_MS':<12} {'PID':<8} {'UID':<10} {'SYSCALL':<16} PATH\n")
    f.write("-" * 64 + "\n")
    for ts, pid, uid, sc, path in events:
        f.write(f"{ts:<12} {pid:<8} {uid:<10} {sc:<16} {path}\n")
print(f"wrote demo_proc.txt ({len(events)} synthetic events)")
