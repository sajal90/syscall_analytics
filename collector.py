#!/usr/bin/env python3
"""Poll /proc/syscall_monitor and load the events into SQLite.

    python3 collector.py                       # live, Ctrl-C to stop
    python3 collector.py --source demo_proc.txt --once --db demo.db
"""
import argparse
import os
import sqlite3
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
RING_SIZE = 512  # LOG_ENTRIES in syscall_monitor.c


def parse_line(line):
    """'TS PID UID SYSCALL PATH' -> (ts_ms, pid, uid, syscall, path).

    Returns None for the header, the separator line and anything malformed.
    maxsplit=4 keeps paths that contain spaces intact.
    """
    parts = line.rstrip("\n").split(None, 4)
    if len(parts) < 4 or not parts[0].isdigit():
        return None
    try:
        ts_ms, pid, uid = int(parts[0]), int(parts[1]), int(parts[2])
    except ValueError:
        return None
    path = parts[4] if len(parts) == 5 else ""
    return ts_ms, pid, uid, parts[3], path


def connect(db_path):
    conn = sqlite3.connect(db_path)
    conn.executescript((HERE / "schema.sql").read_text())
    return conn


def ingest(conn, lines, skip_pid=None):
    """Insert parsed events, ignoring duplicates.

    Returns (parsed, kept, inserted):
      parsed   - valid event lines in this snapshot
      kept     - after dropping our own PID (the collector's own file/DB
                 accesses would otherwise be logged by the module too)
      inserted - rows that were actually new
    """
    parsed = [r for r in map(parse_line, lines) if r]
    kept = [r for r in parsed if r[1] != skip_pid]
    before = conn.total_changes
    conn.executemany(
        "INSERT OR IGNORE INTO events (ts_ms, pid, uid, syscall, path) "
        "VALUES (?, ?, ?, ?, ?)",
        kept,
    )
    conn.commit()
    return len(parsed), len(kept), conn.total_changes - before


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--db", default=str(HERE / "syscalls.db"))
    ap.add_argument("--source", default="/proc/syscall_monitor")
    ap.add_argument("--interval", type=float, default=0.5,
                    help="seconds between polls (default 0.5)")
    ap.add_argument("--once", action="store_true", help="read once and exit")
    args = ap.parse_args()

    conn = connect(args.db)
    me = os.getpid()
    first = True
    total = 0
    try:
        while True:
            try:
                with open(args.source, errors="replace") as f:
                    lines = f.readlines()
            except FileNotFoundError:
                sys.exit(f"{args.source} not found - is the module loaded? (make load)")
            parsed, kept, inserted = ingest(conn, lines, skip_pid=me)
            total += inserted
            if inserted:
                print(f"[{time.strftime('%H:%M:%S')}] snapshot={parsed} new={inserted} total={total}")
            # Every row new while the buffer is full => the ring wrapped between polls.
            if not first and parsed >= RING_SIZE and kept and inserted == kept:
                print("  WARNING: ring buffer was full and nothing overlapped - "
                      "events were probably lost. Lower --interval.")
            first = False
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        pass
    print(f"done, {total} new events stored in {args.db}")


if __name__ == "__main__":
    main()
