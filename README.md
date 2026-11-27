# syscall_analytics

A Python + SQL pipeline that collects system-call events from the [`syscall_monitor`](https://github.com/sajal90/syscall_monitor) Linux kernel module, stores them in SQLite, and analyzes them with SQL queries and unsupervised anomaly detection.

```
syscall_monitor (kprobes, kernel)
        |  /proc/syscall_monitor  (text: ts, pid, uid, syscall, path)
        v
collector.py  ->  SQLite (events + path_category + event_enriched view)
                        |
          +-------------+--------------+
          v                            v
 analyze.py report            analyze.py anomalies
 (SQL analytics)              (z-score + Isolation Forest)
```

## Features

- **Idempotent ingestion.** The module re-exposes its whole 512-entry ring buffer on every read, so every poll repeats old events. A unique key plus `INSERT OR IGNORE` makes re-reads harmless.
- **Overflow detection.** If the buffer is full and nothing overlaps the previous poll, the collector warns that events were probably lost.
- **SQL analytics** using aggregates, CTEs, window functions and self-joins:
  top processes and paths, share of events by path category, events per minute with a moving average, executables by first appearance, and a rule that flags an `execve` followed by a sensitive-file open (`/etc/shadow`, `~/.ssh`, ...) by the same PID within 5 seconds.
- **Anomaly detection** on per-interval feature vectors (opens, execs, unique paths, sensitive opens, execs from `/tmp`): a z-score baseline and an Isolation Forest. Each flagged interval reports the feature that drove it.
- **Tests** for parsing, deduplication and path categorization.

## Quick start

Requirements: Python 3.9+ (SQLite 3.25+ for window functions). `scikit-learn` is optional; without it only the z-score detector runs.

```sh
pip install --user -r requirements.txt    # optional, for Isolation Forest
```

1. Build and load the kernel module from [`syscall_monitor`](https://github.com/sajal90/syscall_monitor) (`make && make load`).
2. Start collecting (reading `/proc` needs no root):
   ```sh
   python3 collector.py
   ```
3. Generate some activity in another terminal, then analyze:
   ```sh
   python3 analyze.py report
   python3 analyze.py anomalies --bucket 10
   ```

`collector.py` options: `--db`, `--source` (default `/proc/syscall_monitor`), `--interval` (default 0.5 s), `--once`.
`analyze.py anomalies` options: `--bucket` seconds (default 60), `--z` threshold (default 2.5), `--contamination` (default 0.05). It needs at least 10 buckets.

### Without the kernel module (synthetic data)

```sh
python3 gen_demo.py                                           # writes demo_proc.txt
python3 collector.py --source demo_proc.txt --once --db demo.db
python3 analyze.py --db demo.db report
python3 analyze.py --db demo.db anomalies
```

This data is generated, with an injected burst of `/tmp` executables and sensitive-file reads. It is for testing only.

## Example output

From a short session on a real machine (about 5,600 events, roughly 90 seconds):

```
== Suspicious: execve followed by a sensitive-file open, same PID, within 5s (self-join) ==
pid    executed      sensitive_file  delay_ms
-----  ------------  --------------  --------
21990  /usr/bin/cat  /etc/shadow     2
21908  /usr/bin/cat  /etc/shadow     2
```

```
69 buckets of 10s; z-score >= 2.5, IsolationForest contamination=0.05

bucket start         by     why (largest z-score)   features
2026-11-27 12:37:20  Z+IF   execs (z=7.3)           opens=1428 execs=34 unique_paths=735 sensitive=1 temp_execs=0
2026-11-27 12:38:00  Z+IF   sensitive (z=5.8)       opens=855 execs=8 unique_paths=533 sensitive=1 temp_execs=0
```

The flags correspond to commands run during the session. With so little data the detectors mostly separate "busy" from "idle"; they are not a validated attack detector.

## Design notes

- **Dedup key.** `UNIQUE(ts_ms, pid, syscall, path)`. Two identical events in the same millisecond collapse into one.
- **Self-observation.** The module logs every syscall of the monitored UID, including the collector's own, so the collector drops rows from its own PID.
- **Parsing.** `split(None, 4)` keeps paths with spaces; the header, separator and malformed lines are skipped.
- **Categorization in SQL.** `path_category` is a prefix lookup table; a `ROW_NUMBER()` picks the longest matching prefix (so `/dev/shm/x` is `temp`, not `virtual`). Rules can change without touching Python.
- **Two detectors.** The z-score is simple and explainable. Isolation Forest is unsupervised, so no labelled attacks are needed; `contamination` is an assumption about how much traffic is abnormal, so even clean data gets roughly that share flagged.
- **Why SQLite.** Single host, no setup, ships with Python. For several hosts I would move to PostgreSQL and partition `events` by time.

## Limitations

- Only `openat` and `execve` are recorded, and the module truncates paths to 127 bytes.
- `openat` paths relative to a directory file descriptor are not resolved, so they appear as relative paths (`.`, `systemd`, ...).
- The `openat` probe logs attempts, including ones that fail with `EACCES` (for example `cat /etc/shadow` as a normal user).
- Anomaly scoring is done on the same data the model is fitted on, with no train/test split or labelled evaluation, and it ignores daily patterns.
- Polling a 512-entry ring buffer can lose events on a busy system; lower `--interval` or enlarge `LOG_ENTRIES` in the module.

## Project layout

```
collector.py       poll /proc, parse, load into SQLite
analyze.py         SQL report + anomaly detection
schema.sql         tables, indexes, category lookup, enriched view
gen_demo.py        synthetic data generator (testing only)
test_collector.py  unit tests (python3 -m unittest -v)
```
