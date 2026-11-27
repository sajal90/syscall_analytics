#!/usr/bin/env python3
"""SQL report + anomaly detection over the collected syscall events.

    python3 analyze.py report
    python3 analyze.py anomalies [--bucket 60] [--z 2.5] [--contamination 0.05]
"""
import argparse
import sqlite3
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent

REPORT = [
    ("Top processes by syscall count",
     """SELECT pid,
               SUM(syscall = 'openat') AS opens,
               SUM(syscall = 'execve') AS execs,
               COUNT(*)                AS total
        FROM events GROUP BY pid ORDER BY total DESC LIMIT 10"""),

    ("Most opened paths",
     """SELECT path, COUNT(*) AS hits, COUNT(DISTINCT pid) AS processes
        FROM events WHERE syscall = 'openat'
        GROUP BY path ORDER BY hits DESC LIMIT 10"""),

    ("Share of events by path category (JOIN + window function)",
     """SELECT category, COUNT(*) AS events,
               ROUND(100.0 * COUNT(*) / SUM(COUNT(*)) OVER (), 1) AS pct
        FROM event_enriched GROUP BY category ORDER BY events DESC"""),

    ("Events per minute with 5-minute moving average (CTE + window function)",
     """WITH per_min AS (
            SELECT ts_ms / 60000 AS bucket, COUNT(*) AS events
            FROM events GROUP BY bucket)
        SELECT datetime(bucket * 60, 'unixepoch', 'localtime') AS minute_start,
               events,
               ROUND(AVG(events) OVER (ORDER BY bucket
                     ROWS BETWEEN 4 PRECEDING AND CURRENT ROW), 1) AS moving_avg_5m
        FROM per_min ORDER BY bucket"""),

    ("Executables by first appearance (newest first)",
     """SELECT path,
               datetime(MIN(ts_ms) / 1000, 'unixepoch', 'localtime') AS first_seen,
               COUNT(*) AS runs
        FROM events WHERE syscall = 'execve'
        GROUP BY path ORDER BY MIN(ts_ms) DESC LIMIT 10"""),

    ("Suspicious: execve followed by a sensitive-file open, same PID, within 5s (self-join)",
     """SELECT x.pid, x.path AS executed, s.path AS sensitive_file,
               s.ts_ms - x.ts_ms AS delay_ms
        FROM events x
        JOIN event_enriched s
          ON s.pid = x.pid AND s.syscall = 'openat' AND s.category = 'sensitive'
         AND s.ts_ms BETWEEN x.ts_ms AND x.ts_ms + 5000
        WHERE x.syscall = 'execve'
        ORDER BY x.ts_ms DESC LIMIT 20"""),
]

# One feature vector per time bucket (input for the anomaly detector).
FEATURES_SQL = """
SELECT ts_ms / (? * 1000)                           AS bucket,
       SUM(syscall = 'openat')                      AS opens,
       SUM(syscall = 'execve')                      AS execs,
       COUNT(DISTINCT path)                         AS unique_paths,
       SUM(category = 'sensitive')                  AS sensitive,
       SUM(category = 'temp' AND syscall = 'execve') AS temp_execs
FROM event_enriched GROUP BY bucket ORDER BY bucket
"""
FEATURE_NAMES = ["opens", "execs", "unique_paths", "sensitive", "temp_execs"]


def print_table(title, cols, rows, maxw=55):
    print(f"\n== {title} ==")
    if not rows:
        print("(no rows)")
        return
    data = [["" if v is None else str(v)[:maxw] for v in r] for r in rows]
    widths = [max(len(c), *(len(r[i]) for r in data)) for i, c in enumerate(cols)]
    print("  ".join(c.ljust(w) for c, w in zip(cols, widths)))
    print("  ".join("-" * w for w in widths))
    for r in data:
        print("  ".join(v.ljust(w) for v, w in zip(r, widths)))


def report(conn):
    n = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    print(f"{n} events in database")
    for title, sql in REPORT:
        cur = conn.execute(sql)
        print_table(title, [d[0] for d in cur.description], cur.fetchall())


def anomalies(conn, bucket_s, z_thresh, contamination):
    import numpy as np

    rows = conn.execute(FEATURES_SQL, (bucket_s,)).fetchall()
    if len(rows) < 10:
        print(f"Only {len(rows)} time buckets - need at least 10. "
              "Collect longer or use a smaller --bucket (e.g. 10).")
        return
    buckets = [r[0] for r in rows]
    X = np.array([r[1:] for r in rows], dtype=float)

    # 1) Baseline: z-score per feature; flag a bucket if any feature is extreme.
    sd = X.std(axis=0)
    sd[sd == 0] = 1.0
    Z = (X - X.mean(axis=0)) / sd
    z_flag = np.abs(Z).max(axis=1) >= z_thresh

    # 2) Isolation Forest (unsupervised ML): isolates points that are easy to
    #    separate from the rest. Optional - needs scikit-learn.
    try:
        from sklearn.ensemble import IsolationForest
        iso = IsolationForest(n_estimators=200, contamination=contamination,
                              random_state=42).fit(X)
        if_flag = iso.predict(X) == -1
    except ImportError:
        print("(scikit-learn not installed - showing z-score results only)")
        if_flag = np.zeros(len(X), dtype=bool)

    print(f"{len(rows)} buckets of {bucket_s}s; z-score >= {z_thresh}, "
          f"IsolationForest contamination={contamination}\n")
    print(f"{'bucket start':<20} {'by':<6} {'why (largest z-score)':<28} features")
    hits = 0
    for i, b in enumerate(buckets):
        if not (z_flag[i] or if_flag[i]):
            continue
        hits += 1
        j = int(np.abs(Z[i]).argmax())
        by = "+".join(n for n, f in (("Z", z_flag[i]), ("IF", if_flag[i])) if f)
        when = datetime.fromtimestamp(b * bucket_s).strftime("%Y-%m-%d %H:%M:%S")
        feats = " ".join(f"{n}={int(v)}" for n, v in zip(FEATURE_NAMES, X[i]))
        print(f"{when:<20} {by:<6} {FEATURE_NAMES[j]} (z={Z[i][j]:.1f})".ljust(55), feats)
    if not hits:
        print("No anomalous buckets.")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--db", default=str(HERE / "syscalls.db"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("report", help="run the SQL analytics queries")
    a = sub.add_parser("anomalies", help="flag unusual time buckets")
    a.add_argument("--bucket", type=int, default=60, help="bucket size in seconds")
    a.add_argument("--z", type=float, default=2.5)
    a.add_argument("--contamination", type=float, default=0.05)
    args = ap.parse_args()

    conn = sqlite3.connect(args.db)
    if args.cmd == "report":
        report(conn)
    else:
        anomalies(conn, args.bucket, args.z, args.contamination)


if __name__ == "__main__":
    main()
