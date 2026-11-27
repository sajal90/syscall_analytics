-- Raw events written by collector.py (one row per line of /proc/syscall_monitor)
CREATE TABLE IF NOT EXISTS events (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms   INTEGER NOT NULL,
    pid     INTEGER NOT NULL,
    uid     INTEGER NOT NULL,
    syscall TEXT    NOT NULL,
    path    TEXT    NOT NULL,
    -- The kernel ring buffer is re-read on every poll, so the same event shows
    -- up many times. This key + INSERT OR IGNORE makes ingestion idempotent.
    UNIQUE (ts_ms, pid, syscall, path)
);
CREATE INDEX IF NOT EXISTS idx_events_ts  ON events(ts_ms);
CREATE INDEX IF NOT EXISTS idx_events_pid ON events(pid, ts_ms);

-- Lookup table: path prefix -> category (longest matching prefix wins)
CREATE TABLE IF NOT EXISTS path_category (
    prefix   TEXT PRIMARY KEY,
    category TEXT NOT NULL
);
INSERT OR IGNORE INTO path_category (prefix, category) VALUES
    ('/etc/shadow',  'sensitive'),
    ('/etc/gshadow', 'sensitive'),
    ('/etc/sudoers', 'sensitive'),
    ('/root/',       'sensitive'),
    ('/etc/',        'config'),
    ('/tmp/',        'temp'),
    ('/var/tmp/',    'temp'),
    ('/dev/shm/',    'temp'),
    ('/home/',       'user_data'),
    ('/usr/lib/',    'library'),
    ('/usr/lib64/',  'library'),
    ('/lib/',        'library'),
    ('/lib64/',      'library'),
    ('/usr/',        'system'),
    ('/bin/',        'system'),
    ('/sbin/',       'system'),
    ('/proc/',       'virtual'),
    ('/sys/',        'virtual'),
    ('/dev/',        'virtual'),
    ('/var/',        'var');

-- Events + category. ROW_NUMBER() keeps only the longest matching prefix, so
-- '/dev/shm/x' is 'temp' (not 'virtual') and '/etc/shadow' is 'sensitive'.
DROP VIEW IF EXISTS event_enriched;
CREATE VIEW event_enriched AS
SELECT id, ts_ms, pid, uid, syscall, path,
       CASE WHEN instr(path, '/.ssh/') > 0 THEN 'sensitive'
            ELSE COALESCE(category, 'other') END AS category
FROM (
    SELECT e.id, e.ts_ms, e.pid, e.uid, e.syscall, e.path, c.category,
           ROW_NUMBER() OVER (PARTITION BY e.id
                              ORDER BY length(c.prefix) DESC) AS rn
    FROM events e
    LEFT JOIN path_category c
           ON substr(e.path, 1, length(c.prefix)) = c.prefix
)
WHERE rn = 1;
