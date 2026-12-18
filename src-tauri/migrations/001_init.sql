-- BlackBox — SQLite schema v1
--
-- Conventions
--   * All timestamps are Unix epoch milliseconds (UTC), stored as INTEGER.
--   * GB means GiB (1024^3 bytes); MB/s means MiB/s (1024^2 bytes per second).
--   * Percentages are 0..100. `disk_busy_pct` may exceed 100 (PDH % Disk Time, uncapped).
--
-- Connection pragmas applied by `storage::db` on every writer connection:
--   PRAGMA auto_vacuum = INCREMENTAL;       -- once on the empty database, before this schema
--   PRAGMA journal_mode = WAL;              -- persistent in the database header
--   PRAGMA synchronous = FULL;              -- fsync on every commit: the last committed second survives power loss
--   PRAGMA foreign_keys = ON;
--   PRAGMA busy_timeout = 5000;
--   PRAGMA temp_store = MEMORY;
--   PRAGMA journal_size_limit = 67108864;   -- cap the WAL file at 64 MiB after checkpoints
-- MCP connections are opened read-only (SQLITE_OPEN_READ_ONLY + PRAGMA query_only = ON).

-- ---------------------------------------------------------------------------
-- Application settings (key/value, JSON-encoded values)
-- ---------------------------------------------------------------------------
CREATE TABLE settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

-- ---------------------------------------------------------------------------
-- Sessions: one row per application run. `last_heartbeat_at` is advanced in
-- the same transaction as each 1 Hz sample, so it is the durability frontier.
-- A session still ACTIVE when the next run starts ended uncleanly.
-- ---------------------------------------------------------------------------
CREATE TABLE sessions (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at        INTEGER NOT NULL,
    ended_at          INTEGER,
    last_heartbeat_at INTEGER NOT NULL,
    status            TEXT    NOT NULL DEFAULT 'ACTIVE'
                              CHECK (status IN ('ACTIVE', 'CLEAN_SHUTDOWN', 'POSTMORTEM')),
    app_version       TEXT    NOT NULL,
    cpu_cores         INTEGER NOT NULL,
    ram_total_gb      REAL    NOT NULL,
    os_boot_time      INTEGER
);

CREATE INDEX idx_sessions_status ON sessions (status);

-- ---------------------------------------------------------------------------
-- Rolling 1 Hz telemetry (retention: retention.telemetry_hours, default 24 h)
-- ---------------------------------------------------------------------------
CREATE TABLE samples (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id            INTEGER NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    ts                    INTEGER NOT NULL,
    cpu_pct               REAL    NOT NULL,
    cpu_freq_mhz          REAL,
    ram_used_gb           REAL    NOT NULL,
    ram_pct               REAL    NOT NULL,
    commit_used_gb        REAL,
    commit_pct            REAL,
    disk_latency_ms       REAL,
    disk_read_latency_ms  REAL,
    disk_write_latency_ms REAL,
    disk_queue_length     REAL,
    disk_read_mb_s        REAL,
    disk_write_mb_s       REAL,
    disk_busy_pct         REAL,
    cpu_temp_c            REAL,
    ssd_temp_c            REAL,
    fan_rpm               REAL
);

CREATE INDEX idx_samples_session_ts ON samples (session_id, ts);
CREATE INDEX idx_samples_ts ON samples (ts);

-- ---------------------------------------------------------------------------
-- Per-sample top processes: union of the top 5 by CPU and top 5 by disk I/O.
-- A process present in both rankings is one row with both ranks set.
-- ---------------------------------------------------------------------------
CREATE TABLE top_processes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    sample_id       INTEGER NOT NULL REFERENCES samples (id) ON DELETE CASCADE,
    ts              INTEGER NOT NULL,
    pid             INTEGER NOT NULL,
    name            TEXT    NOT NULL,
    cpu_pct         REAL    NOT NULL DEFAULT 0,
    ram_mb          REAL    NOT NULL DEFAULT 0,
    disk_read_mb_s  REAL    NOT NULL DEFAULT 0,
    disk_write_mb_s REAL    NOT NULL DEFAULT 0,
    rank_cpu        INTEGER,
    rank_io         INTEGER
);

CREATE UNIQUE INDEX ux_top_processes_sample_pid ON top_processes (sample_id, pid);
CREATE INDEX idx_top_processes_ts ON top_processes (ts);

-- ---------------------------------------------------------------------------
-- Micro-anomalies. One row per episode: consecutive triggering seconds are
-- folded into a single row and `ended_at` stays NULL while the episode is
-- open. `peak_at` / `value` / `message` / `context_json` track the worst
-- second seen so far in the episode.
-- ---------------------------------------------------------------------------
CREATE TABLE anomalies (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id       INTEGER NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    kind             TEXT    NOT NULL
                             CHECK (kind IN ('ssd_latency', 'cpu_sustained', 'ram_pressure', 'thermal')),
    severity         TEXT    NOT NULL CHECK (severity IN ('warning', 'critical')),
    started_at       INTEGER NOT NULL,
    peak_at          INTEGER NOT NULL,
    ended_at         INTEGER,
    value            REAL    NOT NULL,
    threshold        REAL    NOT NULL,
    unit             TEXT    NOT NULL,
    score            REAL    NOT NULL,
    message          TEXT    NOT NULL,
    top_process_name TEXT,
    top_process_pid  INTEGER,
    sample_id        INTEGER REFERENCES samples (id) ON DELETE SET NULL,
    context_json     TEXT    NOT NULL
);

CREATE INDEX idx_anomalies_started ON anomalies (started_at);
CREATE INDEX idx_anomalies_kind_started ON anomalies (kind, started_at);
CREATE INDEX idx_anomalies_top_process ON anomalies (top_process_name, started_at);

-- ---------------------------------------------------------------------------
-- Post-mortem incidents: created on startup when the previous session was
-- still ACTIVE. The minutes before the last heartbeat are frozen into the
-- incident_* tables (immutable copy, independent from rolling retention).
--   sudden_shutdown : the Windows boot changed (power loss / freeze / reset)
--   app_terminated  : same Windows boot, the app process died on its own
--   unknown         : boot time was unavailable
-- ---------------------------------------------------------------------------
CREATE TABLE incidents (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id        INTEGER NOT NULL UNIQUE REFERENCES sessions (id) ON DELETE CASCADE,
    detected_at       INTEGER NOT NULL,
    last_heartbeat_at INTEGER NOT NULL,
    window_start_at   INTEGER NOT NULL,
    kind              TEXT    NOT NULL DEFAULT 'sudden_shutdown'
                              CHECK (kind IN ('sudden_shutdown', 'app_terminated', 'unknown')),
    headline          TEXT    NOT NULL,
    summary_json      TEXT    NOT NULL,
    created_at        INTEGER NOT NULL
);

CREATE INDEX idx_incidents_detected ON incidents (detected_at);

CREATE TABLE incident_samples (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id           INTEGER NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    ts                    INTEGER NOT NULL,
    cpu_pct               REAL    NOT NULL,
    cpu_freq_mhz          REAL,
    ram_used_gb           REAL    NOT NULL,
    ram_pct               REAL    NOT NULL,
    commit_used_gb        REAL,
    commit_pct            REAL,
    disk_latency_ms       REAL,
    disk_read_latency_ms  REAL,
    disk_write_latency_ms REAL,
    disk_queue_length     REAL,
    disk_read_mb_s        REAL,
    disk_write_mb_s       REAL,
    disk_busy_pct         REAL,
    cpu_temp_c            REAL,
    ssd_temp_c            REAL,
    fan_rpm               REAL
);

CREATE UNIQUE INDEX ux_incident_samples_ts ON incident_samples (incident_id, ts);

CREATE TABLE incident_top_processes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id     INTEGER NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    ts              INTEGER NOT NULL,
    pid             INTEGER NOT NULL,
    name            TEXT    NOT NULL,
    cpu_pct         REAL    NOT NULL DEFAULT 0,
    ram_mb          REAL    NOT NULL DEFAULT 0,
    disk_read_mb_s  REAL    NOT NULL DEFAULT 0,
    disk_write_mb_s REAL    NOT NULL DEFAULT 0,
    rank_cpu        INTEGER,
    rank_io         INTEGER
);

CREATE UNIQUE INDEX ux_incident_top_processes ON incident_top_processes (incident_id, ts, pid);
CREATE INDEX idx_incident_top_processes_ts ON incident_top_processes (incident_id, ts);

CREATE TABLE incident_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents (id) ON DELETE CASCADE,
    ts          INTEGER NOT NULL,
    log_name    TEXT    NOT NULL,
    provider    TEXT    NOT NULL,
    event_id    INTEGER NOT NULL,
    level       INTEGER NOT NULL,
    record_id   INTEGER,
    scope       TEXT    NOT NULL DEFAULT 'around_heartbeat'
                        CHECK (scope IN ('around_heartbeat', 'boot')),
    message     TEXT    NOT NULL
);

CREATE INDEX idx_incident_events_ts ON incident_events (incident_id, ts);

-- ---------------------------------------------------------------------------
-- Default settings
-- ---------------------------------------------------------------------------
INSERT INTO settings (key, value, updated_at) VALUES
    ('collector.interval_ms',               '1000',  CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('anomaly.ssd.latency_ms',              '100',   CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('anomaly.ssd.throughput_ceiling_mb_s', '25',    CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('anomaly.ssd.latency_critical_ms',     '500',   CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('anomaly.cpu.sustained_pct',           '90',    CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('anomaly.cpu.sustained_seconds',       '10',    CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('anomaly.cpu.critical_pct',            '98',    CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('anomaly.ram.pressure_pct',            '90',    CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('anomaly.ram.critical_pct',            '97',    CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('anomaly.thermal.limit_c',             '90',    CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('anomaly.thermal.critical_c',          '95',    CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('retention.telemetry_hours',           '24',    CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('retention.anomalies_days',            '30',    CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('retention.incidents_days',            '0',     CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('postmortem.window_seconds',           '300',   CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('postmortem.event_window_seconds',     '120',   CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('mcp.enabled',                         'true',  CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('mcp.port',                            '47821', CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('autostart.start_minimized',           'true',  CAST(unixepoch('subsec') * 1000 AS INTEGER));

PRAGMA user_version = 1;
