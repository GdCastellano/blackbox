-- BlackBox Fleet Hub schema (Cloudflare D1 / SQLite)

CREATE TABLE IF NOT EXISTS machines (
  machine_id    TEXT PRIMARY KEY,
  hostname      TEXT NOT NULL,
  os            TEXT NOT NULL DEFAULT 'linux',
  cpu_pct       REAL NOT NULL DEFAULT 0,
  ram_pct       REAL NOT NULL DEFAULT 0,
  ram_used_mb   REAL NOT NULL DEFAULT 0,
  ram_total_mb  REAL NOT NULL DEFAULT 0,
  load1         REAL,
  disk_latency_ms REAL,
  disk_read_mb_s  REAL,
  disk_write_mb_s REAL,
  cpu_temp_c    REAL,
  top_process   TEXT,
  last_seen_ms  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS fleet_anomalies (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  machine_id    TEXT NOT NULL,
  hostname      TEXT NOT NULL,
  ts            INTEGER NOT NULL,
  kind          TEXT NOT NULL,
  severity      TEXT NOT NULL,
  value         REAL NOT NULL,
  message       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fleet_anomalies_ts ON fleet_anomalies (ts DESC);
