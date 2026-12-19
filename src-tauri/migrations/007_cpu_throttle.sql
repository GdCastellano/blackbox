-- Phase 9: CPU throttling episodes (frequency drop under load) + settings.
--
-- Rebuilds anomalies to extend the kind CHECK with 'cpu_throttle'; rows,
-- indexes and the AUTOINCREMENT high-water mark are preserved.

DROP TABLE IF EXISTS temp._anomalies_seq7;
CREATE TEMP TABLE _anomalies_seq7 AS SELECT seq FROM sqlite_sequence WHERE name = 'anomalies';

CREATE TABLE anomalies_new (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id       INTEGER NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    kind             TEXT    NOT NULL
                             CHECK (kind IN ('ssd_latency', 'cpu_sustained', 'ram_pressure', 'thermal', 'fan_load', 'cpu_throttle')),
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

INSERT INTO anomalies_new
    (id, session_id, kind, severity, started_at, peak_at, ended_at, value, threshold, unit, score, message, top_process_name, top_process_pid, sample_id, context_json)
SELECT id, session_id, kind, severity, started_at, peak_at, ended_at, value, threshold, unit, score, message, top_process_name, top_process_pid, sample_id, context_json
FROM anomalies;

DROP TABLE anomalies;
ALTER TABLE anomalies_new RENAME TO anomalies;

INSERT INTO sqlite_sequence (name, seq)
SELECT 'anomalies', seq FROM _anomalies_seq7
WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'anomalies');

UPDATE sqlite_sequence
SET seq = MAX(seq, COALESCE((SELECT seq FROM _anomalies_seq7), seq))
WHERE name = 'anomalies' AND EXISTS (SELECT 1 FROM _anomalies_seq7);

DROP TABLE _anomalies_seq7;

CREATE INDEX idx_anomalies_started ON anomalies (started_at);
CREATE INDEX idx_anomalies_kind_started ON anomalies (kind, started_at);
CREATE INDEX idx_anomalies_top_process ON anomalies (top_process_name, started_at);

INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES
    ('anomaly.cpu_throttle.load_pct', '50', CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('anomaly.cpu_throttle.max_mhz', '1600', CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('anomaly.cpu_throttle.seconds', '5', CAST(unixepoch('subsec') * 1000 AS INTEGER));

PRAGMA user_version = 7;
