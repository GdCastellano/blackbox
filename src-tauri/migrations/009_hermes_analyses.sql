-- Phase 10b: Per-anomaly Hermes AI analyses shown directly inside the BlackBox UI.

CREATE TABLE IF NOT EXISTS anomaly_analyses (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    anomaly_id      INTEGER NOT NULL UNIQUE REFERENCES anomalies (id) ON DELETE CASCADE,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL,
    source          TEXT    NOT NULL DEFAULT 'hermes',
    verdict         TEXT    NOT NULL DEFAULT 'info'
                            CHECK (verdict IN ('benign', 'expected', 'suspicious', 'malicious', 'info', 'unknown')),
    summary         TEXT    NOT NULL,
    root_cause      TEXT,
    recommendation  TEXT,
    confidence      REAL
);

CREATE INDEX IF NOT EXISTS idx_anomaly_analyses_updated ON anomaly_analyses (updated_at DESC);

PRAGMA user_version = 9;
