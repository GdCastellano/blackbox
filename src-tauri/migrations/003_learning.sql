-- Phase 6: learned alert rules + suppression log.

CREATE TABLE learned_alert_rules (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at         INTEGER NOT NULL,
    updated_at         INTEGER NOT NULL,
    kind               TEXT    NOT NULL,
    process_name       TEXT    NOT NULL,
    verdict            TEXT    NOT NULL CHECK (verdict IN ('benign', 'expected', 'suspicious', 'malicious')),
    source             TEXT    NOT NULL CHECK (source IN ('user', 'hermes')),
    confidence         REAL,
    note               TEXT,
    signature_valid    INTEGER,
    exe_path           TEXT,
    sha256             TEXT,
    corroborations     INTEGER NOT NULL DEFAULT 1,
    auto_suppress      INTEGER NOT NULL DEFAULT 0 CHECK (auto_suppress IN (0, 1)),
    enabled            INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    max_benign_value   REAL,
    max_benign_score   REAL,
    last_anomaly_id    INTEGER,
    expires_at         INTEGER,
    hits               INTEGER NOT NULL DEFAULT 0,
    last_hit_at        INTEGER,
    last_seen_at       INTEGER NOT NULL
);

CREATE UNIQUE INDEX idx_learned_rule_key ON learned_alert_rules (kind, process_name);
CREATE INDEX idx_learned_rule_updated ON learned_alert_rules (updated_at);

CREATE TABLE alert_suppressions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    anomaly_id   INTEGER NOT NULL UNIQUE,
    created_at   INTEGER NOT NULL,
    rule_id      INTEGER REFERENCES learned_alert_rules (id) ON DELETE SET NULL,
    kind         TEXT    NOT NULL,
    process_name TEXT,
    severity     TEXT    NOT NULL,
    value        REAL    NOT NULL,
    unit         TEXT    NOT NULL,
    reason       TEXT    NOT NULL
);

CREATE INDEX idx_alert_suppressions_created ON alert_suppressions (created_at);

PRAGMA user_version = 3;
