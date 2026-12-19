-- Phase 5: Hermes anomaly alerts (durable outbox + alert settings).

CREATE TABLE alert_outbox (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at      INTEGER NOT NULL,
    kind            TEXT    NOT NULL CHECK (kind IN ('anomaly', 'incident')),
    ref_id          INTEGER NOT NULL,
    dedupe_key      TEXT    NOT NULL,
    payload_json    TEXT    NOT NULL,
    status          TEXT    NOT NULL DEFAULT 'pending'
                            CHECK (status IN ('pending', 'sent', 'failed')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    sent_at         INTEGER,
    last_error      TEXT
);

CREATE INDEX idx_alert_outbox_due ON alert_outbox (status, next_attempt_at);
CREATE INDEX idx_alert_outbox_dedupe ON alert_outbox (dedupe_key, created_at);
CREATE INDEX idx_alert_outbox_ref ON alert_outbox (kind, ref_id);

INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES
    ('hermes.alerts.enabled',           'false',                                          CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('hermes.alerts.url',               'http://127.0.0.1:8644/webhooks/blackbox',        CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('hermes.alerts.secret',            '',                                               CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('hermes.alerts.min_severity',      'warning',                                        CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('hermes.alerts.cooldown_seconds',  '900',                                            CAST(unixepoch('subsec') * 1000 AS INTEGER)),
    ('hermes.alerts.max_per_hour',      '12',                                             CAST(unixepoch('subsec') * 1000 AS INTEGER));

PRAGMA user_version = 2;
