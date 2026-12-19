-- Phase 8: extra LHM sensor samples + hourly rollups for multi-day audits.

CREATE TABLE sensor_samples (
    ts          INTEGER NOT NULL,
    sensor_key  TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    sensor_type TEXT    NOT NULL,
    unit        TEXT    NOT NULL,
    value       REAL    NOT NULL,
    PRIMARY KEY (ts, sensor_key)
) WITHOUT ROWID;

CREATE INDEX idx_sensor_samples_ts ON sensor_samples (ts);

CREATE TABLE sensor_hourly (
    hour_start  INTEGER NOT NULL,
    sensor_key  TEXT    NOT NULL,
    name        TEXT    NOT NULL,
    sensor_type TEXT    NOT NULL,
    unit        TEXT    NOT NULL,
    min         REAL    NOT NULL,
    avg         REAL    NOT NULL,
    max         REAL    NOT NULL,
    count       INTEGER NOT NULL,
    PRIMARY KEY (hour_start, sensor_key)
) WITHOUT ROWID;

PRAGMA user_version = 6;
