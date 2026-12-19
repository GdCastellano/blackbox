-- Phase 10: manual BlackBox bookmarks stored alongside post-mortem incidents.
--
-- Rebuilds `incidents` to allow `kind = 'manual_bookmark'` and multiple
-- bookmarks per session, while keeping the one-crash-incident-per-session
-- guarantee via a partial unique index. Caller disables foreign_keys around
-- this migration so child incident_* rows are preserved.

DROP TABLE IF EXISTS temp._incidents_seq8;
CREATE TEMP TABLE _incidents_seq8 AS SELECT seq FROM sqlite_sequence WHERE name = 'incidents';

CREATE TABLE incidents_new (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id        INTEGER NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    detected_at       INTEGER NOT NULL,
    last_heartbeat_at INTEGER NOT NULL,
    window_start_at   INTEGER NOT NULL,
    kind              TEXT    NOT NULL DEFAULT 'sudden_shutdown'
                              CHECK (kind IN ('sudden_shutdown', 'app_terminated', 'unknown', 'manual_bookmark')),
    headline          TEXT    NOT NULL,
    summary_json      TEXT    NOT NULL,
    created_at        INTEGER NOT NULL
);

INSERT INTO incidents_new
    (id, session_id, detected_at, last_heartbeat_at, window_start_at, kind, headline, summary_json, created_at)
SELECT id, session_id, detected_at, last_heartbeat_at, window_start_at, kind, headline, summary_json, created_at
FROM incidents;

DROP TABLE incidents;
ALTER TABLE incidents_new RENAME TO incidents;

INSERT INTO sqlite_sequence (name, seq)
SELECT 'incidents', seq FROM _incidents_seq8
WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'incidents');

UPDATE sqlite_sequence
SET seq = MAX(seq, COALESCE((SELECT seq FROM _incidents_seq8), seq))
WHERE name = 'incidents' AND EXISTS (SELECT 1 FROM _incidents_seq8);

DROP TABLE _incidents_seq8;

CREATE INDEX idx_incidents_detected ON incidents (detected_at);
CREATE UNIQUE INDEX ux_incidents_crash_session
    ON incidents (session_id)
    WHERE kind != 'manual_bookmark';

PRAGMA user_version = 8;
