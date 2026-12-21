-- Network monitoring: lightweight 1 Hz network samples plus on-demand speed
-- test results. Kept in dedicated tables so the core 1 Hz sample path and
-- post-mortem sample copies stay unchanged.

CREATE TABLE IF NOT EXISTS network_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    rx_mbps REAL,
    tx_mbps REAL,
    latency_ms REAL,
    jitter_ms REAL,
    loss_pct REAL
);

CREATE INDEX IF NOT EXISTS idx_network_samples_session_ts ON network_samples(session_id, ts);
CREATE INDEX IF NOT EXISTS idx_network_samples_ts ON network_samples(ts);

CREATE TABLE IF NOT EXISTS speed_tests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    down_mbps REAL NOT NULL,
    up_mbps REAL NOT NULL,
    latency_ms REAL,
    jitter_ms REAL,
    loss_pct REAL
);

CREATE INDEX IF NOT EXISTS idx_speed_tests_ts ON speed_tests(ts);

PRAGMA user_version = 13;
