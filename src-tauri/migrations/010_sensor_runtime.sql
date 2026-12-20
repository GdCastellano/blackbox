-- Active sensor provider reported by get_current_health (single row).
CREATE TABLE IF NOT EXISTS sensor_runtime (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    provider TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

PRAGMA user_version = 10;
