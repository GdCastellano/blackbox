-- Phase 6 follow-up: one corroboration per (rule, anomaly) across history.
-- Repeating feedback for the same anomaly (even after another anomaly) must
-- not count twice toward auto-suppression.

CREATE TABLE learned_rule_corroborations (
    rule_id    INTEGER NOT NULL REFERENCES learned_alert_rules (id) ON DELETE CASCADE,
    anomaly_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (rule_id, anomaly_id)
);

-- Preserve existing state for rules created before v4: remember the latest
-- anomaly id (earlier distinct ids were not stored); stored counts stay as-is.
INSERT OR IGNORE INTO learned_rule_corroborations (rule_id, anomaly_id, created_at)
SELECT id, last_anomaly_id, updated_at
FROM learned_alert_rules
WHERE last_anomaly_id IS NOT NULL;

-- Pre-v4 rules only stored a count and the latest anomaly id, so older
-- distinct anomalies cannot be tracked individually. For non-user rules that
-- are not auto-suppressing yet, restart the count from the tracked rows: an
-- old anomaly replay must not reach the threshold with fewer distinct
-- anomalies than required. User-confirmed and already-suppressing rules keep
-- their stored count.
UPDATE learned_alert_rules
SET corroborations = CASE WHEN last_anomaly_id IS NOT NULL THEN 1 ELSE 0 END
WHERE source <> 'user' AND auto_suppress = 0;

PRAGMA user_version = 4;
