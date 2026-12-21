-- Power source monitoring: 1 Hz AC line state attached to every sample and
-- copied into post-mortem incident windows. NULL means unknown (pre-v11 rows).

ALTER TABLE samples ADD COLUMN ac_online INTEGER;
ALTER TABLE incident_samples ADD COLUMN ac_online INTEGER;

PRAGMA user_version = 12;
