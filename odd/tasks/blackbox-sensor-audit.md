# BlackBox — auditoría de sensores extra (Phase 8)

Objective: persist a curated set of LibreHardwareMonitor sensors (CPU/GPU power, CPU package temperature, battery health, SSD usage/activity) with hourly rollups so BlackBox can audit thermal/energy behavior over days, exposed through MCP (`get_sensor_history`, `get_current_health.sensors.extra`) and the Live Monitor UI.

Branch: `feat/blackbox-flight-recorder` · Test runner: `cargo test --lib`, `npx tsc --noEmit`, `npm run build`, live release drill.

## Specs

- **S1 — Schema v6 + storage.** Migration `006_sensor_audit.sql` adds `sensor_samples` (ts, sensor_key, name, sensor_type, unit, value; PK (ts, sensor_key), index on ts) and `sensor_hourly` (hour_start, sensor_key, name, sensor_type, unit, min, avg, max, count; PK (hour_start, sensor_key)); `SCHEMA_VERSION = 6`; v1–v5 upgrade in place. `SensorReading` gains `extras: Vec<ExtraSensor>`.
  - Acceptance: fresh DB v6; v5→v6 upgrade adds both tables; existing tables/data untouched.
- **S2 — Curated LHM sensor capture.** `sensors.rs` reads `Identifier` from LHM `Sensor` rows and classifies 14 keys by identifier prefix/type/name: `cpu_package_power_w`, `cpu_platform_power_w`, `cpu_package_temp_c`, `cpu_core_clock_mhz`, `cpu_core_voltage_v`, `gpu_load_pct`, `gpu_power_w`, `battery_charge_pct`, `battery_degradation_pct`, `battery_remaining_mwh`, `battery_power_w`, `battery_voltage_v`, `ssd_used_pct`, `ssd_activity_pct`. The sampler carries extras to the writer; every 15th persisted tick inserts one `sensor_samples` batch when non-empty. Every 60th tick, maintenance first recomputes `sensor_hourly` for the last two complete hours (`INSERT OR REPLACE … SELECT` aggregate) and then runs retention, which deletes `sensor_samples` older than `max(retention_telemetry_hours, 48 h)` and `sensor_hourly` older than 365 days.
  - Acceptance: parser test with fixtures yields the sorted keys/units/rounding and ignores unrelated sensors; retention test purges old sensor samples while keeping rollups.
- **S3 — MCP + UI.** `get_sensor_history` (9th MCP tool, read-only) accepts `hours` 1–720 (default 24), optional `keys`, optional `hourly` (default false): returns `windowHours`, `sinceLocal`, and `sensors[]` with `key/name/sensorType/unit/min/avg/max/count/latest/latestTime` (+ `hourly[]` buckets `{hour,hourStart,min,avg,max,n}` when requested); notes when empty or hourly omitted. `get_current_health.sensors.extra` maps key→latest rounded value. Tauri command `get_sensor_snapshot` feeds Live Monitor `Sensores LHM` chips (refresh 15 s). Protocol/server tests expect 9 tools (8 read-only + `record_alert_feedback` writer). Skill v1.5.0 documents the new tool; README documents the phase.
  - Acceptance: tools tests cover summaries, keys filter, hourly buckets and health extras; server lists 9 tools with correct annotations; `tsc`/`npm run build` clean.
- **S4 — Verification + live drill.** Tests/check/tsc/build, independent verifier, release rebuild, live DB v5→v6 migration, real LHM samples recorded every 15 s, hourly rollup computed, MCP `get_sensor_history` returns real values, final state clean.

## Tasks

- T1 [S1, S2] — migration v6 + models + sensor classification + collector/repository/retention wiring + tests — status: done — evidence: `006_sensor_audit.sql`, `SCHEMA_VERSION=6`, `ExtraSensor`, `classify_extra`/`parse_lhm_rows` extras, `insert_sensor_samples`/`latest_sensor_samples`/`sync_sensor_hourly`, 15 s batch + 60-tick rollup, retention purge; tests `v5_database_upgrades_to_v6_adding_sensor_tables`, `classifies_curated_extra_sensors_by_identifier`, `maintenance_rolls_up_before_retention_prunes_raw_sensor_samples`, retention update; verifier blockers fixed: rollup now runs before retention and raw sensor samples keep `max(telemetry retention, 48 h)` so the two-hour recompute never reads partial raw data; 112 passed / 0 failed / 2 ignored — route: inline.
- T2 [S3] — MCP `get_sensor_history` + health extras + Tauri snapshot + Live Monitor chips + skill/README — status: done — evidence: protocol 9 tools, `get_sensor_history` summary/filter/hourly/per-key latest+latestTime, `get_current_health.sensors.extra` only when a fresh batch exists (≤30 s; stale persisted extras → `sensorsUnavailable`), `get_sensor_snapshot` hides stale batches (>45 s), keys/hourly arg validation, `ExtraSensorsStrip`, tests `sensor_history_summarizes_window_hourly_rollups_and_filters_keys`, `sensor_history_latest_and_latest_time_are_per_key`, `current_health_includes_latest_extra_sensors_when_present`, `current_health_reports_sensors_unavailable_without_current_provider`, server 9-tool assertions; README/skill tool counts updated to 8 read-only + writer; `npx tsc --noEmit` clean; `npm run build` OK (358.31 KB JS / 115.71 KB gzip + 42.18 KB CSS) — route: inline.
- T3 [S4] — full checks, verifier, release rebuild, live drill, docs/cleanup — status: in progress — inline.

## Log

- L1 (2026-12-19) — User request (verbatim):
  > procede. hay algo que podamos hacer desde la bios para acceder a estos datos? si no es muy riesgoso

  - BIOS question finding: Dell Inspiron 15 3511 BIOS does not expose fan tachometer/EC sensor settings or an option to publish them to Windows; nothing safe/standard to change there (see final answer).
