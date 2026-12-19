# BlackBox — registro de carga del ventilador (Phase 7)

Objective: let BlackBox record when the fan is expected to be high and show what is causing it, even on laptops whose firmware exposes no fan RPM or temperature to Windows. Detected as a `fan_load` anomaly (sustained CPU average over a rolling window, attributed to the dominant process) and exposed through the feed, MCP and alerts rules without adding webhook noise.

Branch: `feat/blackbox-flight-recorder` · Test runner: `cargo test --lib`, `npx tsc --noEmit`, `npm run build`, live release drill.

## Specs

- **S1 — Schema v5 and settings.** Migration `005_fan_load.sql` rebuilds `anomalies` to extend the kind CHECK with `fan_load` (rows + indexes `idx_anomalies_started`, `idx_anomalies_kind_started`, `idx_anomalies_top_process` preserved) and inserts settings `anomaly.fan_load.cpu_pct` = 40 and `anomaly.fan_load.window_seconds` = 60. `Settings` gains camelCase `fanLoadCpuPct`/`fanLoadWindowSeconds` with validation (CPU 0–100 excl. 0; window 10–600 s). `SCHEMA_VERSION = 5`; v1–v4 databases upgrade in place.
  - Acceptance: fresh DB v5 accepts `fan_load`; v4→v5 preserves anomalies/ids and settings; v1/v2/v3/v4 migrations pass.
- **S2 — Fan-load detector.** Evaluator keeps a rolling window of 1 Hz CPU samples; when the window is full and the average CPU ≥ `fan_load_cpu_pct`, it records/updates one folded `fan_load` warning episode (`value` = average CPU %, `threshold` = configured %, unit `%`, `message` "Carga sostenida de CPU: X% promedio en Ys — Proceso top: <name> (posible ventilador alto)" plus " · Ventilador: N rpm" when `sample.fan_rpm` is present). `top_process_name`/`pid` = process with the highest accumulated CPU across the window (pid of its peak second); `context_json` includes `fanRpm`. Hysteresis: an active episode closes only when the average drops below 80 % of the threshold; a transient missed tick never closes an active episode (`covered || active`). Non-`fan_load` rules unchanged.
  - Acceptance: full-window requirement; 40 % avg triggers; dominant process attribution; peak update; hysteresis close; other rules unaffected.
- **S3 — Integration.** `fan_load` episodes are informational: never enqueue a Hermes webhook (`alert_outbox` untouched). `get_today_anomalies.byKind` includes `fan_load`; `get_current_health.thresholds` includes `fanLoadCpuPct`/`fanLoadWindowSeconds` and `sensors` includes `fanRpm` when a provider exists; `get_anomaly_detail`/`get_top_offenders` work generically. UI: `kindLabel` "Ventilador", Anomalies filter "Ventilador", settings fields and "Reglas activas" line, context chip "Ventilador N rpm" when present. Hermes skill v1.4.0 explains how to answer "¿por qué está alto el ventilador?" and that RPM may be unavailable. Hardware note: this Dell Inspiron 15 3511 exposes no fan RPM/temperature through WMI (Win32_Fan DesiredSpeed null, MSAcpi_ThermalZoneTemperature unsupported, thermal perf counters absent; Dell TechHub's own EC fan read fails too); real `fan_rpm` is stored when LibreHardwareMonitor WMI is available.
  - Acceptance: alerts test proves no outbox row; MCP byKind/thresholds include fan_load; UI builds; skill/README document the proxy and limitation.
- **S4 — Verification and live drill.** Tests + check + tsc + build; release rebuilt; live DB migrated to v5; a sustained ~50 % CPU load for >60 s produces a `fan_load` episode attributed to the load process, with no `alert_outbox` row/webhook, visible through MCP `get_today_anomalies`; test episode removed afterwards.

## Tasks

- T1 [S1, S2] — migration v5 + settings + evaluator detector + tests — status: done — evidence: `005_fan_load.sql`, `SCHEMA_VERSION=5`, `anomaly.fan_load.*` settings/validation, `AnomalyEvaluator::eval_fan_load` + `dominant_process` + `fanRpm` in `snapshot_context`; tests `v4_database_upgrades_to_v5_preserving_anomalies_and_adds_fan_load_kind`, `fan_load_episode_needs_full_window_attributes_top_process_and_closes_with_hysteresis`; 103 passed / 0 failed / 2 ignored — route: inline.
- T2 [S3] — alerts skip + MCP fields + UI + skill/docs — status: done — evidence: `alerts.rs` skips `fan_load` (+ test `fan_load_episodes_are_recorded_but_never_alerted_over_webhook`), `tools.rs` `byKind.fan_load` + thresholds, `protocol.rs` descriptions, `types.ts`/`format.ts`/`AnomaliesView.tsx`/`SettingsView.tsx`, README + SKILL.md v1.4.0 — route: inline.
- T3 [S4] — full checks, release, live drill, verification, cleanup — status: in progress — evidence so far: `cargo test --lib` 103 passed / 0 failed / 2 ignored; `npx tsc --noEmit` clean; `npm run build` OK (357.39 KB JS / 115.55 KB gzip + 42.18 KB CSS); release `blackbox.exe` 8,375,808 bytes + NSIS 3.04 MiB built 08:31:58; skill v1.4.0 copied live; independent verifier on `6868776..7446de6` running; pending live launch (DB v3→v5), gateway restart (new Telegram style prompt), signed `blackbox.test`, controlled CPU-load drill (`fan-load-drill.py`, 4 workers ~50 % CPU 78 s), MCP check, test-anomaly cleanup — inline.

## Log

- L1 (2026-12-19) — User request (verbatim):
  > El ventilador esta a alta velocidad, eso también debe poder registrarlo el blackbox para ver que lo esta causando
