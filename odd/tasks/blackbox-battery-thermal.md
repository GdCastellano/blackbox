# BlackBox — salud de batería y térmica + throttling (Phase 9)

Objective: turn the extra LHM sensors and 1 Hz telemetry into an audit view of battery health and thermal behavior, and detect CPU throttling (frequency capped under load), with an MCP report for Hermes and a dedicated UI view.

Branch: `feat/blackbox-flight-recorder` · Test runner: `cargo test --lib`, `npx tsc --noEmit`, `npm run build`, live release drill.

## Specs

- **S1 — Schema v7 + settings.** Migration `007_cpu_throttle.sql` rebuilds `anomalies` extending the kind CHECK with `cpu_throttle` (rows, indexes, AUTOINCREMENT high-water mark preserved), inserts settings `anomaly.cpu_throttle.load_pct=50`, `anomaly.cpu_throttle.max_mhz=1600`, `anomaly.cpu_throttle.seconds=5`; `SCHEMA_VERSION = 7`. `Settings` gains `cpuThrottleLoadPct` (0–100 excl. 0), `cpuThrottleMaxMhz` (200–6000), `cpuThrottleSeconds` (1–600). Sensor classifier adds `battery_designed_mwh` (Designed Capacity) and `battery_fully_charged_mwh` (Fully-Charged Capacity).
  - Acceptance: v6→v7 upgrade preserves data/ids/indexes; `cpu_throttle` accepted and `fan_load` still accepted; settings validated and roundtrip.
- **S2 — Throttling detector.** `AnomalyEvaluator::observe_sensor_extras` stores the latest LHM `cpu_core_clock_mhz` each tick (collector calls it before `evaluate`). When `sample.cpu_pct >= cpu_throttle_load_pct` AND clock ≤ `cpu_throttle_max_mhz` continuously for ≥ `cpu_throttle_seconds`, one folded warning episode `cpu_throttle` is recorded/updated (`value` = minimum clock MHz, `threshold` = max MHz, unit `MHz`, message `CPU limitada: … MHz con carga …% durante … s · T °C — Proceso top: …`, peak at lowest-clock second); closes when load or clock recovers. Record-only: `alerts::enqueue_anomaly_alerts` skips `cpu_throttle` like `fan_load` (never writes outbox).
  - Acceptance: requires load + low clock + sustained seconds; minimum clock updates peak; closes correctly; missing clock never triggers; no webhook outbox even with alerts enabled.
- **S3 — Report + MCP + UI.** New module `reports::battery_thermal_report(db, hours 1–720)` aggregates latest per-key sensor values (battery charge/degradation/healthPct/remaining/fully-charged/designed/power/voltage), window aggregates for CPU temp/power/platform power/clock/GPU load/power, 1 Hz `samples.cpu_temp_c` stats + `hotSamples` (≥ thermal limit), `throttle` and `fanLoad` episode summaries/lists, and hourly trend (last ≤72 buckets for temp/power/battery degradation/charge). Exposed as 10th MCP tool `get_battery_thermal_report` (read-only) and Tauri command `get_battery_thermal_report`; `get_today_anomalies.byKind` adds `cpu_throttle`, `get_current_health.thresholds` adds `cpuThrottleLoadPct/MaxMhz/Seconds`. UI adds **Batería y térmica** sidebar view with cards (battery health, CPU temp, CPU power, throttle episodes), hourly sparklines, battery/thermal stat lists and episode lists; Settings adds the three throttle thresholds; Anomalies filter/label adds CPU limitada. Skill v1.6.0 + README updated.
  - Acceptance: report test covers battery/thermal/throttle/fan/trend; tool validates hours; protocol/server list 10 tools with correct annotations; tsc + build clean.
- **S4 — Verification + live drill.** Tests/check/tsc/build; independent verifier; release rebuild; live DB v6→v7, real report with battery and thermal data, gateway registers 10 tools, final state clean.

## Tasks

- T1 [S1, S2] — migration v7 + settings + battery capacity sensors + evaluator throttle rule + collector wiring + alerts skip + tests — status: done — evidence: `007_cpu_throttle.sql`, `cpu_throttle_load_pct/max_mhz/seconds`, `observe_sensor_extras`, `eval_throttle`, `ThrottleRun`, `battery_designed_mwh`/`battery_fully_charged_mwh`, alarms skip + tests; `cargo test --lib` 116 passed / 0 failed / 2 ignored — route: inline.
- T2 [S3] — reports module + MCP `get_battery_thermal_report` (10 tools) + Tauri command + HealthView + Settings/Anomalies/format/types/ipc + skill v1.6.0 + README — status: done — evidence: `reports.rs` (+ test), protocol/server 10-tool assertions, tools report tool test, `HealthView.tsx`, `Sidebar`/`App` view, Settings throttle fields, skill/README; `npx tsc --noEmit` clean; `npm run build` OK (370.01 KB JS / 118.35 KB gzip + 42.25 KB CSS) — route: inline.
- T3 [S4] — full checks, verifier, release rebuild, live drill, docs/cleanup — status: in progress — inline.

## Log

- L1 (2026-12-19) — User request (verbatim):
  > procede
  (accepting the proposed "panel/informe de batería y térmica + detección de throttling")
