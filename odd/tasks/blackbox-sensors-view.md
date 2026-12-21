# BlackBox sensors observatory: prominent temperature, rich sensor cards and sidebar view

Objective: give temperature sensors and all persisted hardware sensors a first-class, monitored presentation in the desktop app: a dedicated temperature hero with thresholds and trend, richer sensor cards with sparklines/min-avg-max/delta on the Live Monitor, and a new `Sensores` sidebar view with every sensor grouped, range-based history and live refresh.
Branch: desktop `feat/live-monitor-ssd-usage` (on top of `49b143e`). Checks: `cargo test --offline`, `npm run build`, `node scripts/check-i18n.mjs`, `npx tauri build --no-bundle`, CDP/Playwright QA + axe.

## Specs

S1. Sensor history backend (additive, no schema change)
- User (2026-12-21, original request): "ok, ya se ve, pero me gustaria que se viera mas el sensor de temperatura, estaria bueno eso. y que los sensores no se vean simplones sino que tengan mas protagonismo, tambien un panel en el sidebar con todos los sensores y como va mejorando y monitoreando"
- New Tauri command `get_sensor_history(window_secs?: number)` returns `SensorHistory { windowSecs, fromTs, toTs, sensors: SensorSeries[] }`.
- `SensorSeries` carries `key, name, sensorType, unit, current, min, avg, max, change, points: [{ ts, value }]`. Data comes from `sensor_samples` (15 s cadence) bucketed to at most ~150 points, plus a synthetic `cpu_temp_c` series sourced from `samples.cpu_temp_c` (1 Hz, highest CPU temperature) so the temperature hero matches the live sample and has smooth history.
- Effective window clamps to 60..=172 800 s (default 900). Empty databases return an empty sensor list without error. Repository and command unit tests cover bucketing, window filtering, stats/change, synthetic CPU temperature and empty state.

S2. `Sensores` sidebar view
- New `Sensores` item in the sidebar navigation and `SensorsView` route.
- Header with range selector (`5 min`, `15 min`, `1 h`, `24 h`) and refresh action.
- Temperature hero panel: large live reading (1 Hz sample when available), status label (Normal / Cálida / Alta / Crítica) against `thermalLimitC` / `thermalCriticalC`, temperature meter with threshold ticks, trend chart with threshold lines, and min/avg/max/change plus last-update age.
- All sensors grouped by category (Temperatura, Potencia, Reloj y voltaje, Carga, Batería, Almacenamiento, Otros) as rich cards: current value + unit, category icon, status dot/tone, trend sparkline, delta, and min/avg/max summary. Future/unknown sensors are still shown with their backend metadata.
- States: loading skeletons matching layout, intentional empty state with button to open Settings, error state with retry. Auto-refresh while visible (15 s, or 60 s for 24 h) and on window focus.
- Neutral Latin American Spanish copy (tuteo, no voseo) with English entries in `dict.sensors.ts`; responsive desktop layout (1120 px content width) with no horizontal overflow.

S3. Live Monitor prominence
- Temperature gets a dedicated hero band on the Live Monitor, driven by the live 1 Hz sample and the selected DVR history when scrubbing: large value, status, meter, and 120 s trend chart.
- Replace the tiny chip `SensorsBar` with a proper `Sensores` section: featured sensor tiles with sparklines/values and a `Ver todos` button that navigates to the new `Sensores` view; the `+N más` expansion keeps every remaining sensor reachable.
- Reuse the same visual language (flat dark panels, Inter + JetBrains Mono, no gradients/glows/colored pill badges); accessible roles/labels and reduced-motion safety.

## Tasks

| ID | Specs | Route | Task | Status | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | S1 | inline | Sensor history models, repository bucketing + tests, `get_sensor_history` command, ipc/types | done | `418601e`; `cargo test --offline` 167 lib + 2 + 9 passed / 2 ignored; mutation (reversed change sign) failed `sensor_history_buckets_window_and_summarizes_stats` with `left: -30.0, right: 30.0`, reverted and passed |
| T2 | S2, S3 | inline | Sensors view, sidebar/App routing, temperature hero, rich sensor cards, Live Monitor redesign, i18n | done | `418601e`; `npm run build` clean, `node scripts/check-i18n.mjs` 551/551/0 warnings; CDP QA: Live Monitor sections `Temperatura CPU / Internet / Sensores`, hero value 40px, Sensors hero 56px, 14 sensor cards in 5 groups, range switches (5 min / 1 h / 24 h / 15 min) update stats, main scrollW == clientW (1014), 0 console errors; axe 0 violations on both views after raising `--color-faint` to `#8a8a93` (5.51:1 on panels); HUD text `TEMP 70°C · CPU 25% · GPU 5% · RAM 67% · SSD 0ms` with live updates and 396px width (`scrollW == clientW == 396`) |
| T3 | S1-S3 | operational | Build, deploy installed app, CDP/Playwright + axe QA, docs/ODD | done | release exe built and deployed 12:39:18 (`8,875,008` bytes, `npx tauri build --no-bundle`); installed app restarted minimized PID 18584; HUD drag verified (+80/+51 px, no ACL errors) |

Risk line: none (additive command + UI; no schema, dependency, permission or external contract changes).

## Log

L1 (2026-12-21, original request): "ok, ya se ve, pero me gustaria que se viera mas el sensor de temperatura, estaria bueno eso. y que los sensores no se vean simplones sino que tengan mas protagonismo, tambien un panel en el sidebar con todos los sensores y como va mejorando y monitoreando"
L2 (2026-12-21, follow-up request): "en el hud tambien muestra temperaturas"
L3 (2026-12-21, delivery evidence): S1 backend in `418601e`: `get_sensor_history(window_secs?)` returns bucketed `SensorSeries` (current/min/avg/max/change + points, max 149 buckets, 60..172800 s clamp, default 900 s) from `sensor_samples` plus synthetic 1 Hz `cpu_temp_c` from `samples.cpu_temp_c`; attached sensor GPU/SSD keys are absent with the embedded helper on this laptop, so the view shows the 14 available channels (CPU package temp, CPU/platform/GPU/battery power, core clock/voltage, GPU load, battery charge/degradation/capacities/voltage). S2/S3 in `418601e`: new `Sensores` sidebar view with range selector, 56px temperature hero + meter/threshold ticks/trend chart/min-avg-max-change, grouped rich `SensorCard`s with `TrendChart` + stats; Live Monitor gained a 40px temperature band, a `Sensores` section with 4 featured tiles and `Ver todos` navigation; HUD shows a labeled `TEMP {n}°C` group (threshold-colored) first, window widened to 396×42 to avoid overflow. Contrast token `--color-faint` raised from `#71717a` (3.9:1) to `#8a8a93` (5.51:1 on panels), which cleared all axe color-contrast violations on both views.
