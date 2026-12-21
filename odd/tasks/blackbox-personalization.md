# BlackBox interface personalization: Live Monitor blocks and HUD metrics

Objective: let the user choose what the Live Monitor and the HUD widget show, in addition to the default layout, and persist those choices.
Branch: desktop `feat/live-monitor-ssd-usage` (on top of `db8044e`). Checks: `cargo test --offline`, `npm run build`, `node scripts/check-i18n.mjs`, `npx tauri build --no-bundle`, CDP/Playwright + axe QA.

## Specs

S1. Persisted UI preferences
- User (2026-12-21, original request): "quiero que sea personalizable el live monitor y el hud, que el usuario pueda configurar que quiere mostrar en el hud y en el live monitor aparte de lo de siempre"
- `Settings` gains `hudItems` (default `temp, cpu, gpu, ram, ssd`), `liveMonitorItems` (default all 9 blocks) and `liveMonitorExtras` (default empty). Stored in the `settings` table as JSON arrays under `ui.hud_items`, `ui.live_monitor_items`, `ui.live_monitor_extras`.
- Unknown ids and duplicates are dropped on load and on `SettingsStore::update`; malformed stored JSON keeps defaults; an empty list is valid (all items hidden).
- Allowed ids: HUD `temp, cpu, gpu, ram, ssd, battery, netDown, netUp, netLatency`; Live Monitor blocks `cpu, ram, disk, io, storage, temperature, internet, sensors, processes`; extra cards `cpu_package_power_w, gpu_power_w, gpu_load_pct, cpu_package_temp_c, battery_charge_pct, cpu_core_clock_mhz`.

S2. Settings -> Interfaz tab
- New `Interfaz` tab in Settings. Live Monitor section: toggles for every block, `Tarjetas extra` toggles for the optional sensor cards and `Restablecer Live Monitor`. Widget HUD section: toggle plus up/down order controls for every metric and `Restablecer HUD`. Changes follow the existing draft + `Guardar cambios` flow.
- Live Monitor header gets a `Personalizar` button that opens Settings directly on the `Interfaz` tab.

S3. Live Monitor and HUD behavior
- Live Monitor renders core metric cards and blocks according to `liveMonitorItems`; enabled `liveMonitorExtras` render as extra metric cards with current value, 5-minute sparkline and `Mín · Máx · últimos 5 min` summary. When everything is hidden, an intentional empty state with a `Personalizar en Ajustes` button is shown.
- HUD renders enabled items in the configured order with `TEMP`, `CPU`, `GPU`, `RAM`, `SSD`, `BAT`, `RED ↓`, `RED ↑`, `LAT` labels (unavailable data shows `--`), expands to fit content by resizing its window (`core:window:allow-set-size`), and re-reads settings every 5 s so changes apply without reopening it.

## Tasks

| ID | Specs | Route | Task | Status | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | S1 | inline | Settings lists, sanitize/persist, migration-free defaults, tests | done | `f522552`; `cargo test --offline` 168 lib + 2 + 9 passed / 2 ignored; `settings_ui_preferences_sanitize_and_persist` covers sanitize, DB roundtrip and malformed JSON fallback |
| T2 | S2 | inline | Interfaz tab UI, labels/order controls, reset, `Personalizar` shortcut | done | `f522552`; i18n `node scripts/check-i18n.mjs` 578/578/0 warnings; CDP: Interfaz tab selected, switches persist after reload (`PERSISTED={"io":"false","processes":"false","extraPower":"true","battery":"true","netDown":"true"}`), shortcut opens Interfaz (`SHORTCUT_TAB=true`) |
| T3 | S3 | operational | Live Monitor + HUD rendering, dynamic HUD width, QA, deploy, docs | done | `f522552`; CDP: custom Live Monitor hides Top procesos/Actividad I/O and shows extra Potencia CPU card (`LIVE_CUSTOM` all expected flags, no overflow); custom HUD reads `TEMP 57°C · CPU 27% · GPU 7% · RAM 66% · BAT 100% · SSD 0ms · RED ↓ 0.02 Mbps` at outerW 584 with `scrollW == clientW == 584`; reset restores defaults (`LIVE_RESET` true/true/false, HUD back to 5 default metrics, width 412/411); axe 0 violations on Interfaz and custom Live Monitor; release exe deployed 12:52:53 (`8,885,760` bytes), app restarted minimized PID 14588 |

Risk line: item 3 (additive Settings contract fields with defaults; backward compatible, no schema migration).

## Log

L1 (2026-12-21, original request): "quiero que sea personalizable el live monitor y el hud, que el usuario pueda configurar que quiere mostrar en el hud y en el live monitor aparte de lo de siempre"
L2 (2026-12-21, delivery evidence): S1-S3 implemented in `f522552`. Defaults preserve the existing layout; users can now hide any Live Monitor card/block (including Top procesos or Actividad I/O), pin extra sensor cards (`Potencia CPU`, `Potencia GPU`, `Carga GPU`, `Empaquetado CPU`, `Carga de batería`, `Reloj del núcleo`) with 5-minute sparklines, and choose/reorder HUD metrics among temperature, CPU, GPU, RAM, SSD latency, battery, network download, network upload and network latency. HUD window width is computed from content and applied via `LogicalSize`; settings poll every 5 s keeps the HUD in sync with saved changes.
