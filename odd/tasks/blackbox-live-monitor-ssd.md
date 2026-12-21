# Live Monitor SSD storage percentage

Objective: show the system SSD storage usage percentage in the BlackBox Live Monitor, update it live at 1 Hz and deploy the standalone Windows build with embedded frontend assets.
Branch: `feat/live-monitor-ssd-usage` (from `feat/power-source-monitoring` @ `5a92286`). Checks: `cargo test` in `src-tauri`, mutation check, `npx tsc --noEmit`, `node scripts/check-i18n.mjs`, `npx tauri build --no-bundle`, real-app CDP QA in Spanish and English.

## Specs

S1. SSD storage percentage in Live Monitor
- User (2026-12-20): "en el live monitor tambien debe verse cual es el porcentaje de almacenamiento de la ssd"
- Every 1 Hz `blackbox://tick` event and `get_live_snapshot.latest` include `diskUsedPct` (0-100, one decimal, `null` if unavailable), computed on demand from `GetDiskFreeSpaceExW` for the system drive without a SQLite migration.
- Live Monitor adds a fifth metric card (`Almacenamiento` / `Storage`) showing the percentage, a capacity bar (green/amber >= 85 %/red >= 92 %) and the free percentage on the SSD; the value is exposed as an accessible progressbar and updates live.
- English and Spanish copy are both covered; responsive grid keeps all five cards in one row at the default window size without overflow.

## Tasks

| ID | Specs | Route | Task | Status | Evidence |
| --- | --- | --- | --- | --- | --- |
| T1 | S1 | inline | `diskUsedPct` helper + model/collector/commands + Rust tests | done | RED compile error before helper; 142 passed / 0 failed / 2 ignored; mutation `* 100 -> * 99` killed by `root_used_pct_rounds_and_edges` |
| T2 | S1 | inline | Live Monitor storage card, progress bar, TS types and i18n | done | `tsc` clean; i18n 491 keys / 491 entries / 0 warnings; `tauri build --no-bundle` clean |
| T3 | S1 | operational (deployed) | Real-app CDP QA + stable deployment with embedded assets | done | ES/EN card verified at 1240x760 (`85.7 %`, `14.3 % libre en la SSD`, 5 cards in row, no overflow, no truncation); stable exe 8,762,368 bytes, PID 23344 `--minimized`, session #23 ACTIVE, MCP 47821, no startup postmortem |

Risk line: item 5 (release dependency feature `Win32_Storage_FileSystem` and local deployment of the release binary); no schema migration or breaking contract.

## Log

L1 (2026-12-20, original request): "en el live monitor tambien debe verse cual es el porcentaje de almacenamiento de la ssd"

L2: Baseline `feat/power-source-monitoring` did not show storage usage in `LiveMonitorView`; desktop Sample had no disk usage field; installed exe (8,305,152 bytes) had been built without embedded frontend assets (`npx tauri build` needed).

L3: Implemented `read_root_disk_used_pct` (Win32 `GetDiskFreeSpaceExW`, one decimal, clamped 0-100, `None` on failure), added `disk_used_pct` to `TickPayload` (camelCase `diskUsedPct`) in snapshot and tick emission, added storage card with progress bar and EN/ES copy. No DB schema change.

L4: Verification: `cargo test` in `src-tauri` (142 lib pass / 2 ignored, 2 crypto guard, 9 power verifier probes), mutation killed, `npx tsc --noEmit`, i18n check, `npm run build`. Real-app CDP QA over WebView2 confirmed card labels/values in ES/EN, `subTruncated=false`, `overflowX=false`, 5 cards same row; screenshot in temp `ssd-live-monitor.png`.

L5: Release first built with bare `cargo build --release` loaded `http://localhost:1420` (no embedded assets); rebuilt with `npx tauri build --no-bundle` (embedded `index-Bx7z9u8U` + woff2 assets) and redeployed to `%LOCALAPPDATA%\\Programs\\BlackBox\\blackbox.exe`. QA confirmed page `http://tauri.localhost/` with Vite stopped. Final app launched `--minimized` (PID 23344), session #23 ACTIVE, heartbeat fresh, MCP 127.0.0.1:47821 listening, Hermes gateway 8644 and Fleet Hub 47822 unchanged.
