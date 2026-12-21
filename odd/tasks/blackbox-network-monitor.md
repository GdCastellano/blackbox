# BlackBox network statistics: live latency, throughput and speed test

Objective: add lightweight 1 Hz internet telemetry (download/upload throughput, latency, jitter, packet loss) to the desktop Live Monitor and Fleet Hub, plus an on-demand speed test with persisted results.
Branches: desktop `feat/live-monitor-ssd-usage`, Fleet Hub `feat/fleet-network-stats` (both stacked on their current product lines). Checks: `cargo test`, mutation checks, `npx tsc --noEmit`, `node scripts/check-i18n.mjs`, `npx tauri build --no-bundle`, real-app CDP QA, hub Playwright QA.

## Specs

S1. Desktop 1 Hz network telemetry
- User (2026-12-21): "Mira, y que opinas de mostrar también estadisticas del internet? La velocidad, latencia y eso?" then "Hazlo completo".
- Sampler sums non-loopback interface byte counters (`sysinfo` network feature) into `rx_mbps`/`tx_mbps`, and probes `1.1.1.1:443` + `8.8.8.8:443` over TCP every tick (250 ms timeout) for latency (ms), jitter (ms, mean consecutive delta) and loss (% over last 20 probe rounds).
- Schema v12 adds `network_samples` (session, ts, rx/tx Mbps, latency, jitter, loss) and `speed_tests` (ts, down/up Mbps, latency, jitter, loss); telemetry retention prunes `network_samples`.
- `TickPayload` and `get_live_snapshot.latest` expose `network` (`rxMbps`, `txMbps`, `latencyMs`, `jitterMs`, `lossPct`, all nullable); no breaking changes to existing `Sample` fields.

S2. Live Monitor UI and on-demand speed test
- New `Internet` panel in Live Monitor with live tiles (↓/↑ Mbps, latency, jitter, loss) updated every tick, and a `Test de velocidad` button.
- Speed test runs in the webview against Cloudflare speed endpoints (`speed.cloudflare.com`, CSP `connect-src` allowlist), measures download stream throughput + upload POST throughput in Mbps, then persists the result via Tauri commands (`record_speed_test`, `get_last_speed_test`) and shows the last result.
- ES/EN copy in `dict.live.ts`; accessible controls, loading/error states.

S3. Fleet Hub network metrics
- `/ingest` accepts optional `netRxMbps`, `netTxMbps`, `netLatencyMs`, `netJitterMs`, `netLossPct`, `speedDownMbps`, `speedUpMbps`, `speedTestTs`; `MachineState` exposes them to `/api/fleet` and the dashboard.
- Local Windows node bridge reads the latest fresh `network_samples` row and latest `speed_tests` row from the desktop SQLite DB (gracefully absent on older schemas).
- Dashboard shows network info on node cards and drawer (`Red`: latency, jitter, loss, ↓/↑ Mbps; last speed test when present).
- Conservative remote threshold anomalies: latency >= 200 ms warning / >= 600 ms critical, loss >= 10 % warning / >= 30 % critical (transition/escalation/reset, local node excluded); `blackbox.fleet_anomaly` payload includes network + speed-test snapshot.

S4. Remote blackboxd network sampler and live verification
- `blackboxd` samples `/proc/net/dev` throughput + TCP probe latency/jitter/loss when `BLACKBOX_HUB_URL` is configured and sends the fields in every hub job (heartbeat and anomalies); parsers/probe logic unit-tested.
- Rebuild/deploy desktop app (release with embedded assets), migrate live DB to v12, verify DB rows + real UI via CDP, run a real speed test and confirm persisted row; rebuild/restart live hub and verify local node network fields in `/api/fleet` + dashboard.

## Tasks

| ID | Specs | Route | Task | Status | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | S1, S2 | inline | Desktop network sampler, schema v12 tables, repository/commands, Live Monitor panel + speed test, tests | done | `2f5617d` (desktop `feat/live-monitor-ssd-usage`); checks: `cargo test --offline` 162 lib + 2 + 9 passed / 2 ignored, `npm run build` OK, `node scripts/check-i18n.mjs` 513/513/0; mutation: loss_pct counting successes failed the focused test; live QA: DB migrated to v12, `network_samples` ~1 row/s, speed test 2.85↓/16.53↑ Mbps persisted in `speed_tests`, CDP UI shows tiles + last result, 0 console errors |
| T2 | S3, S4 | inline | Hub payload/bridge/dashboard/thresholds + blackboxd remote net sampler + tests | done | `d9cfade` (hub `feat/fleet-network-stats`); checks: `cargo test --offline` 68 passed / 0 failed, `node --check` dashboard/sw OK; mutation checks for network threshold boundary and loopback filter failed focused tests; live `/api/fleet` exposes local node network + speed fields, dashboard Red section on cards/drawer at 390/1440, axe 0 violations, SW cache `blackbox-fleet-shell-v10` |
| T3 | S1-S4 | operational | Live deploy desktop + hub, real speed test + CDP/Playwright QA, docs/ODD | done | desktop exe rebuilt/deployed 12:02 (`npx tauri build --no-bundle`), app PID 8748 minimized; hub restarted PID 23084; `pwa-qa.cjs` status 200 / offline shell OK; network QA + speed test verified end-to-end |

Risk line: item 1 (schema v12 migration), item 5 (new sysinfo feature, Cloudflare CSP egress and local release deployment); item 3 (additive optional payload fields). Independent verifier required after checks.

## Log

L1 (2026-12-21, original request): "Mira, y que opinas de mostrar también estadisticas del internet? La velocidad, latencia y eso?"
L2 (2026-12-21, implementation authorization): "Hazlo completo"
L3 (2026-12-21, delivery evidence): Desktop S1/S2 implemented in `2f5617d`: `NetworkSampler` sums non-loopback `sysinfo::Networks` byte counters and probes `1.1.1.1:443` + `8.8.8.8:443` (250 ms TCP timeout, 5/10/20-round latency/jitter/loss windows); schema v12 adds `network_samples` (pruned by retention) and `speed_tests` (kept); `record_speed_test`/`get_last_speed_test`; Live Monitor `Internet` panel + Cloudflare speed test with CSP allowlist (`https://speed.cloudflare.com`). Hub S3/S4 implemented in `d9cfade`: optional camelCase fields on ingest/`MachineState`, local SQLite bridge (network <=10 s, speed test <=30 days), Red section on cards/drawer, `net_latency_pressure`/`net_loss_pressure` remote thresholds, `blackbox.fleet_anomaly` snapshot fields, blackboxd `net.rs` sampler wired into all hub jobs. Live QA (CDP/Playwright): `/api/fleet` local node shows `netRxMbps 0.15`, `netLatencyMs 54.32`, `speedDownMbps 2.85`, `speedUpMbps 16.53`; dashboard 390/1440 no overflow, 0 console errors, axe 0 violations; PWA cache v10. Stale schema probe assertion updated to `SCHEMA_VERSION` (12).
