# BlackBox Fleet Hub → Hermes Telegram alerts for remote anomalies

Objective: surface anomalies from the other laptop in the Fleet Hub (`blackboxd --hub`), forward them as signed `blackbox.fleet_anomaly` webhooks to the local Hermes gateway, and have Hermes analyze the payload and deliver the alert to Telegram.
Branch: `feat/fleet-hermes-alerts` (stacked on `feat/fleet-hub-ui-local` @ `791a588`). Checks: `cargo test` in `blackboxd` (52 pass), mock-Hermes delivery test, live hub + Hermes gateway end-to-end.

## Specs

S1. Receive remote anomalies in the Fleet Hub
- User (2026-12-20): "hay forma de que las anomalias de la otra laptop las podamos recibir en el fleet y que me las mande por telegram hermes y que lo analice?"
- Remote `/ingest` payloads with `anomaly` keep creating `FleetAnomaly` entries (visible in `/api/fleet` and the Activity panel).
- Hub also derives threshold anomalies for non-local machines (disk >= 85 % warning / >= 92 % critical; CPU/RAM/temp >= 85 / >= 95) on threshold crossing, escalation, or a new breach after recovery (no periodic re-alerts while a condition persists/downgrades); stored in the anomaly feed and returned as new outbound anomalies.
- Local Windows node (`localMachineId`) is excluded from synthetic anomalies/forwarding to avoid duplicating the desktop app's own Hermes outbox alerts.

S2. Signed forwarding to Hermes
- New `blackboxd/src/fleet_alerts.rs`: loopback URL parser (`http://127.0.0.1|localhost[:port]/path`, no query/fragment/userinfo), HMAC-SHA256 (`X-Webhook-Signature-V2` over `<timestamp>.<body>`), `X-Webhook-Timestamp`, `X-Request-ID`, User-Agent, Content-Type/Length, bounded connect/write/read timeouts, response interpretation (2xx except `{"status":"ignored"}`, max 3 attempts).
- Config via env `BLACKBOX_HERMES_WEBHOOK_URL` (e.g. `http://127.0.0.1:8644/webhooks/blackbox`) and `BLACKBOX_HERMES_WEBHOOK_SECRET` (same `WEBHOOK_SECRET` as Hermes); optional `BLACKBOX_HERMES_WEBHOOK_MIN_SEVERITY=warning|critical` (default warning). Secrets never printed/logged; no secret in payload.
- Event `blackbox.fleet_anomaly`: anomaly details (`hostname`, `group`, machine type/OS, kind, severity, message, value, threshold, origin, machine snapshot, hub scaling advice) and timestamp; queued asynchronously (bounded channel) from `/ingest`; delivery logs only status/error without tokens.
- Existing loopback-only ingest token auth is unchanged.

S3. Hermes route + analysis + Telegram
- Hermes webhook route `blackbox` events gain `blackbox.fleet_anomaly`; prompt rule tells Hermes the event comes from another machine in Fleet Hub, to analyze only the event JSON (not local `mcp__blackbox__*` tools, no local feedback/analysis writes), and reply with the compact Telegram format adapted to that machine.
- Repo `hermes/webhook.config.yaml.fragment` and `hermes/skills/blackbox-diagnostics/SKILL.md` + live copies updated; gateway restarted and healthy.

S4. Live verification
- Live hub restarted with Hermes URL + secret env (read from local Hermes config/.env without printing); GABO-IDEAPAD1 threshold triggers `disk_pressure` critical (and `ram_pressure` warning at 85.8 %) anomalies in `/api/fleet`; forwarder logs show Hermes deliveries; Hermes route logs `POST event=blackbox.fleet_anomaly route=blackbox` with HTTP 202, answers with 0 local MCP tool calls, and sends the response to Telegram; no secrets in logs/diff.

## Tasks

| ID | Specs | Route | Task | Status | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | S1 | inline | Threshold anomalies + outbound collection in FleetStore + tests | done | `3bea359` |
| T2 | S2 | inline | HMAC/loopback forwarder module + hub wiring + tests | done | `3bea359` |
| T3 | S3 | inline | Hermes fragment/config/skill updates + gateway restart | done | `3bea359` |
| T4 | S4 | inline (operational) | Live restart with env, real GABO anomaly → Hermes delivery verification, docs/ODD | done | this docs commit |

Risk line: item 2 (webhook secret/HMAC handling) and item 3 (new Hermes event contract); independent verifier required after checks.

## Log

L1 (2026-12-20, original request): "excelente, ahora, hay forma de que las anomalias de la otra laptop las podamos recibir en el fleet y que me las mande por telegram hermes y que lo analice?"

L2 (2026-12-20): Baseline: local hub PID 20648 on 47822 shows ANABELLA + GABO-IDEAPAD1, `anomalies: []` (GABO's pusher sends metrics but no anomaly objects; current critical is disk 97%). Hermes gateway PID 10720 on 127.0.0.1:8644 healthy; route `/webhooks/blackbox` events are `blackbox.anomaly|incident|test`; desktop DB Hermes alert secret matches Hermes `WEBHOOK_SECRET` (not printed). Added env config + new `blackbox.fleet_anomaly` contract.

L3 (2026-12-20): Implemented `fleet_alerts.rs` (+ `sha2 = "0.11.0"`), FleetStore threshold anomalies (`origin: reported|threshold`, value/threshold fields), async bounded forwarder wired to `/ingest`, and tests (52 pass). Updated repo + live Hermes route prompt/skill; live gateway restarted (PID 25376) and reconnected Telegram (old gateway had Telegram disconnected, so webhook responses were failing earlier). Live hub restarted PID 9884 (test build) then PID 25568 (final build) with recovered token/bind/port and Hermes env from `~/.hermes/.env` (secret never printed). Observed `/api/fleet`: GABO-IDEAPAD1 `disk_pressure` critical and `ram_pressure` warning; hub err log delivered both to Hermes; gateway received HTTP 202, answered in ~45 s without tool calls, and responses were sent/mirrored to Telegram. Note: transition-only repeat rule means no 15-min re-spam; restarting hub clears in-memory state and may re-alert current conditions (expected during the two live restarts).
