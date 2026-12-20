# BlackBox

Ultra-lightweight Windows telemetry monitor and **flight recorder** built with Tauri v2 (Rust + React/TypeScript/Tailwind).

BlackBox samples the machine at 1 Hz, persists every second to SQLite (WAL + `synchronous = FULL`) so the last seconds before a hard freeze survive a power cut, flags micro-anomalies (SSD latency, sustained CPU, RAM pressure, thermals), freezes a post-mortem snapshot when the previous session died uncleanly (plus correlated Windows Event Log records), and exposes a local MCP server for Hermes Agent at `http://127.0.0.1:47821/mcp` (nine read-only telemetry/forensics/sensor/report tools plus two local writers for learning rules and per-anomaly Hermes diagnoses). On new anomalies or post-mortem incidents it sends a signed loopback webhook to Hermes Agent, which investigates with the forensics tools, reports to Telegram, and records what is normal; corroborated benign rules (from Hermes or the user) suppress repeated false alarms while critical or worsening anomalies always alert.

## Quickstart by environment

### Windows (Desktop app)

```powershell
git clone https://github.com/GdCastellano/blackbox.git
cd blackbox
npm install
npm run tauri dev     # run in development
npm run tauri build   # release exe + NSIS installer
```

Or via the PowerShell installer (once a GitHub Release is published): `scripts/install.ps1`.

### Linux / VPS (Headless daemon `blackboxd`)

Ultra-lightweight Rust daemon (no GUI/Tokio) reading `/proc` at 1 Hz into SQLite WAL with a local loopback MCP server on port `47821`:

```bash
git clone https://github.com/GdCastellano/blackbox.git
cd blackbox/blackboxd
cargo build --release
./target/release/blackboxd
```

To run persistently with systemd (`MemoryMax=64M`), install `blackboxd/blackboxd.service`. To reach MCP on a remote VPS safely, tunnel over SSH: `ssh -L 47821:127.0.0.1:47821 user@your-vps`.

### Connect any AI Agent (MCP)

All local endpoints bind **only** to `127.0.0.1:47821/mcp`:

- **Claude Code:** `claude mcp add --transport http blackbox http://127.0.0.1:47821/mcp`
- **Hermes:** `mcp_servers.blackbox.url: http://127.0.0.1:47821/mcp`
- **Codex (`~/.codex/config.toml`):** `[mcp_servers.blackbox]` with `url = "http://127.0.0.1:47821/mcp"`
- **Gemini CLI (`~/.gemini/settings.json`):** `{"mcpServers":{"blackbox":{"httpUrl":"http://127.0.0.1:47821/mcp"}}}`
- **Cursor / Grok / generic HTTP:** copy-ready snippets inside **Settings → MCP y Hermes**.
- **Agent orchestrators (T3 Code, Orca, Herdr):** any Claude Code, Codex, or Gemini agent running inside these workspaces automatically gets BlackBox telemetry/forensics once the agent's MCP config points to `http://127.0.0.1:47821/mcp` (useful for catching RAM/SSD/thermal bottlenecks during parallel builds).

### Multi-machine Fleet Hub + PWA (\$0 BYOH on Cloudflare)

Link your Windows PC and Linux VPS to your own private, installable PWA running on Cloudflare Workers + D1 free tier — see [`hub/README.md`](hub/README.md).

## Status (phase plan)

| Phase | Scope | Status |
| --- | --- | --- |
| 1 | Project structure, `Cargo.toml`, Tauri config, SQLite schema v1 | **Done** |
| 2 | Rust backend: storage, 1 Hz collector (PDH/sysinfo/WMI), anomaly rules, post-mortem + Event Log, tray/autostart | **Done** (live GUI tray check in Phase 3) |
| 3 | React UI: Live Monitor, Post-Mortem scrubber, Anomalies, Settings | **Done** |
| 4 | Read-only MCP server, Hermes config snippet, `SKILL.md` | **Done** |
| 5 | Hermes alert webhook (outbox + retries), process forensics MCP tools, Settings panel | **Done** |
| 6 | Learned alert rules (schema v3), `record_alert_feedback` MCP tool, false-alarm suppression, Anomalies feedback buttons + Settings rules panel | **Done** |
| 7 | Fan-load episodes (`fan_load` kind, schema v5): sustained CPU-load proxy with dominant-process attribution, settings, MCP/UI exposure | **Done** |
| 8 | Extra sensor audit (schema v6): curated LibreHardwareMonitor sensors every 15 s, hourly rollups, `get_sensor_history` MCP tool, Live Monitor chips | **Done** |
| 9 | Battery/thermal audit view + CPU throttling episodes (`cpu_throttle` kind, schema v7, `get_battery_thermal_report` MCP tool) | **Done** |

Feature specification and task logs: [`odd/tasks/blackbox-flight-recorder.md`](odd/tasks/blackbox-flight-recorder.md) (phases 1–4 and T9), [`odd/tasks/blackbox-hermes-alerts.md`](odd/tasks/blackbox-hermes-alerts.md) (phase 5), [`odd/tasks/blackbox-learning.md`](odd/tasks/blackbox-learning.md) (phase 6), [`odd/tasks/blackbox-fan-load.md`](odd/tasks/blackbox-fan-load.md) (phase 7), [`odd/tasks/blackbox-sensor-audit.md`](odd/tasks/blackbox-sensor-audit.md) (phase 8) and [`odd/tasks/blackbox-battery-thermal.md`](odd/tasks/blackbox-battery-thermal.md) (phase 9).

## Requirements

- Windows 10/11 (x64)
- Node.js 22+ (verified with Node 24.13 / npm 11.6)
- Rust stable (edition 2024, `rust-version = 1.85`) with the MSVC toolchain (`rustup`, Visual Studio Build Tools)
- WebView2 runtime (preinstalled on Windows 11; Evergreen on Windows 10)
- Tauri CLI v2 (`@tauri-apps/cli`, installed through npm)

## Commands

```powershell
npm install          # frontend dependencies
npm run tauri dev    # run the desktop app in development
npm run tauri build  # release exe + NSIS installer (target/release, target/release/bundle/nsis)
```

The Rust backend lives in `src-tauri/`; the React frontend lives in `src/`.

## Background footprint (release, minimized to tray)

Measured on Windows 11 x64 (8 logical cores) with the release build running in the tray:

- **CPU**: avg 0.34 % of total capacity over a 10-minute run (0.28–0.42 % per 15 s interval), 1 Hz sampling with 0 skipped seconds.
- **Memory**: 8.66 MB average / 10.33 MB peak working set (≤ 10.68 MB private), **0 WebView2 processes**.
- The main window is created on demand and destroyed when closed (`X`), so WebView2 only runs while the UI is open; the process working set is trimmed when it returns to the tray. With the window open, WebView2's own processes are alive (the measured app process is ≈ 37–42 MB WS, plus the WebView2 process tree) — reported separately from the tray footprint.
- Closing the window with `X` keeps the app recording in the tray; tray **Salir** marks the session `CLEAN_SHUTDOWN`. Windows shutdown/logoff notifications (`WM_QUERYENDSESSION`/`WM_ENDSESSION`) also mark the session clean (and restore it if another app cancels the shutdown).

The 10-minute CSV log is not committed; the numbers above and the baseline comparison (static hidden window kept WebView2 alive: ≈ 344 MB across 6 processes plus a 42 MB app working set) are recorded in the feature log (`odd/tasks/blackbox-flight-recorder.md`, L7).

## Runtime data

- SQLite database: `%LOCALAPPDATA%\com.blackbox.desktop\blackbox.db` (WAL mode, written with `synchronous = FULL`)
- Logs: Tauri log directory for `com.blackbox.desktop`
- Local MCP endpoint: `http://127.0.0.1:47821/mcp` (loopback only; toggle + port under Settings → Servidor MCP local). Nine read-only telemetry/forensics/sensor/report tools plus `record_alert_feedback`, the only write-capable tool, restricted to the local learning tables.
- Alert outbox (`alert_outbox`) and learned rules (`learned_alert_rules`, `alert_suppressions`): tables inside the same SQLite DB (schema v3); delivery goes to Hermes' loopback webhook (`http://127.0.0.1:8644/webhooks/blackbox`) when enabled in Settings → Alertas Hermes

## Hermes Agent integration (MCP)

- Publish `hermes/config.yaml.fragment` inside the existing `mcp_servers:` block of `~/.hermes/config.yaml`:

  ```yaml
    blackbox:
      url: http://127.0.0.1:47821/mcp
      timeout: 30
      connect_timeout: 5
  ```

- Install the skill at `~/.hermes/skills/blackbox-diagnostics/SKILL.md` (source: `hermes/skills/blackbox-diagnostics/SKILL.md`).
- Tools exposed (Hermes prefixes them with `mcp__blackbox__`): 9 read-only tools (`readOnlyHint: true`) — `get_current_health`, `get_today_anomalies`, `get_top_offenders`, `get_latest_postmortem`, `get_anomaly_detail`, `inspect_process`, `get_process_activity`, `get_sensor_history`, `get_battery_thermal_report` — plus `record_alert_feedback` (`readOnlyHint: false`, `destructiveHint: false`), which only upserts a learned rule for an anomaly and never modifies telemetry or the OS. Compact JSON output; `inspect_process` covers executable path, SHA-256, Authenticode signature/signer, parent chain, TCP/UDP endpoints, prevalence and heuristic indicators (not a malware verdict).
- From WSL2, `127.0.0.1` only reaches Windows with mirrored networking (`networkingMode=mirrored`); the server itself never binds beyond loopback.

### Automatic alerts (Phase 5)

- Enable the Hermes webhook adapter in `~/.hermes/.env` with `hermes/env.alerts.fragment` (`WEBHOOK_ENABLED=true`, `WEBHOOK_PORT=8644`, `WEBHOOK_SECRET=<64-hex secret>`) and add the `platforms.webhook` block from `hermes/webhook.config.yaml.fragment` to `~/.hermes/config.yaml`. The adapter binds **only** `127.0.0.1:8644`; the route `blackbox` validates `X-Webhook-Signature-V2 = hex HMAC-SHA256(secret, "<timestamp>.<body>")`, loads the `blackbox-diagnostics` skill and delivers the agent's final answer to Telegram (`deliver: telegram`, `mirror_to_session: true` so Telegram replies keep the alert in context).
- In BlackBox → **Ajustes → Alertas Hermes (Telegram)** enable alerts, paste the same secret (stored locally in the BlackBox SQLite DB, never logged), pick minimum severity (`warning`/`critical`), cooldown per anomaly kind + top process (default 900 s) and hourly cap (default 12), and use **Probar alerta** to send a signed `blackbox.test` event through the current form values. `get_alert_status` feeds the delivery pill (pending/failed/last sent/last error).
- Events (`event_type`): `blackbox.anomaly` on a new qualifying anomaly episode (a warning that later turns critical alerts once), `blackbox.incident` when a post-mortem incident is created at startup, `blackbox.test` from the Test button. Alerts are queued in the `alert_outbox` table (schema v2) and retried with backoff up to 5 attempts; non-2xx or Hermes `{"status":"ignored"}` responses count as failures. Request IDs are stable per outbox row (`blackbox-<kind>-<id>-<createdAt>`), so replays are deduplicated while database resets do not collide.
- Restart the gateway after changing Hermes config: `hermes gateway restart` (verify `GET http://127.0.0.1:8644/health` → `{"status":"ok","platform":"webhook"}` and `hermes mcp test blackbox` → 10 tools).

### Learned alert suppression (Phase 6)

- Schema v3 adds `learned_alert_rules` (one rule per anomaly `kind` + normalized top process) and `alert_suppressions` (audit log of anomalies silenced by a rule); v4 adds `learned_rule_corroborations` (one row per rule + anomaly, so repeating feedback for the same anomaly never corroborates twice). Migrations `003_learning.sql` and `004_rule_corroborations.sql` upgrade earlier databases in place.
- Feedback comes from Hermes via `mcp__blackbox__record_alert_feedback` (after investigating a `blackbox.anomaly`) or directly from the user: **Anomalías → expandir → “Es normal” / “Sospechosa”**, or a Telegram reply to a delivered alert (`userConfirmed: true`). User confirmations suppress immediately (90-day TTL); Hermes-sourced benign rules need 2 corroborations from distinct anomalies when the Authenticode signature is valid, or 3 when it is invalid or could not be verified (30-day TTL). `suspicious`/`malicious` never suppress and override a previous benign rule.
- Before enqueueing a webhook, `enqueue_anomaly_alerts` consults the active rule: repeated `warning` anomalies covered by a benign rule are recorded in `alert_suppressions` and in the feed with a **suprimida** badge, and no outbox row/Telegram message is produced. Critical anomalies ignore learned rules; warnings whose value or score exceeds 2× the learned benign maximum re-alert (skipping cooldown; hourly cap still applies). Incidents are never suppressed.
- **Ajustes → Aprendizaje y reglas aprendidas** lists rules (verdict, source, corroborations, hits, max benign value, expiry, note), allows pausing/reactivating or deleting them, and shows recently suppressed anomalies. `get_anomaly_detail` exposes `suppression` and `learnedRule` when present.

### Fan-load episodes (Phase 7)

- Schema v5 extends the `anomalies.kind` CHECK with `fan_load` and seeds `anomaly.fan_load.cpu_pct` (default 40 %) and `anomaly.fan_load.window_seconds` (default 60 s).
- The evaluator keeps a rolling window of 1 Hz CPU samples; when the window average reaches the threshold it records/updates one folded `fan_load` episode (`value` = average CPU %, `message` = "Carga sostenida de CPU: X% promedio en Ys — Proceso top: … (posible ventilador alto)" plus "· Ventilador: N rpm" when available), attributed to the process with the highest accumulated CPU across the window (pid of its peak second). It stays open until the average drops 20 % below the threshold (hysteresis; a missed tick never closes an active episode) and snapshots `fanRpm` when a sensor provider exposes it.
- `fan_load` episodes are informational: they appear in the Anomalías feed (Ventilador filter), `get_today_anomalies.byKind.fan_load`, `get_top_offenders` and `get_anomaly_detail`, and **never** enqueue a Hermes webhook. Settings shows both thresholds; `get_current_health.thresholds` includes `fanLoadCpuPct`/`fanLoadWindowSeconds`.
- Hardware note (Dell Inspiron 15 3511): Windows WMI exposes no fan RPM or temperature on this laptop (`Win32_Fan.DesiredSpeed` is null, `MSAcpi_ThermalZoneTemperature` is unsupported, thermal perf counters are absent); even Dell TechHub's own logging fails reading EC fans. Real temperatures/RPM are captured when a provider exists: **LibreHardwareMonitor v0.9.4** (the last version with the WMI provider `ROOT\LibreHardwareMonitor`; v0.9.5+ removed it) running as administrator. The sensor worker re-probes LHM every 30 s even while on the ACPI fallback, so starting LHM after BlackBox needs no restart. On this Dell, LHM exposes CPU package/core temperatures but **no fan sensors**, so `fanRpm` stays null and the sustained-CPU `fan_load` episode remains the fan proxy and cause attribution.

### Extra sensor audit (Phase 8)

- Schema v6 adds `sensor_samples` (one row per curated sensor every 15 s; kept for `max(telemetry retention, 48 h)` so rollups never read partial raw data) and `sensor_hourly` (hourly min/avg/max/count rollups recomputed each minute for the last two complete hours, before retention prunes raw rows; kept 365 days).
- Curated LHM sensors (matched by identifier/sensor type/name): `cpu_package_power_w`, `cpu_platform_power_w`, `cpu_package_temp_c`, `cpu_core_clock_mhz`, `cpu_core_voltage_v`, `gpu_load_pct`, `gpu_power_w`, `battery_charge_pct`, `battery_degradation_pct`, `battery_remaining_mwh`, `battery_fully_charged_mwh`, `battery_designed_mwh`, `battery_power_w`, `battery_voltage_v`, `ssd_used_pct`, `ssd_activity_pct`.
- MCP: `get_current_health.sensors.extra` carries the latest values; `get_sensor_history(hours 1–720, keys?, hourly?)` returns latest + min/avg/max/count per sensor and optional hourly buckets (`hour` local, `min/avg/max/n`). UI: Live Monitor shows the latest values as "Sensores LHM" chips (refreshed every 15 s). `get_current_health` still reports `sensorsUnavailable` when no provider is present.

### Battery/thermal audit and CPU throttling (Phase 9)

- Schema v7 extends the `anomalies.kind` CHECK with `cpu_throttle` (rows/indexes/AUTOINCREMENT preserved) and seeds `anomaly.cpu_throttle.load_pct=50`, `max_mhz=1600`, `seconds=5` (validated; editable in Settings).
- The evaluator receives the latest LHM clock (`cpu_core_clock_mhz`) each tick: when CPU load ≥ `load_pct` AND the clock is ≤ `max_mhz` for ≥ `seconds`, it records/updates one folded `cpu_throttle` warning episode (`value` = minimum clock MHz, `unit` "MHz", message "CPU limitada: … MHz con carga …% durante … s · T °C — Proceso top: …"). It closes when load/clock recover. Record-only: never enqueued to Hermes (like `fan_load`).
- MCP `get_battery_thermal_report(hours 1–720, default 24)` returns battery health (charge/degradation/healthPct/remaining/fully-charged/designed/power/voltage + window ranges), thermal/CPU stats (package temp/power, platform power, clock, GPU load/power, 1 Hz CPU temp, hot samples ≥ thermal limit), `cpu_throttle` and `fan_load` episode summaries/lists, and hourly trend buckets (last 72 per series) for temp/power/degradation. Live UI view **Batería y térmica** shows cards, hourly sparklines, battery/thermal stats and episode lists (24 h / 3 días / 7 días).

## Linux / VPS headless daemon (`blackboxd`)

`blackboxd/` is a standalone ultra-lightweight Rust daemon (no GUI/Tokio) that samples CPU, RAM, load average and disk I/O from `/proc` at 1 Hz into SQLite WAL (`synchronous = FULL`), exposes local MCP at `http://127.0.0.1:47821/mcp`, and can optionally push heartbeats/anomalies to your own private Fleet Hub (`hub/`).

```bash
git clone https://github.com/GdCastellano/blackbox.git
cd blackbox/blackboxd
cargo build --release
./target/release/blackboxd
```

Optional systemd unit: `blackboxd/blackboxd.service`. To connect a Linux VPS to your own zero-cost Cloudflare Workers + D1 Fleet Hub + installable PWA, see [`hub/README.md`](hub/README.md).

## License

MIT — see [`LICENSE`](LICENSE).
