<p align="center">
  <img src="src-tauri/icons/128x128@2x.png" width="112" alt="BlackBox icon" />
</p>

<h1 align="center">BlackBox</h1>

<p align="center">
  <b>The flight recorder for your Windows PC.</b><br/>
  Samples the machine at 1 Hz, survives hard freezes, reconstructs the seconds before a crash,
  and hands your AI agent read-only forensics over a local MCP server.
</p>

<p align="center">
  <b>English</b> · <a href="README.es.md">Español</a>
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%2010%2F11%20%C2%B7%20Linux%20daemon-111113?style=flat-square" />
  <img alt="Tauri 2" src="https://img.shields.io/badge/Tauri-2.x-24c8db?style=flat-square&logo=tauri&logoColor=white" />
  <img alt="Rust" src="https://img.shields.io/badge/Rust-2024-000000?style=flat-square&logo=rust&logoColor=white" />
  <img alt="React 19" src="https://img.shields.io/badge/React-19-61dafb?style=flat-square&logo=react&logoColor=111113" />
  <img alt="SQLite WAL" src="https://img.shields.io/badge/SQLite-WAL%20%2B%20FULL-003b57?style=flat-square&logo=sqlite&logoColor=white" />
  <img alt="UI languages" src="https://img.shields.io/badge/UI-English%20%7C%20Espa%C3%B1ol-10b981?style=flat-square" />
  <img alt="License MIT" src="https://img.shields.io/badge/license-MIT-10b981?style=flat-square" />
</p>

<p align="center">
  <img src="docs/screenshots/en/live-monitor.png" alt="BlackBox Live Monitor: 1 Hz CPU, RAM, disk latency and I/O with CPU temperature, live network, sensors and top processes" width="100%" />
</p>

<p align="center">
  <a href="#why-blackbox">Why BlackBox</a>
  ·
  <a href="#screenshots">Screenshots</a>
  ·
  <a href="#quickstart">Quickstart</a>
  ·
  <a href="#mcp-server--ai-agents">MCP &amp; agents</a>
  ·
  <a href="#hermes-agent--telegram">Hermes &amp; Telegram</a>
  ·
  <a href="#architecture--privacy">Architecture</a>
  ·
  <a href="#documentation--repo-map">Docs</a>
</p>

---

## Why BlackBox

Task Manager tells you what is happening *now*. BlackBox tells you what happened **during the freeze**, and gives an AI agent the evidence to explain it.

| | |
| --- | --- |
| **1 Hz flight recorder** | CPU, frequency, RAM, SSD latency/throughput/queue, disk I/O, AC/battery power source (`acOnline`) and per-process usage every second into SQLite (`WAL` + `synchronous = FULL`), so the last seconds before a hard freeze survive a power cut. |
| **Micro-anomaly engine** | Detects SSD latency, sustained CPU, RAM pressure, thermals, sustained load (`fan_load`), CPU throttling (`cpu_throttle`) and possible cryptomining (`crypto_mining`) as folded episodes with the top process, value, score and context. |
| **Post-mortem reconstruction** | An unclean session creates an incident with the last-60 s timeline, correlated Windows Event Log records, power-source changes around the last heartbeat (charger plug/unplug marker), a DVR-style scrubber, manual bookmarks (`Ctrl+Shift+B`) and JSON / Markdown / HTML export. |
| **Hardware map** | A live blueprint of your laptop: CPU, RAM, NVMe, battery and fan/load state, with per-component status and the processes pushing the CPU. |
| **Read-only forensics** | Inspect any process from the Live Monitor: executable path, command line, parent chain, SHA-256, Authenticode signature/signer, TCP/UDP endpoints, prevalence and heuristic indicators (including `miner_binary`, `stratum_url`, `pool_host` and `miner_flags` when detected). |
| **Battery & thermal audit** | Battery health, capacity and degradation, CPU package temperature/power, GPU load/power, hot samples and throttling episodes, with hourly rollups (via the bundled embedded helper: LibreHardwareMonitorLib 0.9.6 + PawnIO, no separate download; legacy WMI 0.9.4 and loopback HTTP 0.9.5+ remain supported). |
| **Agent-ready MCP** | Loopback MCP server with **11 tools**: 9 read-only telemetry/forensics/sensor/report tools plus 2 local writers for learned rules and Hermes diagnoses. |
| **Hermes Agent + Telegram** | On new anomalies, post-mortems, or remote Fleet Hub threshold alerts, BlackBox/`blackboxd` send a signed loopback webhook to Hermes Agent, which investigates (or analyzes the fleet payload), answers on Telegram, and records local verdicts. |
| **Visual Forensic Reports** | One-click printable HTML/PDF forensic report with the BlackBox logo, KPI sensor cards, inline SVG Top-8 CPU process bar chart, anomaly log, and SHA-256 integrity seal. |
| **Widget HUD & OBS Overlay** | Draggable floating micro-HUD with click-through pin mode and customizable metrics (temperature, CPU, GPU, RAM, SSD latency, battery, network download/upload/latency), plus a transparent OBS Browser Source (`http://127.0.0.1:47821/overlay`) for streamers. |
| **Linux / VPS Guard (`blackboxd`)** | Standalone headless daemon (~5 MB RAM, zero GUI/Tokio) with OOM Killer detection, SSH brute-force detection, crypto-mining guard, terminal `--status` / `--report` commands, and a built-in `--hub` Fleet Dashboard (fleet map, node drawer, scaling advisor, guided tour, network metrics, and automatic local Windows node). |
| **Network monitor & speed test** | Live download/upload Mbps, latency, jitter and packet loss in the Live Monitor, an on-demand Cloudflare speed test saved locally, and network thresholds/alerts in the Fleet Hub (including the remote Linux `blackboxd` sampler). |
| **Sensors observatory** | Dedicated `Sensores` sidebar view with a temperature hero (status, threshold meter, trend, min/avg/max) and rich history cards for every curated sensor, plus customizable Live Monitor blocks/extra sensor cards and HUD metrics from Settings → Interfaz. |
| **1-Minute Alerts & AI MCP** | Universal `BLACKBOX_WEBHOOK_URL` (ntfy.sh, Discord, Telegram) plus a loopback MCP server (`127.0.0.1:47821/mcp`) compatible with Hermes, Claude Code, Cursor, Codex, Gemini CLI, and OpenCode. |
| **Tiny footprint** | Release build minimized to tray, measured on Windows 11 x64 over 10 minutes: **0.34 % avg CPU**, **8.66 MB avg / 10.33 MB peak working set**, **0 WebView2 processes** while closed. |
| **Bilingual UI** | Interface in **English** or **Spanish**, switched instantly from Settings, remembered on the device; the tray menu follows the selected language. |
| **Mining guard** | Flags live processes matching miner signals (`miner_binary`, `stratum_url`, `pool_host`, `miner_flags`) that also keep process CPU above the configured minimum for the configured duration; records a folded `crypto_mining` warning with evidence and alerts Hermes. |

## Screenshots

<p align="center">
  <img src="docs/screenshots/en/hardware.png" alt="Hardware map: live blueprint with CPU, RAM, NVMe, battery and fan/load status" width="100%" />
</p>
<p align="center"><sub><b>Hardware map</b>: live laptop blueprint with per-component status and top CPU processes.</sub></p>

<p align="center">
  <img src="docs/screenshots/en/sensors.png" alt="Sensors observatory: CPU temperature hero with thresholds and trend, plus per-sensor history cards" width="100%" />
</p>
<p align="center"><sub><b>Sensors observatory</b>: CPU temperature hero with thresholds and trend, plus history cards for every curated sensor (power, clocks, voltage, battery).</sub></p>

<p align="center">
  <img src="docs/screenshots/en/postmortem.png" alt="Post-Mortem view with incident timeline and charts" width="49%" />
  <img src="docs/screenshots/en/anomalies.png" alt="Anomalies feed with filters, details and Hermes feedback" width="49%" />
</p>
<p align="center"><sub><b>Post-Mortem</b>: timeline, DVR scrubber and export · <b>Anomalies</b>: episodes, context and Hermes feedback.</sub></p>

<p align="center">
  <img src="docs/screenshots/en/battery-thermal.png" alt="Battery and thermal audit view" width="100%" />
</p>
<p align="center"><sub><b>Battery &amp; thermal</b>: battery health, CPU temps/power, throttling and fan-load episodes, hourly trends.</sub></p>

## Quickstart

### Windows desktop app

Requirements: Windows 10/11 x64, Node.js 22+, Rust stable 1.85+ (MSVC toolchain), WebView2 runtime and the Tauri CLI installed through npm. The embedded sensor helper targets .NET Framework 4.8, included in Windows 10/11.

```powershell
git clone https://github.com/GdCastellano/blackbox.git
cd blackbox
npm install
npm run tauri dev     # development
npm run tauri build   # release exe + NSIS installer (src-tauri/target/release, .../bundle/nsis)
```

Once a GitHub Release is published, `scripts/install.ps1` downloads and runs the NSIS installer for you.

### Linux / VPS daemon (`blackboxd`) & Headless Terminal Mode

`blackboxd` is a standalone, headless Rust daemon (no GUI, no Tokio, ~5 MB RSS): it reads `/proc` at 1 Hz into SQLite WAL (`synchronous = FULL`), detects **OOM Killer**, **SSH brute-force**, and **crypto-miners**, and exposes a local MCP endpoint on `127.0.0.1:47821`.

```bash
git clone https://github.com/GdCastellano/blackbox.git
cd blackbox/blackboxd
cargo build --release
./target/release/blackboxd
```

**Terminal-only VPS commands (no GUI required):**
- Interactive terminal UI over SSH (Live, Anomalies and Incident tabs; reads the same SQLite DB live): `blackboxd --tui`
- One-shot ASCII status summary: `blackboxd --status`
- Standalone HTML forensic report over SSH: `blackboxd --report > forensic-report.html`
- Smoke-check health & config: `blackboxd --check`
- Self-hosted multi-machine Fleet Hub (`http://0.0.0.0:47822`):
  ```bash
  BLACKBOX_HUB_TOKEN=my-secret blackboxd --hub
  ```
  Then point each VPS or machine to your hub:
  ```bash
  BLACKBOX_HUB_URL=http://<HUB-IP>:47822/ingest BLACKBOX_HUB_TOKEN=my-secret blackboxd
  ```
  The Fleet Hub dashboard is self-contained (bundled fonts, works offline on your LAN): fleet map, node drawer with hourly CPU/storage hotspots, priorities, activity feed, 3-step add-server wizard, and guided tour. When `blackboxd --hub` runs on Windows next to the BlackBox desktop app, the local laptop/desktop is added automatically from its read-only SQLite database (`BLACKBOX_HUB_LOCAL_GROUP`, `BLACKBOX_HUB_LOCAL_TYPE`, optional `BLACKBOX_HUB_LOCAL_DB`); remote nodes keep pushing to `/ingest`. Use `BLACKBOX_HUB_BIND=0.0.0.0` for LAN access and keep `BLACKBOX_HUB_TOKEN` secret.
  To forward remote fleet anomalies to Hermes/Telegram, start the hub with the same loopback webhook secret Hermes uses:
  ```bash
  BLACKBOX_HERMES_WEBHOOK_URL=http://127.0.0.1:8644/webhooks/blackbox \
  BLACKBOX_HERMES_WEBHOOK_SECRET=<same WEBHOOK_SECRET as Hermes> \
  BLACKBOX_HERMES_WEBHOOK_MIN_SEVERITY=warning \
  blackboxd --hub
  ```
  `BLACKBOX_HERMES_WEBHOOK_MIN_SEVERITY` accepts `warning` (default) or `critical`; the URL is restricted to loopback (`127.0.0.1`/`localhost`). Remote nodes that report `anomaly` objects are forwarded, and the hub also derives threshold anomalies for remote nodes (disk >= 85 % warning / >= 92 % critical; CPU, RAM and temperature >= 85/95) on crossing, escalation, or a new breach after recovery. The local Windows node is excluded because its desktop app has its own Hermes outbox. Alerts are signed with `X-Webhook-Signature-V2` and delivered asynchronously as `blackbox.fleet_anomaly`; add that event to the Hermes webhook route (see `hermes/webhook.config.yaml.fragment`) and restart the gateway.

### Phone & Chat Alerts in 1 Minute (Zero Setup)

Set `BLACKBOX_WEBHOOK_URL` on any `blackboxd` instance to receive instant `high`/`critical` alerts (OOM Killer, SSH brute-force, crypto-mining, CPU/RAM/thermal spikes):

| Channel | Command (copy & paste) |
| --- | --- |
| **ntfy.sh (free phone push, no signup)** | `BLACKBOX_WEBHOOK_URL=https://ntfy.sh/my-blackbox-alerts blackboxd` |
| **Discord** | `BLACKBOX_WEBHOOK_URL=https://discord.com/api/webhooks/<ID>/<TOKEN> blackboxd` |
| **Telegram** | `BLACKBOX_WEBHOOK_URL="https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<ID>" blackboxd` |

### Streamers: OBS Browser Source Overlay

While BlackBox is running on Windows, add a **Browser Source** in OBS Studio or Streamlabs pointing to:
```text
http://127.0.0.1:47821/overlay
```
It renders a transparent live HUD (CPU, Temp, GPU, RAM) refreshed every second with zero window capture overhead.

### Connect Any AI Agent in 30 Seconds (MCP)

Every local endpoint binds **only** to `http://127.0.0.1:47821/mcp` (read-only telemetry & forensics, never modifies your OS):

- **Claude Code**: `claude mcp add --transport http blackbox http://127.0.0.1:47821/mcp`
- **Hermes Agent**: `mcp_servers.blackbox.url: http://127.0.0.1:47821/mcp`
- **Codex** (`~/.codex/config.toml`): `[mcp_servers.blackbox]` with `url = "http://127.0.0.1:47821/mcp"`
- **Gemini CLI** (`~/.gemini/settings.json`): `{"mcpServers":{"blackbox":{"httpUrl":"http://127.0.0.1:47821/mcp"}}}`
- **Cursor / OpenCode / Generic MCP**: open **Settings -> MCP & Hermes** inside BlackBox for 1-click copyable configs.

Once connected, just ask your agent: *"Why did my PC freeze 5 minutes ago?"* or *"Which process is causing disk latency today?"*

### Multi-machine Fleet Hub + PWA (`$0` BYOH on Cloudflare)

Deploy your own private fleet dashboard and installable PWA on Cloudflare Workers + D1 (free tier) and push heartbeats from one or more VPS daemons. See [`hub/README.md`](hub/README.md) for the 3-step deploy (`wrangler d1 create` → `schema.sql` → `wrangler deploy`), the ingest API and the Fleet MCP endpoint.

## MCP server & AI agents

The Windows app exposes 11 MCP tools over HTTP (`127.0.0.1:47821/mcp`). Nine are read-only (`readOnlyHint: true`); two write only to local learning/analysis tables and never touch telemetry or the OS.

| Tool | Access | What it returns |
| --- | --- | --- |
| `get_current_health` | read-only | Latest 1 Hz sample: CPU %, frequency, RAM %, disk latency/queue/throughput, power source (`acOnline`: true = AC, false = battery, null = unknown), sensors/extra sensor values, active `sensorsProvider` (`helper`, `wmi`, `http`, `acpi` or `none`) and configured thresholds. |
| `get_today_anomalies` | read-only | Today's anomaly total, counts by kind/severity, the worst peak with time and processes, and the recent list. |
| `get_top_offenders` | read-only | Processes that most often appeared as top process during anomalies in the last N hours, with per-kind breakdown. |
| `get_latest_postmortem` | read-only | Latest incident (freeze, sudden shutdown or abnormal app exit): 60 s timeline (per-second `acOnline`), top processes, summary, `powerSource` (source at heartbeat and last AC/battery change with `beforeLastHeartbeatMs`) and linked Event Log entries. |
| `get_anomaly_detail` | read-only | Full anomaly record: times, value vs threshold, score, message, top process, second-level context, suppression/learned rule and Hermes analysis. |
| `inspect_process` | read-only | Read-only forensic evidence for a live process: path, command line, parent chain, SHA-256, Authenticode signature, TCP/UDP endpoints, prevalence, heuristic indicators (plus mining signals `miner_binary`/`stratum_url`/`pool_host`/`miner_flags` when matched). |
| `get_process_activity` | read-only | History of a process in BlackBox: top-process appearances, first/last seen and CPU/RAM/disk peaks. |
| `get_sensor_history` | read-only | Latest values plus min/avg/max/count per curated LHM sensor for a 1–720 h window, optionally with hourly buckets for trends. |
| `get_battery_thermal_report` | read-only | Battery health/capacity/degradation, CPU temperature/power, GPU stats, hot samples, `cpu_throttle`/`fan_load` episodes and hourly trends. |
| `record_alert_feedback` | local writer | Records Hermes' verdict (`benign` / `suspicious` / etc.) for an anomaly so corroborated benign rules suppress repeated false alarms. |
| `record_anomaly_analysis` | local writer | Stores Hermes' diagnosis for one anomaly (`anomaly_analyses`) so it shows up inside the Anomalies view. |

The JSON outputs are compact; `inspect_process` is evidence, not a malware verdict. `fan_load` and `cpu_throttle` episodes are record-only: they appear in the feed and reports but **never** enqueue a Hermes webhook. `crypto_mining` warnings are alertable and carry the matched mining indicators in their context; thresholds live in **Settings → Thresholds → Mining detection** (defaults: 1 % process CPU for 3 s).

## Hermes Agent & Telegram

BlackBox can send signed alerts to a local Hermes Agent webhook, which investigates with the MCP tools, answers in Telegram, and writes its verdict back into BlackBox.

- **Configure**: enable alerts in **Settings → Hermes alerts (Telegram)**, paste the shared HMAC secret (stored only in the local SQLite DB, never logged), choose minimum severity, cooldown per anomaly kind + top process and hourly cap. **Test alert** sends a signed `blackbox.test` event.
- **Webhook**: events (`blackbox.anomaly`, `blackbox.incident`, `blackbox.test`, and `blackbox.fleet_anomaly` from `blackboxd --hub`) go to Hermes' loopback webhook (`http://127.0.0.1:8644/webhooks/blackbox` by default) with `X-Webhook-Signature-V2 = HMAC-SHA256(secret, "<timestamp>.<body>")`. Delivery uses an outbox with backoff retries (up to 5 attempts); non-2xx or `{"status":"ignored"}` count as failures; request IDs are stable per outbox row.
- **Fleet Hub alerts**: run `blackboxd --hub` with `BLACKBOX_HERMES_WEBHOOK_URL` and `BLACKBOX_HERMES_WEBHOOK_SECRET` (see the Fleet Hub section above). `blackbox.fleet_anomaly` events include the remote machine snapshot and hub scaling advice; Hermes answers from that payload without calling the local desktop MCP tools or writing local feedback/analysis. The webhook fragment and `blackbox-diagnostics` skill already cover this event.
- **Skill**: install [`hermes/skills/blackbox-diagnostics/SKILL.md`](hermes/skills/blackbox-diagnostics/SKILL.md) at `~/.hermes/skills/blackbox-diagnostics/SKILL.md`. It teaches Hermes when to call each tool, how to correlate thresholds and how to answer in a short humanized Telegram format.
- **Learning loop**: Hermes calls `record_alert_feedback` after investigating, or the user answers **Benign** / **Suspicious** directly in the anomaly detail. User confirmations suppress immediately (90-day TTL); Hermes-sourced benign rules need **2 distinct-anomaly corroborations** when the process has a valid Authenticode signature and **3** when it is invalid/unverified (30-day TTL). `suspicious`/`malicious` never suppress. Critical anomalies and incidents ignore learned rules; warnings whose value or score exceeds 2× the learned benign maximum re-alert (hourly cap still applies).
- **Hermes diagnoses in the UI**: the anomaly detail can ask Hermes for an analysis (`request_hermes_analysis`); Hermes saves it with `record_anomaly_analysis` and BlackBox shows it under **Hermes opinion**.
- **Mining guard**: `crypto_mining` warnings are alertable (unlike record-only `fan_load`/`cpu_throttle`). Detection needs a miner signal on a live process plus sustained CPU above `cryptoMiningCpuPct` for `cryptoMiningSeconds`; `inspect_process` reports the same `miner_binary`/`stratum_url`/`pool_host`/`miner_flags` indicators, and the skill teaches Hermes to triage them without treating them as a malware verdict (a GPU miner using negligible CPU or a renamed hardcoded binary may not match).
- **Restart the gateway** after changing Hermes config: `hermes gateway restart` → verify `GET http://127.0.0.1:8644/health` and `hermes mcp test blackbox` (11 tools).

`hermes/config.yaml.fragment`, `hermes/env.alerts.fragment` and `hermes/webhook.config.yaml.fragment` contain the copy-paste configuration fragments.

## Architecture & privacy

```mermaid
flowchart LR
  subgraph PC["Windows PC · BlackBox"]
    S["1 Hz sampler<br/>PDH · sysinfo · WMI"] --> DB[("SQLite WAL<br/>synchronous = FULL")]
    EMB["Embedded sensor helper (BlackBox)<br/>LibreHardwareMonitorLib 0.9.6 + PawnIO<br/>loopback 127.0.0.1:47823"] --> SENS["Extra sensors<br/>every 15 s + hourly rollups"]
    SENS --> DB
    S --> E["Anomaly evaluator<br/>7 folded episode kinds"]
    E --> DB
    DET["Post-mortem detector"] --> DB
    DB --> MCP["Local MCP server<br/>127.0.0.1:47821/mcp"]
    DB --> OUT["Alert outbox<br/>retries + backoff"]
    UI["React UI · EN / ES<br/>Live · Hardware · Post-Mortem<br/>Anomalies · Battery &amp; thermal · Settings"] --> DB
  end
  OUT -- "HMAC-SHA256 webhook" --> H["Hermes Agent"]
  H -- "loopback MCP · read-only + 2 writers" --> MCP
  H --> TG["Telegram"]
  D["blackboxd · Linux / VPS<br/>1 Hz /proc → SQLite WAL"] --> HUB["Your Fleet Hub + PWA<br/>Cloudflare Workers + D1"]
  D -. "optional push" .-> HUB
```

- **Local by design**: data lives in `%LOCALAPPDATA%\com.blackbox.desktop\blackbox.db` (SQLite WAL, written with `synchronous = FULL`); logs stay in the Tauri log directory. Nothing is uploaded anywhere: the only network calls are loopback (MCP `127.0.0.1:47821`, Hermes webhook on loopback) and, if you enable it, your own Fleet Hub.
- **Tray-first footprint**: the main window is created on demand and destroyed when closed (`X`), so WebView2 only runs while the UI is open; closing it keeps recording in the tray. Tray **Quit** marks the session `CLEAN_SHUTDOWN`; Windows shutdown/logoff notifications (`WM_QUERYENDSESSION`/`WM_ENDSESSION`) also mark it clean. Opening the window adds WebView2's process tree on top of the Rust process (reported separately from the tray footprint).
- **Retention**: raw 1 Hz telemetry is a rolling buffer (24 h default, 1–720 h); anomalies 30 days (0 = keep); incidents and bookmarks are never deleted by default (0 = keep). Extra sensor samples are kept for `max(telemetry retention, 48 h)`; hourly sensor rollups 365 days; `sensor_hourly` is recomputed for the last two complete hours before retention prunes raw rows.
- **Hardware truth**: BlackBox ships its own headless **embedded sensor helper** built on LibreHardwareMonitorLib **0.9.6** (MPL-2.0) with the bundled PawnIO driver installer (LGPL-2.1 modules). **Settings → System & data → Embedded sensors** installs it with one UAC prompt: it copies to `%ProgramFiles%\BlackBoxSensorHelper`, registers a `HighestAvailable` logon task and serves `/health` + `/sensors` only on loopback `127.0.0.1:47823`; no separate LHM download or tray app is needed. The sensor worker prefers the helper when PawnIO is ready, then falls back to a legacy manual LibreHardwareMonitor WMI 0.9.4 or its loopback web server 0.9.5+ (`http://127.0.0.1:8085/data.json`), then ACPI. `get_current_health` reports the active source in `sensorsProvider` (`helper`, `wmi`, `http`, `acpi` or `none`). Without any provider, BlackBox degrades gracefully: `get_current_health` reports `sensorsUnavailable` and thresholds stay in their fallback mode. Temperatures at 0 °C or outside 0–150 °C (and zero fan/clock readings) are treated as missing instead of real values. On laptops that expose no fan RPM or temperature (e.g. Dell Inspiron 15 3511), `fan_load` remains a sustained-CPU proxy and `fanRpm` stays `null`. Linux is different: LHM's sensor stack is Windows-only; the `blackboxd` VPS daemon reads `/proc` and native Linux sensors belong to `/sys/class/hwmon`.
- **UI language**: the React UI ships complete **English** and **Spanish** copy. First launch follows the OS language, `Settings → Interface language` switches instantly, and the preference persists in `localStorage["blackbox.language"]`; the native tray menu is re-labelled in place through the `set_tray_language` command. Recorded diagnostics (anomaly messages, incident headlines, Hermes replies) remain as captured.

## Footprint

Measured on Windows 11 x64 (8 logical cores) with the release build minimized to the tray over a 10-minute run:

- **CPU**: avg 0.34 % of total capacity (0.28–0.42 % per 15 s interval), 1 Hz sampling with 0 skipped seconds.
- **Memory**: 8.66 MB average / 10.33 MB peak working set (≤ 10.68 MB private), **0 WebView2 processes**.
- Baseline comparison (static hidden window keeping WebView2 alive): ≈ 344 MB across 6 processes plus a 42 MB app working set.

The 10-minute CSV log is not committed; the numbers are recorded in the feature log (`odd/tasks/blackbox-flight-recorder.md`, L7).

## Repository layout

| Path | What it is |
| --- | --- |
| `src-tauri/` | Rust backend: 1 Hz collector, SQLite storage & migrations (schema v11), anomaly evaluator, mining-signal matcher, post-mortem detector, forensics, reports, MCP server, Hermes alerts, tray. |
| `src/` | React 19 + TypeScript + Tailwind 4 UI: Live Monitor, Hardware, Post-Mortem, Anomalies, Battery & thermal, Settings, plus i18n (`src/lib/i18n*`). |
| `hermes/` | Hermes Agent skill (`blackbox-diagnostics`) and config fragments (MCP, webhook, alerts `.env`). |
| `blackboxd/` | Headless Linux/VPS flight-recorder daemon (Rust, `/proc`, SQLite, local MCP, optional Fleet Hub push) + systemd unit. |
| `hub/` | BYOH Fleet Hub + installable PWA: Cloudflare Worker, D1 schema, ingest API and Fleet MCP. |
| `scripts/` | Windows (`install.ps1`) and Linux (`install.sh`) installers for published releases. |
| `odd/tasks/` | Organic Driven Development specs, decisions and live verification logs for every feature phase. |
| `docs/screenshots/` | README screenshots, captured from the running release app in English and Spanish. |

## Documentation & repo map

- [`hub/README.md`](hub/README.md): Fleet Hub + PWA deployment, ingest API, Fleet MCP.
- [`hermes/skills/blackbox-diagnostics/SKILL.md`](hermes/skills/blackbox-diagnostics/SKILL.md): Hermes diagnostics playbook.
- [`odd/tasks/blackbox-flight-recorder.md`](odd/tasks/blackbox-flight-recorder.md): phases 1–4 + T9 spec/log.
- [`odd/tasks/blackbox-hermes-alerts.md`](odd/tasks/blackbox-hermes-alerts.md) · [`blackbox-learning.md`](odd/tasks/blackbox-learning.md) · [`blackbox-fan-load.md`](odd/tasks/blackbox-fan-load.md) · [`blackbox-sensor-audit.md`](odd/tasks/blackbox-sensor-audit.md) · [`blackbox-battery-thermal.md`](odd/tasks/blackbox-battery-thermal.md): phases 5–9.
- [`odd/tasks/blackbox-i18n-docs.md`](odd/tasks/blackbox-i18n-docs.md): bilingual UI, READMEs and screenshots.

<details>
<summary><b>Implementation history</b> (phases 1–9 + follow-up features)</summary>

| Milestone | Scope |
| --- | --- |
| Phase 1–4 | Project structure, SQLite schema, Rust 1 Hz backend, React UI (Live Monitor, Post-Mortem scrubber, Anomalies, Settings), read-only MCP server + Hermes skill. |
| Phase 5 | Hermes alert webhook with outbox + retries, process forensics MCP tools, Settings alerts panel. |
| Phase 6 | Learned alert suppression (schema v3–v4), `record_alert_feedback`, false-alarm feedback, learned-rules panel. |
| Phase 7 | Sustained CPU load / fan proxy episodes (`fan_load`, schema v5). |
| Phase 8 | Curated LibreHardwareMonitor sensors every 15 s, hourly rollups (schema v6), `get_sensor_history`, Live Monitor chips. |
| Phase 9 | Battery/thermal audit view, CPU throttling episodes (`cpu_throttle`, schema v7), `get_battery_thermal_report`. |
| Follow-ups | Hardware blueprint, process forensics drawer, DVR scrubber, Hermes diagnoses (`anomaly_analyses`, schema v9), manual bookmarks (schema v8), `blackboxd` Linux/VPS daemon, Fleet Hub + PWA, bilingual UI + docs, crypto-mining guard (`crypto_mining`, schema v10). |

</details>

## License

MIT: see [`LICENSE`](LICENSE).
