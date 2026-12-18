# BlackBox

Ultra-lightweight Windows telemetry monitor and **flight recorder** built with Tauri v2 (Rust + React/TypeScript/Tailwind).

BlackBox samples the machine at 1 Hz, persists every second to SQLite (WAL + `synchronous = FULL`) so the last seconds before a hard freeze survive a power cut, flags micro-anomalies (SSD latency, sustained CPU, RAM pressure, thermals), freezes a post-mortem snapshot when the previous session died uncleanly (plus correlated Windows Event Log records), and exposes a local read-only MCP server for Hermes Agent at `http://127.0.0.1:47821/mcp`.

## Status (phase plan)

| Phase | Scope | Status |
| --- | --- | --- |
| 1 | Project structure, `Cargo.toml`, Tauri config, SQLite schema v1 | **Done** |
| 2 | Rust backend: storage, 1 Hz collector (PDH/sysinfo/WMI), anomaly rules, post-mortem + Event Log, tray/autostart | **Done** (live GUI tray check in Phase 3) |
| 3 | React UI: Live Monitor, Post-Mortem scrubber, Anomalies, Settings | **Done** |
| 4 | Read-only MCP server, Hermes config snippet, `SKILL.md` | **Done** |

Feature specification and task log: [`odd/tasks/blackbox-flight-recorder.md`](odd/tasks/blackbox-flight-recorder.md).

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
npm run tauri build  # build the NSIS installer
```

The Rust backend lives in `src-tauri/`; the React frontend lives in `src/`.

## Runtime data

- SQLite database: `%LOCALAPPDATA%\com.blackbox.desktop\blackbox.db` (WAL mode, written with `synchronous = FULL`)
- Logs: Tauri log directory for `com.blackbox.desktop`
- Local MCP endpoint (read-only): `http://127.0.0.1:47821/mcp` (loopback only; toggle + port under Settings → Servidor MCP local)

## Hermes Agent integration (MCP)

- Publish `hermes/config.yaml.fragment` inside the existing `mcp_servers:` block of `~/.hermes/config.yaml`:

  ```yaml
    blackbox:
      url: http://127.0.0.1:47821/mcp
      timeout: 30
      connect_timeout: 5
  ```

- Install the skill at `~/.hermes/skills/blackbox-diagnostics/SKILL.md` (source: `hermes/skills/blackbox-diagnostics/SKILL.md`).
- Tools exposed (Hermes prefixes them with `mcp_blackbox_`): `get_current_health`, `get_today_anomalies`, `get_top_offenders`, `get_latest_postmortem`. All read-only, `readOnlyHint: true`, compact JSON output.
- From WSL2, `127.0.0.1` only reaches Windows with mirrored networking (`networkingMode=mirrored`); the server itself never binds beyond loopback.
