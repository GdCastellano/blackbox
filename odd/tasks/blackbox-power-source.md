# BlackBox Power Source Monitoring

Objective: record AC/battery power source at 1 Hz, surface power changes around the last heartbeat in post-mortems, filter invalid zero sensor readings, and leave autostart plus the Hermes gateway active on this laptop.
Branch: `feat/power-source-monitoring` (from `feat/embedded-sensor-helper` @ `9103495`); delivery: work-unit commits only, no push/merge without an explicit request.
Test runner: `cargo test --lib` and `cargo test --test crypto_mining_guard` in `src-tauri`, `npx tsc --noEmit`, `npm run check:i18n`, `npm run build`.

## Specs

### S1. Autostart and Hermes gateway

User authorization (2026-12-20): "sin procede, tambien implementa eso que dices"

Accepted proposal:
"¿Querés que active **Iniciar con Windows** y levante el gateway de Hermes para que los próximos cuelgues queden registrados y alertados solos? También te sugiero agregar monitoreo de **fuente de energía (AC/batería a 1 Hz)** para que el próximo freezes al enchufar/desenchufar quede marcado con el cambio de energía en el último segundo."

Acceptance criteria:
- Windows autostart is enabled for a persistent BlackBox release binary with `--minimized`, matching the app's own autostart registry scheme.
- Hermes gateway answers `200` on `http://127.0.0.1:8644/health`; pending alert outbox rows retry/deliver without exposing secrets.

### S2. 1 Hz power source sampling

Quoted requirements:
- "monitoreo de fuente de energía (AC/batería a 1 Hz)"
- "para que el próximo freezes al enchufar/desenchufar quede marcado con el cambio de energía en el último segundo"

Acceptance criteria:
- Schema v11 adds nullable `ac_online` (INTEGER 0/1) to `samples` and `incident_samples`; existing rows stay NULL.
- Every 1 Hz sample reads AC line status (`GetSystemPowerStatus`); unknown (255) stores NULL.
- Live UI shows the current power source; MCP `get_current_health` exposes `acOnline`.
- Post-mortem `summary_json` includes `powerSource.atHeartbeat` and `powerSource.lastChange` (`from`, `to`, `at`, `beforeLastHeartbeatMs`).
- Post-Mortem UI marks a power change near the last heartbeat, shows power source in the summary and per selected second.
- Exports (JSON/Markdown/HTML), Hermes incident alert payload, and MCP `get_latest_postmortem` include the power-source evidence.

### S3. Invalid zero sensor readings

Quoted requirement (from the accepted diagnosis): "BlackBox lo tomó como 0 válido, hay que filtrar lecturas en 0"

Acceptance criteria:
- Temperatures `<= 0.0` or `> 150.0` are rejected from LHM/helper rows and ACPI, and sanitized again in the collector.
- Zero/out-of-range fan RPM and zero/out-of-range clock/voltage extras are rejected.
- Tests pin `0.0 °C` CPU and `cpu_package_temp_c` readings to `None`/omitted.

## Tasks

| ID | Specs | Route | Task | Status | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | S2, S3 | inline (no Writer trigger; sequential schema + persistence change) | Schema v11 `ac_online`, sample model/repository/collector power sampling, zero-temperature filtering, unit tests | done: migration 011 + model/repo/collector/sensors + 5 new tests; `cargo test --lib` 136 passed / 0 failed / 2 ignored; mutation checks killed; Risk: item 1 (migration) | `9205cd8` |
| T2 | S2 | inline (no Writer trigger; depends on T1) | Post-mortem power transition summary, MCP/alert/export propagation, tests | done: `powerSource` summary (`atHeartbeat` + `lastChange`), MCP `acOnline`/`powerSource`/timeline, incident alert `power_source`, JSON/MD/HTML exports; `cargo test --lib` 140 passed / 0 failed / 2 ignored; mutation killed; `cargo check` clean | `18aa6c4` |
| T3 | S2 | inline (no Writer trigger; depends on T2) | Live + Post-Mortem UI, i18n, docs, build/i18n/type checks | done: Live Monitor power chip, Post-Mortem banner + summary + list marker + per-second `Energía`, Anomalies context chip; i18n 487 keys/487 entries/0 warnings; `npx tsc --noEmit` clean; `npm run build` clean; README EN/ES + Hermes skill updated | `d4e6f8f` |
| T4 | S1 | inline (operational verification; authorized deploy/autostart) | Release build, stable local deployment, enable autostart, verify live DB/MCP/health and Hermes outbox | done: release built in 3m34s; stable exe at `%LOCALAPPDATA%\Programs\BlackBox\blackbox.exe` (PID 13428, `--minimized`); autostart HKCU Run `BlackBox` + StartupApproved enabled, recognized by `Win32_StartupCommand`; live DB schema v11, session #18 ACTIVE, 66/66 samples `ac_online=1`, zero stored `0` temps; MCP 11 tools, `get_current_health.acOnline=true`, timeline includes `acOnline`; Hermes health 200, incident #7 alert sent; live skill synced | pending commit |

## Log

L1 (2026-12-20, original feature request): "sin procede, tambien implementa eso que dices"

L2 (2026-12-20, accepted proposal): "¿Querés que active **Iniciar con Windows** y levante el gateway de Hermes para que los próximos cuelgues queden registrados y alertados solos? También te sugiero agregar monitoreo de **fuente de energía (AC/batería a 1 Hz)** para que el próximo freezes al enchufar/desenchufar quede marcado con el cambio de energía en el último segundo."

L3 (2026-12-20, diagnosis context): "BlackBox lo tomó como 0 válido, hay que filtrar lecturas en 0"; prior user report: "conecte el cargador y volvio a quedarse congelado, la falla es alli, y blackbox no las registra".

L4 (2026-12-20): Initial classification: **large** (schema migration touches high-risk item 1, so contained-risk test fails; resume test still holds, but migration triggers tracking + independent verifier). Route: inline for every unit because no Writer trigger condition holds and the units are sequential dependencies. Risk for T1-T3: item 1 (migration/persisted format change); verification trigger applies at feature end.

L5 (2026-12-20): Environment check before first write: worktree clean on `feat/embedded-sensor-helper` @ `9103495`; new branch `feat/power-source-monitoring`. BlackBox process 16608 running old release from worktree temp path; Hermes gateway answers 200 on 127.0.0.1:8644 (python PID 10720) but outbox #83 failed, #84-#86 pending with "respuesta HTTP inválida" (transient startup window; #87/#88 sent). Autostart registry has no BlackBox entry. No installed BlackBox; release binaries only under dev/worktree targets.

L6 (2026-12-20): T1 RED observed before implementation: migration test expected version 11 got 10; sensor test got `Some(0.0)` instead of `None`; repository test got `InvalidColumnIndex(19)`. Implemented migration 011, sample/model/repository/collector wiring, `GetSystemPowerStatus` `ac_online` helper, and zero-temperature/extra validation. GREEN: `cargo test --lib` 136 passed / 0 failed / 2 ignored; `cargo check` clean. Mutation checks: `value > 0.0` → `>= 0.0` broke both temperature tests; repository `ac_online` forced to `None` broke roundtrip/freeze test; both reverted.

L7 (2026-12-20): T2 RED observed: detector summary test read `Null` instead of `"ac"`; export markdown test missing power-source line. Implemented `powerSource` summary with `atHeartbeat`/`lastChange.beforeLastHeartbeatMs`; MCP health `acOnline`, postmortem `powerSource` + timeline `acOnline`; alert payload `power_source`; JSON/Markdown/HTML exports; anomaly context `acOnline`; MCP protocol descriptions. GREEN: `cargo test --lib` 140 passed / 0 failed / 2 ignored; `cargo check` clean. Mutation `from != current` → `==` broke the transition test; reverted.

L8 (2026-12-20): T3 implemented: TS types (`acOnline`, `IncidentPowerSource`/`IncidentPowerChange`), Live Monitor power chip, Post-Mortem recent power-change banner/marker + summary + selected-second `Energía`, Anomalies context chip, i18n entries, README EN/ES and Hermes skill updates. Checks: `node scripts/check-i18n.mjs` → 487 t() keys / 487 entries / 0 warnings; `npx tsc --noEmit` → clean; `npm run build` → built in 996 ms. UI visual QA via live app not yet run (release build/deploy in T4); rendered data surfaces verified after T4 live launch.

L9 (2026-12-20): T4 pre-deploy: read-only SQLite backup to `%LOCALAPPDATA%\Temp\opencode\blackbox-backup-pre-v11\blackbox.db` (48,955,392 bytes, v10, 51,918 samples). Migration 011 applied to the copy in 0.0 ms, integrity_check `ok`, version 11, both tables gained `ac_online`, existing rows NULL. Current Win32_Battery `BatteryStatus=2` (AC). Stopped old worktree process 16608; marked session #17 `CLEAN_SHUTDOWN` and closed 0 open anomalies as the tray Quit path would. Release build `cargo build --release` finished in 3m34s. Deployed `blackbox.exe` (8,305,152 bytes) + `resources/sensor-helper/` (26 files) to `%LOCALAPPDATA%\Programs\BlackBox\` and launched with `--minimized`.

L10 (2026-12-20): T4 live evidence: new process PID 13428 from stable path with `--minimized`; log shows no startup post-mortem, session #18 ACTIVE, MCP listening `127.0.0.1:47821`. Live DB migrated to schema v11; 66/66 session samples have `ac_online=1` (on AC); no `cpu_temp_c=0`/`ssd_temp_c=0` stored (LHM currently exposes battery only, zero CPU temps are now NULL); sample age 0.3 s. MCP `tools/list` = 11 tools; `get_current_health` returns `acOnline: true`, stale false; `get_latest_postmortem` timeline includes `acOnline` (old incident #7 has `powerSource: null`). Autostart: HKCU `Run\BlackBox` = `"C:\Users\Anabella A\AppData\Local\Programs\BlackBox\blackbox.exe" --minimized`; `StartupApproved\Run\BlackBox` = `02 00 00 00 00 00 00 00 00 00 00 00`; `Win32_StartupCommand` lists BlackBox with that command. Hermes gateway `127.0.0.1:8644/health` → 200 ok; outbox incident #7 (#86) sent; only old #83 (incident #6, failed during gateway downtime before startup) remains failed; no pending rows. Live Hermes skill copied to `~/.hermes/skills/blackbox-diagnostics/SKILL.md` (backup `.bak-power-20261220`), hash matches repo. UI visual inspection not performed; UI build/i18n/typecheck and live data surfaces verified. Risk: T1–T3 item 1 (migration/persisted format change); T4 item 5 (local deployment + autostart change), explicitly authorized.

L11 (2026-12-20): Independent verifier triggered because T1–T3 name high-risk item 1 (schema migration). Existing helper-feature verifier result (for `9103495`) arrived during this work with 7 blockers on the sensor-helper feature (not introduced by this branch): trust-guard env bypass, `WaitForHealth` false positives, `--version` empty, `--uninstall` dir removal, invalid `--port`, helper `/sensors` no fallback to WMI/ACPI, non-reproducible helper build, plus footnotes/footprint gaps. Tracked for the helper feature correction batch; no helper files were changed by the power-source commits.

L12 (2026-12-20): Power-source independent verifier (diff `9103495..3ffef20`) reported: **S2 MET**, **S3 MET**, **S1 UNVERIFIED by the verifier** (live registry/gateway/outbox probing was outside its constraints; operational evidence captured in L10). No blockers introduced. Advisories: T1 test count corrected to 5 (doc only); `ac_online` has no CHECK(0,1) (rusqlite bool only writes 0/1/NULL); UI visual QA not performed. Verifier probes were added as `src-tauri/tests/power_source_verifier_probe.rs` (9 tests: file v10→v11 migration via `Db::open`, transition math, LHM/helper zero/range filtering, MCP old/new incidents, evaluator context, exports/alerts) and pass: `cargo test --test power_source_verifier_probe` → 9 passed, 0 failed. Verifier scratch dirs removed.
