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
| T1 | S2, S3 | inline (no Writer trigger; sequential schema + persistence change) | Schema v11 `ac_online`, sample model/repository/collector power sampling, zero-temperature filtering, unit tests | done: migration 011 + model/repo/collector/sensors + 6 new tests; `cargo test --lib` 136 passed / 0 failed / 2 ignored; mutation checks killed; Risk: item 1 (migration) | `9205cd8` |
| T2 | S2 | inline (no Writer trigger; depends on T1) | Post-mortem power transition summary, MCP/alert/export propagation, tests | done: `powerSource` summary (`atHeartbeat` + `lastChange`), MCP `acOnline`/`powerSource`/timeline, incident alert `power_source`, JSON/MD/HTML exports; `cargo test --lib` 140 passed / 0 failed / 2 ignored; mutation killed; `cargo check` clean | `18aa6c4` |
| T3 | S2 | inline (no Writer trigger; depends on T2) | Live + Post-Mortem UI, i18n, docs, build/i18n/type checks | done: Live Monitor power chip, Post-Mortem banner + summary + list marker + per-second `Energía`, Anomalies context chip; i18n 487 keys/487 entries/0 warnings; `npx tsc --noEmit` clean; `npm run build` clean; README EN/ES + Hermes skill updated | pending commit |
| T4 | S1 | inline (operational verification) | Release build, stable local deployment, enable autostart, verify live DB/MCP/heatlh and Hermes outbox | pending | |

## Log

L1 (2026-12-20, original feature request): "sin procede, tambien implementa eso que dices"

L2 (2026-12-20, accepted proposal): "¿Querés que active **Iniciar con Windows** y levante el gateway de Hermes para que los próximos cuelgues queden registrados y alertados solos? También te sugiero agregar monitoreo de **fuente de energía (AC/batería a 1 Hz)** para que el próximo freezes al enchufar/desenchufar quede marcado con el cambio de energía en el último segundo."

L3 (2026-12-20, diagnosis context): "BlackBox lo tomó como 0 válido, hay que filtrar lecturas en 0"; prior user report: "conecte el cargador y volvio a quedarse congelado, la falla es alli, y blackbox no las registra".

L4 (2026-12-20): Initial classification: **large** (schema migration touches high-risk item 1, so contained-risk test fails; resume test still holds, but migration triggers tracking + independent verifier). Route: inline for every unit because no Writer trigger condition holds and the units are sequential dependencies. Risk for T1-T3: item 1 (migration/persisted format change); verification trigger applies at feature end.

L5 (2026-12-20): Environment check before first write: worktree clean on `feat/embedded-sensor-helper` @ `9103495`; new branch `feat/power-source-monitoring`. BlackBox process 16608 running old release from worktree temp path; Hermes gateway answers 200 on 127.0.0.1:8644 (python PID 10720) but outbox #83 failed, #84-#86 pending with "respuesta HTTP inválida" (transient startup window; #87/#88 sent). Autostart registry has no BlackBox entry. No installed BlackBox; release binaries only under dev/worktree targets.

L6 (2026-12-20): T1 RED observed before implementation: migration test expected version 11 got 10; sensor test got `Some(0.0)` instead of `None`; repository test got `InvalidColumnIndex(19)`. Implemented migration 011, sample/model/repository/collector wiring, `GetSystemPowerStatus` `ac_online` helper, and zero-temperature/extra validation. GREEN: `cargo test --lib` 136 passed / 0 failed / 2 ignored; `cargo check` clean. Mutation checks: `value > 0.0` → `>= 0.0` broke both temperature tests; repository `ac_online` forced to `None` broke roundtrip/freeze test; both reverted.

L7 (2026-12-20): T2 RED observed: detector summary test read `Null` instead of `"ac"`; export markdown test missing power-source line. Implemented `powerSource` summary with `atHeartbeat`/`lastChange.beforeLastHeartbeatMs`; MCP health `acOnline`, postmortem `powerSource` + timeline `acOnline`; alert payload `power_source`; JSON/Markdown/HTML exports; anomaly context `acOnline`; MCP protocol descriptions. GREEN: `cargo test --lib` 140 passed / 0 failed / 2 ignored; `cargo check` clean. Mutation `from != current` → `==` broke the transition test; reverted.

L8 (2026-12-20): T3 implemented: TS types (`acOnline`, `IncidentPowerSource`/`IncidentPowerChange`), Live Monitor power chip, Post-Mortem recent power-change banner/marker + summary + selected-second `Energía`, Anomalies context chip, i18n entries, README EN/ES and Hermes skill updates. Checks: `node scripts/check-i18n.mjs` → 487 t() keys / 487 entries / 0 warnings; `npx tsc --noEmit` → clean; `npm run build` → built in 996 ms. UI visual QA via live app not yet run (release build/deploy in T4); rendered data surfaces verified after T4 live launch.
