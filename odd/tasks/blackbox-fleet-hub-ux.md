# BlackBox Fleet Hub — UI/UX overhaul + local machine visibility

Objective: make the self-hosted Fleet Hub (`blackboxd --hub`, served at `http://localhost:47822/`) include the Windows laptop where it runs, keep BlackBox running there, and redesign the dashboard to be clean, intentional and accessible without breaking ingest, fleet snapshot or scaling advice.

Branch: `feat/fleet-hub-ui-local` (from `main` @ `1d158b9`, v0.4.0). Checks: `cargo test` in `blackboxd`, live hub + desktop app, Playwright/CDP screenshots at 1440 px and 390 px, interaction checks (drawer, wizard, tour, copy, keyboard/focus, no overflow/console errors).

## Specs

### S1. This laptop must appear in the Fleet Hub

User (2026-12-20): "tambien tendria que salir en el fleet la laptop en la que estamos, sale mi laptopque se esta conectando a el pero la mia no, ademas no veo corriedo el blackbox aqui"

Acceptance:
- `blackboxd --hub` on Windows automatically reads the local BlackBox desktop database (`%LOCALAPPDATA%\com.blackbox.desktop\blackbox.db`, or `BLACKBOX_HUB_LOCAL_DB`) every few seconds and ingests this laptop into the in-memory FleetStore while the desktop samples are fresh (<= 10 s old).
- Local node uses this machine's hostname (`Anabella`), group from `BLACKBOX_HUB_LOCAL_GROUP` / `BLACKBOX_GROUP` (fallback `Local`), type auto-detected (laptop when a battery is present) or `BLACKBOX_HUB_LOCAL_TYPE`, OS `windows`, CPU/RAM/used/total/top process/temperature/disk used from the live desktop DB + Win32 volume free space.
- Snapshot includes additive `localMachineId`; UI marks that node as "Este equipo".
- BlackBox desktop is running and its session is ACTIVE; hub shows both the local laptop and the previously connected remote laptop.

### S2. Exhaustive UI/UX cleanup and premium redesign

User (2026-12-20): "http://localhost:47822/´no me gusta mucho como se ve porque tiene muchos errores de UI UX, revisa exhaustivamente y corrijamos, quiero que se vea super limpio, creativo y lindo"

Acceptance:
- Audit baseline findings (desktop 1440×1200, mobile 390×844): clipped/oversized fixed-aspect SVG topology, large dead space, raw English/technical statuses (`CRITICAL`, `windows`, `vps`), literal `?` help control, cramped top bar on mobile, non-keyboard cards, low-contrast tiny labels, no visible focus states, no loading/error states, empty-state copy with stray quotes/technical `POST /ingest`, wizard inputs without labels/validation, clipboard API failing outside secure context, re-render every 2 s resetting wizard step 3/scroll/focus, zero-value charts drawn as green bars, premature peak-hour label.
- Redesign keeps the dark BlackBox identity (Inter + JetBrains Mono bundled/self-hosted, emerald accent, refined surfaces) with: branded header; live fleet overview headline + stat strip; responsive CSS/SVG-connector topology (hub → groups → nodes, no fixed-aspect squish); accessible machine cards with status, metrics/bars, advisory and local badge; priorities panel; activity feed; responsive side drawer with metric bars, hourly CPU chart, storage hotspots, per-node anomalies; 3-step Add-Server modal with validation, shell-safe command, copy fallback and live new-node detection; guided tour; loading skeletons, empty states, error banner with retry; keyboard/focus trapping/Escape/restore focus; reduced-motion support; no horizontal overflow at 390 px.
- UI copy in Rioplatense Spanish, consistent status/severity/type/OS labels; all dynamic strings HTML-escaped.

### S3. Live verification and docs

Acceptance:
- `blackboxd` unit tests include local snapshot mapping and snapshot local id; existing tests pass.
- Hub restarted on port 47822 with new binary; `/api/fleet` shows `Anabella` among machines; UI screenshots desktop/mobile, drawer, wizard steps, tour reviewed.
- README updates mention automatic local node on `--hub`; feature log records evidence.

## Tasks

| ID | Specs | Route | Task | Status | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | S1 | inline (single coherent backend slice) | Local DB bridge + Win32 disk/type detection + additive snapshot fields + tests | done: `read_local_payload` (fresh ≤10 s, top process, RAM MB, temp, disk), `root_disk_used_pct` + `detect_local_machine_type` FFI, `spawn_local_bridge` 2 s dedupe, `sampleCount`/`localMachineId` snapshot fields; reused `http::read_http_request` fixing partial TCP body reads; 3 new tests; `cargo test` 45 passed / 0 failed | `a319e93` |
| T2 | S2 | inline (one HTML/CSS/JS dashboard deliverable) | Extract dashboard to embedded `dashboard.html`, bundle fonts, full UI/UX redesign | done: self-hosted Inter + JetBrains Mono (OFL licenses), favicon, `/assets/*` routes; redesigned header/hero/stat strip, responsive CSS+SVG connector topology, accessible machine cards, priorities, activity feed, drawer, 3-step validated wizard with localhost warning + copy fallback + live new-node detection, 4-step tour, skeleton/empty/error states, focus traps/Escape/reduced motion | `a319e93` (+ `12bbc23` topology label fix) |
| T3 | S3 | inline | Playwright visual/interaction QA, fixes, docs, final tests | done: Playwright desktop/mobile screenshots and flows (drawer, local badge, wizard validation/copy/live detect, tour, error state, zero console errors, no horizontal overflow at 390 px); axe-core 0 violations on main/drawer/wizard; keyboard activation/trap/reduced-motion checks pass; README EN/ES updated; `cargo test` 45 passed | `a319e93` |
| T4 | S1, S3 | inline (operational) | Restart hub on 47822, verify local + remote machines live, final screenshots | done: final live hub PID 20648 on `0.0.0.0:47822` with recovered token; `/api/fleet` shows `ANABELLA` (`Este equipo`, laptop, Windows, healthy, fresh ~1 s, disk 84%) AND remote `GABO-IDEAPAD1` (critical, disk 97%, group `Mis Laptops`); `/`, fonts, favicon 200; final desktop/mobile screenshots clean (2 nodes, no truncation after `12bbc23`) | `a319e93` (+ `12bbc23`) |

Risk line: none (read-only local desktop DB polling, additive JSON field, embedded static dashboard assets); no migration or stored-data mutation.

## Log

L1 (2026-12-20, original request): "el fleet hub ya esta cnectado a mi otra laptop, http://localhost:47822/´no me gusta mucho como se ve porque tiene muchos errores de UI UX, revisa exhaustivamente y corrijamos, quiero que se vea super limpio, creativo y lindo"

L2 (2026-12-20, follow-up): "tambien tendria que salir en el fleet la laptop en la que estamos, sale mi laptopque se esta conectando a el pero la mia no, ademas no veo corriedo el blackbox aqui"

L3 (2026-12-20): Baseline exploration: hub is `blackboxd.exe --hub` (PID 15336, `0.0.0.0:47822`, token protected ingest); `/api/fleet` showed only `GABO-IDEAPAD1` (group `Mis Laptops`, laptop, Windows, disk 99%). Hostname here is `Anabella`; desktop BlackBox was not running (last sample 3.4 h old), restarted stable exe -> PID 6576, session #20 ACTIVE. Source `blackboxd/src/fleet_hub.rs` contains inline 25 KB dashboard HTML with fixed 820-wide SVG topology, raw status labels, 2 s full re-render and unstyled drawer/wizard. Main desktop app has no Fleet Hub push settings; only Linux `blackboxd` collector pushes, so local visibility is implemented in the hub server as a read-only bridge to the local desktop SQLite DB.

L4 (2026-12-20): T1 local bridge implemented + split-body HTTP fix. Tests added: local desktop DB mapping/staleness, snapshot `localMachineId`/`sampleCount`, and TCP split-write `/ingest` (previously `handle_hub_client` read once and rejected split bodies; now reuses `http::read_http_request`). `cargo test` in `blackboxd`: 45 passed / 0 failed. Test hub on 47824 showed `ANABELLA` mapped from live DB: laptop, Windows, group `Mis Laptops`, disk 84.3%, fresh samples; POST with split body now returns 202 and ingests.

L5 (2026-12-20): T2/T3 redesign + audit. Extracted embedded `dashboard.html`; bundled Inter/JetBrains Mono (OFL licenses in `assets/FONT-LICENSES.txt`) and favicon; redesigned layout (hero/stat strip, responsive CSS tree with SVG connectors, accessible cards, priorities, activity, drawer with hourly chart/hotspots, 3-step wizard with validation/localhost warning/copy fallback/live detection, tour, loading/empty/error states, focus traps, reduced motion). Playwright QA against seeded 6-node fleet: no console errors, zero horizontal overflow at 1440/390 px, drawer/card/wizard/tour interactions pass, copy works, keyboard traps/reduced motion pass. Axe-core after fixes: 0 violations on main, drawer, and wizard (fixed `<dl>` structure, removed mismatching aria-labels via sr-only text, dialog role on drawer div). Copy fixed to voseo and status/severity/type/OS labels to Spanish.

L6 (2026-12-20): T4 live deploy. Stopped hub 15336 + launcher; started new worktree build PID 25172 on `0.0.0.0:47822` with recovered token/bind/port, `BLACKBOX_HUB_LOCAL_GROUP=Mis Laptops`. Live `/api/fleet` shows `localMachineId=ANABELLA`, one machine `ANABELLA` (healthy, laptop, Windows, fresh ~1 s samples, disk 84.3%); local BlackBox app PID 6576 session #20 active. `/assets/inter.woff2` 48,368 B, `/assets/jetbrains-mono.woff2` 40,404 B, `/favicon.svg` 200. Live desktop/mobile screenshots clean. Remote `GABO-IDEAPAD1` had no active pusher at restart time; the in-memory store starts empty and will list it on the next `/ingest` heartbeat. README EN/ES updated.

L7 (2026-12-20): Code/assets/docs committed in `a319e93` (`feat(fleet-hub): auto-register local laptop and redesign hub dashboard`): 3 new tests (45 total passing), Playwright/axe/keyboard QA green, live hub running from branch build. Risk: none (no high-risk item; no independent verifier required).

L8 (2026-12-20): Final live pass: topology meta for local node no longer truncates ("Este equipo" moved to sr-only + accent border; commit `12bbc23`). Rebuilt and restarted live hub (PID 20648, env recovered from previous process via Windows PEB reader so token/bind/port preserved); remote `GABO-IDEAPAD1` reconnected within seconds. Final live `/api/fleet`: `ANABELLA` healthy (laptop, Windows, local) + `GABO-IDEAPAD1` critical (disk 97%); local BlackBox PID 6576 session #20 alive. Final Playwright screenshots desktop/mobile clean with 2 nodes, zero console errors, no horizontal overflow.
