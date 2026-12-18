# BlackBox — Windows telemetry flight recorder

Objective: ship BlackBox, a Tauri v2 desktop telemetry monitor and flight recorder (1 Hz collector, WAL SQLite, anomaly rules, post-mortem incident with Event Log correlation, tray app, read-only MCP server for Hermes Agent) in four user-gated phases.
Branch: `feat/blackbox-flight-recorder` · Delivery strategy: `single-pr` (phased build, user confirmation gate between phases) · Test runner: `node:sqlite` schema checks and config parse checks (Phase 1); `cargo test` (Phase 2+); `tsc` + `vite build` (Phase 3+).

## Specs

- **S1 — Stack and footprint.** "**Framework:** Tauri v2 (Backend en Rust + Frontend ligero en React, TypeScript y Tailwind CSS)." "Necesito que la app minimizada en la bandeja del sistema (System Tray) consuma menos de 15–20 MB de RAM y menos del 1% de CPU, pero que al abrir la ventana ofrezca una interfaz impecable y fluida." Charts: "`recharts`, `uPlot` o `lightweight-charts` (prioriza rendimiento y suavidad con datos a 1Hz)."
  - Scope: Tauri v2 + Rust backend + React 19/TypeScript/Tailwind v4 frontend; charting decision: `uplot` for time series, hand-rolled SVG sparklines for the 1 Hz cards.
  - Acceptance: app runs from tray; background footprint measured with the window hidden; chart rendering stays smooth at 1 Hz.
  - Checks: Tauri build succeeds; 10-minute background measurement (Working Set + CPU) recorded at feature close.
  - Assumption A0: the 15–20 MB target applies while minimized to tray (WebView2 baseline when a window is visible is measured separately and reported honestly).

- **S2 — 1 Hz telemetry engine.** "Implementa un hilo en segundo plano en Rust que recolecte cada segundo sin bloquear la UI". "**CPU:** Uso total (%), frecuencia actual (MHz)." "**Memoria RAM:** Uso en GB y porcentaje, además de uso de archivo de paginación (swap/commit)." "**Disco (CRÍTICO):** No solo el % de actividad, sino específicamente: **Tiempo promedio de respuesta (latencia en ms)** y **Longitud de cola de disco** usando la API nativa de Windows **PDH (Performance Data Helper)** a través del crate `windows`. Velocidad de lectura y escritura (MB/s)."
  - Scope: PDH English counter names on `\PhysicalDisk(_Total)\`: `Avg. Disk sec/Transfer`, `Avg. Disk sec/Read`, `Avg. Disk sec/Write`, `Avg. Disk Queue Length`, `Disk Read Bytes/sec`, `Disk Write Bytes/sec`, `% Disk Time` (`PDH_FMT_NOCAP100`); seconds converted to ms (×1000) and bytes/s to MiB/s; CPU/RAM from `sysinfo` (`system` feature only); commit/pagefile from `GlobalMemoryStatusEx` (`ullTotalPageFile - ullAvailPageFile`).
  - Acceptance: one persisted sample per second; invalid/unavailable PDH counters become SQL NULL instead of crashing; PDH counters use English names so they work on Spanish Windows.
  - Checks: unit tests for unit conversion and counter-status handling; a live sample compared against Performance Monitor / Task Manager.

- **S3 — Top processes.** "**Top 5 Procesos:** Los 5 procesos que más CPU y más I/O de disco (bytes leídos/escritos) consumieron en ese segundo (usando `sysinfo`)."
  - Scope: union of top 5 by CPU and top 5 by disk I/O (per-second delta of read+write bytes), merged by PID, both ranks stored; other processes never persisted.
  - Acceptance: `top_processes` rows carry `rank_cpu`/`rank_io`; at most 10 rows per sample; CPU ranking from `Process::cpu_usage()`, I/O from `disk_usage()` deltas.
  - Checks: fixture test for ranking, merging and tie handling.

- **S4 — Optional WMI sensors.** "**Sensores de Hardware (Opcional con fallback elegante):** Intenta leer temperaturas de CPU/SSD y RPM del ventilador vía WMI (por ejemplo, si LibreHardwareMonitor está corriendo) y, si no está disponible, muestra un estado limpio `"Sensor no disponible (requiere proveedor WMI)"` sin crashear."
  - Scope: WMI provider probe (LibreHardwareMonitor namespace, `Sensor` class: Temperature/Fan) with a bounded probe; unavailable ⇒ columns NULL; the UI shows the exact fallback string.
  - Acceptance: missing WMI provider never panics, blocks the 1 Hz tick, or delays samples.

- **S5 — Durable persistence.** "**Base de datos / Persistencia:** SQLite (`rusqlite` o `sqlx`) en modo **WAL** con `PRAGMA synchronous = FULL`, o un archivo NDJSON con escritura directa (`sync_data()` / `FILE_FLAG_WRITE_THROUGH`) para garantizar que los últimos segundos antes de un congelamiento se escriban físicamente en el SSD y no se pierdan en la caché de RAM de Windows." "**Buffer circular:** Mantén un historial rodante de las últimas 24 horas en SQLite para que el archivo nunca crezca de forma descontrolada."
  - Scope: SQLite via `rusqlite` (`bundled`), DB in `%LOCALAPPDATA%\com.blackbox.desktop\blackbox.db`; pragmas: `journal_mode=WAL`, `synchronous=FULL`, `foreign_keys=ON`, `busy_timeout=5000`, `temp_store=MEMORY`, `journal_size_limit=64 MiB`, `auto_vacuum=INCREMENTAL`; one transaction per tick: insert `samples` + `top_processes` + update `sessions.last_heartbeat_at`; retention job deletes telemetry older than `retention.telemetry_hours` (24 h default) in bounded batches.
  - Acceptance: a committed second survives process kill/power loss; WAL stays bounded; DB size stabilizes under rolling load.
  - Checks: kill-test (hard terminate after samples, reopen and verify last heartbeat), retention test, `PRAGMA integrity_check`.

- **S6 — Heartbeat and post-mortem detection.** "**Heartbeat y Detección Post-Mortem:** Al iniciar la app, registra una sesión con estado `ACTIVE`. Si la app se cierra normalmente (o Windows envía señal de apagado limpio), marca la sesión como `CLEAN_SHUTDOWN`. Al volver a encender la laptop, si la sesión anterior quedó en estado `ACTIVE`, la app debe detectar automáticamente un **Congelamiento / Apagado Súbito**, congelar los últimos 5 minutos de telemetría previos al último *heartbeat* como un **Incidente Post-Mortem** inmutable, y consultar automáticamente el **Visor de Eventos de Windows** (en una ventana de ±2 minutos alrededor del último *heartbeat*) buscando eventos críticos (`Kernel-Power 41`, `stornvme`, `WHEA-Logger`, `Disk`, `Display` / `igfx`)."
  - Scope: startup detection runs before the new `ACTIVE` session is created; previous `ACTIVE` session → `POSTMORTEM` + one `incidents` row; last `postmortem.window_seconds` (300 s) of samples/top-processes are copied into `incident_samples` / `incident_top_processes` (immutable, survives rolling retention); Event Log read with `wevtapi`; `incidents.kind` distinguishes `sudden_shutdown` (Windows boot changed) from `app_terminated` (same boot).
  - Assumption A1: the ±2 min window around the last heartbeat is always queried (`scope = 'around_heartbeat'`), and the boot-phase critical records written at the next boot are queried too (`scope = 'boot'`, e.g. Kernel-Power 41, EventLog 6008, BugCheck 1001, WHEA-Logger) because those events are timestamped after the crash; without this the specifically named `Kernel-Power 41` would never be captured.
  - Acceptance: incident window copy contains all samples in `[last_heartbeat - window, last_heartbeat]`; clean exit leaves `CLEAN_SHUTDOWN` and creates no incident; crash while Windows stays up is classified `app_terminated`.
  - Checks: fixture DB test (unclean `/ clean`), live freeze simulated with a hard kill of the dev binary.

- **S7 — Anomaly rules.** "**Latencia de SSD anómala:** Tiempo de respuesta > 100 ms mientras la transferencia es < 25 MB/s (típico de saturación o cuello de botella de driver/SSD sin DRAM)." "**Pico sostenido de CPU:** CPU > 90% durante más de 10 segundos seguidos." "**Presión de RAM:** Memoria > 90%." "**Anomalía térmica:** Si hay sensor disponible, temperatura > 90 °C."
  - Scope: evaluator over each sample, thresholds in `settings`; one `anomalies` row per episode (open while condition holds, `ended_at` when it clears, peak value/message/context updated on worse seconds); CPU episode is only emitted once the run exceeds `anomaly.cpu.sustained_seconds` (10 s); SSD rule fires when latency > 100 ms AND read+write throughput < 25 MB/s; thermal only when a sensor value exists; severity `warning`/`critical` via the `*.critical_*` thresholds.
  - Acceptance: no duplicate rows for consecutive triggering seconds; CPU spike < 10 s produces nothing; every row carries a snapshot `context_json` with involved processes.
  - Checks: deterministic evaluator tests per rule (threshold edge, episode merge/close, CPU run length).

- **S8 — Windows integration.** "**System Tray:** Cerrar la ventana (`X`) minimiza la app a la bandeja del sistema; el colector sigue grabando en segundo plano." "**Inicio automático:** Opción en ajustes para arrancar minimizada con Windows."
  - Scope: tray icon with Open/Quit; close-request handler hides the window; quit path marks the session `CLEAN_SHUTDOWN`; `tauri-plugin-autostart` registered with `--minimized`; `tauri-plugin-single-instance` avoids a second collector / MCP port clash; window starts `visible: false` and is shown by Rust unless launched with `--minimized`.
  - Acceptance: closing X keeps sampling; Quit (tray) marks clean shutdown; autostart on/off from Settings; second launch focuses the running instance.

- **S9 — Read-only MCP server for Hermes.** "Expón un servidor **MCP (Model Context Protocol)** ultraligero sobre HTTP local (`http://127.0.0.1:47821/mcp`, solo loopback por seguridad) integrado en el backend de Rust (o como un micro-servidor puente leyendo el SQLite en modo `READ_ONLY` + `WAL`), diseñado específicamente para ser consumido por **Hermes Agent** (incluso desde WSL2)." Tools (all read-only, "con salida JSON compacta para ahorrar tokens"):
  - "`get_today_anomalies(limit?: number)`: Devuelve el conteo total de anomalías del día actual, agrupadas por tipo (latencia SSD, CPU, RAM), la hora del pico más grave y los procesos involucrados."
  - "`get_latest_postmortem()`: Si hubo un congelamiento o apagado súbito reciente, devuelve la línea de tiempo resumida de los últimos 60 segundos antes del último heartbeat, el proceso top en ese momento y los errores críticos correlacionados del Windows Event Log."
  - "`get_current_health()`: Devuelve el último segundo capturado (CPU %, RAM %, latencia de disco en ms, MB/s de lectura/escritura y Top 3 procesos)."
  - "`get_top_offenders(hours?: number)`: Devuelve los procesos que más veces aparecieron durante anomalías en las últimas N horas (default: 24h)."
  - Scope: `axum` server bound to `127.0.0.1:47821`, stateless Streamable HTTP MCP (`initialize`, `notifications/initialized`, `tools/list`, `tools/call`), SQLite read-only connection (`query_only=ON`); Phase 4 also delivers the exact `~/.hermes/config.yaml` fragment and `~/.hermes/skills/blackbox-diagnostics/SKILL.md`.
  - Assumption A2: reaching Windows loopback from WSL2 requires WSL mirrored networking (`networkingMode=mirrored`) or the host gateway address; this is documented in Phase 4 (server itself stays loopback-only as requested).
  - Acceptance: MCP client lists 4 tools and gets compact JSON; no write path exists; server refuses to bind non-loopback.

- **S10 — UI design system and views.** "Diseña una interfaz inspirada en **Linear, Vercel y Raycast**"; background `#09090B`, cards `#111113` with `1px solid #27272A`; Inter/Geist Sans titles + JetBrains/Geist Mono with `tabular-nums` for numbers; semantic colors `#10B981` healthy, `#F59E0B` anomaly/warning, `#EF4444` critical/freeze. Views: Live Monitor (4 metric cards with sparklines + Top 5 table), Post-Mortem ("línea de tiempo interactiva (scrubber)" 60–300 s + Event Log errors; discreet banner after an incident), Anomalies ("feed cronológico y filtrable"), Settings ("Umbrales de detección de anomalías, retención de historial, inicio con Windows, estado del servidor MCP local y exportación de reporte de incidente en JSON/Markdown").
  - Acceptance: all four views implemented, live updates via Tauri events at 1 Hz, no layout shift in numeric cells, incident export works for JSON and Markdown.

- **S11 — Phased delivery discipline.** "No generes código incompleto ni placeholders." "Fase 1: Define la estructura exacta de carpetas del proyecto Tauri v2, el `Cargo.toml` con las dependencias correctas para Windows (`windows`, `sysinfo`, `rusqlite`, `tauri-plugin-autostart`, servidor HTTP para MCP, etc.) y el esquema de la base de datos SQLite." "Empieza ahora con la **Fase 1** y espera mi confirmación antes de pasar a la siguiente fase."
  - Acceptance: each phase produces complete files only for its scope; no phase starts before the user confirms the previous one.

## Tasks

- T1 [S1, S5, S11] (inline) — Phase 1: project tree, `package.json`/Vite/TS config, `src-tauri/Cargo.toml`, `tauri.conf.json`, capabilities, SQLite schema v1 (`migrations/001_init.sql`), app icons, feature doc — status: done — evidence: schema simulation 14/14 PASS with `node:sqlite` (9 tables, 19 seeded settings, WAL, incident freeze 300 samples, cascades, CHECK constraint); Cargo.toml parsed with Python `tomllib`; all JSON/JSONC parsed; icons loaded/verified — commit: `6e51a7f`.
- T2 [S5, S6] (inline) — Storage layer: DB open/pragmas/migrations, repositories, session lifecycle, retention job, read-only MCP connection — status: done — evidence: `cargo test --lib` storage tests (WAL + FULL + incremental vacuum pragmas, one-tx tick with heartbeat, rollback on duplicate PID, retention keeps frozen incident copies, FK cascades), live drill DB inspection; commit `e27adbb`.
- T3 [S2, S3, S4] (inline) — 1 Hz telemetry collector: PDH disk counters, sysinfo CPU/RAM/processes, commit memory, optional WMI sensors with fallback — status: done — evidence: live PDH test (latency, read/write latency, queue, read/write MB/s, % Disk Time uncapped all non-null with real I/O), live sysinfo sampler test, ranking fixtures, live drill: 22 samples in 21.0 s with 999–1001 ms deltas (sampler thread decoupled from fsync); WMI live probe on this laptop: no provider → all None (fallback path), parsing covered by fixtures; commit `311f786`.
- T4 [S7] (inline) — Anomaly evaluator: episode state machine, thresholds from settings, persistence into `anomalies` — status: done — evidence: 8 evaluator tests (SSD latency gating by throughput + episode folding, CPU sustained > 10 s + peak updates + short-spike rejection, RAM pressure + critical threshold, thermal when sensor present, independent rules in one tick), plus a real `ssd_latency` warning detected during the live drill; commit `311f786`.
- T5 [S6] (inline) — Post-mortem detector + Windows Event Log reader (`wevtapi`) + XML parsing + incident summary — status: done — evidence: 8 detector tests (unclean freeze, clean no-op, boot classification, clamped window, open anomalies closed), XML/relevance/assembly tests, live `wevtapi` query returned 40 System events, live drill: force-killed run detected on next start → incident kind `app_terminated`, 22 frozen samples + 169 frozen process rows, summary peaks, 0 critical events in that window; commit `75b3640`.
- T6 [S8] (inline) — Tray icon, hide-on-close, autostart (`--minimized`), single-instance, clean-shutdown marking, Tauri commands and events — status: done — evidence: `cargo check` passes, single-instance plugin first, `RunEvent::Exit` → CLEAN_SHUTDOWN + open-anomaly close wired, `mark_session_clean` repository-tested, 10 Tauri commands registered; live Phase 3 checks: WM_CLOSE hides the window while sampling continues (samples 638→644), tray left-click reopens, tray menu Abrir/Salir works, Salir → logs "cerrada limpiamente" + DB `CLEAN_SHUTDOWN` + next start creates no incident, second instance exits 0 and restores the window, autostart toggle creates/removes `HKCU\...\Run\BlackBox`; commits `75b3640`, `d1ef310`.
- T7 [S10] (inline) — React UI: design tokens, AppShell/Sidebar, Live Monitor, Post-Mortem scrubber, Anomalies feed, Settings, export — status: done — evidence: `npm run build` (tsc + vite) OK (340 KB JS / 111 KB gzip, 41 KB CSS); dev app visually verified on all four views with DPI-aware screenshots; Anomalías filters + expandable context, Post-Mortem uPlot charts/scrubber/selected second/Event Log, Settings save round-trip (DB value 10→12→10), Export JSON produced a 594 KB file in `Documents\BlackBox`, toasts shown; commit `a5e4464`.
- T8 [S9] (inline) — Read-only MCP server (`127.0.0.1:47821/mcp`), 4 tools, Hermes `config.yaml` fragment, `SKILL.md` — status: done — evidence: 12 new unit/integration tests (protocol, 4 tools against a seeded file DB, HTTP handshake via raw TCP, manager start/stop/restart on loopback only) → `cargo test --lib`: 61 passed / 2 ignored; live dev run: server bound only to 127.0.0.1:47821, PowerShell JSON-RPC checks (initialize, 202 notification, tools/list 4 read-only tools, tools/call for the 4 tools, -32602 unknown tool, 405 GET), Hermes' bundled `mcp` Python SDK client (`streamable_http_client` + `ClientSession`) negotiated protocol 2025-11-25 and called all 4 tools with `isError=False`; live `get_latest_postmortem` returned incident #1 with timeline + top process + Event Log note; Settings toggle MCP off/on stops/restarts the listener (port freed / ping 200); `hermes/config.yaml.fragment` + `hermes/skills/blackbox-diagnostics/SKILL.md` added and the skill copied to `~/.hermes/skills/blackbox-diagnostics/SKILL.md`; commits `8fd0792`, `d46ef52`, `d58d909`.
- T9 [S1–S10] (verification) — Feature-close verification: footprint measurement (<15–20 MB background, <1% CPU), end-to-end freeze drill, offline checks; independent verifier only if a change names a high-risk item — status: pending.

## Log

- L1 (2026-12-18) — original user request (verbatim):

> # Rol y Objetivo
> Actúa como un Arquitecto de Software Senior especializado en Rust, sistemas Windows a bajo nivel (Win32/PDH/EventLog), diseño de interfaces modernas y protocolos de agentes (MCP).
>
> Quiero construir una aplicación de escritorio ultraligera para Windows llamada **"BlackBox"**: un monitor de telemetría en tiempo real y **grabador de caja negra (flight recorder)** diseñado para detectar micro-anomalías silenciosas, diagnosticar congelamientos totales del sistema (hard freezes) incluso cuando debo apagar la laptop a la fuerza con el botón de encendido, y exponer un servidor MCP local para que mi **Hermes Agent** pueda consultar la salud de mi laptop cuando yo se lo pregunte.
>
> ---
>
> # Stack Tecnológico Requerido
> - **Framework:** Tauri v2 (Backend en Rust + Frontend ligero en React, TypeScript y Tailwind CSS).
> - **Por qué este stack:** Necesito que la app minimizada en la bandeja del sistema (System Tray) consuma menos de 15–20 MB de RAM y menos del 1% de CPU, pero que al abrir la ventana ofrezca una interfaz impecable y fluida.
> - **Gráficas:** `recharts`, `uPlot` o `lightweight-charts` (prioriza rendimiento y suavidad con datos a 1Hz).
> - **Base de datos / Persistencia:** SQLite (`rusqlite` o `sqlx`) en modo **WAL** con `PRAGMA synchronous = FULL`, o un archivo NDJSON con escritura directa (`sync_data()` / `FILE_FLAG_WRITE_THROUGH`) para garantizar que los últimos segundos antes de un congelamiento se escriban físicamente en el SSD y no se pierdan en la caché de RAM de Windows.
>
> ---
>
> # Arquitectura del Backend (Rust)
>
> ## 1. Motor de Telemetría (1Hz - cada segundo)
> Implementa un hilo en segundo plano en Rust que recolecte cada segundo sin bloquear la UI:
> - **CPU:** Uso total (%), frecuencia actual (MHz).
> - **Memoria RAM:** Uso en GB y porcentaje, además de uso de archivo de paginación (swap/commit).
> - **Disco (CRÍTICO):** No solo el % de actividad, sino específicamente:
>   - **Tiempo promedio de respuesta (latencia en ms)** y **Longitud de cola de disco** usando la API nativa de Windows **PDH (Performance Data Helper)** a través del crate `windows`.
>   - Velocidad de lectura y escritura (MB/s).
> - **Top 5 Procesos:** Los 5 procesos que más CPU y más I/O de disco (bytes leídos/escritos) consumieron en ese segundo (usando `sysinfo`).
> - **Sensores de Hardware (Opcional con fallback elegante):** Intenta leer temperaturas de CPU/SSD y RPM del ventilador vía WMI (por ejemplo, si LibreHardwareMonitor está corriendo) y, si no está disponible, muestra un estado limpio `"Sensor no disponible (requiere proveedor WMI)"` sin crashear.
>
> ## 2. Persistencia a Prueba de Congelamientos (Caja Negra)
> - **Buffer circular:** Mantén un historial rodante de las últimas 24 horas en SQLite para que el archivo nunca crezca de forma descontrolada.
> - **Heartbeat y Detección Post-Mortem:**
>   - Al iniciar la app, registra una sesión con estado `ACTIVE`.
>   - Si la app se cierra normalmente (o Windows envía señal de apagado limpio), marca la sesión como `CLEAN_SHUTDOWN`.
>   - Al volver a encender la laptop, si la sesión anterior quedó en estado `ACTIVE`, la app debe detectar automáticamente un **Congelamiento / Apagado Súbito**, congelar los últimos 5 minutos de telemetría previos al último *heartbeat* como un **Incidente Post-Mortem** inmutable, y consultar automáticamente el **Visor de Eventos de Windows** (en una ventana de ±2 minutos alrededor del último *heartbeat*) buscando eventos críticos (`Kernel-Power 41`, `stornvme`, `WHEA-Logger`, `Disk`, `Display` / `igfx`).
>
> ## 3. Motor de Detección de Anomalías en Tiempo Real
> Crea un evaluador de reglas que etiquete automáticamente eventos anómalos en la base de datos (sin molestar con popups constantes, solo registrándolos en el feed):
> - **Latencia de SSD anómala:** Tiempo de respuesta > 100 ms mientras la transferencia es < 25 MB/s (típico de saturación o cuello de botella de driver/SSD sin DRAM).
> - **Pico sostenido de CPU:** CPU > 90% durante más de 10 segundos seguidos.
> - **Presión de RAM:** Memoria > 90%.
> - **Anomalía térmica:** Si hay sensor disponible, temperatura > 90 °C.
>
> ## 4. Integración con Windows
> - **System Tray:** Cerrar la ventana (`X`) minimiza la app a la bandeja del sistema; el colector sigue grabando en segundo plano.
> - **Inicio automático:** Opción en ajustes para arrancar minimizada con Windows.
>
> ## 5. Integración con Hermes Agent (Servidor MCP de Solo Lectura)
> Expón un servidor **MCP (Model Context Protocol)** ultraligero sobre HTTP local (`http://127.0.0.1:47821/mcp`, solo loopback por seguridad) integrado en el backend de Rust (o como un micro-servidor puente leyendo el SQLite en modo `READ_ONLY` + `WAL`), diseñado específicamente para ser consumido por **Hermes Agent** (incluso desde WSL2).
>
> ### Herramientas MCP a exponer (todas de solo lectura y con salida JSON compacta para ahorrar tokens):
> 1. `get_today_anomalies(limit?: number)`: Devuelve el conteo total de anomalías del día actual, agrupadas por tipo (latencia SSD, CPU, RAM), la hora del pico más grave y los procesos involucrados.
> 2. `get_latest_postmortem()`: Si hubo un congelamiento o apagado súbito reciente, devuelve la línea de tiempo resumida de los últimos 60 segundos antes del último heartbeat, el proceso top en ese momento y los errores críticos correlacionados del Windows Event Log.
> 3. `get_current_health()`: Devuelve el último segundo capturado (CPU %, RAM %, latencia de disco en ms, MB/s de lectura/escritura y Top 3 procesos).
> 4. `get_top_offenders(hours?: number)`: Devuelve los procesos que más veces aparecieron durante anomalías en las últimas N horas (default: 24h).
>
> ---
>
> # Diseño de Interfaz (UI/UX Tech Minimalista)
> Diseña una interfaz inspirada en **Linear, Vercel y Raycast**:
> - **Estética:** Dark mode nativo de alto contraste y ultra limpio.
>   - Fondo principal: `#09090B` (Zinc 950).
>   - Tarjetas/Paneles: `#111113` con bordes sutiles de `1px solid #27272A`.
>   - Tipografía: Sans-serif geométrica (`Inter` o `Geist Sans`) para títulos y **Monospace (`JetBrains Mono` o `Geist Mono`) con `tabular-nums`** para todos los números, porcentajes, milisegundos y timestamps (para que los números no salten al actualizarse).
> - **Código de color semántico (solo acentos sutiles):**
>   - Saludable: Verde esmeralda suave (`#10B981`).
>   - Anomalía / Advertencia: Ámbar (`#F59E0B`).
>   - Crítico / Congelamiento: Rojo coral (`#EF4444`).
> - **Estructura de Vistas (Sidebar minimalista con iconos):**
>   1. **Live Monitor:** 4 tarjetas superiores con métricas clave y mini-gráficas (sparklines) en tiempo real (CPU, RAM, Latencia de Disco en `ms` y Actividad/I/O). Debajo, una tabla limpia y compacta con el Top 5 de procesos activos en ese segundo.
>   2. **Post-Mortem (Incidentes):** Si ocurrió un congelamiento, muestra un banner discreto arriba. Permite abrir el incidente y ver una **línea de tiempo interactiva (scrubber)** de los últimos 60–300 segundos antes del último heartbeat, sincronizada con los procesos que estaban arriba en cada segundo y los errores capturados del Windows Event Log.
>   3. **Anomalías:** Un feed cronológico y filtrable de todas las micro-anomalías detectadas durante el uso normal (ej. *"15:41:02 — Pico de latencia SSD: 773 ms con solo 2.0 MB/s — Proceso top: SearchIndexer.exe"*).
>   4. **Ajustes:** Umbrales de detección de anomalías, retención de historial, inicio con Windows, estado del servidor MCP local y exportación de reporte de incidente en JSON/Markdown.
>
> ---
>
> # Plan de Entrega (Trabajemos por Fases)
> No generes código incompleto ni placeholders. Empecemos paso a paso:
> 1. **Fase 1:** Define la estructura exacta de carpetas del proyecto Tauri v2, el `Cargo.toml` con las dependencias correctas para Windows (`windows`, `sysinfo`, `rusqlite`, `tauri-plugin-autostart`, servidor HTTP para MCP, etc.) y el esquema de la base de datos SQLite.
> 2. **Fase 2:** Implementa el colector en Rust (incluyendo la lectura real de latencia de disco vía PDH de Windows, el flush seguro a disco, el detector de anomalías y la detección post-mortem + lectura de Event Log).
> 3. **Fase 3:** Construye la interfaz en React + Tailwind con la estética tech minimalista descrita y conéctala a los comandos y eventos de Tauri.
> 4. **Fase 4:** Implementa el servidor MCP local de solo lectura (`http://127.0.0.1:47821/mcp`), entrega el fragmento exacto para añadirlo a `~/.hermes/config.yaml` y crea el archivo `SKILL.md` listo para guardar en `~/.hermes/skills/blackbox-diagnostics/SKILL.md` para que Hermes sepa cuándo consultar estas herramientas y redactar un diagnóstico técnico conciso.
>
> Empieza ahora con la **Fase 1** y espera mi confirmación antes de pasar a la siguiente fase. hagamos ese programa para monitorear mi laptop

- L2 (2026-12-18) — Phase 1 decisions and verification evidence.
  - Project root: `C:\Users\Anabella A\blackbox`; backend `/src-tauri`, frontend `/src`, schema `src-tauri/migrations/001_init.sql`, icons generated programmatically.
  - Dependency versions checked against crates.io / npm registry on 2026-12-18: tauri 2.13.1, tauri-build 2.8.1, tauri-plugin-autostart 2.7.0, tauri-plugin-log 2.10.2, tauri-plugin-single-instance 2.5.5, windows 0.101.0, sysinfo 0.40.5 (`default-features = false`, `system`), rusqlite 0.44.0 (`bundled`), wmi 0.18.4 (no default features), axum 0.8.9, tokio 1.54.2, roxmltree 0.21.3, chrono 0.4.46, thiserror 2.0.21; frontend React 19.3.1, Vite 8.4.4, Tailwind 4.3.5, uPlot 1.6.32, TypeScript ~6.0.3, @tauri-apps/api 2.13.0, @tauri-apps/cli 2.13.1.
  - Schema verified in a `node:sqlite` simulation (14/14 PASS): 9 tables, 19 seeded settings, WAL mode, previous-ACTIVE detection, 300-sample incident freeze, last-60 s timeline, anomaly grouping, top offenders, FK cascades, `anomaly.sample_id` SET NULL on retention, CHECK rejection of unknown kinds.
  - Config verified: `Cargo.toml` via Python `tomllib`; all JSON/JSONC parsed; icons generated (32, 128, 256 px PNG + multi-frame ICO, 16–256 px) and loaded with `System.Drawing`.
  - Environment facts: Node 24.13.0 / npm 11.6.2 / git 2.53 present; Rust (`cargo`, `rustup`) and MSVC Build Tools are NOT installed yet — prerequisite for Phase 2 (`winget` available).
  - Mapping for Phase 2 PDH: `PdhOpenQueryW` + `PdhAddEnglishCounterW` (English paths, locale-independent) + `PdhCollectQueryData` + `PdhGetFormattedCounterValue` (`PDH_FMT_DOUBLE | PDH_FMT_NOCAP100`) on `Win32_System_Performance`; Event Log via `EvtQuery`/`EvtNext`/`EvtRender` (`EvtRenderEventXml`) on `Win32_System_EventLog`.
  - Next step: user confirmation → Phase 2 (storage layer + collector + anomalies + post-mortem), after installing the Rust toolchain.

- L3 (2026-12-18) — T1 committed as `6e51a7f` on `feat/blackbox-flight-recorder` (17 files, 692 insertions): root config, Tauri config/capabilities, icons, schema, feature doc. Follow-up bookkeeping commit updates this log only.

- L4 (2026-12-18) — Phase 2 backend implemented, toolchain installed, live drill executed.
  - Toolchain (installed with winget from an elevated PowerShell started via `Start-Process -Verb RunAs`): rustup → cargo/rustc 1.100.1 (`stable-x86_64-pc-windows-msvc`); Visual Studio Build Tools 2022 with workload `VCTools` + recommended components → MSVC 14.44 at `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools`. `cargo check`, `cargo test --lib`, `cargo build` all succeed.
  - Commits: `e27adbb` storage layer (error, models, settings store, WAL DB, repositories, retention, Cargo.lock/lints); `311f786` telemetry (PDH sampler, sysinfo processes, WMI sensor worker, two-thread collector) + anomaly evaluator; `75b3640` app wiring (post-mortem detector, Event Log reader, export, commands, tray/autostart/single-instance/clean shutdown, main.rs).
  - Tests: `cargo test --lib` → 49 passed, 0 failed, 2 ignored. Ignored live probes run manually: WMI probe (no LibreHardwareMonitor/ACPI provider on this laptop → all `None`, no panic), Event Log query (40 System events read in the last hour).
  - Measured issue and design fix: SQLite `synchronous = FULL` fsync on this laptop occasionally takes 0.9–1.2 s (debug build showed slow persists roughly every 5 s in one run). A single-thread collector skipped seconds (deltas up to 2737 ms). Fix: `blackbox-sampler` (1 Hz, never touches SQLite) + `blackbox-writer` (durable transaction per tick, anomaly evaluation, retention every 60 ticks, events) connected by a bounded `sync_channel(120)`. Post-fix live drill: 22 samples over 21.0 s with 999–1001 ms deltas while the writer logged 1174–1235 ms persists. Worst-case durable frontier trails the live stream by the in-flight fsync (≤ ~2 s); queued samples are persisted in order.
  - Live drill (debug `blackbox.exe --minimized`, 3 runs, test data removed afterwards): run 1 (20 s, force-kill) → session 1 `ACTIVE`, 15 samples, all PDH fields present (e.g. latency 168.86 ms, read latency 77.89 ms, write latency 361.49 ms, queue 3.4, read 0.19 MB/s, write 2.76 MB/s, busy 340.02 % uncapped, CPU freq 2419 MHz, commit 16.15 GB / 76.02 %), top processes ranked; a real `ssd_latency` warning fired (169 ms @ 2.9 MB/s, top `python.exe`). Run 2 → previous session detected: incident #1 `app_terminated` (same Windows boot), 15 frozen samples + 123 frozen process rows, open anomaly closed at heartbeat, summary peaks (CPU 85.62 %, RAM 74.87 %, latency 168.86 ms, queue 37.45), 0 critical Event Log events in that window; new session 2 `ACTIVE`. Run 3 (post-fix build) → incident #2 for session 2, session 3 sampled at 999–1001 ms. `%LOCALAPPDATA%\com.blackbox.desktop` removed after inspection.
  - Limits recorded honestly: clean shutdown (tray Quit → `RunEvent::Exit` → `CLEAN_SHUTDOWN`) is wired and repository-tested but cannot be triggered headlessly before the Phase 3 UI exists; tray click / close-to-tray behaviour gets its live GUI check in Phase 3. Sensors unavailable on this laptop → `RuntimeInfo.sensorUnavailableMessage` carries the exact fallback string. Debug binary working set 49.6 MB (debug, hidden WebView2 initialized); release footprint measured at feature close.
  - Next step: Phase 3 (React UI) after user confirmation.

- L5 (2026-12-18) — Phase 3 UI implemented, visually verified on the laptop, interactive flows exercised end-to-end.
  - Stack: React 19 + TypeScript (~6.0.3) + Tailwind v4 (`@tailwindcss/vite`) + self-hosted fonts (Inter Variable, JetBrains Mono Variable) + uPlot (post-mortem timeline) + lucide-react icons. No router/state library: single App state, typed IPC wrappers (`src/lib/ipc.ts`), hooks `useAnomalies` / `useIncidents`.
  - Views: Live Monitor (4 metric cards with SVG sparklines & threshold tones, sensor fallback strip, Top 5 CPU ∪ Top 5 I/O table), Post-Mortem (discrete banner, incident list, summary cards/peaks, 3 cursor-synced uPlot charts with 60 s / 300 s window, scrubber slider + ←/→ keys, selected-second metrics + processes, Event Log table, JSON/Markdown export), Anomalías (kind/severity filters, active-rules bar, chronological feed with live created/updated/closed updates, expandable context/process detail), Ajustes (thresholds, retention/post-mortem, Windows autostart toggles, MCP config with honest "servidor no iniciado (Fase 4)" status, incident export, diagnostics, sticky save bar).
  - Commits: `d1ef310` backend follow-ups (fit window to monitor work area, honor `autostart.start_minimized`, log autostart calls, min window 980×560); `a5e4464` frontend UI (24 files under `src/`).
  - Build: `npm run build` (tsc + vite) OK — bundle 340 KB JS (111 KB gzip) + 41 KB CSS. `cargo check` OK (no warnings), `cargo test --lib` 49 passed / 2 ignored.
  - Visual/live verification with `npm run tauri dev` + DPI-aware screenshots on the 1920×1080 display at 125 % scaling: window clamped & centered (logical 1240×800; fits above the taskbar); all four views rendered; Anomalías filters + expanded row (context + processes) worked; Post-Mortem charts/axes/scrubber/selected second/Event Log empty state rendered; the Live Monitor sensor strip shows the exact fallback string; toasts shown.
  - Interactive flows verified: Export JSON from Settings → `Documents\BlackBox\blackbox-incident-2-<ts>.json` (594 KB) + toast with path; edit setting (CPU sustained seconds 10→12) → "Cambios sin guardar" → Guardar → DB value 12 + toast → restored to 10; autostart toggle → registry `HKCU\...\Run\BlackBox = "<exe>" --minimized` created and removed again; close (WM_CLOSE) hides the window while the sampler keeps writing (samples 638→644); launching a second instance exits 0 and restores the window; tray left-click reopens; tray menu Abrir/Salir → Salir exits cleanly: log shows "muestreador detenido" → "escritor de telemetría detenido (cola drenada)" → "sesión 4 cerrada limpiamente", DB session 4 `CLEAN_SHUTDOWN` with `ended_at`; next start logs "incidente post-mortem creado al arrancar: false" and starts session 5 without adding an incident. Browser context menu disabled on content (kept on inputs).
  - Dev-only observations (not product defects): `tauri dev` kills the process on every rebuild, so each rebuild produced an automatic `app_terminated` incident in the dev DB (useful fixtures for the Post-Mortem view). The dev DB, test exports, autostart entry and temp scripts were removed after verification.
  - Notes/limits: the Settings MCP card saves `mcp.enabled` / `mcp.port` and shows "servidor no iniciado" until the read-only server lands in Phase 4; the 15–20 MB background footprint is still to be measured on a release build at feature close (debug process working set ~45–50 MB with hidden WebView2).
  - Next step: Phase 4 (read-only MCP server + Hermes config fragment + SKILL.md) after user confirmation.

- L6 (2026-12-18) — Phase 4 implemented and verified end-to-end with the MCP SDK Hermes uses.
  - Server (`src-tauri/src/mcp/`: `protocol.rs`, `tools.rs`, `server.rs`, `manager.rs`): stateless Streamable HTTP JSON-RPC 2.0 on `POST /mcp`, loopback-only bind `127.0.0.1:<port>` (default 47821), `GET`/`DELETE /mcp` → 405, notifications → 202 empty, `initialize`/`ping`/`tools/list`/`tools/call`, JSON-RPC errors −32700/−32600/−32601/−32602. Tools are marked `readOnlyHint: true`; every tool opens SQLite with `Db::open_read_only` (SQLITE_OPEN_READ_ONLY + `query_only=ON`) and only runs SELECTs. Tool outputs are compact single-line JSON.
  - Lifecycle: `McpManager` owned as `Arc` in `AppState`; started async during setup from `mcp.enabled`/`mcp.port`; `update_settings` (now async) restarts it after saving; `get_mcp_status` exposes `{enabled, running, address, port, lastError}`; `RunEvent::Exit` signals shutdown. Bind errors surface as `lastError` without failing the command. Settings → Servidor MCP local now shows the live status pill (activo/desactivado/no iniciado) and refreshes after saving.
  - Tools implemented: `get_today_anomalies(limit?)` (local-day totals, byKind SSD/CPU/RAM/térmica, bySeverity, most severe critical-first, involvedProcesses, recent list with `limit` 1-100 default 20), `get_current_health` (latest sample + ageSeconds/stale + thresholds + sensors or `sensorsUnavailable` + Top 3 processes), `get_top_offenders(hours?)` (window 1-720 h default 24, grouped by process + kind, critical count, worstScore, last seen, top 10), `get_latest_postmortem` (latest incident header/peaks/top process at heartbeat + top 3, summarized 60 s timeline every ~5 s plus worst-latency and peak-CPU seconds with topCpu/topIo per point, correlated `eventLogErrors` truncated to 240 chars, `hasIncident:false` when none).
  - Evidence: `cargo test --lib` → 61 passed / 0 failed / 2 ignored (12 new tests: protocol constants, tools vs seeded file DB, raw-TCP HTTP handshake incl. 202/405/−32602/−32700, manager loopback start/restart/disable). Live dev run: `Get-NetTCPConnection` shows `127.0.0.1:47821` only; PowerShell JSON-RPC calls returned the expected envelopes; Hermes' bundled Python SDK (`mcp.client.streamable_http.streamable_http_client` + `ClientSession` from `~/.hermes/installs/.../venv`) negotiated protocol `2025-11-25`, listed 4 tools (all `readOnlyHint=True`) and called all 4 with `isError=False`; `get_current_health` ~1 KB with live values/thresholds; `get_latest_postmortem` returned incident #1 (`app_terminated`, 49 frozen samples, 13 timeline points, `topProcessAtHeartbeat` opencode.exe, `eventLogErrors: []` + note). Settings toggle: MCP off + Guardar → “desactivado”, port freed, connection refused; on + Guardar → “activo”, ping 200. Dev DB/logs and temp test files removed afterwards.
  - Hermes deliverables: `hermes/config.yaml.fragment` (entry `blackbox` with `url: http://127.0.0.1:47821/mcp`, `timeout: 30`, `connect_timeout: 5`, to paste inside the existing `mcp_servers:` block of `~/.hermes/config.yaml`, next to playwright/sentry/context7/engram/agents_hub) and `hermes/skills/blackbox-diagnostics/SKILL.md` (description 50 chars, sections per Hermes skill standards, Spanish playbook: when to use, prerequisites incl. WSL2 note, quick reference, procedure, answer format, pitfalls, verification). The skill was copied to `~/.hermes/skills/blackbox-diagnostics/SKILL.md`; `~/.hermes/config.yaml` was NOT edited (fragment delivered for the user to paste).
  - Pending: T9 feature-close verification (release footprint target 15–20 MB background + final end-to-end checks) — resume after user confirmation.
  - Next step: Phase 4 close / feature verification (T9) on release build.
