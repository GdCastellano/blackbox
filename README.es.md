<p align="center">
  <img src="src-tauri/icons/128x128@2x.png" width="112" alt="Icono de BlackBox" />
</p>

<h1 align="center">BlackBox</h1>

<p align="center">
  <b>La caja negra de tu PC con Windows.</b><br/>
  Muestrea la máquina a 1 Hz, sobrevive a congelamientos, reconstruye los segundos previos a un cierre
  y le entrega a tu agente de IA evidencia forense de solo lectura mediante un servidor MCP local.
</p>

<p align="center">
  <a href="README.md">English</a> · <b>Español</b>
</p>

<p align="center">
  <img alt="Plataforma" src="https://img.shields.io/badge/plataforma-Windows%2010%2F11%20%C2%B7%20daemon%20Linux-111113?style=flat-square" />
  <img alt="Tauri 2" src="https://img.shields.io/badge/Tauri-2.x-24c8db?style=flat-square&logo=tauri&logoColor=white" />
  <img alt="Rust" src="https://img.shields.io/badge/Rust-2024-000000?style=flat-square&logo=rust&logoColor=white" />
  <img alt="React 19" src="https://img.shields.io/badge/React-19-61dafb?style=flat-square&logo=react&logoColor=111113" />
  <img alt="SQLite WAL" src="https://img.shields.io/badge/SQLite-WAL%20%2B%20FULL-003b57?style=flat-square&logo=sqlite&logoColor=white" />
  <img alt="Idiomas de la interfaz" src="https://img.shields.io/badge/UI-English%20%7C%20Espa%C3%B1ol-10b981?style=flat-square" />
  <img alt="Licencia MIT" src="https://img.shields.io/badge/licencia-MIT-10b981?style=flat-square" />
</p>

<p align="center">
  <img src="docs/screenshots/es/live-monitor.png" alt="Live Monitor de BlackBox: CPU, RAM, latencia de disco y E/S a 1 Hz con temperatura de CPU, red en vivo, sensores y procesos principales" width="100%" />
</p>

<p align="center">
  <a href="#por-qué-blackbox">Por qué BlackBox</a>
  ·
  <a href="#capturas">Capturas</a>
  ·
  <a href="#inicio-rápido">Inicio rápido</a>
  ·
  <a href="#servidor-mcp-y-agentes-de-ia">MCP y agentes</a>
  ·
  <a href="#hermes-agent-y-telegram">Hermes y Telegram</a>
  ·
  <a href="#arquitectura-y-privacidad">Arquitectura</a>
  ·
  <a href="#documentación-y-mapa-del-repositorio">Documentación</a>
</p>

---

## Por qué BlackBox

El Administrador de tareas te dice qué está pasando *ahora*. BlackBox te dice qué pasó **durante el congelamiento**, y le da a un agente de IA la evidencia para explicarlo.

| | |
| --- | --- |
| **Grabador de vuelo a 1 Hz** | CPU, frecuencia, RAM, latencia/rendimiento/cola del SSD, E/S de disco, fuente de energía AC/batería (`acOnline`) y uso por proceso cada segundo en SQLite (`WAL` + `synchronous = FULL`), para que los últimos segundos antes de un congelamiento sobrevivan a un corte de energía. |
| **Motor de micro-anomalías** | Detecta latencia de SSD, CPU sostenida, presión de RAM, térmicas, carga sostenida (`fan_load`), limitación de CPU (`cpu_throttle`) y posible minería (`crypto_mining`) como episodios plegados con proceso dominante, valor, score y contexto. |
| **Reconstrucción post-mortem** | Una sesión que termina de forma anormal genera un incidente con la línea de tiempo de los últimos 60 s, registros correlacionados del Registro de eventos de Windows, cambios de fuente de energía cerca del último latido (marca de enchufe/desenchufe del cargador), un deslizador tipo DVR, marcadores manuales (`Ctrl+Shift+B`) y exportación a JSON / Markdown / HTML. |
| **Mapa de hardware** | Un plano en vivo de tu laptop: CPU, RAM, NVMe, batería y estado de ventilador/carga, con estado por componente y los procesos que exigen la CPU. |
| **Forense de solo lectura** | Inspecciona cualquier proceso desde Live Monitor: ruta del ejecutable, línea de comandos, cadena de procesos padre, SHA-256, firma Authenticode/firmante, extremos TCP/UDP, prevalencia e indicadores heurísticos (incluidos `miner_binary`, `stratum_url`, `pool_host` y `miner_flags` cuando se detectan). |
| **Auditoría de batería y térmica** | Salud, capacidad y degradación de la batería, temperatura y potencia del paquete de CPU, carga/potencia de GPU, muestras calientes y episodios de throttling, con resúmenes horarios (vía helper integrado en BlackBox: LibreHardwareMonitorLib 0.9.6 + PawnIO, sin descarga aparte; WMI 0.9.4 y HTTP por loopback 0.9.5+ siguen disponibles como respaldo). |
| **MCP listo para agentes** | Servidor MCP local con **11 herramientas**: 9 de solo lectura (telemetría, forense, sensores, informes) y 2 escritores locales para reglas aprendidas y diagnósticos de Hermes. |
| **Hermes Agent + Telegram** | Ante anomalías nuevas, post-mortems o alertas por umbral de nodos remotos del Fleet Hub, BlackBox/`blackboxd` envían un webhook firmado por loopback a Hermes Agent, que investiga (o analiza el payload de flota), responde por Telegram y registra veredictos locales. |
| **Huella mínima** | Build release minimizada en la bandeja, medida en Windows 11 x64 durante 10 minutos: **0,34 % de CPU promedio**, **8,66 MB promedio / 10,33 MB pico de working set**, **0 procesos WebView2** con la ventana cerrada. |
| **Interfaz bilingüe** | Interfaz en **español** o **inglés**, con cambio instantáneo desde Ajustes y persistencia en el equipo; el menú de la bandeja sigue el idioma elegido. |
| **Listo para flota** | Un daemon headless `blackboxd` para VPS/VMs Linux y un Fleet Hub + PWA instalable, autoalojado en Cloudflare Workers + D1 (nivel gratuito). |
| **Vigilancia de minería** | Marca procesos vivos que coinciden con señales de minero (`miner_binary`, `stratum_url`, `pool_host`, `miner_flags`) y además sostienen la CPU del proceso por encima del mínimo configurado durante la duración configurada; registra una advertencia plegada `crypto_mining` con evidencia y alerta a Hermes. |
| **Monitor de red y test de velocidad** | Velocidad de bajada/subida, latencia, jitter y pérdida de paquetes en vivo en el Live Monitor, test de velocidad bajo demanda contra Cloudflare guardado localmente, y umbrales/alertas de red en el Fleet Hub (incluido el muestreo remoto de `blackboxd` en Linux). |
| **Observatorio de sensores** | Vista `Sensores` en el sidebar con hero de temperatura (estado, termómetro con umbrales, tendencia, mín/prom/máx) y tarjetas con historial para cada sensor curado, más bloques del Live Monitor, tarjetas extra y métricas del HUD configurables desde Ajustes → Interfaz. |

## Capturas

<p align="center">
  <img src="docs/screenshots/es/hardware.png" alt="Mapa de hardware: plano en vivo con CPU, RAM, NVMe, batería y estado de ventilador/carga" width="100%" />
</p>
<p align="center"><sub><b>Mapa de hardware</b>: plano en vivo de la laptop con estado por componente y procesos que más CPU consumen.</sub></p>

<p align="center">
  <img src="docs/screenshots/es/sensors.png" alt="Observatorio de sensores: temperatura de CPU con umbrales y tendencia, más tarjetas con historial por sensor" width="100%" />
</p>
<p align="center"><sub><b>Observatorio de sensores</b>: temperatura de CPU con umbrales y tendencia, más tarjetas con historial para cada sensor curado (potencia, relojes, voltaje, batería).</sub></p>

<p align="center">
  <img src="docs/screenshots/es/postmortem.png" alt="Vista Post-Mortem con línea de tiempo del incidente y gráficas" width="49%" />
  <img src="docs/screenshots/es/anomalies.png" alt="Feed de anomalías con filtros, detalle y opinión de Hermes" width="49%" />
</p>
<p align="center"><sub><b>Post-Mortem</b>: línea de tiempo, deslizador DVR y exportación · <b>Anomalías</b>: episodios, contexto y opinión de Hermes.</sub></p>

<p align="center">
  <img src="docs/screenshots/es/battery-thermal.png" alt="Vista de auditoría de batería y térmica" width="100%" />
</p>
<p align="center"><sub><b>Batería y térmica</b>: salud de batería, temperaturas y potencia de CPU, episodios de throttling y carga sostenida, tendencias horarias.</sub></p>

## Inicio rápido

### App de escritorio para Windows

Requisitos: Windows 10/11 x64, Node.js 22+, Rust estable 1.85+ (toolchain MSVC), runtime WebView2 y la CLI de Tauri instalada vía npm. El helper integrado de sensores usa .NET Framework 4.8, incluido en Windows 10/11.

```powershell
git clone https://github.com/GdCastellano/blackbox.git
cd blackbox
npm install
npm run tauri dev     # desarrollo
npm run tauri build   # ejecutable release + instalador NSIS (src-tauri/target/release, .../bundle/nsis)
```

Cuando se publique un GitHub Release, `scripts/install.ps1` descarga y ejecuta el instalador NSIS automáticamente.

### Daemon Linux / VPS (`blackboxd`)

`blackboxd` es un daemon Rust independiente y headless (sin GUI ni Tokio): lee `/proc` a 1 Hz y lo guarda en SQLite WAL (`synchronous = FULL`), expone un endpoint MCP local en `127.0.0.1:47821` y puede enviar latidos/anomalías a tu Fleet Hub.

```bash
git clone https://github.com/GdCastellano/blackbox.git
cd blackbox/blackboxd
cargo build --release
./target/release/blackboxd
```

Se instala con systemd usando `blackboxd/blackboxd.service` (`MemoryMax=64M`). Para acceder al MCP de una VPS remota de forma segura, crea un túnel SSH: `ssh -L 47821:127.0.0.1:47821 user@your-vps`.

- Comprueba configuración y salud: `blackboxd --check`.
- TUI interactiva por SSH (pestañas Live, Anomalías e Incidente; lee la misma base SQLite en vivo): `blackboxd --tui`.
- Instalación en VPS desde el repo: `scripts/install.sh --from-source` (sistema por defecto); usa `--user` en hosts sin privilegios.

### Conectar un agente de IA (MCP)

Todos los endpoints locales escuchan **solo** en `127.0.0.1:47821/mcp`:

- **Claude Code**: `claude mcp add --transport http blackbox http://127.0.0.1:47821/mcp`
- **Hermes**: `mcp_servers.blackbox.url: http://127.0.0.1:47821/mcp`
- **Codex** (`~/.codex/config.toml`): `[mcp_servers.blackbox]` con `url = "http://127.0.0.1:47821/mcp"`
- **Gemini CLI** (`~/.gemini/settings.json`): `{"mcpServers":{"blackbox":{"httpUrl":"http://127.0.0.1:47821/mcp"}}}`
- **Cursor / Grok / HTTP genérico**: los fragmentos listos para copiar están en **Ajustes → MCP y Hermes**.
- **Orquestadores de agentes (T3 Code, Orca, Herdr)**: cualquier agente Claude Code, Codex o Gemini que se ejecute dentro de esos workspaces obtiene la telemetría/forense de BlackBox apenas su configuración MCP apunte a `http://127.0.0.1:47821/mcp` (útil para detectar cuellos de botella de RAM/SSD/térmicos en compilaciones paralelas).

Desde WSL2, `127.0.0.1` solo llega a Windows con redes en modo espejo (`networkingMode=mirrored`).

### Fleet Hub multi-máquina + PWA (`$0` BYOH en Cloudflare)

Despliega tu propio panel de flota privado y PWA instalable en Cloudflare Workers + D1 (nivel gratuito) y envía latidos desde uno o más daemons de VPS. Consulta [`hub/README.md`](hub/README.md) para el despliegue en 3 pasos (`wrangler d1 create` → `schema.sql` → `wrangler deploy`), la API de ingesta y el endpoint MCP de flota.

También puedes autoalojar el hub local con `blackboxd --hub` (`http://127.0.0.1:47822`, o `BLACKBOX_HUB_BIND=0.0.0.0` para la LAN) con dashboard autocontenido, mapa de flota, drawer de métricas, prioridades, actividad reciente, asistente de 3 pasos y tour guiado. En Windows, si `--hub` corre junto a la app BlackBox, la laptop local aparece automáticamente leyendo su SQLite en modo lectura (`BLACKBOX_HUB_LOCAL_GROUP`, `BLACKBOX_HUB_LOCAL_TYPE`, `BLACKBOX_HUB_LOCAL_DB` opcionales); los nodos remotos siguen enviando a `/ingest`.

Para reenviar las anomalías de la flota a Hermes/Telegram, inicia el hub con el mismo secreto de webhook por loopback que usa Hermes:

```bash
BLACKBOX_HERMES_WEBHOOK_URL=http://127.0.0.1:8644/webhooks/blackbox \
BLACKBOX_HERMES_WEBHOOK_SECRET=<el mismo WEBHOOK_SECRET de Hermes> \
BLACKBOX_HERMES_WEBHOOK_MIN_SEVERITY=warning \
blackboxd --hub
```

`BLACKBOX_HERMES_WEBHOOK_MIN_SEVERITY` acepta `warning` (por defecto) o `critical`; la URL queda restringida a loopback (`127.0.0.1`/`localhost`). Se reenvían los objetos `anomaly` que reporten los nodos remotos y el hub además deriva anomalías por umbral para nodos remotos (disco ≥ 85 % warning / ≥ 92 % critical; CPU, RAM y temperatura ≥ 85/95) al cruzar el umbral, escalar o volver a superarlo después de normalizarse. El nodo local de Windows queda excluido porque la app de escritorio ya tiene su propia bandeja de Hermes. Las alertas se firman con `X-Webhook-Signature-V2` y se entregan de forma asíncrona como `blackbox.fleet_anomaly`; agrega ese evento a la ruta de Hermes (ver `hermes/webhook.config.yaml.fragment`) y reinicia el gateway.

## Servidor MCP y agentes de IA

La app de Windows expone 11 herramientas MCP por HTTP (`127.0.0.1:47821/mcp`). Nueve son de solo lectura (`readOnlyHint: true`); dos escriben únicamente en tablas locales de aprendizaje/análisis y nunca tocan la telemetría ni el sistema operativo.

| Herramienta | Acceso | Qué devuelve |
| --- | --- | --- |
| `get_current_health` | solo lectura | Última muestra a 1 Hz: CPU %, frecuencia, RAM %, latencia/cola/rendimiento de disco, fuente de energía (`acOnline`: true = AC, false = batería, null = desconocido), sensores y sensores extra, `sensorsProvider` activo (`helper`, `wmi`, `http`, `acpi` o `none`) y umbrales configurados. |
| `get_today_anomalies` | solo lectura | Total de anomalías de hoy, conteos por tipo/severidad, el peor pico con hora y procesos, y la lista reciente. |
| `get_top_offenders` | solo lectura | Procesos que más veces aparecieron como proceso principal durante anomalías en las últimas N horas, con desglose por tipo. |
| `get_latest_postmortem` | solo lectura | Último incidente (congelamiento, apagado súbito o cierre anormal de la app): línea de tiempo de 60 s (con `acOnline` por segundo), procesos principales, resumen, `powerSource` (fuente al latido y último cambio AC/batería con `beforeLastHeartbeatMs`) y eventos del Registro asociados. |
| `get_anomaly_detail` | solo lectura | Registro completo de una anomalía: horas, valor vs umbral, score, mensaje, proceso principal, contexto al segundo, supresión/regla aprendida y análisis de Hermes. |
| `inspect_process` | solo lectura | Evidencia forense de solo lectura de un proceso vivo: ruta, línea de comandos, cadena de padres, SHA-256, firma Authenticode, extremos TCP/UDP, prevalencia e indicadores heurísticos (más señales de minería `miner_binary`/`stratum_url`/`pool_host`/`miner_flags` cuando coinciden). |
| `get_process_activity` | solo lectura | Historial de un proceso en BlackBox: veces como proceso principal, primera/última aparición y picos de CPU/RAM/lectura/escritura. |
| `get_sensor_history` | solo lectura | Último valor más mín/prom/máx/conteo por sensor LHM curado para una ventana de 1–720 h, opcionalmente con buckets horarios para tendencias. |
| `get_battery_thermal_report` | solo lectura | Salud/capacidad/degradación de batería, temperatura/potencia de CPU, datos de GPU, muestras calientes, episodios de `cpu_throttle`/`fan_load` y tendencias horarias. |
| `record_alert_feedback` | escritor local | Registra el veredicto de Hermes (`benign` / `suspicious` / etc.) para una anomalía, para que las reglas benignas corroboradas supriman falsas alarmas repetidas. |
| `record_anomaly_analysis` | escritor local | Guarda el diagnóstico de Hermes para una anomalía (`anomaly_analyses`) y lo muestra dentro de la vista Anomalías. |

Las salidas JSON son compactas; `inspect_process` es evidencia, no un veredicto de malware. Los episodios `fan_load` y `cpu_throttle` son solo de registro: aparecen en el feed y los informes, pero **nunca** encolan un webhook a Hermes. Las advertencias `crypto_mining` sí alertan y llevan los indicadores de minería en su contexto; los umbrales están en **Ajustes → Umbrales → Detección de minería** (por defecto: 1 % de CPU del proceso durante 3 s).

## Hermes Agent y Telegram

BlackBox puede enviar alertas firmadas a un webhook local de Hermes Agent, que investiga con las herramientas MCP, responde por Telegram y devuelve su veredicto a BlackBox.

- **Configuración**: activa las alertas en **Ajustes → Alertas Hermes (Telegram)**, pega el secreto HMAC compartido (se guarda solo en la base SQLite local, nunca en logs), elige la severidad mínima, el cooldown por tipo de anomalía + proceso principal y el tope por hora. **Probar alerta** envía un evento `blackbox.test` firmado.
- **Webhook**: los eventos (`blackbox.anomaly`, `blackbox.incident`, `blackbox.test` y `blackbox.fleet_anomaly` desde `blackboxd --hub`) van al webhook local de Hermes (`http://127.0.0.1:8644/webhooks/blackbox` por defecto) con `X-Webhook-Signature-V2 = HMAC-SHA256(secret, "<timestamp>.<body>")`. La entrega usa una bandeja de salida con reintentos y backoff (hasta 5 intentos); las respuestas no-2xx o `{"status":"ignored"}` cuentan como fallos; los IDs de pedido son estables por fila de la bandeja.
- **Alertas del Fleet Hub**: inicia `blackboxd --hub` con `BLACKBOX_HERMES_WEBHOOK_URL` y `BLACKBOX_HERMES_WEBHOOK_SECRET` (ver la sección del Fleet Hub arriba). Los eventos `blackbox.fleet_anomaly` traen el snapshot de la máquina remota y la recomendación de escalado del hub; Hermes responde a partir de ese payload sin llamar a las herramientas MCP locales ni escribir feedback/análisis local. El fragmento de webhook y el skill `blackbox-diagnostics` ya cubren este evento.
- **Skill**: instala [`hermes/skills/blackbox-diagnostics/SKILL.md`](hermes/skills/blackbox-diagnostics/SKILL.md) en `~/.hermes/skills/blackbox-diagnostics/SKILL.md`. Le enseña a Hermes cuándo llamar a cada herramienta, cómo correlacionar umbrales y cómo responder en un formato breve y humano para Telegram.
- **Ciclo de aprendizaje**: Hermes llama a `record_alert_feedback` después de investigar, o el usuario responde **Normal** / **Sospechosa** directamente en el detalle de la anomalía. Las confirmaciones del usuario suprimen de inmediato (TTL 90 días); las reglas benignas de Hermes necesitan **2 corroboraciones de anomalías distintas** cuando el proceso tiene firma Authenticode válida y **3** cuando es inválida o no se pudo verificar (TTL 30 días). `suspicious`/`malicious` nunca suprimen. Las anomalías críticas y los incidentes ignoran las reglas aprendidas; las advertencias cuyo valor o score supera 2× el máximo benigno aprendido vuelven a alertar (el tope horario sigue aplicando).
- **Diagnósticos de Hermes en la interfaz**: el detalle de una anomalía puede pedirle un análisis a Hermes (`request_hermes_analysis`); Hermes lo guarda con `record_anomaly_analysis` y BlackBox lo muestra en **Opinión de Hermes**.
- **Vigilancia de minería**: las advertencias `crypto_mining` alertan a Hermes (a diferencia de `fan_load`/`cpu_throttle`, que son solo de registro). La detección exige una señal de minero en un proceso vivo más CPU sostenida por encima de `cryptoMiningCpuPct` durante `cryptoMiningSeconds`; `inspect_process` informa los mismos indicadores `miner_binary`/`stratum_url`/`pool_host`/`miner_flags`, y la skill le enseña a Hermes a evaluarlos sin tomarlos como un veredicto de malware (un minero de GPU con CPU despreciable o un binario renombrado con pool fijo puede no coincidir).
- **Reiniciar el gateway** después de cambiar la configuración de Hermes: `hermes gateway restart` → verificar `GET http://127.0.0.1:8644/health` y `hermes mcp test blackbox` (11 herramientas).

`hermes/config.yaml.fragment`, `hermes/env.alerts.fragment` y `hermes/webhook.config.yaml.fragment` contienen los fragmentos de configuración listos para copiar.

## Arquitectura y privacidad

```mermaid
flowchart LR
  subgraph PC["PC con Windows · BlackBox"]
    S["Muestreador 1 Hz<br/>PDH · sysinfo · WMI"] --> DB[("SQLite WAL<br/>synchronous = FULL")]
    EMB["Helper de sensores integrado (BlackBox)<br/>LibreHardwareMonitorLib 0.9.6 + PawnIO<br/>loopback 127.0.0.1:47823"] --> SENS["Sensores extra<br/>cada 15 s + resúmenes horarios"]
    SENS --> DB
    S --> E["Evaluador de anomalías<br/>7 tipos de episodios plegados"]
    E --> DB
    DET["Detector post-mortem"] --> DB
    DB --> MCP["Servidor MCP local<br/>127.0.0.1:47821/mcp"]
    DB --> OUT["Bandeja de alertas<br/>reintentos + backoff"]
    UI["Interfaz React · ES / EN<br/>Live · Hardware · Post-Mortem<br/>Anomalías · Batería y térmica · Ajustes"] --> DB
  end
  OUT -- "webhook HMAC-SHA256" --> H["Hermes Agent"]
  H -- "MCP local · solo lectura + 2 escritores" --> MCP
  H --> TG["Telegram"]
  D["blackboxd · Linux / VPS<br/>/proc a 1 Hz → SQLite WAL"] --> HUB["Tu Fleet Hub + PWA<br/>Cloudflare Workers + D1"]
  D -. "envío opcional" .-> HUB
```

- **Local por diseño**: los datos viven en `%LOCALAPPDATA%\com.blackbox.desktop\blackbox.db` (SQLite WAL, con `synchronous = FULL`); los logs quedan en el directorio de logs de Tauri. Nada se sube a ningún lado: las únicas conexiones de red son por loopback (MCP en `127.0.0.1:47821`, webhook de Hermes por loopback) y, si lo habilitas, tu propio Fleet Hub.
- **Pensado para la bandeja**: la ventana principal se crea bajo demanda y se destruye al cerrarla (`X`), así que WebView2 solo corre mientras la interfaz está abierta; cerrarla mantiene la grabación en la bandeja. **Salir** desde la bandeja marca la sesión como `CLEAN_SHUTDOWN`; las notificaciones de apagado/cierre de sesión de Windows (`WM_QUERYENDSESSION`/`WM_ENDSESSION`) también la marcan limpia. Abrir la ventana suma el árbol de procesos de WebView2 al proceso Rust (se informa aparte de la huella en bandeja).
- **Retención**: la telemetría cruda a 1 Hz es un buffer rodante (24 h por defecto, 1–720 h); las anomalías, 30 días (0 = conservar); los incidentes y marcadores no se borran por defecto (0 = conservar). Las muestras de sensores extra se guardan `max(retención de telemetría, 48 h)`; los resúmenes horarios de sensores, 365 días; `sensor_hourly` se recalcula para las dos últimas horas completas antes de que la retención pode las filas crudas.
- **Verdad de hardware**: BlackBox incluye su propio **helper de sensores integrado** (headless) basado en LibreHardwareMonitorLib **0.9.6** (MPL-2.0) con el instalador de PawnIO embebido (módulos LGPL-2.1). **Ajustes → Sistema y datos → Sensores integrados** lo instala con un solo UAC: se copia a `%ProgramFiles%\BlackBoxSensorHelper`, registra una tarea de inicio `HighestAvailable` y sirve `/health` + `/sensors` solo por loopback `127.0.0.1:47823`; no hace falta descargar LHM ni instalar otra app de bandeja. El worker de sensores prefiere el helper cuando PawnIO está listo; si no, cae a una instalación legacy de LibreHardwareMonitor por WMI (0.9.4) o su servidor web por loopback (0.9.5+, `http://127.0.0.1:8085/data.json`) y luego a ACPI. `get_current_health` informa la fuente activa en `sensorsProvider` (`helper`, `wmi`, `http`, `acpi` o `none`). Sin proveedor, `get_current_health` informa `sensorsUnavailable` y los umbrales quedan en su modo de respaldo. Las temperaturas en 0 °C o fuera de 0–150 °C (y las lecturas de ventilador/clock en cero) se tratan como ausentes en vez de valores reales. En laptops que no exponen RPM de ventilador ni temperatura (por ejemplo, Dell Inspiron 15 3511), `fan_load` sigue siendo un proxy de CPU sostenida y `fanRpm` queda en `null`. Linux es distinto: el stack de sensores de LHM es solo para Windows; el daemon `blackboxd` para VPS lee `/proc` y los sensores nativos de Linux corresponden a `/sys/class/hwmon`.
- **Idioma de la interfaz**: la interfaz React incluye el texto completo en **inglés** y **español**. El primer arranque sigue el idioma del sistema, **Ajustes → Idioma de la interfaz** cambia al instante y la preferencia se guarda en `localStorage["blackbox.language"]`; el menú nativo de la bandeja se reetiqueta en el momento mediante el comando `set_tray_language`. Los diagnósticos grabados (mensajes de anomalías, titulares de incidentes, respuestas de Hermes) quedan tal como se capturaron.

## Huella

Medido en Windows 11 x64 (8 núcleos lógicos) con el build release minimizado en la bandeja durante 10 minutos:

- **CPU**: 0,34 % promedio de la capacidad total (0,28–0,42 % por intervalo de 15 s), muestreo a 1 Hz sin segundos salteados.
- **Memoria**: 8,66 MB promedio / 10,33 MB pico de working set (≤ 10,68 MB privados), **0 procesos WebView2**.
- Comparación base (ventana oculta estática que mantiene WebView2 vivo): ≈ 344 MB en 6 procesos más 42 MB de working set de la app.

El CSV de 10 minutos no está versionado; los números están registrados en el log de la funcionalidad (`odd/tasks/blackbox-flight-recorder.md`, L7).

## Estructura del repositorio

| Ruta | Qué es |
| --- | --- |
| `src-tauri/` | Backend Rust: muestreador a 1 Hz, almacenamiento SQLite y migraciones (schema v11), evaluador de anomalías, matcher de señales de minería, detector post-mortem, forense, informes, servidor MCP, alertas Hermes y bandeja. |
| `src/` | Interfaz React 19 + TypeScript + Tailwind 4: Live Monitor, Hardware, Post-Mortem, Anomalías, Batería y térmica, Ajustes, más i18n (`src/lib/i18n*`). |
| `hermes/` | Skill de Hermes Agent (`blackbox-diagnostics`) y fragmentos de configuración (MCP, webhook, alertas `.env`). |
| `blackboxd/` | Daemon headless de caja negra para Linux/VPS (Rust, `/proc`, SQLite, MCP local, envío opcional al Fleet Hub) + unidad systemd. |
| `hub/` | Fleet Hub + PWA BYOH: Cloudflare Worker, esquema D1, API de ingesta y MCP de flota. |
| `scripts/` | Instaladores para Windows (`install.ps1`) y Linux (`install.sh`) de releases publicados. |
| `odd/tasks/` | Especificaciones, decisiones y logs de verificación en vivo de cada fase, bajo Organic Driven Development. |
| `docs/screenshots/` | Capturas para los README, tomadas de la app release en inglés y español. |

## Documentación y mapa del repositorio

- [`hub/README.md`](hub/README.md): despliegue del Fleet Hub + PWA, API de ingesta y MCP de flota.
- [`hermes/skills/blackbox-diagnostics/SKILL.md`](hermes/skills/blackbox-diagnostics/SKILL.md): manual de diagnóstico para Hermes.
- [`odd/tasks/blackbox-flight-recorder.md`](odd/tasks/blackbox-flight-recorder.md): especificación y log de las fases 1–4 + T9.
- [`odd/tasks/blackbox-hermes-alerts.md`](odd/tasks/blackbox-hermes-alerts.md) · [`blackbox-learning.md`](odd/tasks/blackbox-learning.md) · [`blackbox-fan-load.md`](odd/tasks/blackbox-fan-load.md) · [`blackbox-sensor-audit.md`](odd/tasks/blackbox-sensor-audit.md) · [`blackbox-battery-thermal.md`](odd/tasks/blackbox-battery-thermal.md): fases 5–9.
- [`odd/tasks/blackbox-i18n-docs.md`](odd/tasks/blackbox-i18n-docs.md): interfaz bilingüe, README y capturas.

<details>
<summary><b>Historia de implementación</b> (fases 1–9 + funcionalidades posteriores)</summary>

| Hito | Alcance |
| --- | --- |
| Fases 1–4 | Estructura del proyecto, schema SQLite, backend Rust a 1 Hz, interfaz React (Live Monitor, Post-Mortem, Anomalías, Ajustes), servidor MCP de solo lectura + skill de Hermes. |
| Fase 5 | Webhook de alertas a Hermes con bandeja y reintentos, herramientas MCP de forense de procesos, panel de alertas en Ajustes. |
| Fase 6 | Supresión aprendida de alertas (schema v3–v4), `record_alert_feedback`, retroalimentación de falsas alarmas, panel de reglas aprendidas. |
| Fase 7 | Episodios de carga sostenida de CPU / proxy de ventilador (`fan_load`, schema v5). |
| Fase 8 | Sensores curados de LibreHardwareMonitor cada 15 s, resúmenes horarios (schema v6), `get_sensor_history`, chips en Live Monitor. |
| Fase 9 | Vista de auditoría de batería y térmica, episodios de limitación de CPU (`cpu_throttle`, schema v7), `get_battery_thermal_report`. |
| Posteriores | Plano de hardware, panel forense de procesos, deslizador DVR, diagnósticos de Hermes (`anomaly_analyses`, schema v9), marcadores manuales (schema v8), daemon `blackboxd` para Linux/VPS, Fleet Hub + PWA, interfaz y documentación bilingües, vigilancia de minería (`crypto_mining`, schema v10). |

</details>

## Licencia

MIT: ver [`LICENSE`](LICENSE).
