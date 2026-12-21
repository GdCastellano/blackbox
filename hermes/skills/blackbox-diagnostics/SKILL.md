---
name: blackbox-diagnostics
description: Telemetría de la laptop y diagnóstico de cuelgues.
version: 1.7.0
author: Anabella A
license: MIT
metadata:
  hermes:
    tags: [telemetry, diagnostics, windows, blackbox, mcp]
---

# BlackBox Diagnostics Skill

BlackBox es un grabador de vuelo (flight recorder) local para esta laptop Windows: muestrea CPU, RAM, disco (latencia, cola, MB/s), procesos y sensores cada segundo en SQLite, detecta micro-anomalías y congela los minutos previos cuando una sesión no se cierra limpiamente. Este skill indica cuándo y cómo consultar sus herramientas MCP (`mcp__blackbox__*`) para diagnosticar lentitud, congelamientos, procesos problemáticos y alertas automáticas de anomalías o incidentes, cómo redactar una respuesta breve y cómo registrar el aprendizaje de falsas alarmas. Nueve herramientas son de solo lectura; `mcp__blackbox__record_alert_feedback` es la única de escritura y solo actualiza la tabla local de reglas aprendidas (nunca la telemetría ni el sistema). Todo vive solo en esta máquina (`127.0.0.1`).

## When to Use

Usa este skill cuando el usuario:

- Pregunte por qué la laptop está lenta, trabada o "se congela" (freezes, pantalla negra, apagado forzado).
- Pida un chequeo de salud ("¿cómo está la laptop?", "¿qué está consumiendo CPU/RAM/disco?").
- Mencione cuelgues recientes, reinicios inesperados o que tuvo que apagarla a la fuerza.
- Quiera saber qué proceso está causando problemas de rendimiento o de disco.
- Pida un diagnóstico post-mortem de un incidente.
- Sospeche que algo está minando criptomonedas o consumiendo CPU de forma anómala (cryptojacking / `crypto_mining`).

No lo uses para tareas ajenas a la salud de esta laptop (por ejemplo, el rendimiento de una app remota o de un servidor).

## Prerequisites

- BlackBox instalado y **en ejecución** en Windows (vive en la bandeja del sistema; si está cerrado, el dato queda `stale` o `available: false`).
- La entrada MCP en `~/.hermes/config.yaml`, dentro de `mcp_servers:`:

```yaml
  blackbox:
    url: http://127.0.0.1:47821/mcp
    timeout: 30
    connect_timeout: 5
```

- La URL es solo loopback (`127.0.0.1:47821`). Si Hermes corre en WSL2, hace falta networking espejado de WSL (`networkingMode=mirrored`) o la IP del host; nunca sugieras exponer el puerto en `0.0.0.0`.
- Hermes expone las herramientas con el prefijo `mcp__blackbox__`. Nueve son de solo lectura y anuncian `readOnlyHint: true`; `mcp__blackbox__record_alert_feedback` es la única de escritura (`readOnlyHint: false`, `destructiveHint: false`) y solo escribe la tabla local `learned_alert_rules`.
- **Alertas automáticas** (opcional): BlackBox puede enviar un webhook HMAC firmado a `http://127.0.0.1:8644/webhooks/blackbox` (ruta `blackbox` del adaptador webhook de Hermes, configurada en `~/.hermes/config.yaml` con `deliver: telegram` y `mirror_to_session: true`) cuando aparece una anomalía nueva o un incidente post-mortem. El evento llega como JSON con `event_type` (`blackbox.anomaly`, `blackbox.incident`, `blackbox.test` o `blackbox.fleet_anomaly` desde el Fleet Hub) y el id/evidencia correspondiente. Los `blackbox.fleet_anomaly` son de otra máquina: se analizan solo con el JSON del evento, sin herramientas MCP locales.

## Quick Reference

| Pregunta del usuario | Herramienta | Qué devuelve |
| --- | --- | --- |
| ¿Cómo está la laptop ahora? | `mcp__blackbox__get_current_health` | Último segundo: CPU %, frecuencia, RAM %, commit, latencia de disco (ms), cola, MB/s de lectura/escritura, fuente de energía (`acOnline`: true = cargador/AC, false = batería, null = desconocido), sensores (temperaturas, `fanRpm` y `extra` con potencia/temperatura CPU, GPU, batería y SSD si LHM está activo), Top 3 procesos y umbrales activos. Incluye `ageSeconds` y `stale`. |
| ¿Cómo viene la temperatura, potencia o batería? | `mcp__blackbox__get_sensor_history` | Sensores extra LHM (`cpu_package_power_w`, `cpu_package_temp_c`, `gpu_load_pct`, `gpu_power_w`, `battery_charge_pct`, `battery_degradation_pct`, `battery_remaining_mwh`, `battery_fully_charged_mwh`, `battery_designed_mwh`, `battery_power_w`, `battery_voltage_v`, `ssd_used_pct`, `ssd_activity_pct`, `cpu_core_clock_mhz`, `cpu_core_voltage_v`, `cpu_platform_power_w`): último valor y min/avg/max de la ventana (`hours` 1-720, por defecto 24); `hourly: true` agrega buckets horarios para tendencias de días; `keys` filtra sensores. |
| ¿Qué anomalías hubo hoy? | `mcp__blackbox__get_today_anomalies` | Total del día (hora local), conteo por tipo (SSD, CPU, RAM, térmica, ventilador/carga sostenida `fan_load`, CPU limitada `cpu_throttle` y posible minería `crypto_mining`) y severidad, pico más grave con hora y procesos involucrados, y lista reciente (`limit` 1-100, por defecto 20). |
| ¿Se congeló o se apagó a la fuerza? | `mcp__blackbox__get_latest_postmortem` | Último incidente: tipo, picos, procesos top al último latido, `powerSource` (fuente al latido y último cambio AC/batería con `beforeLastHeartbeatMs`), línea de tiempo resumida de los 60 s previos (con `acOnline` por segundo) y errores críticos del Visor de Eventos. |
| ¿Qué proceso es el peor? | `mcp__blackbox__get_top_offenders` | Procesos que más aparecieron como top durante anomalías en las últimas N horas (`hours` 1-720, por defecto 24), con conteo, tipos, críticas, peor score y última aparición. |
| Detalle de una anomalía | `mcp__blackbox__get_anomaly_detail` | Por `anomalyId`: tipo, severidad, inicio/pico/fin (hora local), valor vs umbral, score, mensaje, proceso top, snapshot de contexto del segundo pico, si fue suprimida (`suppression`) y la regla aprendida vigente (`learnedRule`) si existe. |
| ¿Es sospechoso ese proceso? | `mcp__blackbox__inspect_process` | Evidencia forense de solo lectura por `pid` o `name`: ruta, línea de comando, inicio, padre y cadena de padres, SHA-256, firma Authenticode y firmante, versión, conexiones TCP/UDP, prevalencia en BlackBox y banderas heurísticas (incluidas las de minería: `miner_binary`, `stratum_url`, `pool_host`, `miner_flags`). Si no está corriendo, devuelve actividad histórica. |
| ¿Hay algo minando criptomonedas? | `mcp__blackbox__get_today_anomalies` + `mcp__blackbox__get_anomaly_detail` + `mcp__blackbox__inspect_process` | Buscá `byKind.crypto_mining` y anomalías `kind: "crypto_mining"` (advertencia con CPU del proceso vs `thresholds.cryptoMiningCpuPct` y duración `cryptoMiningSeconds`). El contexto trae `mining.indicators`/`mining.evidence`; `inspect_process` confirma ruta, cmdline (Stratum/pool/`--algo`/`--donate-level`), red, firma y banderas. Es heurístico: un minero de GPU con CPU baja puede no dispararlo. |
| ¿Es un pico aislado o reincidente? | `mcp__blackbox__get_process_activity` | Últimas N horas (`hours` 1-720): veces como proceso top, primera/última vez, picos de CPU/RAM/lectura/escritura y anomalías atribuidas (total, críticas, por tipo e ids recientes). |
| ¿Cómo viene la batería, se calienta o se limita la CPU? | `mcp__blackbox__get_battery_thermal_report` | Salud/capacidad y degradación de batería, temperaturas y potencias de CPU, GPU y clock, episodios de CPU limitada (`cpu_throttle`: MHz mínimos con carga) y de carga sostenida (`fan_load`), más tendencia horaria (temp/potencia/degradación, hasta 72 puntos). `hours` 1-720, por defecto 24. |
| Registrar aprendizaje de una alerta | `mcp__blackbox__record_alert_feedback` | Única herramienta de escritura: guarda el veredicto (`benign`/`expected`/`suspicious`/`malicious`) para `anomalyId` en la tabla local de reglas aprendidas. Con `signatureValid: true` y 2 corroboraciones de Hermes (o 3 si la firma no es válida o no se pudo verificar), o con `userConfirmed: true`, una regla benigna suprime las próximas alertas iguales. |
| ¿Por qué está alto el ventilador? | `mcp__blackbox__get_today_anomalies` + `mcp__blackbox__get_current_health` + `mcp__blackbox__get_process_activity` | Episodios `fan_load` (carga sostenida de CPU con `topProcess` dominante; `value` = CPU promedio %, `threshold`/ventana en `thresholds.fanLoad*`); `sensors.fanRpm` solo si hay proveedor (LHM WMI). En laptops sin sensor de RPM, `fan_load` es el proxy: no inventes rpm. |

## Procedure

1. **Estado actual primero.** Llama `mcp__blackbox__get_current_health`. Revisa `stale` y `ageSeconds`: si `stale` es `true` (más de 5 s sin muestras nuevas), aclara que BlackBox no está corriendo o está bloqueado y que los datos son los últimos disponibles; no los presentes como el estado actual.
2. **Anomalías de hoy.** Llama `mcp__blackbox__get_today_anomalies` (con `limit` 10-20 si quieres detalle). Mira `total`, `byKind`, `bySeverity`, `mostSevere` (hora `time`, `value`/`threshold`, `unit`, `message`, `topProcess`) e `involvedProcesses`.
3. **Reincidentes.** Si hay anomalías, llama `mcp__blackbox__get_top_offenders` (24 h por defecto; amplía `hours` a 72-168 si el usuario habla de "esta semana").
4. **Ventilador / carga sostenida.** Si el usuario dice que el ventilador está alto o la laptop calienta, llama `mcp__blackbox__get_today_anomalies` y mira `byKind.fan_load` y las anomalías `kind: "fan_load"` (mensaje con el proceso top y `value` = CPU promedio en la ventana). Suma `mcp__blackbox__get_current_health` (`sensors.fanRpm` si existe; `thresholds.fanLoadCpuPct`/`fanLoadWindowSeconds`) y `mcp__blackbox__get_process_activity` del proceso dominante. Si `sensors.fanRpm` es null, aclara que esta laptop no expone RPM por WMI y que BlackBox usa la carga sostenida de CPU como proxy; no inventes revoluciones.
5. **Sensores extra y tendencias.** Si el usuario pregunta por temperatura, potencia, batería o SSD, o quiere ver cómo viene la laptop en días, llama `mcp__blackbox__get_sensor_history` (`hours` 1-720; `hourly: true` para tendencias; `keys` para acotar) y mira `sensors[].latest/min/avg/max` y los buckets `hourly`. `get_current_health.sensors.extra` trae la última lectura. Si no hay sensores, mira `get_current_health.sensorsProvider` (`helper`, `wmi`, `http`, `acpi` o `none`) y aclara que se necesita el helper integrado (Ajustes → Sensores integrados, loopback `127.0.0.1:47823`) o LibreHardwareMonitor activo como administrador (WMI `ROOT\LibreHardwareMonitor` en 0.9.4 o servidor web `http://127.0.0.1:8085/data.json` en 0.9.5+); el crudo se guarda `max(retención de telemetría, 48 h)` y los resúmenes horarios 365 días.
6. **Batería y térmica.** Si el usuario pregunta por la salud de la batería, si la laptop se calienta o si la CPU se limita, llama `mcp__blackbox__get_battery_thermal_report` (`hours` 1-720) y mira `battery` (healthPct/degradationPct/capacidades), `thermal` (cpuPackageTempC/PowerW, cpuTempSamplesC, hotSamples), `throttle.episodes` (kind `cpu_throttle`, registro sin alerta webhook) y `trend` (resúmenes horarios; aparecen al cerrar cada hora). Aclara que el ventilador no tiene RPM en esta Dell y que estos datos requieren el helper integrado con PawnIO o LibreHardwareMonitor activo como administrador.
7. **Posible minería (cryptojacking).** Si el usuario sospecha minería o hay `byKind.crypto_mining` / anomalías `kind: "crypto_mining"`, llama `mcp__blackbox__get_anomaly_detail` e `mcp__blackbox__inspect_process` sobre el proceso top. Mira `context.mining` (`indicators`/`evidence`), `indicators` (`miner_binary`, `stratum_url`, `pool_host`, `miner_flags`), `cmdLine` (Stratum/pool, `--algo`, `--donate-level`), `network.tcp`/`udp`, ruta, firma y `prevalence`. Es una señal heurística, no un veredicto de malware: un proceso legítimo del usuario podría ser un minero instalado a propósito o empaquetar argumentos parecidos. Si no hay `crypto_mining`, aclara que la detección exige señal de minero + CPU sostenida por encima de `thresholds.cryptoMiningCpuPct` durante `cryptoMiningSeconds`, y que un minero de GPU con CPU baja o un binario renombrado con pool fijo puede no coincidir; en ese caso revisa igual `cpu_sustained`, `thermal` y `fan_load`. Nunca mates procesos ni borres archivos desde una alerta.
8. **Post-mortem.** Si el usuario menciona un cuelgue, congelamiento, apagado forzado o reinicio inesperado, llama `mcp__blackbox__get_latest_postmortem` y distingue `incident.kind`:
   - `sudden_shutdown`: Windows se reinició (congelamiento o corte real). Revisa `timeline` (segundos negativos respecto del último latido; `acOnline` indica AC/batería por segundo), `peaks.diskLatencyMs`, `peaks.cpuPct`, `topProcessAtHeartbeat` y `eventLogErrors` (por ejemplo Kernel-Power 41 o stornvme).
   - `powerSource.lastChange`: si `beforeLastHeartbeatMs` es chico (≤ 5000 ms, sobre todo ≤ 1000 ms) y el cambio es `battery`↔`ac`, márcalo como evidencia fuerte de un cuelgue al enchufar o desenchufar el cargador; cruza `powerSource.atHeartbeat` con el voltaje de batería en `get_current_health.sensors.extra.battery_voltage_v` si existe. No afirmes la causa raíz (batería, cargador o jack) sin evidencia adicional.
   - `app_terminated`: Windows siguió encendido; murió la app, no el sistema (sirve para descartar un freeze real).
   - `unknown`: no se pudo comparar el boot de Windows.
   Si `hasIncident` es `false`, dilo claramente y no inventes un incidente.
9. **Correlaciona antes de concluir.** Compara los valores con `thresholds` (vienen en `get_current_health`) o con las reglas: SSD > 100 ms con transferencia < 25 MB/s; CPU > 90 % durante más de 10 s; RAM > 90 %; térmica > 90 °C; ventilador (`fan_load`) > CPU promedio configurada (`fanLoadCpuPct`) en `fanLoadWindowSeconds`; CPU limitada (`cpu_throttle`) con carga ≥ `cpuThrottleLoadPct` y clock ≤ `cpuThrottleMaxMhz` por `cpuThrottleSeconds`; posible minería (`crypto_mining`) con una señal de minero y CPU del proceso ≥ `cryptoMiningCpuPct` durante `cryptoMiningSeconds`. Un pico aislado no es un diagnóstico: cruzá la hora de la anomalía o del incidente con el proceso top y con los eventos del sistema.
10. **Redacta un diagnóstico conciso** con el formato de abajo. No inventes datos ausentes (`sensorsUnavailable`, `eventLogErrors: []`, `stale`).

## Alertas automáticas (webhook)

Cuando Hermes recibe un evento de BlackBox, el prompt ya trae el JSON como `{__raw__}`. Sigue este flujo antes de escribir la respuesta:

1. **Mira `event_type`.** Si es `blackbox.test`, confirma en 2-3 líneas de forma cercana y con emojis que la conexión de alertas BlackBox -> Hermes -> Telegram funciona; no investigues procesos ni registres feedback. Si es `blackbox.anomaly`, sigue con el id de `anomaly.id`; si es `blackbox.incident`, con `incident.id`. Si es `blackbox.fleet_anomaly`, es una anomalía de **otra máquina** reportada al Fleet Hub: NO llames a ninguna herramienta `mcp__blackbox__*` (son de esta laptop), no registres feedback ni análisis; analiza solo el JSON del evento con `anomaly.hostname`, `anomaly.group`, `anomaly.kind`, `anomaly.severity`, `anomaly.message`, `anomaly.value`, `anomaly.origin`, `anomaly.machine` (CPU/RAM/disco/temperatura/topProcess/status/storage_hotspots) y `anomaly.scaling` (recomendación del hub), y responde adaptando el formato al equipo remoto. Si faltan datos, no los inventes.
2. **Anomalía.** Llama `mcp__blackbox__get_anomaly_detail` con `anomalyId` (mira también `learnedRule`/`suppression` si vienen). Después inspecciona el proceso top del payload/contexto con `mcp__blackbox__inspect_process` (`pid` o nombre exacto) y `mcp__blackbox__get_process_activity` (24 h). Si hace falta contexto, suma `mcp__blackbox__get_current_health` y `mcp__blackbox__get_today_anomalies`.
3. **Incidente.** Llama `mcp__blackbox__get_latest_postmortem` y `mcp__blackbox__get_current_health`; revisa el proceso top del último latido y los errores críticos correlacionados del Event Log. Los incidentes no tienen anomalía puntual: no llames a `record_alert_feedback`.
4. **Aprendizaje (solo anomalías).** Después de tu veredicto, llama `mcp__blackbox__record_alert_feedback` con:
   - `anomalyId`: el id investigado.
   - `verdict`: `benign` o `expected` si es normal/esperado (por ejemplo, un pico recurrente de un proceso firmado y conocido); `suspicious` o `malicious` si es raro o hay indicios serios.
   - `reason`: motivo breve con evidencia observada.
   - `confidence`: 0 a 1.
   - `signatureValid`: `true` solo si `inspect_process` confirmó firma Authenticode válida; `false` si no tiene firma válida; omítelo si no se pudo verificar.
   - `exePath` y `sha256` si los observaste.
   - No uses `userConfirmed` en el flujo automático.
   La regla benigna de Hermes requiere 2 corroboraciones de anomalías distintas con firma válida, o 3 si la firma no es válida o no se pudo verificar, para empezar a suprimir; el usuario puede confirmarla antes (ver abajo). Un veredicto sospechoso/malicioso anula una regla benigna previa y nunca suprime.
5. **Respuesta del usuario a una alerta entregada.** La ruta tiene `mirror_to_session: true`, así que el mensaje que enviaste queda en la sesión de Telegram. Si el usuario responde "es normal", "ignoralo" o "eso fue raro", llama `mcp__blackbox__record_alert_feedback` con el `anomalyId` de esa alerta, el `verdict` correspondiente (`benign`/`expected` o `suspicious`) y `userConfirmed: true`, citando su respuesta en `reason`. Solo cuando el usuario lo haya dicho explícitamente.
6. **Interpretá la evidencia con prudencia.** Las banderas de `inspect_process` (`unsigned_file`, `user_writable_path`, `system_name_outside_system_dir`, `signature_not_valid`) son señales heurísticas, no un veredicto de malware. Un proceso legítimo sin firma en AppData puede ser normal; Para `crypto_mining`, `miner_binary`, `stratum_url`, `pool_host` y `miner_flags` son señales fuertes de una herramienta de minería, pero igual confirma con `cmdLine`, ruta, firma, red y contexto (pudo instalarlo el propio usuario). Un binario de sistema en una ruta de usuario sí es fuerte. Usa el historial (`prevalence`, `get_process_activity`) para distinguir un pico nuevo de un reincidente, y `notes` cuando la ruta o la firma no se pudieron leer.
7. **Responde para Telegram con estilo humano y digerible** (español latinoamericano neutro, tuteo):
   - Cercano y simple, como si le contaras a un amigo; poco tecnicismo y sin volcar hashes, rutas largas ni números que no aportan. Lo importante (valor, veredicto, acción) va en **negrita**; usa 3-6 emojis con criterio.
   - Máximo ~8-10 líneas (~700 caracteres): se tiene que leer de un vistazo en el celular. Sin tablas ni bloques de código largos.
   - Estructura fija y compacta:
     - `{emoji} **{titular corto y humano}**` (✅ normal/esperado, ⚠️ a revisar, 🚨 posible amenaza, 💥 incidente)
     - `📍 {hora local} · {tipo}`
     - `🔎 **Qué pasó:**` 1-2 frases con el número clave en **negrita** y si ya pasó.
     - `🧩 **Qué encontré:**` 1-3 viñetas cortas (proceso y si es confiable o no; red/prevalencia solo si importa).
     - `⚖️ **Veredicto:**` `✅ Normal` / `⚠️ Sospechoso` / `🚨 Posible amenaza` — confianza y motivo en una frase.
     - `👉 **Qué hacer:**` 1-3 acciones concretas; si es normal: "Nada por ahora 🙂".
   - Si es normal/esperado, tranquiliza y explica en una frase por qué; si es sospechoso, di qué te hizo ruido sin alarmar de más. No afirmes "malicioso" sin sustento.
   - Para `blackbox.incident` adapta el titular y el veredicto a qué pasó con la app/laptop (💥/🛟) y usa "Qué encontré" para el proceso top y errores clave.
   - Para `blackbox.fleet_anomaly` adapta el titular y el veredicto a la máquina remota (por ejemplo "Disco casi lleno en GABO-IDEAPAD1") y usa "Qué pasó" / "Qué encontré" para `anomaly.message`, las métricas clave de `anomaly.machine` y `anomaly.scaling`.
8. **Límites.** Desde una alerta no ejecutes acciones sobre el sistema, no mates procesos ni escribas archivos; si el usuario decide actuar, lo hace él (o lo autoriza explícitamente en el chat). La única escritura permitida es `record_alert_feedback` sobre la tabla local de aprendizaje, y en `blackbox.fleet_anomaly` no hay ninguna escritura permitida: solo analizás el payload y respondés.

## Aprendizaje de falsas alarmas

- **Qué hace.** BlackBox guarda una regla por `tipo + proceso normalizado` con veredicto, origen (`hermes` o `user`), confianza, firma, máximo benigno y vencimiento (30 días para Hermes, 90 días para el usuario). Puedes revisarlas, pausarlas o borrarlas en BlackBox > Ajustes > Aprendizaje y reglas aprendidas.
- **Supresión.** Una regla benigna activa suprime las anomalías `warning` repetidas del mismo tipo y proceso: BlackBox las registra en el feed con la marca "suprimida" y no envía webhook ni Telegram. Las **críticas** siempre alertan, y las que **empeoran más de 2×** el máximo benigno aprendido (valor o score) vuelven a alertar sin cooldown.
- **Cuándo marcar benigno.** Solo con evidencia: proceso conocido (firmado con Authenticode válido, o sin firma pero con ruta/origen esperado e historial reincidente de impacto bajo, sin banderas graves). Ante duda, `suspicious` o no registres veredicto. Un proceso sin firma nunca se auto-suprime con 2 corroboraciones: necesita 3 de anomalías distintas (o que lo confirmes tú).

### Formato de respuesta recomendado

Para Telegram, escribe como le contarías a un amigo: cercano, claro y directo (tuteo, sin voseo). Usa Markdown de Telegram (**negrita** para lo importante) y 3-6 emojis con criterio; apunta a 8-10 líneas como máximo.

- **Titular con emoji**: una frase humana que resuma todo (✅ normal/esperado, ⚠️ a revisar, 🚨 posible amenaza, 💥 incidente).
- **Qué pasó**: 1-2 frases con el número clave en **negrita** y si el problema ya pasó.
- **Qué encontré**: 1-3 viñetas cortas (proceso y si es confiable o no; red/prevalencia solo si importa).
- **Veredicto**: normal / sospechoso / posible amenaza, con la confianza y el motivo en una frase.
- **Qué hacer**: hasta 3 acciones concretas (por ejemplo, revisar `SearchIndexer.exe`, liberar RAM, revisar el Visor de Eventos); si es normal: "Nada por ahora 🙂".

## Pitfalls

- **No confundir `stale` con salud normal**: si `stale: true`, el colector no está grabando; infórmalo antes que cualquier métrica.
- **`app_terminated` no es un congelamiento del sistema**: el `headline` ya lo aclara; explicitá que Windows siguió encendido.
- **Sensores ausentes**: `sensorsUnavailable: true` significa que no hay proveedor activo (`sensorsProvider: "none"`, por ejemplo falta LibreHardwareMonitor); no inventes temperaturas ni RPM. En esta Dell Inspiron el WMI tampoco expone RPM/temperatura: los episodios `fan_load` (promedio de CPU en la ventana con proceso dominante) son el proxy del ventilador; los `fan_load` se registran en el feed pero no generan webhook. Con LHM activo como administrador (WMI en 0.9.4 o servidor web local en 0.9.5+) sí hay temperaturas de CPU en `sensors` y sensores extra en `get_sensor_history`; `fanRpm` sigue `null`.
- **`get_sensor_history` vacío**: el histórico de sensores extra requiere LibreHardwareMonitor como administrador (WMI en 0.9.4 o servidor web `127.0.0.1:8085` en 0.9.5+); el crudo (`sensor_samples`) se retiene `max(retención de telemetría, 48 h)` y los resúmenes horarios (`sensor_hourly`) 365 días. No confundas "sin muestras en la ventana" con un fallo de la herramienta.
- **`cpu_throttle` es registro, no alerta**: los episodios de CPU limitada y los de `fan_load` se registran en el feed con su proceso dominante pero no disparan webhook a Hermes. `get_battery_thermal_report` los resume; `trend` puede venir vacío hasta que se cierre la primera hora completa.
- **`crypto_mining` es heurístico y sí alerta**: a diferencia de `fan_load`/`cpu_throttle`, una advertencia `crypto_mining` se envía a Hermes. Exige una señal de minero (`miner_binary`/`stratum_url`/`pool_host`/`miner_flags`) y CPU del proceso ≥ `cryptoMiningCpuPct` durante `cryptoMiningSeconds` (por defecto 1 % y 3 s). No confirma por sí solo un ataque: puede ser un minero que el usuario instaló a propósito; tampoco detecta un minero de GPU con CPU despreciable o un binario renombrado sin argumentos reconocibles. No sugieras matar procesos ni borrar archivos desde una alerta.
- **Event Log vacío**: `eventLogErrors: []` con `eventLogNote` significa que no hubo eventos críticos correlacionados en la ventana; no es un fallo de la herramienta.
- **Ventanas resumidas**: la línea de tiempo del post-mortem muestrea cada ~5 s más los extremos (pico de latencia y de CPU); no todos los segundos están listados.
- **WSL2**: `127.0.0.1` dentro de WSL2 no es el loopback de Windows salvo con networking espejado; no sugieras abrir el puerto en `0.0.0.0`.
- **Solo lectura salvo el aprendizaje**: las nueve herramientas de lectura no escriben en la base ni en el sistema; `record_alert_feedback` solo escribe la tabla local `learned_alert_rules`. No intentes "arreglar" nada con ellas.
- **No marques benigno sin evidencia**: un proceso sin firma, en ruta de usuario o con banderas heurísticas no debería recibir `benign`/`expected` de entrada; ante duda usa `suspicious` o no registres feedback. Si la evidencia y el historial muestran que es benigno (por ejemplo el Python embebido del propio Hermes), puedes marcarlo: sin firma válida hará falta una corroboración más (3) o la confirmación del usuario.
- **`userConfirmed` no se inventa**: solo `true` cuando el usuario dijo explícitamente que la anomalía es normal/esperada o rara/sospechosa; una regla confirmada por el usuario suprime de inmediato.
- **Incidentes sin feedback**: `record_alert_feedback` requiere `anomalyId`; los incidentes post-mortem no tienen anomalía puntual y nunca se suprimen.
- **Banderas heurísticas ≠ malware**: `unsigned_file`, `user_writable_path` o `system_name_outside_system_dir` son indicios; combinalos con firma, ruta, padre, red y prevalencia antes de un veredicto.
- **`inspect_process` sin ruta**: si `file` es `null` o `notes` dice que no se pudo leer la ruta/firma (proceso protegido o ya terminado), infórmalo como limitación y no inventes la firma ni el hash.

## Verification

- Antes de responder, confirma que cada número citado salió de una herramienta y que `stale` fue chequeado.
- Si el usuario dice que BlackBox no está corriendo, pídele que lo abra (o que lo inicie con Windows) y vuelve a consultar `mcp__blackbox__get_current_health` para confirmar que `stale` pasa a `false`.
- En una alerta, verifica que citaste solo datos observados de `get_anomaly_detail`/`inspect_process`/`get_process_activity`/`get_latest_postmortem` y que el veredicto tiene el nivel de confianza explícito.
- Si registraste feedback, confirma que `mcp__blackbox__record_alert_feedback` respondió `"ok":true` y que el veredicto coincide con el mensaje enviado (no reportes al usuario un veredicto distinto del aprendido).
