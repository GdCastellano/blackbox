---
name: blackbox-diagnostics
description: Telemetría de la laptop y diagnóstico de cuelgues.
version: 1.0.0
author: Anabella A
license: MIT
metadata:
  hermes:
    tags: [telemetry, diagnostics, windows, blackbox, mcp]
---

# BlackBox Diagnostics Skill

BlackBox es un grabador de vuelo (flight recorder) local para esta laptop Windows: muestrea CPU, RAM, disco (latencia, cola, MB/s), procesos y sensores cada segundo en SQLite, detecta micro-anomalías y congela los minutos previos cuando una sesión no se cierra limpiamente. Este skill indica cuándo y cómo consultar sus herramientas MCP de solo lectura (`mcp_blackbox_*`) para diagnosticar lentitud, congelamientos y procesos problemáticos, y cómo redactar una respuesta breve. No modifica nada: la telemetría es de solo lectura y vive solo en esta máquina (`127.0.0.1`).

## When to Use

Usá este skill cuando el usuario:

- Pregunte por qué la laptop está lenta, trabada o "se congela" (freezes, pantalla negra, apagado forzado).
- Pida un chequeo de salud ("¿cómo está la laptop?", "¿qué está consumiendo CPU/RAM/disco?").
- Mencione cuelgues recientes, reinicios inesperados o que tuvo que apagarla a la fuerza.
- Quiera saber qué proceso está causando problemas de rendimiento o de disco.
- Pida un diagnóstico post-mortem de un incidente.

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
- Hermes expone las herramientas con el prefijo `mcp_blackbox_`; todas son de solo lectura y anuncian `readOnlyHint: true`.

## Quick Reference

| Pregunta del usuario | Herramienta | Qué devuelve |
| --- | --- | --- |
| ¿Cómo está la laptop ahora? | `mcp_blackbox_get_current_health` | Último segundo: CPU %, frecuencia, RAM %, commit, latencia de disco (ms), cola, MB/s de lectura/escritura, sensores si existen, Top 3 procesos y umbrales activos. Incluye `ageSeconds` y `stale`. |
| ¿Qué anomalías hubo hoy? | `mcp_blackbox_get_today_anomalies` | Total del día (hora local), conteo por tipo (SSD, CPU, RAM, térmica) y severidad, pico más grave con hora y procesos involucrados, y lista reciente (`limit` 1-100, por defecto 20). |
| ¿Se congeló o se apagó a la fuerza? | `mcp_blackbox_get_latest_postmortem` | Último incidente: tipo, picos, procesos top al último latido, línea de tiempo resumida de los 60 s previos y errores críticos del Visor de Eventos. |
| ¿Qué proceso es el peor? | `mcp_blackbox_get_top_offenders` | Procesos que más aparecieron como top durante anomalías en las últimas N horas (`hours` 1-720, por defecto 24), con conteo, tipos, críticas, peor score y última aparición. |

## Procedure

1. **Estado actual primero.** Llamá `mcp_blackbox_get_current_health`. Revisá `stale` y `ageSeconds`: si `stale` es `true` (más de 5 s sin muestras nuevas), aclará que BlackBox no está corriendo o está bloqueado y que los datos son los últimos disponibles; no los presentes como el estado actual.
2. **Anomalías de hoy.** Llamá `mcp_blackbox_get_today_anomalies` (con `limit` 10-20 si querés detalle). Mirá `total`, `byKind`, `bySeverity`, `mostSevere` (hora `time`, `value`/`threshold`, `unit`, `message`, `topProcess`) e `involvedProcesses`.
3. **Reincidentes.** Si hay anomalías, llamá `mcp_blackbox_get_top_offenders` (24 h por defecto; ampliá `hours` a 72-168 si el usuario habla de "esta semana").
4. **Post-mortem.** Si el usuario menciona un cuelgue, congelamiento, apagado forzado o reinicio inesperado, llamá `mcp_blackbox_get_latest_postmortem` y distinguí `incident.kind`:
   - `sudden_shutdown`: Windows se reinició (congelamiento o corte real). Revisá `timeline` (segundos negativos respecto del último latido), `peaks.diskLatencyMs`, `peaks.cpuPct`, `topProcessAtHeartbeat` y `eventLogErrors` (por ejemplo Kernel-Power 41 o stornvme).
   - `app_terminated`: Windows siguió encendido; murió la app, no el sistema (sirve para descartar un freeze real).
   - `unknown`: no se pudo comparar el boot de Windows.
   Si `hasIncident` es `false`, decilo claramente y no inventes un incidente.
5. **Correlacioná antes de concluir.** Compará los valores con `thresholds` (vienen en `get_current_health`) o con las reglas: SSD > 100 ms con transferencia < 25 MB/s; CPU > 90 % durante más de 10 s; RAM > 90 %; térmica > 90 °C. Un pico aislado no es un diagnóstico: cruzá la hora de la anomalía o del incidente con el proceso top y con los eventos del sistema.
6. **Redactá un diagnóstico conciso** con el formato de abajo. No inventes datos ausentes (`sensorsUnavailable`, `eventLogErrors: []`, `stale`).

### Formato de respuesta recomendado

- **Estado**: una frase (por ejemplo, "Laptop estable; sin anomalías críticas hoy").
- **Evidencia**: 2-4 viñetas con números y horas locales (`time`, `value`, `threshold`, `topProcess`, `kind`).
- **Diagnóstico probable**: qué componente o proceso explica los síntomas, con el grado de certeza ("probable", "posible", "descartado").
- **Acciones**: hasta 3 pasos concretos (por ejemplo, revisar `SearchIndexer.exe`, liberar RAM, revisar el SSD o el Visor de Eventos).

## Pitfalls

- **No confundir `stale` con salud normal**: si `stale: true`, el colector no está grabando; informalo antes que cualquier métrica.
- **`app_terminated` no es un congelamiento del sistema**: el `headline` ya lo aclara; explicitá que Windows siguió encendido.
- **Sensores ausentes**: `sensorsUnavailable: true` significa que no hay proveedor WMI (por ejemplo, falta LibreHardwareMonitor); no inventes temperaturas ni RPM.
- **Event Log vacío**: `eventLogErrors: []` con `eventLogNote` significa que no hubo eventos críticos correlacionados en la ventana; no es un fallo de la herramienta.
- **Ventanas resumidas**: la línea de tiempo del post-mortem muestrea cada ~5 s más los extremos (pico de latencia y de CPU); no todos los segundos están listados.
- **WSL2**: `127.0.0.1` dentro de WSL2 no es el loopback de Windows salvo con networking espejado; no sugieras abrir el puerto en `0.0.0.0`.
- **Solo lectura**: ninguna herramienta escribe en la base ni en el sistema; no intentes "arreglar" nada con ellas.

## Verification

- Antes de responder, confirmá que cada número citado salió de una herramienta y que `stale` fue chequeado.
- Si el usuario dice que BlackBox no está corriendo, pedile que lo abra (o que lo inicie con Windows) y volvé a consultar `mcp_blackbox_get_current_health` para confirmar que `stale` pasa a `false`.
