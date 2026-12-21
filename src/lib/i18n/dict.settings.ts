/**
 * Spanish → English entries for the Settings view (thresholds, integrations,
 * learning, system, language selector and its toasts).
 * Keys are the exact Spanish UI copy.
 */
export const settingsEn: Record<string, string> = {
  // Header, tabs and interface language
  "Idioma de la interfaz": "Interface language",
  "Se aplica al instante y se recuerda en este equipo. Los diagnósticos grabados y los mensajes de Hermes no se traducen.":
    "Applies instantly and is remembered on this device. Recorded diagnostics and Hermes messages are not translated.",
  Español: "Español",
  English: "English",
  Umbrales: "Thresholds",
  "MCP y Hermes": "MCP & Hermes",
  Aprendizaje: "Learning",
  "Sistema y datos": "System & data",
  "Secciones de ajustes": "Settings sections",

  // Toasts and save bar
  "No se pudo consultar el inicio con Windows: {error}":
    "Could not check Windows startup: {error}",
  "Ajustes guardados": "Settings saved",
  "No se pudieron guardar los ajustes: {error}": "Could not save settings: {error}",
  "Inicio con Windows activado": "Windows startup enabled",
  "Inicio con Windows desactivado": "Windows startup disabled",
  "No se pudo cambiar el inicio con Windows: {error}":
    "Could not change Windows startup: {error}",
  "Alerta de prueba aceptada por Hermes (HTTP {status})":
    "Test alert accepted by Hermes (HTTP {status})",
  "La alerta de prueba falló: {error}": "Test alert failed: {error}",
  "error desconocido": "unknown error",
  "No se pudo probar la alerta: {error}": "Could not test the alert: {error}",
  "Regla reactivada: {kind} · {process}": "Rule reactivated: {kind} · {process}",
  "Regla pausada: {kind} · {process}": "Rule paused: {kind} · {process}",
  "No se pudo cambiar la regla: {error}": "Could not change the rule: {error}",
  "Regla eliminada: {kind} · {process}": "Rule removed: {kind} · {process}",
  "No se pudo eliminar la regla: {error}": "Could not delete the rule: {error}",
  "Tienes cambios sin guardar": "You have unsaved changes",
  Descartar: "Discard",
  "Guardar cambios": "Save changes",

  // Thresholds tab
  "Anomalías principales": "Main anomalies",
  "Reglas evaluadas cada segundo (1 Hz).": "Rules evaluated every second (1 Hz).",
  SSD: "SSD",
  CPU: "CPU",
  RAM: "RAM",
  "Latencia aviso": "Warning latency",
  "Dispara con latencia alta y transferencia por debajo del techo.":
    "Triggers on high latency and throughput below the ceiling.",
  "Latencia crítica": "Critical latency",
  "Techo transferencia": "Throughput ceiling",
  "Solo dispara si lectura + escritura está debajo de este valor.":
    "Only triggers when read + write is below this value.",
  "Duración mínima": "Minimum duration",
  "Segundos consecutivos por encima del umbral.": "Consecutive seconds above the threshold.",
  "CPU crítica": "Critical CPU",
  Presión: "Pressure",
  Crítica: "Critical",
  Límite: "Limit",
  "Aplica cuando hay sensor térmico activo.": "Applies when a thermal sensor is active.",
  "Ventilador y throttling": "Fan & throttling",
  "Episodios informativos de carga sostenida y caída de frecuencia bajo carga.":
    "Informational episodes of sustained load and frequency drop under load.",
  "Ventilador (proxy por carga)": "Fan (load proxy)",
  "CPU promedio": "Average CPU",
  Ventana: "Window",
  "CPU limitada (throttling)": "CPU throttled (throttling)",
  "Carga mín.": "Min. load",
  "Clock máx.": "Max clock",
  Duración: "Duration",
  "Detección de minería": "Mining detection",
  "Busca procesos con señales de minero (binario conocido o línea de comandos con Stratum/pool) y consumo sostenido de CPU; alerta a Hermes para investigar.":
    "Looks for processes with miner signals (known binary or Stratum/pool command line) and sustained CPU use; alerts Hermes to investigate.",
  "CPU mínima": "Minimum CPU",
  "Consumo mínimo del proceso para considerarlo activo.":
    "Minimum process CPU usage to consider it active.",
  "Segundos consecutivos por encima del mínimo antes de registrar el episodio.":
    "Consecutive seconds above the minimum before recording the episode.",

  // Integrations tab: MCP server
  "Servidor MCP local": "Local MCP server",
  "Conecta cualquier agente IA (Hermes, Claude, Codex, Gemini, Cursor o Grok) por loopback.":
    "Connect any AI agent (Hermes, Claude, Codex, Gemini, Cursor or Grok) over loopback.",
  "Activar servidor MCP": "Enable MCP server",
  "Expone telemetría, sensores, forense de procesos y reportes a Hermes.":
    "Exposes telemetry, sensors, process forensics and reports to Hermes.",
  "Puerto loopback": "Loopback port",
  "Consultando estado...": "Checking status...",
  "Activo en": "Active on",
  "No iniciado{error}. Guarda para reintentar en 127.0.0.1:{port}.":
    "Not started{error}. Save to retry on 127.0.0.1:{port}.",
  "Desactivado (127.0.0.1:{port}/mcp).": "Disabled (127.0.0.1:{port}/mcp).",
  Hermes: "Hermes",
  Claude: "Claude",
  Codex: "Codex",
  Gemini: "Gemini",
  Cursor: "Cursor",
  Grok: "Grok",
  HTTP: "HTTP",
  "Pegar en ~/.hermes/config.yaml bajo mcp_servers:":
    "Paste into ~/.hermes/config.yaml under mcp_servers:",
  "Claude Code CLI (o claude_desktop_config.json):":
    "Claude Code CLI (or claude_desktop_config.json):",
  "Pegar en ~/.codex/config.toml:": "Paste into ~/.codex/config.toml:",
  "Pegar en ~/.gemini/settings.json:": "Paste into ~/.gemini/settings.json:",
  "Pegar en ~/.cursor/mcp.json:": "Paste into ~/.cursor/mcp.json:",
  "Cliente MCP compatible (Grok / OpenAI / custom):":
    "Compatible MCP client (Grok / OpenAI / custom):",
  "Endpoint Streamable HTTP (solo loopback):": "Streamable HTTP endpoint (loopback only):",
  Copiado: "Copied",
  Copiar: "Copy",

  // Integrations tab: Hermes alerts
  "Alertas Hermes (Telegram)": "Hermes alerts (Telegram)",
  "Envía webhooks firmados en anomalías nuevas o incidentes post-mortem.":
    "Sends signed webhooks on new anomalies or post-mortem incidents.",
  "Activar alertas vía Hermes": "Enable alerts via Hermes",
  "Respeta severidad mínima, cooldown y tope horario.":
    "Respects minimum severity, cooldown and hourly cap.",
  "URL del webhook (loopback)": "Webhook URL (loopback)",
  "Secreto HMAC compartido": "Shared HMAC secret",
  "Mínimo 16 caracteres (WEBHOOK_SECRET)": "At least 16 characters (WEBHOOK_SECRET)",
  "Severidad mínima": "Minimum severity",
  "Severidad mínima de alertas": "Minimum alert severity",
  Cooldown: "Cooldown",
  "Tiempo mínimo entre alertas del mismo tipo y proceso.":
    "Minimum time between alerts for the same kind and process.",
  "Tope por hora": "Hourly cap",
  "Alertas desactivadas": "Alerts disabled",
  Activo: "Active",
  pendientes: "pending",
  fallidas: "failed",
  " · última {time}": " · last {time}",
  " · error: {error}": " · error: {error}",
  "Probar alerta": "Test alert",

  // Learning tab
  "Reglas aprendidas": "Learned rules",
  "Veredictos que silencian falsas alarmas repetidas. Las alertas críticas siempre avisan.":
    "Verdicts that silence repeated false alarms. Critical alerts always notify.",
  "Todavía no hay reglas aprendidas. Puedes marcar anomalías como normales o sospechosas desde la vista Anomalías.":
    "No learned rules yet. You can mark anomalies as normal or suspicious from the Anomalies view.",
  Activa: "Active",
  Tipo: "Type",
  Proceso: "Process",
  Veredicto: "Verdict",
  Origen: "Source",
  "Conf.": "Conf.",
  Suprimidas: "Suppressed",
  "Máx. normal": "Max normal",
  Vence: "Expires",
  "Regla {id} activa": "Rule {id} enabled",
  Normal: "Normal",
  Esperada: "Expected",
  Sospechosa: "Suspicious",
  Maliciosa: "Malicious",
  Tú: "You",
  auto: "auto",
  "Eliminar regla": "Delete rule",
  "Eliminar regla de {process}": "Delete rule for {process}",
  "Suprimidas recientemente": "Recently suppressed",

  // System tab
  "Inicio con Windows": "Windows startup",
  "Cerrar la ventana mantiene la grabación activa en la bandeja.":
    "Closing the window keeps recording active in the tray.",
  "Iniciar con Windows": "Start with Windows",
  "Arrancar minimizada en la bandeja": "Start minimized to tray",
  "Retención y post-mortem": "Retention & post-mortem",
  "0 días conserva el historial indefinidamente.": "0 days keeps history indefinitely.",
  Telemetría: "Telemetry",
  días: "days",
  Incidentes: "Incidents",
  "Ventana PM": "PM window",
  "Segundos previos al último latido congelados en cada incidente.":
    "Seconds before the last heartbeat frozen into each incident.",
  "Event Log": "Event Log",
  "Ventana alrededor del último latido para correlacionar eventos.":
    "Window around the last heartbeat to correlate events.",
  Diagnóstico: "Diagnostics",
  Versión: "Version",
  "Sesión actual": "Current session",
  "iniciada {time}": "started {time}",
  "Base de datos SQLite (WAL)": "SQLite database (WAL)",

  // Embedded sensor helper
  "Sensores integrados": "Embedded sensors",
  "Helper propio de BlackBox (LibreHardwareMonitor 0.9.6 + PawnIO) para leer temperatura, potencia, batería y SSD sin instalar otro programa. Requiere un UAC una sola vez.":
    "BlackBox's own helper (LibreHardwareMonitor 0.9.6 + PawnIO) reads temperature, power, battery and SSD without installing another app. Requires one UAC prompt.",
  "Activo · helper v{version} · PawnIO {pawnio}": "Active · helper v{version} · PawnIO {pawnio}",
  "Helper activo pero PawnIO no está listo; se usa el fallback WMI/ACPI.":
    "Helper is running but PawnIO is not ready; WMI/ACPI fallback is used.",
  "Instalado pero no responde; probá reinstalar.": "Installed but not responding; try reinstalling.",
  "No instalado. Usá el instalador o el botón de abajo (requiere UAC).":
    "Not installed. Use the installer or the button below (requires UAC).",
  "Consultando estado…": "Checking status…",
  Actualizar: "Refresh",
  "Instalar sensores (UAC)": "Install sensors (UAC)",
  "Reinstalar sensores (UAC)": "Reinstall sensors (UAC)",
  "Los archivos del helper no están en esta compilación.":
    "Helper files are not present in this build.",
  "Sensores integrados instalados": "Embedded sensors installed",
  "Helper instalado; revisá el estado": "Helper installed; check its status",
  "No se pudo instalar el helper de sensores: {error}":
    "Could not install the sensor helper: {error}",
  // Interface personalization
  Interfaz: "Interface",
  "Elige qué tarjetas y bloques se muestran. Los cambios se aplican al guardar.":
    "Choose which cards and blocks are shown. Changes apply when you save.",
  "Tarjetas extra": "Extra cards",
  "Suma sensores como tarjetas propias en la grilla principal.":
    "Adds sensors as dedicated cards in the main grid.",
  "Restablecer Live Monitor": "Reset Live Monitor",
  "Widget HUD": "Widget HUD",
  "Elige qué métricas muestra el HUD y en qué orden. Las activas se ordenan primero.":
    "Choose which metrics the HUD shows and in what order. Enabled items come first.",
  "Subir {label}": "Move {label} up",
  Subir: "Move up",
  "Bajar {label}": "Move {label} down",
  Bajar: "Move down",
  "El HUD ajusta su ancho automáticamente según las métricas activas.":
    "The HUD adjusts its width automatically to its enabled metrics.",
  "Restablecer HUD": "Reset HUD",
  GPU: "GPU",
  "Descarga de red": "Network download",
  "Subida de red": "Network upload",
  "Latencia de red": "Network latency",
  "Duración sostenida": "Sustained duration",
  "Los picos más cortos que este tiempo se ignoran.":
    "Spikes shorter than this time are ignored.",
  "Un pico más corto que este tiempo no dispara alerta.":
    "A spike shorter than this time does not trigger an alert.",
};
