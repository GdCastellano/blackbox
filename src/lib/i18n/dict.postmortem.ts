/**
 * Spanish → English entries for Post-Mortem, DVR scrubber and process forensics.
 * Keys are the exact Spanish UI copy.
 */
export const postmortemEn: Record<string, string> = {
  // Post-Mortem view — list
  "Post-Mortem": "Post-Mortem",
  "Latido {time} · {detected}": "Heartbeat {time} · {detected}",
  "{count} muestras · caída {downtime}": "{count} samples · downtime {downtime}",
  "No se pudieron cargar los incidentes: {error}": "Could not load the incidents: {error}",
  "Cargando incidentes…": "Loading incidents…",
  "Sin incidentes post-mortem": "No post-mortem incidents",
  "Si el equipo se congela o se apaga de golpe, los últimos minutos de telemetría y los eventos críticos del sistema aparecerán congelados acá.":
    "If the machine freezes or powers off abruptly, the last minutes of telemetry and critical system events will appear frozen here.",

  // Post-Mortem view — header and actions
  "Exportar JSON": "Export JSON",
  Markdown: "Markdown",
  "Exportar paquete HTML autocontenido listo para compartir":
    "Export a self-contained HTML package ready to share",
  "Reporte HTML": "HTML report",
  "Reporte exportado: {path}": "Report exported: {path}",
  "No se pudo exportar el reporte: {error}": "Could not export the report: {error}",
  "No se pudo cargar el incidente: {error}": "Could not load the incident: {error}",
  "Cargando incidente...": "Loading incident...",
  "Incidente #{id} · sesión #{session} · detectado {date}":
    "Incident #{id} · session #{session} · detected {date}",

  // Incident summary stats
  "Último latido": "Last heartbeat",
  "Ventana congelada": "Frozen window",
  "{count} muestras": "{count} samples",
  Caída: "Downtime",
  "hasta detección": "until detection",
  "Latencia pico": "Peak latency",
  "cola {value}": "queue {value}",
  "sin datos de cola": "no queue data",
  "CPU pico": "Peak CPU",
  "RAM pico": "Peak RAM",
  "Temp pico": "Peak temp",
  "Top al latido": "Top at heartbeat",

  // Timeline scrubber
  "Línea de tiempo": "Timeline",
  "mover el cursor sobre las gráficas o usar el deslizador": "hover the charts or use the slider",
  "60 s": "60 s",
  "hasta 300 s": "up to 300 s",
  "El incidente no contiene muestras de telemetría en esta ventana.":
    "The incident has no telemetry samples in this window.",
  "Deslizador de la línea de tiempo": "Timeline slider",

  // Selected second
  "Segundo seleccionado": "Selected second",
  "último latido": "last heartbeat",
  "{seconds} s respecto del latido": "{seconds} s from heartbeat",
  "← → para moverte segundo a segundo": "← → to step second by second",
  "Sin muestras en la ventana.": "No samples in the window.",
  Commit: "Commit",
  "Latencia disco": "Disk latency",
  "Procesos activos en ese segundo": "Active processes in that second",
  "Sin procesos registrados en este segundo.": "No processes recorded for this second.",
  "L / E MB/s": "R / W MB/s",
  "PID {pid}": "PID {pid}",

  // Event viewer
  "Visor de Eventos": "Event Viewer",
  "eventos críticos correlacionados": "correlated critical events",
  "{count} evento": "{count} event",
  "{count} eventos": "{count} events",
  "Sin eventos críticos correlacionados en el canal System para esta ventana.":
    "No correlated critical events in the System channel for this window.",
  "ID {id}": "ID {id}",

  // Post-Mortem charts
  "CPU y RAM": "CPU and RAM",
  "RAM %": "RAM %",
  Disco: "Disk",
  "ms / cola": "ms / queue",
  "Latencia (ms)": "Latency (ms)",
  Cola: "Queue",
  "Actividad de disco": "Disk activity",
  "Latencia ms": "Latency ms",
  "Lectura MB/s": "Read MB/s",
  "Escritura MB/s": "Write MB/s",

  // DVR bar
  "15 m": "15 m",
  "1 h": "1 h",
  "6 h": "6 h",
  "24 h": "24 h",
  "Sin muestras en este rango": "No samples in this range",
  "← → segundo a segundo": "← → second by second",
  "Rebobinar línea de tiempo": "Scrub timeline",

  // Process inspector drawer — header
  "Sin firma verificable": "No verifiable signature",
  Firmado: "Signed",
  "Sin firmar": "Unsigned",
  "Inspector forense de {name}": "Forensic inspector for {name}",
  "Inspección por nombre": "Inspection by name",
  "Cerrar inspector forense": "Close forensic inspector",
  "Analizando binario, firma y red...": "Analyzing binary, signature and network...",
  "No se pudo inspeccionar el proceso: {error}": "Could not inspect the process: {error}",
  "El proceso ya no está activo en memoria.": "The process is no longer active in memory.",
  "Visto en {samples} muestras (24 h) · {anomalies} anomalías (7 d)":
    "Seen in {samples} samples (24 h) · {anomalies} anomalies (7 d)",
  "Señales heurísticas": "Heuristic signals",

  // Process inspector drawer — binary and signature
  "Binario y firma": "Binary and signature",
  "Ruta ejecutable": "Executable path",
  "No accesible (proceso protegido)": "Not accessible (protected process)",
  "Firmante Authenticode": "Authenticode signer",
  "SHA-256": "SHA-256",
  Copiado: "Copied",
  Copiar: "Copy",
  Tamaño: "Size",
  "Tiempo activo": "Uptime",
  "Línea de comandos": "Command line",

  // Process inspector drawer — parent chain, network, history
  "Cadena de procesos padre": "Parent process chain",
  "Conexiones de red": "Network connections",
  "{tcp} TCP · {udp} UDP": "{tcp} TCP · {udp} UDP",
  "Sin sockets abiertos ahora.": "No open sockets right now.",
  "Historial en BlackBox": "History in BlackBox",
  "24 h:": "24 h:",
  "7 d:": "7 d:",
  muestras: "samples",
  "anomalías": "anomalies",

  // Power source summary and charger-change marker
  "Energía al latido": "Power at heartbeat",
  "Último cambio de energía": "Last power change",
  "Cambio de energía {from} → {to} ({when})": "Power change {from} → {to} ({when})",
  "Cambio de energía reciente": "Recent power change",
  "en el último segundo": "in the last second",
  "{seconds} s antes del latido": "{seconds} s before the heartbeat",
};
