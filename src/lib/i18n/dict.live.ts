/**
 * Spanish → English entries for the Live Monitor view.
 * Keys are the exact Spanish UI copy.
 */
export const liveEn: Record<string, string> = {
  // Sensors bar
  CPU: "CPU",
  SSD: "SSD",
  Sensores: "Sensors",
  Ocultar: "Hide",
  "+{n} más": "+{n} more",

  // Process table
  "Sin procesos con actividad relevante en este segundo.":
    "No processes with relevant activity in this second.",
  Proceso: "Process",
  "CPU %": "CPU %",
  "RAM MB": "RAM MB",
  Lectura: "Read",
  Escritura: "Write",
  "Clic para abrir inspector forense": "Click to open forensic inspector",

  // Header and live/history indicator
  "Live Monitor": "Live Monitor",
  "Esperando la primera muestra...": "Waiting for the first sample...",
  Historial: "History",
  "En vivo": "Live",

  // Metric cards and tooltips
  "frecuencia --": "frequency --",
  "{freq} · {threads} hilos": "{freq} · {threads} threads",
  "{freq} · {threads} hilos lógicos · umbral {pct}% por {secs} s":
    "{freq} · {threads} logical threads · threshold {pct}% for {secs} s",
  "{used} GB usados de {total} GB{commit}": "{used} GB used of {total} GB{commit}",
  "Cola {queue} · L/E {read}/{write} ms": "Queue {queue} · R/W {read}/{write} ms",
  "Latencia promedio {latency} ms · cola {queue} · umbral {threshold} ms":
    "Average latency {latency} ms · queue {queue} · threshold {threshold} ms",
  "L {read} · E {write} MB/s": "R {read} · W {write} MB/s",
  "Lectura {read} MB/s · escritura {write} MB/s · disco activo {busy}%":
    "Read {read} MB/s · write {write} MB/s · disk busy {busy}%",
  "Memoria RAM": "RAM",
  "Latencia de disco": "Disk latency",
  "Actividad I/O": "I/O activity",
  Almacenamiento: "Storage",
  "{free}% libre en la SSD": "{free}% free on the SSD",
  "Porcentaje de almacenamiento usado en la SSD del sistema":
    "Percentage of storage used on the system SSD",
  "No disponible": "Unavailable",

  // Process section header
  "Top procesos": "Top processes",
  "clic para inspeccionar": "click to inspect",

  // Internet panel and speed test
  Internet: "Internet",
  "En tiempo real": "Real time",
  "Sin datos": "No data",
  Descarga: "Download",
  Subida: "Upload",
  Latencia: "Latency",
  Jitter: "Jitter",
  Pérdida: "Loss",
  "Tráfico entrante": "Incoming traffic",
  "Tráfico saliente": "Outgoing traffic",
  "Sondeo TCP cada segundo": "TCP probe every second",
  "Variación entre sondeos": "Variation between probes",
  "Últimos {n} sondeos": "Last {n} probes",
  "Test de velocidad": "Speed test",
  "Midiendo…": "Measuring…",
  "Midiendo velocidad contra Cloudflare…": "Measuring speed to Cloudflare…",
  "No se pudo completar el test de velocidad. Revisa tu conexión e inténtalo de nuevo.":
    "Could not complete the speed test. Check your connection and try again.",
  "Aún no hay un test de velocidad guardado. Usa el botón Test de velocidad para medir tu conexión.":
    "No speed test saved yet. Use the Speed test button to measure your connection.",
  "Último test: {time}": "Last test: {time}",
  "↓ {down} Mbps · ↑ {up} Mbps · Latencia {latency} ms":
    "↓ {down} Mbps · ↑ {up} Mbps · Latency {latency} ms",
  Personalizar: "Customize",
  "Personalizar Live Monitor": "Customize Live Monitor",
  "No hay bloques visibles en el Live Monitor.": "No blocks are visible in the Live Monitor.",
  "Personalizar en Ajustes": "Customize in Settings",
  // Main-line Live Monitor tour, status header and forensic report modal
  "1. Telemetría en vivo a 1 Hz": "1. Live 1 Hz telemetry",
  "BlackBox graba CPU, RAM, latencia SSD y sensores cada segundo en SQLite WAL para sobrevivir congelamientos.":
    "BlackBox records CPU, RAM, SSD latency and sensors every second in SQLite WAL to survive freezes.",
  "2. DVR y Top Procesos": "2. DVR and Top Processes",
  "Usa la barra superior para retroceder 15m, 1h, 6h o 24h y haz clic en cualquier proceso para inspeccionar su firma y ruta.":
    "Use the top bar to rewind 15m, 1h, 6h or 24h and click any process to inspect its signature and path.",
  "3. Informe Forense (PDF + SHA-256)": "3. Forensic Report (PDF + SHA-256)",
  "Pulsa Informe Forense para generar un reporte imprimible con gráficos, procesos culpables y sello de integridad.":
    "Press Forensic Report to generate a printable report with charts, offending processes and an integrity seal.",
  "Alerta crítica": "Critical alert",
  "Carga elevada": "High load",
  "Equipo sano": "Healthy machine",
  "Ver tour rápido de esta pantalla": "See a quick tour of this screen",
  Tour: "Tour",
  "Informe Forense": "Forensic Report",
  Cerrar: "Close",
  Saltar: "Skip",
  Finalizar: "Finish",
  Siguiente: "Next",
  "Vista previa: Informe Forense": "Preview: Forensic Report",
  "Imprimir / PDF": "Print / PDF",
};
