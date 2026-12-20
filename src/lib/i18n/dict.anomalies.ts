/**
 * Spanish → English entries for the Anomalies view.
 * Keys are the exact Spanish UI copy.
 */
export const anomaliesEn: Record<string, string> = {
  // Verdicts
  Normal: "Normal",
  Esperada: "Expected",
  Sospechosa: "Suspicious",
  Maliciosa: "Malicious",
  Info: "Info",

  // Filters
  Todas: "All",
  SSD: "SSD",
  CPU: "CPU",
  RAM: "RAM",
  "RAM / Térmica": "RAM / Thermal",

  // Detail chips
  "Latencia disco": "Disk latency",
  "Cola de disco": "Disk queue",
  "Lectura / Escritura": "Read / write",
  "Disco activo": "Disk busy",
  "Temp CPU / SSD": "CPU / SSD temp",
  Pico: "Peak",

  // Hermes analysis
  "Opinión de Hermes": "Hermes opinion",
  "{pct}% conf.": "{pct}% confidence",
  "Causa probable": "Likely cause",
  "Recomendación": "Recommendation",
  "Re-analizar con Hermes": "Re-analyze with Hermes",
  "Analizar con Hermes": "Analyze with Hermes",
  "Enviada a Hermes. Su diagnóstico aparecerá acá apenas termine la investigación.":
    "Sent to Hermes. Its diagnosis will appear here once the investigation finishes.",
  "Hermes no aceptó la solicitud: {error}": "Hermes rejected the request: {error}",
  "No se pudo contactar a Hermes: {error}": "Could not reach Hermes: {error}",
  error: "error",

  // Suppression and feedback
  "Procesos involucrados": "Involved processes",
  "L/E": "R/W",
  "Suprimida por aprendizaje ({time}): {reason}":
    "Suppressed by learning ({time}): {reason}",
  Feedback: "Feedback",
  "Es normal": "It's normal",
  "Ver en línea de tiempo": "View on timeline",
  "en curso": "ongoing",
  suprimida: "suppressed",
  "umbral {value} {unit} ({score}×)": "threshold {value} {unit} ({score}×)",
  "Aprendido: {kind} en {process}. {next}": "Learned: {kind} on {process}. {next}",
  "Las próximas alertas iguales se suprimirán.":
    "Future identical alerts will be suppressed.",
  "Hace falta otra confirmación para suprimir automáticamente.":
    "Another confirmation is needed to suppress automatically.",
  "Marcada como sospechosa: {process}. Las próximas alertas iguales te seguirán avisando.":
    "Marked as suspicious: {process}. Future identical alerts will still alert you.",
  "No se pudo registrar el feedback: {error}": "Could not record feedback: {error}",

  // Header and rules
  "1 evento": "1 event",
  "{n} eventos": "{n} events",
  Umbrales: "Thresholds",
  Actualizar: "Refresh",
  "Actualizar feed de anomalías": "Refresh anomaly feed",
  "Filtrar por tipo de anomalía": "Filter by anomaly kind",
  "Filtrar por severidad": "Filter by severity",
  "> {pct}% por {secs} s": "> {pct}% for {secs} s",
  "CPU > {pct}% en {secs} s": "CPU > {pct}% for {secs} s",
  "≤ {mhz} MHz con carga ≥ {load}% por {secs} s":
    "≤ {mhz} MHz with load ≥ {load}% for {secs} s",

  // Loading, error and empty states
  "No se pudieron cargar las anomalías: {error}": "Could not load anomalies: {error}",
  "Cargando anomalías...": "Loading anomalies...",
  "Sin anomalías para estos filtros": "No anomalies for these filters",
  "Cuando se supere un umbral, el episodio aparecerá acá con su pico, duración y proceso principal.":
    "Once a threshold is crossed, the episode will appear here with its peak, duration and top process.",
};
