/**
 * Spanish → English entries for the Battery & thermal view.
 * Keys are the exact Spanish UI copy.
 */
export const healthEn: Record<string, string> = {
  // Ranges and header
  "24 h": "24 h",
  "3 días": "3 days",
  "7 días": "7 days",
  Actualizar: "Refresh",
  "Actualizar informe de batería y térmica": "Refresh battery & thermal report",

  // Summary cards
  "Salud batería": "Battery health",
  "Degradación {pct}%": "Degradation {pct}%",
  "Requiere LibreHardwareMonitor": "Requires LibreHardwareMonitor",
  "Temperatura CPU": "CPU temperature",
  "Máx {temp} °C · {count} muestras altas": "Max {temp} °C · {count} high samples",
  "Sin sensores térmicos": "No thermal sensors",
  "Potencia CPU": "CPU power",
  "Prom {avg} W · máx {max} W": "Avg {avg} W · max {max} W",
  "Sin datos de potencia": "No power data",
  episodio: "episode",
  episodios: "episodes",
  "{secs} s en {hours} h": "{secs} s in {hours} h",

  // Hourly trends
  "Tendencias horarias": "Hourly trends",
  "Temp CPU": "CPU temp",
  "Degradación batería": "Battery degradation",
  "Sin datos horarios todavía": "No hourly data yet",
  "{hours} h · mín {min} / máx {max} {unit}": "{hours} h · min {min} / max {max} {unit}",

  // Battery detail
  "Detalle de batería": "Battery details",
  "Carga actual": "Current charge",
  "Capacidad restante": "Remaining capacity",
  "Carga llena / diseño": "Full charge / design",
  "Rango de carga ({hours} h)": "Charge range ({hours} h)",
  "{min}% a {max}%": "{min}% to {max}%",
  "Medido: {time}": "Measured: {time}",

  // Thermal and CPU table
  "Térmica y CPU": "Thermal & CPU",
  "Métrica": "Metric",
  Actual: "Current",
  Prom: "Avg",
  "Máx": "Max",
  "Temp CPU package": "CPU package temp",
  "Temp CPU (1 Hz)": "CPU temp (1 Hz)",
  "Potencia package": "Package power",
  "Potencia platform": "Platform power",
  "Clock CPU": "CPU clock",
  "Carga GPU": "GPU load",
  "Potencia GPU": "GPU power",

  // Top offenders
  "Top culpables ({hours} h)": "Top offenders ({hours} h)",
  "{n} procesos": "{n} processes",
  "Sin procesos culpables de anomalías en esta ventana.":
    "No offending processes for anomalies in this window.",
  "1 evento": "1 event",
  "{n} eventos": "{n} events",
  "{n} crít.": "{n} critical",

  // Sleep drain
  "Drenaje en suspensión (Modern Standby)": "Sleep drain (Modern Standby)",
  "{rate}%/h prom": "{rate}%/h avg",
  "sin sesiones": "no sessions",
  "Sin sesiones de suspensión con descarga detectadas en esta ventana.":
    "No sleep sessions with drain detected in this window.",

  // Throttling and sustained load episodes
  "Episodios de CPU limitada": "CPU throttling episodes",
  "Sin episodios de throttling en esta ventana.": "No throttling episodes in this window.",
  "Carga sostenida (ventilador)": "Sustained load (fan)",
  "Sin episodios de carga sostenida en esta ventana.":
    "No sustained-load episodes in this window.",
  Sistema: "System",

  // Loading and error states
  "No se pudo cargar el informe: {error}": "Could not load the report: {error}",
  "Cargando informe...": "Loading report...",
};
