/**
 * Spanish → English entries for shared helpers, layout and common components.
 * Keys are the exact Spanish UI copy.
 */
export const sharedEn: Record<string, string> = {
  // Sidebar
  "Live Monitor": "Live Monitor",
  Hardware: "Hardware",
  "Post-Mortem": "Post-Mortem",
  Vistas: "Views",
  Anomalías: "Anomalies",
  "Batería y térmica": "Battery & thermal",
  Ajustes: "Settings",
  "Marcar momento": "Drop bookmark",
  "Congelar últimos 2 minutos como marcador manual (Ctrl+Shift+B)":
    "Freeze the last 2 minutes as a manual bookmark (Ctrl+Shift+B)",
  "Muestreando · 1 Hz": "Sampling · 1 Hz",
  "Sesión #{id}": "Session #{id}",
  "Sesión --": "Session --",
  "Abrir / cerrar widget HUD discreto (ideal para streaming)":
    "Open / close the discrete HUD widget (ideal for streaming)",
  "Fijar (deja pasar clics; ciérralo desde la bandeja)":
    "Pin (click-through; close it from the tray)",

  // App shell
  "No se pudo iniciar la interfaz": "Could not start the interface",
  Reintentar: "Retry",
  "Iniciando BlackBox…": "Starting BlackBox…",
  "Marcador #{id} guardado (últimos 2 min congelados en Post-Mortem)":
    "Bookmark #{id} saved (last 2 min frozen in Post-Mortem)",
  "No se pudo crear el marcador: {error}": "Could not create the bookmark: {error}",

  // Shared components
  "Esperando más muestras…": "Waiting for more samples…",

  // Anomaly kinds / severity / incident / event labels (format.ts)
  "Latencia SSD": "SSD latency",
  "CPU sostenida": "Sustained CPU",
  "Presión de RAM": "RAM pressure",
  Térmica: "Thermal",
  Ventilador: "Fan",
  "CPU limitada": "CPU throttled",
  Minería: "Mining",
  Crítico: "Critical",
  Advertencia: "Warning",
  "Apagado súbito / congelamiento": "Sudden shutdown / freeze",
  "Cierre anormal de la app": "Abnormal app exit",
  "Marcador manual": "Manual bookmark",
  "Cierre inesperado": "Unexpected exit",
  "Alrededor del último latido": "Around last heartbeat",
  "Arranque siguiente": "Next boot",
  Error: "Error",
  Información: "Information",

  // Engine-generated anomaly messages (display-only translations)
  ": Proceso top: {process}": ": Top process: {process}",
  "Pico de latencia SSD: {ms} ms con solo {mbps} MB/s":
    "SSD latency spike: {ms} ms at only {mbps} MB/s",
  "Presión de memoria: {pct}% de RAM en uso": "Memory pressure: {pct}% RAM in use",
  "Temperatura elevada: {value} °C ({sensor})": "High temperature: {value} °C ({sensor})",
  "CPU sostenida: pico de {value}% durante {seconds} s":
    "Sustained CPU: {value}% peak for {seconds} s",
  "Carga sostenida de CPU: {value}% promedio en {seconds} s":
    "Sustained CPU load: {value}% average over {seconds} s",
  " (posible ventilador alto)": " (possible loud fan)",
  " · Ventilador: {rpm} rpm": " · Fan: {rpm} rpm",
  "CPU limitada: {mhz} MHz con carga {pct}% durante {seconds} s":
    "CPU throttled: {mhz} MHz at {pct}% load for {seconds} s",
  " · {temp} °C": " · {temp} °C",
  "Posible minero: {process} — {signals} · CPU {cpu}%":
    "Possible miner: {process} — {signals} · CPU {cpu}%",

  // Engine-generated incident headlines (display-only translations)
  "Congelamiento o apagado súbito detectado": "Freeze or sudden shutdown detected",
  "La aplicación terminó de forma anormal (Windows siguió encendido)":
    "The application terminated abnormally (Windows stayed on)",
  "Cierre inesperado detectado": "Unexpected exit detected",
  "Marcador manual de Caja Negra": "Manual BlackBox bookmark",
  "Marcador: {note}": "Bookmark: {note}",

  // Power source labels (Live Monitor, Anomalies, Post-Mortem)
  "Energía": "Power",
  "AC": "AC",
  "Actualización": "Update",
};
