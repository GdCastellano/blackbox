/**
 * Spanish → English entries for the Sensors view, temperature hero and sensor cards.
 * Keys are the exact Spanish UI copy.
 */
export const sensorsEn: Record<string, string> = {
  // Categories and status labels
  TEMP: "TEMP",
  "Reloj y voltaje": "Clock & voltage",
  Carga: "Load",
  Otros: "Other",
  Alta: "High",
  Cálida: "Warm",

  // Sensor names
  "Empaquetado CPU": "CPU package",
  "Potencia de plataforma": "Platform power",
  "Potencia de batería": "Battery power",
  "Reloj del núcleo": "Core clock",
  "Voltaje del núcleo": "Core voltage",
  "Voltaje de batería": "Battery voltage",
  "Actividad SSD": "SSD activity",
  "Carga de batería": "Battery charge",
  "Degradación de batería": "Battery degradation",
  "Capacidad completa": "Full capacity",
  "Capacidad de diseño": "Design capacity",
  "Uso SSD": "SSD usage",

  // Charts and cards
  Tendencia: "Trend",
  "Tendencia del sensor": "Sensor trend",
  "Tendencia de {name}": "{name} trend",
  "Tendencia de temperatura CPU": "CPU temperature trend",
  Mín: "Min",
  Cambio: "Change",
  "Alerta {temp} °C": "Alert {temp} °C",
  "Crítico {temp} °C": "Critical {temp} °C",

  // Temperature hero
  "Máximo de los sensores de CPU · alerta {warn} °C · crítico {crit} °C":
    "Highest CPU sensor reading · warning {warn} °C · critical {crit} °C",
  "Sin lectura de temperatura disponible.": "No temperature reading available.",

  // Sensors view
  "Rango de tiempo": "Time range",
  "Actualizar sensores": "Refresh sensors",
  "{n} activos": "{n} active",
  "Ver todos": "View all",
  "No se pudo cargar el historial de sensores: {error}":
    "Could not load sensor history: {error}",
  "Sin sensores disponibles": "No sensors available",
  "Instala el helper de sensores integrado en Ajustes para ver temperatura, potencia, relojes y batería.":
    "Install the embedded sensor helper in Settings to see temperature, power, clocks and battery.",
  "Abrir Ajustes": "Open Settings",
  "No se pudo actualizar el historial: {error}": "Could not refresh history: {error}",
  "Las tarjetas muestran el último valor y su evolución en el rango seleccionado. El historial se actualiza automáticamente.":
    "Cards show the latest value and its evolution over the selected range. History refreshes automatically.",
  BAT: "BAT",
  "RED ↓": "NET ↓",
  "RED ↑": "NET ↑",
  LAT: "LAT",
  "Mín {min} · Máx {max} · últimos 5 min": "Min {min} · Max {max} · last 5 min",
  "Sin historial reciente": "No recent history",
};
