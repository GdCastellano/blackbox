/**
 * Spanish → English entries for the Hardware view and laptop blueprint.
 * Keys are the exact Spanish UI copy.
 */
export const hardwareEn: Record<string, string> = {
  // Component labels and tones ("Crítico" and "Ventilador" live in dict.shared.ts)
  RAM: "RAM",
  "SSD NVMe": "NVMe SSD",
  Batería: "Battery",
  Hardware: "Hardware",
  Normal: "Normal",
  Exigido: "Strained",
  "Sin sensor": "No sensor",

  // Hardware view states and telemetry labels
  "Esperando telemetría del equipo...": "Waiting for device telemetry...",
  "Sistema detectado": "Detected system",
  "{n} hilos": "{n} threads",
  "Slot libre": "Free slot",
  "SO-DIMM": "SO-DIMM",
  "NVMe SSD": "NVMe SSD",
  "{rate} MB/s · cola {queue}": "{rate} MB/s · queue {queue}",
  BATERÍA: "BATTERY",
  ALTA: "HIGH",
  ACTIVO: "ACTIVE",
  SUAVE: "LOW",
  "{power} W · salud {health}%": "{power} W · health {health}%",
  "Salud {health}%": "Health {health}%",
  "Requiere LibreHardwareMonitor": "Requires LibreHardwareMonitor",

  // Detail rows
  "Uso actual": "Current usage",
  Temperatura: "Temperature",
  Frecuencia: "Frequency",
  Potencia: "Power",
  "GPU integrada": "Integrated GPU",
  "Umbral aviso / crítico": "Warning / critical threshold",
  "Velocidad RPM": "RPM speed",
  "Proxy por carga": "Load proxy",
  "Carga CPU actual": "Current CPU load",
  "Temperatura CPU": "CPU temperature",
  "Umbral carga sostenida": "Sustained load threshold",
  "> {pct}% en {secs} s": "> {pct}% for {secs} s",
  "En uso": "In use",
  "Total instalada": "Total installed",
  "Memoria commit": "Commit memory",
  "Latencia promedio": "Average latency",
  "Latencia L / E": "R / W latency",
  "Lectura / Escritura": "Read / write",
  "Cola de disco": "Disk queue",
  "Temperatura SSD": "SSD temperature",
  "Carga actual": "Current charge",
  "Salud estimada": "Estimated health",
  "Consumo / carga": "Consumption / charge",
  "Capacidad restante": "Remaining capacity",
  "Diseño original": "Original design",

  // Process list
  "Procesos con más I/O": "Top I/O processes",
  "Procesos con más RAM": "Top RAM processes",
  "Procesos con más CPU": "Top CPU processes",
  "Sin actividad destacada.": "No notable activity.",

  // Laptop blueprint
  "Mapa interno": "Internal map",
  "I/O": "I/O",
  "BAHÍA 2.5\" (VACÍA)": "2.5\" BAY (EMPTY)",
  WLAN: "WLAN",
  "Diagrama interno interactivo de la laptop": "Interactive internal laptop diagram",
  "Ventilador: {value}": "Fan: {value}",
  "FAN · {value}": "FAN · {value}",
  "CPU: {value}": "CPU: {value}",
  "CPU {value}": "CPU {value}",
  "Memoria RAM: {value}": "RAM: {value}",
  "RAM · {value}": "RAM · {value}",
  "SSD NVMe: {value}": "NVMe SSD: {value}",
  "Batería: {value}": "Battery: {value}",
};
