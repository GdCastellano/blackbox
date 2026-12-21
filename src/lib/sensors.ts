import type { Settings } from "./types";
import type { Tone } from "./theme";

export type SensorCategory =
  | "temperature"
  | "power"
  | "electrical"
  | "load"
  | "battery"
  | "storage"
  | "other";

export const SENSOR_CATEGORY_ORDER: SensorCategory[] = [
  "temperature",
  "power",
  "electrical",
  "load",
  "battery",
  "storage",
  "other",
];

export const SENSOR_RANGES = [
  { secs: 300, label: "5 min" },
  { secs: 900, label: "15 min" },
  { secs: 3600, label: "1 h" },
  { secs: 86400, label: "24 h" },
] as const;

export function sensorCategory(key: string, sensorType: string): SensorCategory {
  if (key === "cpu_temp_c" || sensorType === "Temperature") return "temperature";
  if (key.startsWith("battery_")) return "battery";
  if (key === "ssd_used_pct") return "storage";
  if (key === "ssd_activity_pct" || key === "gpu_load_pct") return "load";
  if (
    sensorType === "Clock" ||
    key.endsWith("_clock_mhz") ||
    sensorType === "Voltage" ||
    key.endsWith("_voltage_v")
  ) {
    return "electrical";
  }
  if (sensorType === "Power" || key.endsWith("_power_w")) return "power";
  if (sensorType === "Load" || sensorType === "Level") return "load";
  return "other";
}

/** Formats a sensor value with a precision that fits its unit. */
export function formatSensorValue(
  value: number | null | undefined,
  unit: string,
): { text: string; unit: string } {
  if (value == null || !Number.isFinite(value)) return { text: "—", unit };
  const abs = Math.abs(value);
  if (unit === "mWh") return { text: (value / 1000).toFixed(1), unit: "Wh" };
  if (unit === "MHz") return { text: String(Math.round(value)), unit: "MHz" };
  if (unit === "°C") return { text: value.toFixed(1), unit: "°C" };
  if (unit === "V") return { text: value.toFixed(abs < 10 ? 3 : 2), unit: "V" };
  if (unit === "W") return { text: value.toFixed(abs < 10 ? 2 : 1), unit: "W" };
  if (unit === "%") return { text: value.toFixed(1), unit: "%" };
  if (unit === "rpm") return { text: String(Math.round(value)), unit: "rpm" };
  if (abs >= 1000) return { text: String(Math.round(value)), unit };
  if (abs >= 10) return { text: value.toFixed(1), unit };
  return { text: value.toFixed(2), unit };
}

export function formatSensorDelta(
  change: number,
  unit: string,
): { text: string; direction: "up" | "down" | "flat" } {
  const formatted = formatSensorValue(Math.abs(change), unit);
  const numeric = Number(formatted.text.replace(/,/g, ""));
  if (!Number.isFinite(numeric) || numeric === 0) {
    return {
      text: `0 ${formatted.unit}`.trim(),
      direction: "flat",
    };
  }
  return {
    text: `${change > 0 ? "+" : "-"}${formatted.text} ${formatted.unit}`.trim(),
    direction: change > 0 ? "up" : "down",
  };
}

export function temperatureTier(
  value: number | null | undefined,
  settings: Settings,
): "unknown" | "normal" | "warm" | "high" | "critical" {
  if (value == null || !Number.isFinite(value)) return "unknown";
  if (value >= settings.thermalCriticalC) return "critical";
  if (value >= settings.thermalLimitC) return "high";
  if (value >= settings.thermalLimitC - 10) return "warm";
  return "normal";
}

export function temperatureTone(
  value: number | null | undefined,
  settings: Settings,
): Tone {
  switch (temperatureTier(value, settings)) {
    case "critical":
      return "critical";
    case "high":
    case "warm":
      return "warning";
    case "normal":
      return "healthy";
    default:
      return "neutral";
  }
}

export function temperatureStatusLabel(
  value: number | null | undefined,
  settings: Settings,
  t: (text: string) => string,
): string {
  switch (temperatureTier(value, settings)) {
    case "critical":
      return t("Crítica");
    case "high":
      return t("Alta");
    case "warm":
      return t("Cálida");
    case "normal":
      return t("Normal");
    default:
      return t("Sin datos");
  }
}

export function sensorTone(
  key: string,
  value: number | null | undefined,
  settings: Settings,
): Tone {
  if (value == null || !Number.isFinite(value)) return "neutral";
  if (key === "cpu_temp_c" || key === "cpu_package_temp_c") {
    return temperatureTone(value, settings);
  }
  if (key === "ssd_used_pct") {
    if (value >= 92) return "critical";
    if (value >= 85) return "warning";
    return "healthy";
  }
  if (key === "battery_charge_pct") {
    if (value <= 15) return "critical";
    if (value <= 25) return "warning";
    return "healthy";
  }
  if (key === "gpu_load_pct" || key === "ssd_activity_pct") {
    if (value >= 95) return "critical";
    if (value >= 80) return "warning";
    return "healthy";
  }
  return "neutral";
}

export function sensorDisplayName(
  key: string,
  fallback: string,
  t: (text: string) => string,
): string {
  switch (key) {
    case "cpu_temp_c":
      return t("Temperatura CPU");
    case "cpu_package_temp_c":
      return t("Empaquetado CPU");
    case "cpu_package_power_w":
      return t("Potencia CPU");
    case "cpu_platform_power_w":
      return t("Potencia de plataforma");
    case "gpu_power_w":
      return t("Potencia GPU");
    case "battery_power_w":
      return t("Potencia de batería");
    case "cpu_core_clock_mhz":
      return t("Reloj del núcleo");
    case "cpu_core_voltage_v":
      return t("Voltaje del núcleo");
    case "battery_voltage_v":
      return t("Voltaje de batería");
    case "gpu_load_pct":
      return t("Carga GPU");
    case "ssd_activity_pct":
      return t("Actividad SSD");
    case "battery_charge_pct":
      return t("Carga de batería");
    case "battery_degradation_pct":
      return t("Degradación de batería");
    case "battery_remaining_mwh":
      return t("Capacidad restante");
    case "battery_fully_charged_mwh":
      return t("Capacidad completa");
    case "battery_designed_mwh":
      return t("Capacidad de diseño");
    case "ssd_used_pct":
      return t("Uso SSD");
    default:
      return fallback;
  }
}

export function sensorCategoryLabel(
  category: SensorCategory,
  t: (text: string) => string,
): string {
  switch (category) {
    case "temperature":
      return t("Temperatura");
    case "power":
      return t("Potencia");
    case "electrical":
      return t("Reloj y voltaje");
    case "load":
      return t("Carga");
    case "battery":
      return t("Batería");
    case "storage":
      return t("Almacenamiento");
    default:
      return t("Otros");
  }
}
