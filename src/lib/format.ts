function pad2(value: number): string {
  return value < 10 ? `0${value}` : String(value);
}

/** Local wall-clock time `HH:MM:SS`. */
export function clock(ts: number): string {
  const d = new Date(ts);
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

/** Local date-time `YYYY-MM-DD HH:MM:SS`. */
export function dateTime(ts: number): string {
  const d = new Date(ts);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${clock(ts)}`;
}

/** Local day key `YYYY-MM-DD`. */
export function dayKey(ts: number): string {
  const d = new Date(ts);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
}

export function isToday(ts: number): boolean {
  return dayKey(ts) === dayKey(Date.now());
}

/** `HH:MM:SS` for today, `DD/MM HH:MM:SS` otherwise. */
export function smartTime(ts: number): string {
  const d = new Date(ts);
  if (isToday(ts)) return clock(ts);
  return `${pad2(d.getDate())}/${pad2(d.getMonth() + 1)} ${clock(ts)}`;
}

export function startOfTodayMs(now = Date.now()): number {
  const d = new Date(now);
  d.setHours(0, 0, 0, 0);
  return d.getTime();
}

export function fmtNum(value: number | null | undefined, digits = 1, dash = "—"): string {
  if (value == null || !Number.isFinite(value)) return dash;
  return value.toFixed(digits);
}

export function fmtInt(value: number | null | undefined, dash = "—"): string {
  if (value == null || !Number.isFinite(value)) return dash;
  return Math.round(value).toLocaleString("es-AR");
}

/** Human readable duration from milliseconds (e.g. "4 min 12 s"). */
export function humanDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return "—";
  const totalSeconds = Math.max(0, Math.round(ms / 1000));
  if (totalSeconds < 60) return `${totalSeconds} s`;
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  if (minutes < 60) {
    return seconds > 0 ? `${minutes} min ${seconds} s` : `${minutes} min`;
  }
  const hours = Math.floor(minutes / 60);
  const restMinutes = minutes % 60;
  if (hours < 24) {
    return restMinutes > 0 ? `${hours} h ${restMinutes} min` : `${hours} h`;
  }
  const days = Math.floor(hours / 24);
  const restHours = hours % 24;
  return restHours > 0 ? `${days} d ${restHours} h` : `${days} d`;
}

/** Duration label of an anomaly episode (seconds); open episodes use the peak. */
export function episodeDurationLabel(startedAt: number, endedAt: number | null, peakAt: number): string {
  const end = endedAt ?? peakAt;
  // A single-sample episode spans one sampled second, so never show "0 s".
  const seconds = Math.max(1, Math.round((end - startedAt) / 1000));
  if (seconds < 60) return `${seconds} s`;
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  return rest > 0 ? `${minutes} min ${rest} s` : `${minutes} min`;
}

export const ANOMALY_KIND_LABELS: Record<string, string> = {
  ssd_latency: "Latencia SSD",
  cpu_sustained: "CPU sostenida",
  ram_pressure: "Presión de RAM",
  thermal: "Térmica",
  fan_load: "Ventilador",
  cpu_throttle: "CPU limitada",
};

export function kindLabel(kind: string): string {
  return ANOMALY_KIND_LABELS[kind] ?? kind;
}

export function severityLabel(severity: string): string {
  switch (severity) {
    case "critical":
      return "Crítico";
    case "warning":
      return "Advertencia";
    default:
      return severity;
  }
}

export function incidentKindLabel(kind: string): string {
  switch (kind) {
    case "sudden_shutdown":
      return "Apagado súbito / congelamiento";
    case "app_terminated":
      return "Cierre anormal de la app";
    case "manual_bookmark":
      return "Marcador manual";
    default:
      return "Cierre inesperado";
  }
}

export function eventScopeLabel(scope: string): string {
  switch (scope) {
    case "around_heartbeat":
      return "Alrededor del último latido";
    case "boot":
      return "Arranque siguiente";
    default:
      return scope;
  }
}

export function eventLevelLabel(level: number): string {
  switch (level) {
    case 1:
      return "Crítico";
    case 2:
      return "Error";
    case 3:
      return "Advertencia";
    default:
      return "Información";
  }
}

/** Formats a number with a fixed number of significant-ish decimals for tables. */
export function fmtRate(value: number | null | undefined, digits = 2): string {
  return fmtNum(value, digits);
}
