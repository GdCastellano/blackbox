import { translate, type Lang } from "./i18n";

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

export function kindLabel(kind: string, lang: Lang = "es"): string {
  switch (kind) {
    case "ssd_latency":
      return translate(lang, "Latencia SSD");
    case "cpu_sustained":
      return translate(lang, "CPU sostenida");
    case "ram_pressure":
      return translate(lang, "Presión de RAM");
    case "thermal":
      return translate(lang, "Térmica");
    case "fan_load":
      return translate(lang, "Ventilador");
    case "cpu_throttle":
      return translate(lang, "CPU limitada");
    case "crypto_mining":
      return translate(lang, "Minería");
    default:
      return kind;
  }
}

export function severityLabel(severity: string, lang: Lang = "es"): string {
  switch (severity) {
    case "critical":
      return translate(lang, "Crítico");
    case "warning":
      return translate(lang, "Advertencia");
    default:
      return severity;
  }
}

export function incidentKindLabel(kind: string, lang: Lang = "es"): string {
  switch (kind) {
    case "sudden_shutdown":
      return translate(lang, "Apagado súbito / congelamiento");
    case "app_terminated":
      return translate(lang, "Cierre anormal de la app");
    case "manual_bookmark":
      return translate(lang, "Marcador manual");
    default:
      return translate(lang, "Cierre inesperado");
  }
}

export function eventScopeLabel(scope: string, lang: Lang = "es"): string {
  switch (scope) {
    case "around_heartbeat":
      return translate(lang, "Alrededor del último latido");
    case "boot":
      return translate(lang, "Arranque siguiente");
    default:
      return scope;
  }
}

export function eventLevelLabel(level: number, lang: Lang = "es"): string {
  switch (level) {
    case 1:
      return translate(lang, "Crítico");
    case 2:
      return translate(lang, "Error");
    case 3:
      return translate(lang, "Advertencia");
    default:
      return translate(lang, "Información");
  }
}

/**
 * Display-only English rendering of engine-generated anomaly messages
 * (the stored record stays untouched and remains the source of truth). Unknown
 * patterns — Hermes text, user notes — fall back to the original message.
 */
export function anomalyMessage(kind: string, message: string, lang: Lang = "es"): string {
  if (lang !== "en") return message;
  let match: RegExpMatchArray | null;
  switch (kind) {
    case "ssd_latency":
      match = message.match(
        /^Pico de latencia SSD: ([\d.]+) ms con solo ([\d.]+) MB\/s(?: — Proceso top: (.+))?$/,
      );
      if (!match) break;
      return (
        translate(lang, "Pico de latencia SSD: {ms} ms con solo {mbps} MB/s", {
          ms: match[1],
          mbps: match[2],
        }) + (match[3] ? translate(lang, " — Proceso top: {process}", { process: match[3] }) : "")
      );
    case "ram_pressure":
      match = message.match(/^Presión de memoria: ([\d.]+)% de RAM en uso(?: — Proceso top: (.+))?$/);
      if (!match) break;
      return (
        translate(lang, "Presión de memoria: {pct}% de RAM en uso", { pct: match[1] }) +
        (match[2] ? translate(lang, " — Proceso top: {process}", { process: match[2] }) : "")
      );
    case "thermal":
      match = message.match(/^Temperatura elevada: ([\d.]+) °C \((.+)\)$/);
      if (!match) break;
      return translate(lang, "Temperatura elevada: {value} °C ({sensor})", {
        value: match[1],
        sensor: match[2],
      });
    case "cpu_sustained":
      match = message.match(
        /^CPU sostenida: pico de ([\d.]+)% durante ([\d.]+) s(?: — Proceso top: (.+))?$/,
      );
      if (!match) break;
      return (
        translate(lang, "CPU sostenida: pico de {value}% durante {seconds} s", {
          value: match[1],
          seconds: match[2],
        }) + (match[3] ? translate(lang, " — Proceso top: {process}", { process: match[3] }) : "")
      );
    case "fan_load":
      match = message.match(
        /^Carga sostenida de CPU: ([\d.]+)% promedio en ([\d.]+) s(?: — Proceso top: (.+))? \(posible ventilador alto\)(?: · Ventilador: (\d+) rpm)?$/,
      );
      if (!match) break;
      return (
        translate(lang, "Carga sostenida de CPU: {value}% promedio en {seconds} s", {
          value: match[1],
          seconds: match[2],
        }) +
        (match[3] ? translate(lang, " — Proceso top: {process}", { process: match[3] }) : "") +
        translate(lang, " (posible ventilador alto)") +
        (match[4] ? translate(lang, " · Ventilador: {rpm} rpm", { rpm: match[4] }) : "")
      );
    case "cpu_throttle":
      match = message.match(
        /^CPU limitada: ([\d.]+) MHz con carga ([\d.]+)% durante ([\d.]+) s(?: · (\d+) °C)?(?: — Proceso top: (.+))?$/,
      );
      if (!match) break;
      return (
        translate(lang, "CPU limitada: {mhz} MHz con carga {pct}% durante {seconds} s", {
          mhz: match[1],
          pct: match[2],
          seconds: match[3],
        }) +
        (match[4] ? translate(lang, " · {temp} °C", { temp: match[4] }) : "") +
        (match[5] ? translate(lang, " — Proceso top: {process}", { process: match[5] }) : "")
      );
    case "crypto_mining":
      match = message.match(/^Posible minero: (.+) — (.+) · CPU ([\d.]+)%$/);
      if (!match) break;
      return translate(lang, "Posible minero: {process} — {signals} · CPU {cpu}%", {
        process: match[1],
        signals: match[2],
        cpu: match[3],
      });
    default:
      break;
  }
  return message;
}

/** Display-only English rendering of engine-generated incident headlines. */
export function incidentHeadline(kind: string, headline: string, lang: Lang = "es"): string {
  if (lang !== "en") return headline;
  switch (kind) {
    case "sudden_shutdown":
      return translate(lang, "Congelamiento o apagado súbito detectado");
    case "app_terminated":
      return translate(lang, "La aplicación terminó de forma anormal (Windows siguió encendido)");
    case "manual_bookmark": {
      if (headline === "Marcador manual de Caja Negra") {
        return translate(lang, "Marcador manual de Caja Negra");
      }
      const match = headline.match(/^Marcador: (.+)$/);
      return match
        ? translate(lang, "Marcador: {note}", { note: match[1] })
        : headline;
    }
    default:
      return translate(lang, "Cierre inesperado detectado");
  }
}

/** Formats a number with a fixed number of significant-ish decimals for tables. */
export function fmtRate(value: number | null | undefined, digits = 2): string {
  return fmtNum(value, digits);
}
