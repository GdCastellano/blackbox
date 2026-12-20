import type { Anomaly, ProcessUsage, Sample } from "./types";

export interface ForensicReportInput {
  hostname?: string;
  sample: Sample | null;
  processes: ProcessUsage[];
  anomalies?: Anomaly[];
}

async function sha256Hex(text: string): Promise<string> {
  if (typeof crypto !== "undefined" && crypto.subtle) {
    const data = new TextEncoder().encode(text);
    const hash = await crypto.subtle.digest("SHA-256", data);
    return Array.from(new Uint8Array(hash))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }
  return "unavailable-in-insecure-context";
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export async function generateForensicReportHtml(input: ForensicReportInput): Promise<string> {
  const generatedAt = new Date().toISOString();
  const host = escapeHtml(input.hostname || "Equipo local");
  const s = input.sample;

  const summaryRows = s
    ? `
      <tr><td>CPU</td><td>${s.cpuPct.toFixed(1)}%</td><td>Temperatura CPU</td><td>${s.cpuTempC != null ? `${s.cpuTempC.toFixed(1)} °C` : "—"}</td></tr>
      <tr><td>RAM</td><td>${s.ramPct.toFixed(1)}% (${s.ramUsedGb.toFixed(1)} GB)</td><td>Latencia Disco</td><td>${s.diskLatencyMs != null ? `${s.diskLatencyMs.toFixed(1)} ms` : "—"}</td></tr>
      <tr><td>Lectura / Escritura</td><td>${(s.diskReadMbS ?? 0).toFixed(1)} / ${(s.diskWriteMbS ?? 0).toFixed(1)} MB/s</td><td>Ventilador</td><td>${s.fanRpm != null ? `${Math.round(s.fanRpm)} rpm` : "—"}</td></tr>
    `
    : `<tr><td colspan="4">Sin muestra activa registrada.</td></tr>`;

  const procRows =
    input.processes.length > 0
      ? input.processes
          .slice(0, 12)
          .map(
            (p) => `
          <tr>
            <td class="num">${p.pid}</td>
            <td>${escapeHtml(p.name)}</td>
            <td class="num">${p.cpuPct.toFixed(1)}%</td>
            <td class="num">${Math.round(p.ramMb)} MB</td>
            <td class="num">${((p.diskReadMbS ?? 0) + (p.diskWriteMbS ?? 0)).toFixed(2)} MB/s</td>
          </tr>`,
          )
          .join("")
      : `<tr><td colspan="5">Sin procesos activos capturados.</td></tr>`;

  const anomRows =
    input.anomalies && input.anomalies.length > 0
      ? input.anomalies
          .slice(0, 20)
          .map(
            (a) => `
          <tr>
            <td class="num">${new Date(a.startedAt).toLocaleString()}</td>
            <td>${escapeHtml(a.kind)}</td>
            <td>${escapeHtml(a.severity)}</td>
            <td>${escapeHtml(a.message)}</td>
          </tr>`,
          )
          .join("")
      : `<tr><td colspan="4">0 anomalías registradas en esta ventana.</td></tr>`;

  const corePayload = JSON.stringify({ generatedAt, host, sample: s, processes: input.processes.slice(0, 12) });
  const digest = await sha256Hex(corePayload);

  return `<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8" />
<title>BlackBox · Informe Forense (${host})</title>
<style>
  @page { margin: 18mm; }
  body { font-family: "Inter", system-ui, -apple-system, sans-serif; color: #111827; background: #fff; margin: 0; padding: 32px; line-height: 1.45; }
  header { border-bottom: 2px solid #111827; padding-bottom: 14px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end; }
  h1 { margin: 0; font-size: 20px; letter-spacing: -0.02em; }
  .meta { font-size: 12px; color: #4b5563; text-align: right; }
  h2 { font-size: 13px; text-transform: uppercase; letter-spacing: 0.06em; color: #374151; margin: 24px 0 8px; border-bottom: 1px solid #e5e7eb; padding-bottom: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #e5e7eb; }
  th { font-weight: 600; color: #374151; background: #f9fafb; }
  .num { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-variant-numeric: tabular-nums; }
  footer { margin-top: 32px; padding-top: 12px; border-top: 1px solid #e5e7eb; font-size: 11px; color: #6b7280; word-break: break-all; }
  @media print { body { padding: 0; } }
</style>
</head>
<body>
  <header>
    <div>
      <h1>BlackBox · Informe Forense de Sistema</h1>
      <div style="font-size:13px;color:#374151;margin-top:4px;">Equipo: <strong>${host}</strong></div>
    </div>
    <div class="meta">
      Generado: ${escapeHtml(generatedAt)}<br/>
      Formato: Evidencia técnica / Post-mortem
    </div>
  </header>

  <h2>1. Estado instantáneo de sensores</h2>
  <table><tbody>${summaryRows}</tbody></table>

  <h2>2. Procesos principales (Top 12)</h2>
  <table>
    <thead><tr><th>PID</th><th>Proceso</th><th>CPU</th><th>RAM</th><th>Disco I/O</th></tr></thead>
    <tbody>${procRows}</tbody>
  </table>

  <h2>3. Registro de anomalías</h2>
  <table>
    <thead><tr><th>Fecha / Hora</th><th>Tipo</th><th>Severidad</th><th>Detalle</th></tr></thead>
    <tbody>${anomRows}</tbody>
  </table>

  <footer>
    <strong>Sello de integridad (SHA-256):</strong> <span class="num">${digest}</span>
  </footer>
</body>
</html>`;
}

export async function openPrintableForensicReport(input: ForensicReportInput): Promise<void> {
  const html = await generateForensicReportHtml(input);
  const blob = new Blob([html], { type: "text/html;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const win = window.open(url, "_blank");
  if (win) {
    win.addEventListener("load", () => {
      win.print();
    });
  } else {
    const a = document.createElement("a");
    a.href = url;
    a.download = `blackbox-forensic-${Date.now()}.html`;
    a.click();
  }
}
