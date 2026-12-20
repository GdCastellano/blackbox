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

function barColor(pct: number, warn = 75, crit = 90): string {
  if (pct >= crit) return "#dc2626";
  if (pct >= warn) return "#d97706";
  return "#059669";
}

export async function generateForensicReportHtml(input: ForensicReportInput): Promise<string> {
  const generatedAt = new Date().toLocaleString("es-ES");
  const host = escapeHtml(input.hostname || "Equipo local");
  const s = input.sample;

  const cpuPct = s ? s.cpuPct : 0;
  const ramPct = s ? s.ramPct : 0;
  const tempVal = s?.cpuTempC ?? null;
  const ssdLat = s?.diskLatencyMs ?? null;

  const kpiCards = s
    ? `
    <div class="kpi-grid">
      <div class="kpi">
        <div class="kpi-lbl">CPU</div>
        <div class="kpi-val">${cpuPct.toFixed(1)}%</div>
        <div class="bar-bg"><div class="bar-fill" style="width:${Math.min(100, cpuPct)}%;background:${barColor(cpuPct)}"></div></div>
      </div>
      <div class="kpi">
        <div class="kpi-lbl">RAM (${s.ramUsedGb.toFixed(1)} GB)</div>
        <div class="kpi-val">${ramPct.toFixed(1)}%</div>
        <div class="bar-bg"><div class="bar-fill" style="width:${Math.min(100, ramPct)}%;background:${barColor(ramPct)}"></div></div>
      </div>
      <div class="kpi">
        <div class="kpi-lbl">Temperatura CPU</div>
        <div class="kpi-val">${tempVal != null ? `${tempVal.toFixed(1)} °C` : "--"}</div>
        <div class="bar-bg"><div class="bar-fill" style="width:${tempVal != null ? Math.min(100, tempVal) : 0}%;background:${barColor(tempVal ?? 0, 80, 92)}"></div></div>
      </div>
      <div class="kpi">
        <div class="kpi-lbl">Latencia SSD</div>
        <div class="kpi-val">${ssdLat != null ? `${ssdLat.toFixed(1)} ms` : "--"}</div>
        <div class="kpi-sub">I/O: ${(s.diskReadMbS ?? 0).toFixed(1)} R / ${(s.diskWriteMbS ?? 0).toFixed(1)} W MB/s</div>
      </div>
    </div>`
    : `<p class="muted">Sin muestra activa registrada.</p>`;

  const topProcs = input.processes.slice(0, 8);
  const maxCpu = Math.max(10, ...topProcs.map((p) => p.cpuPct));
  const svgBars = topProcs
    .map((p, idx) => {
      const y = idx * 26 + 8;
      const w = Math.max(4, Math.round((p.cpuPct / maxCpu) * 280));
      const color = barColor(p.cpuPct, 40, 75);
      return `
        <text x="0" y="${y + 13}" font-size="11" fill="#374151" font-family="system-ui,sans-serif">${escapeHtml(p.name.slice(0, 22))}</text>
        <rect x="160" y="${y + 2}" width="${w}" height="14" rx="3" fill="${color}" />
        <text x="${166 + w}" y="${y + 13}" font-size="11" fill="#111827" font-family="ui-monospace,monospace">${p.cpuPct.toFixed(1)}% (${Math.round(p.ramMb)} MB)</text>
      `;
    })
    .join("");
  const svgHeight = Math.max(40, topProcs.length * 26 + 12);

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
            <td class="num">${new Date(a.startedAt).toLocaleString("es-ES")}</td>
            <td>${escapeHtml(a.kind)}</td>
            <td><span class="pill ${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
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
<title>BlackBox: Informe Forense (${host})</title>
<style>
  @page { margin: 16mm; }
  body { font-family: "Inter", system-ui, -apple-system, sans-serif; color: #111827; background: #fff; margin: 0; padding: 32px; line-height: 1.45; }
  header { border-bottom: 2px solid #111827; padding-bottom: 16px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: center; }
  .brand { display: flex; align-items: center; gap: 12px; }
  h1 { margin: 0; font-size: 19px; letter-spacing: -0.02em; }
  .meta { font-size: 12px; color: #4b5563; text-align: right; }
  h2 { font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; color: #374151; margin: 24px 0 10px; border-bottom: 1px solid #e5e7eb; padding-bottom: 4px; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 18px; }
  .kpi { border: 1px solid #e5e7eb; border-radius: 8px; padding: 12px; background: #f9fafb; }
  .kpi-lbl { font-size: 11px; color: #6b7280; font-weight: 600; }
  .kpi-val { font-size: 20px; font-weight: 700; margin: 4px 0 6px; font-family: ui-monospace, monospace; }
  .kpi-sub { font-size: 11px; color: #6b7280; font-family: ui-monospace, monospace; }
  .bar-bg { height: 6px; background: #e5e7eb; border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; border-radius: 999px; }
  .chart-box { border: 1px solid #e5e7eb; border-radius: 8px; padding: 12px 16px; background: #fff; margin-bottom: 16px; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #e5e7eb; }
  th { font-weight: 600; color: #374151; background: #f9fafb; }
  .num { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-variant-numeric: tabular-nums; }
  .pill { font-size: 10px; padding: 2px 6px; border-radius: 4px; font-weight: 600; text-transform: uppercase; background: #f3f4f6; }
  .pill.critical { background: #fee2e2; color: #b91c1c; }
  .pill.warning, .pill.high { background: #fef3c7; color: #b45309; }
  footer { margin-top: 28px; padding-top: 12px; border-top: 1px solid #e5e7eb; font-size: 11px; color: #6b7280; word-break: break-all; }
  @media print { body { padding: 0; } }
</style>
</head>
<body>
  <header>
    <div class="brand">
      <svg width="34" height="34" viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg">
        <rect width="36" height="36" rx="8" fill="#111827"/>
        <path d="M10 18H14L16.5 11L19.5 25L22 18H26" stroke="#10B981" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      <div>
        <h1>BlackBox: Informe Forense de Sistema</h1>
        <div style="font-size:12.5px;color:#374151;">Equipo: <strong>${host}</strong></div>
      </div>
    </div>
    <div class="meta">
      Generado: ${escapeHtml(generatedAt)}<br/>
      Evidencia técnica / Post-mortem
    </div>
  </header>

  <h2>1. Resumen visual de sensores</h2>
  ${kpiCards}

  <h2>2. Distribución de carga por proceso (Top 8 CPU)</h2>
  <div class="chart-box">
    <svg width="100%" height="${svgHeight}" viewBox="0 0 560 ${svgHeight}" xmlns="http://www.w3.org/2000/svg">
      ${svgBars || '<text x="0" y="20" font-size="12" fill="#6b7280">Sin procesos activos.</text>'}
    </svg>
  </div>

  <h2>3. Tabla detallada de procesos (Top 12)</h2>
  <table>
    <thead><tr><th>PID</th><th>Proceso</th><th>CPU</th><th>RAM</th><th>Disco I/O</th></tr></thead>
    <tbody>${procRows}</tbody>
  </table>

  <h2>4. Registro de anomalías</h2>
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
