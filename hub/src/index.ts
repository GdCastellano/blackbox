/**
 * BlackBox BYOH Fleet Hub + Installable PWA (Cloudflare Workers + D1).
 *
 * Zero-cost self-hosted hub: every user deploys their own private Worker on
 * Cloudflare's free tier (no central server, zero cost to the project author).
 *
 * Endpoints:
 *   GET  /                     -> Installable dark-mode Fleet PWA
 *   GET  /manifest.webmanifest -> Web App Manifest
 *   GET  /icon-192.png, /icon-512.png -> PWA icons
 *   GET  /sw.js                -> Service worker (pass-through)
 *   GET  /health               -> Public liveness check
 *   POST /api/ingest           -> Machine heartbeat + optional anomaly (auth)
 *   GET  /api/fleet            -> Fleet snapshot + recent anomalies (auth)
 *   POST /mcp                  -> Fleet MCP JSON-RPC 2.0 endpoint (auth)
 */

import {
  ANOMALY_RETENTION_MS,
  MANIFEST,
  SW_JS,
  handleMcpRpc,
  isAuthorized,
  jsonResponse,
  parseIngest,
  type FleetSnapshot,
} from "./lib";

interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  run(): Promise<unknown>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
}

interface D1Database {
  prepare(query: string): D1PreparedStatement;
}

interface Env {
  DB: D1Database;
  HUB_SECRET?: string;
}


const ICON_192_PNG_BASE64 = "iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAYAAABS3GwHAAAEIElEQVR42u3dMZbTQBBF0U7nkLBllsXWnEBMAkiWu35X3eCFjA/yv/ZYtjzr6+vbL2lqy0EQABIAEgASABIAEgASABIAEgASABIAEgASABIAEgASABIAEgASABIAEgASAM/0er0UGAAGr8NALMPXZAjL8DUZwjJ8TYawjF+TESzD12QI68TxO3/d66TFSABGD0PC/bvSD44xzYEAgOGPhjACgPFDkHTfL+PX5A1EATAQCNoCMH4l7iECgEFA0BqAR3+l7mJ59NfkZ4Hl0V+TnwWWR39NfhYAQAAAIACMv7TvP3/8EQR7tgJA2PCnIgDA+EcjAACA0QgAAAAAAAAAAADjBwAAAAAAAIAxCAAAAAAAAAAAAAAAAMD4AQAAgDEIAAAAAAByxwoAAKMAfHKEAABw9K8oAADQFsCnx3h3/N0RAAAAAAAAAAAArT+hCQAALQDcHSMAAEQC2DXGdwF0RQDAAABPjB8AAAAAAIATP5oAAACtAFwdIwAAAAABAEkAdg3xyfEDAAAAAABQPf4rYwQAAAAAAAAAAAAIALB7jFd+1kQEADQGcPVn7YAHAADbEFz9GbvgATAUwNPjTwRw2q9RAIRe9dUdQAoCAEKv+koG8LfbPe2sEgAAPPYrzImnVgEIvej93QHd/fcVACoRABB80fuOMT75IvbEN9kAACAGQAUCAIK/8ycZwF2saQgACP7Onx3/dveL5zQEAGx80+qTpxWfPBefAGAXIAACxl8FoOKMVRoCAALGD0AdAgCCx58O4M6bdmnHF4AmACo/1Jb+jAHAwQBO+FBb+otmAIIBVH2KdDeAyuMNQPCL4NTLGtNe5HsR3PA0aOqFNKlXrjkN2uiNsORLKdOvX/ZGWLO/ENMdgG+FAAAAAAAAAAAADvlCrVM/3w9AUwBVj8gAAAAAAAAAAAAAALT7JmkAhiHYeXsAAHA8gFO/8AoAAAAAAIAqAP5ABgAAAABAGgIAABgLoOoLvgAAAAAAAAAAAAAAAACAGgQV33ANAAAtAPzvbQIAQCSAXbcJAABtAfzrdk88jgAMQfDp2z31GAIAwOgAAAAAAAAAAIC2AAwdgJYAup6aBAAAAAAAYOq5eQAAeBuCcQMwDoAAAEAAACAAABAAAAgAAAQAAAIAAAHgThcAEgASAAIAAAEAgAAAQAAcDwACpW8EAAEAgAAo+M9BoOp9rO7C5dE/GgAExt8egGcBpW5iTdIuj/5lACBQ4g6iAEBg/K0BQGD8aff9ciA0+T6PBQDCnOGPA3D1wIDQe/iV9+866SDB0Gv0CffnOvWgqUfV+1unP3rI8FsAgMD4xwMAwfABAMHwAQDB8AEAwuABkACQAJAAkACQAJAAkACQAJAAkACQAJAAkACQAJAAkACQAJAAkAAQAA6CAJAAkKb1G81ARrW1akYEAAAAAElFTkSuQmCC";
const ICON_512_PNG_BASE64 = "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";

async function readJsonBody(request: Request): Promise<{ ok: true; value: unknown } | { ok: false }> {
  try {
    return { ok: true, value: await request.json() };
  } catch {
    return { ok: false };
  }
}

function pngResponse(base64: string): Response {
  const bytes = Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
  return new Response(bytes, {
    headers: {
      "Content-Type": "image/png",
      "Cache-Control": "public, max-age=86400",
    },
  });
}

const PWA_HTML = `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <meta name="theme-color" content="#09090b" />
  <link rel="manifest" href="/manifest.webmanifest" />
  <link rel="apple-touch-icon" href="/icon-192.png" />
  <title>BlackBox Fleet</title>
  <style>
    :root { --bg:#09090b; --panel:#111113; --line:#27272a; --ink:#fafafa; --muted:#a1a1aa; --ok:#10b981; --warn:#f59e0b; --crit:#ef4444; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif; background:var(--bg); color:var(--ink); padding:20px; }
    .wrap { max-width:960px; margin:0 auto; }
    header { display:flex; align-items:center; justify-content:space-between; gap:12px; margin-bottom:20px; flex-wrap:wrap; }
    h1 { font-size:18px; margin:0; letter-spacing:-.02em; }
    .sub { font-size:12px; color:var(--muted); margin-top:2px; }
    .row { display:flex; gap:8px; align-items:center; flex-wrap:wrap; }
    input { height:34px; background:#0d0d10; border:1px solid var(--line); border-radius:8px; color:var(--ink); padding:0 10px; font-size:12px; font-family:ui-monospace,monospace; }
    button { height:34px; padding:0 12px; border-radius:8px; border:1px solid var(--line); background:rgba(255,255,255,.04); color:var(--ink); font-size:12px; cursor:pointer; }
    button.primary { border-color:rgba(16,185,129,.45); background:rgba(16,185,129,.14); color:var(--ok); font-weight:600; }
    .grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(270px,1fr)); gap:12px; }
    .card { background:var(--panel); border:1px solid var(--line); border-radius:12px; padding:16px; }
    .top { display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:12px; }
    .host { font-weight:600; font-size:14px; }
    .badge { font-size:11px; padding:2px 8px; border-radius:999px; border:1px solid var(--line); display:inline-flex; align-items:center; gap:6px; }
    .dot { width:6px; height:6px; border-radius:50%; background:var(--muted); }
    .ok .dot { background:var(--ok); } .warn .dot { background:var(--warn); } .crit .dot { background:var(--crit); }
    .metrics { display:grid; grid-template-columns:repeat(3,1fr); gap:8px; font-family:ui-monospace,monospace; }
    .m-label { font-size:10px; color:var(--muted); text-transform:uppercase; letter-spacing:.06em; }
    .m-val { font-size:18px; margin-top:2px; }
    .meta { margin-top:10px; font-size:11px; color:var(--muted); font-family:ui-monospace,monospace; }
    .section { margin-top:24px; }
    .section h2 { font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.08em; margin:0 0 10px; }
    .list { background:var(--panel); border:1px solid var(--line); border-radius:12px; overflow:hidden; }
    .item { padding:10px 14px; border-top:1px solid #1b1b1f; display:flex; justify-content:space-between; gap:12px; font-size:12px; }
    .item:first-child { border-top:0; }
    .empty { color:var(--muted); font-size:12.5px; padding:28px; text-align:center; background:var(--panel); border:1px solid var(--line); border-radius:12px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>BlackBox Fleet</h1>
        <div class="sub" id="status">Ingresa tu HUB_SECRET para ver tus máquinas</div>
      </div>
      <div class="row">
        <input id="token" type="password" placeholder="HUB_SECRET" autocomplete="off" />
        <button class="primary" id="save">Conectar</button>
        <button id="refresh">Actualizar</button>
      </div>
    </header>
    <div id="machines" class="grid"></div>
    <div class="section">
      <h2>Anomalías recientes</h2>
      <div id="anomalies"></div>
    </div>
  </div>
  <script>
    const tokenInput = document.getElementById('token');
    const statusEl = document.getElementById('status');
    const machinesEl = document.getElementById('machines');
    const anomaliesEl = document.getElementById('anomalies');
    tokenInput.value = localStorage.getItem('bb_hub_token') || '';

    function stateOf(m) {
      const age = Date.now() - m.lastSeenMs;
      if (age > 120000) return ['offline', 'Offline'];
      if (m.cpuPct >= 90 || m.ramPct >= 92 || (m.diskLatencyMs || 0) >= 200) return ['crit', 'Crítico'];
      if (m.cpuPct >= 75 || m.ramPct >= 85 || (m.diskLatencyMs || 0) >= 80) return ['warn', 'Exigido'];
      return ['ok', 'Online'];
    }

    function esc(s) {
      return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }

    async function load() {
      const token = localStorage.getItem('bb_hub_token') || '';
      if (!token) {
        machinesEl.innerHTML = '<div class="empty">Tu Hub es 100% privado. Pega tu secreto arriba (se guarda solo en este navegador).</div>';
        anomaliesEl.innerHTML = '';
        return;
      }
      try {
        const res = await fetch('/api/fleet', { headers: { Authorization: 'Bearer ' + token } });
        if (!res.ok) throw new Error('HTTP ' + res.status);
        const data = await res.json();
        statusEl.textContent = data.machines.length + ' máquina(s) · ' + new Date().toLocaleTimeString();
        if (data.machines.length === 0) {
          machinesEl.innerHTML = '<div class="empty">Todavía no llegó ningún heartbeat. Configurá --push-url en blackboxd o en Ajustes de BlackBox.</div>';
        } else {
          machinesEl.innerHTML = data.machines.map(m => {
            const [cls, label] = stateOf(m);
            const ageSec = Math.max(0, Math.round((Date.now() - m.lastSeenMs) / 1000));
            return '<div class="card">'
              + '<div class="top"><span class="host">' + esc(m.hostname) + '</span>'
              + '<span class="badge ' + cls + '"><span class="dot"></span>' + label + '</span></div>'
              + '<div class="metrics">'
              + '<div><div class="m-label">CPU</div><div class="m-val">' + m.cpuPct.toFixed(0) + '%</div></div>'
              + '<div><div class="m-label">RAM</div><div class="m-val">' + m.ramPct.toFixed(0) + '%</div></div>'
              + '<div><div class="m-label">' + (m.diskLatencyMs != null ? 'SSD' : 'Load') + '</div>'
              + '<div class="m-val">' + (m.diskLatencyMs != null ? m.diskLatencyMs.toFixed(0) + 'ms' : (m.load1 ?? 0).toFixed(2)) + '</div></div>'
              + '</div>'
              + '<div class="meta">' + esc(m.os) + ' · hace ' + ageSec + 's' + (m.topProcess ? ' · ' + esc(m.topProcess) : '') + '</div>'
              + '</div>';
          }).join('');
        }
        if (!data.anomalies || data.anomalies.length === 0) {
          anomaliesEl.innerHTML = '<div class="empty">Sin anomalías recientes en la flota.</div>';
        } else {
          anomaliesEl.innerHTML = '<div class="list">' + data.anomalies.map(a =>
            '<div class="item"><div><strong>' + esc(a.hostname) + '</strong> · ' + esc(a.message) + '</div>'
            + '<span class="sub">' + new Date(a.ts).toLocaleTimeString() + '</span></div>'
          ).join('') + '</div>';
        }
      } catch (err) {
        statusEl.textContent = 'Error: ' + err.message;
      }
    }

    document.getElementById('save').onclick = () => {
      localStorage.setItem('bb_hub_token', tokenInput.value.trim());
      load();
    };
    document.getElementById('refresh').onclick = load;
    load();
    setInterval(load, 10000);
    if ('serviceWorker' in navigator) navigator.serviceWorker.register('/sw.js').catch(() => {});
  </script>
</body>
</html>`;

async function getFleetSnapshot(env: Env): Promise<FleetSnapshot> {
  const machinesRes = await env.DB.prepare(
    `SELECT machine_id AS machineId, hostname, os, cpu_pct AS cpuPct, ram_pct AS ramPct,
            ram_used_mb AS ramUsedMb, ram_total_mb AS ramTotalMb, load1,
            disk_latency_ms AS diskLatencyMs, disk_read_mb_s AS diskReadMbS,
            disk_write_mb_s AS diskWriteMbS, cpu_temp_c AS cpuTempC,
            top_process AS topProcess, last_seen_ms AS lastSeenMs
     FROM machines ORDER BY last_seen_ms DESC LIMIT 50`,
  ).all();

  const anomaliesRes = await env.DB.prepare(
    `SELECT id, machine_id AS machineId, hostname, ts, kind, severity, value, message
     FROM fleet_anomalies ORDER BY ts DESC LIMIT 30`,
  ).all();

  return {
    machines: machinesRes.results,
    anomalies: anomaliesRes.results,
  };
}

async function handleIngest(request: Request, env: Env): Promise<Response> {
  const parsed = await readJsonBody(request);
  if (!parsed.ok) return jsonResponse({ error: "invalid JSON" }, 400);
  const now = Date.now();
  const result = parseIngest(parsed.value, now);
  if (!result.ok) return jsonResponse({ error: result.error }, 400);
  const d = result.data;

  await env.DB.prepare(
    `INSERT INTO machines (
       machine_id, hostname, os, cpu_pct, ram_pct, ram_used_mb, ram_total_mb,
       load1, disk_latency_ms, disk_read_mb_s, disk_write_mb_s, cpu_temp_c,
       top_process, last_seen_ms
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(machine_id) DO UPDATE SET
       hostname = excluded.hostname,
       os = excluded.os,
       cpu_pct = excluded.cpu_pct,
       ram_pct = excluded.ram_pct,
       ram_used_mb = excluded.ram_used_mb,
       ram_total_mb = excluded.ram_total_mb,
       load1 = excluded.load1,
       disk_latency_ms = excluded.disk_latency_ms,
       disk_read_mb_s = excluded.disk_read_mb_s,
       disk_write_mb_s = excluded.disk_write_mb_s,
       cpu_temp_c = excluded.cpu_temp_c,
       top_process = excluded.top_process,
       last_seen_ms = excluded.last_seen_ms`,
  )
    .bind(
      d.machineId,
      d.hostname,
      d.os,
      d.cpuPct,
      d.ramPct,
      d.ramUsedMb,
      d.ramTotalMb,
      d.load1,
      d.diskLatencyMs,
      d.diskReadMbS,
      d.diskWriteMbS,
      d.cpuTempC,
      d.topProcess,
      now,
    )
    .run();

  if (d.anomaly) {
    const a = d.anomaly;
    // Cap unbounded growth: anomalies older than the retention window are pruned on write.
    await env.DB.prepare("DELETE FROM fleet_anomalies WHERE ts < ?").bind(now - ANOMALY_RETENTION_MS).run();
    await env.DB.prepare(
      `INSERT INTO fleet_anomalies (machine_id, hostname, ts, kind, severity, value, message)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(d.machineId, d.hostname, a.ts, a.kind, a.severity, a.value, a.message)
      .run();
  }

  return jsonResponse({ ok: true, ts: now });
}

async function handleMcp(request: Request, env: Env): Promise<Response> {
  const parsed = await readJsonBody(request);
  if (!parsed.ok) return jsonResponse({ error: "invalid JSON" }, 400);
  return handleMcpRpc(parsed.value, () => getFleetSnapshot(env));
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "GET") {
      if (path === "/") {
        return new Response(PWA_HTML, {
          headers: { "Content-Type": "text/html; charset=utf-8" },
        });
      }
      if (path === "/manifest.webmanifest") return jsonResponse(MANIFEST);
      if (path === "/health") return jsonResponse({ status: "ok", service: "blackbox-hub" });
      if (path === "/icon-192.png") return pngResponse(ICON_192_PNG_BASE64);
      if (path === "/icon-512.png") return pngResponse(ICON_512_PNG_BASE64);
      if (path === "/sw.js") {
        return new Response(SW_JS, {
          headers: {
            "Content-Type": "text/javascript; charset=utf-8",
            "Cache-Control": "no-cache",
          },
        });
      }
    }

    const known = path === "/api/ingest" || path === "/api/fleet" || path === "/mcp";
    if (!known) return jsonResponse({ error: "not found" }, 404);
    if (!isAuthorized(request, env)) return jsonResponse({ error: "unauthorized" }, 401);

    if (path === "/api/ingest") {
      if (request.method !== "POST") return jsonResponse({ error: "method not allowed" }, 405);
      return handleIngest(request, env);
    }
    if (path === "/api/fleet") {
      if (request.method !== "GET") return jsonResponse({ error: "method not allowed" }, 405);
      return jsonResponse(await getFleetSnapshot(env));
    }
    if (request.method !== "POST") return jsonResponse({ error: "use POST" }, 405);
    return handleMcp(request, env);
  },
};
