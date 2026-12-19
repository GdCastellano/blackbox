/**
 * BlackBox BYOH Fleet Hub + Installable PWA (Cloudflare Workers + D1).
 *
 * Zero-cost self-hosted hub: every user deploys their own private Worker on
 * Cloudflare's free tier (no central server, zero cost to the project author).
 *
 * Endpoints:
 *   GET  /                     -> Installable dark-mode Fleet PWA
 *   GET  /manifest.webmanifest -> Web App Manifest
 *   GET  /health               -> Public liveness check
 *   POST /api/ingest           -> Machine heartbeat + optional anomaly (auth)
 *   GET  /api/fleet            -> Fleet snapshot + recent anomalies (auth)
 *   POST /mcp                  -> Fleet MCP JSON-RPC 2.0 endpoint (auth)
 */

interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  run(): Promise<unknown>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
}

interface D1Database {
  prepare(query: string): D1PreparedStatement;
}

export interface Env {
  DB: D1Database;
  HUB_SECRET?: string;
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function isAuthorized(request: Request, env: Env): boolean {
  const expected = env.HUB_SECRET?.trim();
  if (!expected) return false;
  const headerToken = request.headers.get("X-BlackBox-Token")?.trim();
  const auth = request.headers.get("Authorization")?.trim();
  const bearer = auth?.startsWith("Bearer ") ? auth.slice(7).trim() : null;
  const provided = headerToken || bearer || "";
  return provided.length > 0 && timingSafeEqual(provided, expected);
}

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

const MANIFEST = {
  name: "BlackBox Fleet",
  short_name: "BlackBox",
  description: "Monitor privado de tu laptop y tus VPS (BYOH, 100% tuyo).",
  start_url: "/",
  display: "standalone",
  background_color: "#09090b",
  theme_color: "#09090b",
  icons: [],
};

const PWA_HTML = `<!doctype html>
<html lang="es">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <meta name="theme-color" content="#09090b" />
  <link rel="manifest" href="/manifest.webmanifest" />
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
        <div class="sub" id="status">Ingresá tu HUB_SECRET para ver tus máquinas</div>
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
        machinesEl.innerHTML = '<div class="empty">Tu Hub es 100% privado. Pegá tu secreto arriba (se guarda solo en este navegador).</div>';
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
  </script>
</body>
</html>`;

async function getFleetSnapshot(env: Env) {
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

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/") {
      return new Response(PWA_HTML, {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }

    if (request.method === "GET" && url.pathname === "/manifest.webmanifest") {
      return jsonResponse(MANIFEST);
    }

    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse({ status: "ok", service: "blackbox-hub" });
    }

    if (!isAuthorized(request, env)) {
      return jsonResponse({ error: "unauthorized" }, 401);
    }

    if (request.method === "POST" && url.pathname === "/api/ingest") {
      const body = (await request.json()) as Record<string, unknown>;
      const now = Date.now();
      const machineId = String(body.machineId ?? body.hostname ?? "unknown").slice(0, 128);
      const hostname = String(body.hostname ?? machineId).slice(0, 128);
      const os = String(body.os ?? "linux").slice(0, 32);
      const cpuPct = Number(body.cpuPct ?? 0);
      const ramPct = Number(body.ramPct ?? 0);
      const ramUsedMb = Number(body.ramUsedMb ?? 0);
      const ramTotalMb = Number(body.ramTotalMb ?? 0);
      const load1 = body.load1 != null ? Number(body.load1) : null;
      const diskLatencyMs = body.diskLatencyMs != null ? Number(body.diskLatencyMs) : null;
      const diskReadMbS = body.diskReadMbS != null ? Number(body.diskReadMbS) : null;
      const diskWriteMbS = body.diskWriteMbS != null ? Number(body.diskWriteMbS) : null;
      const cpuTempC = body.cpuTempC != null ? Number(body.cpuTempC) : null;
      const topProcess = body.topProcess ? String(body.topProcess).slice(0, 128) : null;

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
          machineId,
          hostname,
          os,
          cpuPct,
          ramPct,
          ramUsedMb,
          ramTotalMb,
          load1,
          diskLatencyMs,
          diskReadMbS,
          diskWriteMbS,
          cpuTempC,
          topProcess,
          now,
        )
        .run();

      const anomaly = body.anomaly as Record<string, unknown> | undefined;
      if (anomaly && typeof anomaly.message === "string") {
        await env.DB.prepare(
          `INSERT INTO fleet_anomalies (machine_id, hostname, ts, kind, severity, value, message)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
          .bind(
            machineId,
            hostname,
            Number(anomaly.ts ?? now),
            String(anomaly.kind ?? "unknown").slice(0, 64),
            String(anomaly.severity ?? "warning").slice(0, 32),
            Number(anomaly.value ?? 0),
            String(anomaly.message).slice(0, 500),
          )
          .run();
      }

      return jsonResponse({ ok: true, ts: now });
    }

    if (request.method === "GET" && url.pathname === "/api/fleet") {
      return jsonResponse(await getFleetSnapshot(env));
    }

    if (request.method === "POST" && url.pathname === "/mcp") {
      const rpc = (await request.json()) as {
        id?: unknown;
        method?: string;
        params?: { name?: string };
      };
      const id = rpc.id ?? null;
      if (rpc.method === "initialize") {
        return jsonResponse({
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: "2025-06-18",
            capabilities: { tools: { listChanged: false } },
            serverInfo: { name: "blackbox-fleet", version: "0.1.0" },
          },
        });
      }
      if (rpc.method === "ping") {
        return jsonResponse({ jsonrpc: "2.0", id, result: {} });
      }
      if (rpc.method === "tools/list") {
        return jsonResponse({
          jsonrpc: "2.0",
          id,
          result: {
            tools: [
              {
                name: "get_fleet_status",
                description: "Live status of every linked Windows PC and Linux VPS.",
                inputSchema: { type: "object", properties: {} },
              },
              {
                name: "get_fleet_anomalies",
                description: "Recent anomalies across the entire BlackBox fleet.",
                inputSchema: { type: "object", properties: {} },
              },
            ],
          },
        });
      }
      if (rpc.method === "tools/call") {
        const snapshot = await getFleetSnapshot(env);
        const payload =
          rpc.params?.name === "get_fleet_anomalies"
            ? { anomalies: snapshot.anomalies }
            : { machines: snapshot.machines };
        return jsonResponse({
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(payload) }] },
        });
      }
      return jsonResponse({
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: "Method not found" },
      });
    }

    return jsonResponse({ error: "not found" }, 404);
  },
};
