/**
 * Pure helpers for the BlackBox Fleet Worker: auth, payload validation,
 * PWA manifest/service-worker assets and the MCP JSON-RPC dispatcher.
 * Kept out of index.ts so the Worker entrypoint only exports the fetch handler.
 */

export const ANOMALY_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function finiteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

export function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function isAuthorized(request: Request, env: { HUB_SECRET?: string }): boolean {
  const expected = env.HUB_SECRET?.trim();
  if (!expected) return false;
  const headerToken = request.headers.get("X-BlackBox-Token")?.trim();
  const auth = request.headers.get("Authorization")?.trim();
  const bearer = auth?.startsWith("Bearer ") ? auth.slice(7).trim() : null;
  const provided = headerToken || bearer || "";
  return provided.length > 0 && timingSafeEqual(provided, expected);
}

export function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

export const MANIFEST = {
  id: "/",
  name: "BlackBox Fleet",
  short_name: "BlackBox",
  description: "Monitor privado de tu laptop y tus VPS (BYOH, 100% tuyo).",
  start_url: "/",
  scope: "/",
  display: "standalone",
  background_color: "#09090b",
  theme_color: "#09090b",
  icons: [
    { src: "/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
    { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
    { src: "/icon-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
  ],
};

export const SW_JS = `const CACHE_NAME = "blackbox-hub-v1";
self.addEventListener("install", () => {
  self.skipWaiting();
});
self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});
self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET") return;
  event.respondWith(fetch(event.request));
});
`;
export interface FleetSnapshot {
  machines: unknown[];
  anomalies: unknown[];
}

export interface ParsedAnomaly {
  ts: number;
  kind: string;
  severity: string;
  value: number;
  message: string;
}

export interface ParsedIngest {
  machineId: string;
  hostname: string;
  os: string;
  cpuPct: number;
  ramPct: number;
  ramUsedMb: number;
  ramTotalMb: number;
  load1: number | null;
  diskLatencyMs: number | null;
  diskReadMbS: number | null;
  diskWriteMbS: number | null;
  cpuTempC: number | null;
  topProcess: string | null;
  anomaly: ParsedAnomaly | null;
}

export type IngestParse = { ok: true; data: ParsedIngest } | { ok: false; error: string };

export function parseIngest(body: unknown, now: number): IngestParse {
  if (!isRecord(body)) {
    return { ok: false, error: "body must be a JSON object" };
  }
  const required = ["cpuPct", "ramPct", "ramUsedMb", "ramTotalMb"] as const;
  const optional = ["load1", "diskLatencyMs", "diskReadMbS", "diskWriteMbS", "cpuTempC"] as const;
  const nums: Record<string, number | null> = {};
  for (const field of required) {
    const raw = body[field];
    if (raw === undefined || raw === null) {
      nums[field] = 0;
    } else if (finiteNumber(raw)) {
      nums[field] = raw;
    } else {
      return { ok: false, error: `${field} must be a finite number` };
    }
  }
  for (const field of optional) {
    const raw = body[field];
    if (raw === undefined || raw === null) {
      nums[field] = null;
    } else if (finiteNumber(raw)) {
      nums[field] = raw;
    } else {
      return { ok: false, error: `${field} must be a finite number` };
    }
  }

  const text = (value: unknown, fallback: string, max: number): string => {
    if (value === undefined || value === null) return fallback;
    const s = String(value).trim();
    return (s || fallback).slice(0, max);
  };
  const hasText = (value: unknown): boolean =>
    value !== undefined && value !== null && String(value).trim() !== "";
  const identity = hasText(body.machineId) ? body.machineId : body.hostname;
  if (!hasText(identity)) {
    return { ok: false, error: "machineId or hostname is required" };
  }
  const machineId = text(identity, "unknown", 128);
  const hostname = text(body.hostname, machineId, 128);
  const os = text(body.os, "linux", 32);
  const topProcess =
    body.topProcess === undefined || body.topProcess === null
      ? null
      : String(body.topProcess).trim().slice(0, 128) || null;

  let anomaly: ParsedAnomaly | null = null;
  if (isRecord(body.anomaly) && typeof body.anomaly.message === "string") {
    const raw = body.anomaly;
    const ts = raw.ts === undefined || raw.ts === null ? now : raw.ts;
    const value = raw.value === undefined || raw.value === null ? 0 : raw.value;
    if (!finiteNumber(ts)) return { ok: false, error: "anomaly.ts must be a finite number" };
    if (!finiteNumber(value)) return { ok: false, error: "anomaly.value must be a finite number" };
    anomaly = {
      ts,
      kind: String(raw.kind ?? "unknown").slice(0, 64),
      severity: String(raw.severity ?? "warning").slice(0, 32),
      value,
      message: raw.message.slice(0, 500),
    };
  }

  return {
    ok: true,
    data: {
      machineId,
      hostname,
      os,
      cpuPct: nums.cpuPct as number,
      ramPct: nums.ramPct as number,
      ramUsedMb: nums.ramUsedMb as number,
      ramTotalMb: nums.ramTotalMb as number,
      load1: nums.load1,
      diskLatencyMs: nums.diskLatencyMs,
      diskReadMbS: nums.diskReadMbS,
      diskWriteMbS: nums.diskWriteMbS,
      cpuTempC: nums.cpuTempC,
      topProcess,
      anomaly,
    },
  };
}

export async function handleMcpRpc(
  rpc: unknown,
  snapshot: () => Promise<FleetSnapshot>,
): Promise<Response> {
  if (!isRecord(rpc)) {
    return jsonResponse({ error: "invalid JSON-RPC request" }, 400);
  }
  if (!Object.prototype.hasOwnProperty.call(rpc, "id")) {
    // JSON-RPC notification (e.g. notifications/initialized): 202 with no body.
    return new Response(null, { status: 202 });
  }
  const id = rpc.id ?? null;
  const method = typeof rpc.method === "string" ? rpc.method : "";
  const params = isRecord(rpc.params) ? rpc.params : {};

  if (method === "initialize") {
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
  if (method === "ping") {
    return jsonResponse({ jsonrpc: "2.0", id, result: {} });
  }
  if (method === "tools/list") {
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
  if (method === "tools/call") {
    const name = typeof params.name === "string" ? params.name : "";
    if (name !== "get_fleet_status" && name !== "get_fleet_anomalies") {
      return jsonResponse({
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown tool: ${name}` },
      });
    }
    const data = await snapshot();
    const payload = name === "get_fleet_anomalies" ? { anomalies: data.anomalies } : { machines: data.machines };
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: { content: [{ type: "text", text: JSON.stringify(payload) }] },
    });
  }
  return jsonResponse({
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  });
}
