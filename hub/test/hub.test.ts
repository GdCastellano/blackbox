import test from "node:test";
import assert from "node:assert/strict";

import {
  MANIFEST,
  SW_JS,
  handleMcpRpc,
  isAuthorized,
  parseIngest,
  timingSafeEqual,
  type FleetSnapshot,
} from "../src/lib.ts";

const NOW = 1_800_000_000_000;

function snapshot(): FleetSnapshot {
  return {
    machines: [{ machineId: "vps-1", cpuPct: 42 }],
    anomalies: [{ id: 1, message: "CPU spike" }],
  };
}

test("parseIngest rejects non-object bodies", () => {
  for (const body of [null, [], ["vps-1"], "vps-1", 42, true]) {
    const res = parseIngest(body, NOW);
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error, "body must be a JSON object");
  }
});

test("parseIngest applies defaults for a minimal heartbeat", () => {
  const res = parseIngest({ hostname: "vps-1", cpuPct: 18.4, ramPct: 42.1 }, NOW);
  assert.equal(res.ok, true);
  if (!res.ok) return;
  assert.deepEqual(res.data, {
    machineId: "vps-1",
    hostname: "vps-1",
    os: "linux",
    cpuPct: 18.4,
    ramPct: 42.1,
    ramUsedMb: 0,
    ramTotalMb: 0,
    load1: null,
    diskLatencyMs: null,
    diskReadMbS: null,
    diskWriteMbS: null,
    cpuTempC: null,
    topProcess: null,
    anomaly: null,
  });
});

test("parseIngest trims text, falls back on blanks and truncates", () => {
  const ok = parseIngest(
    { machineId: "  ", hostname: "  vps-1  ", os: "  ", topProcess: "  node  ", cpuTempC: 61.5 },
    NOW,
  );
  assert.equal(ok.ok, true);
  if (!ok.ok) return;
  assert.equal(ok.data.machineId, "vps-1");
  assert.equal(ok.data.hostname, "vps-1");
  assert.equal(ok.data.os, "linux");
  assert.equal(ok.data.topProcess, "node");
  assert.equal(ok.data.cpuTempC, 61.5);

  for (const blank of [{ hostname: "   " }, {}, { machineId: "", hostname: "  " }]) {
    const res = parseIngest(blank, NOW);
    assert.equal(res.ok, false);
    if (!res.ok) assert.equal(res.error, "machineId or hostname is required");
  }

  const long = parseIngest({ hostname: "h".repeat(200) }, NOW);
  assert.equal(long.ok, true);
  if (long.ok) {
    assert.equal(long.data.machineId.length, 128);
    assert.equal(long.data.hostname.length, 128);
  }
});

test("parseIngest rejects non-finite or non-numeric metrics instead of failing in D1", () => {
  for (const field of [
    "cpuPct",
    "ramPct",
    "ramUsedMb",
    "ramTotalMb",
    "load1",
    "diskLatencyMs",
    "diskReadMbS",
    "diskWriteMbS",
    "cpuTempC",
  ]) {
    for (const bad of ["abc", Number.NaN, Number.POSITIVE_INFINITY, {}, true]) {
      const res = parseIngest({ hostname: "vps-1", [field]: bad }, NOW);
      assert.equal(res.ok, false, `${field}=${String(bad)} must be rejected`);
      if (!res.ok) assert.equal(res.error, `${field} must be a finite number`);
    }
  }
  const res = parseIngest({ hostname: "vps-1", cpuPct: null, load1: null }, NOW);
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.equal(res.data.cpuPct, 0);
    assert.equal(res.data.load1, null);
  }
});

test("parseIngest validates and truncates anomaly payloads", () => {
  const ok = parseIngest(
    {
      hostname: "vps-1",
      anomaly: {
        ts: NOW - 1000,
        kind: "k".repeat(100),
        severity: "s".repeat(100),
        value: 91.2,
        message: "m".repeat(600),
      },
    },
    NOW,
  );
  assert.equal(ok.ok, true);
  if (!ok.ok || !ok.data.anomaly) return assert.fail("anomaly missing");
  assert.equal(ok.data.anomaly.ts, NOW - 1000);
  assert.equal(ok.data.anomaly.kind.length, 64);
  assert.equal(ok.data.anomaly.severity.length, 32);
  assert.equal(ok.data.anomaly.value, 91.2);
  assert.equal(ok.data.anomaly.message.length, 500);

  const defaults = parseIngest({ hostname: "vps-1", anomaly: { message: "CPU 95%" } }, NOW);
  assert.equal(defaults.ok, true);
  if (defaults.ok && defaults.data.anomaly) {
    assert.equal(defaults.data.anomaly.ts, NOW);
    assert.equal(defaults.data.anomaly.value, 0);
    assert.equal(defaults.data.anomaly.kind, "unknown");
    assert.equal(defaults.data.anomaly.severity, "warning");
  }

  for (const field of ["ts", "value"]) {
    const bad = parseIngest({ hostname: "vps-1", anomaly: { message: "x", [field]: "nan" } }, NOW);
    assert.equal(bad.ok, false);
    if (!bad.ok) assert.equal(bad.error, `anomaly.${field} must be a finite number`);
  }

  // Non-object anomalies or anomalies without a string message are ignored, as before.
  const ignored = parseIngest({ hostname: "vps-1", anomaly: "boom" }, NOW);
  assert.equal(ignored.ok, true);
  if (ignored.ok) assert.equal(ignored.data.anomaly, null);
  const noMessage = parseIngest({ hostname: "vps-1", anomaly: { ts: "bad", message: 42 } }, NOW);
  assert.equal(noMessage.ok, true);
  if (noMessage.ok) assert.equal(noMessage.data.anomaly, null);
});

test("handleMcpRpc rejects invalid bodies and acknowledges notifications", async () => {
  let calls = 0;
  const snap = async () => {
    calls++;
    return snapshot();
  };
  for (const bad of [null, [], "ping", 7]) {
    const res = await handleMcpRpc(bad, snap);
    assert.equal(res.status, 400);
    assert.deepEqual(await res.json(), { error: "invalid JSON-RPC request" });
  }
  const notification = await handleMcpRpc({ jsonrpc: "2.0", method: "notifications/initialized" }, snap);
  assert.equal(notification.status, 202);
  assert.equal(await notification.text(), "");
  assert.equal(calls, 0);
});

test("handleMcpRpc serves initialize, ping and tools/list", async () => {
  const init = await handleMcpRpc(
    { jsonrpc: "2.0", id: "init-1", method: "initialize", params: { protocolVersion: "2025-06-18" } },
    async () => snapshot(),
  );
  assert.equal(init.status, 200);
  const initBody = (await init.json()) as Record<string, any>;
  assert.equal(initBody.id, "init-1");
  assert.equal(initBody.result.protocolVersion, "2025-06-18");
  assert.equal(initBody.result.serverInfo.name, "blackbox-fleet");

  const ping = await handleMcpRpc({ jsonrpc: "2.0", id: 1, method: "ping" }, async () => snapshot());
  assert.deepEqual(await ping.json(), { jsonrpc: "2.0", id: 1, result: {} });

  const list = await handleMcpRpc({ jsonrpc: "2.0", id: 2, method: "tools/list" }, async () => snapshot());
  const listBody = (await list.json()) as Record<string, any>;
  assert.deepEqual(
    listBody.result.tools.map((tool: { name: string }) => tool.name),
    ["get_fleet_status", "get_fleet_anomalies"],
  );
});

test("handleMcpRpc dispatches known tools and rejects unknown ones", async () => {
  let calls = 0;
  const snap = async () => {
    calls++;
    return snapshot();
  };
  const status = await handleMcpRpc(
    { jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "get_fleet_status" } },
    snap,
  );
  const statusBody = (await status.json()) as Record<string, any>;
  assert.deepEqual(JSON.parse(statusBody.result.content[0].text), { machines: snapshot().machines });

  const anomalies = await handleMcpRpc(
    { jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "get_fleet_anomalies" } },
    snap,
  );
  const anomaliesBody = (await anomalies.json()) as Record<string, any>;
  assert.deepEqual(JSON.parse(anomaliesBody.result.content[0].text), { anomalies: snapshot().anomalies });
  assert.equal(calls, 2);

  for (const name of ["zzz_unknown", "", undefined]) {
    const unknown = await handleMcpRpc(
      { jsonrpc: "2.0", id: 12, method: "tools/call", params: { name } },
      snap,
    );
    const body = (await unknown.json()) as Record<string, any>;
    assert.equal(body.error.code, -32602);
    assert.match(body.error.message, /^Unknown tool: /);
    assert.equal(body.id, 12);
  }
  assert.equal(calls, 2, "unknown tools must not hit the snapshot");

  const missing = await handleMcpRpc(
    { jsonrpc: "2.0", id: 13, method: "tools/call", params: [] },
    snap,
  );
  const missingBody = (await missing.json()) as Record<string, any>;
  assert.equal(missingBody.error.code, -32602);

  const method = await handleMcpRpc({ jsonrpc: "2.0", id: 14, method: "resources/list" }, snap);
  const methodBody = (await method.json()) as Record<string, any>;
  assert.equal(methodBody.error.code, -32601);
  assert.equal(methodBody.error.message, "Method not found: resources/list");
});

test("isAuthorized accepts the configured secret via header or Bearer only", () => {
  const env = { HUB_SECRET: "test-secret-123" };
  const req = (headers: Record<string, string>) => new Request("http://hub/api/fleet", { headers });

  assert.equal(isAuthorized(req({ "X-BlackBox-Token": "test-secret-123" }), env), true);
  assert.equal(isAuthorized(req({ "X-BlackBox-Token": " test-secret-123 " }), env), true);
  assert.equal(isAuthorized(req({ Authorization: "Bearer test-secret-123" }), env), true);
  assert.equal(isAuthorized(req({ Authorization: "Bearer wrong" }), env), false);
  assert.equal(isAuthorized(req({ Authorization: "bearer test-secret-123" }), env), false);
  assert.equal(isAuthorized(req({}), env), false);
  assert.equal(isAuthorized(req({ "X-BlackBox-Token": "test-secret-123" }), {}), false);
  assert.equal(isAuthorized(req({ "X-BlackBox-Token": "test-secret-123" }), { HUB_SECRET: "  " }), false);
  assert.equal(timingSafeEqual("abc", "abc"), true);
  assert.equal(timingSafeEqual("abc", "abd"), false);
  assert.equal(timingSafeEqual("abc", "abcd"), false);
});

test("PWA manifest ships installable icons and the service worker has a fetch handler", () => {
  const sizes = MANIFEST.icons.map((icon) => `${icon.sizes}:${icon.type}:${icon.src}`);
  assert.ok(sizes.includes("192x192:image/png:/icon-192.png"));
  assert.ok(sizes.includes("512x512:image/png:/icon-512.png"));
  assert.ok(MANIFEST.icons.some((icon) => icon.purpose === "maskable"));
  assert.equal(MANIFEST.start_url, "/");
  assert.equal(MANIFEST.display, "standalone");
  assert.match(SW_JS, /addEventListener\("fetch"/);
});
