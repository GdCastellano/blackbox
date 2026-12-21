/**
 * Webview-side throughput measurement against Cloudflare's public speed-test
 * endpoints. Latency, jitter and loss are intentionally not probed here: the
 * desktop sampler measures them over TCP every second and the panel copies
 * the live values into the persisted result when available.
 */

const DOWNLOAD_URL = "https://speed.cloudflare.com/__down?bytes=";
const UPLOAD_URL = "https://speed.cloudflare.com/__up";
const DOWNLOAD_BYTES = 10_000_000;
const UPLOAD_BYTES = 2_000_000;
const DOWNLOAD_BUDGET_MS = 8_000;
const PHASE_TIMEOUT_MS = 12_000;

export interface SpeedTestMeasurement {
  downMbps: number;
  upMbps: number;
}

interface Phase {
  signal: AbortSignal;
  cleanup: () => void;
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function toMbps(bytes: number, elapsedMs: number): number {
  if (elapsedMs <= 0) throw new Error("speed test phase took no measurable time");
  const mbps = round2((bytes * 8) / (elapsedMs / 1000) / 1_000_000);
  if (!Number.isFinite(mbps)) throw new Error("speed test produced a non-finite rate");
  return mbps;
}

function startPhase(externalSignal?: AbortSignal): Phase {
  const controller = new AbortController();
  const abort = () => controller.abort();
  if (externalSignal?.aborted) controller.abort();
  else externalSignal?.addEventListener("abort", abort, { once: true });
  const timer = window.setTimeout(abort, PHASE_TIMEOUT_MS);
  return {
    signal: controller.signal,
    cleanup: () => {
      window.clearTimeout(timer);
      externalSignal?.removeEventListener("abort", abort);
    },
  };
}

async function measureDownloadMbps(externalSignal?: AbortSignal): Promise<number> {
  const phase = startPhase(externalSignal);
  const started = performance.now();
  try {
    const response = await fetch(`${DOWNLOAD_URL}${DOWNLOAD_BYTES}`, {
      cache: "no-store",
      signal: phase.signal,
    });
    if (!response.ok) throw new Error(`download HTTP ${response.status}`);
    if (!response.body) throw new Error("download stream unavailable");
    const reader = response.body.getReader();
    let bytes = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        bytes += value?.byteLength ?? 0;
        if (performance.now() - started >= DOWNLOAD_BUDGET_MS) {
          await reader.cancel().catch(() => {});
          break;
        }
      }
    } catch (error) {
      // Timing out after receiving bytes still yields a valid lower-bound
      // sample; aborting before the first byte is a real failure.
      if (bytes === 0) throw error;
    }
    if (bytes === 0) throw new Error("download received no data");
    return toMbps(bytes, performance.now() - started);
  } finally {
    phase.cleanup();
  }
}

async function measureUploadMbps(externalSignal?: AbortSignal): Promise<number> {
  const phase = startPhase(externalSignal);
  const payload = new Uint8Array(UPLOAD_BYTES);
  const started = performance.now();
  try {
    const response = await fetch(UPLOAD_URL, {
      method: "POST",
      body: payload,
      cache: "no-store",
      signal: phase.signal,
    });
    if (!response.ok) throw new Error(`upload HTTP ${response.status}`);
    await response.arrayBuffer().catch(() => {});
    return toMbps(payload.byteLength, performance.now() - started);
  } finally {
    phase.cleanup();
  }
}

export async function runSpeedTest(signal?: AbortSignal): Promise<SpeedTestMeasurement> {
  const downMbps = await measureDownloadMbps(signal);
  if (signal?.aborted) throw new DOMException("Speed test aborted", "AbortError");
  const upMbps = await measureUploadMbps(signal);
  return { downMbps, upMbps };
}
