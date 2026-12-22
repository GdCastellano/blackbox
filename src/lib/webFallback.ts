import type { UnlistenFn } from "@tauri-apps/api/event";
import type {
  AlertStatus,
  AlertSuppression,
  AlertTestResult,
  Anomaly,
  AnomalyAnalysis,
  AnomalyChange,
  BatteryThermalReport,
  HardwareProfile,
  Incident,
  IncidentDetail,
  LearnedRule,
  LiveSnapshot,
  McpStatus,
  ProcessInspectionResult,
  ProcessUsage,
  RuntimeInfo,
  Sample,
  SensorHelperStatus,
  SensorHistory,
  SensorSnapshot,
  Settings,
  SpeedTestResult,
  TelemetryRange,
  TickPayload,
} from "./types";

let sampleSeq = 1000;
const sessionStartedAt = Date.now() - 45 * 60 * 1000;

function makeSample(ts: number, idx: number): Sample {
  const wave = Math.sin(idx / 7);
  const cpuPct = Math.max(8, Math.min(94, 28 + wave * 14 + ((idx * 13) % 7)));
  const ramPct = Math.max(42, Math.min(82, 58 + Math.cos(idx / 11) * 4));
  const diskLat = Math.max(0.4, 1.8 + Math.abs(Math.sin(idx / 5)) * 4.5);
  return {
    id: ++sampleSeq,
    sessionId: 1,
    ts,
    cpuPct: Number(cpuPct.toFixed(1)),
    cpuFreqMhz: 3250,
    ramUsedGb: Number(((ramPct / 100) * 16).toFixed(2)),
    ramPct: Number(ramPct.toFixed(1)),
    commitUsedGb: 11.4,
    commitPct: 62.0,
    diskLatencyMs: Number(diskLat.toFixed(1)),
    diskReadLatencyMs: Number((diskLat * 0.6).toFixed(1)),
    diskWriteLatencyMs: Number((diskLat * 0.4).toFixed(1)),
    diskQueueLength: 0.3,
    diskReadMbS: Number((2.4 + Math.abs(wave) * 8).toFixed(1)),
    diskWriteMbS: Number((1.1 + Math.abs(Math.cos(idx / 4)) * 5).toFixed(1)),
    diskBusyPct: Number((6 + Math.abs(wave) * 14).toFixed(1)),
    cpuTempC: Number((58 + wave * 6).toFixed(1)),
    ssdTempC: 41.0,
    fanRpm: Math.round(2450 + wave * 320),
    acOnline: true,
  };
}

function makeProcesses(idx: number): ProcessUsage[] {
  const jitter = (idx % 5) * 0.6;
  return [
    { pid: 4120, name: "chrome.exe", cpuPct: Number((11.4 + jitter).toFixed(1)), ramMb: 1840, diskReadMbS: 0.8, diskWriteMbS: 0.4, rankCpu: 1, rankIo: 2 },
    { pid: 8824, name: "Code.exe", cpuPct: Number((7.2 + jitter * 0.5).toFixed(1)), ramMb: 1290, diskReadMbS: 1.4, diskWriteMbS: 0.9, rankCpu: 2, rankIo: 1 },
    { pid: 1904, name: "blackbox.exe", cpuPct: 1.4, ramMb: 48, diskReadMbS: 0.1, diskWriteMbS: 0.2, rankCpu: 3, rankIo: 4 },
    { pid: 6102, name: "MsMpEng.exe", cpuPct: 2.1, ramMb: 310, diskReadMbS: 0.6, diskWriteMbS: 0.1, rankCpu: 4, rankIo: 3 },
    { pid: 3308, name: "dwm.exe", cpuPct: 1.8, ramMb: 145, diskReadMbS: 0.0, diskWriteMbS: 0.0, rankCpu: 5, rankIo: null },
  ];
}

let cachedHistory: Sample[] = [];
function ensureHistory(windowSecs: number): Sample[] {
  if (cachedHistory.length === 0) {
    const now = Date.now();
    const count = Math.min(120, Math.max(30, windowSecs));
    for (let i = count; i >= 1; i--) {
      cachedHistory.push(makeSample(now - i * 1000, count - i));
    }
  }
  return cachedHistory;
}

const defaultSettings: Settings = {
  ssdLatencyMs: 200,
  ssdLatencyCriticalMs: 500,
  ssdThroughputCeilingMbS: 50,
  ssdSustainedSecs: 5,
  cpuPctThreshold: 90,
  cpuCriticalPct: 97,
  cpuSustainedSecs: 15,
  ramPctThreshold: 88,
  ramCriticalPct: 95,
  ramSustainedSecs: 15,
  tempWarnC: 85,
  tempCriticalC: 95,
  tempSustainedSecs: 10,
  fanLoadPctThreshold: 75,
  fanLoadSustainedSecs: 15,
  throttleCpuPctThreshold: 60,
  throttleFreqRatio: 0.65,
  throttleSustainedSecs: 15,
  retentionDays: 7,
  mcpEnabled: true,
  mcpPort: 47821,
  alertsEnabled: false,
  alertWebhookUrl: "",
  alertWebhookSecret: "",
  alertMinSeverity: "warning",
  alertCooldownSecs: 300,
  alertMaxPerHour: 12,
  language: "es",
} as unknown as Settings;

let currentSettings: Settings = { ...defaultSettings };

const sampleAnomalies: Anomaly[] = [
  {
    id: 101,
    sessionId: 1,
    kind: "ssd_latency",
    severity: "warning",
    startedAt: Date.now() - 18 * 60 * 1000,
    peakAt: Date.now() - 17 * 60 * 1000,
    endedAt: Date.now() - 16 * 60 * 1000,
    peakValue: 248.4,
    threshold: 200,
    unit: "ms",
    corroborationRatio: 1.4,
    message: "Latencia SSD elevada (248 ms) con bajo throughput",
    topProcessName: "MsMpEng.exe",
    context: {},
  } as unknown as Anomaly,
];

export const webFallbackApi = {
  runtimeInfo: async (): Promise<RuntimeInfo> =>
    ({
      version: "0.6.0",
      sessionId: 1,
      sessionStartedAt,
      dbPath: "browser-preview://memory",
      os: "Windows 11 (Vista Web)",
      hostname: "BLACKBOX-WEB",
      cpuCores: 8,
      ramTotalGb: 16,
      sensorProvider: "Web Preview",
    }) as unknown as RuntimeInfo,

  liveSnapshot: async (windowSecs = 120): Promise<LiveSnapshot> => {
    const history = ensureHistory(windowSecs);
    const latestSample = history[history.length - 1];
    return {
      session: {
        id: 1,
        startedAt: sessionStartedAt,
        endedAt: null,
        lastHeartbeatAt: latestSample.ts,
        status: "ACTIVE",
        appVersion: "0.6.0",
        cpuCores: 8,
        ramTotalGb: 16,
        osBootTime: sessionStartedAt - 3600_000,
      },
      latest: {
        sample: latestSample,
        topProcesses: makeProcesses(history.length),
        diskUsedPct: 86.5,
        network: { rxMbps: 0.12, txMbps: 0.04, latencyMs: 42, jitterMs: 3.2, lossPct: 0 },
      },
      history,
    };
  },

  listAnomalies: async (): Promise<Anomaly[]> => sampleAnomalies,
  listIncidents: async (): Promise<Incident[]> => [],
  incidentDetail: async (): Promise<IncidentDetail> => {
    throw new Error("Sin incidentes en modo vista previa web");
  },
  getSettings: async (): Promise<Settings> => currentSettings,
  updateSettings: async (settings: Settings): Promise<Settings> => {
    currentSettings = { ...settings };
    return currentSettings;
  },
  getAutostart: async (): Promise<boolean> => false,
  setAutostart: async (enabled: boolean): Promise<boolean> => enabled,
  exportIncident: async (): Promise<string> => "",
  mcpStatus: async (): Promise<McpStatus> =>
    ({
      enabled: true,
      running: true,
      url: "http://127.0.0.1:47821/mcp",
      port: 47821,
      toolCount: 10,
    }) as unknown as McpStatus,
  alertStatus: async (): Promise<AlertStatus> =>
    ({ pending: 0, failed: 0, sentLastHour: 0, lastSentAt: null, lastError: null }) as unknown as AlertStatus,
  sendTestAlert: async (): Promise<AlertTestResult> =>
    ({ ok: true, statusCode: 200, message: "Simulado en vista web" }) as unknown as AlertTestResult,
  recordFeedback: async (): Promise<LearnedRule> =>
    ({ id: 1, kind: "ssd_latency", processName: "MsMpEng.exe", verdict: "benign", enabled: true }) as unknown as LearnedRule,
  listLearnedRules: async (): Promise<LearnedRule[]> => [],
  setLearnedRuleEnabled: async (): Promise<boolean> => true,
  deleteLearnedRule: async (): Promise<boolean> => true,
  listSuppressions: async (): Promise<AlertSuppression[]> => [],
  sensorSnapshot: async (): Promise<SensorSnapshot> =>
    ({
      provider: "Web Preview",
      available: true,
      sampledAt: Date.now(),
      values: [
        { key: "cpu_package_power_w", name: "CPU Package", category: "Power", unit: "W", value: 14.2 },
        { key: "cpu_core_clock_mhz", name: "CPU Clock", category: "Clock", unit: "MHz", value: 3250 },
        { key: "gpu_load_pct", name: "GPU Load", category: "Load", unit: "%", value: 18 },
        { key: "battery_charge_pct", name: "Batería", category: "Level", unit: "%", value: 84 },
      ],
    }) as unknown as SensorSnapshot,
  batteryThermalReport: async (): Promise<BatteryThermalReport> =>
    ({
      hours: 24,
      battery: {
        designCapacityMwh: 41000,
        fullChargeCapacityMwh: 36800,
        healthPct: 89.8,
        wearPct: 10.2,
        cycleCount: 142,
        chargePct: 84,
        pluggedIn: true,
      },
      thermal: { avgCpuTempC: 59.4, maxCpuTempC: 76.2, maxSsdTempC: 44.0, throttleEvents: 0 },
      trends: [],
    }) as unknown as BatteryThermalReport,
  inspectProcess: async (pid?: number | null, name?: string | null): Promise<ProcessInspectionResult> =>
    ({
      pid: pid ?? 0,
      name: name ?? "unknown",
      executablePath: null,
      signed: null,
      publisher: null,
      history: [],
    }) as unknown as ProcessInspectionResult,
  telemetryRange: async (fromMs: number, toMs: number): Promise<TelemetryRange> => {
    const samples = ensureHistory(120);
    return { fromMs, toMs, samples, totalSamples: samples.length };
  },
  sampleProcesses: async (): Promise<ProcessUsage[]> => makeProcesses(1),
  createBookmark: async (): Promise<Incident> =>
    ({
      id: Date.now(),
      sessionId: 1,
      kind: "bookmark",
      detectedAt: Date.now(),
      summary: "Marcador creado en vista web",
    }) as unknown as Incident,
  listAnomalyAnalyses: async (): Promise<AnomalyAnalysis[]> => [],
  requestHermesAnalysis: async (): Promise<AlertTestResult> =>
    ({ ok: true, statusCode: 200, message: "Disponible en la app de escritorio" }) as unknown as AlertTestResult,
  hardwareProfile: async (): Promise<HardwareProfile> =>
    ({
      model: "Dell Inspiron / Laptop",
      cpuName: "Intel Core i5 / i7",
      cpuCores: 8,
      ramTotalGb: 16,
      ramBrand: "SK Hynix / Kingston",
      ssdModel: "Kingston NV2 500GB NVMe",
      ssdBrand: "Kingston",
      gpuName: "Intel Iris Xe Graphics",
      osVersion: "Windows 11",
    }) as unknown as HardwareProfile,
  setTrayLanguage: async (): Promise<void> => {},
  toggleWidget: async (): Promise<boolean> => false,
  setWidgetClickThrough: async (): Promise<boolean> => false,
  openMainWindow: async (): Promise<void> => {},
  recordSpeedTest: async (result: {
    downMbps: number;
    upMbps: number;
    latencyMs?: number | null;
    jitterMs?: number | null;
    lossPct?: number | null;
  }): Promise<SpeedTestResult> =>
    ({
      id: Date.now(),
      ts: Date.now(),
      downMbps: result.downMbps,
      upMbps: result.upMbps,
      latencyMs: result.latencyMs ?? null,
      jitterMs: result.jitterMs ?? null,
      lossPct: result.lossPct ?? null,
    }) as SpeedTestResult,
  getLastSpeedTest: async (): Promise<SpeedTestResult | null> => null,
  sensorHistory: async (windowSecs = 900): Promise<SensorHistory> =>
    ({
      windowSecs,
      fromTs: Date.now() - windowSecs * 1000,
      toTs: Date.now(),
      sensors: [],
    }) as SensorHistory,
  getSensorHelperStatus: async (): Promise<SensorHelperStatus> =>
    ({
      available: false,
      installed: false,
      running: false,
      driverReady: false,
      version: null,
      pawnioVersion: null,
    }) as SensorHelperStatus,
  installSensorHelper: async (): Promise<SensorHelperStatus> => {
    throw new Error("Disponible en la app de escritorio");
  },
};

export function webOnTick(handler: (payload: TickPayload) => void): Promise<UnlistenFn> {
  let idx = cachedHistory.length;
  const timer = window.setInterval(() => {
    idx += 1;
    const sample = makeSample(Date.now(), idx);
    cachedHistory = [...cachedHistory, sample].slice(-120);
    handler({
      sample,
      topProcesses: makeProcesses(idx),
      diskUsedPct: 86.5,
      network: { rxMbps: 0.12, txMbps: 0.04, latencyMs: 42, jitterMs: 3.2, lossPct: 0 },
    });
  }, 1000);
  return Promise.resolve(() => window.clearInterval(timer));
}

export function webOnAnomaly(_handler: (change: AnomalyChange) => void): Promise<UnlistenFn> {
  return Promise.resolve(() => {});
}
