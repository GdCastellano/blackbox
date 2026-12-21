// Mirrors the Rust DTOs (all serialized as camelCase by serde).

export interface Sample {
  id: number;
  sessionId: number;
  ts: number;
  cpuPct: number;
  cpuFreqMhz: number | null;
  ramUsedGb: number;
  ramPct: number;
  commitUsedGb: number | null;
  commitPct: number | null;
  diskLatencyMs: number | null;
  diskReadLatencyMs: number | null;
  diskWriteLatencyMs: number | null;
  diskQueueLength: number | null;
  diskReadMbS: number | null;
  diskWriteMbS: number | null;
  diskBusyPct: number | null;
  cpuTempC: number | null;
  ssdTempC: number | null;
  fanRpm: number | null;
  acOnline: boolean | null;
}

export interface ProcessUsage {
  pid: number;
  name: string;
  cpuPct: number;
  ramMb: number;
  diskReadMbS: number;
  diskWriteMbS: number;
  rankCpu: number | null;
  rankIo: number | null;
}

export interface NetworkStats {
  rxMbps: number | null;
  txMbps: number | null;
  latencyMs: number | null;
  jitterMs: number | null;
  lossPct: number | null;
}

export interface SpeedTestResult {
  id: number;
  ts: number;
  downMbps: number;
  upMbps: number;
  latencyMs: number | null;
  jitterMs: number | null;
  lossPct: number | null;
}

export interface TickPayload {
  sample: Sample;
  topProcesses: ProcessUsage[];
  diskUsedPct: number | null;
  network: NetworkStats | null;
}

export type SessionStatus = "ACTIVE" | "CLEAN_SHUTDOWN" | "POSTMORTEM" | string;

export interface Session {
  id: number;
  startedAt: number;
  endedAt: number | null;
  lastHeartbeatAt: number;
  status: SessionStatus;
  appVersion: string;
  cpuCores: number;
  ramTotalGb: number;
  osBootTime: number | null;
}

export interface ContextProcess {
  pid: number;
  name: string;
  cpuPct: number;
  ramMb: number;
  diskReadMbS: number;
  diskWriteMbS: number;
}

export interface AnomalyContext {
  cpuPct?: number;
  cpuFreqMhz?: number | null;
  ramPct?: number;
  ramUsedGb?: number;
  commitPct?: number | null;
  diskLatencyMs?: number | null;
  diskReadLatencyMs?: number | null;
  diskWriteLatencyMs?: number | null;
  diskQueueLength?: number | null;
  diskReadMbS?: number | null;
  diskWriteMbS?: number | null;
  diskBusyPct?: number | null;
  throughputMbS?: number;
  cpuTempC?: number | null;
  ssdTempC?: number | null;
  fanRpm?: number | null;
  acOnline?: boolean | null;
  topProcess?: ContextProcess | null;
  topProcesses?: ContextProcess[];
}

export type AnomalyKind =
  | "ssd_latency"
  | "cpu_sustained"
  | "ram_pressure"
  | "thermal"
  | "fan_load"
  | "cpu_throttle"
  | "crypto_mining";
export type AnomalySeverity = "warning" | "critical";

export interface Anomaly {
  id: number;
  sessionId: number;
  kind: AnomalyKind | string;
  severity: AnomalySeverity | string;
  startedAt: number;
  peakAt: number;
  endedAt: number | null;
  value: number;
  threshold: number;
  unit: string;
  score: number;
  message: string;
  topProcessName: string | null;
  topProcessPid: number | null;
  sampleId: number | null;
  context: AnomalyContext | null;
}

export type AnomalyChangeAction = "created" | "updated" | "closed";

export interface AnomalyChange {
  action: AnomalyChangeAction;
  anomaly: Anomaly;
}

export interface AnomalyFilter {
  kind?: string | null;
  severity?: string | null;
  sinceMs?: number | null;
  untilMs?: number | null;
  limit?: number | null;
}

export interface IncidentPeaks {
  cpuPct?: number | null;
  ramPct?: number | null;
  diskLatencyMs?: number | null;
  diskQueueLength?: number | null;
  temperatureC?: number | null;
}

export interface IncidentPowerChange {
  from: "ac" | "battery";
  to: "ac" | "battery";
  at: number;
  beforeLastHeartbeatMs: number;
}

export interface IncidentPowerSource {
  atHeartbeat: "ac" | "battery" | null;
  lastChange: IncidentPowerChange | null;
}

export interface IncidentSummary {
  sampleCount?: number;
  windowSeconds?: number;
  downtimeMs?: number;
  lastSample?: Sample | null;
  topProcessesAtHeartbeat?: ContextProcess[];
  powerSource?: IncidentPowerSource | null;
  peaks?: IncidentPeaks;
}

export interface Incident {
  id: number;
  sessionId: number;
  detectedAt: number;
  lastHeartbeatAt: number;
  windowStartAt: number;
  kind: string;
  headline: string;
  summary: IncidentSummary | null;
  createdAt: number;
}

export interface IncidentEvent {
  id: number;
  incidentId: number;
  ts: number;
  logName: string;
  provider: string;
  eventId: number;
  level: number;
  recordId: number | null;
  scope: string;
  message: string;
}

export interface IncidentProcess {
  ts: number;
  pid: number;
  name: string;
  cpuPct: number;
  ramMb: number;
  diskReadMbS: number;
  diskWriteMbS: number;
  rankCpu: number | null;
  rankIo: number | null;
}

export interface IncidentDetail {
  incident: Incident;
  samples: Sample[];
  topProcesses: IncidentProcess[];
  events: IncidentEvent[];
}

export interface LiveSnapshot {
  session: Session;
  latest: TickPayload | null;
  history: Sample[];
}

export interface RuntimeInfo {
  appVersion: string;
  dbPath: string;
  sessionId: number;
  startedAt: number;
  sensorUnavailableMessage: string;
}

export interface McpStatus {
  enabled: boolean;
  running: boolean;
  address: string | null;
  port: number;
  lastError: string | null;
}

export interface SensorHelperStatus {
  available: boolean;
  installed: boolean;
  running: boolean;
  driverReady: boolean;
  version: string | null;
  pawnioVersion: string | null;
}

export interface Settings {
  collectorIntervalMs: number;
  ssdLatencyMs: number;
  ssdThroughputCeilingMbS: number;
  ssdLatencyCriticalMs: number;
  ssdSustainedSeconds: number;
  cpuSustainedPct: number;
  cpuSustainedSeconds: number;
  cpuCriticalPct: number;
  ramPressurePct: number;
  ramCriticalPct: number;
  thermalLimitC: number;
  thermalCriticalC: number;
  thermalSustainedSeconds: number;
  fanLoadCpuPct: number;
  fanLoadWindowSeconds: number;
  cpuThrottleLoadPct: number;
  cpuThrottleMaxMhz: number;
  cpuThrottleSeconds: number;
  cryptoMiningCpuPct: number;
  cryptoMiningSeconds: number;
  retentionTelemetryHours: number;
  retentionAnomaliesDays: number;
  retentionIncidentsDays: number;
  postmortemWindowSeconds: number;
  postmortemEventWindowSeconds: number;
  mcpEnabled: boolean;
  mcpPort: number;
  autostartStartMinimized: boolean;
  hermesAlertsEnabled: boolean;
  hermesAlertsUrl: string;
  hermesAlertsSecret: string;
  hermesAlertsMinSeverity: "warning" | "critical";
  hermesAlertsCooldownSeconds: number;
  hermesAlertsMaxPerHour: number;
  hudItems: string[];
  liveMonitorItems: string[];
  liveMonitorExtras: string[];
}

export interface StatBlock {
  min?: number;
  avg?: number;
  max?: number;
  count?: number;
  latest?: number;
}

export interface HealthEpisode {
  id: number;
  startedAt: number;
  startedLocal: string;
  peakAt?: number;
  endedAt: number | null;
  endedLocal?: string | null;
  durationSeconds: number;
  minClockMhz?: number;
  thresholdMhz?: number;
  avgCpuPct?: number;
  thresholdPct?: number;
  topProcess: string | null;
  message?: string;
}

export interface HourlyTrendPoint {
  hour: string;
  hourStart: number;
  min: number;
  avg: number;
  max: number;
  n: number;
}

export interface BatteryThermalReport {
  windowHours: number;
  sinceLocal: string;
  generatedAt: number;
  generatedLocal: string;
  battery: {
    chargePct?: number;
    degradationPct?: number;
    healthPct?: number;
    remainingMwh?: number;
    fullyChargedMwh?: number;
    designedMwh?: number;
    powerW?: number;
    voltageV?: number;
    degradationUpdatedLocal?: string;
    window?: {
      chargeMinPct?: number;
      chargeMaxPct?: number;
      degradationMinPct?: number;
      degradationMaxPct?: number;
    };
  };
  thermal: {
    cpuPackageTempC?: StatBlock;
    cpuPackagePowerW?: StatBlock;
    cpuPlatformPowerW?: StatBlock;
    cpuCoreClockMhz?: StatBlock;
    gpuLoadPct?: StatBlock;
    gpuPowerW?: StatBlock;
    cpuTempSamplesC?: StatBlock;
    hotSamples?: number;
    thermalLimitC?: number;
  };
  throttle: { count: number; totalSeconds: number; episodes: HealthEpisode[] };
  fanLoad: { count: number; totalSeconds: number; recent: HealthEpisode[] };
  trend: Record<string, HourlyTrendPoint[]>;
  trendNote?: string;
  topOffenders?: TopOffender[];
  sleepDrain?: SleepDrainReport;
}

export interface TopOffender {
  processName: string;
  count: number;
  criticalCount: number;
  maxScore: number;
  lastAt: number;
  lastLocal: string;
  topKind: string;
}

export interface SleepDrainSession {
  sleepStartLocal: string;
  wakeLocal: string;
  durationMinutes: number;
  startPct: number;
  endPct: number;
  dropPct: number;
  drainPctPerHour: number;
}

export interface SleepDrainReport {
  sessions: SleepDrainSession[];
  totalSleepMinutes: number;
  totalDropPct: number;
  avgDrainPctPerHour: number | null;
}

export interface TelemetryRange {
  fromMs: number;
  toMs: number;
  totalSamples: number;
  samples: Sample[];
}

export interface ProcessInspectionTarget {
  pid?: number | null;
  name: string;
}

export interface ProcessInspectionMatch {
  pid: number;
  name: string;
  exePath?: string | null;
  cmdLine?: string | null;
  startLocal?: string | null;
  uptimeSeconds?: number | null;
  status?: string | null;
  cpuPct?: number | null;
  memoryMb?: number | null;
  parent?: { pid: number; name: string } | null;
  parentChain?: { pid: number; name: string }[];
  file?: {
    path?: string;
    fileName?: string;
    exists?: boolean;
    sizeBytes?: number;
    sha256?: string | null;
    signature?: {
      status?: string;
      signer?: string | null;
      valid?: boolean;
    } | null;
    version?: {
      company?: string | null;
      description?: string | null;
      product?: string | null;
    } | null;
  } | null;
  network?: {
    tcp?: { local?: string; remote?: string; state?: string }[];
    udp?: { local?: string }[];
  } | null;
  indicators?: string[];
  notes?: string[];
  prevalence?: {
    samples24h?: number;
    anomalies7d?: number;
    firstSeenLocal?: string | null;
  } | null;
}

export interface ProcessInspectionResult {
  found: boolean;
  query?: { pid?: number | null; name?: string | null };
  matches?: ProcessInspectionMatch[];
  message?: string;
  prevalence?: {
    samples24h?: number;
    anomalies7d?: number;
    firstSeenLocal?: string | null;
  } | null;
}

export interface SensorSnapshot {
  ts: number | null;
  values: ExtraSensor[];
}

export interface ExtraSensor {
  key: string;
  name: string;
  sensorType: string;
  unit: string;
  value: number;
}

export interface SensorPoint {
  ts: number;
  value: number;
}

export interface SensorSeries {
  key: string;
  name: string;
  sensorType: string;
  unit: string;
  current: number;
  min: number;
  avg: number;
  max: number;
  change: number;
  points: SensorPoint[];
}

export interface SensorHistory {
  windowSecs: number;
  fromTs: number;
  toTs: number;
  sensors: SensorSeries[];
}

export interface AlertStatus {
  enabled: boolean;
  pending: number;
  failed: number;
  lastSentAt: number | null;
  lastError: string | null;
}

export interface AlertTestResult {
  ok: boolean;
  statusCode: number | null;
  error: string | null;
}

export interface LearnedRule {
  id: number;
  createdAt: number;
  updatedAt: number;
  kind: string;
  processName: string;
  verdict: "benign" | "expected" | "suspicious" | "malicious" | string;
  source: "user" | "hermes" | string;
  confidence: number | null;
  note: string | null;
  signatureValid: boolean | null;
  exePath: string | null;
  sha256: string | null;
  corroborations: number;
  autoSuppress: boolean;
  enabled: boolean;
  maxBenignValue: number | null;
  maxBenignScore: number | null;
  lastAnomalyId: number | null;
  expiresAt: number | null;
  hits: number;
  lastHitAt: number | null;
  lastSeenAt: number;
}

export interface AlertSuppression {
  id: number;
  anomalyId: number;
  createdAt: number;
  ruleId: number | null;
  kind: string;
  processName: string | null;
  severity: string;
  value: number;
  unit: string;
  reason: string;
}

export interface AnomalyAnalysis {
  id: number;
  anomalyId: number;
  createdAt: number;
  updatedAt: number;
  source: string;
  verdict: "benign" | "expected" | "suspicious" | "malicious" | "info" | "unknown" | string;
  summary: string;
  rootCause: string | null;
  recommendation: string | null;
  confidence: number | null;
}

export interface RamModuleInfo {
  manufacturer: string;
  partNumber: string;
  capacityGb: number;
  speedMhz: number | null;
}

export interface DiskInfo {
  brand: string;
  model: string;
  sizeGb: number;
  isNvme: boolean;
}

export interface HardwareProfile {
  systemVendor: string;
  systemModel: string;
  isLaptop: boolean;
  cpuVendor: string;
  cpuName: string;
  ramModules: RamModuleInfo[];
  disks: DiskInfo[];
  hasBattery: boolean;
  batteryName: string | null;
}
