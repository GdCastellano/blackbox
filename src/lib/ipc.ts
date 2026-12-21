import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

import type {
  AlertStatus,
  AlertSuppression,
  AlertTestResult,
  Anomaly,
  AnomalyAnalysis,
  AnomalyChange,
  AnomalyFilter,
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
  SensorHelperStatus,
  SensorHistory,
  SensorSnapshot,
  Settings,
  SpeedTestResult,
  TelemetryRange,
  TickPayload,
} from "./types";

export const EVENT_TICK = "blackbox://tick";
export const EVENT_ANOMALY = "blackbox://anomaly";

/** Typed wrappers over the Rust Tauri commands (src-tauri/src/commands.rs). */
export const api = {
  runtimeInfo: () => invoke<RuntimeInfo>("get_runtime_info"),
  liveSnapshot: (windowSecs = 120) =>
    invoke<LiveSnapshot>("get_live_snapshot", { windowSecs }),
  recordSpeedTest: (result: {
    downMbps: number;
    upMbps: number;
    latencyMs?: number | null;
    jitterMs?: number | null;
    lossPct?: number | null;
  }) =>
    invoke<SpeedTestResult>("record_speed_test", {
      downMbps: result.downMbps,
      upMbps: result.upMbps,
      latencyMs: result.latencyMs ?? null,
      jitterMs: result.jitterMs ?? null,
      lossPct: result.lossPct ?? null,
    }),
  getLastSpeedTest: () => invoke<SpeedTestResult | null>("get_last_speed_test"),
  listAnomalies: (filter?: AnomalyFilter) =>
    invoke<Anomaly[]>("list_anomalies", { filter: filter ?? null }),
  listIncidents: () => invoke<Incident[]>("list_incidents"),
  incidentDetail: (id: number) => invoke<IncidentDetail>("get_incident_detail", { id }),
  getSettings: () => invoke<Settings>("get_settings"),
  updateSettings: (settings: Settings) => invoke<Settings>("update_settings", { settings }),
  getAutostart: () => invoke<boolean>("get_autostart"),
  setAutostart: (enabled: boolean) => invoke<boolean>("set_autostart", { enabled }),
  exportIncident: (id: number, format: "json" | "markdown" | "html") =>
    invoke<string>("export_incident", { id, format }),
  mcpStatus: () => invoke<McpStatus>("get_mcp_status"),
  alertStatus: () => invoke<AlertStatus>("get_alert_status"),
  sendTestAlert: (settings: Settings) => invoke<AlertTestResult>("send_test_alert", { settings }),
  recordFeedback: (anomalyId: number, verdict: "benign" | "suspicious", reason?: string | null) =>
    invoke<LearnedRule>("record_feedback", { anomalyId, verdict, reason: reason ?? null }),
  listLearnedRules: () => invoke<LearnedRule[]>("list_learned_rules"),
  setLearnedRuleEnabled: (id: number, enabled: boolean) =>
    invoke<boolean>("set_learned_rule_enabled", { id, enabled }),
  deleteLearnedRule: (id: number) => invoke<boolean>("delete_learned_rule", { id }),
  listSuppressions: (limit?: number) =>
    invoke<AlertSuppression[]>("list_suppressions", { limit: limit ?? null }),
  sensorSnapshot: () => invoke<SensorSnapshot>("get_sensor_snapshot"),
  sensorHistory: (windowSecs = 900) =>
    invoke<SensorHistory>("get_sensor_history", { windowSecs }),
  batteryThermalReport: (hours?: number) =>
    invoke<BatteryThermalReport>("get_battery_thermal_report", { hours: hours ?? null }),
  inspectProcess: (pid?: number | null, name?: string | null) =>
    invoke<ProcessInspectionResult>("inspect_process", {
      pid: pid ?? null,
      name: name ?? null,
    }),
  telemetryRange: (fromMs: number, toMs: number, maxPoints = 900) =>
    invoke<TelemetryRange>("get_telemetry_range", { fromMs, toMs, maxPoints }),
  sampleProcesses: (sampleId: number) =>
    invoke<ProcessUsage[]>("get_sample_processes", { sampleId }),
  createBookmark: (note?: string | null, windowSecs = 120) =>
    invoke<Incident>("create_bookmark", { note: note ?? null, windowSecs }),
  listAnomalyAnalyses: (limit?: number) =>
    invoke<AnomalyAnalysis[]>("list_anomaly_analyses", { limit: limit ?? null }),
  requestHermesAnalysis: (anomalyId: number) =>
    invoke<AlertTestResult>("request_hermes_analysis", { anomalyId }),
  hardwareProfile: () => invoke<HardwareProfile>("get_hardware_profile"),
  getSensorHelperStatus: () => invoke<SensorHelperStatus>("get_sensor_helper_status"),
  installSensorHelper: () => invoke<SensorHelperStatus>("install_sensor_helper"),
  setTrayLanguage: (lang: "es" | "en") => invoke<void>("set_tray_language", { lang }),
  toggleWidget: () => invoke<boolean>("toggle_widget"),
  setWidgetClickThrough: (enabled: boolean) =>
    invoke<boolean>("set_widget_click_through", { enabled }),
  openMainWindow: () => invoke<void>("open_main_window"),
};

/** Live 1 Hz tick (only emitted while the main or widget window exists). */
export function onTick(handler: (payload: TickPayload) => void): Promise<UnlistenFn> {
  return listen<TickPayload>(EVENT_TICK, (event) => handler(event.payload));
}

/** Anomaly episode created / updated / closed. */
export function onAnomaly(handler: (change: AnomalyChange) => void): Promise<UnlistenFn> {
  return listen<AnomalyChange>(EVENT_ANOMALY, (event) => handler(event.payload));
}

/** Normalizes errors thrown by Tauri commands (they arrive as strings). */
export function errorMessage(error: unknown): string {
  if (typeof error === "string") return error;
  if (error instanceof Error) return error.message;
  return String(error);
}
