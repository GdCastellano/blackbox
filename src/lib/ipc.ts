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
import { webFallbackApi, webOnAnomaly, webOnTick } from "./webFallback";

export const EVENT_TICK = "blackbox://tick";
export const EVENT_ANOMALY = "blackbox://anomaly";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

/** Typed wrappers over the Rust Tauri commands (src-tauri/src/commands.rs) with web preview fallback. */
export const api = {
  runtimeInfo: () =>
    isTauriRuntime() ? invoke<RuntimeInfo>("get_runtime_info") : webFallbackApi.runtimeInfo(),
  liveSnapshot: (windowSecs = 120) =>
    isTauriRuntime()
      ? invoke<LiveSnapshot>("get_live_snapshot", { windowSecs })
      : webFallbackApi.liveSnapshot(windowSecs),
  recordSpeedTest: (result: {
    downMbps: number;
    upMbps: number;
    latencyMs?: number | null;
    jitterMs?: number | null;
    lossPct?: number | null;
  }) =>
    isTauriRuntime()
      ? invoke<SpeedTestResult>("record_speed_test", {
          downMbps: result.downMbps,
          upMbps: result.upMbps,
          latencyMs: result.latencyMs ?? null,
          jitterMs: result.jitterMs ?? null,
          lossPct: result.lossPct ?? null,
        })
      : webFallbackApi.recordSpeedTest(result),
  getLastSpeedTest: () =>
    isTauriRuntime()
      ? invoke<SpeedTestResult | null>("get_last_speed_test")
      : webFallbackApi.getLastSpeedTest(),
  listAnomalies: (filter?: AnomalyFilter) =>
    isTauriRuntime()
      ? invoke<Anomaly[]>("list_anomalies", { filter: filter ?? null })
      : webFallbackApi.listAnomalies(),
  listIncidents: () =>
    isTauriRuntime() ? invoke<Incident[]>("list_incidents") : webFallbackApi.listIncidents(),
  incidentDetail: (id: number) =>
    isTauriRuntime()
      ? invoke<IncidentDetail>("get_incident_detail", { id })
      : webFallbackApi.incidentDetail(),
  getSettings: () =>
    isTauriRuntime() ? invoke<Settings>("get_settings") : webFallbackApi.getSettings(),
  updateSettings: (settings: Settings) =>
    isTauriRuntime()
      ? invoke<Settings>("update_settings", { settings })
      : webFallbackApi.updateSettings(settings),
  getAutostart: () =>
    isTauriRuntime() ? invoke<boolean>("get_autostart") : webFallbackApi.getAutostart(),
  setAutostart: (enabled: boolean) =>
    isTauriRuntime()
      ? invoke<boolean>("set_autostart", { enabled })
      : webFallbackApi.setAutostart(enabled),
  exportIncident: (id: number, format: "json" | "markdown" | "html") =>
    isTauriRuntime()
      ? invoke<string>("export_incident", { id, format })
      : webFallbackApi.exportIncident(),
  mcpStatus: () =>
    isTauriRuntime() ? invoke<McpStatus>("get_mcp_status") : webFallbackApi.mcpStatus(),
  alertStatus: () =>
    isTauriRuntime() ? invoke<AlertStatus>("get_alert_status") : webFallbackApi.alertStatus(),
  sendTestAlert: (settings: Settings) =>
    isTauriRuntime()
      ? invoke<AlertTestResult>("send_test_alert", { settings })
      : webFallbackApi.sendTestAlert(),
  recordFeedback: (anomalyId: number, verdict: "benign" | "suspicious", reason?: string | null) =>
    isTauriRuntime()
      ? invoke<LearnedRule>("record_feedback", { anomalyId, verdict, reason: reason ?? null })
      : webFallbackApi.recordFeedback(),
  listLearnedRules: () =>
    isTauriRuntime()
      ? invoke<LearnedRule[]>("list_learned_rules")
      : webFallbackApi.listLearnedRules(),
  setLearnedRuleEnabled: (id: number, enabled: boolean) =>
    isTauriRuntime()
      ? invoke<boolean>("set_learned_rule_enabled", { id, enabled })
      : webFallbackApi.setLearnedRuleEnabled(),
  deleteLearnedRule: (id: number) =>
    isTauriRuntime()
      ? invoke<boolean>("delete_learned_rule", { id })
      : webFallbackApi.deleteLearnedRule(),
  listSuppressions: (limit?: number) =>
    isTauriRuntime()
      ? invoke<AlertSuppression[]>("list_suppressions", { limit: limit ?? null })
      : webFallbackApi.listSuppressions(),
  sensorSnapshot: () =>
    isTauriRuntime()
      ? invoke<SensorSnapshot>("get_sensor_snapshot")
      : webFallbackApi.sensorSnapshot(),
  sensorHistory: (windowSecs = 900) =>
    isTauriRuntime()
      ? invoke<SensorHistory>("get_sensor_history", { windowSecs })
      : webFallbackApi.sensorHistory(windowSecs),
  batteryThermalReport: (hours?: number) =>
    isTauriRuntime()
      ? invoke<BatteryThermalReport>("get_battery_thermal_report", { hours: hours ?? null })
      : webFallbackApi.batteryThermalReport(),
  inspectProcess: (pid?: number | null, name?: string | null) =>
    isTauriRuntime()
      ? invoke<ProcessInspectionResult>("inspect_process", {
          pid: pid ?? null,
          name: name ?? null,
        })
      : webFallbackApi.inspectProcess(pid, name),
  telemetryRange: (fromMs: number, toMs: number, maxPoints = 900) =>
    isTauriRuntime()
      ? invoke<TelemetryRange>("get_telemetry_range", { fromMs, toMs, maxPoints })
      : webFallbackApi.telemetryRange(fromMs, toMs),
  sampleProcesses: (sampleId: number) =>
    isTauriRuntime()
      ? invoke<ProcessUsage[]>("get_sample_processes", { sampleId })
      : webFallbackApi.sampleProcesses(),
  createBookmark: (note?: string | null, windowSecs = 120) =>
    isTauriRuntime()
      ? invoke<Incident>("create_bookmark", { note: note ?? null, windowSecs })
      : webFallbackApi.createBookmark(),
  listAnomalyAnalyses: (limit?: number) =>
    isTauriRuntime()
      ? invoke<AnomalyAnalysis[]>("list_anomaly_analyses", { limit: limit ?? null })
      : webFallbackApi.listAnomalyAnalyses(),
  requestHermesAnalysis: (anomalyId: number) =>
    isTauriRuntime()
      ? invoke<AlertTestResult>("request_hermes_analysis", { anomalyId })
      : webFallbackApi.requestHermesAnalysis(),
  hardwareProfile: () =>
    isTauriRuntime()
      ? invoke<HardwareProfile>("get_hardware_profile")
      : webFallbackApi.hardwareProfile(),
  getSensorHelperStatus: () =>
    isTauriRuntime()
      ? invoke<SensorHelperStatus>("get_sensor_helper_status")
      : webFallbackApi.getSensorHelperStatus(),
  installSensorHelper: () =>
    isTauriRuntime()
      ? invoke<SensorHelperStatus>("install_sensor_helper")
      : webFallbackApi.installSensorHelper(),
  setTrayLanguage: (lang: "es" | "en") =>
    isTauriRuntime()
      ? invoke<void>("set_tray_language", { lang })
      : webFallbackApi.setTrayLanguage(),
  toggleWidget: () =>
    isTauriRuntime() ? invoke<boolean>("toggle_widget") : webFallbackApi.toggleWidget(),
  setWidgetClickThrough: (enabled: boolean) =>
    isTauriRuntime()
      ? invoke<boolean>("set_widget_click_through", { enabled })
      : webFallbackApi.setWidgetClickThrough(),
  openMainWindow: () =>
    isTauriRuntime() ? invoke<void>("open_main_window") : webFallbackApi.openMainWindow(),
};

/** Live 1 Hz tick (only emitted while the main or widget window exists). */
export function onTick(handler: (payload: TickPayload) => void): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return webOnTick(handler);
  return listen<TickPayload>(EVENT_TICK, (event) => handler(event.payload));
}

/** Anomaly episode created / updated / closed. */
export function onAnomaly(handler: (change: AnomalyChange) => void): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return webOnAnomaly(handler);
  return listen<AnomalyChange>(EVENT_ANOMALY, (event) => handler(event.payload));
}

/** Normalizes errors thrown by Tauri commands (they arrive as strings). */
export function errorMessage(error: unknown): string {
  if (typeof error === "string") return error;
  if (error instanceof Error) return error.message;
  return String(error);
}
