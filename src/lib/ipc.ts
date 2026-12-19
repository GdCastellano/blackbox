import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

import type {
  AlertStatus,
  AlertSuppression,
  AlertTestResult,
  Anomaly,
  AnomalyChange,
  AnomalyFilter,
  BatteryThermalReport,
  Incident,
  IncidentDetail,
  LearnedRule,
  LiveSnapshot,
  McpStatus,
  RuntimeInfo,
  SensorSnapshot,
  Settings,
  TickPayload,
} from "./types";

export const EVENT_TICK = "blackbox://tick";
export const EVENT_ANOMALY = "blackbox://anomaly";

/** Typed wrappers over the Rust Tauri commands (src-tauri/src/commands.rs). */
export const api = {
  runtimeInfo: () => invoke<RuntimeInfo>("get_runtime_info"),
  liveSnapshot: (windowSecs = 120) =>
    invoke<LiveSnapshot>("get_live_snapshot", { windowSecs }),
  listAnomalies: (filter?: AnomalyFilter) =>
    invoke<Anomaly[]>("list_anomalies", { filter: filter ?? null }),
  listIncidents: () => invoke<Incident[]>("list_incidents"),
  incidentDetail: (id: number) => invoke<IncidentDetail>("get_incident_detail", { id }),
  getSettings: () => invoke<Settings>("get_settings"),
  updateSettings: (settings: Settings) => invoke<Settings>("update_settings", { settings }),
  getAutostart: () => invoke<boolean>("get_autostart"),
  setAutostart: (enabled: boolean) => invoke<boolean>("set_autostart", { enabled }),
  exportIncident: (id: number, format: "json" | "markdown") =>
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
  batteryThermalReport: (hours?: number) =>
    invoke<BatteryThermalReport>("get_battery_thermal_report", { hours: hours ?? null }),
};

/** Live 1 Hz tick (only emitted while the main window is visible). */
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
