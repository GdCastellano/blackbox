use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

/// Exact fallback copy required by the product spec (S4).
pub const SENSOR_UNAVAILABLE_MESSAGE: &str = "Sensor no disponible (requiere proveedor WMI)";

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

// ---------------------------------------------------------------------------
// Telemetry
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Sample {
    pub id: i64,
    pub session_id: i64,
    pub ts: i64,
    pub cpu_pct: f64,
    pub cpu_freq_mhz: Option<f64>,
    pub ram_used_gb: f64,
    pub ram_pct: f64,
    pub commit_used_gb: Option<f64>,
    pub commit_pct: Option<f64>,
    pub disk_latency_ms: Option<f64>,
    pub disk_read_latency_ms: Option<f64>,
    pub disk_write_latency_ms: Option<f64>,
    pub disk_queue_length: Option<f64>,
    pub disk_read_mb_s: Option<f64>,
    pub disk_write_mb_s: Option<f64>,
    pub disk_busy_pct: Option<f64>,
    pub cpu_temp_c: Option<f64>,
    pub ssd_temp_c: Option<f64>,
    pub fan_rpm: Option<f64>,
    /// AC power source sampled with the tick (`Some(true)` = plugged in,
    /// `Some(false)` = battery, `None` = unknown).
    pub ac_online: Option<bool>,
}

impl Sample {
    /// Total disk throughput (read + write) in MiB/s; missing counters count as 0.
    pub fn throughput_mb_s(&self) -> f64 {
        self.disk_read_mb_s.unwrap_or(0.0) + self.disk_write_mb_s.unwrap_or(0.0)
    }

    /// Highest available temperature and the sensor label that produced it.
    pub fn max_temperature(&self) -> Option<(f64, &'static str)> {
        match (self.cpu_temp_c, self.ssd_temp_c) {
            (Some(cpu), Some(ssd)) => Some(if cpu >= ssd { (cpu, "CPU") } else { (ssd, "SSD") }),
            (Some(cpu), None) => Some((cpu, "CPU")),
            (None, Some(ssd)) => Some((ssd, "SSD")),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessUsage {
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f64,
    pub ram_mb: f64,
    pub disk_read_mb_s: f64,
    pub disk_write_mb_s: f64,
    pub rank_cpu: Option<u32>,
    pub rank_io: Option<u32>,
}

impl ProcessUsage {
    pub fn io_mb_s(&self) -> f64 {
        self.disk_read_mb_s + self.disk_write_mb_s
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TickPayload {
    pub sample: Sample,
    pub top_processes: Vec<ProcessUsage>,
    /// Used storage percentage of the system drive, sampled live (0-100).
    #[serde(default)]
    pub disk_used_pct: Option<f64>,
    /// Lightweight internet metrics sampled live at 1 Hz.
    #[serde(default)]
    pub network: Option<NetworkStats>,
}

/// Lightweight network metrics sampled once per tick.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct NetworkStats {
    pub rx_mbps: Option<f64>,
    pub tx_mbps: Option<f64>,
    pub latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: Option<f64>,
}

/// Persisted on-demand speed test result.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTestResult {
    pub id: i64,
    pub ts: i64,
    pub down_mbps: f64,
    pub up_mbps: f64,
    pub latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ExtraSensor {
    pub key: String,
    pub name: String,
    pub sensor_type: String,
    pub unit: String,
    pub value: f64,
}

/// One aggregated history point of a sensor series.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SensorPoint {
    pub ts: i64,
    pub value: f64,
}

/// Bucketed history plus summary stats for one sensor key.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SensorSeries {
    pub key: String,
    pub name: String,
    pub sensor_type: String,
    pub unit: String,
    pub current: f64,
    pub min: f64,
    pub avg: f64,
    pub max: f64,
    pub change: f64,
    pub points: Vec<SensorPoint>,
}

/// Payload of `get_sensor_history` (Sensors view).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SensorHistory {
    pub window_secs: i64,
    pub from_ts: i64,
    pub to_ts: i64,
    pub sensors: Vec<SensorSeries>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SensorReading {
    pub cpu_temp_c: Option<f64>,
    pub ssd_temp_c: Option<f64>,
    pub fan_rpm: Option<f64>,
    #[serde(default)]
    pub extras: Vec<ExtraSensor>,
}

impl SensorReading {
    pub fn is_available(&self) -> bool {
        self.cpu_temp_c.is_some() || self.ssd_temp_c.is_some() || self.fan_rpm.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct CommitMemory {
    pub used_gb: f64,
    pub pct: f64,
}

// ---------------------------------------------------------------------------
// Sessions, anomalies, incidents
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Session {
    pub id: i64,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub last_heartbeat_at: i64,
    pub status: String,
    pub app_version: String,
    pub cpu_cores: u32,
    pub ram_total_gb: f64,
    pub os_boot_time: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Anomaly {
    pub id: i64,
    pub session_id: i64,
    pub kind: String,
    pub severity: String,
    pub started_at: i64,
    pub peak_at: i64,
    pub ended_at: Option<i64>,
    pub value: f64,
    pub threshold: f64,
    pub unit: String,
    pub score: f64,
    pub message: String,
    pub top_process_name: Option<String>,
    pub top_process_pid: Option<u32>,
    pub sample_id: Option<i64>,
    pub context: JsonValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AnomalyAction {
    Created,
    Updated,
    Closed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnomalyChange {
    pub action: AnomalyAction,
    pub anomaly: Anomaly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AnomalyFilter {
    pub kind: Option<String>,
    pub severity: Option<String>,
    pub since_ms: Option<i64>,
    pub until_ms: Option<i64>,
    pub limit: Option<u32>,
}

impl Default for AnomalyFilter {
    fn default() -> Self {
        Self {
            kind: None,
            severity: None,
            since_ms: None,
            until_ms: None,
            limit: Some(200),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Incident {
    pub id: i64,
    pub session_id: i64,
    pub detected_at: i64,
    pub last_heartbeat_at: i64,
    pub window_start_at: i64,
    pub kind: String,
    pub headline: String,
    pub summary: JsonValue,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IncidentEvent {
    pub id: i64,
    pub incident_id: i64,
    pub ts: i64,
    pub log_name: String,
    pub provider: String,
    pub event_id: i64,
    pub level: i64,
    pub record_id: Option<i64>,
    pub scope: String,
    pub message: String,
}

/// An event as extracted from the Windows Event Log, before it is stored.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EventLogEntry {
    pub ts: i64,
    pub log_name: String,
    pub provider: String,
    pub event_id: i64,
    pub level: i64,
    pub record_id: Option<i64>,
    pub scope: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct IncidentProcess {
    pub ts: i64,
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f64,
    pub ram_mb: f64,
    pub disk_read_mb_s: f64,
    pub disk_write_mb_s: f64,
    pub rank_cpu: Option<u32>,
    pub rank_io: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct IncidentDetail {
    pub incident: Incident,
    pub samples: Vec<Sample>,
    pub top_processes: Vec<IncidentProcess>,
    pub events: Vec<IncidentEvent>,
}

// ---------------------------------------------------------------------------
// Command payloads
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct LiveSnapshot {
    pub session: Session,
    pub latest: Option<TickPayload>,
    pub history: Vec<Sample>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryRange {
    pub from_ms: i64,
    pub to_ms: i64,
    pub total_samples: usize,
    pub samples: Vec<Sample>,
}

/// Structured AI diagnosis stored per anomaly (written by Hermes via MCP).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AnomalyAnalysis {
    pub id: i64,
    pub anomaly_id: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub source: String,
    pub verdict: String,
    pub summary: String,
    pub root_cause: Option<String>,
    pub recommendation: Option<String>,
    pub confidence: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SensorSnapshot {
    pub ts: Option<i64>,
    pub values: Vec<ExtraSensor>,
}

/// Status of the read-only local MCP server (Settings view + diagnostics).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct McpStatus {
    pub enabled: bool,
    pub running: bool,
    pub address: Option<String>,
    pub port: u16,
    pub last_error: Option<String>,
}

/// Delivery status of the Hermes alert pipeline (Settings view).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AlertStatus {
    pub enabled: bool,
    pub pending: i64,
    pub failed: i64,
    pub last_sent_at: Option<i64>,
    pub last_error: Option<String>,
}

/// Result of the Settings "Probar alerta" button.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AlertTestResult {
    pub ok: bool,
    pub status_code: Option<u16>,
    pub error: Option<String>,
}

/// One durable outbox row (Hermes alert awaiting delivery or already sent).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AlertOutboxRow {
    pub id: i64,
    pub created_at: i64,
    pub kind: String,
    pub ref_id: i64,
    pub dedupe_key: String,
    pub payload_json: String,
    pub status: String,
    pub attempts: i64,
    pub next_attempt_at: i64,
    pub sent_at: Option<i64>,
    pub last_error: Option<String>,
}

/// Learned alert rule (Phase 6): reputation for one `kind + process_name`.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LearnedRule {
    pub id: i64,
    pub created_at: i64,
    pub updated_at: i64,
    pub kind: String,
    pub process_name: String,
    pub verdict: String,
    pub source: String,
    pub confidence: Option<f64>,
    pub note: Option<String>,
    pub signature_valid: Option<bool>,
    pub exe_path: Option<String>,
    pub sha256: Option<String>,
    pub corroborations: i64,
    pub auto_suppress: bool,
    pub enabled: bool,
    pub max_benign_value: Option<f64>,
    pub max_benign_score: Option<f64>,
    pub last_anomaly_id: Option<i64>,
    pub expires_at: Option<i64>,
    pub hits: i64,
    pub last_hit_at: Option<i64>,
    pub last_seen_at: i64,
}

/// One anomaly alert suppressed by a learned rule (Phase 6).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AlertSuppression {
    pub id: i64,
    pub anomaly_id: i64,
    pub created_at: i64,
    pub rule_id: Option<i64>,
    pub kind: String,
    pub process_name: Option<String>,
    pub severity: String,
    pub value: f64,
    pub unit: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeInfo {
    pub app_version: String,
    pub db_path: String,
    pub session_id: i64,
    pub started_at: i64,
    pub sensor_unavailable_message: String,
}

// ---------------------------------------------------------------------------
// Settings (DB keys <-> typed struct)
// ---------------------------------------------------------------------------

/// Selectable HUD metrics, in canonical order.
pub const HUD_ITEM_IDS: [&str; 9] = [
    "temp",
    "cpu",
    "gpu",
    "ram",
    "ssd",
    "battery",
    "netDown",
    "netUp",
    "netLatency",
];

/// Selectable Live Monitor blocks, in canonical order.
pub const LIVE_MONITOR_ITEM_IDS: [&str; 9] = [
    "cpu",
    "ram",
    "disk",
    "io",
    "storage",
    "temperature",
    "internet",
    "sensors",
    "processes",
];

/// Extra sensor keys that can be pinned as Live Monitor metric cards.
pub const LIVE_MONITOR_EXTRA_KEYS: [&str; 6] = [
    "cpu_package_power_w",
    "gpu_power_w",
    "gpu_load_pct",
    "cpu_package_temp_c",
    "battery_charge_pct",
    "cpu_core_clock_mhz",
];

fn default_hud_items() -> Vec<String> {
    ["temp", "cpu", "gpu", "ram", "ssd"]
        .iter()
        .map(|id| id.to_string())
        .collect()
}

fn default_live_monitor_items() -> Vec<String> {
    LIVE_MONITOR_ITEM_IDS
        .iter()
        .map(|id| id.to_string())
        .collect()
}

fn parse_choice_list(raw: &str) -> Option<Vec<String>> {
    serde_json::from_str::<Vec<String>>(raw.trim()).ok()
}

fn sanitize_choice_list(items: &[String], allowed: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in items {
        let trimmed = raw.trim();
        if !allowed.iter().any(|candidate| *candidate == trimmed) {
            continue;
        }
        if out.iter().any(|existing| existing == trimmed) {
            continue;
        }
        out.push(trimmed.to_string());
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub collector_interval_ms: u64,
    pub ssd_latency_ms: f64,
    pub ssd_throughput_ceiling_mb_s: f64,
    pub ssd_latency_critical_ms: f64,
    pub ssd_sustained_seconds: u64,
    pub cpu_sustained_pct: f64,
    pub cpu_sustained_seconds: u64,
    pub cpu_critical_pct: f64,
    pub fan_load_cpu_pct: f64,
    pub fan_load_window_seconds: u64,
    pub cpu_throttle_load_pct: f64,
    pub cpu_throttle_max_mhz: f64,
    pub cpu_throttle_seconds: u64,
    pub crypto_mining_cpu_pct: f64,
    pub crypto_mining_seconds: u64,
    pub ram_pressure_pct: f64,
    pub ram_critical_pct: f64,
    pub thermal_limit_c: f64,
    pub thermal_critical_c: f64,
    pub thermal_sustained_seconds: u64,
    pub retention_telemetry_hours: u64,
    pub retention_anomalies_days: u64,
    pub retention_incidents_days: u64,
    pub postmortem_window_seconds: u64,
    pub postmortem_event_window_seconds: u64,
    pub mcp_enabled: bool,
    pub mcp_port: u16,
    pub autostart_start_minimized: bool,
    pub hermes_alerts_enabled: bool,
    pub hermes_alerts_url: String,
    pub hermes_alerts_secret: String,
    pub hermes_alerts_min_severity: String,
    pub hermes_alerts_cooldown_seconds: u64,
    pub hermes_alerts_max_per_hour: u64,
    /// Enabled HUD metrics in display order (see [`HUD_ITEM_IDS`]).
    pub hud_items: Vec<String>,
    /// Visible Live Monitor blocks (see [`LIVE_MONITOR_ITEM_IDS`]).
    pub live_monitor_items: Vec<String>,
    /// Extra sensor keys pinned as Live Monitor metric cards.
    pub live_monitor_extras: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            collector_interval_ms: 1000,
            ssd_latency_ms: 100.0,
            ssd_throughput_ceiling_mb_s: 25.0,
            ssd_latency_critical_ms: 500.0,
            ssd_sustained_seconds: 3,
            cpu_sustained_pct: 90.0,
            cpu_sustained_seconds: 10,
            cpu_critical_pct: 98.0,
            fan_load_cpu_pct: 40.0,
            fan_load_window_seconds: 60,
            cpu_throttle_load_pct: 50.0,
            cpu_throttle_max_mhz: 1600.0,
            cpu_throttle_seconds: 5,
            crypto_mining_cpu_pct: 1.0,
            crypto_mining_seconds: 3,
            ram_pressure_pct: 90.0,
            ram_critical_pct: 97.0,
            thermal_limit_c: 90.0,
            thermal_critical_c: 95.0,
            thermal_sustained_seconds: 5,
            retention_telemetry_hours: 24,
            retention_anomalies_days: 30,
            retention_incidents_days: 0,
            postmortem_window_seconds: 300,
            postmortem_event_window_seconds: 120,
            mcp_enabled: true,
            mcp_port: 47821,
            autostart_start_minimized: true,
            hermes_alerts_enabled: false,
            hermes_alerts_url: "http://127.0.0.1:8644/webhooks/blackbox".to_string(),
            hermes_alerts_secret: String::new(),
            hermes_alerts_min_severity: "warning".to_string(),
            hermes_alerts_cooldown_seconds: 900,
            hermes_alerts_max_per_hour: 12,
            hud_items: default_hud_items(),
            live_monitor_items: default_live_monitor_items(),
            live_monitor_extras: Vec::new(),
        }
    }
}

fn parse_f64(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    trimmed
        .parse::<f64>()
        .ok()
        .or_else(|| serde_json::from_str::<f64>(trimmed).ok())
        .filter(|v| v.is_finite())
}

fn parse_u64(raw: &str) -> Option<u64> {
    parse_f64(raw).and_then(|v| if v >= 0.0 { Some(v.round() as u64) } else { None })
}

fn parse_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

impl Settings {
    /// Builds settings from `(key, raw_value)` rows, keeping defaults for
    /// missing or malformed entries.
    pub fn from_pairs(pairs: &[(String, String)]) -> Self {
        let mut settings = Self::default();
        for (key, raw) in pairs {
            match key.as_str() {
                "collector.interval_ms" => {
                    if let Some(v) = parse_u64(raw) {
                        settings.collector_interval_ms = v;
                    }
                }
                "anomaly.ssd.latency_ms" => {
                    if let Some(v) = parse_f64(raw) {
                        settings.ssd_latency_ms = v;
                    }
                }
                "anomaly.ssd.throughput_ceiling_mb_s" => {
                    if let Some(v) = parse_f64(raw) {
                        settings.ssd_throughput_ceiling_mb_s = v;
                    }
                }
                "anomaly.ssd.latency_critical_ms" => {
                    if let Some(v) = parse_f64(raw) {
                        settings.ssd_latency_critical_ms = v;
                    }
                }
                "anomaly.ssd.sustained_seconds" => {
                    if let Some(v) = parse_u64(raw) {
                        settings.ssd_sustained_seconds = v;
                    }
                }
                "anomaly.cpu.sustained_pct" => {
                    if let Some(v) = parse_f64(raw) {
                        settings.cpu_sustained_pct = v;
                    }
                }
                "anomaly.cpu.sustained_seconds" => {
                    if let Some(v) = parse_u64(raw) {
                        settings.cpu_sustained_seconds = v;
                    }
                }
                "anomaly.cpu.critical_pct" => {
                    if let Some(v) = parse_f64(raw) {
                        settings.cpu_critical_pct = v;
                    }
                }
                "anomaly.fan_load.cpu_pct" => {
                    if let Some(v) = parse_f64(raw) {
                        settings.fan_load_cpu_pct = v;
                    }
                }
                "anomaly.fan_load.window_seconds" => {
                    if let Some(v) = parse_u64(raw) {
                        settings.fan_load_window_seconds = v;
                    }
                }
                "anomaly.cpu_throttle.load_pct" => {
                    if let Some(v) = parse_f64(raw) {
                        settings.cpu_throttle_load_pct = v;
                    }
                }
                "anomaly.cpu_throttle.max_mhz" => {
                    if let Some(v) = parse_f64(raw) {
                        settings.cpu_throttle_max_mhz = v;
                    }
                }
                "anomaly.cpu_throttle.seconds" => {
                    if let Some(v) = parse_u64(raw) {
                        settings.cpu_throttle_seconds = v;
                    }
                }
                "anomaly.crypto_mining.cpu_pct" => {
                    if let Some(v) = parse_f64(raw) {
                        settings.crypto_mining_cpu_pct = v;
                    }
                }
                "anomaly.crypto_mining.seconds" => {
                    if let Some(v) = parse_u64(raw) {
                        settings.crypto_mining_seconds = v;
                    }
                }
                "anomaly.ram.pressure_pct" => {
                    if let Some(v) = parse_f64(raw) {
                        settings.ram_pressure_pct = v;
                    }
                }
                "anomaly.ram.critical_pct" => {
                    if let Some(v) = parse_f64(raw) {
                        settings.ram_critical_pct = v;
                    }
                }
                "anomaly.thermal.limit_c" => {
                    if let Some(v) = parse_f64(raw) {
                        settings.thermal_limit_c = v;
                    }
                }
                "anomaly.thermal.critical_c" => {
                    if let Some(v) = parse_f64(raw) {
                        settings.thermal_critical_c = v;
                    }
                }
                "anomaly.thermal.sustained_seconds" => {
                    if let Some(v) = parse_u64(raw) {
                        settings.thermal_sustained_seconds = v;
                    }
                }
                "retention.telemetry_hours" => {
                    if let Some(v) = parse_u64(raw) {
                        settings.retention_telemetry_hours = v;
                    }
                }
                "retention.anomalies_days" => {
                    if let Some(v) = parse_u64(raw) {
                        settings.retention_anomalies_days = v;
                    }
                }
                "retention.incidents_days" => {
                    if let Some(v) = parse_u64(raw) {
                        settings.retention_incidents_days = v;
                    }
                }
                "postmortem.window_seconds" => {
                    if let Some(v) = parse_u64(raw) {
                        settings.postmortem_window_seconds = v;
                    }
                }
                "postmortem.event_window_seconds" => {
                    if let Some(v) = parse_u64(raw) {
                        settings.postmortem_event_window_seconds = v;
                    }
                }
                "mcp.enabled" => {
                    if let Some(v) = parse_bool(raw) {
                        settings.mcp_enabled = v;
                    }
                }
                "mcp.port" => {
                    if let Some(v) = parse_u64(raw) {
                        if v <= u16::MAX as u64 {
                            settings.mcp_port = v as u16;
                        }
                    }
                }
                "autostart.start_minimized" => {
                    if let Some(v) = parse_bool(raw) {
                        settings.autostart_start_minimized = v;
                    }
                }
                "hermes.alerts.enabled" => {
                    if let Some(v) = parse_bool(raw) {
                        settings.hermes_alerts_enabled = v;
                    }
                }
                "hermes.alerts.url" => {
                    settings.hermes_alerts_url = raw.trim().to_string();
                }
                "hermes.alerts.secret" => {
                    settings.hermes_alerts_secret = raw.clone();
                }
                "hermes.alerts.min_severity" => {
                    let value = raw.trim().to_ascii_lowercase();
                    if value == "warning" || value == "critical" {
                        settings.hermes_alerts_min_severity = value;
                    }
                }
                "hermes.alerts.cooldown_seconds" => {
                    if let Some(v) = parse_u64(raw) {
                        settings.hermes_alerts_cooldown_seconds = v;
                    }
                }
                "hermes.alerts.max_per_hour" => {
                    if let Some(v) = parse_u64(raw) {
                        settings.hermes_alerts_max_per_hour = v;
                    }
                }
                "ui.hud_items" => {
                    if let Some(list) = parse_choice_list(raw) {
                        settings.hud_items = sanitize_choice_list(&list, &HUD_ITEM_IDS);
                    }
                }
                "ui.live_monitor_items" => {
                    if let Some(list) = parse_choice_list(raw) {
                        settings.live_monitor_items =
                            sanitize_choice_list(&list, &LIVE_MONITOR_ITEM_IDS);
                    }
                }
                "ui.live_monitor_extras" => {
                    if let Some(list) = parse_choice_list(raw) {
                        settings.live_monitor_extras =
                            sanitize_choice_list(&list, &LIVE_MONITOR_EXTRA_KEYS);
                    }
                }
                _ => {}
            }
        }
        settings
    }

    /// Every seeded setting as `(db_key, json_value_text)`.
    pub fn to_pairs(&self) -> Vec<(&'static str, String)> {
        vec![
            ("collector.interval_ms", self.collector_interval_ms.to_string()),
            ("anomaly.ssd.latency_ms", self.ssd_latency_ms.to_string()),
            (
                "anomaly.ssd.throughput_ceiling_mb_s",
                self.ssd_throughput_ceiling_mb_s.to_string(),
            ),
            (
                "anomaly.ssd.latency_critical_ms",
                self.ssd_latency_critical_ms.to_string(),
            ),
            (
                "anomaly.ssd.sustained_seconds",
                self.ssd_sustained_seconds.to_string(),
            ),
            ("anomaly.cpu.sustained_pct", self.cpu_sustained_pct.to_string()),
            (
                "anomaly.cpu.sustained_seconds",
                self.cpu_sustained_seconds.to_string(),
            ),
            ("anomaly.cpu.critical_pct", self.cpu_critical_pct.to_string()),
            ("anomaly.fan_load.cpu_pct", self.fan_load_cpu_pct.to_string()),
            (
                "anomaly.fan_load.window_seconds",
                self.fan_load_window_seconds.to_string(),
            ),
            (
                "anomaly.cpu_throttle.load_pct",
                self.cpu_throttle_load_pct.to_string(),
            ),
            (
                "anomaly.cpu_throttle.max_mhz",
                self.cpu_throttle_max_mhz.to_string(),
            ),
            (
                "anomaly.cpu_throttle.seconds",
                self.cpu_throttle_seconds.to_string(),
            ),
            (
                "anomaly.crypto_mining.cpu_pct",
                self.crypto_mining_cpu_pct.to_string(),
            ),
            (
                "anomaly.crypto_mining.seconds",
                self.crypto_mining_seconds.to_string(),
            ),
            ("anomaly.ram.pressure_pct", self.ram_pressure_pct.to_string()),
            ("anomaly.ram.critical_pct", self.ram_critical_pct.to_string()),
            ("anomaly.thermal.limit_c", self.thermal_limit_c.to_string()),
            ("anomaly.thermal.critical_c", self.thermal_critical_c.to_string()),
            (
                "anomaly.thermal.sustained_seconds",
                self.thermal_sustained_seconds.to_string(),
            ),
            (
                "retention.telemetry_hours",
                self.retention_telemetry_hours.to_string(),
            ),
            (
                "retention.anomalies_days",
                self.retention_anomalies_days.to_string(),
            ),
            (
                "retention.incidents_days",
                self.retention_incidents_days.to_string(),
            ),
            (
                "postmortem.window_seconds",
                self.postmortem_window_seconds.to_string(),
            ),
            (
                "postmortem.event_window_seconds",
                self.postmortem_event_window_seconds.to_string(),
            ),
            ("mcp.enabled", self.mcp_enabled.to_string()),
            ("mcp.port", self.mcp_port.to_string()),
            (
                "autostart.start_minimized",
                self.autostart_start_minimized.to_string(),
            ),
            (
                "hermes.alerts.enabled",
                self.hermes_alerts_enabled.to_string(),
            ),
            ("hermes.alerts.url", self.hermes_alerts_url.clone()),
            (
                "hermes.alerts.secret",
                self.hermes_alerts_secret.clone(),
            ),
            (
                "hermes.alerts.min_severity",
                self.hermes_alerts_min_severity.clone(),
            ),
            (
                "hermes.alerts.cooldown_seconds",
                self.hermes_alerts_cooldown_seconds.to_string(),
            ),
            (
                "hermes.alerts.max_per_hour",
                self.hermes_alerts_max_per_hour.to_string(),
            ),
            (
                "ui.hud_items",
                serde_json::to_string(&self.hud_items).unwrap_or_else(|_| "[]".to_string()),
            ),
            (
                "ui.live_monitor_items",
                serde_json::to_string(&self.live_monitor_items)
                    .unwrap_or_else(|_| "[]".to_string()),
            ),
            (
                "ui.live_monitor_extras",
                serde_json::to_string(&self.live_monitor_extras)
                    .unwrap_or_else(|_| "[]".to_string()),
            ),
        ]
    }

    /// Normalizes list-valued UI preferences (drops unknown ids and duplicates).
    pub fn sanitized(mut self) -> Self {
        self.hud_items = sanitize_choice_list(&self.hud_items, &HUD_ITEM_IDS);
        self.live_monitor_items =
            sanitize_choice_list(&self.live_monitor_items, &LIVE_MONITOR_ITEM_IDS);
        self.live_monitor_extras =
            sanitize_choice_list(&self.live_monitor_extras, &LIVE_MONITOR_EXTRA_KEYS);
        self
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(250..=5000).contains(&self.collector_interval_ms) {
            return Err("El intervalo del colector debe estar entre 250 y 5000 ms.".into());
        }
        if !(self.ssd_latency_ms > 0.0 && self.ssd_latency_ms <= 60_000.0) {
            return Err("El umbral de latencia SSD debe ser mayor que 0 ms.".into());
        }
        if self.ssd_throughput_ceiling_mb_s < 0.0 {
            return Err("El techo de transferencia SSD no puede ser negativo.".into());
        }
        if self.ssd_latency_critical_ms < self.ssd_latency_ms {
            return Err("El umbral crítico de latencia SSD debe ser mayor o igual al umbral de advertencia.".into());
        }
        if !(1..=600).contains(&self.ssd_sustained_seconds) {
            return Err("La duración sostenida de SSD debe estar entre 1 y 600 segundos.".into());
        }
        if !(self.cpu_sustained_pct > 0.0 && self.cpu_sustained_pct <= 100.0) {
            return Err("El umbral de CPU sostenida debe estar entre 0 y 100 %.".into());
        }
        if !(1..=600).contains(&self.cpu_sustained_seconds) {
            return Err("La duración sostenida de CPU debe estar entre 1 y 600 segundos.".into());
        }
        if self.cpu_critical_pct < self.cpu_sustained_pct || self.cpu_critical_pct > 100.0 {
            return Err("El umbral crítico de CPU debe ser mayor o igual al sostenido y no superar 100 %.".into());
        }
        if !(self.fan_load_cpu_pct > 0.0 && self.fan_load_cpu_pct <= 100.0) {
            return Err("El umbral de carga sostenida (ventilador) debe estar entre 0 y 100 %.".into());
        }
        if !(self.fan_load_window_seconds >= 10 && self.fan_load_window_seconds <= 600) {
            return Err("La ventana de carga sostenida debe estar entre 10 y 600 segundos.".into());
        }
        if !(self.cpu_throttle_load_pct > 0.0 && self.cpu_throttle_load_pct <= 100.0) {
            return Err("La carga mínima de CPU limitada debe estar entre 0 y 100 %.".into());
        }
        if !(200.0..=6000.0).contains(&self.cpu_throttle_max_mhz) {
            return Err("La frecuencia máxima de CPU limitada debe estar entre 200 y 6000 MHz.".into());
        }
        if !(1..=600).contains(&self.cpu_throttle_seconds) {
            return Err("La duración de CPU limitada debe estar entre 1 y 600 segundos.".into());
        }
        if !(self.crypto_mining_cpu_pct > 0.0 && self.crypto_mining_cpu_pct <= 100.0) {
            return Err("El umbral de CPU mínima de minería debe estar entre 0 y 100 %.".into());
        }
        if !(1..=600).contains(&self.crypto_mining_seconds) {
            return Err("La duración mínima de minería debe estar entre 1 y 600 segundos.".into());
        }
        if !(self.ram_pressure_pct > 0.0 && self.ram_pressure_pct <= 100.0) {
            return Err("El umbral de presión de RAM debe estar entre 0 y 100 %.".into());
        }
        if self.ram_critical_pct < self.ram_pressure_pct || self.ram_critical_pct > 100.0 {
            return Err("El umbral crítico de RAM debe ser mayor o igual al de presión y no superar 100 %.".into());
        }
        if !(20.0..=150.0).contains(&self.thermal_limit_c) {
            return Err("El límite térmico debe estar entre 20 y 150 °C.".into());
        }
        if self.thermal_critical_c < self.thermal_limit_c || self.thermal_critical_c > 150.0 {
            return Err("El umbral térmico crítico debe ser mayor o igual al límite y no superar 150 °C.".into());
        }
        if !(1..=600).contains(&self.thermal_sustained_seconds) {
            return Err("La duración sostenida térmica debe estar entre 1 y 600 segundos.".into());
        }
        if !(1..=720).contains(&self.retention_telemetry_hours) {
            return Err("La retención de telemetría debe estar entre 1 y 720 horas.".into());
        }
        if self.retention_anomalies_days > 3650 || self.retention_incidents_days > 3650 {
            return Err("La retención de anomalías e incidentes no puede superar 3650 días.".into());
        }
        if !(30..=3600).contains(&self.postmortem_window_seconds) {
            return Err("La ventana post-mortem debe estar entre 30 y 3600 segundos.".into());
        }
        if !(10..=600).contains(&self.postmortem_event_window_seconds) {
            return Err("La ventana de Event Log debe estar entre 10 y 600 segundos.".into());
        }
        if self.mcp_port < 1024 {
            return Err("El puerto MCP debe ser mayor o igual a 1024.".into());
        }
        if self.hermes_alerts_min_severity != "warning"
            && self.hermes_alerts_min_severity != "critical"
        {
            return Err("La severidad mínima de alertas debe ser warning o critical.".into());
        }
        if !(60..=86_400).contains(&self.hermes_alerts_cooldown_seconds) {
            return Err("El cooldown de alertas debe estar entre 60 y 86400 segundos.".into());
        }
        if !(1..=120).contains(&self.hermes_alerts_max_per_hour) {
            return Err("El tope de alertas por hora debe estar entre 1 y 120.".into());
        }
        if self.hermes_alerts_enabled {
            if !crate::alerts::is_valid_loopback_url(&self.hermes_alerts_url) {
                return Err(
                    "La URL de alertas debe ser http:// hacia 127.0.0.1 o localhost (loopback)."
                        .into(),
                );
            }
            if self.hermes_alerts_secret.trim().len() < 16 {
                return Err(
                    "El secreto HMAC de alertas debe tener al menos 16 caracteres.".into(),
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_defaults_match_seed_values() {
        let s = Settings::default();
        assert!(s.validate().is_ok());
        assert_eq!(s.collector_interval_ms, 1000);
        assert_eq!(s.ssd_latency_ms, 100.0);
        assert_eq!(s.postmortem_window_seconds, 300);
        assert_eq!(s.mcp_port, 47821);
    }

    #[test]
    fn settings_roundtrip_through_pairs() {
        let mut s = Settings::default();
        s.cpu_sustained_seconds = 15;
        s.mcp_enabled = false;
        s.ram_pressure_pct = 85.5;
        s.crypto_mining_cpu_pct = 2.5;
        s.crypto_mining_seconds = 7;
        let pairs: Vec<(String, String)> = s
            .to_pairs()
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        assert_eq!(Settings::from_pairs(&pairs), s);
    }

    #[test]
    fn settings_from_pairs_ignores_garbage_and_unknown_keys() {
        let pairs = vec![
            ("collector.interval_ms".to_string(), "not-a-number".to_string()),
            ("anomaly.ssd.latency_ms".to_string(), "150".to_string()),
            ("unknown.key".to_string(), "1".to_string()),
        ];
        let s = Settings::from_pairs(&pairs);
        assert_eq!(s.collector_interval_ms, 1000);
        assert_eq!(s.ssd_latency_ms, 150.0);
    }

    #[test]
    fn settings_validate_rejects_inconsistent_thresholds() {
        let mut s = Settings::default();
        s.ssd_latency_critical_ms = 50.0;
        assert!(s.validate().is_err());
        s.ssd_latency_critical_ms = 500.0;
        s.ram_pressure_pct = 101.0;
        assert!(s.validate().is_err());
        s.ram_pressure_pct = 90.0;
        s.crypto_mining_cpu_pct = 0.0;
        assert!(s.validate().is_err(), "mining CPU threshold must be > 0");
        s.crypto_mining_cpu_pct = 101.0;
        assert!(s.validate().is_err(), "mining CPU threshold must be <= 100");
        s.crypto_mining_cpu_pct = 1.0;
        s.crypto_mining_seconds = 0;
        assert!(s.validate().is_err(), "mining duration must be >= 1 s");
        s.crypto_mining_seconds = 601;
        assert!(s.validate().is_err(), "mining duration must be <= 600 s");
        s.crypto_mining_seconds = 3;
        assert!(s.validate().is_ok());
    }

    #[test]
    fn settings_validate_enforces_hermes_alert_rules_when_enabled() {
        let mut s = Settings::default();
        assert!(s.validate().is_ok(), "defaults (disabled) are valid");
        s.hermes_alerts_enabled = true;
        assert!(s.validate().is_err(), "empty secret rejected");
        s.hermes_alerts_secret = "0123456789abcdef".into();
        s.hermes_alerts_url = "https://example.com/hook".into();
        assert!(s.validate().is_err(), "non-loopback rejected");
        s.hermes_alerts_url = "http://127.0.0.1:8644/webhooks/blackbox".into();
        assert!(s.validate().is_ok());
        s.hermes_alerts_min_severity = "info".into();
        assert!(s.validate().is_err());
        s.hermes_alerts_min_severity = "critical".into();
        s.hermes_alerts_cooldown_seconds = 59;
        assert!(s.validate().is_err());
        s.hermes_alerts_cooldown_seconds = 60;
        s.hermes_alerts_max_per_hour = 121;
        assert!(s.validate().is_err());
        s.hermes_alerts_max_per_hour = 1;
        assert!(s.validate().is_ok());
        let pairs: Vec<(String, String)> = s
            .to_pairs()
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        assert_eq!(Settings::from_pairs(&pairs), s);
    }

    #[test]
    fn max_temperature_picks_hottest_sensor() {
        let mut sample = Sample::default();
        sample.cpu_temp_c = Some(72.0);
        sample.ssd_temp_c = Some(81.5);
        assert_eq!(sample.max_temperature(), Some((81.5, "SSD")));
        sample.ssd_temp_c = None;
        assert_eq!(sample.max_temperature(), Some((72.0, "CPU")));
        sample.cpu_temp_c = None;
        assert_eq!(sample.max_temperature(), None);
    }

    #[test]
    fn network_stats_and_speed_test_serialize_camel_case() {
        let stats = NetworkStats {
            rx_mbps: Some(12.5),
            tx_mbps: Some(1.25),
            latency_ms: Some(25.0),
            jitter_ms: Some(2.5),
            loss_pct: Some(0.0),
        };
        assert_eq!(
            serde_json::to_value(&stats).unwrap(),
            serde_json::json!({
                "rxMbps": 12.5,
                "txMbps": 1.25,
                "latencyMs": 25.0,
                "jitterMs": 2.5,
                "lossPct": 0.0
            })
        );
        let result = SpeedTestResult {
            id: 3,
            ts: 1_000,
            down_mbps: 80.5,
            up_mbps: 12.0,
            latency_ms: None,
            jitter_ms: Some(1.0),
            loss_pct: None,
        };
        assert_eq!(
            serde_json::to_value(&result).unwrap(),
            serde_json::json!({
                "id": 3,
                "ts": 1_000,
                "downMbps": 80.5,
                "upMbps": 12.0,
                "latencyMs": null,
                "jitterMs": 1.0,
                "lossPct": null
            })
        );
        // Payloads emitted before the network field existed still deserialize.
        let payload: TickPayload = serde_json::from_value(serde_json::json!({
            "sample": Sample::default(),
            "topProcesses": [],
            "diskUsedPct": null
        }))
        .unwrap();
        assert_eq!(payload.network, None);
        assert_eq!(payload.disk_used_pct, None);
    }
}
