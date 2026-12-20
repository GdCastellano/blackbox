//! Pure domain types, thresholds, anomaly/episode state machine, and tick
//! scheduling for `blackboxd`.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const DEFAULT_PORT: u16 = 47821;
pub const RETENTION_SECONDS: i64 = 24 * 3600;
pub const ANOMALY_RETENTION_SECONDS: i64 = 7 * 24 * 3600;
pub const ANOMALY_OPEN_THRESHOLD: f64 = 90.0;
pub const ANOMALY_CLOSE_THRESHOLD: f64 = 85.0;
pub const ANOMALY_CRITICAL_THRESHOLD: f64 = 95.0;
pub const IO_STALL_OPEN_THRESHOLD: f64 = 25.0;
pub const IO_STALL_CLOSE_THRESHOLD: f64 = 15.0;
pub const IO_STALL_CRITICAL_THRESHOLD: f64 = 50.0;
pub const THERMAL_OPEN_THRESHOLD: f64 = 90.0;
pub const THERMAL_CLOSE_THRESHOLD: f64 = 85.0;
pub const THERMAL_CRITICAL_THRESHOLD: f64 = 95.0;
pub const SENSOR_REFRESH_TICKS: u64 = 5;
pub const POSTMORTEM_WINDOW_MS: i64 = 300_000;
pub const BOOT_TIME_SHIFT_THRESHOLD_S: i64 = 15;
pub const HUB_QUEUE_CAPACITY: usize = 16;
pub const HUB_HEARTBEAT_TICKS: u64 = 10;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Sample {
    pub ts: i64,
    pub cpu_pct: f64,
    pub ram_pct: f64,
    pub ram_used_mb: f64,
    pub ram_total_mb: f64,
    pub load1: f64,
    pub disk_read_mb_s: f64,
    pub disk_write_mb_s: f64,
    pub psi_cpu_pct: Option<f64>,
    pub psi_mem_pct: Option<f64>,
    pub psi_io_pct: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LinuxSensors {
    pub cpu_temp_c: Option<f64>,
    pub nvme_temp_c: Option<f64>,
    pub fan_rpm: Option<u32>,
    pub battery_pct: Option<f64>,
    pub battery_status: Option<String>,
    pub battery_voltage_v: Option<f64>,
    pub battery_power_w: Option<f64>,
    pub battery_health_pct: Option<f64>,
    pub ac_online: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TopProcess {
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f64,
}

#[derive(Debug, Clone)]
pub struct AnomalyRecord {
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub severity: String,
    pub value: f64,
    pub threshold: f64,
    pub message: String,
    pub peak_ts: Option<i64>,
    pub ended_ts: Option<i64>,
    pub peak_value: Option<f64>,
    pub top_process_pid: Option<i64>,
    pub top_process_name: Option<String>,
}

impl AnomalyRecord {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "ts": self.ts,
            "kind": self.kind,
            "severity": self.severity,
            "value": self.value,
            "threshold": self.threshold,
            "message": self.message,
            "peakTs": self.peak_ts,
            "endedTs": self.ended_ts,
            "peakValue": self.peak_value,
            "topProcessPid": self.top_process_pid,
            "topProcessName": self.top_process_name,
        })
    }
}

#[derive(Debug, Clone)]
pub struct IncidentRecord {
    pub id: i64,
    pub session_id: i64,
    pub detected_ts: i64,
    pub last_heartbeat_ts: i64,
    pub kind: String,
    pub peak_cpu_pct: f64,
    pub peak_ram_pct: f64,
    pub peak_psi_io_pct: Option<f64>,
    pub top_process_name: Option<String>,
    pub summary_json: Value,
}

impl IncidentRecord {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "sessionId": self.session_id,
            "detectedTs": self.detected_ts,
            "lastHeartbeatTs": self.last_heartbeat_ts,
            "kind": self.kind,
            "peakCpuPct": self.peak_cpu_pct,
            "peakRamPct": self.peak_ram_pct,
            "peakPsiIoPct": self.peak_psi_io_pct,
            "topProcessName": self.top_process_name,
            "summaryJson": self.summary_json,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Warning,
    Critical,
}

impl Severity {
    pub fn from_metric(metric: f64, critical_threshold: f64) -> Self {
        if metric >= critical_threshold {
            Severity::Critical
        } else {
            Severity::Warning
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AnomalyAlert {
    pub ts: i64,
    pub kind: &'static str,
    pub severity: Severity,
    pub value: f64,
    pub message: String,
}

impl AnomalyAlert {
    pub fn to_json(&self) -> Value {
        json!({
            "ts": self.ts,
            "kind": self.kind,
            "severity": self.severity.as_str(),
            "value": self.value,
            "message": self.message,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ActiveEpisode {
    pub id: i64,
    pub peak_value: f64,
    pub peak_ts: i64,
    pub severity: Severity,
}

#[derive(Debug, Clone, PartialEq)]
pub enum EpisodeEvent {
    None,
    Open {
        kind: &'static str,
        ts: i64,
        severity: Severity,
        value: f64,
        threshold: f64,
        message: String,
    },
    Update {
        id: i64,
        peak_ts: i64,
        peak_value: f64,
        value: f64,
        severity: Severity,
        message: String,
        alert: Option<AnomalyAlert>,
    },
    Close {
        id: i64,
        ts: i64,
    },
}

#[derive(Debug)]
pub struct EpisodeTracker {
    pub kind: &'static str,
    active: Option<ActiveEpisode>,
    pub open_threshold: f64,
    pub close_threshold: f64,
    pub critical_threshold: f64,
}

impl EpisodeTracker {
    pub fn new(kind: &'static str) -> Self {
        Self::with_thresholds(
            kind,
            ANOMALY_OPEN_THRESHOLD,
            ANOMALY_CLOSE_THRESHOLD,
            ANOMALY_CRITICAL_THRESHOLD,
        )
    }

    pub fn with_thresholds(
        kind: &'static str,
        open_threshold: f64,
        close_threshold: f64,
        critical_threshold: f64,
    ) -> Self {
        Self {
            kind,
            active: None,
            open_threshold,
            close_threshold,
            critical_threshold,
        }
    }

    pub fn active(&self) -> Option<&ActiveEpisode> {
        self.active.as_ref()
    }

    pub fn activate(&mut self, id: i64) {
        if let Some(active) = self.active.as_mut() {
            active.id = id;
        }
    }

    pub fn observe(&mut self, metric: f64, ts: i64, message: String) -> EpisodeEvent {
        let kind = self.kind;
        let close_threshold = self.close_threshold;
        let open_threshold = self.open_threshold;
        let critical_threshold = self.critical_threshold;

        if let Some(active) = self.active.as_mut() {
            if metric >= close_threshold {
                let metric_severity = Severity::from_metric(metric, critical_threshold);
                let new_severity = if active.severity == Severity::Critical {
                    Severity::Critical
                } else {
                    metric_severity
                };
                let peak_changed = metric > active.peak_value;
                let escalated =
                    active.severity == Severity::Warning && new_severity == Severity::Critical;
                if !peak_changed && !escalated {
                    return EpisodeEvent::None;
                }
                let new_peak_value = if peak_changed {
                    metric
                } else {
                    active.peak_value
                };
                let new_peak_ts = if peak_changed { ts } else { active.peak_ts };
                active.peak_ts = new_peak_ts;
                active.peak_value = new_peak_value;
                active.severity = new_severity;
                let alert = if escalated {
                    Some(AnomalyAlert {
                        ts,
                        kind,
                        severity: new_severity,
                        value: metric,
                        message: message.clone(),
                    })
                } else {
                    None
                };
                return EpisodeEvent::Update {
                    id: active.id,
                    peak_ts: new_peak_ts,
                    peak_value: new_peak_value,
                    value: metric,
                    severity: new_severity,
                    message,
                    alert,
                };
            }
            let id = active.id;
            self.active = None;
            return EpisodeEvent::Close { id, ts };
        }

        if metric >= open_threshold {
            let severity = Severity::from_metric(metric, critical_threshold);
            self.active = Some(ActiveEpisode {
                id: 0,
                peak_value: metric,
                peak_ts: ts,
                severity,
            });
            return EpisodeEvent::Open {
                kind,
                ts,
                severity,
                value: metric,
                threshold: open_threshold,
                message,
            };
        }
        EpisodeEvent::None
    }
}

#[derive(Debug)]
pub struct EpisodeTrackers {
    pub ram: EpisodeTracker,
    pub cpu: EpisodeTracker,
    pub io_stall: EpisodeTracker,
    pub thermal: EpisodeTracker,
}

impl Default for EpisodeTrackers {
    fn default() -> Self {
        Self {
            ram: EpisodeTracker::new("ram_pressure"),
            cpu: EpisodeTracker::new("cpu_spike"),
            io_stall: EpisodeTracker::with_thresholds(
                "io_stall",
                IO_STALL_OPEN_THRESHOLD,
                IO_STALL_CLOSE_THRESHOLD,
                IO_STALL_CRITICAL_THRESHOLD,
            ),
            thermal: EpisodeTracker::with_thresholds(
                "thermal",
                THERMAL_OPEN_THRESHOLD,
                THERMAL_CLOSE_THRESHOLD,
                THERMAL_CRITICAL_THRESHOLD,
            ),
        }
    }
}

pub fn classify_incident_kind(
    prev_btime: Option<i64>,
    current_btime: Option<i64>,
) -> &'static str {
    match (prev_btime, current_btime) {
        (Some(prev), Some(current)) => {
            if (current - prev).abs() > BOOT_TIME_SHIFT_THRESHOLD_S {
                "sudden_shutdown"
            } else {
                "daemon_terminated"
            }
        }
        _ => "unknown",
    }
}

/// Returns the next 1 Hz target and how long to sleep before it. Keeps tick
/// alignment when on time and resets the phase (no burst) when running late.
pub fn next_tick_after(now: Instant, target: Instant) -> (Instant, Duration) {
    if now < target {
        (target + Duration::from_secs(1), target - now)
    } else {
        (now + Duration::from_secs(1), Duration::ZERO)
    }
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const MINING_SCAN_EVERY_TICKS: u64 = 5;
pub const MINING_ALERT_COOLDOWN_MS: i64 = 60_000;

const MINER_BINARIES: &[&str] = &[
    "xmrig",
    "xmrigcc",
    "cpuminer",
    "minerd",
    "lolminer",
    "nbminer",
    "t-rex",
    "nanominer",
    "phoenixminer",
    "srbminer",
    "ethminer",
    "bminer",
    "gminer",
    "teamredminer",
    "cgminer",
    "bfgminer",
];

const STRATUM_SCHEMES: &[&str] = &[
    "stratum+tcp://",
    "stratum+ssl://",
    "stratum+tls://",
    "stratum://",
];

const MINING_POOL_HOSTS: &[&str] = &[
    "minexmr.com",
    "supportxmr.com",
    "moneroocean.stream",
    "nanopool.org",
    "2miners.com",
    "f2pool.com",
    "antpool.com",
    "nicehash.com",
    "ethermine.org",
    "flexpool.io",
    "hiveon.net",
    "poolin.com",
    "viabtc.com",
    "c3pool.com",
    "xmrpool.eu",
    "hashvault.pro",
    "herominers.com",
    "woolypooly.com",
    "k1pool.com",
    "kryptex.com",
    "unmineable.com",
    "moneropool.com",
    "dwarfpool.com",
    "minergate.com",
    "luckyfish.io",
];

fn normalize_binary_name(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('\0');
    let base = trimmed
        .rsplit(|c| c == '/' || c == '\\')
        .next()
        .unwrap_or(trimmed);
    base.trim().to_ascii_lowercase()
}

fn match_miner_binary(raw: &str) -> Option<&'static str> {
    let base = normalize_binary_name(raw);
    if base.is_empty() {
        return None;
    }
    for &known in MINER_BINARIES {
        if base == known {
            return Some(known);
        }
        if let Some(rest) = base.strip_prefix(known) {
            let boundary = rest.starts_with('-')
                || rest.starts_with('_')
                || rest.starts_with('.')
                || rest.chars().next().map_or(false, |c| c.is_ascii_digit());
            if boundary {
                return Some(known);
            }
        }
    }
    None
}

fn host_domain_boundary(text: &str, start: usize, end: usize) -> bool {
    let before_ok = match text[..start].chars().next_back() {
        None => true,
        Some(c) => c == '.' || !(c.is_ascii_alphanumeric() || c == '-'),
    };
    let after_ok = match text[end..].chars().next() {
        None => true,
        Some(c) => !(c.is_ascii_alphanumeric() || c == '-' || c == '.'),
    };
    before_ok && after_ok
}

fn contains_mining_pool_host(text_lower: &str) -> Option<&'static str> {
    for &host in MINING_POOL_HOSTS {
        let mut from = 0usize;
        while let Some(rel) = text_lower[from..].find(host) {
            let start = from + rel;
            let end = start + host.len();
            if host_domain_boundary(text_lower, start, end) {
                return Some(host);
            }
            from = end;
        }
    }
    None
}

fn contains_stratum_url(text_lower: &str) -> Option<&'static str> {
    STRATUM_SCHEMES
        .iter()
        .copied()
        .find(|scheme| text_lower.contains(scheme))
}

fn lower_cmdline_tokens(cmdline: &str) -> Vec<String> {
    cmdline
        .split(|c: char| c == '\0' || c.is_whitespace())
        .filter(|token| !token.is_empty())
        .map(|token| token.to_ascii_lowercase())
        .collect()
}

fn token_has_flag(tokens: &[String], flag: &str) -> bool {
    tokens.iter().any(|token| {
        token == flag
            || token
                .strip_prefix(flag)
                .map_or(false, |rest| rest.starts_with('=') || rest.starts_with('-'))
    })
}

/// Pure heuristic matcher for cryptojacking indicators.
pub fn crypto_mining_indicator(comm: &str, cmdline: &str) -> Option<String> {
    if let Some(name) = match_miner_binary(comm) {
        return Some(format!("miner binary ({name})"));
    }
    let tokens = lower_cmdline_tokens(cmdline);
    if let Some(argv0) = tokens.first() {
        if let Some(name) = match_miner_binary(argv0) {
            return Some(format!("miner binary ({name})"));
        }
    }
    let lower = cmdline.to_ascii_lowercase();
    if let Some(scheme) = contains_stratum_url(&lower) {
        return Some(format!("stratum url ({scheme})"));
    }
    if let Some(host) = contains_mining_pool_host(&lower) {
        return Some(format!("mining pool host ({host})"));
    }
    if token_has_flag(&tokens, "--donate-level") {
        return Some("miner flag (--donate-level)".into());
    }
    if token_has_flag(&tokens, "--randomx") {
        return Some("miner flag (--randomx-*)".into());
    }
    if token_has_flag(&tokens, "--stratum") {
        return Some("miner flag (--stratum)".into());
    }
    let algo_or_coin =
        token_has_flag(&tokens, "--algo") || token_has_flag(&tokens, "--coin");
    let output_target = token_has_flag(&tokens, "-o")
        || token_has_flag(&tokens, "--url")
        || token_has_flag(&tokens, "--pool");
    if algo_or_coin && output_target {
        return Some("miner flags (--algo/--coin with -o/--url/--pool)".into());
    }
    None
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct MiningAlertState {
    last_alert_ms: HashMap<(u32, String), i64>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl MiningAlertState {
    pub fn new() -> Self {
        Self {
            last_alert_ms: HashMap::new(),
        }
    }

    pub fn prune(&mut self, now_ms: i64) {
        let cutoff = now_ms - MINING_ALERT_COOLDOWN_MS;
        self.last_alert_ms.retain(|_, last| *last > cutoff);
    }

    pub fn should_alert(&mut self, pid: u32, name: &str, now_ms: i64) -> bool {
        let key = (pid, name.to_string());
        if let Some(&last) = self.last_alert_ms.get(&key) {
            if now_ms - last < MINING_ALERT_COOLDOWN_MS {
                return false;
            }
        }
        self.last_alert_ms.insert(key, now_ms);
        true
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MiningProcess {
    pub pid: u32,
    pub name: String,
    pub reason: String,
}
