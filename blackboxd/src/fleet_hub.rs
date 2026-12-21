//! Self-hosted BlackBox Fleet Hub (`blackboxd --hub`).
//!
//! Security hardened & enterprise-ready:
//! - Constant-time token verification (`X-BlackBox-Token`)
//! - Anti-DoS machine cap (`MAX_MACHINES = 500`)
//! - Safe default bind (`127.0.0.1`, configurable via `BLACKBOX_HUB_BIND`)
//! - Full HTML escaping (`esc()`) across all rendered fields (XSS-safe)
//! - Storage, Vertical, Horizontal & Downsize Scaling Advisor
//! - Interactive SVG Topology Map, Animated 3-Step Add-Server Wizard & Guided Tour

use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::collector::StorageHotspot;
use crate::domain::now_ms;

const MAX_RECENT_ANOMALIES: usize = 80;
const MAX_MACHINES: usize = 500;
const OFFLINE_AFTER_MS: i64 = 30_000;
/// Local desktop samples older than this are not ingested: the machine is
/// shown offline if BlackBox stops sampling.
const LOCAL_SAMPLE_MAX_AGE_MS: i64 = 10_000;
const LOCAL_POLL_MS: u64 = 2_000;

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct IngestPayload {
    pub machine_id: String,
    pub hostname: String,
    pub group: Option<String>,
    pub machine_type: Option<String>,
    pub os: Option<String>,
    pub cpu_pct: Option<f64>,
    pub ram_pct: Option<f64>,
    pub ram_used_mb: Option<f64>,
    pub ram_total_mb: Option<f64>,
    pub load1: Option<f64>,
    pub disk_read_mb_s: Option<f64>,
    pub disk_write_mb_s: Option<f64>,
    pub disk_used_pct: Option<f64>,
    #[serde(default)]
    pub storage_hotspots: Vec<StorageHotspot>,
    pub cpu_temp_c: Option<f64>,
    pub top_process: Option<String>,
    pub anomaly: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScalingAdvice {
    pub action: String,
    pub title: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineState {
    pub machine_id: String,
    pub hostname: String,
    pub group: String,
    pub machine_type: String,
    pub os: String,
    pub cpu_pct: f64,
    pub ram_pct: f64,
    pub ram_used_mb: f64,
    pub ram_total_mb: f64,
    pub load1: f64,
    pub disk_read_mb_s: f64,
    pub disk_write_mb_s: f64,
    pub disk_used_pct: Option<f64>,
    pub storage_hotspots: Vec<StorageHotspot>,
    pub cpu_temp_c: Option<f64>,
    pub top_process: Option<String>,
    pub last_seen_ms: i64,
    pub status: String,
    pub sample_count: u64,
    pub peak_hour_utc: Option<u8>,
    pub hourly_avg_cpu: Vec<f64>,
    pub scaling: ScalingAdvice,
}

#[derive(Debug, Clone)]
struct MachineStats {
    sample_count: u64,
    cpu_sum: f64,
    ram_sum: f64,
    max_cpu: f64,
    max_ram: f64,
    high_cpu_ticks: u64,
    oom_events: u64,
    hourly_cpu_sum: [f64; 24],
    hourly_counts: [u64; 24],
}

impl Default for MachineStats {
    fn default() -> Self {
        Self {
            sample_count: 0,
            cpu_sum: 0.0,
            ram_sum: 0.0,
            max_cpu: 0.0,
            max_ram: 0.0,
            high_cpu_ticks: 0,
            oom_events: 0,
            hourly_cpu_sum: [0.0; 24],
            hourly_counts: [0; 24],
        }
    }
}

impl MachineStats {
    fn record(&mut self, cpu: f64, ram: f64, ts_ms: i64, is_oom: bool) {
        self.sample_count += 1;
        self.cpu_sum += cpu;
        self.ram_sum += ram;
        if cpu > self.max_cpu {
            self.max_cpu = cpu;
        }
        if ram > self.max_ram {
            self.max_ram = ram;
        }
        if cpu >= 75.0 {
            self.high_cpu_ticks += 1;
        }
        if is_oom {
            self.oom_events += 1;
        }
        let hour = ((ts_ms / 1000).rem_euclid(86_400) / 3600) as usize;
        self.hourly_cpu_sum[hour] += cpu;
        self.hourly_counts[hour] += 1;
    }

    fn hourly_avgs(&self) -> Vec<f64> {
        (0..24)
            .map(|h| {
                if self.hourly_counts[h] == 0 {
                    0.0
                } else {
                    (self.hourly_cpu_sum[h] / self.hourly_counts[h] as f64 * 10.0).round() / 10.0
                }
            })
            .collect()
    }

    fn peak_hour(&self) -> Option<u8> {
        let mut best_h = None;
        let mut best_val = 0.0;
        for h in 0..24 {
            if self.hourly_counts[h] > 0 {
                let avg = self.hourly_cpu_sum[h] / self.hourly_counts[h] as f64;
                if avg > best_val {
                    best_val = avg;
                    best_h = Some(h as u8);
                }
            }
        }
        best_h
    }

    fn evaluate_scaling(&self, machine_type: &str, disk_used_pct: Option<f64>) -> ScalingAdvice {
        if let Some(disk) = disk_used_pct {
            if disk >= 85.0 {
                let is_vps = machine_type == "vps";
                let (title, reason) = if is_vps {
                    (
                        "Ampliar almacenamiento / limpiar disco",
                        format!(
                            "Disco raíz al {:.0}%. Limpia logs/Docker o amplía el volumen antes de llegar al 100%.",
                            disk
                        ),
                    )
                } else {
                    (
                        "Liberar espacio en disco",
                        format!(
                            "Disco raíz al {:.0}%. Libera archivos o suma almacenamiento antes de llegar al 100%.",
                            disk
                        ),
                    )
                };
                return ScalingAdvice {
                    action: "storage".into(),
                    title: title.into(),
                    reason,
                };
            }
        }
        if self.sample_count == 0 {
            return ScalingAdvice {
                action: "optimal".into(),
                title: "Recopilando línea base".into(),
                reason: "Esperando más muestras para evaluar capacidad.".into(),
            };
        }
        let avg_cpu = self.cpu_sum / self.sample_count as f64;
        let avg_ram = self.ram_sum / self.sample_count as f64;

        if self.oom_events > 0 || avg_ram >= 82.0 || self.max_ram >= 92.0 {
            let reason = if machine_type == "vps" {
                format!(
                    "RAM promedio {:.0}% (pico {:.0}%, {} OOM). Suma memoria al nodo antes de perder procesos.",
                    avg_ram, self.max_ram, self.oom_events
                )
            } else {
                format!(
                    "RAM promedio {:.0}% (pico {:.0}%). Cierra procesos pesados o suma memoria antes de quedarte sin margen.",
                    avg_ram, self.max_ram
                )
            };
            return ScalingAdvice {
                action: "vertical".into(),
                title: "Escalar verticalmente (más RAM)".into(),
                reason,
            };
        }
        if avg_cpu >= 80.0 && avg_ram < 70.0 && machine_type == "vps" {
            return ScalingAdvice {
                action: "horizontal".into(),
                title: "Escalar horizontalmente (réplica + balanceador)".into(),
                reason: format!(
                    "CPU sostenido en {:.0}% con RAM controlada ({:.0}%). Ideal para repartir tráfico en 2 nodos.",
                    avg_cpu, avg_ram
                ),
            };
        }
        if self.high_cpu_ticks >= 3 && avg_ram < 70.0 {
            let (title, reason) = if machine_type == "vps" {
                (
                    "Picos recurrentes de CPU (evaluar horizontal)",
                    format!(
                        "Se detectaron {} picos de CPU >= 75% (pico {:.0}%). Considerá réplica o autoscaling en horas pico.",
                        self.high_cpu_ticks, self.max_cpu
                    ),
                )
            } else {
                (
                    "Picos recurrentes de CPU",
                    format!(
                        "Se detectaron {} picos de CPU >= 75% (pico {:.0}%). Revisa qué procesos consumen CPU en horas pico.",
                        self.high_cpu_ticks, self.max_cpu
                    ),
                )
            };
            return ScalingAdvice {
                action: "horizontal".into(),
                title: title.into(),
                reason,
            };
        }
        if self.sample_count >= 10 && self.max_cpu < 15.0 && self.max_ram < 25.0 && machine_type == "vps" {
            return ScalingAdvice {
                action: "downsize".into(),
                title: "Sobredimensionado (ahorro de costos)".into(),
                reason: format!(
                    "Pico CPU {:.0}% y pico RAM {:.0}%. Podrías reducir la capacidad contratada y ahorrar presupuesto.",
                    self.max_cpu, self.max_ram
                ),
            };
        }
        ScalingAdvice {
            action: "optimal".into(),
            title: "Capacidad saludable".into(),
            reason: format!(
                "Carga equilibrada (avg CPU {:.0}%, avg RAM {:.0}%). Sin necesidad de escalar.",
                avg_cpu, avg_ram
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FleetAnomaly {
    pub ts: i64,
    pub machine_id: String,
    pub hostname: String,
    pub group: String,
    pub kind: String,
    pub severity: String,
    pub message: String,
    pub value: Option<f64>,
    pub threshold: Option<f64>,
    /// `reported` for an explicit anomaly sent by a node, `threshold` for hub-derived advice.
    pub origin: String,
}

#[derive(Default)]
pub struct FleetStore {
    pub machines: HashMap<String, MachineState>,
    stats: HashMap<String, MachineStats>,
    pub anomalies: VecDeque<FleetAnomaly>,
    /// Current threshold severity rank per `machine\0kind` (1 warning, 2 critical).
    pressure_state: HashMap<String, u8>,
    /// Hostname/machine id of the local desktop BlackBox feeding this hub.
    pub local_machine_id: Option<String>,
}

impl FleetStore {
    fn push_anomaly(&mut self, anomaly: FleetAnomaly) {
        self.anomalies.push_front(anomaly);
        while self.anomalies.len() > MAX_RECENT_ANOMALIES {
            self.anomalies.pop_back();
        }
    }

    pub fn ingest(&mut self, payload: IngestPayload, now: i64) -> bool {
        self.ingest_detailed(payload, now).0
    }

    /// Ingests one heartbeat and returns `(accepted, new_outbound_anomalies)`.
    /// Outbound anomalies exclude the local desktop node (its own BlackBox
    /// outbox already alerts Hermes) and fire on threshold crossing,
    /// escalation, or a new breach after recovery, never on every heartbeat.
    pub fn ingest_detailed(
        &mut self,
        payload: IngestPayload,
        now: i64,
    ) -> (bool, Vec<FleetAnomaly>) {
        if !self.machines.contains_key(&payload.machine_id) && self.machines.len() >= MAX_MACHINES {
            return (false, Vec::new());
        }
        let cpu = payload.cpu_pct.unwrap_or(0.0);
        let ram = payload.ram_pct.unwrap_or(0.0);
        let temp = payload.cpu_temp_c;
        let disk_used = payload.disk_used_pct;
        let anom_kind = payload
            .anomaly
            .as_ref()
            .and_then(|a| a.get("kind"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let is_oom = anom_kind == "oom_kill";
        let has_crit_anomaly = payload
            .anomaly
            .as_ref()
            .and_then(|a| a.get("severity"))
            .and_then(Value::as_str)
            == Some("critical");

        let status = if has_crit_anomaly
            || cpu >= 95.0
            || ram >= 95.0
            || disk_used.is_some_and(|d| d >= 92.0)
            || temp.is_some_and(|t| t >= 95.0)
        {
            "critical"
        } else if payload.anomaly.is_some()
            || cpu >= 85.0
            || ram >= 85.0
            || disk_used.is_some_and(|d| d >= 85.0)
            || temp.is_some_and(|t| t >= 85.0)
        {
            "warning"
        } else {
            "healthy"
        };

        let group = payload
            .group
            .as_deref()
            .map(str::trim)
            .filter(|g| !g.is_empty())
            .unwrap_or("General")
            .to_string();

        let os_str = payload.os.unwrap_or_else(|| "unknown".to_string());
        let machine_type = payload
            .machine_type
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(|m| m.to_ascii_lowercase())
            .unwrap_or_else(|| {
                if os_str.eq_ignore_ascii_case("linux") {
                    "vps".to_string()
                } else {
                    "desktop".to_string()
                }
            });

        let stat_entry = self.stats.entry(payload.machine_id.clone()).or_default();
        stat_entry.record(cpu, ram, now, is_oom);
        let scaling = stat_entry.evaluate_scaling(&machine_type, disk_used);
        let peak_hour_utc = stat_entry.peak_hour();
        let hourly_avg_cpu = stat_entry.hourly_avgs();

        self.machines.insert(
            payload.machine_id.clone(),
            MachineState {
                machine_id: payload.machine_id.clone(),
                hostname: payload.hostname.clone(),
                group: group.clone(),
                machine_type,
                os: os_str,
                cpu_pct: cpu,
                ram_pct: ram,
                ram_used_mb: payload.ram_used_mb.unwrap_or(0.0),
                ram_total_mb: payload.ram_total_mb.unwrap_or(0.0),
                load1: payload.load1.unwrap_or(0.0),
                disk_read_mb_s: payload.disk_read_mb_s.unwrap_or(0.0),
                disk_write_mb_s: payload.disk_write_mb_s.unwrap_or(0.0),
                disk_used_pct: disk_used,
                storage_hotspots: payload.storage_hotspots.into_iter().take(8).collect(),
                cpu_temp_c: temp,
                top_process: payload.top_process,
                last_seen_ms: now,
                status: status.to_string(),
                sample_count: stat_entry.sample_count,
                peak_hour_utc,
                hourly_avg_cpu,
                scaling,
            },
        );

        let mut emitted = Vec::new();
        let explicit = payload.anomaly.is_some();
        if let Some(anom) = payload.anomaly {
            let kind = anom
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("anomaly")
                .to_string();
            let severity = anom
                .get("severity")
                .and_then(Value::as_str)
                .unwrap_or("warning")
                .to_string();
            let message = anom
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Anomaly detected")
                .to_string();
            let value = anom.get("value").and_then(Value::as_f64);
            let threshold = anom.get("threshold").and_then(Value::as_f64);
            let entry = FleetAnomaly {
                ts: now,
                machine_id: payload.machine_id.clone(),
                hostname: payload.hostname.clone(),
                group: group.clone(),
                kind,
                severity,
                message,
                value,
                threshold,
                origin: "reported".to_string(),
            };
            self.push_anomaly(entry.clone());
            if self.local_machine_id.as_deref() != Some(payload.machine_id.as_str()) {
                emitted.push(entry);
            }
        }

        let is_local = self.local_machine_id.as_deref() == Some(payload.machine_id.as_str());
        if !explicit && !is_local {
            let rules: [(&str, Option<f64>, f64, f64, &str, &str); 4] = [
                ("disk_pressure", disk_used, 85.0, 92.0, "Disco raíz", "%"),
                ("cpu_pressure", Some(cpu), 85.0, 95.0, "CPU", "%"),
                ("ram_pressure", Some(ram), 85.0, 95.0, "RAM", "%"),
                ("thermal_pressure", temp, 85.0, 95.0, "Temperatura CPU", " °C"),
            ];
            for (kind, value, warn, crit, label, unit) in rules {
                let key = format!("{}\u{0}{kind}", payload.machine_id);
                match value {
                    Some(v) if v >= warn => {
                        let rank = if v >= crit { 2u8 } else { 1u8 };
                        let should_emit = match self.pressure_state.get(&key).copied() {
                            Some(prev) if rank <= prev => {
                                if rank < prev {
                                    // Still above warning but improved: keep the
                                    // lower rank so a later re-escalation alerts.
                                    self.pressure_state.insert(key.clone(), rank);
                                }
                                false
                            }
                            Some(_) | None => true,
                        };
                        if should_emit {
                            let severity = if rank == 2 { "critical" } else { "warning" };
                            let level = if rank == 2 { "crítico" } else { "de atención" };
                            let shown = if unit == " °C" {
                                format!("{v:.1}")
                            } else {
                                format!("{v:.0}")
                            };
                            let entry = FleetAnomaly {
                                ts: now,
                                machine_id: payload.machine_id.clone(),
                                hostname: payload.hostname.clone(),
                                group: group.clone(),
                                kind: kind.to_string(),
                                severity: severity.to_string(),
                                message: format!("{label}: {shown}{unit} — nivel {level}"),
                                value: Some(v),
                                threshold: Some(if rank == 2 { crit } else { warn }),
                                origin: "threshold".to_string(),
                            };
                            self.push_anomaly(entry.clone());
                            emitted.push(entry);
                            self.pressure_state.insert(key, rank);
                        }
                    }
                    _ => {
                        self.pressure_state.remove(&key);
                    }
                }
            }
        }
        (true, emitted)
    }

    pub fn snapshot(&self, now: i64) -> Value {
        let mut machines: Vec<MachineState> = self
            .machines
            .values()
            .cloned()
            .map(|mut m| {
                if now.saturating_sub(m.last_seen_ms) > OFFLINE_AFTER_MS {
                    m.status = "offline".to_string();
                }
                m
            })
            .collect();
        machines.sort_by(|a, b| a.group.cmp(&b.group).then_with(|| a.hostname.cmp(&b.hostname)));
        let anomalies: Vec<&FleetAnomaly> = self.anomalies.iter().collect();
        json!({
            "nowMs": now,
            "localMachineId": self.local_machine_id,
            "machines": machines,
            "anomalies": anomalies,
        })
    }
}

// ---------------------------------------------------------------------------
// Local desktop node bridge
// ---------------------------------------------------------------------------

fn local_hostname() -> String {
    for key in ["BLACKBOX_HUB_LOCAL_NAME", "COMPUTERNAME", "HOSTNAME"] {
        if let Ok(value) = std::env::var(key) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "localhost".to_string()
}

fn local_group() -> String {
    for key in ["BLACKBOX_HUB_LOCAL_GROUP", "BLACKBOX_GROUP"] {
        if let Ok(value) = std::env::var(key) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "Local".to_string()
}

fn local_db_path() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("BLACKBOX_HUB_LOCAL_DB").filter(|value| !value.is_empty()) {
        return Some(PathBuf::from(path));
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA").filter(|value| !value.is_empty())?;
        return Some(
            PathBuf::from(base)
                .join("com.blackbox.desktop")
                .join("blackbox.db"),
        );
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn local_machine_type() -> String {
    if let Ok(value) = std::env::var("BLACKBOX_HUB_LOCAL_TYPE") {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return trimmed.to_ascii_lowercase();
        }
    }
    detect_local_machine_type()
}

#[cfg(windows)]
fn detect_local_machine_type() -> String {
    #[repr(C)]
    struct SystemPowerStatus {
        ac_line_status: u8,
        battery_flag: u8,
        battery_life_percent: u8,
        system_status_flag: u8,
        battery_life_time: u32,
        battery_full_life_time: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemPowerStatus(status: *mut SystemPowerStatus) -> i32;
    }
    let mut status = SystemPowerStatus {
        ac_line_status: 255,
        battery_flag: 255,
        battery_life_percent: 255,
        system_status_flag: 0,
        battery_life_time: u32::MAX,
        battery_full_life_time: u32::MAX,
    };
    let ok = unsafe { GetSystemPowerStatus(&mut status) };
    // BatteryFlag bit 128 means "no system battery"; 255 means unknown.
    if ok != 0 && status.battery_flag != 255 && (status.battery_flag & 128) == 0 {
        "laptop".to_string()
    } else {
        "desktop".to_string()
    }
}

#[cfg(not(windows))]
fn detect_local_machine_type() -> String {
    "desktop".to_string()
}

#[cfg(windows)]
fn root_disk_used_pct() -> Option<f64> {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            lpdirectoryname: *const u16,
            lpfreebytesavailabletocaller: *mut u64,
            lptotalnumberofbytes: *mut u64,
            lptotalnumberoffreebytes: *mut u64,
        ) -> i32;
    }
    let drive = std::env::var("SystemDrive")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "C:".to_string());
    let root = drive.trim_end_matches(['\\', '/']);
    let wide: Vec<u16> = root
        .encode_utf16()
        .chain(std::iter::once(b'\\' as u16))
        .chain(std::iter::once(0))
        .collect();
    let mut available = 0u64;
    let mut total = 0u64;
    let mut free = 0u64;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut available,
            &mut total,
            &mut free,
        )
    };
    if ok == 0 || total == 0 {
        return None;
    }
    let used = total.saturating_sub(free);
    Some(((used as f64 / total as f64) * 1000.0).round() / 10.0)
}

#[cfg(not(windows))]
fn root_disk_used_pct() -> Option<f64> {
    None
}

/// Reads the latest fresh sample from a local BlackBox desktop SQLite database
/// (read-only). Returns `None` when the database is missing/locked or the
/// desktop app is not sampling.
fn read_local_payload(
    path: &Path,
    now: i64,
    hostname: &str,
    group: &str,
    machine_type: &str,
    disk_used_pct: Option<f64>,
) -> Option<(i64, IngestPayload)> {
    let conn = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let _ = conn.busy_timeout(Duration::from_millis(150));
    let (sample_id, ts, cpu_pct, ram_used_gb, ram_pct, cpu_temp_c, disk_read, disk_write, ram_total_gb): (
        i64,
        i64,
        f64,
        f64,
        f64,
        Option<f64>,
        Option<f64>,
        Option<f64>,
        f64,
    ) = conn
        .query_row(
            "SELECT s.id, s.ts, s.cpu_pct, s.ram_used_gb, s.ram_pct, s.cpu_temp_c,
                    s.disk_read_mb_s, s.disk_write_mb_s, COALESCE(ss.ram_total_gb, 0.0)
             FROM samples s
             JOIN sessions ss ON ss.id = s.session_id
             ORDER BY s.ts DESC, s.id DESC
             LIMIT 1",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                    row.get(7)?,
                    row.get(8)?,
                ))
            },
        )
        .optional()
        .ok()??;

    if ts > now.saturating_add(2_000) || now.saturating_sub(ts) > LOCAL_SAMPLE_MAX_AGE_MS {
        return None;
    }

    let top_process: Option<String> = conn
        .query_row(
            "SELECT name FROM top_processes
             WHERE sample_id = ?1
             ORDER BY CASE WHEN rank_cpu IS NULL THEN 1 ELSE 0 END, rank_cpu ASC, cpu_pct DESC, pid ASC
             LIMIT 1",
            [sample_id],
            |row| row.get(0),
        )
        .optional()
        .ok()
        .flatten();

    let payload = IngestPayload {
        machine_id: hostname.to_string(),
        hostname: hostname.to_string(),
        group: Some(group.trim().to_string()).filter(|value| !value.is_empty()),
        machine_type: Some(machine_type.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty()),
        os: Some(std::env::consts::OS.to_string()),
        cpu_pct: Some(cpu_pct),
        ram_pct: Some(ram_pct),
        ram_used_mb: Some(ram_used_gb * 1024.0),
        ram_total_mb: (ram_total_gb > 0.0).then_some(ram_total_gb * 1024.0),
        load1: None,
        disk_read_mb_s: Some(disk_read.unwrap_or(0.0)),
        disk_write_mb_s: Some(disk_write.unwrap_or(0.0)),
        disk_used_pct,
        storage_hotspots: Vec::new(),
        cpu_temp_c,
        top_process,
        anomaly: None,
    };
    Some((ts, payload))
}

fn spawn_local_bridge(
    store: Arc<Mutex<FleetStore>>,
    path: PathBuf,
    hostname: String,
    group: String,
    machine_type: String,
) {
    let spawned = thread::Builder::new()
        .name("blackboxd-local-hub".into())
        .spawn(move || {
            let mut last_ts: Option<i64> = None;
            loop {
                let now = now_ms();
                let disk = root_disk_used_pct();
                if let Some((ts, payload)) =
                    read_local_payload(&path, now, &hostname, &group, &machine_type, disk)
                {
                    if last_ts != Some(ts) {
                        if let Ok(mut guard) = store.lock() {
                            guard.ingest(payload, now);
                        }
                        last_ts = Some(ts);
                    }
                }
                thread::sleep(Duration::from_millis(LOCAL_POLL_MS));
            }
        });
    if let Err(err) = spawned {
        eprintln!("blackboxd hub: no se pudo iniciar el puente del nodo local: {err}");
    }
}

fn write_http_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
}

fn header_token_matches(head: &str, expected: &str) -> bool {
    head.lines().any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("x-blackbox-token")
                && ct_eq(v.trim().as_bytes(), expected.as_bytes())
        } else {
            false
        }
    })
}

fn handle_hub_client(
    mut stream: TcpStream,
    store: &Arc<Mutex<FleetStore>>,
    expected_token: &Option<String>,
    forwarder: Option<&std::sync::mpsc::SyncSender<Value>>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let raw = match crate::http::read_http_request(&mut stream) {
        Ok(raw) => raw,
        Err((status, _)) => {
            write_http_response(&mut stream, status, "text/plain", b"Bad Request");
            return;
        }
    };
    let Some((head, body)) = raw.split_once("\r\n\r\n") else {
        write_http_response(&mut stream, "400 Bad Request", "text/plain", b"Bad Request");
        return;
    };
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("");
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    if method == "GET" && path == "/" {
        write_http_response(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            DASHBOARD_HTML.as_bytes(),
        );
        return;
    }

    if method == "GET" && path == "/favicon.svg" {
        write_http_response(
            &mut stream,
            "200 OK",
            "image/svg+xml; charset=utf-8",
            FAVICON_SVG.as_bytes(),
        );
        return;
    }

    if method == "GET" && path == "/manifest.webmanifest" {
        write_http_response(
            &mut stream,
            "200 OK",
            "application/manifest+json; charset=utf-8",
            MANIFEST_WEBMANIFEST.as_bytes(),
        );
        return;
    }

    if method == "GET" && path == "/sw.js" {
        write_http_response(
            &mut stream,
            "200 OK",
            "text/javascript; charset=utf-8",
            SERVICE_WORKER_JS.as_bytes(),
        );
        return;
    }

    if method == "GET" {
        let icon: Option<&[u8]> = match path {
            "/icon-180.png" => Some(ICON_180_PNG),
            "/icon-192.png" => Some(ICON_192_PNG),
            "/icon-512.png" => Some(ICON_512_PNG),
            "/icon-maskable-512.png" => Some(ICON_MASKABLE_512_PNG),
            _ => None,
        };
        if let Some(bytes) = icon {
            write_http_response(&mut stream, "200 OK", "image/png", bytes);
            return;
        }
    }

    if method == "GET" && path == "/assets/ibm-plex-sans.woff2" {
        write_http_response(&mut stream, "200 OK", "font/woff2", IBM_PLEX_SANS_WOFF2);
        return;
    }

    if method == "GET" && path == "/assets/ibm-plex-mono-400.woff2" {
        write_http_response(&mut stream, "200 OK", "font/woff2", IBM_PLEX_MONO_400_WOFF2);
        return;
    }

    if method == "GET" && path == "/assets/ibm-plex-mono-500.woff2" {
        write_http_response(&mut stream, "200 OK", "font/woff2", IBM_PLEX_MONO_500_WOFF2);
        return;
    }

    if method == "GET" && path == "/api/fleet" {
        let snap = store
            .lock()
            .map(|s| s.snapshot(now_ms()))
            .unwrap_or_else(|_| json!({"machines": [], "anomalies": []}));
        write_http_response(
            &mut stream,
            "200 OK",
            "application/json",
            snap.to_string().as_bytes(),
        );
        return;
    }

    if method == "POST" && path == "/ingest" {
        if let Some(expected) = expected_token {
            if !header_token_matches(head, expected) {
                write_http_response(&mut stream, "401 Unauthorized", "text/plain", b"Unauthorized");
                return;
            }
        }
        let Ok(payload) = serde_json::from_str::<IngestPayload>(body.trim()) else {
            write_http_response(&mut stream, "400 Bad Request", "text/plain", b"Invalid JSON");
            return;
        };
        let now = now_ms();
        let (accepted, anomalies, machine) = store
            .lock()
            .map(|mut s| {
                let (accepted, anomalies) = s.ingest_detailed(payload, now);
                let machine = anomalies
                    .first()
                    .and_then(|anomaly| s.machines.get(&anomaly.machine_id).cloned());
                (accepted, anomalies, machine)
            })
            .unwrap_or((false, Vec::new(), None));
        if !accepted {
            write_http_response(
                &mut stream,
                "429 Too Many Requests",
                "application/json",
                b"{\"error\":\"machine limit reached\"}",
            );
            return;
        }
        if let (Some(tx), Some(machine)) = (forwarder, machine.as_ref()) {
            for anomaly in &anomalies {
                let event = crate::fleet_alerts::build_fleet_anomaly_payload(anomaly, machine, now);
                if let Err(std::sync::mpsc::TrySendError::Full(_)) = tx.try_send(event) {
                    eprintln!(
                        "blackboxd hub: cola de alertas Hermes llena; se descarta {}/{}",
                        anomaly.hostname, anomaly.kind
                    );
                }
            }
        }
        write_http_response(&mut stream, "202 Accepted", "application/json", b"{\"ok\":true}");
        return;
    }

    write_http_response(&mut stream, "404 Not Found", "text/plain", b"Not Found");
}

pub fn run_hub_server(port: u16, token: Option<String>) -> std::io::Result<()> {
    let bind_host = std::env::var("BLACKBOX_HUB_BIND")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let addr = format!("{bind_host}:{port}");
    let listener = TcpListener::bind(&addr)?;
    eprintln!("blackboxd hub listening on http://{addr} (set BLACKBOX_HUB_BIND=0.0.0.0 for LAN/Tailscale)");
    let store = Arc::new(Mutex::new(FleetStore::default()));
    if let Some(db_path) = local_db_path() {
        let hostname = local_hostname();
        if let Ok(mut guard) = store.lock() {
            guard.local_machine_id = Some(hostname.clone());
        }
        let group = local_group();
        let machine_type = local_machine_type();
        eprintln!(
            "blackboxd hub: nodo local {hostname} ({group}, {machine_type}) desde {}",
            db_path.display()
        );
        spawn_local_bridge(
            Arc::clone(&store),
            db_path,
            hostname,
            group,
            machine_type,
        );
    }
    let forwarder = crate::fleet_alerts::start_from_env();
    for stream in listener.incoming().flatten() {
        let store = Arc::clone(&store);
        let token = token.clone();
        let forwarder = forwarder.clone();
        thread::spawn(move || {
            handle_hub_client(stream, &store, &token, forwarder.as_ref());
        });
    }
    Ok(())
}

const DASHBOARD_HTML: &str = include_str!("dashboard.html");
const MANIFEST_WEBMANIFEST: &str = include_str!("assets/manifest.webmanifest");
const SERVICE_WORKER_JS: &str = include_str!("assets/sw.js");
const ICON_180_PNG: &[u8] = include_bytes!("assets/icon-180.png");
const ICON_192_PNG: &[u8] = include_bytes!("assets/icon-192.png");
const ICON_512_PNG: &[u8] = include_bytes!("assets/icon-512.png");
const ICON_MASKABLE_512_PNG: &[u8] = include_bytes!("assets/icon-maskable-512.png");
const IBM_PLEX_SANS_WOFF2: &[u8] = include_bytes!("assets/ibm-plex-sans-latin-wght-normal.woff2");
const IBM_PLEX_MONO_400_WOFF2: &[u8] = include_bytes!("assets/ibm-plex-mono-latin-400-normal.woff2");
const IBM_PLEX_MONO_500_WOFF2: &[u8] = include_bytes!("assets/ibm-plex-mono-latin-500-normal.woff2");
const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="16" fill="#08090c"/><path d="M12 33h9l4-12 8 22 4-10h15" fill="none" stroke="#34d399" stroke-width="4.2" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_compare_works() {
        assert!(ct_eq(b"secret-123", b"secret-123"));
        assert!(!ct_eq(b"secret-123", b"secret-124"));
        assert!(!ct_eq(b"short", b"longer"));
    }

    #[test]
    fn fleet_store_tracks_machines_status_group_and_offline_timeout() {
        let mut store = FleetStore::default();
        assert!(store.ingest(
            IngestPayload {
                machine_id: "vps-1".into(),
                hostname: "vps-1".into(),
                group: Some("Pagos".into()),
                machine_type: Some("vps".into()),
                os: Some("linux".into()),
                cpu_pct: Some(22.0),
                ram_pct: Some(45.0),
                ram_used_mb: Some(900.0),
                ram_total_mb: Some(2000.0),
                load1: Some(0.4),
                disk_read_mb_s: Some(0.1),
                disk_write_mb_s: Some(0.2),
                disk_used_pct: Some(50.0),
                storage_hotspots: vec![StorageHotspot { path: "/var/lib/docker".into(), used_mb: 18432 }],
                cpu_temp_c: None,
                top_process: Some("nginx".into()),
                anomaly: None,
            },
            14 * 3600 * 1000,
        ));
        let snap = store.snapshot(14 * 3600 * 1000 + 5_000);
        assert_eq!(snap["machines"][0]["status"], "healthy");
        assert_eq!(snap["machines"][0]["group"], "Pagos");
        assert_eq!(snap["machines"][0]["machineType"], "vps");
        assert_eq!(snap["machines"][0]["peakHourUtc"], 14);

        let stale = store.snapshot(14 * 3600 * 1000 + 50_000);
        assert_eq!(stale["machines"][0]["status"], "offline");
    }

    #[test]
    fn scaling_advice_adapts_disk_copy_to_machine_type_without_naming_providers() {
        let mut store = FleetStore::default();
        let payload = |id: &str, machine_type: &str| IngestPayload {
            machine_id: id.into(),
            hostname: id.into(),
            machine_type: Some(machine_type.into()),
            os: Some("windows".into()),
            cpu_pct: Some(10.0),
            ram_pct: Some(20.0),
            disk_used_pct: Some(90.0),
            ..Default::default()
        };
        store.ingest(payload("laptop-1", "laptop"), 1_000);
        store.ingest(payload("vps-1", "vps"), 1_000);
        let snap = store.snapshot(2_000);
        let machines = snap["machines"].as_array().unwrap();
        let find = |id: &str| machines.iter().find(|m| m["machineId"] == id).unwrap();
        let laptop = find("laptop-1");
        assert_eq!(laptop["scaling"]["title"], "Liberar espacio en disco");
        let laptop_reason = laptop["scaling"]["reason"].as_str().unwrap();
        assert!(!laptop_reason.contains("Docker"));
        assert!(!laptop_reason.contains("Hetzner"));
        let vps = find("vps-1");
        let vps_reason = vps["scaling"]["reason"].as_str().unwrap();
        assert!(vps_reason.contains("Docker"));
        assert!(!vps_reason.contains("Hetzner"));
    }

    #[test]
    fn scaling_advisor_detects_storage_vertical_horizontal_and_downsize() {
        let mut store = FleetStore::default();
        // High disk -> storage
        store.ingest(
            IngestPayload {
                machine_id: "disk-1".into(),
                hostname: "disk-1".into(),
                group: Some("Logs".into()),
                machine_type: Some("vps".into()),
                os: Some("linux".into()),
                cpu_pct: Some(15.0),
                ram_pct: Some(30.0),
                ram_used_mb: None,
                ram_total_mb: None,
                load1: Some(0.2),
                disk_read_mb_s: None,
                disk_write_mb_s: None,
                disk_used_pct: Some(89.0),
                storage_hotspots: Vec::new(),
                cpu_temp_c: None,
                top_process: Some("dockerd".into()),
                anomaly: None,
            },
            1_000,
        );
        // High RAM -> vertical
        store.ingest(
            IngestPayload {
                machine_id: "db-1".into(),
                hostname: "db-1".into(),
                group: Some("CRM".into()),
                machine_type: Some("vps".into()),
                os: Some("linux".into()),
                cpu_pct: Some(40.0),
                ram_pct: Some(93.0),
                ram_used_mb: Some(7400.0),
                ram_total_mb: Some(8000.0),
                load1: Some(1.2),
                disk_read_mb_s: None,
                disk_write_mb_s: None,
                disk_used_pct: Some(40.0),
                storage_hotspots: Vec::new(),
                cpu_temp_c: None,
                top_process: Some("postgres".into()),
                anomaly: None,
            },
            1_000,
        );
        // High CPU + moderate RAM on VPS -> horizontal
        store.ingest(
            IngestPayload {
                machine_id: "api-1".into(),
                hostname: "api-1".into(),
                group: Some("Pagos".into()),
                machine_type: Some("vps".into()),
                os: Some("linux".into()),
                cpu_pct: Some(86.0),
                ram_pct: Some(50.0),
                ram_used_mb: None,
                ram_total_mb: None,
                load1: Some(3.1),
                disk_read_mb_s: None,
                disk_write_mb_s: None,
                disk_used_pct: Some(35.0),
                storage_hotspots: Vec::new(),
                cpu_temp_c: None,
                top_process: Some("node".into()),
                anomaly: None,
            },
            1_000,
        );
        // Idle VPS over 10 samples -> downsize
        for i in 0..10 {
            store.ingest(
                IngestPayload {
                    machine_id: "idle-1".into(),
                    hostname: "idle-1".into(),
                    group: Some("Landing".into()),
                    machine_type: Some("vps".into()),
                    os: Some("linux".into()),
                    cpu_pct: Some(5.0),
                    ram_pct: Some(15.0),
                    ram_used_mb: None,
                    ram_total_mb: None,
                    load1: Some(0.05),
                    disk_read_mb_s: None,
                    disk_write_mb_s: None,
                    disk_used_pct: Some(20.0),
                    storage_hotspots: Vec::new(),
                    cpu_temp_c: None,
                    top_process: Some("caddy".into()),
                    anomaly: None,
                },
                1_000 + i * 1000,
            );
        }
        let snap = store.snapshot(15_000);
        let machines = snap["machines"].as_array().unwrap();
        let find = |id: &str| machines.iter().find(|m| m["machineId"] == id).unwrap();
        assert_eq!(find("disk-1")["scaling"]["action"], "storage");
        assert_eq!(find("db-1")["scaling"]["action"], "vertical");
        assert_eq!(find("api-1")["scaling"]["action"], "horizontal");
        assert_eq!(find("idle-1")["scaling"]["action"], "downsize");
    }

    #[test]
    fn local_desktop_db_maps_latest_sample_and_rejects_stale() {
        let dir = std::env::temp_dir().join(format!(
            "blackbox-hub-local-test-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blackbox.db");
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE sessions (id INTEGER PRIMARY KEY, status TEXT, ram_total_gb REAL);
                 CREATE TABLE samples (id INTEGER PRIMARY KEY, session_id INTEGER, ts INTEGER, cpu_pct REAL, ram_used_gb REAL, ram_pct REAL, cpu_temp_c REAL, disk_read_mb_s REAL, disk_write_mb_s REAL);
                 CREATE TABLE top_processes (id INTEGER PRIMARY KEY, sample_id INTEGER, pid INTEGER, name TEXT, cpu_pct REAL, rank_cpu INTEGER);
                 INSERT INTO sessions VALUES (1, 'ACTIVE', 16.0);
                 INSERT INTO samples VALUES (1, 1, 100000, 12.5, 8.0, 50.0, 61.5, 1.5, 0.5);
                 INSERT INTO top_processes VALUES (1, 1, 42, 'worker.exe', 12.5, 1);
                 INSERT INTO top_processes VALUES (2, 1, 43, 'other.exe', 5.0, 2);",
            )
            .unwrap();
        }
        let (ts, payload) = read_local_payload(
            &path,
            104_000,
            "Anabella",
            "Mis Laptops",
            "laptop",
            Some(84.2),
        )
        .expect("fresh local payload");
        assert_eq!(ts, 100_000);
        assert_eq!(payload.machine_id, "Anabella");
        assert_eq!(payload.hostname, "Anabella");
        assert_eq!(payload.group.as_deref(), Some("Mis Laptops"));
        assert_eq!(payload.machine_type.as_deref(), Some("laptop"));
        assert_eq!(payload.os.as_deref(), Some(std::env::consts::OS));
        assert_eq!(payload.cpu_pct, Some(12.5));
        assert_eq!(payload.ram_pct, Some(50.0));
        assert_eq!(payload.ram_used_mb, Some(8192.0));
        assert_eq!(payload.ram_total_mb, Some(16384.0));
        assert_eq!(payload.cpu_temp_c, Some(61.5));
        assert_eq!(payload.disk_read_mb_s, Some(1.5));
        assert_eq!(payload.disk_write_mb_s, Some(0.5));
        assert_eq!(payload.disk_used_pct, Some(84.2));
        assert_eq!(payload.top_process.as_deref(), Some("worker.exe"));

        assert!(
            read_local_payload(
                &path,
                110_001,
                "Anabella",
                "Mis Laptops",
                "laptop",
                Some(84.2)
            )
            .is_none(),
            "stale sample must not be ingested"
        );
        let missing = dir.join("missing.db");
        assert!(
            read_local_payload(&missing, 104_000, "Anabella", "Local", "laptop", None).is_none()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_includes_local_machine_id_and_sample_count() {
        let mut store = FleetStore {
            local_machine_id: Some("Anabella".into()),
            ..Default::default()
        };
        store.ingest(
            IngestPayload {
                machine_id: "Anabella".into(),
                hostname: "Anabella".into(),
                group: Some("Mis Laptops".into()),
                machine_type: Some("laptop".into()),
                os: Some(std::env::consts::OS.into()),
                cpu_pct: Some(10.0),
                ram_pct: Some(40.0),
                ram_used_mb: Some(4096.0),
                ram_total_mb: Some(16384.0),
                load1: None,
                disk_read_mb_s: None,
                disk_write_mb_s: None,
                disk_used_pct: Some(70.0),
                storage_hotspots: Vec::new(),
                cpu_temp_c: None,
                top_process: Some("worker.exe".into()),
                anomaly: None,
            },
            2_000,
        );
        let snap = store.snapshot(2_500);
        assert_eq!(snap["localMachineId"], "Anabella");
        assert_eq!(snap["machines"][0]["machineId"], "Anabella");
        assert_eq!(snap["machines"][0]["sampleCount"], 1);
    }

    fn payload_for(machine_id: &str, disk_pct: Option<f64>) -> IngestPayload {
        IngestPayload {
            machine_id: machine_id.into(),
            hostname: machine_id.to_uppercase(),
            group: Some("Mis Laptops".into()),
            machine_type: Some("laptop".into()),
            os: Some("windows".into()),
            cpu_pct: Some(20.0),
            ram_pct: Some(50.0),
            disk_used_pct: disk_pct,
            top_process: Some("node".into()),
            ..Default::default()
        }
    }

    #[test]
    fn remote_threshold_anomalies_emit_on_transition_escalation_and_skip_local() {
        let mut store = FleetStore {
            local_machine_id: Some("ANABELLA".into()),
            ..Default::default()
        };
        let (accepted, emitted) = store.ingest_detailed(payload_for("gabo", Some(97.0)), 1_000);
        assert!(accepted);
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].kind, "disk_pressure");
        assert_eq!(emitted[0].severity, "critical");
        assert_eq!(emitted[0].origin, "threshold");
        assert_eq!(emitted[0].value, Some(97.0));
        assert_eq!(emitted[0].threshold, Some(92.0));
        assert_eq!(store.anomalies.len(), 1);

        let (_, emitted) = store.ingest_detailed(payload_for("gabo", Some(97.0)), 2_000);
        assert!(emitted.is_empty(), "same severity must not re-alert");
        assert_eq!(store.anomalies.len(), 1);
        let (_, emitted) =
            store.ingest_detailed(payload_for("gabo", Some(97.0)), 1_000_000_000);
        assert!(emitted.is_empty(), "ongoing pressure never repeats over time");

        let (_, emitted) = store.ingest_detailed(payload_for("vps-1", Some(86.0)), 1_000);
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].severity, "warning");
        assert_eq!(emitted[0].threshold, Some(85.0));
        let (_, emitted) = store.ingest_detailed(payload_for("vps-1", Some(97.0)), 1_500);
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].severity, "critical");
        let (_, emitted) = store.ingest_detailed(payload_for("vps-1", Some(97.0)), 2_000);
        assert!(emitted.is_empty());

        let (_, emitted) = store.ingest_detailed(payload_for("vps-1", Some(86.0)), 2_100);
        assert!(emitted.is_empty(), "downgrade within warning range stays quiet");
        let (_, emitted) = store.ingest_detailed(payload_for("vps-1", Some(97.0)), 2_200);
        assert_eq!(emitted.len(), 1, "re-escalation after downgrade alerts");
        assert_eq!(emitted[0].severity, "critical");

        let (_, emitted) = store.ingest_detailed(payload_for("vps-1", Some(40.0)), 2_300);
        assert!(emitted.is_empty());
        let (_, emitted) = store.ingest_detailed(payload_for("vps-1", Some(86.0)), 2_400);
        assert_eq!(emitted.len(), 1, "normalized condition resets the threshold");
        assert_eq!(emitted[0].severity, "warning");

        let (_, emitted) = store.ingest_detailed(payload_for("ANABELLA", Some(99.0)), 5_000);
        assert!(emitted.is_empty(), "local desktop node is handled by its own outbox");
        assert!(store.anomalies.iter().all(|a| a.machine_id != "ANABELLA"));

        let snap = store.snapshot(5_100);
        let anomalies = snap["anomalies"].as_array().unwrap();
        assert!(anomalies.iter().all(|a| a.get("origin").is_some()));
        assert!(anomalies.iter().any(|a| a["kind"] == "disk_pressure"));
    }

    #[test]
    fn reported_anomaly_keeps_value_threshold_and_emits_outbound() {
        let mut store = FleetStore::default();
        let mut payload = payload_for("gabo", Some(50.0));
        payload.cpu_pct = Some(90.0);
        payload.anomaly = Some(json!({
            "kind": "crypto_mining",
            "severity": "critical",
            "value": 88.5,
            "threshold": 75.0,
            "message": "CPU minera sostenida"
        }));
        let (accepted, emitted) = store.ingest_detailed(payload, 9_000);
        assert!(accepted);
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].origin, "reported");
        assert_eq!(emitted[0].kind, "crypto_mining");
        assert_eq!(emitted[0].value, Some(88.5));
        assert_eq!(emitted[0].threshold, Some(75.0));
        let snap = store.snapshot(9_100);
        assert_eq!(snap["anomalies"][0]["origin"], "reported");
        assert_eq!(snap["anomalies"][0]["value"], 88.5);
    }

    #[test]
    fn hub_ingest_reads_body_split_across_tcp_writes() {
        use std::io::{Read, Write};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let store = Arc::new(Mutex::new(FleetStore::default()));
        let store_server = Arc::clone(&store);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_hub_client(stream, &store_server, &None, None);
        });
        let mut client = TcpStream::connect(addr).unwrap();
        let body = r#"{"machineId":"split-1","hostname":"split-1","group":"Pagos","machineType":"vps","os":"linux","cpuPct":25.0,"ramPct":40.0,"diskUsedPct":30.0,"topProcess":"nginx"}"#;
        let head = format!(
            "POST /ingest HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        client.write_all(head.as_bytes()).unwrap();
        client.flush().unwrap();
        thread::sleep(Duration::from_millis(30));
        client.write_all(body.as_bytes()).unwrap();
        client.flush().unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        server.join().unwrap();
        assert!(
            response.starts_with("HTTP/1.1 202 Accepted"),
            "unexpected response: {response}"
        );
        let guard = store.lock().unwrap();
        let machine = guard
            .machines
            .get("split-1")
            .expect("machine ingested across TCP writes");
        assert_eq!(machine.group, "Pagos");
        assert_eq!(machine.top_process.as_deref(), Some("nginx"));
    }

    fn hub_get(path: &str) -> String {
        use std::io::{Read, Write};
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let store = Arc::new(Mutex::new(FleetStore::default()));
        let store_server = Arc::clone(&store);
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            handle_hub_client(stream, &store_server, &None, None);
        });
        let mut client = TcpStream::connect(addr).unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        client.write_all(request.as_bytes()).unwrap();
        client.flush().unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).unwrap();
        server.join().unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    #[test]
    fn hub_serves_installable_pwa_assets() {
        let dashboard = hub_get("/");
        assert!(dashboard.starts_with("HTTP/1.1 200 OK"));
        assert!(dashboard.contains("text/html"));
        assert!(dashboard.contains("rel=\"manifest\" href=\"/manifest.webmanifest\""));
        assert!(dashboard.contains("serviceWorker.register(\"/sw.js\")"));
        assert!(dashboard.contains("apple-touch-icon"));

        let manifest = hub_get("/manifest.webmanifest");
        assert!(manifest.starts_with("HTTP/1.1 200 OK"));
        assert!(manifest.contains("application/manifest+json"));
        assert!(manifest.contains("\"display\": \"standalone\""));
        assert!(manifest.contains("/icon-512.png"));
        assert!(manifest.contains("maskable"));

        let sw = hub_get("/sw.js");
        assert!(sw.starts_with("HTTP/1.1 200 OK"));
        assert!(sw.contains("text/javascript"));
        assert!(sw.contains("self.addEventListener(\"fetch\""));
        assert!(sw.contains("/assets/ibm-plex-sans.woff2"));
        assert!(sw.contains("/assets/ibm-plex-mono-500.woff2"));

        for (path, min_len) in [
            ("/icon-180.png", 5_000),
            ("/icon-192.png", 5_000),
            ("/icon-512.png", 10_000),
            ("/icon-maskable-512.png", 10_000),
        ] {
            let response = hub_get(path);
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{path}: {}", &response[..response.len().min(80)]);
            assert!(response.contains("image/png"), "{path} content type");
            assert!(response.len() >= min_len, "{path} too small: {}", response.len());
        }
    }
}
