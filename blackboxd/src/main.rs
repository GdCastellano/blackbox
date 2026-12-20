//! `blackboxd` — headless BlackBox flight recorder for Linux VPS/VMs.
//!
//! Collects 1 Hz system metrics from `/proc` (CPU, RAM, load average, disk I/O)
//! into SQLite WAL (`synchronous = FULL`) and exposes a loopback-only HTTP
//! server with:
//!   - `GET  /health` -> liveness JSON
//!   - `GET  /status` -> latest sample + rolling summary
//!   - `POST /mcp`    -> JSON-RPC 2.0 MCP endpoint (`get_current_health`,
//!                       `get_recent_samples`, `get_anomalies`)
//!
//! Designed for tiny VPS instances (~5 MB RSS, zero Tokio/GUI overhead).

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const DEFAULT_PORT: u16 = 47821;
const RETENTION_SECONDS: i64 = 24 * 3600;
const ANOMALY_RETENTION_SECONDS: i64 = 7 * 24 * 3600;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_REQUEST_BYTES: usize = 1024 * 1024;
const ANOMALY_OPEN_THRESHOLD: f64 = 90.0;
const ANOMALY_CLOSE_THRESHOLD: f64 = 85.0;
const ANOMALY_CRITICAL_THRESHOLD: f64 = 95.0;
const HUB_QUEUE_CAPACITY: usize = 16;
const HUB_HEARTBEAT_TICKS: u64 = 10;
const HTTP_WORKERS: usize = 4;
const HTTP_QUEUE_CAPACITY: usize = 32;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const MINING_SCAN_EVERY_TICKS: u64 = 5;
const MINING_ALERT_COOLDOWN_MS: i64 = 60_000;

/// Binaries commonly shipped by cryptocurrency miners. Matched against the
/// process `comm` and the basename of `argv[0]` with a boundary check so names
/// like `xmrigger` do not match `xmrig`.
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

/// Well-known mining pool hostnames matched on domain-label boundaries.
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
fn crypto_mining_indicator(comm: &str, cmdline: &str) -> Option<String> {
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
struct MiningAlertState {
    last_alert_ms: HashMap<(u32, String), i64>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl MiningAlertState {
    fn new() -> Self {
        Self {
            last_alert_ms: HashMap::new(),
        }
    }

    fn prune(&mut self, now_ms: i64) {
        let cutoff = now_ms - MINING_ALERT_COOLDOWN_MS;
        self.last_alert_ms.retain(|_, last| *last > cutoff);
    }

    fn should_alert(&mut self, pid: u32, name: &str, now_ms: i64) -> bool {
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
struct MiningProcess {
    pid: u32,
    name: String,
    reason: String,
}

#[cfg(target_os = "linux")]
fn scan_mining_processes() -> Vec<MiningProcess> {
    let mut findings = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return findings;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let proc_dir = entry.path();
        let comm = std::fs::read_to_string(proc_dir.join("comm")).unwrap_or_default();
        let comm = comm.trim();
        let cmdline_bytes = std::fs::read(proc_dir.join("cmdline")).unwrap_or_default();
        let cmdline = String::from_utf8_lossy(&cmdline_bytes);
        if let Some(reason) = crypto_mining_indicator(comm, &cmdline) {
            let name = if comm.is_empty() {
                let argv0 = cmdline.split('\0').next().unwrap_or("");
                let base = argv0
                    .rsplit(|c| c == '/' || c == '\\')
                    .next()
                    .unwrap_or(argv0)
                    .trim();
                if base.is_empty() {
                    "unknown".to_string()
                } else {
                    base.to_string()
                }
            } else {
                comm.to_string()
            };
            findings.push(MiningProcess { pid, name, reason });
        }
    }
    findings
}

#[cfg(target_os = "linux")]
fn scan_and_record_miners(
    conn: &Connection,
    alerts: &mut MiningAlertState,
    now_ms: i64,
) -> Vec<Value> {
    let mut hub_anomalies = Vec::new();
    alerts.prune(now_ms);
    for proc in scan_mining_processes() {
        if !alerts.should_alert(proc.pid, &proc.name, now_ms) {
            continue;
        }
        let message = format!(
            "Crypto mining detected: {} (pid {}) — {}",
            proc.name, proc.pid, proc.reason
        );
        if let Err(err) = conn.execute(
            "INSERT INTO anomalies (ts, kind, severity, value, threshold, message, peak_ts, ended_ts, peak_value)
             VALUES (?1, 'crypto_mining', 'critical', 1.0, 1.0, ?2, ?1, ?1, 1.0)",
            params![now_ms, message],
        ) {
            DB_ERROR_LOG.warn(&format!("blackboxd: failed to persist crypto_mining anomaly: {err}"));
        }
        hub_anomalies.push(json!({
            "ts": now_ms,
            "kind": "crypto_mining",
            "severity": "critical",
            "value": 1.0,
            "message": message,
        }));
    }
    hub_anomalies
}

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

struct RateLimitedLog {
    last: Mutex<Option<Instant>>,
    interval: Duration,
}

impl RateLimitedLog {
    const fn new(interval: Duration) -> Self {
        Self {
            last: Mutex::new(None),
            interval,
        }
    }

    fn warn(&self, message: &str) {
        let now = Instant::now();
        if let Ok(mut last) = self.last.lock() {
            let due = match *last {
                Some(prev) => now.saturating_duration_since(prev) >= self.interval,
                None => true,
            };
            if !due {
                return;
            }
            *last = Some(now);
        }
        eprintln!("{message}");
    }
}

static DB_ERROR_LOG: RateLimitedLog = RateLimitedLog::new(Duration::from_secs(60));
static ACCEPT_ERROR_LOG: RateLimitedLog = RateLimitedLog::new(Duration::from_secs(60));
static HUB_FULL_LOG: RateLimitedLog = RateLimitedLog::new(Duration::from_secs(60));
static HTTP_FULL_LOG: RateLimitedLog = RateLimitedLog::new(Duration::from_secs(60));

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Sample {
    ts: i64,
    cpu_pct: f64,
    ram_pct: f64,
    ram_used_mb: f64,
    ram_total_mb: f64,
    load1: f64,
    disk_read_mb_s: f64,
    disk_write_mb_s: f64,
}

#[derive(Debug, Clone, Default)]
struct PrevCounters {
    cpu_total: u64,
    cpu_idle: u64,
    disk_read_sectors: u64,
    disk_write_sectors: u64,
    ts_ms: i64,
}

struct SharedState {
    db: Mutex<Connection>,
    hostname: String,
    latest: Mutex<Option<Sample>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Severity {
    Warning,
    Critical,
}

impl Severity {
    fn from_metric(metric: f64) -> Self {
        if metric >= ANOMALY_CRITICAL_THRESHOLD {
            Severity::Critical
        } else {
            Severity::Warning
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone)]
struct AnomalyAlert {
    ts: i64,
    kind: &'static str,
    severity: Severity,
    value: f64,
    message: String,
}

impl AnomalyAlert {
    fn to_json(&self) -> Value {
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
struct ActiveEpisode {
    id: i64,
    peak_value: f64,
    peak_ts: i64,
    severity: Severity,
}

#[derive(Debug)]
struct EpisodeTracker {
    kind: &'static str,
    active: Option<ActiveEpisode>,
}

impl EpisodeTracker {
    fn new(kind: &'static str) -> Self {
        Self { kind, active: None }
    }

    fn observe(
        &mut self,
        conn: &Connection,
        metric: f64,
        ts: i64,
        message: String,
    ) -> rusqlite::Result<Option<AnomalyAlert>> {
        if let Some(active) = self.active.as_mut() {
            if metric >= ANOMALY_CLOSE_THRESHOLD {
                let metric_severity = Severity::from_metric(metric);
                let new_severity = if active.severity == Severity::Critical {
                    Severity::Critical
                } else {
                    metric_severity
                };
                let peak_changed = metric > active.peak_value;
                let escalated =
                    active.severity == Severity::Warning && new_severity == Severity::Critical;
                if !peak_changed && !escalated {
                    return Ok(None);
                }
                let new_peak_value = if peak_changed {
                    metric
                } else {
                    active.peak_value
                };
                let new_peak_ts = if peak_changed { ts } else { active.peak_ts };
                conn.execute(
                    "UPDATE anomalies
                     SET peak_ts = ?1, peak_value = ?2, value = ?3, severity = ?4, message = ?5
                     WHERE id = ?6",
                    params![
                        new_peak_ts,
                        new_peak_value,
                        metric,
                        new_severity.as_str(),
                        message,
                        active.id
                    ],
                )?;
                active.peak_ts = new_peak_ts;
                active.peak_value = new_peak_value;
                active.severity = new_severity;
                if escalated {
                    return Ok(Some(AnomalyAlert {
                        ts,
                        kind: self.kind,
                        severity: new_severity,
                        value: metric,
                        message,
                    }));
                }
                return Ok(None);
            }
            let id = active.id;
            conn.execute(
                "UPDATE anomalies SET ended_ts = ?1 WHERE id = ?2",
                params![ts, id],
            )?;
            self.active = None;
            return Ok(None);
        }

        if metric >= ANOMALY_OPEN_THRESHOLD {
            let severity = Severity::from_metric(metric);
            conn.execute(
                "INSERT INTO anomalies
                     (ts, kind, severity, value, threshold, message, peak_ts, ended_ts, peak_value)
                 VALUES (?1, ?2, ?3, ?4, 90.0, ?5, ?1, NULL, ?4)",
                params![ts, self.kind, severity.as_str(), metric, message],
            )?;
            let id = conn.last_insert_rowid();
            self.active = Some(ActiveEpisode {
                id,
                peak_value: metric,
                peak_ts: ts,
                severity,
            });
            return Ok(Some(AnomalyAlert {
                ts,
                kind: self.kind,
                severity,
                value: metric,
                message,
            }));
        }
        Ok(None)
    }
}

#[derive(Debug)]
struct EpisodeTrackers {
    ram: EpisodeTracker,
    cpu: EpisodeTracker,
}

impl Default for EpisodeTrackers {
    fn default() -> Self {
        Self {
            ram: EpisodeTracker::new("ram_pressure"),
            cpu: EpisodeTracker::new("cpu_spike"),
        }
    }
}

struct HubJob {
    sample: Sample,
    anomaly: Option<Value>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn add_column_if_missing(
    conn: &Connection,
    table: &str,
    column: &str,
    decl: &str,
) -> rusqlite::Result<()> {
    let sql = format!("ALTER TABLE {table} ADD COLUMN {column} {decl}");
    match conn.execute(&sql, []) {
        Ok(_) => Ok(()),
        Err(err) if err.to_string().to_ascii_lowercase().contains("duplicate column name") => {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

fn init_db(path: &Path) -> rusqlite::Result<Connection> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA auto_vacuum = INCREMENTAL;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA busy_timeout = 5000;
         PRAGMA journal_size_limit = 4194304;",
    )?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS samples (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             ts INTEGER NOT NULL,
             cpu_pct REAL NOT NULL,
             ram_pct REAL NOT NULL,
             ram_used_mb REAL NOT NULL,
             ram_total_mb REAL NOT NULL,
             load1 REAL NOT NULL,
             disk_read_mb_s REAL NOT NULL,
             disk_write_mb_s REAL NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples (ts);
         CREATE TABLE IF NOT EXISTS anomalies (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             ts INTEGER NOT NULL,
             kind TEXT NOT NULL,
             severity TEXT NOT NULL,
             value REAL NOT NULL,
             threshold REAL NOT NULL,
             message TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_anomalies_ts ON anomalies (ts);",
    )?;
    add_column_if_missing(&conn, "anomalies", "peak_ts", "INTEGER")?;
    add_column_if_missing(&conn, "anomalies", "ended_ts", "INTEGER")?;
    add_column_if_missing(&conn, "anomalies", "peak_value", "REAL")?;
    Ok(conn)
}

fn open_reader(path: &Path) -> rusqlite::Result<Connection> {
    let conn = if path == Path::new(":memory:") {
        Connection::open_in_memory()?
    } else {
        Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?
    };
    conn.execute_batch(
        "PRAGMA query_only = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    Ok(conn)
}

fn read_hostname() -> String {
    #[cfg(target_os = "linux")]
    if let Ok(name) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "unknown-host".into())
}

#[cfg(target_os = "linux")]
fn parse_cpu_stat(content: &str) -> (u64, u64) {
    let Some(first) = content.lines().next() else {
        return (0, 0);
    };
    let nums: Vec<u64> = first
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if nums.len() < 4 {
        return (0, 0);
    }
    let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
    let total: u64 = nums.iter().sum();
    (total, idle)
}

#[cfg(target_os = "linux")]
fn parse_meminfo(content: &str) -> (f64, f64) {
    let mut total_kb: f64 = 0.0;
    let mut avail_kb: f64 = 0.0;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0.0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0.0);
        }
    }
    let total_mb = total_kb / 1024.0;
    let used_mb = (total_kb - avail_kb).max(0.0) / 1024.0;
    (used_mb, total_mb)
}

fn is_virtual_block_name(name: &str) -> bool {
    ["loop", "ram", "zram", "sr", "fd"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn is_ascii_lower_letters(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_lowercase())
}

fn is_ascii_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn matches_fallback_disk_name(name: &str) -> bool {
    if let Some(rest) = name
        .strip_prefix("sd")
        .or_else(|| name.strip_prefix("vd"))
        .or_else(|| name.strip_prefix("xvd"))
    {
        return is_ascii_lower_letters(rest);
    }
    if let Some(rest) = name.strip_prefix("nvme") {
        let Some((disk, part)) = rest.split_once('n') else {
            return false;
        };
        return is_ascii_digits(disk) && is_ascii_digits(part);
    }
    if let Some(rest) = name.strip_prefix("mmcblk") {
        return is_ascii_digits(rest);
    }
    false
}

fn is_physical_root_disk(name: &str, sys_block_root: &Path) -> bool {
    if is_virtual_block_name(name) {
        return false;
    }
    if sys_block_root.is_dir() {
        if !sys_block_root.join(name).exists() {
            return false;
        }
        if name.starts_with("dm-") || name.starts_with("md") {
            let slaves = sys_block_root.join(name).join("slaves");
            return match std::fs::read_dir(slaves) {
                Ok(mut entries) => entries.next().is_none(),
                Err(err) if err.kind() == ErrorKind::NotFound => true,
                Err(_) => false,
            };
        }
        return true;
    }
    matches_fallback_disk_name(name)
}

fn parse_diskstats_with_sys(content: &str, sys_block_root: &Path) -> (u64, u64) {
    let mut read_sectors = 0u64;
    let mut write_sectors = 0u64;
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let name = cols[2];
        if !is_physical_root_disk(name, sys_block_root) {
            continue;
        }
        read_sectors += cols[5].parse::<u64>().unwrap_or(0);
        write_sectors += cols[9].parse::<u64>().unwrap_or(0);
    }
    (read_sectors, write_sectors)
}

#[cfg(target_os = "linux")]
fn parse_diskstats(content: &str) -> (u64, u64) {
    parse_diskstats_with_sys(content, Path::new("/sys/block"))
}

fn collect_sample(prev: &mut PrevCounters) -> Sample {
    let ts = now_ms();
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string("/proc/stat").unwrap_or_default();
        let (cpu_total, cpu_idle) = parse_cpu_stat(&stat);
        let d_total = cpu_total.saturating_sub(prev.cpu_total);
        let d_idle = cpu_idle.saturating_sub(prev.cpu_idle);
        let cpu_pct = if prev.ts_ms > 0 && d_total > 0 {
            ((d_total.saturating_sub(d_idle)) as f64 / d_total as f64 * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };

        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let (ram_used_mb, ram_total_mb) = parse_meminfo(&meminfo);
        let ram_pct = if ram_total_mb > 0.0 {
            (ram_used_mb / ram_total_mb * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };

        let load1 = std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
            .unwrap_or(0.0);

        let diskstats = std::fs::read_to_string("/proc/diskstats").unwrap_or_default();
        let (r_sec, w_sec) = parse_diskstats(&diskstats);
        let dt_s = ((ts - prev.ts_ms) as f64 / 1000.0).max(0.1);
        let disk_read_mb_s = if prev.ts_ms > 0 {
            (r_sec.saturating_sub(prev.disk_read_sectors) as f64 * 512.0) / 1_048_576.0 / dt_s
        } else {
            0.0
        };
        let disk_write_mb_s = if prev.ts_ms > 0 {
            (w_sec.saturating_sub(prev.disk_write_sectors) as f64 * 512.0) / 1_048_576.0 / dt_s
        } else {
            0.0
        };

        prev.cpu_total = cpu_total;
        prev.cpu_idle = cpu_idle;
        prev.disk_read_sectors = r_sec;
        prev.disk_write_sectors = w_sec;
        prev.ts_ms = ts;

        Sample {
            ts,
            cpu_pct: (cpu_pct * 10.0).round() / 10.0,
            ram_pct: (ram_pct * 10.0).round() / 10.0,
            ram_used_mb: (ram_used_mb * 10.0).round() / 10.0,
            ram_total_mb: (ram_total_mb * 10.0).round() / 10.0,
            load1: (load1 * 100.0).round() / 100.0,
            disk_read_mb_s: (disk_read_mb_s * 100.0).round() / 100.0,
            disk_write_mb_s: (disk_write_mb_s * 100.0).round() / 100.0,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        prev.ts_ms = ts;
        Sample {
            ts,
            cpu_pct: 0.0,
            ram_pct: 0.0,
            ram_used_mb: 0.0,
            ram_total_mb: 0.0,
            load1: 0.0,
            disk_read_mb_s: 0.0,
            disk_write_mb_s: 0.0,
        }
    }
}

fn evaluate_and_persist(
    conn: &Connection,
    sample: &Sample,
    tick: u64,
    trackers: &mut EpisodeTrackers,
) -> rusqlite::Result<Vec<AnomalyAlert>> {
    conn.execute(
        "INSERT INTO samples (ts, cpu_pct, ram_pct, ram_used_mb, ram_total_mb, load1, disk_read_mb_s, disk_write_mb_s)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            sample.ts,
            sample.cpu_pct,
            sample.ram_pct,
            sample.ram_used_mb,
            sample.ram_total_mb,
            sample.load1,
            sample.disk_read_mb_s,
            sample.disk_write_mb_s,
        ],
    )?;

    let mut alerts = Vec::new();
    let ram_message = format!(
        "RAM pressure: {:.1}% ({:.0}/{:.0} MB)",
        sample.ram_pct, sample.ram_used_mb, sample.ram_total_mb
    );
    if let Some(alert) = trackers
        .ram
        .observe(conn, sample.ram_pct, sample.ts, ram_message)?
    {
        alerts.push(alert);
    }
    let cpu_message = format!(
        "CPU spike: {:.1}% (load1 {:.2})",
        sample.cpu_pct, sample.load1
    );
    if let Some(alert) = trackers
        .cpu
        .observe(conn, sample.cpu_pct, sample.ts, cpu_message)?
    {
        alerts.push(alert);
    }

    if tick % 300 == 0 {
        let sample_cutoff = sample.ts - RETENTION_SECONDS * 1000;
        let anomaly_cutoff = sample.ts - ANOMALY_RETENTION_SECONDS * 1000;
        conn.execute(
            "DELETE FROM samples WHERE ts < ?1",
            params![sample_cutoff],
        )?;
        conn.execute(
            "DELETE FROM anomalies WHERE ts < ?1",
            params![anomaly_cutoff],
        )?;
    }
    Ok(alerts)
}

fn mcp_tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "get_current_health",
                "description": "Latest 1 Hz telemetry snapshot from this Linux host (CPU, RAM, load average, disk I/O).",
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "get_recent_samples",
                "description": "Recent 1 Hz samples recorded in SQLite WAL.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 3600, "default": 60 } }
                }
            },
            {
                "name": "get_anomalies",
                "description": "Recent CPU/RAM anomalies recorded on this host.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 20 } }
                }
            }
        ]
    })
}

fn parse_limit(args: &Value, default: i64, min: i64, max: i64) -> Result<i64, String> {
    match args.get("limit") {
        None | Some(Value::Null) => Ok(default),
        Some(value) => {
            let Some(limit) = value.as_i64() else {
                return Err("limit must be an integer".to_string());
            };
            if !(min..=max).contains(&limit) {
                return Err(format!("limit must be between {min} and {max}"));
            }
            Ok(limit)
        }
    }
}

fn handle_mcp_rpc(state: &SharedState, req: &Value) -> Option<Value> {
    let id = req.get("id")?.clone();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!({}));

    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2025-06-18",
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "blackboxd", "version": env!("CARGO_PKG_VERSION") }
        }),
        "ping" => json!({}),
        "tools/list" => mcp_tools_list(),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            let payload = match name {
                "get_current_health" => {
                    let latest = state.latest.lock().ok().and_then(|g| g.clone());
                    json!({ "host": state.hostname, "latest": latest })
                }
                "get_recent_samples" => {
                    let limit = match parse_limit(&args, 60, 1, 3600) {
                        Ok(limit) => limit,
                        Err(message) => {
                            return Some(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32602, "message": message }
                            }));
                        }
                    };
                    let mut rows = Vec::new();
                    if let Ok(conn) = state.db.lock() {
                        if let Ok(mut stmt) = conn.prepare(
                            "SELECT ts, cpu_pct, ram_pct, ram_used_mb, ram_total_mb, load1, disk_read_mb_s, disk_write_mb_s
                             FROM samples ORDER BY ts DESC LIMIT ?1",
                        ) {
                            if let Ok(iter) = stmt.query_map(params![limit], |r| {
                                Ok(json!({
                                    "ts": r.get::<_, i64>(0)?,
                                    "cpuPct": r.get::<_, f64>(1)?,
                                    "ramPct": r.get::<_, f64>(2)?,
                                    "ramUsedMb": r.get::<_, f64>(3)?,
                                    "ramTotalMb": r.get::<_, f64>(4)?,
                                    "load1": r.get::<_, f64>(5)?,
                                    "diskReadMbS": r.get::<_, f64>(6)?,
                                    "diskWriteMbS": r.get::<_, f64>(7)?,
                                }))
                            }) {
                                for item in iter.flatten() {
                                    rows.push(item);
                                }
                            }
                        }
                    }
                    rows.reverse();
                    json!({ "host": state.hostname, "samples": rows })
                }
                "get_anomalies" => {
                    let limit = match parse_limit(&args, 20, 1, 200) {
                        Ok(limit) => limit,
                        Err(message) => {
                            return Some(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32602, "message": message }
                            }));
                        }
                    };
                    let mut rows = Vec::new();
                    if let Ok(conn) = state.db.lock() {
                        if let Ok(mut stmt) = conn.prepare(
                            "SELECT id, ts, kind, severity, value, threshold, message, peak_ts, ended_ts, peak_value
                             FROM anomalies ORDER BY ts DESC LIMIT ?1",
                        ) {
                            if let Ok(iter) = stmt.query_map(params![limit], |r| {
                                Ok(json!({
                                    "id": r.get::<_, i64>(0)?,
                                    "ts": r.get::<_, i64>(1)?,
                                    "kind": r.get::<_, String>(2)?,
                                    "severity": r.get::<_, String>(3)?,
                                    "value": r.get::<_, f64>(4)?,
                                    "threshold": r.get::<_, f64>(5)?,
                                    "message": r.get::<_, String>(6)?,
                                    "peakTs": r.get::<_, Option<i64>>(7)?,
                                    "endedTs": r.get::<_, Option<i64>>(8)?,
                                    "peakValue": r.get::<_, Option<f64>>(9)?,
                                }))
                            }) {
                                for item in iter.flatten() {
                                    rows.push(item);
                                }
                            }
                        }
                    }
                    json!({ "host": state.hostname, "anomalies": rows })
                }
                other => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": format!("Unknown tool: {other}") }
                    }));
                }
            };
            json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&payload).unwrap_or_default() }]
            })
        }
        other => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {other}") }
            }));
        }
    };

    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

fn write_http_response(mut stream: TcpStream, status: &str, body: &str, head_only: bool) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    if !head_only {
        let _ = stream.write_all(body.as_bytes());
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
}

/// Reads one complete HTTP/1.x request, honoring `Content-Length` across
/// arbitrary TCP segmentation. Chunked bodies are rejected explicitly.
fn read_http_request<R: Read>(reader: &mut R) -> Result<String, (&'static str, &'static str)> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(("431 Request Header Fields Too Large", "headers too large"));
        }
        let n = reader
            .read(&mut chunk)
            .map_err(|_| ("400 Bad Request", "failed to read request"))?;
        if n == 0 {
            return Err(("400 Bad Request", "incomplete request"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    if header_end > MAX_HEADER_BYTES {
        return Err(("431 Request Header Fields Too Large", "headers too large"));
    }

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut content_length = 0usize;
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding")
            && !value.eq_ignore_ascii_case("identity")
        {
            return Err((
                "501 Not Implemented",
                "transfer-encoding is not supported",
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value
                .parse::<usize>()
                .map_err(|_| ("400 Bad Request", "invalid Content-Length"))?;
        }
    }

    let total = header_end
        .checked_add(content_length)
        .ok_or(("413 Payload Too Large", "request too large"))?;
    if total > MAX_REQUEST_BYTES {
        return Err(("413 Payload Too Large", "request too large"));
    }
    while buf.len() < total {
        let n = reader
            .read(&mut chunk)
            .map_err(|_| ("400 Bad Request", "failed to read request"))?;
        if n == 0 {
            return Err(("400 Bad Request", "incomplete body"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_REQUEST_BYTES {
            return Err(("413 Payload Too Large", "request too large"));
        }
    }
    buf.truncate(total);
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn respond_mcp(state: &SharedState, body: &str) -> (&'static str, String) {
    let Ok(req) = serde_json::from_str::<Value>(body.trim()) else {
        return (
            "400 Bad Request",
            r#"{"error":"invalid JSON"}"#.to_string(),
        );
    };
    if !req.is_object() {
        // MCP 2025-06-18 has no JSON-RPC batching; reject arrays instead of faking a 202.
        return (
            "400 Bad Request",
            r#"{"error":"invalid JSON-RPC request"}"#.to_string(),
        );
    }
    match handle_mcp_rpc(state, &req) {
        Some(resp) => ("200 OK", resp.to_string()),
        None => ("202 Accepted", String::new()),
    }
}

fn route_request(
    state: &SharedState,
    method: &str,
    raw_path: &str,
    body: &str,
) -> (&'static str, String, bool) {
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    match (method, path) {
        ("GET", "/health") | ("HEAD", "/health") => {
            let body = json!({
                "status": "ok",
                "service": "blackboxd",
                "host": state.hostname
            })
            .to_string();
            ("200 OK", body, method == "HEAD")
        }
        ("GET", "/status") | ("HEAD", "/status") => {
            let latest = state.latest.lock().ok().and_then(|g| g.clone());
            let body = json!({ "host": state.hostname, "latest": latest }).to_string();
            ("200 OK", body, method == "HEAD")
        }
        ("POST", "/mcp") => {
            let (status, resp) = respond_mcp(state, body);
            (status, resp, false)
        }
        ("GET", "/mcp") => (
            "405 Method Not Allowed",
            r#"{"error":"use POST"}"#.to_string(),
            false,
        ),
        _ => (
            "404 Not Found",
            r#"{"error":"not found"}"#.to_string(),
            false,
        ),
    }
}

fn handle_client(mut stream: TcpStream, state: &SharedState) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let text = match read_http_request(&mut stream) {
        Ok(text) => text,
        Err((status, message)) => {
            write_http_response(
                stream,
                status,
                &json!({ "error": message }).to_string(),
                false,
            );
            return;
        }
    };
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut line = head.lines().next().unwrap_or("").split_whitespace();
    let method = line.next().unwrap_or("");
    let raw_path = line.next().unwrap_or("");
    let (status, resp, head_only) = route_request(state, method, raw_path, body);
    write_http_response(stream, status, &resp, head_only);
}

fn default_db_path() -> PathBuf {
    if let Ok(path) = std::env::var("BLACKBOX_DB") {
        return PathBuf::from(path);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/share/blackbox/blackboxd.db")
}

/// Builds a curl `-K -` config line that carries the hub token on stdin so the
/// secret never appears in `/proc/<pid>/cmdline`. Newlines are rejected to
/// prevent curl config-directive injection.
fn curl_header_config(token: &str) -> Option<String> {
    if token.contains('\r') || token.contains('\n') {
        return None;
    }
    let escaped = token.replace('\\', "\\\\").replace('"', "\\\"");
    Some(format!("header = \"X-BlackBox-Token: {escaped}\"\n"))
}

fn push_to_hub(
    url: &str,
    token: &str,
    hostname: &str,
    sample: &Sample,
    anomaly: Option<Value>,
) {
    let mut payload = json!({
        "machineId": hostname,
        "hostname": hostname,
        "os": std::env::consts::OS,
        "cpuPct": sample.cpu_pct,
        "ramPct": sample.ram_pct,
        "ramUsedMb": sample.ram_used_mb,
        "ramTotalMb": sample.ram_total_mb,
        "load1": sample.load1,
        "diskReadMbS": sample.disk_read_mb_s,
        "diskWriteMbS": sample.disk_write_mb_s,
    });
    if let (Some(obj), Some(anom)) = (payload.as_object_mut(), anomaly) {
        obj.insert("anomaly".into(), anom);
    }
    let Some(header_config) = curl_header_config(token) else {
        return;
    };
    let body = payload.to_string();
    let Ok(mut child) = std::process::Command::new("curl")
        .args([
            "-fsS",
            "--max-time",
            "5",
            "-X",
            "POST",
            url,
            "-H",
            "Content-Type: application/json",
            "-K",
            "-",
            "-d",
            &body,
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(header_config.as_bytes());
    }
    let _ = child.wait();
}

fn enqueue_hub_job(tx: &SyncSender<HubJob>, job: HubJob) {
    match tx.try_send(job) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => {
            HUB_FULL_LOG.warn("blackboxd: hub push queue full; dropping alert");
        }
        Err(TrySendError::Disconnected(_)) => {
            HUB_FULL_LOG.warn("blackboxd: hub push worker disconnected");
        }
    }
}

/// Returns the next 1 Hz target and how long to sleep before it. Keeps tick
/// alignment when on time and resets the phase (no burst) when running late.
fn next_tick_after(now: Instant, target: Instant) -> (Instant, Duration) {
    if now < target {
        (target + Duration::from_secs(1), target - now)
    } else {
        (now + Duration::from_secs(1), Duration::ZERO)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliAction {
    Run,
    Help,
    Version,
    Check,
}

fn usage_text() -> String {
    format!(
        "blackboxd {version}\n\n\
Usage:\n  blackboxd [OPTIONS]\n\n\
Options:\n  -h, --help     Print this help and exit\n  -V, --version  Print version and exit\n      --check    Open/init DB, collect one sample, print JSON, exit\n\n\
Environment variables:\n  BLACKBOX_DB          SQLite database path\n  BLACKBOX_MCP_PORT    Loopback HTTP/MCP port (default {DEFAULT_PORT})\n  BLACKBOX_HUB_URL     BlackBox Hub URL\n  BLACKBOX_HUB_TOKEN   BlackBox Hub token\n",
        version = env!("CARGO_PKG_VERSION"),
        DEFAULT_PORT = DEFAULT_PORT
    )
}

fn parse_cli<I>(args: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = String>,
{
    let args: Vec<String> = args.into_iter().collect();
    if args.is_empty() {
        return Ok(CliAction::Run);
    }
    if args.len() > 1 {
        return Err(format!("unexpected argument: {}", args[1]));
    }
    match args[0].as_str() {
        "-h" | "--help" => Ok(CliAction::Help),
        "-V" | "--version" => Ok(CliAction::Version),
        "--check" => Ok(CliAction::Check),
        other => Err(format!("unknown argument: {other}")),
    }
}

fn run_check(db_path: &Path) -> Result<String, String> {
    let conn = init_db(db_path).map_err(|err| format!("failed to open SQLite database: {err}"))?;
    let mut prev = PrevCounters::default();
    let sample = collect_sample(&mut prev);
    let journal_size_limit: i64 = conn
        .query_row("PRAGMA journal_size_limit", [], |row| row.get(0))
        .map_err(|err| format!("failed to read journal_size_limit: {err}"))?;
    Ok(json!({
        "host": read_hostname(),
        "db": db_path.display().to_string(),
        "sample": sample,
        "journal_size_limit": journal_size_limit,
    })
    .to_string())
}

#[cfg(target_os = "linux")]
extern "C" {
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
}

#[cfg(target_os = "linux")]
extern "C" fn handle_signal(_sig: i32) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

#[cfg(target_os = "linux")]
fn install_signal_handlers() {
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;
    unsafe {
        let _ = signal(SIGINT, handle_signal);
        let _ = signal(SIGTERM, handle_signal);
    }
}

#[cfg(not(target_os = "linux"))]
fn install_signal_handlers() {}

fn shutdown_requested() -> bool {
    SHUTDOWN.load(Ordering::SeqCst)
}

fn sleep_interruptible(duration: Duration) {
    let deadline = Instant::now() + duration;
    while !shutdown_requested() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remaining = deadline - now;
        thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

fn run_daemon() {
    install_signal_handlers();
    let port: u16 = std::env::var("BLACKBOX_MCP_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_PORT);
    let hub_url = std::env::var("BLACKBOX_HUB_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let hub_token = std::env::var("BLACKBOX_HUB_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let db_path = default_db_path();
    let writer = init_db(&db_path).expect("failed to open SQLite database");
    let reader = open_reader(&db_path).expect("failed to open SQLite reader connection");
    let state = Arc::new(SharedState {
        db: Mutex::new(reader),
        hostname: read_hostname(),
        latest: Mutex::new(None),
    });

    println!(
        "blackboxd v{} running on host={} db={} mcp=http://127.0.0.1:{port}/mcp",
        env!("CARGO_PKG_VERSION"),
        state.hostname,
        db_path.display()
    );

    let hub_tx = match (hub_url, hub_token) {
        (Some(url), Some(token)) => {
            let (tx, rx) = sync_channel::<HubJob>(HUB_QUEUE_CAPACITY);
            let push_host = state.hostname.clone();
            thread::spawn(move || {
                for job in rx {
                    push_to_hub(&url, &token, &push_host, &job.sample, job.anomaly);
                }
            });
            Some(tx)
        }
        _ => None,
    };

    let collector_state = Arc::clone(&state);
    let collector_handle = thread::spawn(move || -> Connection {
        let conn = writer;
        let mut prev = PrevCounters::default();
        let mut trackers = EpisodeTrackers::default();
        #[cfg(target_os = "linux")]
        let mut mining_alert_state = MiningAlertState::new();
        let mut tick = 0u64;
        let mut next_tick = Instant::now() + Duration::from_secs(1);
        while !shutdown_requested() {
            let sample = collect_sample(&mut prev);
            let mut alerts_sent = false;
            match evaluate_and_persist(&conn, &sample, tick, &mut trackers) {
                Ok(alerts) => {
                    if let Some(tx) = hub_tx.as_ref() {
                        for alert in alerts {
                            alerts_sent = true;
                            enqueue_hub_job(
                                tx,
                                HubJob {
                                    sample: sample.clone(),
                                    anomaly: Some(alert.to_json()),
                                },
                            );
                        }
                    }
                }
                Err(err) => {
                    DB_ERROR_LOG.warn(&format!("blackboxd: failed to persist sample: {err}"));
                }
            }
            #[cfg(target_os = "linux")]
            let mining_alerts = if tick % MINING_SCAN_EVERY_TICKS == 0 {
                scan_and_record_miners(&conn, &mut mining_alert_state, sample.ts)
            } else {
                Vec::new()
            };
            #[cfg(not(target_os = "linux"))]
            let mining_alerts: Vec<Value> = Vec::new();
            if let Some(tx) = hub_tx.as_ref() {
                for mining_anomaly in mining_alerts {
                    alerts_sent = true;
                    enqueue_hub_job(
                        tx,
                        HubJob {
                            sample: sample.clone(),
                            anomaly: Some(mining_anomaly),
                        },
                    );
                }
                if !alerts_sent && tick % HUB_HEARTBEAT_TICKS == 0 {
                    enqueue_hub_job(
                        tx,
                        HubJob {
                            sample: sample.clone(),
                            anomaly: None,
                        },
                    );
                }
            }
            if let Ok(mut latest) = collector_state.latest.lock() {
                *latest = Some(sample);
            }
            tick = tick.wrapping_add(1);
            let (next, delay) = next_tick_after(Instant::now(), next_tick);
            next_tick = next;
            sleep_interruptible(delay);
        }
        conn
    });

    let listener =
        TcpListener::bind(("127.0.0.1", port)).expect("failed to bind loopback MCP port");
    listener
        .set_nonblocking(true)
        .expect("failed to set listener nonblocking");
    let (tx, rx) = sync_channel::<TcpStream>(HTTP_QUEUE_CAPACITY);
    let rx = Arc::new(Mutex::new(rx));
    let mut worker_handles = Vec::with_capacity(HTTP_WORKERS);
    for _ in 0..HTTP_WORKERS {
        let rx = Arc::clone(&rx);
        let req_state = Arc::clone(&state);
        worker_handles.push(thread::spawn(move || loop {
            let next = {
                let guard = match rx.lock() {
                    Ok(guard) => guard,
                    Err(_) => break,
                };
                guard.recv()
            };
            match next {
                Ok(stream) => handle_client(stream, &req_state),
                Err(_) => break,
            }
        }));
    }

    while !shutdown_requested() {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                match tx.try_send(stream) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        HTTP_FULL_LOG.warn("blackboxd: HTTP queue full; dropping connection");
                    }
                    Err(TrySendError::Disconnected(_)) => break,
                }
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                sleep_interruptible(Duration::from_millis(100));
            }
            Err(err) => {
                ACCEPT_ERROR_LOG.warn(&format!("blackboxd: accept error: {err}"));
                sleep_interruptible(Duration::from_millis(50));
            }
        }
    }

    drop(tx);
    for handle in worker_handles {
        let _ = handle.join();
    }
    drop(rx);
    drop(state);
    match collector_handle.join() {
        Ok(conn) => {
            if let Err(err) = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);") {
                eprintln!("blackboxd: WAL checkpoint failed: {err}");
            }
        }
        Err(_) => eprintln!("blackboxd: collector thread panicked during shutdown"),
    }
}

fn main() {
    match parse_cli(std::env::args().skip(1)) {
        Ok(CliAction::Help) => {
            println!("{}", usage_text());
        }
        Ok(CliAction::Version) => {
            println!("blackboxd {}", env!("CARGO_PKG_VERSION"));
        }
        Ok(CliAction::Check) => {
            let db_path = default_db_path();
            match run_check(&db_path) {
                Ok(output) => println!("{output}"),
                Err(err) => {
                    eprintln!("blackboxd: {err}");
                    std::process::exit(1);
                }
            }
        }
        Ok(CliAction::Run) => run_daemon(),
        Err(err) => {
            eprintln!("blackboxd: {err}\n\n{}", usage_text());
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_conn() -> Connection {
        init_db(Path::new(":memory:")).unwrap()
    }

    fn sample_at(ts: i64) -> Sample {
        Sample {
            ts,
            cpu_pct: 5.0,
            ram_pct: 20.0,
            ram_used_mb: 512.0,
            ram_total_mb: 2048.0,
            load1: 0.25,
            disk_read_mb_s: 0.0,
            disk_write_mb_s: 0.0,
        }
    }

    fn test_state() -> SharedState {
        SharedState {
            db: Mutex::new(test_conn()),
            hostname: "vps-test".into(),
            latest: Mutex::new(None),
        }
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        use std::sync::atomic::AtomicUsize;
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "blackboxd-test-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct ChunkedReader<'a> {
        data: &'a [u8],
        chunk: usize,
    }

    impl Read for ChunkedReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.chunk.min(self.data.len()).min(buf.len());
            if n == 0 {
                return Ok(0);
            }
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    fn send_http_request(state: &SharedState, request: &str) -> String {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (server, _) = listener.accept().unwrap();
        client.write_all(request.as_bytes()).unwrap();
        let _ = client.shutdown(std::net::Shutdown::Write);
        handle_client(server, state);
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        response
    }

    fn header_content_length(head: &str) -> usize {
        head.lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap()
    }

    #[test]
    fn mcp_rpc_exposes_three_tools_and_reads_persisted_samples() {
        let conn = test_conn();
        let sample = Sample {
            ts: 1000,
            cpu_pct: 92.5,
            ram_pct: 64.0,
            ram_used_mb: 1024.0,
            ram_total_mb: 1600.0,
            load1: 1.42,
            disk_read_mb_s: 0.5,
            disk_write_mb_s: 1.2,
        };
        let mut trackers = EpisodeTrackers::default();
        evaluate_and_persist(&conn, &sample, 1, &mut trackers).unwrap();
        let state = SharedState {
            db: Mutex::new(conn),
            hostname: "vps-test".into(),
            latest: Mutex::new(Some(sample)),
        };

        let list =
            handle_mcp_rpc(&state, &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 3);

        let health = handle_mcp_rpc(
            &state,
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_current_health"}}),
        )
        .unwrap();
        assert!(health["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("vps-test"));

        let anomalies = handle_mcp_rpc(
            &state,
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_anomalies"}}),
        )
        .unwrap();
        assert!(anomalies["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("cpu_spike"));
    }

    #[test]
    fn retention_prunes_samples_older_than_24h_and_anomalies_older_than_7d() {
        let conn = test_conn();
        let now = 1_800_000_000_000i64;
        let hour = 3600 * 1000i64;
        let day = 24 * hour;
        let old_sample = now - 25 * hour;
        let fresh_sample = now - 23 * hour;
        let old_anomaly = now - 8 * day;
        let fresh_anomaly = now - 6 * day;
        for ts in [old_sample, fresh_sample] {
            conn.execute(
                "INSERT INTO samples (ts, cpu_pct, ram_pct, ram_used_mb, ram_total_mb, load1, disk_read_mb_s, disk_write_mb_s)
                 VALUES (?1, 1, 1, 1, 1, 1, 0, 0)",
                params![ts],
            )
            .unwrap();
        }
        for ts in [old_anomaly, fresh_anomaly] {
            conn.execute(
                "INSERT INTO anomalies (ts, kind, severity, value, threshold, message)
                 VALUES (?1, 'ram_pressure', 'warning', 91, 90, 'seeded')",
                params![ts],
            )
            .unwrap();
        }

        let mut trackers = EpisodeTrackers::default();
        evaluate_and_persist(&conn, &sample_at(now), 299, &mut trackers).unwrap();
        let count = |table: &str, ts: i64| -> i64 {
            conn.query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE ts = ?1"),
                params![ts],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(
            count("samples", old_sample),
            1,
            "retention must not run off-schedule"
        );
        assert_eq!(
            count("anomalies", old_anomaly),
            1,
            "retention must not run off-schedule"
        );

        evaluate_and_persist(&conn, &sample_at(now), 300, &mut trackers).unwrap();
        assert_eq!(count("samples", old_sample), 0);
        assert_eq!(count("samples", fresh_sample), 1);
        assert_eq!(count("anomalies", old_anomaly), 0);
        assert_eq!(count("anomalies", fresh_anomaly), 1);
    }

    #[test]
    fn http_reader_reassembles_split_requests_and_large_bodies() {
        let body = format!("{{\"pad\":\"{}\"}}", "x".repeat(40_000));
        let raw = format!(
            "POST /mcp HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let mut reader = ChunkedReader {
            data: raw.as_bytes(),
            chunk: 7,
        };
        assert_eq!(read_http_request(&mut reader).unwrap(), raw);
    }

    #[test]
    fn http_reader_rejects_truncated_oversized_and_chunked_requests() {
        let truncated = b"POST /mcp HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc";
        assert_eq!(
            read_http_request(&mut &truncated[..]).unwrap_err().0,
            "400 Bad Request"
        );

        let too_big = b"POST /mcp HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n";
        assert_eq!(
            read_http_request(&mut &too_big[..]).unwrap_err().0,
            "413 Payload Too Large"
        );

        let chunked = b"POST /mcp HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert_eq!(
            read_http_request(&mut &chunked[..]).unwrap_err().0,
            "501 Not Implemented"
        );
    }

    #[test]
    fn mcp_http_rejects_non_object_json_and_accepts_notifications() {
        let state = test_state();
        assert_eq!(
            respond_mcp(
                &state,
                "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]"
            )
            .0,
            "400 Bad Request"
        );
        assert_eq!(respond_mcp(&state, "{nope").0, "400 Bad Request");
        assert_eq!(
            respond_mcp(
                &state,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
            )
            .0,
            "202 Accepted"
        );
        let (status, body) =
            respond_mcp(&state, r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
        assert_eq!(status, "200 OK");
        assert!(body.contains("\"result\":{}"));
    }

    #[test]
    fn unknown_tool_reports_invalid_params() {
        let state = test_state();
        let resp = handle_mcp_rpc(
            &state,
            &json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"nope"}}),
        )
        .unwrap();
        assert_eq!(resp["error"]["code"], -32602);
    }

    #[test]
    fn curl_header_config_escapes_and_rejects_injection() {
        assert_eq!(
            curl_header_config("abc123").unwrap(),
            "header = \"X-BlackBox-Token: abc123\"\n"
        );
        assert_eq!(
            curl_header_config("a\"b\\c").unwrap(),
            "header = \"X-BlackBox-Token: a\\\"b\\\\c\"\n"
        );
        assert!(curl_header_config("bad\ntoken").is_none());
        assert!(curl_header_config("bad\rtoken").is_none());
    }

    #[test]
    fn tick_schedule_stays_aligned_when_on_time_and_resets_when_late() {
        let now = Instant::now();
        let target = now + Duration::from_millis(400);
        let (next, delay) = next_tick_after(now, target);
        assert_eq!(next, target + Duration::from_secs(1));
        assert_eq!(delay, Duration::from_millis(400));

        let late_now = target + Duration::from_millis(250);
        let (next, delay) = next_tick_after(late_now, target);
        assert_eq!(next, late_now + Duration::from_secs(1));
        assert_eq!(delay, Duration::ZERO);
    }

    #[test]
    fn episodes_fold_with_hysteresis_peaks_escalation_and_close() {
        let conn = test_conn();
        let mut trackers = EpisodeTrackers::default();
        let mut sample = sample_at(1000);
        sample.ram_pct = 92.0;
        sample.cpu_pct = 96.0;
        let alerts = evaluate_and_persist(&conn, &sample, 1, &mut trackers).unwrap();
        assert_eq!(alerts.len(), 2);
        assert!(alerts.iter().any(|a| a.kind == "ram_pressure"
            && a.severity == Severity::Warning
            && a.value == 92.0));
        assert!(alerts.iter().any(|a| a.kind == "cpu_spike"
            && a.severity == Severity::Critical
            && a.value == 96.0));
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM anomalies", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);

        sample.ts = 2000;
        sample.ram_pct = 94.0;
        sample.cpu_pct = 88.0;
        let alerts = evaluate_and_persist(&conn, &sample, 2, &mut trackers).unwrap();
        assert!(alerts.is_empty());
        let (severity, value, peak_value, peak_ts, ended_ts): (
            String,
            f64,
            f64,
            i64,
            Option<i64>,
        ) = conn
            .query_row(
                "SELECT severity, value, peak_value, peak_ts, ended_ts
                 FROM anomalies WHERE kind = 'ram_pressure'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        assert_eq!(severity, "warning");
        assert_eq!(value, 94.0);
        assert_eq!(peak_value, 94.0);
        assert_eq!(peak_ts, 2000);
        assert_eq!(ended_ts, None);

        sample.ts = 3000;
        sample.ram_pct = 89.0;
        sample.cpu_pct = 98.0;
        let alerts = evaluate_and_persist(&conn, &sample, 3, &mut trackers).unwrap();
        assert!(alerts.is_empty());
        let ram_peak_ts: i64 = conn
            .query_row(
                "SELECT peak_ts FROM anomalies WHERE kind = 'ram_pressure'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ram_peak_ts, 2000);
        let (cpu_severity, cpu_peak): (String, f64) = conn
            .query_row(
                "SELECT severity, peak_value FROM anomalies WHERE kind = 'cpu_spike'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(cpu_severity, "critical");
        assert_eq!(cpu_peak, 98.0);

        sample.ts = 4000;
        sample.ram_pct = 95.5;
        sample.cpu_pct = 86.0;
        let alerts = evaluate_and_persist(&conn, &sample, 4, &mut trackers).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, "ram_pressure");
        assert_eq!(alerts[0].severity, Severity::Critical);
        assert_eq!(alerts[0].value, 95.5);
        let (severity, value, peak_value, peak_ts): (String, f64, f64, i64) = conn
            .query_row(
                "SELECT severity, value, peak_value, peak_ts
                 FROM anomalies WHERE kind = 'ram_pressure'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(severity, "critical");
        assert_eq!(value, 95.5);
        assert_eq!(peak_value, 95.5);
        assert_eq!(peak_ts, 4000);
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM anomalies", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 2);

        sample.ts = 5000;
        sample.ram_pct = 84.9;
        sample.cpu_pct = 85.0;
        let alerts = evaluate_and_persist(&conn, &sample, 5, &mut trackers).unwrap();
        assert!(alerts.is_empty());
        let ram_ended: Option<i64> = conn
            .query_row(
                "SELECT ended_ts FROM anomalies WHERE kind = 'ram_pressure'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ram_ended, Some(5000));
        let cpu_ended: Option<i64> = conn
            .query_row(
                "SELECT ended_ts FROM anomalies WHERE kind = 'cpu_spike'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cpu_ended, None);

        sample.ts = 6000;
        sample.ram_pct = 90.0;
        sample.cpu_pct = 84.0;
        let alerts = evaluate_and_persist(&conn, &sample, 6, &mut trackers).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, "ram_pressure");
        assert_eq!(alerts[0].severity, Severity::Warning);
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM anomalies", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 3);
        let open_ram: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM anomalies
                 WHERE kind = 'ram_pressure' AND ended_ts IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(open_ram, 1);
        let cpu_ended: Option<i64> = conn
            .query_row(
                "SELECT ended_ts FROM anomalies WHERE kind = 'cpu_spike'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(cpu_ended, Some(6000));

        let state = SharedState {
            db: Mutex::new(conn),
            hostname: "vps-test".into(),
            latest: Mutex::new(None),
        };
        let resp = handle_mcp_rpc(
            &state,
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_anomalies"}}),
        )
        .unwrap();
        let payload: Value = serde_json::from_str(
            resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        let anomalies = payload["anomalies"].as_array().unwrap();
        assert_eq!(anomalies.len(), 3);
        for anomaly in anomalies {
            assert!(anomaly.get("peakTs").is_some());
            assert!(anomaly.get("endedTs").is_some());
            assert!(anomaly.get("peakValue").is_some());
        }
    }

    #[test]
    fn diskstats_with_sys_block_counts_whole_physical_disks_only() {
        let dir = temp_test_dir("sysblock");
        let sys_block = dir.join("sys/block");
        std::fs::create_dir_all(sys_block.join("nvme0n1")).unwrap();
        std::fs::create_dir_all(sys_block.join("mmcblk0")).unwrap();
        std::fs::create_dir_all(sys_block.join("dm-0/slaves/nvme0n1p3")).unwrap();
        std::fs::create_dir_all(sys_block.join("zram0")).unwrap();
        std::fs::create_dir_all(sys_block.join("loop0")).unwrap();

        let diskstats = "\
259 0 nvme0n1 10 0 100 0 20 0 200 0 0 0 0 0 0 0 0
259 1 nvme0n1p1 1 0 999 0 1 0 999 0 0 0 0 0 0 0 0
179 0 mmcblk0 5 0 50 0 6 0 60 0 0 0 0 0 0 0 0
179 1 mmcblk0p1 1 0 888 0 1 0 888 0 0 0 0 0 0 0 0
253 0 dm-0 7 0 70 0 8 0 80 0 0 0 0 0 0 0 0
252 0 zram0 1 0 11 0 1 0 12 0 0 0 0 0 0 0 0
7 0 loop0 1 0 13 0 1 0 14 0 0 0 0 0 0 0 0
8 0 sda 1 0 15 0 1 0 16 0 0 0 0 0 0 0 0
";
        assert_eq!(
            parse_diskstats_with_sys(diskstats, &sys_block),
            (150, 260)
        );
        assert!(!is_physical_root_disk("nvme0n1p1", &sys_block));
        assert!(!is_physical_root_disk("dm-0", &sys_block));
        assert!(!is_physical_root_disk("loop0", &sys_block));
        assert!(!is_physical_root_disk("zram0", &sys_block));
        assert!(is_physical_root_disk("nvme0n1", &sys_block));
        assert!(is_physical_root_disk("mmcblk0", &sys_block));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diskstats_fallback_recognizes_linux_block_name_patterns() {
        let missing = std::env::temp_dir().join(format!(
            "blackboxd-missing-sys-block-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&missing);
        let diskstats = "\
8 0 sda 0 0 10 0 0 0 20 0 0 0 0 0 0 0 0
8 16 sdb 0 0 1 0 0 0 2 0 0 0 0 0 0 0 0
8 1 sda1 0 0 1000 0 0 0 1000 0 0 0 0 0 0 0 0
65 0 sdaa 0 0 30 0 0 0 40 0 0 0 0 0 0 0 0
202 0 xvda 0 0 50 0 0 0 60 0 0 0 0 0 0 0 0
253 0 vda 0 0 70 0 0 0 80 0 0 0 0 0 0 0 0
259 0 nvme0n1 0 0 90 0 0 0 100 0 0 0 0 0 0 0 0
259 1 nvme0n1p1 0 0 999 0 0 0 999 0 0 0 0 0 0 0 0
179 0 mmcblk0 0 0 110 0 0 0 120 0 0 0 0 0 0 0 0
179 1 mmcblk0p1 0 0 999 0 0 0 999 0 0 0 0 0 0 0 0
253 1 dm-0 0 0 999 0 0 0 999 0 0 0 0 0 0 0 0
9 0 md0 0 0 999 0 0 0 999 0 0 0 0 0 0 0 0
7 0 loop0 0 0 999 0 0 0 999 0 0 0 0 0 0 0 0
252 0 zram0 0 0 999 0 0 0 999 0 0 0 0 0 0 0 0
11 0 sr0 0 0 999 0 0 0 999 0 0 0 0 0 0 0 0
2 0 fd0 0 0 999 0 0 0 999 0 0 0 0 0 0 0 0
1 0 ram0 0 0 999 0 0 0 999 0 0 0 0 0 0 0 0
";
        assert_eq!(
            parse_diskstats_with_sys(diskstats, &missing),
            (361, 422)
        );
        let _ = std::fs::remove_dir_all(&missing);
    }

    #[test]
    fn http_head_health_and_query_string_routing() {
        let state = test_state();
        let get_health = send_http_request(
            &state,
            "GET /health?x=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        let (get_head, get_body) = get_health.split_once("\r\n\r\n").unwrap();
        assert!(get_head.starts_with("HTTP/1.1 200 OK\r\n"));
        let body_json: Value = serde_json::from_str(get_body).unwrap();
        assert_eq!(body_json["status"], "ok");
        let content_length = header_content_length(get_head);
        assert_eq!(content_length, get_body.len());

        let head_health = send_http_request(
            &state,
            "HEAD /health HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        let (head_head, head_body) = head_health.split_once("\r\n\r\n").unwrap();
        assert!(head_head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert_eq!(head_body, "");
        assert_eq!(header_content_length(head_head), content_length);

        let get_status =
            send_http_request(&state, "GET /status HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let (_, status_body) = get_status.split_once("\r\n\r\n").unwrap();
        let head_status = send_http_request(
            &state,
            "HEAD /status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        let (status_head, status_head_body) = head_status.split_once("\r\n\r\n").unwrap();
        assert!(status_head.starts_with("HTTP/1.1 200 OK\r\n"));
        assert_eq!(status_head_body, "");
        assert_eq!(
            header_content_length(status_head),
            status_body.len()
        );
    }

    #[test]
    fn mcp_limit_validation_returns_invalid_params() {
        let state = test_state();
        for tool in ["get_recent_samples", "get_anomalies"] {
            for bad in [
                json!("abc"),
                json!(0),
                json!(-5),
                json!(99999),
                json!(true),
                json!(1.5),
            ] {
                let req = json!({
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": { "name": tool, "arguments": { "limit": bad } }
                });
                let resp = handle_mcp_rpc(&state, &req).unwrap();
                assert_eq!(
                    resp["error"]["code"], -32602,
                    "tool={tool} limit={bad}"
                );
            }
            let req = json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": { "name": tool, "arguments": { "limit": null } }
            });
            let resp = handle_mcp_rpc(&state, &req).unwrap();
            assert!(
                resp.get("error").is_none(),
                "tool={tool} null limit should use default"
            );
        }
        let too_big_recent = handle_mcp_rpc(
            &state,
            &json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": { "name": "get_recent_samples", "arguments": { "limit": 3601 } }
            }),
        )
        .unwrap();
        assert_eq!(too_big_recent["error"]["code"], -32602);
        let too_big_anomalies = handle_mcp_rpc(
            &state,
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": { "name": "get_anomalies", "arguments": { "limit": 201 } }
            }),
        )
        .unwrap();
        assert_eq!(too_big_anomalies["error"]["code"], -32602);
    }

    #[test]
    fn init_db_hardens_pragmas_upgrades_schema_and_opens_read_only_reader() {
        let dir = temp_test_dir("db");
        let fresh_path = dir.join("fresh.db");
        let fresh = init_db(&fresh_path).unwrap();
        let auto_vacuum: i64 = fresh
            .query_row("PRAGMA auto_vacuum", [], |r| r.get(0))
            .unwrap();
        assert_eq!(auto_vacuum, 2);
        drop(fresh);

        let legacy_path = dir.join("legacy.db");
        {
            let legacy = Connection::open(&legacy_path).unwrap();
            legacy
                .execute_batch(
                    "CREATE TABLE anomalies (
                         id INTEGER PRIMARY KEY AUTOINCREMENT,
                         ts INTEGER NOT NULL,
                         kind TEXT NOT NULL,
                         severity TEXT NOT NULL,
                         value REAL NOT NULL,
                         threshold REAL NOT NULL,
                         message TEXT NOT NULL
                     );
                     INSERT INTO anomalies (ts, kind, severity, value, threshold, message)
                     VALUES (1, 'ram_pressure', 'warning', 91.0, 90.0, 'legacy');",
                )
                .unwrap();
        }
        let writer = init_db(&legacy_path).unwrap();
        let journal_mode: String = writer
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
        let synchronous: i64 = writer
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(synchronous, 2);
        let busy_timeout: i64 = writer
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert_eq!(busy_timeout, 5000);
        let journal_size_limit: i64 = writer
            .query_row("PRAGMA journal_size_limit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(journal_size_limit, 4194304);

        let mut stmt = writer.prepare("PRAGMA table_info(anomalies)").unwrap();
        let columns: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        drop(stmt);
        for column in ["peak_ts", "ended_ts", "peak_value"] {
            assert!(
                columns.iter().any(|c| c == column),
                "missing upgraded column {column}"
            );
        }

        drop(init_db(&legacy_path).unwrap());
        let (peak_ts, ended_ts, peak_value): (Option<i64>, Option<i64>, Option<f64>) = writer
            .query_row(
                "SELECT peak_ts, ended_ts, peak_value
                 FROM anomalies WHERE message = 'legacy'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!((peak_ts, ended_ts, peak_value), (None, None, None));

        let reader = open_reader(&legacy_path).unwrap();
        let query_only: i64 = reader
            .query_row("PRAGMA query_only", [], |r| r.get(0))
            .unwrap();
        assert_eq!(query_only, 1);
        let reader_busy_timeout: i64 = reader
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert_eq!(reader_busy_timeout, 5000);
        let count: i64 = reader
            .query_row("SELECT COUNT(*) FROM anomalies", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
        assert!(reader
            .execute(
                "INSERT INTO anomalies (ts, kind, severity, value, threshold, message)
                 VALUES (2, 'x', 'warning', 1, 1, 'x')",
                [],
            )
            .is_err());
        drop(reader);
        drop(writer);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_parser_handles_help_version_check_and_unknown() {
        let args = |values: &[&str]| -> Vec<String> {
            values.iter().map(|value| value.to_string()).collect()
        };
        assert_eq!(parse_cli(args(&["--help"])), Ok(CliAction::Help));
        assert_eq!(parse_cli(args(&["-h"])), Ok(CliAction::Help));
        assert_eq!(parse_cli(args(&["--version"])), Ok(CliAction::Version));
        assert_eq!(parse_cli(args(&["-V"])), Ok(CliAction::Version));
        assert_eq!(parse_cli(args(&["--check"])), Ok(CliAction::Check));
        assert_eq!(parse_cli(args(&[])), Ok(CliAction::Run));
        assert!(parse_cli(args(&["--bogus"])).is_err());
        assert!(parse_cli(args(&["--check", "extra"])).is_err());
        let help = usage_text();
        for variable in [
            "BLACKBOX_DB",
            "BLACKBOX_MCP_PORT",
            "BLACKBOX_HUB_URL",
            "BLACKBOX_HUB_TOKEN",
        ] {
            assert!(help.contains(variable));
        }
    }

    #[test]
    fn crypto_mining_matcher_detects_miner_binaries() {
        for name in [
            "xmrig",
            "XMRig",
            "cpuminer",
            "minerd",
            "t-rex",
            "ethminer",
            "xmrig-6.21.0",
        ] {
            assert!(
                crypto_mining_indicator(name, "").is_some(),
                "comm {name} must be detected"
            );
        }
        assert!(
            crypto_mining_indicator("", "/usr/local/bin/xmrig\0--cpu-max-threads-hint=50").is_some()
        );
        assert!(crypto_mining_indicator("", "/tmp/.hidden/t-rex\0--algo ethash").is_some());
        assert!(
            crypto_mining_indicator("", "C:\\miners\\cpuminer.exe\0-o pool.example:3333").is_some()
        );
    }

    #[test]
    fn crypto_mining_matcher_rejects_non_miner_binaries() {
        assert!(crypto_mining_indicator("xmrigger", "").is_none());
        assert!(crypto_mining_indicator("nginx", "/usr/sbin/nginx -g daemon off;").is_none());
        assert!(crypto_mining_indicator("systemd", "/sbin/init splash").is_none());
        assert!(crypto_mining_indicator("python3", "python3 /home/user/app.py --algo x").is_none());
    }

    #[test]
    fn crypto_mining_matcher_detects_stratum_urls() {
        for url in [
            "stratum+tcp://pool.example.com:3333",
            "stratUM+SSL://pool.example.com:443",
            "stratum+tls://pool.example.com:443",
            "stratum://pool.example.com:3333",
        ] {
            assert!(
                crypto_mining_indicator("worker", &format!("worker --url {url}")).is_some(),
                "{url}"
            );
        }
    }

    #[test]
    fn crypto_mining_matcher_detects_pool_hosts_on_label_boundaries() {
        for host in [
            "minexmr.com",
            "supportxmr.com",
            "moneroocean.stream",
            "nanopool.org",
            "2miners.com",
            "f2pool.com",
            "antpool.com",
            "nicehash.com",
        ] {
            assert!(
                crypto_mining_indicator("worker", &format!("worker --url {host}:3333")).is_some(),
                "{host}"
            );
        }
        assert!(crypto_mining_indicator("worker", "worker --url pool.minexmr.com:3333").is_some());
        assert!(
            crypto_mining_indicator("worker", "worker --url xmr-us-east.2miners.com:3333").is_some()
        );
    }

    #[test]
    fn crypto_mining_matcher_rejects_pool_lookalikes() {
        for cmdline in [
            "worker --url notminexmr.com:3333",
            "worker --url myminexmr.com:3333",
            "worker --url minexmr.com.evil.example:3333",
            "worker --url minexmr.community:3333",
            "worker --url fake-supportxmr.com:3333",
            "worker --url 2miners.com.attacker.net:3333",
            "worker --url x2miners.com:3333",
        ] {
            assert!(
                crypto_mining_indicator("worker", cmdline).is_none(),
                "{cmdline}"
            );
        }
    }

    #[test]
    fn crypto_mining_matcher_detects_miner_flags() {
        assert!(crypto_mining_indicator("worker", "worker --donate-level=1").is_some());
        assert!(crypto_mining_indicator("worker", "worker --donate-level 1").is_some());
        assert!(crypto_mining_indicator("worker", "worker --randomx-no-rdmsr").is_some());
        assert!(crypto_mining_indicator("worker", "worker --stratum 1.2.3.4:3333").is_some());
        assert!(crypto_mining_indicator("worker", "worker --algo=rx/0 -o 1.2.3.4:3333").is_some());
        assert!(crypto_mining_indicator("worker", "worker --coin monero --url 1.2.3.4:3333").is_some());
        assert!(crypto_mining_indicator("worker", "worker --algo ghostrider --pool 1.2.3.4:3333").is_some());
        assert!(crypto_mining_indicator("worker", "worker --coin monero -o 1.2.3.4:3333").is_some());
    }

    #[test]
    fn crypto_mining_matcher_rejects_unpaired_or_lookalike_flags() {
        assert!(crypto_mining_indicator("worker", "worker --algo=rx/0").is_none());
        assert!(crypto_mining_indicator("worker", "worker -o 1.2.3.4:3333").is_none());
        assert!(crypto_mining_indicator("worker", "worker --coin monero").is_none());
        assert!(crypto_mining_indicator("worker", "worker --donate-levelish").is_none());
        assert!(crypto_mining_indicator("worker", "worker --randomxyz").is_none());
        assert!(
            crypto_mining_indicator("worker", "worker discussing stratum networking").is_none()
        );
    }

    #[test]
    fn mining_alert_cooldown_suppresses_same_pid_and_name_for_60s() {
        let mut state = MiningAlertState::new();
        assert!(state.should_alert(1234, "xmrig", 1_000));
        assert!(!state.should_alert(1234, "xmrig", 30_000));
        assert!(!state.should_alert(1234, "xmrig", 60_999));
        assert!(state.should_alert(1234, "xmrig", 61_000));
        assert!(state.should_alert(4321, "xmrig", 1_000));
        assert!(state.should_alert(1234, "cpuminer", 1_000));
    }
}
