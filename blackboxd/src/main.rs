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
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const DEFAULT_PORT: u16 = 47821;
const RETENTION_SECONDS: i64 = 24 * 3600;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_REQUEST_BYTES: usize = 1024 * 1024;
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

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn init_db(path: &Path) -> rusqlite::Result<Connection> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         CREATE TABLE IF NOT EXISTS samples (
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
            total_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
        }
    }
    let total_mb = total_kb / 1024.0;
    let used_mb = (total_kb - avail_kb).max(0.0) / 1024.0;
    (used_mb, total_mb)
}

#[cfg(target_os = "linux")]
fn parse_diskstats(content: &str) -> (u64, u64) {
    let mut read_sectors = 0u64;
    let mut write_sectors = 0u64;
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let name = cols[2];
        // Include whole disks (sda, vda, nvme0n1), skip partitions/loops.
        let is_disk = name.starts_with("sd") && name.len() == 3
            || name.starts_with("vd") && name.len() == 3
            || name.starts_with("nvme") && !name.contains('p');
        if !is_disk {
            continue;
        }
        read_sectors += cols[5].parse::<u64>().unwrap_or(0);
        write_sectors += cols[9].parse::<u64>().unwrap_or(0);
    }
    (read_sectors, write_sectors)
}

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
///
/// `comm` is `/proc/<pid>/comm` (or a process name) and `cmdline` is the
/// NUL- or whitespace-separated `/proc/<pid>/cmdline`. Returns a short reason
/// describing the first indicator matched, or `None` when nothing matches.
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

/// Per-(pid, process name) cooldown for crypto-mining alerts so a single live
/// miner does not emit an anomaly on every scan tick.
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
    state: &SharedState,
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
            "Crypto miner detected: pid {} ({}) matched {}",
            proc.pid, proc.name, proc.reason
        );
        if let Ok(conn) = state.db.lock() {
            let _ = record_anomaly(
                &conn,
                now_ms,
                "crypto_mining",
                "critical",
                1.0,
                0.0,
                &message,
            );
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

fn record_anomaly(
    conn: &Connection,
    ts: i64,
    kind: &str,
    severity: &str,
    value: f64,
    threshold: f64,
    message: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO anomalies (ts, kind, severity, value, threshold, message)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![ts, kind, severity, value, threshold, message],
    )?;
    Ok(())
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

fn evaluate_and_persist(conn: &Connection, sample: &Sample, tick: u64) -> rusqlite::Result<()> {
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
    if sample.ram_pct >= 90.0 {
        let sev = if sample.ram_pct >= 95.0 { "critical" } else { "warning" };
        let message = format!(
            "RAM pressure: {:.1}% ({:.0}/{:.0} MB)",
            sample.ram_pct, sample.ram_used_mb, sample.ram_total_mb
        );
        record_anomaly(
            conn,
            sample.ts,
            "ram_pressure",
            sev,
            sample.ram_pct,
            90.0,
            &message,
        )?;
    }
    if sample.cpu_pct >= 90.0 {
        let sev = if sample.cpu_pct >= 95.0 { "critical" } else { "warning" };
        let message = format!(
            "CPU spike: {:.1}% (load1 {:.2})",
            sample.cpu_pct, sample.load1
        );
        record_anomaly(
            conn,
            sample.ts,
            "cpu_spike",
            sev,
            sample.cpu_pct,
            90.0,
            &message,
        )?;
    }
    if tick % 300 == 0 {
        let cutoff = sample.ts - RETENTION_SECONDS * 1000;
        let anomaly_cutoff = sample.ts - 7 * RETENTION_SECONDS * 1000;
        let _ = conn.execute("DELETE FROM samples WHERE ts < ?1", params![cutoff]);
        let _ = conn.execute("DELETE FROM anomalies WHERE ts < ?1", params![anomaly_cutoff]);
    }
    Ok(())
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
                    let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(60).clamp(1, 3600);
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
                    let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(20).clamp(1, 200);
                    let mut rows = Vec::new();
                    if let Ok(conn) = state.db.lock() {
                        if let Ok(mut stmt) = conn.prepare(
                            "SELECT id, ts, kind, severity, value, threshold, message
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

fn write_http(mut stream: TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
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
        if name.eq_ignore_ascii_case("transfer-encoding") && !value.eq_ignore_ascii_case("identity") {
            return Err(("501 Not Implemented", "transfer-encoding is not supported"));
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
        return ("400 Bad Request", r#"{"error":"invalid JSON"}"#.to_string());
    };
    if !req.is_object() {
        // MCP 2025-06-18 has no JSON-RPC batching; reject arrays instead of faking a 202.
        return ("400 Bad Request", r#"{"error":"invalid JSON-RPC request"}"#.to_string());
    }
    match handle_mcp_rpc(state, &req) {
        Some(resp) => ("200 OK", resp.to_string()),
        None => ("202 Accepted", String::new()),
    }
}

fn handle_client(mut stream: TcpStream, state: &SharedState) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let text = match read_http_request(&mut stream) {
        Ok(text) => text,
        Err((status, message)) => {
            write_http(stream, status, &json!({ "error": message }).to_string());
            return;
        }
    };
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut line = head.lines().next().unwrap_or("").split_whitespace();
    let method = line.next().unwrap_or("");
    let path = line.next().unwrap_or("");

    match (method, path) {
        ("GET", "/health") => {
            write_http(
                stream,
                "200 OK",
                &json!({ "status": "ok", "service": "blackboxd", "host": state.hostname }).to_string(),
            );
        }
        ("GET", "/status") => {
            let latest = state.latest.lock().ok().and_then(|g| g.clone());
            write_http(
                stream,
                "200 OK",
                &json!({ "host": state.hostname, "latest": latest }).to_string(),
            );
        }
        ("POST", "/mcp") => {
            let (status, resp) = respond_mcp(state, body);
            write_http(stream, status, &resp);
        }
        ("GET", "/mcp") => write_http(stream, "405 Method Not Allowed", r#"{"error":"use POST"}"#),
        _ => write_http(stream, "404 Not Found", r#"{"error":"not found"}"#),
    }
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

fn push_to_hub(url: &str, token: &str, hostname: &str, sample: &Sample, anomaly: Option<Value>) {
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

fn main() {
    let port: u16 = std::env::var("BLACKBOX_MCP_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_PORT);
    let hub_url = std::env::var("BLACKBOX_HUB_URL").ok().filter(|s| !s.trim().is_empty());
    let hub_token = std::env::var("BLACKBOX_HUB_TOKEN").ok().filter(|s| !s.trim().is_empty());
    let db_path = default_db_path();
    let conn = init_db(&db_path).expect("failed to open SQLite database");
    let state = Arc::new(SharedState {
        db: Mutex::new(conn),
        hostname: read_hostname(),
        latest: Mutex::new(None),
    });

    println!(
        "blackboxd v{} running on host={} db={} mcp=http://127.0.0.1:{port}/mcp",
        env!("CARGO_PKG_VERSION"),
        state.hostname,
        db_path.display()
    );

    let collector_state = Arc::clone(&state);
    let push_host = state.hostname.clone();
    thread::spawn(move || {
        let mut prev = PrevCounters::default();
        let mut tick = 0u64;
        #[cfg(target_os = "linux")]
        let mut mining_alert_state = MiningAlertState::new();
        let mut next_tick = std::time::Instant::now() + Duration::from_secs(1);
        loop {
            let sample = collect_sample(&mut prev);
            if let Ok(conn) = collector_state.db.lock() {
                let _ = evaluate_and_persist(&conn, &sample, tick);
            }
            #[cfg(target_os = "linux")]
            let mining_alerts = if tick % MINING_SCAN_EVERY_TICKS == 0 {
                scan_and_record_miners(&collector_state, &mut mining_alert_state, sample.ts)
            } else {
                Vec::new()
            };
            #[cfg(not(target_os = "linux"))]
            let mining_alerts: Vec<Value> = Vec::new();
            let anomaly = if sample.ram_pct >= 90.0 {
                Some(json!({
                    "ts": sample.ts,
                    "kind": "ram_pressure",
                    "severity": if sample.ram_pct >= 95.0 { "critical" } else { "warning" },
                    "value": sample.ram_pct,
                    "message": format!("RAM {:.1}%", sample.ram_pct),
                }))
            } else if sample.cpu_pct >= 90.0 {
                Some(json!({
                    "ts": sample.ts,
                    "kind": "cpu_spike",
                    "severity": if sample.cpu_pct >= 95.0 { "critical" } else { "warning" },
                    "value": sample.cpu_pct,
                    "message": format!("CPU {:.1}% (load {:.2})", sample.cpu_pct, sample.load1),
                }))
            } else {
                None
            };
            if let (Some(url), Some(token)) = (&hub_url, &hub_token) {
                if tick % 10 == 0 || anomaly.is_some() {
                    let u = url.clone();
                    let t = token.clone();
                    let h = push_host.clone();
                    let s = sample.clone();
                    thread::spawn(move || push_to_hub(&u, &t, &h, &s, anomaly));
                }
                for mining_anomaly in mining_alerts {
                    let u = url.clone();
                    let t = token.clone();
                    let h = push_host.clone();
                    let s = sample.clone();
                    thread::spawn(move || push_to_hub(&u, &t, &h, &s, Some(mining_anomaly)));
                }
            }
            if let Ok(mut latest) = collector_state.latest.lock() {
                *latest = Some(sample);
            }
            tick = tick.wrapping_add(1);
            let now_inst = std::time::Instant::now();
            if next_tick > now_inst {
                thread::sleep(next_tick - now_inst);
            }
            next_tick += Duration::from_secs(1);
        }
    });

    let listener =
        TcpListener::bind(("127.0.0.1", port)).expect("failed to bind loopback MCP port");
    for stream in listener.incoming().flatten() {
        let req_state = Arc::clone(&state);
        thread::spawn(move || handle_client(stream, &req_state));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SCHEMA: &str = "CREATE TABLE samples (id INTEGER PRIMARY KEY, ts INTEGER, cpu_pct REAL, ram_pct REAL, ram_used_mb REAL, ram_total_mb REAL, load1 REAL, disk_read_mb_s REAL, disk_write_mb_s REAL);
         CREATE TABLE anomalies (id INTEGER PRIMARY KEY, ts INTEGER, kind TEXT, severity TEXT, value REAL, threshold REAL, message TEXT);";

    fn test_conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(TEST_SCHEMA).unwrap();
        conn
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
        evaluate_and_persist(&conn, &sample, 1).unwrap();
        let state = SharedState {
            db: Mutex::new(conn),
            hostname: "vps-test".into(),
            latest: Mutex::new(Some(sample)),
        };

        let list = handle_mcp_rpc(&state, &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 3);

        let health = handle_mcp_rpc(
            &state,
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_current_health"}}),
        )
        .unwrap();
        assert!(health["result"]["content"][0]["text"].as_str().unwrap().contains("vps-test"));

        let anomalies = handle_mcp_rpc(
            &state,
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_anomalies"}}),
        )
        .unwrap();
        assert!(anomalies["result"]["content"][0]["text"].as_str().unwrap().contains("cpu_spike"));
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

        evaluate_and_persist(&conn, &sample_at(now), 299).unwrap();
        let count = |table: &str, ts: i64| -> i64 {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table} WHERE ts = ?1"), params![ts], |r| r.get(0)).unwrap()
        };
        assert_eq!(count("samples", old_sample), 1, "retention must not run off-schedule");
        assert_eq!(count("anomalies", old_anomaly), 1, "retention must not run off-schedule");

        evaluate_and_persist(&conn, &sample_at(now), 300).unwrap();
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
        let mut reader = ChunkedReader { data: raw.as_bytes(), chunk: 7 };
        assert_eq!(read_http_request(&mut reader).unwrap(), raw);
    }

    #[test]
    fn http_reader_rejects_truncated_oversized_and_chunked_requests() {
        let truncated = b"POST /mcp HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc";
        assert_eq!(read_http_request(&mut &truncated[..]).unwrap_err().0, "400 Bad Request");

        let too_big = b"POST /mcp HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n";
        assert_eq!(read_http_request(&mut &too_big[..]).unwrap_err().0, "413 Payload Too Large");

        let chunked = b"POST /mcp HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert_eq!(read_http_request(&mut &chunked[..]).unwrap_err().0, "501 Not Implemented");
    }

    #[test]
    fn mcp_http_rejects_non_object_json_and_accepts_notifications() {
        let state = test_state();
        assert_eq!(respond_mcp(&state, "[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}]").0, "400 Bad Request");
        assert_eq!(respond_mcp(&state, "{nope").0, "400 Bad Request");
        assert_eq!(
            respond_mcp(&state, r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).0,
            "202 Accepted"
        );
        let (status, body) = respond_mcp(&state, r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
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
    fn crypto_mining_matcher_detects_miner_binaries() {
        for name in [
            "xmrig",
            "cpuminer",
            "cpuminer-multi",
            "lolminer",
            "nbminer",
            "t-rex",
            "nanominer",
            "phoenixminer",
            "srbminer",
            "srbminer-multi",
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
