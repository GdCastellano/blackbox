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

mod collector;
mod domain;
mod fleet_alerts;
mod fleet_hub;
mod http;
mod hub;
mod mcp;
mod net;
mod storage;
mod tui;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;

#[cfg(target_os = "linux")]
use crate::collector::{read_oom_kill_count, scan_mining_processes, scan_ssh_bruteforce};
use crate::collector::{
    collect_sample, collect_sysfs_sensors, collect_top_processes, detect_machine_type,
    read_boot_time, read_hostname, read_root_disk_used_pct, scan_storage_hotspots, PrevCounters,
    StorageHotspot,
};
#[cfg(target_os = "linux")]
use crate::domain::{MiningAlertState, MINING_SCAN_EVERY_TICKS};
use crate::domain::{
    next_tick_after, now_ms, EpisodeTrackers, LinuxSensors, TopProcess, DEFAULT_PORT,
    HUB_HEARTBEAT_TICKS, SENSOR_REFRESH_TICKS,
};
use crate::http::serve_http;
use crate::hub::{enqueue_hub_job, fire_webhook_nonblocking, start_hub_worker, HubJob};
#[cfg(target_os = "linux")]
use crate::storage::{record_crypto_mining_anomaly, record_simple_anomaly};
use crate::storage::{
    attach_top_process_to_alert, evaluate_and_persist_with_temp, init_db, mark_clean_shutdown,
    open_readonly_db, recover_and_start_session, SharedState, DB_ERROR_LOG,
};

pub(crate) struct RateLimitedLog {
    last: Mutex<Option<Instant>>,
    interval: Duration,
}

impl RateLimitedLog {
    pub(crate) const fn new(interval: Duration) -> Self {
        Self {
            last: Mutex::new(None),
            interval,
        }
    }

    pub(crate) fn warn(&self, message: &str) {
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

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

pub(crate) fn shutdown_requested() -> bool {
    SHUTDOWN.load(Ordering::SeqCst)
}

fn default_db_path() -> PathBuf {
    if let Ok(path) = std::env::var("BLACKBOX_DB") {
        return PathBuf::from(path);
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home).join(".local/share/blackbox/blackboxd.db")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliAction {
    Run,
    Hub,
    Status,
    Tui,
    Report,
    Help,
    Version,
    Check,
}

fn usage_text() -> String {
    format!(
        "blackboxd {version}\n\n\
Usage:\n  blackboxd [OPTIONS]\n\n\
Options:\n  -h, --help     Print this help and exit\n  -V, --version  Print version and exit\n      --check    Open/init DB, collect one sample, print JSON, exit\n      --status   Print a one-shot ASCII status summary and exit\n      --tui      Interactive terminal UI reading the SQLite DB (needs a TTY)\n\n\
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
        "--hub" => Ok(CliAction::Hub),
        "--status" => Ok(CliAction::Status),
        "--tui" => Ok(CliAction::Tui),
        "--report" => Ok(CliAction::Report),
        other => Err(format!("unknown argument: {other}")),
    }
}

fn ascii_bar(pct: f64, width: usize) -> String {
    let clamped = pct.clamp(0.0, 100.0);
    let filled = ((clamped / 100.0) * width as f64).round() as usize;
    let empty = width.saturating_sub(filled);
    format!("[{}{}] {:5.1}%", "#".repeat(filled), "-".repeat(empty), clamped)
}

fn check_latest_github_tag() -> Option<String> {
    let out = std::process::Command::new("curl")
        .args([
            "-fsS",
            "--max-time",
            "2",
            "-H",
            "Accept: application/vnd.github+json",
            "https://api.github.com/repos/GdCastellano/blackbox/releases/latest",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    val.get("tag_name")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
}

fn is_newer_semver(current: &str, latest: &str) -> bool {
    let parse = |s: &str| -> Option<(u32, u32, u32)> {
        let cleaned = s.trim().trim_start_matches(['v', 'V']);
        let mut it = cleaned.split('-').next()?.split('.');
        let major = it.next()?.parse().ok()?;
        let minor = it.next()?.parse().ok()?;
        let patch = it.next().unwrap_or("0").parse().ok()?;
        Some((major, minor, patch))
    };
    match (parse(current), parse(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => false,
    }
}

fn run_terminal_status(db_path: &Path) -> Result<String, String> {
    let conn = init_db(db_path).map_err(|err| format!("failed to open SQLite database: {err}"))?;
    let host = read_hostname();
    let mut prev = PrevCounters::default();
    let sample = collect_sample(&mut prev);
    let sensors = collect_sysfs_sensors(Path::new("/sys/class/hwmon"));
    let anom_count: i64 = conn
        .query_row("SELECT COUNT(*) FROM anomalies", [], |r| r.get(0))
        .unwrap_or(0);
    let temp_str = sensors
        .cpu_temp_c
        .map(|t| format!("{t:.1} C"))
        .unwrap_or_else(|| "n/a".into());
    let current_ver = env!("CARGO_PKG_VERSION");
    let update_line = check_latest_github_tag()
        .filter(|tag| is_newer_semver(current_ver, tag))
        .map(|tag| {
            format!(
                "UPDATE New version {tag} available (current v{current_ver}): https://github.com/GdCastellano/blackbox/releases/latest\n"
            )
        })
        .unwrap_or_default();
    Ok(format!(
        "BlackBox Terminal Status ({host}) [v{current_ver}]\n\
         --------------------------------------------------\n\
         CPU   {}  (load1: {:.2})\n\
         RAM   {}  ({:.0} / {:.0} MB)\n\
         TEMP  {}\n\
         DISK  R: {:.2} MB/s | W: {:.2} MB/s\n\
         ALERTS {} anomaly record(s) in {}\n{update_line}",
        ascii_bar(sample.cpu_pct, 20),
        sample.load1,
        ascii_bar(sample.ram_pct, 20),
        sample.ram_used_mb,
        sample.ram_total_mb,
        temp_str,
        sample.disk_read_mb_s,
        sample.disk_write_mb_s,
        anom_count,
        db_path.display()
    ))
}

fn run_terminal_report(db_path: &Path) -> Result<String, String> {
    let conn = init_db(db_path).map_err(|err| format!("failed to open SQLite database: {err}"))?;
    let host = read_hostname();
    let mut prev = PrevCounters::default();
    let sample = collect_sample(&mut prev);
    let mut stmt = conn
        .prepare("SELECT ts, kind, severity, message FROM anomalies ORDER BY ts DESC LIMIT 20")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })
        .map_err(|e| e.to_string())?;
    let mut anom_html = String::new();
    for row in rows.flatten() {
        anom_html.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            row.0, row.1, row.2, row.3
        ));
    }
    if anom_html.is_empty() {
        anom_html.push_str("<tr><td colspan=\"4\">0 anomalies recorded.</td></tr>");
    }
    Ok(format!(
        "<!doctype html><html lang=\"es\"><head><meta charset=\"utf-8\"/><title>BlackBox VPS Report ({host})</title>\
         <style>body{{font-family:system-ui,sans-serif;padding:28px;color:#111}}table{{width:100%;border-collapse:collapse}}th,td{{border-bottom:1px solid #e5e7eb;padding:8px;text-align:left}}</style>\
         </head><body><h1>BlackBox VPS Forensic Report: {host}</h1>\
         <p>CPU: {:.1}% | RAM: {:.1}% ({:.0}/{:.0} MB) | Load1: {:.2} | Disk R/W: {:.2}/{:.2} MB/s</p>\
         <h2>Recent Anomalies</h2><table><thead><tr><th>Timestamp</th><th>Kind</th><th>Severity</th><th>Message</th></tr></thead><tbody>{anom_html}</tbody></table></body></html>",
        sample.cpu_pct,
        sample.ram_pct,
        sample.ram_used_mb,
        sample.ram_total_mb,
        sample.load1,
        sample.disk_read_mb_s,
        sample.disk_write_mb_s
    ))
}

fn run_check(db_path: &Path) -> Result<String, String> {
    let conn = init_db(db_path).map_err(|err| format!("failed to open SQLite database: {err}"))?;
    let mut prev = PrevCounters::default();
    let sample = collect_sample(&mut prev);
    let sensors = collect_sysfs_sensors(Path::new("/sys/class/hwmon"));
    let journal_size_limit: i64 = conn
        .query_row("PRAGMA journal_size_limit", [], |row| row.get(0))
        .map_err(|err| format!("failed to read journal_size_limit: {err}"))?;
    Ok(json!({
        "host": read_hostname(),
        "db": db_path.display().to_string(),
        "sample": sample,
        "sensors": sensors,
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

pub(crate) fn sleep_interruptible(duration: Duration) {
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

fn current_network(
    state: &Option<Arc<Mutex<crate::net::NetSnapshot>>>,
) -> crate::net::NetSnapshot {
    state
        .as_ref()
        .and_then(|shared| shared.lock().ok().map(|guard| *guard))
        .unwrap_or_default()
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
    if let Err(err) = recover_and_start_session(&writer, read_boot_time(), now_ms()) {
        eprintln!("blackboxd: failed to recover previous session: {err}");
    }
    let reader = open_readonly_db(&db_path).expect("failed to open SQLite reader connection");
    let initial_sensors = collect_sysfs_sensors(Path::new("/sys/class/hwmon"));
    let state = Arc::new(SharedState {
        db: Mutex::new(reader),
        hostname: read_hostname(),
        latest: Mutex::new(None),
        sensors: Mutex::new(initial_sensors),
        top_processes: Mutex::new(Vec::new()),
    });

    println!(
        "blackboxd v{} running on host={} db={} mcp=http://127.0.0.1:{port}/mcp",
        env!("CARGO_PKG_VERSION"),
        state.hostname,
        db_path.display()
    );

    let webhook_url = std::env::var("BLACKBOX_WEBHOOK_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let hub_group = std::env::var("BLACKBOX_GROUP")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let machine_type = detect_machine_type();
    let hub_tx = match (hub_url, hub_token) {
        (Some(url), Some(token)) => Some(start_hub_worker(
            url,
            token,
            state.hostname.clone(),
            hub_group,
            machine_type,
        )),
        _ => None,
    };
    // Hub jobs carry live network telemetry; the background sampler never blocks
    // the collector loop and only runs when a hub is configured.
    let net_state = if hub_tx.is_some() {
        Some(crate::net::start_sampler())
    } else {
        None
    };

    let collector_state = Arc::clone(&state);
    let collector_handle = thread::spawn(move || {
        let conn = writer;
        let mut prev = PrevCounters::default();
        let mut trackers = EpisodeTrackers::default();
        let mut tick = 0u64;
        let mut next_tick = Instant::now() + Duration::from_secs(1);
        let mut sensors = LinuxSensors::default();
        let mut storage_hotspots: Vec<StorageHotspot> = Vec::new();
        let mut top_processes: Vec<TopProcess> = Vec::new();
        let mut prev_pid_ticks: std::collections::HashMap<u32, u64> =
            std::collections::HashMap::new();
        let mut last_proc_cpu_total = 0u64;
        #[cfg(target_os = "linux")]
        let mut mining_alert_state = MiningAlertState::new();
        #[cfg(target_os = "linux")]
        let mut prev_oom_kill: Option<u64> = read_oom_kill_count();
        #[cfg(target_os = "linux")]
        let mut last_ssh_alert_ms: i64 = 0;
        while !shutdown_requested() {
            let sample = collect_sample(&mut prev);
            let refresh_proc_and_sensors = tick % SENSOR_REFRESH_TICKS == 0;
            if refresh_proc_and_sensors {
                sensors = collect_sysfs_sensors(Path::new("/sys/class/hwmon"));
                if let Ok(mut cached) = collector_state.sensors.lock() {
                    *cached = sensors.clone();
                }
                let d_total_cpu = prev.cpu_total.saturating_sub(last_proc_cpu_total);
                last_proc_cpu_total = prev.cpu_total;
                top_processes = collect_top_processes(
                    Path::new("/proc"),
                    &mut prev_pid_ticks,
                    d_total_cpu,
                );
                if let Ok(mut cached) = collector_state.top_processes.lock() {
                    *cached = top_processes.clone();
                }
            }
            let max_temp_c = match (sensors.cpu_temp_c, sensors.nvme_temp_c) {
                (Some(cpu), Some(nvme)) => Some(cpu.max(nvme)),
                (Some(cpu), None) => Some(cpu),
                (None, Some(nvme)) => Some(nvme),
                (None, None) => None,
            };
            let mut alerts_sent = false;
            match evaluate_and_persist_with_temp(
                &conn,
                &sample,
                tick,
                &mut trackers,
                max_temp_c,
            ) {
                Ok(alerts) => {
                    if !alerts.is_empty() {
                        if !refresh_proc_and_sensors {
                            let d_total_cpu = prev.cpu_total.saturating_sub(last_proc_cpu_total);
                            last_proc_cpu_total = prev.cpu_total;
                            top_processes = collect_top_processes(
                                Path::new("/proc"),
                                &mut prev_pid_ticks,
                                d_total_cpu,
                            );
                            if let Ok(mut cached) = collector_state.top_processes.lock() {
                                *cached = top_processes.clone();
                            }
                        }
                        if let Some(top) = top_processes.first() {
                            for alert in &alerts {
                                if let Err(err) = attach_top_process_to_alert(&conn, alert, top) {
                                    DB_ERROR_LOG.warn(&format!(
                                        "blackboxd: failed to attach top process: {err}"
                                    ));
                                }
                            }
                        }
                    }
                    if let Some(ref url) = webhook_url {
                        for alert in &alerts {
                            let sev = alert.severity.as_str();
                            if sev == "critical" || sev == "high" {
                                fire_webhook_nonblocking(
                                    url.clone(),
                                    collector_state.hostname.clone(),
                                    alert.kind.to_string(),
                                    sev.to_string(),
                                    alert.message.clone(),
                                );
                            }
                        }
                    }
                    if let Some(tx) = hub_tx.as_ref() {
                        for alert in alerts {
                            alerts_sent = true;
                            enqueue_hub_job(
                                tx,
                                HubJob {
                                    sample: sample.clone(),
                                    anomaly: Some(alert.to_json()),
                                    cpu_temp_c: sensors.cpu_temp_c,
                                    top_process: top_processes.first().map(|p| p.name.clone()),
                                    disk_used_pct: read_root_disk_used_pct(),
                                    storage_hotspots: storage_hotspots.clone(),
                                    network: current_network(&net_state),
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
            {
                if let Some(curr_oom) = read_oom_kill_count() {
                    if let Some(prev_oom) = prev_oom_kill {
                        if curr_oom > prev_oom {
                            let delta = curr_oom - prev_oom;
                            let msg = format!(
                                "OOM Killer invoked {delta} time(s) (total oom_kill={curr_oom})"
                            );
                            let _ = record_simple_anomaly(
                                &conn,
                                sample.ts,
                                "oom_kill",
                                "critical",
                                delta as f64,
                                1.0,
                                &msg,
                            );
                            if let Some(ref url) = webhook_url {
                                fire_webhook_nonblocking(
                                    url.clone(),
                                    collector_state.hostname.clone(),
                                    "oom_kill".to_string(),
                                    "critical".to_string(),
                                    msg,
                                );
                            }
                        }
                    }
                    prev_oom_kill = Some(curr_oom);
                }
                if tick % 15 == 0 && sample.ts.saturating_sub(last_ssh_alert_ms) >= 300_000 {
                    if let Some((count, top_ip)) = scan_ssh_bruteforce() {
                        last_ssh_alert_ms = sample.ts;
                        let ip_label = top_ip.unwrap_or_else(|| "unknown".to_string());
                        let msg = format!(
                            "SSH brute-force detected: {count} failed attempts (top IP: {ip_label})"
                        );
                        let _ = record_simple_anomaly(
                            &conn,
                            sample.ts,
                            "ssh_bruteforce",
                            "high",
                            count as f64,
                            5.0,
                            &msg,
                        );
                        if let Some(ref url) = webhook_url {
                            fire_webhook_nonblocking(
                                url.clone(),
                                collector_state.hostname.clone(),
                                "ssh_bruteforce".to_string(),
                                "high".to_string(),
                                msg,
                            );
                        }
                    }
                }
            }
            #[cfg(target_os = "linux")]
            let mining_alerts: Vec<(serde_json::Value, String)> = if tick % MINING_SCAN_EVERY_TICKS == 0 {
                mining_alert_state.prune(sample.ts);
                let mut out = Vec::new();
                for proc_info in scan_mining_processes() {
                    if !mining_alert_state.should_alert(proc_info.pid, &proc_info.name, sample.ts) {
                        continue;
                    }
                    match record_crypto_mining_anomaly(&conn, sample.ts, &proc_info) {
                        Ok(val) => out.push((val, proc_info.name.clone())),
                        Err(err) => DB_ERROR_LOG.warn(&format!(
                            "blackboxd: failed to persist crypto_mining anomaly: {err}"
                        )),
                    }
                }
                out
            } else {
                Vec::new()
            };
            #[cfg(not(target_os = "linux"))]
            let mining_alerts: Vec<(serde_json::Value, String)> = Vec::new();
            if let Some(tx) = hub_tx.as_ref() {
                for (mining_anomaly, miner_name) in mining_alerts {
                    alerts_sent = true;
                    enqueue_hub_job(
                        tx,
                        HubJob {
                            sample: sample.clone(),
                            anomaly: Some(mining_anomaly),
                            cpu_temp_c: sensors.cpu_temp_c,
                            top_process: Some(miner_name),
                            disk_used_pct: read_root_disk_used_pct(),
                            storage_hotspots: storage_hotspots.clone(),
                            network: current_network(&net_state),
                        },
                    );
                }
                if tick % 900 == 0 {
                    storage_hotspots = scan_storage_hotspots();
                }
                if !alerts_sent && tick % HUB_HEARTBEAT_TICKS == 0 {
                    enqueue_hub_job(
                        tx,
                        HubJob {
                            sample: sample.clone(),
                            anomaly: None,
                            cpu_temp_c: sensors.cpu_temp_c,
                            top_process: top_processes.first().map(|p| p.name.clone()),
                            disk_used_pct: read_root_disk_used_pct(),
                            storage_hotspots: storage_hotspots.clone(),
                            network: current_network(&net_state),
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
        std::net::TcpListener::bind(("127.0.0.1", port)).expect("failed to bind loopback MCP port");
    listener
        .set_nonblocking(true)
        .expect("failed to set listener nonblocking");
    serve_http(listener, state);

    match collector_handle.join() {
        Ok(conn) => {
            if shutdown_requested() {
                if let Err(err) = mark_clean_shutdown(&conn, now_ms()) {
                    eprintln!("blackboxd: failed to mark clean shutdown: {err}");
                }
            }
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
        Ok(CliAction::Status) => {
            let db_path = default_db_path();
            match run_terminal_status(&db_path) {
                Ok(out) => print!("{out}"),
                Err(err) => {
                    eprintln!("blackboxd --status failed: {err}");
                    std::process::exit(1);
                }
            }
        }
        Ok(CliAction::Tui) => {
            let db_path = default_db_path();
            if let Err(err) = tui::run_tui(&db_path) {
                eprintln!("blackboxd --tui failed: {err}");
                std::process::exit(1);
            }
        }
        Ok(CliAction::Report) => {
            let db_path = default_db_path();
            match run_terminal_report(&db_path) {
                Ok(html) => println!("{html}"),
                Err(err) => {
                    eprintln!("blackboxd --report failed: {err}");
                    std::process::exit(1);
                }
            }
        }
        Ok(CliAction::Hub) => {
            let port = std::env::var("BLACKBOX_HUB_PORT")
                .ok()
                .and_then(|v| v.parse::<u16>().ok())
                .unwrap_or(47822);
            let token = std::env::var("BLACKBOX_HUB_TOKEN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Err(err) = fleet_hub::run_hub_server(port, token) {
                eprintln!("blackboxd hub failed: {err}");
                std::process::exit(1);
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
    use super::{parse_cli, usage_text, CliAction};
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use rusqlite::{params, Connection};
    use serde_json::{json, Value};

    use crate::collector::{
        collect_sysfs_sensors, collect_top_processes, is_physical_root_disk, parse_boot_time_s,
        parse_diskstats_with_sys, parse_psi_some_avg10,
    };
    use crate::domain::{
        classify_incident_kind, next_tick_after, AnomalyAlert, EpisodeEvent, EpisodeTracker,
        EpisodeTrackers, LinuxSensors, Sample, Severity, ANOMALY_CLOSE_THRESHOLD,
        ANOMALY_OPEN_THRESHOLD,
    };
    use crate::http::{handle_client, read_http_request};
    use crate::hub::{build_hub_payload, curl_header_config, HubJob};
    use crate::mcp::{handle_mcp_rpc, respond_mcp};
    use crate::storage::{
        evaluate_and_persist, evaluate_and_persist_with_temp, init_db, mark_clean_shutdown,
        open_readonly_db, recover_and_start_session, SharedState,
    };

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
            psi_cpu_pct: None,
            psi_mem_pct: None,
            psi_io_pct: None,
        }
    }

    fn test_state() -> SharedState {
        SharedState {
            db: Mutex::new(test_conn()),
            hostname: "vps-test".into(),
            latest: Mutex::new(None),
            sensors: Mutex::new(LinuxSensors::default()),
            top_processes: Mutex::new(Vec::new()),
        }
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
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
    fn mcp_rpc_exposes_four_read_only_tools_and_reads_persisted_samples() {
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
            psi_cpu_pct: Some(1.5),
            psi_mem_pct: Some(2.5),
            psi_io_pct: Some(30.0),
        };
        let mut trackers = EpisodeTrackers::default();
        evaluate_and_persist(&conn, &sample, 1, &mut trackers).unwrap();
        let state = SharedState {
            db: Mutex::new(conn),
            hostname: "vps-test".into(),
            latest: Mutex::new(Some(sample)),
            sensors: Mutex::new(LinuxSensors::default()),
            top_processes: Mutex::new(Vec::new()),
        };

        let list =
            handle_mcp_rpc(&state, &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})).unwrap();
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 4);
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        for expected in [
            "get_current_health",
            "get_recent_samples",
            "get_anomalies",
            "get_latest_postmortem",
        ] {
            assert!(names.contains(&expected), "missing tool {expected}");
        }

        let health = handle_mcp_rpc(
            &state,
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_current_health"}}),
        )
        .unwrap();
        let health_text = health["result"]["content"][0]["text"].as_str().unwrap();
        assert!(health_text.contains("vps-test"));
        let health_json: Value = serde_json::from_str(health_text).unwrap();
        assert!(health_json["sensors"].is_object());
        assert!(health_json["topProcesses"].is_array());
        assert_eq!(health_json["latest"]["psiIoPct"], 30.0);

        let recent = handle_mcp_rpc(
            &state,
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_recent_samples"}}),
        )
        .unwrap();
        let recent_json: Value =
            serde_json::from_str(recent["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(recent_json["samples"][0]["psiCpuPct"], 1.5);
        assert_eq!(recent_json["samples"][0]["psiMemPct"], 2.5);
        assert_eq!(recent_json["samples"][0]["psiIoPct"], 30.0);

        let postmortem = handle_mcp_rpc(
            &state,
            &json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_latest_postmortem"}}),
        )
        .unwrap();
        let postmortem_json: Value = serde_json::from_str(
            postmortem["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(postmortem_json["hasIncident"], false);
        assert!(postmortem_json["incident"].is_null());

        let anomalies = handle_mcp_rpc(
            &state,
            &json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_anomalies"}}),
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
            sensors: Mutex::new(LinuxSensors::default()),
            top_processes: Mutex::new(Vec::new()),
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

        let reader = open_readonly_db(&legacy_path).unwrap();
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
        assert_eq!(parse_cli(args(&["--tui"])), Ok(CliAction::Tui));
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
    fn psi_parser_and_io_stall_episode_lifecycle() {
        assert_eq!(
            parse_psi_some_avg10(
                "some avg10=12.34 avg60=5.00 avg300=1.00 total=12345\nfull avg10=9.99 avg60=1.00 avg300=0.10 total=999\n"
            ),
            Some(12.34)
        );
        assert_eq!(
            parse_psi_some_avg10("full avg10=9.99 avg60=1.00 avg300=0.10 total=999\n"),
            None
        );
        assert_eq!(parse_psi_some_avg10("some avg60=5.00\n"), None);
        assert_eq!(parse_psi_some_avg10(""), None);

        let conn = test_conn();
        let mut trackers = EpisodeTrackers::default();
        let mut sample = sample_at(1000);
        sample.psi_io_pct = Some(10.0);
        let alerts = evaluate_and_persist(&conn, &sample, 1, &mut trackers).unwrap();
        assert!(alerts.is_empty());

        sample.ts = 2000;
        sample.psi_io_pct = Some(25.0);
        let alerts = evaluate_and_persist(&conn, &sample, 2, &mut trackers).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, "io_stall");
        assert_eq!(alerts[0].severity, Severity::Warning);
        assert_eq!(alerts[0].value, 25.0);

        sample.ts = 3000;
        sample.psi_io_pct = Some(55.0);
        let alerts = evaluate_and_persist(&conn, &sample, 3, &mut trackers).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, "io_stall");
        assert_eq!(alerts[0].severity, Severity::Critical);

        sample.ts = 4000;
        sample.psi_io_pct = Some(20.0);
        let alerts = evaluate_and_persist(&conn, &sample, 4, &mut trackers).unwrap();
        assert!(alerts.is_empty());
        let ended: Option<i64> = conn
            .query_row(
                "SELECT ended_ts FROM anomalies WHERE kind = 'io_stall'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ended, None);

        sample.ts = 5000;
        sample.psi_io_pct = Some(14.9);
        let alerts = evaluate_and_persist(&conn, &sample, 5, &mut trackers).unwrap();
        assert!(alerts.is_empty());
        let ended: Option<i64> = conn
            .query_row(
                "SELECT ended_ts FROM anomalies WHERE kind = 'io_stall'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ended, Some(5000));
    }

    #[test]
    fn sysfs_sensors_read_server_cpu_and_nvme_temps_and_degrade_on_vps() {
        let dir = temp_test_dir("sysfs-sensors");
        let hwmon = dir.join("hwmon");
        let coretemp = hwmon.join("hwmon0");
        let nvme = hwmon.join("hwmon1");
        for path in [&coretemp, &nvme] {
            std::fs::create_dir_all(path).unwrap();
        }
        std::fs::write(coretemp.join("name"), "coretemp\n").unwrap();
        std::fs::write(coretemp.join("temp1_input"), "45000\n").unwrap();
        std::fs::write(coretemp.join("temp2_input"), "60000\n").unwrap();
        std::fs::write(nvme.join("name"), "nvme\n").unwrap();
        std::fs::write(nvme.join("temp1_input"), "42000\n").unwrap();

        let sensors = collect_sysfs_sensors(&hwmon);
        assert_eq!(sensors.cpu_temp_c, Some(60.0));
        assert_eq!(sensors.nvme_temp_c, Some(42.0));
        assert_eq!(
            sensors,
            LinuxSensors {
                cpu_temp_c: Some(60.0),
                nvme_temp_c: Some(42.0),
            }
        );
        let _ = std::fs::remove_dir_all(&dir);

        let acpitz_dir = temp_test_dir("sysfs-acpitz");
        let acpitz_hwmon = acpitz_dir.join("hwmon");
        let acpitz = acpitz_hwmon.join("hwmon0");
        std::fs::create_dir_all(&acpitz).unwrap();
        std::fs::write(acpitz.join("name"), "acpitz\n").unwrap();
        std::fs::write(acpitz.join("temp1_input"), "55000\n").unwrap();
        let acpitz_sensors = collect_sysfs_sensors(&acpitz_hwmon);
        assert_eq!(acpitz_sensors.cpu_temp_c, Some(55.0));
        assert_eq!(acpitz_sensors.nvme_temp_c, None);
        let _ = std::fs::remove_dir_all(&acpitz_dir);

        let missing = acpitz_dir.join("absent-hwmon");
        let vps_sensors = collect_sysfs_sensors(&missing);
        assert_eq!(vps_sensors, LinuxSensors::default());
        assert_eq!(vps_sensors.cpu_temp_c, None);
        assert_eq!(vps_sensors.nvme_temp_c, None);
    }

    #[test]
    fn hub_payload_includes_cpu_temp_and_top_process_matching_fleet_hub_schema() {
        let mut job = HubJob {
            sample: sample_at(1000),
            anomaly: None,
            cpu_temp_c: Some(57.5),
            top_process: Some("xmrig".into()),
            disk_used_pct: Some(42.0),
            storage_hotspots: Vec::new(),
            network: crate::net::NetSnapshot::default(),
        };
        let payload = build_hub_payload("vps-1", &job);
        assert_eq!(payload["machineId"], "vps-1");
        assert_eq!(payload["hostname"], "vps-1");
        assert_eq!(payload["cpuPct"], 5.0);
        assert_eq!(payload["ramPct"], 20.0);
        assert_eq!(payload["cpuTempC"], 57.5);
        assert_eq!(payload["topProcess"], "xmrig");
        assert!(payload.get("anomaly").is_none());

        job.anomaly = Some(json!({ "kind": "cpu_spike", "value": 95.0 }));
        job.cpu_temp_c = None;
        job.top_process = None;
        let alert_payload = build_hub_payload("vps-1", &job);
        assert_eq!(alert_payload["cpuTempC"], Value::Null);
        assert_eq!(alert_payload["topProcess"], Value::Null);
        assert_eq!(alert_payload["anomaly"]["kind"], "cpu_spike");
    }

    #[test]
    fn hub_payload_includes_network_fields_in_heartbeat_and_anomaly_jobs() {
        let network = crate::net::NetSnapshot {
            rx_mbps: Some(42.5),
            tx_mbps: Some(8.25),
            latency_ms: Some(23.4),
            jitter_ms: Some(1.8),
            loss_pct: Some(0.0),
        };
        let mut job = HubJob {
            sample: sample_at(1000),
            anomaly: None,
            cpu_temp_c: None,
            top_process: None,
            disk_used_pct: None,
            storage_hotspots: Vec::new(),
            network,
        };
        let payload = build_hub_payload("vps-1", &job);
        assert_eq!(payload["netRxMbps"], 42.5);
        assert_eq!(payload["netTxMbps"], 8.25);
        assert_eq!(payload["netLatencyMs"], 23.4);
        assert_eq!(payload["netJitterMs"], 1.8);
        assert_eq!(payload["netLossPct"], 0.0);
        assert!(payload.get("anomaly").is_none());

        job.anomaly = Some(json!({ "kind": "cpu_spike", "value": 95.0 }));
        let alert_payload = build_hub_payload("vps-1", &job);
        assert_eq!(alert_payload["netRxMbps"], 42.5);
        assert_eq!(alert_payload["netLossPct"], 0.0);
        assert_eq!(alert_payload["anomaly"]["kind"], "cpu_spike");
    }

    #[test]
    fn thermal_episode_opens_escalates_and_closes_with_hysteresis() {
        let conn = test_conn();
        let mut trackers = EpisodeTrackers::default();
        let sample = sample_at(1000);
        let alerts =
            evaluate_and_persist_with_temp(&conn, &sample, 1, &mut trackers, Some(89.9)).unwrap();
        assert!(alerts.is_empty());

        let alerts =
            evaluate_and_persist_with_temp(&conn, &sample, 2, &mut trackers, Some(90.0)).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, "thermal");
        assert_eq!(alerts[0].severity, Severity::Warning);

        let alerts =
            evaluate_and_persist_with_temp(&conn, &sample, 3, &mut trackers, Some(96.0)).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, Severity::Critical);

        let alerts =
            evaluate_and_persist_with_temp(&conn, &sample, 4, &mut trackers, Some(86.0)).unwrap();
        assert!(alerts.is_empty());
        let ended: Option<i64> = conn
            .query_row(
                "SELECT ended_ts FROM anomalies WHERE kind = 'thermal'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ended, None);

        let alerts =
            evaluate_and_persist_with_temp(&conn, &sample, 5, &mut trackers, Some(84.9)).unwrap();
        assert!(alerts.is_empty());
        let ended: Option<i64> = conn
            .query_row(
                "SELECT ended_ts FROM anomalies WHERE kind = 'thermal'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ended, Some(1000));
    }

    #[test]
    fn postmortem_startup_classification_dangling_closure_and_clean_shutdown() {
        assert_eq!(
            parse_boot_time_s("cpu 1 0 1 0\nbtime 1700000000\nprocesses 5\n"),
            Some(1700000000)
        );
        assert_eq!(parse_boot_time_s("cpu 1 0 1 0\n"), None);
        assert_eq!(classify_incident_kind(None, Some(10)), "unknown");
        assert_eq!(classify_incident_kind(Some(10), None), "unknown");
        assert_eq!(
            classify_incident_kind(Some(1000), Some(1015)),
            "daemon_terminated"
        );
        assert_eq!(
            classify_incident_kind(Some(1000), Some(1016)),
            "sudden_shutdown"
        );

        let conn = test_conn();
        conn.execute(
            "INSERT INTO sessions (started_ts, last_heartbeat_ts, ended_ts, status, boot_time_s)
             VALUES (1000, 500000, NULL, 'ACTIVE', 1700000000)",
            [],
        )
        .unwrap();
        let insert_sample = |ts: i64, cpu: f64, ram: f64, psi_io: f64| {
            conn.execute(
                "INSERT INTO samples
                     (ts, cpu_pct, ram_pct, ram_used_mb, ram_total_mb, load1, disk_read_mb_s, disk_write_mb_s, psi_cpu_pct, psi_mem_pct, psi_io_pct)
                 VALUES (?1, ?2, ?3, 0, 0, 0, 0, 0, 0, 0, ?4)",
                params![ts, cpu, ram, psi_io],
            )
            .unwrap();
        };
        insert_sample(100000, 99.0, 99.0, 99.0);
        insert_sample(200000, 80.0, 60.0, 40.0);
        insert_sample(450000, 70.0, 55.0, 20.0);
        conn.execute(
            "INSERT INTO anomalies (ts, kind, severity, value, threshold, message, top_process_name)
             VALUES (450000, 'cpu_spike', 'warning', 91.0, 90.0, 'dangling', 'Web Content')",
            [],
        )
        .unwrap();

        recover_and_start_session(&conn, Some(1700000100), 600000).unwrap();
        let (status, ended_ts): (String, Option<i64>) = conn
            .query_row(
                "SELECT status, ended_ts FROM sessions WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(status, "POSTMORTEM");
        assert_eq!(ended_ts, Some(500000));

        let (kind, peak_cpu, peak_ram, peak_psi, top_name, summary): (
            String,
            f64,
            f64,
            Option<f64>,
            Option<String>,
            String,
        ) = conn
            .query_row(
                "SELECT kind, peak_cpu_pct, peak_ram_pct, peak_psi_io_pct, top_process_name, summary_json
                 FROM incidents WHERE session_id = 1",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(kind, "sudden_shutdown");
        assert_eq!(peak_cpu, 80.0);
        assert_eq!(peak_ram, 60.0);
        assert_eq!(peak_psi, Some(40.0));
        assert_eq!(top_name.as_deref(), Some("Web Content"));
        assert!(summary.contains("sudden_shutdown"));

        let anomaly_ended: Option<i64> = conn
            .query_row(
                "SELECT ended_ts FROM anomalies WHERE message = 'dangling'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(anomaly_ended, Some(500000));

        let (new_status, new_started, new_boot): (String, i64, Option<i64>) = conn
            .query_row(
                "SELECT status, started_ts, boot_time_s FROM sessions WHERE id = 2",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(new_status, "ACTIVE");
        assert_eq!(new_started, 600000);
        assert_eq!(new_boot, Some(1700000100));

        mark_clean_shutdown(&conn, 700000).unwrap();
        let (clean_status, clean_ended): (String, Option<i64>) = conn
            .query_row(
                "SELECT status, ended_ts FROM sessions WHERE id = 2",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(clean_status, "CLEAN_SHUTDOWN");
        assert_eq!(clean_ended, Some(700000));

        conn.execute(
            "INSERT INTO sessions (started_ts, last_heartbeat_ts, ended_ts, status, boot_time_s)
             VALUES (800000, 800000, NULL, 'ACTIVE', 1700000100)",
            [],
        )
        .unwrap();
        recover_and_start_session(&conn, Some(1700000100), 900000).unwrap();
        let latest_kind: String = conn
            .query_row(
                "SELECT kind FROM incidents ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(latest_kind, "daemon_terminated");

        mark_clean_shutdown(&conn, 950000).unwrap();
        let state = SharedState {
            db: Mutex::new(conn),
            hostname: "vps-test".into(),
            latest: Mutex::new(None),
            sensors: Mutex::new(LinuxSensors::default()),
            top_processes: Mutex::new(Vec::new()),
        };
        let resp = handle_mcp_rpc(
            &state,
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_latest_postmortem"}}),
        )
        .unwrap();
        let payload: Value = serde_json::from_str(
            resp["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap();
        assert_eq!(payload["hasIncident"], true);
        assert_eq!(payload["incident"]["kind"], "daemon_terminated");
    }

    #[test]
    fn top_processes_parse_comm_with_spaces_and_parentheses_and_rank_cpu() {
        let dir = temp_test_dir("proc");
        let write_stat = |pid: u32, comm: &str, utime: u64, stime: u64| {
            let proc_dir = dir.join(pid.to_string());
            std::fs::create_dir_all(&proc_dir).unwrap();
            let stat = format!("{pid} ({comm}) S 1 2 3 4 5 6 7 8 9 10 {utime} {stime} 0 0\n");
            std::fs::write(proc_dir.join("stat"), stat).unwrap();
        };
        write_stat(100, "Web Content", 150, 100);
        write_stat(101, "foo (bar)", 200, 100);
        write_stat(102, "bash", 60, 40);
        write_stat(103, "idle", 0, 0);

        let mut prev = HashMap::new();
        let first = collect_top_processes(&dir, &mut prev, 1000);
        assert_eq!(first.len(), 3);
        assert_eq!(first[0].pid, 101);
        assert_eq!(first[0].name, "foo (bar)");
        assert_eq!(first[0].cpu_pct, 30.0);
        assert_eq!(first[1].pid, 100);
        assert_eq!(first[1].name, "Web Content");
        assert_eq!(first[1].cpu_pct, 25.0);
        assert_eq!(first[2].pid, 102);
        assert_eq!(first[2].cpu_pct, 10.0);

        write_stat(100, "Web Content", 650, 100);
        write_stat(101, "foo (bar)", 200, 100);
        write_stat(102, "bash", 60, 40);
        let second = collect_top_processes(&dir, &mut prev, 1000);
        assert_eq!(second[0].pid, 100);
        assert_eq!(second[0].cpu_pct, 50.0);
        assert_eq!(second[1].name, "foo (bar)");
        assert_eq!(second[1].cpu_pct, 0.0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct SplitMix64 {
        state: u64,
    }

    impl SplitMix64 {
        fn new(seed: u64) -> Self {
            Self { state: seed }
        }

        fn next_u64(&mut self) -> u64 {
            self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn next_inclusive(&mut self, min: u64, max: u64) -> u64 {
            debug_assert!(min <= max);
            let span = max - min + 1;
            min + self.next_u64() % span
        }

        fn next_unit_f64(&mut self) -> f64 {
            (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64)
        }
    }

    #[test]
    fn prop_http_request_chunking_invariance() {
        const CASES: usize = 200;
        let mut rng = SplitMix64::new(0x5EED_0001);
        for case in 0..CASES {
            let method = if rng.next_u64() % 2 == 0 {
                "POST"
            } else {
                "GET"
            };
            let path = ["/mcp", "/health", "/status"][(rng.next_u64() % 3) as usize];
            let body_len = rng.next_inclusive(0, 256) as usize;
            let mut body = String::with_capacity(body_len);
            for _ in 0..body_len {
                let ch = b'a' + (rng.next_u64() % 26) as u8;
                body.push(ch as char);
            }
            let raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: property.test\r\nX-Case: {case}\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let chunk_sizes = [1usize, 2048usize, rng.next_inclusive(1, 2048) as usize];
            for chunk in chunk_sizes {
                let mut reader = ChunkedReader {
                    data: raw.as_bytes(),
                    chunk,
                };
                let parsed = read_http_request(&mut reader)
                    .unwrap_or_else(|err| panic!("case={case} chunk={chunk} err={err:?}"));
                assert_eq!(parsed, raw, "case={case} chunk={chunk}");
            }
        }

        let empty = "GET /health HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n";
        for chunk in [1usize, 2, 2048] {
            let mut reader = ChunkedReader {
                data: empty.as_bytes(),
                chunk,
            };
            assert_eq!(read_http_request(&mut reader).unwrap(), empty);
        }
        let chunked = b"POST /mcp HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert_eq!(
            read_http_request(&mut &chunked[..]).unwrap_err().0,
            "501 Not Implemented"
        );
    }

    #[test]
    fn prop_episode_tracker_hysteresis_and_peak_monotonicity() {
        const CASES: usize = 200;
        let mut rng = SplitMix64::new(0x5EED_0002);
        for case in 0..CASES {
            let mut tracker = EpisodeTracker::new("ram_pressure");
            let steps = rng.next_inclusive(10, 40);
            let mut next_id = 1i64;
            let mut ts = 1_000i64;
            let mut open_count = 0usize;
            let mut close_count = 0usize;
            let mut current_id: Option<i64>;
            for step in 0..steps {
                ts += 1_000;
                let metric = match rng.next_u64() % 4 {
                    0 => rng.next_unit_f64() * 85.0,
                    1 => 85.0 + rng.next_unit_f64() * 5.0,
                    2 => 90.0 + rng.next_unit_f64() * 5.0,
                    _ => 95.0 + rng.next_unit_f64() * 10.0,
                };
                let was_active = tracker.active().is_some();
                let prev_id = tracker.active().map(|a| a.id);
                let prev_peak = tracker.active().map(|a| a.peak_value);
                let prev_severity = tracker.active().map(|a| a.severity);
                let event = tracker.observe(metric, ts, format!("case {case} step {step}"));
                match event {
                    EpisodeEvent::Open {
                        kind,
                        ts: open_ts,
                        severity,
                        value,
                        threshold,
                        ..
                    } => {
                        assert!(!was_active, "case={case} step={step}: open while active");
                        assert_eq!(kind, "ram_pressure");
                        assert_eq!(open_ts, ts);
                        assert_eq!(value, metric);
                        assert_eq!(threshold, ANOMALY_OPEN_THRESHOLD);
                        assert!(metric >= ANOMALY_OPEN_THRESHOLD);
                        assert_eq!(
                            severity,
                            Severity::from_metric(metric, tracker.critical_threshold)
                        );
                        let active = tracker.active().expect("open must create an episode");
                        assert_eq!(active.peak_value, metric);
                        tracker.activate(next_id);
                        assert_eq!(tracker.active().unwrap().id, next_id);
                        current_id = Some(next_id);
                        next_id += 1;
                        open_count += 1;
                    }
                    EpisodeEvent::Update {
                        id,
                        peak_value,
                        value,
                        severity,
                        ..
                    } => {
                        assert!(was_active, "case={case} step={step}: update without episode");
                        assert_eq!(Some(id), prev_id);
                        assert_eq!(value, metric);
                        assert!(peak_value >= prev_peak.unwrap());
                        let expected_severity = if prev_severity == Some(Severity::Critical) {
                            Severity::Critical
                        } else {
                            Severity::from_metric(metric, tracker.critical_threshold)
                        };
                        assert_eq!(severity, expected_severity);
                        let active = tracker.active().expect("update must remain active");
                        assert_eq!(active.id, id);
                        assert_eq!(active.peak_value, peak_value);
                        current_id = Some(id);
                    }
                    EpisodeEvent::Close {
                        id,
                        ts: close_ts,
                    } => {
                        assert!(was_active, "case={case} step={step}: close without episode");
                        assert_eq!(Some(id), prev_id);
                        assert_eq!(close_ts, ts);
                        assert!(metric < ANOMALY_CLOSE_THRESHOLD);
                        assert!(tracker.active().is_none());
                        current_id = None;
                        close_count += 1;
                    }
                    EpisodeEvent::None => {
                        if was_active {
                            assert!(metric >= ANOMALY_CLOSE_THRESHOLD);
                            let active = tracker.active().expect("episode must stay open");
                            assert_eq!(Some(active.id), prev_id);
                            assert_eq!(Some(active.peak_value), prev_peak);
                            current_id = prev_id;
                        } else {
                            assert!(metric < ANOMALY_OPEN_THRESHOLD);
                            assert!(tracker.active().is_none());
                            current_id = None;
                        }
                    }
                }
                let is_open = tracker.active().is_some();
                assert_eq!(
                    is_open,
                    current_id.is_some(),
                    "case={case} step={step}"
                );
                assert_eq!(
                    open_count,
                    close_count + usize::from(is_open),
                    "case={case} step={step}"
                );
                if was_active && metric >= ANOMALY_CLOSE_THRESHOLD {
                    let active = tracker.active().expect("hysteresis must keep episode open");
                    assert_eq!(Some(active.id), prev_id);
                    assert!(active.peak_value >= prev_peak.unwrap());
                }
                if was_active && metric < ANOMALY_CLOSE_THRESHOLD {
                    assert!(tracker.active().is_none());
                }
                if !was_active && metric < ANOMALY_OPEN_THRESHOLD {
                    assert!(tracker.active().is_none());
                }
                if !was_active && metric >= ANOMALY_OPEN_THRESHOLD {
                    assert!(tracker.active().is_some());
                }
            }
        }

        let mut tracker = EpisodeTracker::new("ram_pressure");
        assert!(matches!(
            tracker.observe(89.9, 1, "edge".into()),
            EpisodeEvent::None
        ));
        assert!(matches!(
            tracker.observe(90.0, 2, "edge".into()),
            EpisodeEvent::Open { .. }
        ));
        tracker.activate(7);
        assert!(matches!(
            tracker.observe(85.0, 3, "edge".into()),
            EpisodeEvent::None
        ));
        assert_eq!(tracker.active().map(|a| a.peak_value), Some(90.0));
        let escalated = tracker.observe(96.0, 4, "edge".into());
        assert!(matches!(
            escalated,
            EpisodeEvent::Update {
                alert: Some(AnomalyAlert {
                    severity: Severity::Critical,
                    ..
                }),
                ..
            }
        ));
        assert_eq!(tracker.active().map(|a| a.peak_value), Some(96.0));
        assert!(matches!(
            tracker.observe(84.9, 5, "edge".into()),
            EpisodeEvent::Close { id: 7, ts: 5 }
        ));
        assert!(tracker.active().is_none());
    }

    #[test]
    fn prop_physical_root_disk_excludes_partitions_virtuals_and_slaves() {
        const CASES: usize = 200;
        let dir = temp_test_dir("prop-sysblock");
        let sys_block = dir.join("sys/block");
        std::fs::create_dir_all(&sys_block).unwrap();
        let physical = ["nvme0n1", "mmcblk0", "sda", "vda", "xvda"];
        for name in physical {
            std::fs::create_dir_all(sys_block.join(name)).unwrap();
        }
        let partitions = [
            "nvme0n1p1", "nvme0n1p2", "mmcblk0p1", "mmcblk0p2", "sda1", "sda2", "vda1", "xvda1",
        ];
        for i in 0..10 {
            let virtuals = [
                format!("loop{i}"),
                format!("zram{i}"),
                format!("ram{i}"),
                format!("sr{i}"),
                format!("fd{i}"),
            ];
            for name in &virtuals {
                std::fs::create_dir_all(sys_block.join(name)).unwrap();
            }
            std::fs::create_dir_all(
                sys_block
                    .join(format!("dm-{i}"))
                    .join("slaves")
                    .join("sda1"),
            )
            .unwrap();
        }

        let mut rng = SplitMix64::new(0x5EED_0003);
        for case in 0..CASES {
            let idx = rng.next_inclusive(0, 9);
            let name = match rng.next_u64() % 10 {
                0 => partitions[(rng.next_u64() as usize) % partitions.len()].to_string(),
                1 => format!("nvme0n1p{}", rng.next_inclusive(1, 9)),
                2 => format!("mmcblk0p{}", rng.next_inclusive(1, 9)),
                3 => format!(
                    "sd{}{}",
                    ["a", "b", "c"][(rng.next_u64() % 3) as usize],
                    rng.next_inclusive(1, 9)
                ),
                4 => format!("loop{idx}"),
                5 => format!("zram{idx}"),
                6 => format!("ram{idx}"),
                7 => format!("sr{idx}"),
                8 => format!("fd{idx}"),
                _ => format!("dm-{idx}"),
            };
            assert!(
                !is_physical_root_disk(&name, &sys_block),
                "case={case} forbidden block device selected: {name}"
            );
            let line = format!("259 0 {name} 0 0 100 0 0 0 200 0 0 0 0 0 0 0 0");
            assert_eq!(
                parse_diskstats_with_sys(&line, &sys_block),
                (0, 0),
                "case={case} forbidden block device counted: {name}"
            );
            for disk in physical {
                assert!(
                    is_physical_root_disk(disk, &sys_block),
                    "case={case} physical disk must remain selected: {disk}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prop_next_tick_after_never_bursts() {
        const CASES: usize = 200;
        let mut rng = SplitMix64::new(0x5EED_0004);
        let base = Instant::now();
        for case in 0..CASES {
            let now_offset_ns = rng.next_inclusive(0, 5_000_000_000);
            let target_offset_ns = rng.next_inclusive(0, 5_000_000_000);
            let now = base + Duration::from_nanos(now_offset_ns);
            let target = base + Duration::from_nanos(target_offset_ns);
            let (next, delay) = next_tick_after(now, target);
            let remaining = target.saturating_duration_since(now);
            assert!(
                delay <= remaining,
                "case={case}: delay {delay:?} exceeds remaining lead time {remaining:?}"
            );
            assert!(next > now, "case={case}: next tick must advance beyond now");
            if now < target {
                assert_eq!(delay, target - now, "case={case}");
                assert_eq!(next, target + Duration::from_secs(1), "case={case}");
                assert!(next > target);
            } else {
                assert_eq!(
                    delay,
                    Duration::ZERO,
                    "case={case}: late tick must reset phase with zero burst"
                );
                assert_eq!(next, now + Duration::from_secs(1), "case={case}");
            }
        }

        let target = base + Duration::from_millis(400);
        let (next, delay) = next_tick_after(target, target);
        assert_eq!(delay, Duration::ZERO);
        assert_eq!(next, target + Duration::from_secs(1));
        let (next, delay) = next_tick_after(target - Duration::from_nanos(1), target);
        assert_eq!(delay, Duration::from_nanos(1));
        assert_eq!(next, target + Duration::from_secs(1));
        let late = target + Duration::from_secs(5);
        let (next, delay) = next_tick_after(late, target);
        assert_eq!(delay, Duration::ZERO);
        assert_eq!(next, late + Duration::from_secs(1));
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
                crate::domain::crypto_mining_indicator(name, "").is_some(),
                "comm {name} must be detected"
            );
        }
        assert!(
            crate::domain::crypto_mining_indicator("", "/usr/local/bin/xmrig\0--cpu-max-threads-hint=50").is_some()
        );
        assert!(crate::domain::crypto_mining_indicator("", "/tmp/.hidden/t-rex\0--algo ethash").is_some());
        assert!(
            crate::domain::crypto_mining_indicator("", "C:\\miners\\cpuminer.exe\0-o pool.example:3333").is_some()
        );
    }

    #[test]
    fn crypto_mining_matcher_rejects_non_miner_binaries() {
        assert!(crate::domain::crypto_mining_indicator("xmrigger", "").is_none());
        assert!(crate::domain::crypto_mining_indicator("nginx", "/usr/sbin/nginx -g daemon off;").is_none());
        assert!(crate::domain::crypto_mining_indicator("systemd", "/sbin/init splash").is_none());
        assert!(crate::domain::crypto_mining_indicator("python3", "python3 /home/user/app.py --algo x").is_none());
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
                crate::domain::crypto_mining_indicator("worker", &format!("worker --url {url}")).is_some(),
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
                crate::domain::crypto_mining_indicator("worker", &format!("worker --url {host}:3333")).is_some(),
                "{host}"
            );
        }
        assert!(crate::domain::crypto_mining_indicator("worker", "worker --url pool.minexmr.com:3333").is_some());
        assert!(
            crate::domain::crypto_mining_indicator("worker", "worker --url xmr-us-east.2miners.com:3333").is_some()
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
                crate::domain::crypto_mining_indicator("worker", cmdline).is_none(),
                "{cmdline}"
            );
        }
    }

    #[test]
    fn crypto_mining_matcher_detects_miner_flags() {
        assert!(crate::domain::crypto_mining_indicator("worker", "worker --donate-level=1").is_some());
        assert!(crate::domain::crypto_mining_indicator("worker", "worker --donate-level 1").is_some());
        assert!(crate::domain::crypto_mining_indicator("worker", "worker --randomx-no-rdmsr").is_some());
        assert!(crate::domain::crypto_mining_indicator("worker", "worker --stratum 1.2.3.4:3333").is_some());
        assert!(crate::domain::crypto_mining_indicator("worker", "worker --algo=rx/0 -o 1.2.3.4:3333").is_some());
        assert!(crate::domain::crypto_mining_indicator("worker", "worker --coin monero --url 1.2.3.4:3333").is_some());
        assert!(crate::domain::crypto_mining_indicator("worker", "worker --algo ghostrider --pool 1.2.3.4:3333").is_some());
        assert!(crate::domain::crypto_mining_indicator("worker", "worker --coin monero -o 1.2.3.4:3333").is_some());
    }

    #[test]
    fn crypto_mining_matcher_rejects_unpaired_or_lookalike_flags() {
        assert!(crate::domain::crypto_mining_indicator("worker", "worker --algo=rx/0").is_none());
        assert!(crate::domain::crypto_mining_indicator("worker", "worker -o 1.2.3.4:3333").is_none());
        assert!(crate::domain::crypto_mining_indicator("worker", "worker --coin monero").is_none());
        assert!(crate::domain::crypto_mining_indicator("worker", "worker --donate-levelish").is_none());
        assert!(crate::domain::crypto_mining_indicator("worker", "worker --randomxyz").is_none());
        assert!(
            crate::domain::crypto_mining_indicator("worker", "worker discussing stratum networking").is_none()
        );
    }

    #[test]
    fn mining_alert_cooldown_suppresses_same_pid_and_name_for_60s() {
        let mut state = crate::domain::MiningAlertState::new();
        assert!(state.should_alert(1234, "xmrig", 1_000));
        assert!(!state.should_alert(1234, "xmrig", 30_000));
        assert!(!state.should_alert(1234, "xmrig", 60_999));
        assert!(state.should_alert(1234, "xmrig", 61_000));
        assert!(state.should_alert(4321, "xmrig", 1_000));
        assert!(state.should_alert(1234, "cpuminer", 1_000));
    }
}
