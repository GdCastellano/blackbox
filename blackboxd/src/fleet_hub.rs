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
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::collector::StorageHotspot;
use crate::domain::now_ms;

const MAX_RECENT_ANOMALIES: usize = 80;
const MAX_MACHINES: usize = 500;
const OFFLINE_AFTER_MS: i64 = 30_000;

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

#[derive(Debug, Clone, Deserialize)]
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
                return ScalingAdvice {
                    action: "storage".into(),
                    title: "Ampliar almacenamiento / limpiar disco".into(),
                    reason: format!(
                        "Disco raíz al {:.0}%. Limpia logs/Docker o amplía el volumen en Hetzner antes de llegar al 100%.",
                        disk
                    ),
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
            return ScalingAdvice {
                action: "vertical".into(),
                title: "Escalar verticalmente (más RAM)".into(),
                reason: format!(
                    "RAM promedio {:.0}% (pico {:.0}%, {} OOM). Sube memoria en el nodo antes de perder procesos.",
                    avg_ram, self.max_ram, self.oom_events
                ),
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
            return ScalingAdvice {
                action: "horizontal".into(),
                title: "Picos recurrentes de CPU (evaluar horizontal)".into(),
                reason: format!(
                    "Se detectaron {} picos de CPU >= 75% (pico {:.0}%). Considera réplica o autoscaling en horas pico.",
                    self.high_cpu_ticks, self.max_cpu
                ),
            };
        }
        if self.sample_count >= 10 && self.max_cpu < 15.0 && self.max_ram < 25.0 && machine_type == "vps" {
            return ScalingAdvice {
                action: "downsize".into(),
                title: "Sobredimensionado (ahorro de costos)".into(),
                reason: format!(
                    "Pico CPU {:.0}% y pico RAM {:.0}%. Podrías bajar un plan en Hetzner y ahorrar presupuesto.",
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
}

#[derive(Default)]
pub struct FleetStore {
    pub machines: HashMap<String, MachineState>,
    stats: HashMap<String, MachineStats>,
    pub anomalies: VecDeque<FleetAnomaly>,
}

impl FleetStore {
    pub fn ingest(&mut self, payload: IngestPayload, now: i64) -> bool {
        if !self.machines.contains_key(&payload.machine_id) && self.machines.len() >= MAX_MACHINES {
            return false;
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
                peak_hour_utc,
                hourly_avg_cpu,
                scaling,
            },
        );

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
            self.anomalies.push_front(FleetAnomaly {
                ts: now,
                machine_id: payload.machine_id,
                hostname: payload.hostname,
                group,
                kind,
                severity,
                message,
            });
            while self.anomalies.len() > MAX_RECENT_ANOMALIES {
                self.anomalies.pop_back();
            }
        }
        true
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
            "machines": machines,
            "anomalies": anomalies,
        })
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
) {
    let mut buf = vec![0u8; 64 * 1024];
    let Ok(n) = stream.read(&mut buf) else {
        return;
    };
    if n == 0 {
        return;
    }
    let raw = String::from_utf8_lossy(&buf[..n]);
    let Some((head, body)) = raw.split_once("\r\n\r\n") else {
        write_http_response(&mut stream, "400 Bad Request", "text/plain", b"Bad Request");
        return;
    };
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    if method == "GET" && path == "/" {
        write_http_response(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            DASHBOARD_HTML.as_bytes(),
        );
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
        let accepted = store
            .lock()
            .map(|mut s| s.ingest(payload, now_ms()))
            .unwrap_or(false);
        if !accepted {
            write_http_response(
                &mut stream,
                "429 Too Many Requests",
                "application/json",
                b"{\"error\":\"machine limit reached\"}",
            );
            return;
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
    for stream in listener.incoming().flatten() {
        let store = Arc::clone(&store);
        let token = token.clone();
        thread::spawn(move || handle_hub_client(stream, &store, &token));
    }
    Ok(())
}

const DASHBOARD_HTML: &str = r##"<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>BlackBox Fleet Hub</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #07080a; color: #f1f5f9; padding: 24px; }
  .top { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1e222b; padding-bottom: 14px; margin-bottom: 18px; gap: 12px; flex-wrap: wrap; }
  h1 { margin: 0; font-size: 19px; letter-spacing: -0.02em; }
  .sub { color: #94a3b8; font-size: 12.5px; }
  .top-actions { display: flex; align-items: center; gap: 10px; }
  .btn-primary { background: #10b981; color: #04130c; border: none; border-radius: 8px; padding: 7px 14px; font-size: 12.5px; font-weight: 700; cursor: pointer; transition: transform .15s, opacity .15s; }
  .btn-primary:hover { opacity: .92; transform: translateY(-1px); }
  .btn-ghost { background: #101115; color: #cbd5e1; border: 1px solid #23262f; border-radius: 8px; padding: 6px 12px; font-size: 12px; cursor: pointer; }
  .btn-ghost:hover { border-color: #334155; color: #fff; }
  .filters { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px; }
  .fbtn { background: #101115; color: #94a3b8; border: 1px solid #23262f; border-radius: 999px; padding: 5px 12px; font-size: 12px; cursor: pointer; }
  .fbtn.active { background: rgba(16,185,129,.15); color: #34d399; border-color: rgba(16,185,129,.45); font-weight: 600; }
  .topo-box { background: #101115; border: 1px solid #23262f; border-radius: 12px; padding: 14px; margin-bottom: 20px; overflow-x: auto; }
  .sec-title { font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: #64748b; font-weight: 600; margin-bottom: 10px; }
  .gtag { font-size: 10px; padding: 2px 7px; border-radius: 4px; background: #1e293b; color: #cbd5e1; margin-left: 6px; font-weight: 500; }
  .mtype { font-size: 10px; padding: 2px 6px; border-radius: 4px; background: #172554; color: #93c5fd; margin-left: 4px; text-transform: uppercase; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 14px; margin-bottom: 24px; }
  .card { background: #101115; border: 1px solid #23262f; border-radius: 12px; padding: 16px; cursor: pointer; transition: border-color .15s, transform .15s; }
  .card:hover { border-color: #10b981; transform: translateY(-2px); }
  .row { display: flex; justify-content: space-between; align-items: center; }
  .host { font-weight: 700; font-size: 14.5px; }
  .badge { font-size: 10.5px; padding: 2px 8px; border-radius: 999px; font-weight: 600; text-transform: uppercase; }
  .healthy { background: rgba(16,185,129,.15); color: #34d399; }
  .warning { background: rgba(245,158,11,.15); color: #fbbf24; }
  .critical { background: rgba(239,68,68,.15); color: #f87171; }
  .offline { background: rgba(100,116,139,.2); color: #94a3b8; }
  .metrics { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-top: 12px; font-family: ui-monospace, monospace; }
  .m { background: #0a0c10; padding: 8px; border-radius: 8px; border: 1px solid #181a21; }
  .ml { font-size: 10px; color: #64748b; }
  .mv { font-size: 14.5px; font-weight: 700; margin-top: 2px; }
  .advice { margin-top: 10px; padding: 7px 10px; border-radius: 8px; font-size: 11.5px; border: 1px solid #23262f; background: #0b0d12; }
  .advice.vertical, .advice.storage { border-color: rgba(239,68,68,.45); color: #fca5a5; }
  .advice.horizontal { border-color: rgba(245,158,11,.45); color: #fcd34d; }
  .advice.downsize { border-color: rgba(56,189,248,.45); color: #7dd3fc; }
  .advice.optimal { border-color: rgba(16,185,129,.25); color: #6ee7b7; }
  .meta { margin-top: 10px; font-size: 11px; color: #94a3b8; display: flex; justify-content: space-between; }
  .feed { background: #101115; border: 1px solid #23262f; border-radius: 12px; padding: 16px; }
  .aitem { padding: 8px 0; border-bottom: 1px solid #1e222b; font-size: 13px; }
  .aitem:last-child { border-bottom: none; }
  .drawer-bg, .modal-bg { position: fixed; inset: 0; background: rgba(0,0,0,.74); display: none; z-index: 50; backdrop-filter: blur(4px); }
  .drawer-bg.open { display: flex; justify-content: flex-end; }
  .modal-bg.open { display: flex; align-items: center; justify-content: center; padding: 20px; }
  .drawer { width: min(520px, 95vw); height: 100%; background: #0d0f14; border-left: 1px solid #23262f; padding: 22px; overflow-y: auto; }
  .wizard { width: min(560px, 96vw); background: #0e1016; border: 1px solid #23262f; border-radius: 16px; padding: 24px; box-shadow: 0 24px 64px rgba(0,0,0,.6); animation: popIn .22s ease; }
  @keyframes popIn { from { opacity: 0; transform: scale(.96) translateY(8px); } to { opacity: 1; transform: scale(1) translateY(0); } }
  .steps { display: flex; gap: 6px; margin: 12px 0 20px; }
  .sbar { flex: 1; height: 4px; border-radius: 99px; background: #1e222b; transition: background .25s; }
  .sbar.on { background: #10b981; }
  .type-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin-bottom: 18px; }
  .tcard { background: #11141c; border: 1.5px solid #23262f; border-radius: 10px; padding: 14px 10px; text-align: center; cursor: pointer; transition: all .18s; }
  .tcard:hover { border-color: #334155; transform: translateY(-2px); }
  .tcard.sel { border-color: #10b981; background: rgba(16,185,129,.1); }
  .inp { width: 100%; background: #080a0e; border: 1px solid #23262f; color: #f8fafc; border-radius: 8px; padding: 9px 12px; font-size: 13px; margin-top: 6px; margin-bottom: 14px; }
  .cmd-box { background: #07090d; border: 1px solid #23262f; border-radius: 10px; padding: 12px; font-family: ui-monospace, monospace; font-size: 11.5px; color: #34d399; word-break: break-all; margin: 12px 0; }
  .radar { display: flex; align-items: center; gap: 10px; padding: 10px 12px; border-radius: 10px; background: rgba(16,185,129,.08); border: 1px solid rgba(16,185,129,.25); font-size: 12.5px; }
  .pulse { width: 10px; height: 10px; border-radius: 50%; background: #10b981; box-shadow: 0 0 0 0 rgba(16,185,129,.7); animation: radarPulse 1.5s infinite; }
  @keyframes radarPulse { 0% { box-shadow: 0 0 0 0 rgba(16,185,129,.7); } 70% { box-shadow: 0 0 0 10px rgba(16,185,129,0); } 100% { box-shadow: 0 0 0 0 rgba(16,185,129,0); } }
  .tour-highlight { outline: 2px solid #10b981 !important; outline-offset: 4px; border-radius: 12px; }
  .tour-bar { position: fixed; bottom: 20px; right: 20px; width: 340px; background: #10131a; border: 1px solid #10b981; border-radius: 12px; padding: 16px; z-index: 60; box-shadow: 0 18px 48px rgba(0,0,0,.65); display: none; animation: popIn .2s ease; }
  .tour-bar.open { display: block; }
  .hours { display: grid; grid-template-columns: repeat(24, 1fr); gap: 2px; align-items: end; height: 70px; margin-top: 10px; }
  .hbar { background: #10b981; border-radius: 2px 2px 0 0; min-height: 3px; }
  .hbar.peak { background: #f59e0b; }
</style>
</head>
<body>
  <div class="top">
    <div>
      <h1>BlackBox Fleet Hub</h1>
      <div class="sub">Mapa topológico, capacidad (RAM / CPU / Disco) y picos horarios por cliente o servicio</div>
    </div>
    <div class="top-actions">
      <span class="sub" id="summary">Conectando...</span>
      <button class="btn-ghost" onclick="startTour()">? Tour</button>
      <button class="btn-primary" id="btnAddServer" onclick="openWizard()">+ Agregar servidor</button>
    </div>
  </div>
  <div class="filters" id="filters"></div>
  <div class="topo-box" id="topoBox">
    <div class="sec-title">Plano general de servicios (clic en cualquier nodo para ver detalle)</div>
    <div id="topology"></div>
  </div>
  <div class="grid" id="grid"></div>
  <div class="feed" id="feedBox">
    <div class="sec-title">Anomalías recientes</div>
    <div id="anomalies" class="sub">Sin anomalías registradas.</div>
  </div>

  <div class="drawer-bg" id="drawerBg" onclick="if(event.target===this) closeDrawer()">
    <div class="drawer" id="drawerContent"></div>
  </div>

  <div class="modal-bg" id="wizardBg" onclick="if(event.target===this) closeWizard()">
    <div class="wizard" id="wizardContent"></div>
  </div>

  <div class="tour-bar" id="tourBar"></div>

  <script>
    let activeGroup = 'Todos';
    let selectedMachineId = null;
    let lastData = null;
    let wizStep = 1, wizType = 'vps', wizGroup = 'Pagos', wizUrl = window.location.origin + '/ingest', wizBaselineCount = 0;
    let tourIdx = -1;

    const esc = (s) => String(s == null ? '' : s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
    const fmt = (v, s) => (typeof v === 'number' && isFinite(v)) ? Math.round(v) + s : '--';
    const statusColor = (st) => st === 'critical' ? '#ef4444' : st === 'warning' ? '#f59e0b' : st === 'offline' ? '#64748b' : '#10b981';

    function setGroup(g) { activeGroup = g; render(); }
    function openMachine(id) { selectedMachineId = id; renderDrawer(); document.getElementById('drawerBg').classList.add('open'); }
    function closeDrawer() { selectedMachineId = null; document.getElementById('drawerBg').classList.remove('open'); }

    function openWizard() {
      wizStep = 1;
      wizBaselineCount = (lastData && lastData.machines) ? lastData.machines.length : 0;
      renderWizard();
      document.getElementById('wizardBg').classList.add('open');
    }
    function closeWizard() { document.getElementById('wizardBg').classList.remove('open'); }

    function copyCmd() {
      const el = document.getElementById('wizCmd');
      if (el && navigator.clipboard) {
        navigator.clipboard.writeText(el.textContent);
        const btn = document.getElementById('copyBtn');
        if (btn) { btn.textContent = 'Copiado!'; setTimeout(() => btn.textContent = 'Copiar comando', 1500); }
      }
    }

    function renderWizard() {
      const cmd = `BLACKBOX_GROUP="${wizGroup}" BLACKBOX_MACHINE_TYPE="${wizType}" BLACKBOX_HUB_URL="${wizUrl}" BLACKBOX_HUB_TOKEN="TU_TOKEN" blackboxd`;
      const currentCount = (lastData && lastData.machines) ? lastData.machines.length : 0;
      const connectedNew = currentCount > wizBaselineCount;
      let body = '';
      if (wizStep === 1) {
        body = `
          <div class="sub" style="margin-bottom:10px;">Paso 1 de 3: ¿Qué tipo de máquina vas a conectar?</div>
          <div class="type-grid">
            <div class="tcard ${wizType==='vps'?'sel':''}" onclick="wizType='vps';renderWizard()"><strong>VPS / Cloud</strong><div class="sub">Hetzner, AWS, KVM</div></div>
            <div class="tcard ${wizType==='desktop'?'sel':''}" onclick="wizType='desktop';renderWizard()"><strong>Desktop / PC</strong><div class="sub">Workstation fija</div></div>
            <div class="tcard ${wizType==='laptop'?'sel':''}" onclick="wizType='laptop';renderWizard()"><strong>Laptop</strong><div class="sub">Portátil con batería</div></div>
          </div>
          <div class="row"><button class="btn-ghost" onclick="closeWizard()">Cancelar</button><button class="btn-primary" onclick="wizStep=2;renderWizard()">Siguiente -></button></div>
        `;
      } else if (wizStep === 2) {
        body = `
          <div class="sub" style="margin-bottom:10px;">Paso 2 de 3: Agrupa este servidor por cliente, producto o servicio</div>
          <label class="sub">Cliente / Producto / Servicio (BLACKBOX_GROUP)</label>
          <input class="inp" value="${esc(wizGroup)}" oninput="wizGroup=this.value" placeholder="Ej: Pagos, Cliente ACME, CRM" />
          <label class="sub">URL de ingesta del Hub</label>
          <input class="inp" value="${esc(wizUrl)}" oninput="wizUrl=this.value" />
          <div class="row"><button class="btn-ghost" onclick="wizStep=1;renderWizard()"><- Atrás</button><button class="btn-primary" onclick="wizStep=3;renderWizard()">Generar comando -></button></div>
        `;
      } else {
        body = `
          <div class="sub">Paso 3 de 3: Pega este comando en la terminal SSH de tu servidor (sin guardar llaves SSH en el Hub)</div>
          <div class="cmd-box" id="wizCmd">${esc(cmd)}</div>
          <div style="margin-bottom:14px;"><button class="btn-ghost" id="copyBtn" onclick="copyCmd()">Copiar comando</button></div>
          <div class="radar">
            <span class="pulse"></span>
            <span>${connectedNew ? 'Nuevo servidor detectado y conectado en vivo!' : 'Escuchando conexión en vivo... En cuanto corras el comando aparecerá aquí.'}</span>
          </div>
          <div class="row" style="margin-top:16px;"><button class="btn-ghost" onclick="wizStep=2;renderWizard()"><- Atrás</button><button class="btn-primary" onclick="closeWizard()">Listo</button></div>
        `;
      }
      document.getElementById('wizardContent').innerHTML = `
        <div class="row"><strong style="font-size:16px;">Conectar nuevo servidor</strong><button class="btn-ghost" onclick="closeWizard()">Cerrar</button></div>
        <div class="steps"><div class="sbar ${wizStep>=1?'on':''}"></div><div class="sbar ${wizStep>=2?'on':''}"></div><div class="sbar ${wizStep>=3?'on':''}"></div></div>
        ${body}
      `;
    }

    const TOUR_STEPS = [
      { el: 'filters', title: '1. Filtros por Cliente / Producto', text: 'Separa tus VPS por cliente o servicio usando BLACKBOX_GROUP y filtra toda la vista en 1 clic.' },
      { el: 'topoBox', title: '2. Mapa Topológico Interactivo', text: 'Visualiza toda tu infraestructura conectada al Hub. Haz clic en cualquier nodo para abrir su detalle, picos horarios y recomendación de escalado.' },
      { el: 'btnAddServer', title: '3. Conectar Servidores en 3 Pasos', text: 'Usa el asistente interactivo para generar el comando seguro de conexión sin exponer llaves SSH.' }
    ];
    function startTour() { tourIdx = 0; renderTour(); }
    function endTour() {
      TOUR_STEPS.forEach(s => document.getElementById(s.el)?.classList.remove('tour-highlight'));
      tourIdx = -1;
      document.getElementById('tourBar').classList.remove('open');
    }
    function renderTour() {
      TOUR_STEPS.forEach(s => document.getElementById(s.el)?.classList.remove('tour-highlight'));
      if (tourIdx < 0 || tourIdx >= TOUR_STEPS.length) { endTour(); return; }
      const step = TOUR_STEPS[tourIdx];
      document.getElementById(step.el)?.classList.add('tour-highlight');
      const bar = document.getElementById('tourBar');
      bar.innerHTML = `
        <div style="font-weight:700;font-size:13.5px;margin-bottom:6px;color:#34d399;">${esc(step.title)}</div>
        <div class="sub" style="margin-bottom:14px;">${esc(step.text)}</div>
        <div class="row">
          <button class="btn-ghost" onclick="endTour()">Saltar</button>
          <button class="btn-primary" onclick="tourIdx++;renderTour()">${tourIdx === TOUR_STEPS.length - 1 ? 'Finalizar' : 'Siguiente ->'}</button>
        </div>
      `;
      bar.classList.add('open');
    }

    function renderTopology(machines) {
      const container = document.getElementById('topology');
      if (!machines.length) { container.innerHTML = '<div class="sub">Sin nodos conectados todavía. Pulsa "+ Agregar servidor" para conectar tu primer VPS.</div>'; return; }
      const byGroup = {};
      machines.forEach(m => { const g = m.group || 'General'; (byGroup[g] = byGroup[g] || []).push(m); });
      const groupNames = Object.keys(byGroup).sort();
      const rowH = 54;
      const height = Math.max(120, machines.length * rowH + 24);
      let svg = `<svg width="100%" height="${height}" viewBox="0 0 820 ${height}" xmlns="http://www.w3.org/2000/svg">`;
      const hubY = height / 2;
      svg += `<rect x="14" y="${hubY - 20}" width="128" height="40" rx="8" fill="#111827" stroke="#10b981" stroke-width="1.5"/>`;
      svg += `<text x="78" y="${hubY + 4}" text-anchor="middle" fill="#f8fafc" font-size="12" font-weight="700">BlackBox Hub</text>`;
      let currentRow = 0;
      groupNames.forEach(gName => {
        const list = byGroup[gName];
        const firstY = currentRow * rowH + 34;
        const lastY = (currentRow + list.length - 1) * rowH + 34;
        const gY = (firstY + lastY) / 2;
        svg += `<path d="M142 ${hubY} C200 ${hubY}, 200 ${gY}, 256 ${gY}" stroke="#27303f" stroke-width="1.5" fill="none"/>`;
        svg += `<rect x="256" y="${gY - 16}" width="150" height="32" rx="7" fill="#141821" stroke="#334155"/>`;
        svg += `<text x="331" y="${gY + 4}" text-anchor="middle" fill="#e2e8f0" font-size="11.5" font-weight="600">${esc(gName)}</text>`;
        list.forEach(m => {
          const mY = currentRow * rowH + 34;
          const col = statusColor(m.status);
          const diskStr = typeof m.diskUsedPct === 'number' ? ` · DSK ${Math.round(m.diskUsedPct)}%` : '';
          svg += `<path d="M406 ${gY} C455 ${gY}, 455 ${mY}, 500 ${mY}" stroke="${col}" stroke-opacity="0.55" stroke-width="1.5" fill="none"/>`;
          svg += `<g style="cursor:pointer" data-mid="${esc(m.machineId)}" onclick="openMachine(this.dataset.mid)">`;
          svg += `<rect x="500" y="${mY - 19}" width="306" height="38" rx="8" fill="#0d1017" stroke="${col}" stroke-width="1.3"/>`;
          svg += `<circle cx="516" cy="${mY}" r="4.5" fill="${col}"/>`;
          svg += `<text x="528" y="${mY - 2}" fill="#f8fafc" font-size="11.5" font-weight="700">${esc(m.hostname)}</text>`;
          svg += `<text x="528" y="${mY + 11}" fill="#94a3b8" font-size="10" font-family="ui-monospace,monospace">${esc((m.machineType || 'vps').toUpperCase())} · CPU ${fmt(m.cpuPct,'%')} · RAM ${fmt(m.ramPct,'%')}${diskStr}</text>`;
          svg += `</g>`;
          currentRow++;
        });
      });
      svg += `</svg>`;
      container.innerHTML = svg;
    }

    function renderDrawer() {
      if (!selectedMachineId || !lastData) return;
      const m = (lastData.machines || []).find(x => x.machineId === selectedMachineId);
      if (!m) return;
      const isVps = m.machineType === 'vps';
      const isDesktop = m.machineType === 'desktop';
      const typeLabel = isVps ? 'Servidor VPS / Cloud (sin batería)' : isDesktop ? 'PC Escritorio / Workstation (sin batería)' : 'Laptop (portátil con batería)';
      const hours = m.hourlyAvgCpu || new Array(24).fill(0);
      const maxH = Math.max(20, ...hours);
      const peakH = m.peakHourUtc;
      const anoms = (lastData.anomalies || []).filter(a => a.machineId === m.machineId);

      document.getElementById('drawerContent').innerHTML = `
        <div class="row" style="margin-bottom:14px;">
          <div>
            <div style="font-size:17px;font-weight:700;">${esc(m.hostname)} <span class="mtype">${esc(m.machineType)}</span></div>
            <div class="sub">${esc(m.group)} · ${esc(typeLabel)}</div>
          </div>
          <button class="btn-ghost" onclick="closeDrawer()">Cerrar</button>
        </div>
        <div class="advice ${esc(m.scaling?.action || 'optimal')}" style="margin-bottom:16px;">
          <strong>Recomendación de capacidad: ${esc(m.scaling?.title || 'Evaluando')}</strong><br/>
          <span>${esc(m.scaling?.reason || '')}</span>
        </div>
        <div class="metrics" style="grid-template-columns:repeat(2,1fr);margin-bottom:16px;">
          <div class="m"><div class="ml">${isVps ? 'vCPU' : 'CPU'}</div><div class="mv">${fmt(m.cpuPct, '%')}</div></div>
          <div class="m"><div class="ml">RAM</div><div class="mv">${fmt(m.ramPct, '%')} (${Math.round(m.ramUsedMb || 0)} MB)</div></div>
          <div class="m"><div class="ml">Disco raíz usado</div><div class="mv">${fmt(m.diskUsedPct, '%')}</div></div>
          <div class="m"><div class="ml">Load Average (1m)</div><div class="mv">${(m.load1 || 0).toFixed(2)}</div></div>
          <div class="m"><div class="ml">Disco R / W</div><div class="mv">${(m.diskReadMbS || 0).toFixed(1)} / ${(m.diskWriteMbS || 0).toFixed(1)} MB/s</div></div>
          <div class="m"><div class="ml">Proceso principal</div><div class="mv" style="font-size:12.5px;">${esc(m.topProcess || 'idle')}</div></div>
        </div>
        <div class="sec-title">Picos horarios recurrentes (UTC 00h - 23h) ${peakH != null ? `· Pico: ${String(peakH).padStart(2,'0')}:00 UTC` : ''}</div>
        <div class="hours">
          ${hours.map((v, h) => `<div class="hbar ${h === peakH ? 'peak' : ''}" style="height:${Math.max(4, Math.round((v / maxH) * 100))}%" title="${String(h).padStart(2,'0')}:00 UTC -> ${v}% CPU"></div>`).join('')}
        </div>
        <div class="meta" style="margin-top:4px;margin-bottom:18px;"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>23:00</span></div>
        ${(m.storageHotspots && m.storageHotspots.length) ? `
          <div class="sec-title">Dónde está el espacio ocupado (solo lectura, cada 15 min)</div>
          <div style="margin-bottom:18px;">
            ${m.storageHotspots.map(h => {
              const sizeStr = h.usedMb >= 1024 ? (h.usedMb / 1024).toFixed(1) + ' GB' : h.usedMb + ' MB';
              const maxMb = Math.max(100, m.storageHotspots[0].usedMb || 100);
              const pct = Math.min(100, Math.round((h.usedMb / maxMb) * 100));
              return `<div style="margin-bottom:8px;"><div class="row" style="font-size:12px;margin-bottom:3px;"><span style="font-family:ui-monospace,monospace;">${esc(h.path)}</span><strong>${sizeStr}</strong></div><div style="height:5px;background:#1e222b;border-radius:99px;overflow:hidden;"><div style="width:${pct}%;height:100%;background:#10b981;"></div></div></div>`;
            }).join('')}
          </div>
        ` : ''}
        <div class="sec-title">Anomalías de esta máquina (${anoms.length})</div>
        ${anoms.length ? anoms.slice(0, 10).map(a => `<div class="aitem"><span class="badge ${esc(a.severity)}">${esc(a.severity)}</span> <strong>${esc(a.kind)}</strong>: ${esc(a.message)}</div>`).join('') : '<div class="sub">Sin anomalías registradas para este nodo.</div>'}
      `;
    }

    function render() {
      if (!lastData) return;
      const allMachines = lastData.machines || [];
      const groups = ['Todos', ...Array.from(new Set(allMachines.map(m => m.group || 'General'))).sort()];
      if (!groups.includes(activeGroup)) activeGroup = 'Todos';
      document.getElementById('filters').innerHTML = groups.map(g =>
        `<button class="fbtn ${g === activeGroup ? 'active' : ''}" data-grp="${esc(g)}" onclick="setGroup(this.dataset.grp)">${esc(g)}</button>`
      ).join('');
      const machines = activeGroup === 'Todos' ? allMachines : allMachines.filter(m => (m.group || 'General') === activeGroup);
      const online = machines.filter(m => m.status !== 'offline').length;
      document.getElementById('summary').textContent = `${online}/${machines.length} máquinas en línea`;

      renderTopology(machines);

      document.getElementById('grid').innerHTML = machines.map(m => {
        const thirdLabel = typeof m.diskUsedPct === 'number' ? 'DISCO' : (m.machineType === 'vps' ? 'LOAD 1M' : 'TEMP');
        const thirdVal = typeof m.diskUsedPct === 'number' ? fmt(m.diskUsedPct, '%') : (m.machineType === 'vps' ? (m.load1 || 0).toFixed(2) : fmt(m.cpuTempC, '°C'));
        return `
          <div class="card" data-mid="${esc(m.machineId)}" onclick="openMachine(this.dataset.mid)">
            <div class="row">
              <div><span class="host">${esc(m.hostname)}</span><span class="gtag">${esc(m.group || 'General')}</span><span class="mtype">${esc(m.machineType || 'vps')}</span></div>
              <span class="badge ${esc(m.status)}">${esc(m.status)}</span>
            </div>
            <div class="metrics">
              <div class="m"><div class="ml">${m.machineType === 'vps' ? 'vCPU' : 'CPU'}</div><div class="mv">${fmt(m.cpuPct, '%')}</div></div>
              <div class="m"><div class="ml">RAM</div><div class="mv">${fmt(m.ramPct, '%')}</div></div>
              <div class="m"><div class="ml">${thirdLabel}</div><div class="mv">${thirdVal}</div></div>
            </div>
            <div class="advice ${esc(m.scaling?.action || 'optimal')}">${esc(m.scaling?.title || 'Capacidad saludable')}</div>
            <div class="meta">
              <span>${esc(m.os)} · ${esc(m.topProcess || 'idle')}</span>
              <span>hace ${Math.max(0, Math.round((lastData.nowMs - m.lastSeenMs)/1000))}s</span>
            </div>
          </div>
        `;
      }).join('') || '<div class="sub">Esperando heartbeats en POST /ingest...</div>';

      const allAnoms = lastData.anomalies || [];
      const anoms = activeGroup === 'Todos' ? allAnoms : allAnoms.filter(a => (a.group || 'General') === activeGroup);
      document.getElementById('anomalies').innerHTML = anoms.length ? anoms.slice(0, 15).map(a => `
        <div class="aitem">
          <span class="badge ${esc(a.severity)}">${esc(a.severity)}</span>
          <span class="gtag">${esc(a.group || 'General')}</span>
          <strong>${esc(a.hostname)}</strong> · ${esc(a.kind)}: ${esc(a.message)}
        </div>
      `).join('') : '<div class="sub">Sin anomalías registradas.</div>';

      if (selectedMachineId) renderDrawer();
      if (document.getElementById('wizardBg').classList.contains('open') && wizStep === 3) renderWizard();
    }

    async function refresh() {
      try {
        const res = await fetch('/api/fleet');
        lastData = await res.json();
        render();
      } catch (_) {}
    }
    refresh();
    setInterval(refresh, 2000);
  </script>
</body>
</html>"##;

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
}
