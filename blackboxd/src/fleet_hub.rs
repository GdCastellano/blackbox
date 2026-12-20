//! Self-hosted BlackBox Fleet Hub (`blackboxd --hub`).
//!
//! Receives heartbeats and anomaly alerts from multiple `blackboxd` or
//! BlackBox desktop instances via `POST /ingest` and serves a live
//! multi-machine dashboard at `GET /` (plus `GET /api/fleet` JSON).

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::domain::now_ms;

const MAX_RECENT_ANOMALIES: usize = 50;
const OFFLINE_AFTER_MS: i64 = 30_000;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IngestPayload {
    pub machine_id: String,
    pub hostname: String,
    pub group: Option<String>,
    pub os: Option<String>,
    pub cpu_pct: Option<f64>,
    pub ram_pct: Option<f64>,
    pub ram_used_mb: Option<f64>,
    pub ram_total_mb: Option<f64>,
    pub load1: Option<f64>,
    pub disk_read_mb_s: Option<f64>,
    pub disk_write_mb_s: Option<f64>,
    pub cpu_temp_c: Option<f64>,
    pub top_process: Option<String>,
    pub anomaly: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineState {
    pub machine_id: String,
    pub hostname: String,
    pub group: String,
    pub os: String,
    pub cpu_pct: f64,
    pub ram_pct: f64,
    pub ram_used_mb: f64,
    pub ram_total_mb: f64,
    pub load1: f64,
    pub disk_read_mb_s: f64,
    pub disk_write_mb_s: f64,
    pub cpu_temp_c: Option<f64>,
    pub top_process: Option<String>,
    pub last_seen_ms: i64,
    pub status: String,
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
    pub anomalies: VecDeque<FleetAnomaly>,
}

impl FleetStore {
    pub fn ingest(&mut self, payload: IngestPayload, now: i64) {
        let cpu = payload.cpu_pct.unwrap_or(0.0);
        let ram = payload.ram_pct.unwrap_or(0.0);
        let temp = payload.cpu_temp_c;
        let has_crit_anomaly = payload
            .anomaly
            .as_ref()
            .and_then(|a| a.get("severity"))
            .and_then(Value::as_str)
            == Some("critical");

        let status = if has_crit_anomaly || cpu >= 95.0 || ram >= 95.0 || temp.is_some_and(|t| t >= 95.0) {
            "critical"
        } else if payload.anomaly.is_some() || cpu >= 85.0 || ram >= 85.0 || temp.is_some_and(|t| t >= 85.0) {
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

        self.machines.insert(
            payload.machine_id.clone(),
            MachineState {
                machine_id: payload.machine_id.clone(),
                hostname: payload.hostname.clone(),
                group: group.clone(),
                os: payload.os.unwrap_or_else(|| "unknown".to_string()),
                cpu_pct: cpu,
                ram_pct: ram,
                ram_used_mb: payload.ram_used_mb.unwrap_or(0.0),
                ram_total_mb: payload.ram_total_mb.unwrap_or(0.0),
                load1: payload.load1.unwrap_or(0.0),
                disk_read_mb_s: payload.disk_read_mb_s.unwrap_or(0.0),
                disk_write_mb_s: payload.disk_write_mb_s.unwrap_or(0.0),
                cpu_temp_c: temp,
                top_process: payload.top_process,
                last_seen_ms: now,
                status: status.to_string(),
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
        machines.sort_by(|a, b| a.hostname.cmp(&b.hostname));
        let anomalies: Vec<&FleetAnomaly> = self.anomalies.iter().collect();
        json!({
            "nowMs": now,
            "machines": machines,
            "anomalies": anomalies,
        })
    }
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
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
            let token_ok = head.lines().any(|line| {
                if let Some((k, v)) = line.split_once(':') {
                    k.trim().eq_ignore_ascii_case("x-blackbox-token") && v.trim() == expected
                } else {
                    false
                }
            });
            if !token_ok {
                write_http_response(&mut stream, "401 Unauthorized", "text/plain", b"Unauthorized");
                return;
            }
        }
        let Ok(payload) = serde_json::from_str::<IngestPayload>(body.trim()) else {
            write_http_response(&mut stream, "400 Bad Request", "text/plain", b"Invalid JSON");
            return;
        };
        if let Ok(mut s) = store.lock() {
            s.ingest(payload, now_ms());
        }
        write_http_response(&mut stream, "202 Accepted", "application/json", b"{\"ok\":true}");
        return;
    }

    write_http_response(&mut stream, "404 Not Found", "text/plain", b"Not Found");
}

pub fn run_hub_server(port: u16, token: Option<String>) -> std::io::Result<()> {
    let addr = format!("0.0.0.0:{port}");
    let listener = TcpListener::bind(&addr)?;
    eprintln!("blackboxd hub listening on http://{addr}");
    let store = Arc::new(Mutex::new(FleetStore::default()));
    for stream in listener.incoming().flatten() {
        let store = Arc::clone(&store);
        let token = token.clone();
        thread::spawn(move || handle_hub_client(stream, &store, &token));
    }
    Ok(())
}

const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="es">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>BlackBox Fleet Hub</title>
<style>
  :root { color-scheme: dark; }
  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #0a0e14; color: #e5e7eb; padding: 24px; }
  .top { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
  h1 { margin: 0; font-size: 20px; letter-spacing: -0.02em; }
  .sub { color: #9ca3af; font-size: 13px; }
  .filters { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 18px; }
  .fbtn { background: #111827; color: #9ca3af; border: 1px solid #1f2937; border-radius: 999px; padding: 5px 12px; font-size: 12px; cursor: pointer; }
  .fbtn.active { background: rgba(16,185,129,.15); color: #34d399; border-color: rgba(16,185,129,.4); font-weight: 600; }
  .gtag { font-size: 10px; padding: 2px 7px; border-radius: 4px; background: #1f2937; color: #cbd5e1; margin-left: 6px; font-weight: 500; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 14px; margin-bottom: 28px; }
  .card { background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 16px; }
  .row { display: flex; justify-content: space-between; align-items: center; }
  .host { font-weight: 700; font-size: 15px; }
  .badge { font-size: 11px; padding: 2px 8px; border-radius: 999px; font-weight: 600; text-transform: uppercase; }
  .healthy { background: rgba(16,185,129,.15); color: #34d399; }
  .warning { background: rgba(245,158,11,.15); color: #fbbf24; }
  .critical { background: rgba(239,68,68,.15); color: #f87171; }
  .offline { background: rgba(107,114,128,.2); color: #9ca3af; }
  .metrics { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-top: 14px; font-family: ui-monospace, monospace; }
  .m { background: #0b111b; padding: 8px; border-radius: 8px; }
  .ml { font-size: 10px; color: #9ca3af; }
  .mv { font-size: 15px; font-weight: 700; margin-top: 2px; }
  .meta { margin-top: 10px; font-size: 11px; color: #9ca3af; display: flex; justify-content: space-between; }
  .feed { background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 16px; }
  .aitem { padding: 8px 0; border-bottom: 1px solid #1f2937; font-size: 13px; }
  .aitem:last-child { border-bottom: none; }
</style>
</head>
<body>
  <div class="top">
    <div>
      <h1>BlackBox Fleet Hub</h1>
      <div class="sub">Self-hosted · Monitoreo centralizado en tiempo real</div>
    </div>
    <div class="sub" id="summary">Conectando...</div>
  </div>
  <div class="filters" id="filters"></div>
  <div class="grid" id="grid"></div>
  <div class="feed">
    <div style="font-weight:600;margin-bottom:8px;">Anomalías recientes</div>
    <div id="anomalies" class="sub">Sin anomalías registradas.</div>
  </div>
  <script>
    let activeGroup = 'Todos';
    const fmt = (v, s) => (typeof v === 'number' && isFinite(v)) ? Math.round(v) + s : '--';
    function setGroup(g) { activeGroup = g; refresh(); }
    async function refresh() {
      try {
        const res = await fetch('/api/fleet');
        const data = await res.json();
        const allMachines = data.machines || [];
        const groups = ['Todos', ...Array.from(new Set(allMachines.map(m => m.group || 'General'))).sort()];
        if (!groups.includes(activeGroup)) activeGroup = 'Todos';
        document.getElementById('filters').innerHTML = groups.map(g =>
          `<button class="fbtn ${g === activeGroup ? 'active' : ''}" onclick="setGroup('${g.replace(/'/g, "\\'")}')">${g}</button>`
        ).join('');
        const machines = activeGroup === 'Todos' ? allMachines : allMachines.filter(m => (m.group || 'General') === activeGroup);
        const online = machines.filter(m => m.status !== 'offline').length;
        document.getElementById('summary').textContent = `${online}/${machines.length} máquinas en línea`;
        const grid = document.getElementById('grid');
        grid.innerHTML = machines.map(m => `
          <div class="card">
            <div class="row">
              <div><span class="host">${m.hostname}</span><span class="gtag">${m.group || 'General'}</span></div>
              <span class="badge ${m.status}">${m.status}</span>
            </div>
            <div class="metrics">
              <div class="m"><div class="ml">CPU</div><div class="mv">${fmt(m.cpuPct, '%')}</div></div>
              <div class="m"><div class="ml">RAM</div><div class="mv">${fmt(m.ramPct, '%')}</div></div>
              <div class="m"><div class="ml">TEMP</div><div class="mv">${fmt(m.cpuTempC, '°C')}</div></div>
            </div>
            <div class="meta">
              <span>${m.os} · ${m.topProcess || 'idle'}</span>
              <span>hace ${Math.max(0, Math.round((data.nowMs - m.lastSeenMs)/1000))}s</span>
            </div>
          </div>
        `).join('') || '<div class="sub">Esperando heartbeats en POST /ingest...</div>';
        const allAnoms = data.anomalies || [];
        const anoms = activeGroup === 'Todos' ? allAnoms : allAnoms.filter(a => (a.group || 'General') === activeGroup);
        const aEl = document.getElementById('anomalies');
        aEl.innerHTML = anoms.length ? anoms.slice(0, 15).map(a => `
          <div class="aitem">
            <span class="badge ${a.severity}">${a.severity}</span>
            <span class="gtag">${a.group || 'General'}</span>
            <strong>${a.hostname}</strong> · ${a.kind}: ${a.message}
          </div>
        `).join('') : '<div class="sub">Sin anomalías registradas.</div>';
      } catch (_) {}
    }
    refresh();
    setInterval(refresh, 2000);
  </script>
</body>
</html>"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fleet_store_tracks_machines_status_and_offline_timeout() {
        let mut store = FleetStore::default();
        store.ingest(
            IngestPayload {
                machine_id: "vps-1".into(),
                hostname: "vps-1".into(),
                group: Some("Pagos".into()),
                os: Some("linux".into()),
                cpu_pct: Some(22.0),
                ram_pct: Some(45.0),
                ram_used_mb: Some(900.0),
                ram_total_mb: Some(2000.0),
                load1: Some(0.4),
                disk_read_mb_s: Some(0.1),
                disk_write_mb_s: Some(0.2),
                cpu_temp_c: Some(55.0),
                top_process: Some("nginx".into()),
                anomaly: None,
            },
            10_000,
        );
        let snap = store.snapshot(15_000);
        assert_eq!(snap["machines"][0]["status"], "healthy");
        assert_eq!(snap["machines"][0]["group"], "Pagos");

        let stale = store.snapshot(50_000);
        assert_eq!(stale["machines"][0]["status"], "offline");
    }

    #[test]
    fn fleet_store_records_anomalies_and_escalates_status() {
        let mut store = FleetStore::default();
        store.ingest(
            IngestPayload {
                machine_id: "pc-casa".into(),
                hostname: "pc-casa".into(),
                group: None,
                os: Some("windows".into()),
                cpu_pct: Some(97.0),
                ram_pct: Some(60.0),
                ram_used_mb: None,
                ram_total_mb: None,
                load1: None,
                disk_read_mb_s: None,
                disk_write_mb_s: None,
                cpu_temp_c: None,
                top_process: Some("ffmpeg".into()),
                anomaly: Some(json!({
                    "kind": "cpu",
                    "severity": "critical",
                    "message": "CPU 97%"
                })),
            },
            1_000,
        );
        let snap = store.snapshot(2_000);
        assert_eq!(snap["machines"][0]["status"], "critical");
        assert_eq!(snap["anomalies"].as_array().unwrap().len(), 1);
    }
}
