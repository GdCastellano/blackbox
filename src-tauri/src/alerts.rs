//! Hermes alert notifications (Phase 5).
//!
//! New anomaly episodes and post-mortem incidents are written to a durable
//! `alert_outbox` table. A background thread posts pending rows to Hermes'
//! local webhook adapter (`http://127.0.0.1:8644/webhooks/blackbox`) with an
//! HMAC-SHA256 signature bound to a timestamp and a stable request id, then
//! records the result (sent, retry with backoff, or failed after 5 attempts).
//! Validation, dedupe/cooldown and the hourly cap live here so they are
//! testable without the gateway.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::Duration;

use rusqlite::Connection;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::AppResult;
use crate::models::*;
use crate::state::SettingsStore;
use crate::storage::repository;
use crate::storage::Db;

pub const MAX_ATTEMPTS: i64 = 5;
const COOLDOWN_LOG_PREFIX: &str = "alerta Hermes";
const MAX_ERROR_CHARS: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackTarget {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Parses an `http://127.0.0.1[:port]/path` (or `localhost`) URL and rejects
/// everything else; the notifier must never send telemetry off the machine.
pub fn parse_loopback_http_url(raw: &str) -> Option<LoopbackTarget> {
    let raw = raw.trim();
    if raw.is_empty()
        || raw.len() > 512
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let rest = raw.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host_raw, port_raw) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let host = match host_raw.to_ascii_lowercase().as_str() {
        "127.0.0.1" | "localhost" => "127.0.0.1".to_string(),
        _ => return None,
    };
    let port = match port_raw {
        Some(port) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => {
            let parsed = port.parse::<u16>().ok().filter(|p| *p > 0)?;
            parsed
        }
        Some(_) => return None,
        None => 80,
    };
    if !path.starts_with('/') || path.contains('?') || path.contains('#') {
        return None;
    }
    Some(LoopbackTarget {
        host,
        port,
        path: path.to_string(),
    })
}

pub fn is_valid_loopback_url(raw: &str) -> bool {
    parse_loopback_http_url(raw).is_some()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_slice());
    out
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// HMAC-SHA256 as lowercase hex over arbitrary key bytes.
fn hmac_sha256_bytes(key: &[u8], message: &[u8]) -> String {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    let mut outer = Vec::with_capacity(64 + 32);
    for byte in block {
        inner.push(byte ^ 0x36);
        outer.push(byte ^ 0x5c);
    }
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);
    outer.extend_from_slice(&inner_hash);
    to_hex(&sha256(&outer))
}

/// HMAC-SHA256 as lowercase hex. Used for `X-Webhook-Signature-V2`
/// (`HMAC(secret, "<timestamp>.<body>")`).
pub fn hmac_sha256_hex(secret: &str, message: &[u8]) -> String {
    hmac_sha256_bytes(secret.as_bytes(), message)
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn local_datetime(ms: i64) -> String {
    chrono::DateTime::from_timestamp_millis(ms)
        .map(|dt| {
            dt.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S")
                .to_string()
        })
        .unwrap_or_default()
}

fn truncate_message(message: &str, max_chars: usize) -> String {
    let mut out: String = message.chars().take(max_chars).collect();
    if message.chars().count() > max_chars {
        out.push('…');
    }
    out
}

// ---------------------------------------------------------------------------
// Payloads
// ---------------------------------------------------------------------------

pub fn build_anomaly_payload(anomaly: &Anomaly, now: i64) -> Value {
    json!({
        "event_type": "blackbox.anomaly",
        "created_at": now,
        "created_local": local_datetime(now),
        "anomaly": {
            "id": anomaly.id,
            "kind": anomaly.kind,
            "severity": anomaly.severity,
            "started_at": anomaly.started_at,
            "started_local": local_datetime(anomaly.started_at),
            "peak_at": anomaly.peak_at,
            "value": round2(anomaly.value),
            "threshold": round2(anomaly.threshold),
            "unit": anomaly.unit,
            "score": round2(anomaly.score),
            "message": anomaly.message,
            "top_process": anomaly.top_process_name.as_ref().map(|name| {
                json!({ "pid": anomaly.top_process_pid, "name": name })
            }),
        }
    })
}

pub fn build_incident_payload(incident: &Incident, now: i64) -> Value {
    let summary = &incident.summary;
    let top = summary
        .get("topProcessesAtHeartbeat")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
        .cloned()
        .unwrap_or(Value::Null);
    json!({
        "event_type": "blackbox.incident",
        "created_at": now,
        "created_local": local_datetime(now),
        "incident": {
            "id": incident.id,
            "session_id": incident.session_id,
            "kind": incident.kind,
            "headline": incident.headline,
            "detected_at": incident.detected_at,
            "detected_local": local_datetime(incident.detected_at),
            "last_heartbeat_at": incident.last_heartbeat_at,
            "last_heartbeat_local": local_datetime(incident.last_heartbeat_at),
            "frozen_samples": summary.get("sampleCount").cloned().unwrap_or(Value::Null),
            "window_seconds": summary.get("windowSeconds").cloned().unwrap_or(Value::Null),
            "downtime_ms": summary.get("downtimeMs").cloned().unwrap_or(Value::Null),
            "peaks": summary.get("peaks").cloned().unwrap_or(Value::Null),
            "power_source": summary.get("powerSource").cloned().unwrap_or(Value::Null),
            "top_process_at_heartbeat": top,
        }
    })
}

pub fn build_test_payload(now: i64) -> Value {
    json!({
        "event_type": "blackbox.test",
        "created_at": now,
        "created_local": local_datetime(now),
        "message": "Prueba de conexión de alertas BlackBox -> Hermes",
    })
}

/// Sends an on-demand signed `blackbox.anomaly` webhook to Hermes for any
/// anomaly (including `fan_load` / `cpu_throttle`), bypassing cooldown so the
/// user can ask Hermes to analyze it and write the diagnosis back into the app.
pub fn send_anomaly_analysis_request(settings: &Settings, anomaly: &Anomaly) -> AlertTestResult {
    let Some(target) = parse_loopback_http_url(&settings.hermes_alerts_url) else {
        return AlertTestResult {
            ok: false,
            status_code: None,
            error: Some("URL de Hermes inválida (solo loopback http://127.0.0.1 o localhost)".into()),
        };
    };
    let secret = settings.hermes_alerts_secret.trim();
    if secret.len() < 16 {
        return AlertTestResult {
            ok: false,
            status_code: None,
            error: Some("Configurá el secreto HMAC de Hermes en Ajustes > MCP y Hermes".into()),
        };
    }
    let now = now_ms();
    let mut payload = build_anomaly_payload(anomaly, now);
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("requested_by".into(), json!("ui"));
    }
    let body = match serde_json::to_string(&payload) {
        Ok(text) => text,
        Err(err) => {
            return AlertTestResult {
                ok: false,
                status_code: None,
                error: Some(format!("no se pudo serializar la anomalía: {err}")),
            }
        }
    };
    let request_id = format!("blackbox-analyze-{}-{now}", anomaly.id);
    let timestamp = now / 1000;
    match post_alert_raw(&target, secret, &body, &request_id, timestamp) {
        Ok((status, resp_body)) => match interpret_response(status, &resp_body) {
            Ok(()) => AlertTestResult {
                ok: true,
                status_code: Some(status),
                error: None,
            },
            Err(err) => AlertTestResult {
                ok: false,
                status_code: Some(status),
                error: Some(err),
            },
        },
        Err(err) => AlertTestResult {
            ok: false,
            status_code: None,
            error: Some(err),
        },
    }
}

// ---------------------------------------------------------------------------
// Enqueue policy
// ---------------------------------------------------------------------------

fn severity_rank(value: &str) -> u8 {
    match value {
        "critical" => 2,
        "warning" => 1,
        _ => 0,
    }
}

/// Enqueues alerts for qualifying anomaly changes. Called from the collector
/// writer after each persisted tick; only `Created` (or the first `Updated`
/// that crosses the configured severity) can produce one alert per anomaly id.
pub fn enqueue_anomaly_alerts(
    conn: &Connection,
    settings: &Settings,
    changes: &[AnomalyChange],
    now: i64,
) -> AppResult<usize> {
    if !settings.hermes_alerts_enabled {
        return Ok(0);
    }
    let min_rank = severity_rank(&settings.hermes_alerts_min_severity);
    let cooldown_ms = settings.hermes_alerts_cooldown_seconds as i64 * 1000;
    let hour_ago = now - 3_600_000;
    let mut enqueued = 0usize;

    for change in changes {
        if !matches!(change.action, AnomalyAction::Created | AnomalyAction::Updated) {
            continue;
        }
        let anomaly = &change.anomaly;
        // Fan-load and CPU-throttle episodes are informational (sustained CPU
        // or capped clock as a fan/performance proxy): recorded in the feed
        // but never wake Hermes over webhook.
        if anomaly.kind == "fan_load" || anomaly.kind == "cpu_throttle" {
            continue;
        }
        if severity_rank(&anomaly.severity) < min_rank {
            continue;
        }
        if repository::alert_exists_for_ref(conn, "anomaly", anomaly.id)? {
            continue;
        }
        let process = anomaly
            .top_process_name
            .as_deref()
            .unwrap_or("-")
            .to_ascii_lowercase();
        let dedupe_key = format!("anomaly:{}:{}", anomaly.kind, process);
        // Phase 6: a corroborated benign rule silences repeated false alarms but
        // never critical anomalies, and a worsening beyond twice the learned
        // envelope alerts again (skipping cooldown; hourly cap still applies).
        let mut escalated = false;
        let decision = match crate::learning::evaluate_existing_suppression(conn, anomaly, now)? {
            Some(decision) => decision,
            None => crate::learning::evaluate_learned_rule(conn, anomaly, now)?,
        };
        match decision {
            crate::learning::LearnedDecision::Suppress { rule_id, reason } => {
                let first = crate::learning::record_suppression(conn, anomaly, rule_id, &reason, now)?;
                if first {
                    log::info!(
                        "{COOLDOWN_LOG_PREFIX} suprimida por regla aprendida #{rule_id}: anomalía #{} ({dedupe_key}) — {reason}",
                        anomaly.id
                    );
                } else {
                    log::debug!(
                        "{COOLDOWN_LOG_PREFIX} sigue suprimida por regla #{rule_id}: anomalía #{}",
                        anomaly.id
                    );
                }
                continue;
            }
            crate::learning::LearnedDecision::Escalated { rule_id } => {
                escalated = true;
                log::info!(
                    "{COOLDOWN_LOG_PREFIX} empeoró respecto de la regla aprendida #{rule_id}: anomalía #{} ({dedupe_key})",
                    anomaly.id
                );
            }
            crate::learning::LearnedDecision::None => {}
        }
        if !escalated && repository::alert_created_since(conn, &dedupe_key, now - cooldown_ms)? {
            log::info!(
                "{COOLDOWN_LOG_PREFIX} omitida por cooldown: anomalía #{} ({dedupe_key})",
                anomaly.id
            );
            continue;
        }
        if repository::count_alerts_since(conn, hour_ago)?
            >= settings.hermes_alerts_max_per_hour as i64
        {
            log::info!(
                "{COOLDOWN_LOG_PREFIX} omitida por tope horario: anomalía #{}",
                anomaly.id
            );
            continue;
        }
        let payload = build_anomaly_payload(anomaly, now).to_string();
        repository::insert_alert_outbox(
            conn,
            now,
            "anomaly",
            anomaly.id,
            &dedupe_key,
            &payload,
            now,
        )?;
        enqueued += 1;
        log::info!(
            "alerta Hermes encolada: anomalía #{} ({}) severidad {}",
            anomaly.id,
            anomaly.kind,
            anomaly.severity
        );
    }
    Ok(enqueued)
}

/// Enqueues one alert for a freshly detected post-mortem incident.
pub fn enqueue_incident_alert(
    conn: &Connection,
    settings: &Settings,
    incident: &Incident,
    now: i64,
) -> AppResult<bool> {
    if !settings.hermes_alerts_enabled {
        return Ok(false);
    }
    if repository::alert_exists_for_ref(conn, "incident", incident.id)? {
        return Ok(false);
    }
    if repository::count_alerts_since(conn, now - 3_600_000)?
        >= settings.hermes_alerts_max_per_hour as i64
    {
        log::info!(
            "{COOLDOWN_LOG_PREFIX} omitida por tope horario: incidente #{}",
            incident.id
        );
        return Ok(false);
    }
    let dedupe_key = format!("incident:{}", incident.id);
    let payload = build_incident_payload(incident, now).to_string();
    repository::insert_alert_outbox(
        conn,
        now,
        "incident",
        incident.id,
        &dedupe_key,
        &payload,
        now,
    )?;
    log::info!(
        "alerta Hermes encolada: incidente #{} ({})",
        incident.id,
        incident.kind
    );
    Ok(true)
}

// ---------------------------------------------------------------------------
// HTTP delivery
// ---------------------------------------------------------------------------

pub fn build_request(
    target: &LoopbackTarget,
    secret: &str,
    body: &str,
    request_id: &str,
    timestamp: i64,
) -> Vec<u8> {
    let signature = hmac_sha256_hex(secret, format!("{timestamp}.{body}").as_bytes());
    let mut request = String::new();
    request.push_str(&format!("POST {} HTTP/1.1\r\n", target.path));
    request.push_str(&format!("Host: {}:{}\r\n", target.host, target.port));
    request.push_str(&format!("User-Agent: blackbox/{}\r\n", env!("CARGO_PKG_VERSION")));
    request.push_str("Content-Type: application/json\r\n");
    request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    request.push_str("Connection: close\r\n");
    request.push_str(&format!("X-Webhook-Timestamp: {timestamp}\r\n"));
    request.push_str(&format!("X-Webhook-Signature-V2: {signature}\r\n"));
    request.push_str(&format!("X-Request-ID: {request_id}\r\n"));
    request.push_str("\r\n");
    let mut bytes = request.into_bytes();
    bytes.extend_from_slice(body.as_bytes());
    bytes
}

fn http_post(target: &LoopbackTarget, request: &[u8]) -> Result<(u16, String), String> {
    let address = (target.host.as_str(), target.port)
        .to_socket_addrs()
        .map_err(|err| format!("no se pudo resolver {}: {err}", target.host))?
        .next()
        .ok_or_else(|| "sin dirección loopback".to_string())?;
    // Bounded transport: connect <= 3 s, write/read <= 5 s (S2).
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(3))
        .map_err(|err| format!("conexión rechazada: {err}"))?;
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    stream
        .write_all(request)
        .map_err(|err| format!("escritura HTTP: {err}"))?;
    let _ = stream.flush();

    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                buffer.extend_from_slice(&chunk[..read]);
                if buffer.len() > 131_072 {
                    break;
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break;
            }
            Err(err) => return Err(format!("lectura HTTP: {err}")),
        }
    }

    let text = String::from_utf8_lossy(&buffer);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status_line = head.lines().next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| {
            format!(
                "respuesta HTTP inválida: {}",
                truncate_message(status_line, 80)
            )
        })?;
    Ok((status, body.trim().to_string()))
}

/// 2xx is success except Hermes' explicit `{"status":"ignored"}` (route
/// filter/event mismatch), which is reported as an error so the UI shows it.
fn interpret_response(status: u16, body: &str) -> Result<(), String> {
    if !(200..300).contains(&status) {
        return Err(format!(
            "HTTP {status}: {}",
            truncate_message(body.trim(), 160)
        ));
    }
    if let Ok(value) = serde_json::from_str::<Value>(body) {
        if value.get("status").and_then(Value::as_str) == Some("ignored") {
            let reason = value
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("sin motivo");
            return Err(format!("Hermes ignoró el evento ({reason})"));
        }
    }
    Ok(())
}

/// Sends one signed alert request and returns `(http_status, response_body)`.
pub fn post_alert_raw(
    target: &LoopbackTarget,
    secret: &str,
    body: &str,
    request_id: &str,
    timestamp: i64,
) -> Result<(u16, String), String> {
    let request = build_request(target, secret, body, request_id, timestamp);
    http_post(target, &request)
}

fn retry_delay_ms(attempt_number: i64) -> i64 {
    let seconds = match attempt_number {
        1 => 5,
        2 => 30,
        3 => 120,
        _ => 600,
    };
    seconds * 1000
}

/// Posts every pending outbox row whose retry time has arrived.
pub fn dispatch_due(db: &Db, settings: &Settings, now: i64) -> AppResult<usize> {
    if !settings.hermes_alerts_enabled {
        return Ok(0);
    }
    let Some(target) = parse_loopback_http_url(&settings.hermes_alerts_url) else {
        return Ok(0);
    };
    let secret = settings.hermes_alerts_secret.trim();
    if secret.len() < 16 {
        return Ok(0);
    }
    let due = {
        let conn = db.lock()?;
        repository::fetch_due_alerts(&conn, now, 10)?
    };
    let mut sent = 0usize;
    for row in due {
        // Stable across retries of this outbox row (Hermes dedupes replays),
        // but unique across database resets: row ids restart at 1.
        let request_id = format!("blackbox-{}-{}-{}", row.kind, row.id, row.created_at);
        let timestamp = now_ms() / 1000;
        let outcome = post_alert_raw(&target, secret, &row.payload_json, &request_id, timestamp)
            .and_then(|(status, body)| {
                interpret_response(status, &body).map(|()| status)
            });
        let conn = db.lock()?;
        match outcome {
            Ok(status) => {
                repository::mark_alert_sent(&conn, row.id, now_ms())?;
                sent += 1;
                log::info!(
                    "alerta Hermes entregada: {} #{} (HTTP {status})",
                    row.kind,
                    row.ref_id
                );
            }
            Err(error) => {
                let error = truncate_message(&error, MAX_ERROR_CHARS);
                let attempts_after = row.attempts + 1;
                if attempts_after >= MAX_ATTEMPTS {
                    repository::mark_alert_failed(&conn, row.id, &error)?;
                    log::warn!(
                        "alerta Hermes falló definitivamente ({attempts_after} intentos): {} #{} — {error}",
                        row.kind,
                        row.ref_id
                    );
                } else {
                    let next_attempt_at = now_ms() + retry_delay_ms(attempts_after);
                    repository::mark_alert_retry(&conn, row.id, next_attempt_at, &error)?;
                    log::warn!(
                        "alerta Hermes falló (intento {attempts_after}/{MAX_ATTEMPTS}), reintento programado: {error}"
                    );
                }
            }
        }
    }
    Ok(sent)
}

/// Background dispatcher with a wake-up channel; the loop also polls every 2 s
/// so a pending row is retried once its backoff expires.
pub struct AlertDispatcher {
    tx: mpsc::Sender<()>,
}

impl AlertDispatcher {
    pub fn spawn(db: Db, settings: SettingsStore) -> Arc<Self> {
        let (tx, rx) = mpsc::channel::<()>();
        let dispatcher = Arc::new(Self { tx });
        let spawned = std::thread::Builder::new()
            .name("blackbox-alerts".into())
            .spawn(move || loop {
                match rx.recv_timeout(Duration::from_secs(2)) {
                    Ok(()) | Err(RecvTimeoutError::Timeout) => {
                        let settings = settings.get();
                        if let Err(err) = dispatch_due(&db, &settings, now_ms()) {
                            log::warn!("despachador de alertas Hermes: {err}");
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            });
        if let Err(err) = spawned {
            log::warn!("no se pudo iniciar el despachador de alertas Hermes: {err}");
        }
        dispatcher
    }

    pub fn notify(&self) {
        let _ = self.tx.send(());
    }
}

pub fn send_test_alert(settings: &Settings) -> AlertTestResult {
    let Some(target) = parse_loopback_http_url(&settings.hermes_alerts_url) else {
        return AlertTestResult {
            ok: false,
            status_code: None,
            error: Some(
                "La URL de alertas debe ser http:// hacia 127.0.0.1 o localhost (loopback)."
                    .to_string(),
            ),
        };
    };
    let secret = settings.hermes_alerts_secret.trim();
    if secret.len() < 16 {
        return AlertTestResult {
            ok: false,
            status_code: None,
            error: Some("El secreto HMAC debe tener al menos 16 caracteres.".to_string()),
        };
    }
    let now = now_ms();
    let timestamp = now / 1000;
    let body = build_test_payload(now).to_string();
    let request_id = format!("blackbox-test-{now}");
    match post_alert_raw(&target, secret, &body, &request_id, timestamp) {
        Ok((status, response_body)) => match interpret_response(status, &response_body) {
            Ok(()) => AlertTestResult {
                ok: true,
                status_code: Some(status),
                error: None,
            },
            Err(error) => AlertTestResult {
                ok: false,
                status_code: Some(status),
                error: Some(truncate_message(&error, MAX_ERROR_CHARS)),
            },
        },
        Err(error) => AlertTestResult {
            ok: false,
            status_code: None,
            error: Some(truncate_message(&error, MAX_ERROR_CHARS)),
        },
    }
}

pub fn collect_status(db: &Db, settings: &Settings) -> AppResult<AlertStatus> {
    let conn = Db::open_read_only(db.path())?;
    let (pending, failed, last_sent_at, last_error) = repository::alert_status_summary(&conn)?;
    Ok(AlertStatus {
        enabled: settings.hermes_alerts_enabled,
        pending,
        failed,
        last_sent_at,
        last_error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::migrations::test_connection;
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::thread::JoinHandle;

    fn test_settings() -> Settings {
        let mut settings = Settings::default();
        settings.hermes_alerts_enabled = true;
        settings.hermes_alerts_secret = "0123456789abcdef0123456789abcdef".to_string();
        settings
    }

    fn anomaly_change(action: AnomalyAction, id: i64, kind: &str, severity: &str, process: Option<&str>) -> AnomalyChange {
        AnomalyChange {
            action,
            anomaly: Anomaly {
                id,
                session_id: 1,
                kind: kind.to_string(),
                severity: severity.to_string(),
                started_at: 1_000,
                peak_at: 1_000,
                ended_at: None,
                value: 150.0,
                threshold: 100.0,
                unit: "ms".to_string(),
                score: 1.5,
                message: "pico de prueba".to_string(),
                top_process_name: process.map(str::to_string),
                top_process_pid: process.map(|_| 4242),
                context: json!({"cpuPct": 10.0}),
                ..Anomaly::default()
            },
        }
    }

    fn incident(id: i64) -> Incident {
        Incident {
            id,
            session_id: 3,
            detected_at: 9_000,
            last_heartbeat_at: 8_000,
            window_start_at: 7_000,
            kind: "app_terminated".to_string(),
            headline: "La aplicación terminó de forma anormal".to_string(),
            summary: json!({
                "sampleCount": 12,
                "windowSeconds": 12.0,
                "downtimeMs": 1000,
                "peaks": {"cpuPct": 55.0, "ramPct": 70.0},
                "powerSource": {
                    "atHeartbeat": "ac",
                    "lastChange": {"from": "battery", "to": "ac", "at": 8000, "beforeLastHeartbeatMs": 0}
                },
                "topProcessesAtHeartbeat": [{"pid": 7, "name": "opencode.exe"}]
            }),
            created_at: 9_000,
        }
    }

    fn temp_db(tag: &str) -> (Db, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "blackbox-alerts-test-{}-{}-{tag}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("blackbox.db")).expect("open test db");
        (db, dir)
    }

    struct Captured {
        head: String,
        body: String,
    }

    fn read_request(stream: &mut TcpStream) -> Captured {
        let mut data = Vec::new();
        let mut buf = [0u8; 2048];
        let mut header_end: Option<usize> = None;
        let mut content_length = 0usize;
        loop {
            let read = stream.read(&mut buf).unwrap_or(0);
            if read == 0 {
                break;
            }
            data.extend_from_slice(&buf[..read]);
            if header_end.is_none() {
                if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos + 4);
                    let head = String::from_utf8_lossy(&data[..pos]);
                    for line in head.lines() {
                        if let Some(value) = line.strip_prefix("Content-Length:") {
                            content_length = value.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
            if let Some(end) = header_end {
                if data.len() >= end + content_length {
                    break;
                }
            }
        }
        let end = header_end.unwrap_or(data.len());
        Captured {
            head: String::from_utf8_lossy(&data[..end]).to_string(),
            body: String::from_utf8_lossy(&data[end..]).to_string(),
        }
    }

    fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
        head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.eq_ignore_ascii_case(name) {
                Some(value.trim())
            } else {
                None
            }
        })
    }

    fn mock_server(
        status_line: &'static str,
        response_body: &'static str,
    ) -> (u16, JoinHandle<Captured>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock");
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let captured = read_request(&mut stream);
            let response = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response_body}",
                response_body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            captured
        });
        (port, handle)
    }

    #[test]
    fn hmac_matches_rfc4231_test_case_2_and_6() {
        assert_eq!(
            hmac_sha256_hex("Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Keys longer than one block are hashed first (RFC 4231 case 6).
        assert_eq!(
            hmac_sha256_bytes(
                &[0xaa_u8; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn loopback_url_parser_accepts_only_http_loopback() {
        let target = parse_loopback_http_url("http://127.0.0.1:8644/webhooks/blackbox").unwrap();
        assert_eq!(target.host, "127.0.0.1");
        assert_eq!(target.port, 8644);
        assert_eq!(target.path, "/webhooks/blackbox");

        let local = parse_loopback_http_url("http://localhost:8644/x").unwrap();
        assert_eq!(local.host, "127.0.0.1");
        let default_port = parse_loopback_http_url("http://127.0.0.1/hook").unwrap();
        assert_eq!(default_port.port, 80);
        let root = parse_loopback_http_url("http://127.0.0.1:8644").unwrap();
        assert_eq!(root.path, "/");

        for invalid in [
            "",
            "https://127.0.0.1:8644/webhooks/blackbox",
            "http://192.168.1.10:8644/webhooks/blackbox",
            "http://127.0.0.1.evil.com:8644/x",
            "http://user@127.0.0.1:8644/x",
            "http://127.0.0.1:0/x",
            "http://127.0.0.1:99999/x",
            "http://127.0.0.1:8644/x?y=1",
            "http://127.0.0.1:8644/x#frag",
            "http://127.0.0.1:8644/x y",
            "ftp://127.0.0.1/x",
        ] {
            assert!(
                parse_loopback_http_url(invalid).is_none(),
                "should reject {invalid:?}"
            );
        }
    }

    #[test]
    fn payloads_are_compact_json_with_event_type() {
        let change = anomaly_change(AnomalyAction::Created, 9, "ssd_latency", "critical", Some("python.exe"));
        let payload = build_anomaly_payload(&change.anomaly, 5_000);
        assert_eq!(payload["event_type"], "blackbox.anomaly");
        assert_eq!(payload["anomaly"]["id"], 9);
        assert_eq!(payload["anomaly"]["top_process"]["name"], "python.exe");
        assert_eq!(payload["anomaly"]["value"], 150.0);
        assert!(payload.to_string().len() < 800);

        let event = build_incident_payload(&incident(4), 9_500);
        assert_eq!(event["event_type"], "blackbox.incident");
        assert_eq!(event["incident"]["frozen_samples"], 12);
        assert_eq!(event["incident"]["top_process_at_heartbeat"]["name"], "opencode.exe");
        assert_eq!(event["incident"]["power_source"]["atHeartbeat"], "ac");
        assert_eq!(event["incident"]["power_source"]["lastChange"]["from"], "battery");
        assert_eq!(event["incident"]["power_source"]["lastChange"]["to"], "ac");

        let test = build_test_payload(1_000);
        assert_eq!(test["event_type"], "blackbox.test");
    }

    #[test]
    fn enqueue_anomaly_alerts_honors_ref_cooldown_and_hourly_cap() {
        let conn = test_connection();
        let mut settings = test_settings();
        settings.hermes_alerts_max_per_hour = 2;
        let now = 10_000_000;

        // Created warning -> enqueued.
        let created = anomaly_change(AnomalyAction::Created, 1, "ssd_latency", "warning", Some("python.exe"));
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[created], now).unwrap(), 1);
        // Same anomaly updated (warning then critical) -> never again.
        let updated = anomaly_change(AnomalyAction::Updated, 1, "ssd_latency", "critical", Some("python.exe"));
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[updated], now + 1_000).unwrap(), 0);
        // Closed -> ignored.
        let closed = AnomalyChange {
            action: AnomalyAction::Closed,
            anomaly: anomaly_change(AnomalyAction::Updated, 1, "ssd_latency", "critical", Some("python.exe")).anomaly,
        };
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[closed], now + 2_000).unwrap(), 0);

        // Different process, same kind -> enqueued (cap now 2).
        let other = anomaly_change(AnomalyAction::Created, 2, "ssd_latency", "warning", Some("mystery.exe"));
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[other], now + 1_000).unwrap(), 1);

        // Same key within cooldown -> suppressed even though the hourly cap is full too.
        let same_key = anomaly_change(AnomalyAction::Created, 3, "ssd_latency", "warning", Some("PYTHON.EXE"));
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[same_key], now + 2_000).unwrap(), 0);

        // Third distinct alert within the hour -> suppressed by cap.
        let third = anomaly_change(AnomalyAction::Created, 4, "ssd_latency", "critical", Some("third.exe"));
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[third], now + 3_000).unwrap(), 0);

        // After cooldown and outside the hourly window for the first two, the key is allowed again.
        let later = now + 3_600_000 + 1_000;
        let again = anomaly_change(AnomalyAction::Created, 5, "ssd_latency", "warning", Some("python.exe"));
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[again], later).unwrap(), 1);

        let count: i64 = conn.query_row("SELECT COUNT(*) FROM alert_outbox", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 3);
    }

    #[test]
    fn enqueue_anomaly_alerts_respects_min_severity_and_disabled() {
        let conn = test_connection();
        let mut settings = test_settings();
        settings.hermes_alerts_min_severity = "critical".to_string();
        let warning = anomaly_change(AnomalyAction::Created, 1, "cpu_sustained", "warning", Some("a.exe"));
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[warning.clone()], 10_000).unwrap(), 0);
        let critical = anomaly_change(AnomalyAction::Updated, 1, "cpu_sustained", "critical", Some("a.exe"));
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[critical], 11_000).unwrap(), 1);

        settings.hermes_alerts_enabled = false;
        let another = anomaly_change(AnomalyAction::Created, 2, "ram_pressure", "critical", Some("b.exe"));
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[another], 12_000).unwrap(), 0);
    }

    #[test]
    fn suppressed_episode_stays_suppressed_when_top_process_changes_until_it_worsens() {
        let conn = test_connection();
        let settings = test_settings();
        let now = 70_000_000;
        conn.execute(
            "INSERT INTO sessions (started_at, last_heartbeat_at, status, app_version, cpu_cores, ram_total_gb)
             VALUES (1, 1, 'ACTIVE', '0.1.0', 8, 16.0)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO anomalies (id, session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, top_process_name, context_json)
             VALUES (201, 1, 'ssd_latency', 'warning', 1000, 1000, 120.0, 100.0, 'ms', 1.2, 'prueba', 'Demo.exe', '{}')",
            [],
        )
        .unwrap();
        crate::learning::record_feedback_user(&conn, 201, "benign", None, now).unwrap();

        // Created tick: suppressed under the Demo.exe rule.
        let created = anomaly_change(AnomalyAction::Created, 202, "ssd_latency", "warning", Some("demo.exe"));
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[created], now + 1_000).unwrap(), 0);
        // Updated tick: the episode's top process flipped to another process
        // without a rule of its own; the episode must stay suppressed.
        let mut updated = anomaly_change(AnomalyAction::Updated, 202, "ssd_latency", "warning", Some("other.exe"));
        updated.anomaly.value = 130.0;
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[updated.clone()], now + 2_000).unwrap(), 0);
        let outbox: i64 = conn.query_row("SELECT COUNT(*) FROM alert_outbox", [], |r| r.get(0)).unwrap();
        assert_eq!(outbox, 0);
        let (suppressions, hits): (i64, i64) = conn
            .query_row(
                "SELECT (SELECT COUNT(*) FROM alert_suppressions), (SELECT hits FROM learned_alert_rules)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!((suppressions, hits), (1, 1), "no duplicate suppression, hits counted once");

        // A critical update ignores the suppression and alerts.
        let mut critical = updated.clone();
        critical.anomaly.severity = "critical".into();
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[critical], now + 3_000).unwrap(), 1);
    }

    #[test]
    fn fan_load_and_throttle_episodes_are_recorded_but_never_alerted_over_webhook() {
        let conn = test_connection();
        let settings = test_settings();
        let mut change = anomaly_change(
            AnomalyAction::Created,
            301,
            "fan_load",
            "warning",
            Some("rustc.exe"),
        );
        change.anomaly.value = 72.0;
        change.anomaly.threshold = 40.0;
        change.anomaly.unit = "%".to_string();
        change.anomaly.score = 1.8;
        let mut throttle = anomaly_change(
            AnomalyAction::Created,
            302,
            "cpu_throttle",
            "warning",
            Some("rustc.exe"),
        );
        throttle.anomaly.value = 1100.0;
        throttle.anomaly.threshold = 1600.0;
        throttle.anomaly.unit = "MHz".to_string();
        throttle.anomaly.score = 0.6875;
        assert_eq!(
            enqueue_anomaly_alerts(&conn, &settings, &[change, throttle], 10_000).unwrap(),
            0,
            "fan_load and cpu_throttle stay out of the Hermes alert outbox"
        );
        let outbox: i64 = conn
            .query_row("SELECT COUNT(*) FROM alert_outbox", [], |r| r.get(0))
            .unwrap();
        assert_eq!(outbox, 0);
    }

    #[test]
    fn crypto_mining_warning_is_enqueued_for_hermes() {
        let conn = test_connection();
        let settings = test_settings();
        let mut change = anomaly_change(
            AnomalyAction::Created,
            303,
            "crypto_mining",
            "warning",
            Some("xmrig.exe"),
        );
        change.anomaly.value = 55.0;
        change.anomaly.threshold = 1.0;
        change.anomaly.unit = "%".to_string();
        change.anomaly.score = 55.0;
        change.anomaly.message =
            "Posible minero: xmrig.exe — miner_binary, stratum_url · CPU 55.0%".to_string();
        assert_eq!(
            enqueue_anomaly_alerts(&conn, &settings, &[change], 10_000).unwrap(),
            1,
            "crypto_mining must be delivered to Hermes, unlike record-only kinds"
        );
        let kind: String = conn
            .query_row("SELECT kind FROM alert_outbox LIMIT 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kind, "anomaly");
    }

    #[test]
    fn learned_rule_suppresses_repeats_but_escalates_worsening_and_critical() {
        let conn = test_connection();
        let settings = test_settings();
        let now = 60_000_000;

        // Seed the anomalies that feedback will point at.
        conn.execute(
            "INSERT INTO sessions (started_at, last_heartbeat_at, status, app_version, cpu_cores, ram_total_gb)
             VALUES (1, 1, 'ACTIVE', '0.1.0', 8, 16.0)",
            [],
        )
        .unwrap();
        for (id, value) in [(101i64, 120.0f64), (102, 150.0), (103, 160.0), (104, 400.0), (105, 120.0)] {
            conn.execute(
                "INSERT INTO anomalies (id, session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, top_process_name, context_json)
                 VALUES (?1, 1, 'ssd_latency', 'warning', 1000, 1000, ?2, 100.0, 'ms', ?3, 'prueba', 'Demo.exe', '{}')",
                rusqlite::params![id, value, value / 100.0],
            )
            .unwrap();
        }
        // User confirms the first episode as normal -> immediate auto-suppression.
        crate::learning::record_feedback_user(&conn, 101, "benign", Some("pico normal"), now).unwrap();

        // 1) Repeat under the 2x envelope -> suppressed, no outbox row, suppression logged.
        let repeat = anomaly_change(AnomalyAction::Created, 102, "ssd_latency", "warning", Some("DEMO.EXE"));
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[repeat.clone()], now + 1_000).unwrap(), 0);
        // The same anomaly updated again does not double-count hits.
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[repeat], now + 1_500).unwrap(), 0);
        let outbox: i64 = conn.query_row("SELECT COUNT(*) FROM alert_outbox", [], |r| r.get(0)).unwrap();
        assert_eq!(outbox, 0);
        let (suppressions, hits, last_anomaly): (i64, i64, Option<i64>) = conn
            .query_row("SELECT COUNT(*), (SELECT hits FROM learned_alert_rules), (SELECT last_hit_at IS NOT NULL FROM learned_alert_rules)", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap();
        assert_eq!(suppressions, 1);
        assert_eq!(hits, 1);
        assert_eq!(last_anomaly, Some(1));

        // 2) Critical bypasses the learned rule and still alerts.
        let critical = anomaly_change(AnomalyAction::Created, 103, "ssd_latency", "critical", Some("Demo.exe"));
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[critical], now + 2_000).unwrap(), 1);

        // 3) Worsening beyond 2x the learned benign max (120 -> 250 > 2*120) alerts even within cooldown.
        let mut worse = anomaly_change(AnomalyAction::Created, 104, "ssd_latency", "warning", Some("Demo.exe"));
        worse.anomaly.value = 250.0;
        worse.anomaly.score = 2.5;
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[worse], now + 3_000).unwrap(), 1);

        // 4) A different process is unaffected by the rule (and cooldown key differs).
        let other = anomaly_change(AnomalyAction::Created, 106, "ssd_latency", "warning", Some("other.exe"));
        assert_eq!(enqueue_anomaly_alerts(&conn, &settings, &[other], now + 4_000).unwrap(), 1);

        // The escalated outbox row payload still points at anomaly 104.
        let payload: String = conn
            .query_row("SELECT payload_json FROM alert_outbox WHERE ref_id = 104", [], |r| r.get(0))
            .unwrap();
        assert!(payload.contains("\"id\":104"));
    }

    #[test]
    fn enqueue_incident_alert_is_unique_and_obeys_cap() {
        let conn = test_connection();
        let mut settings = test_settings();
        let now = 20_000_000;
        assert!(enqueue_incident_alert(&conn, &settings, &incident(1), now).unwrap());
        assert!(!enqueue_incident_alert(&conn, &settings, &incident(1), now + 5).unwrap());
        settings.hermes_alerts_max_per_hour = 1;
        assert!(!enqueue_incident_alert(&conn, &settings, &incident(2), now + 10).unwrap());
        settings.hermes_alerts_enabled = false;
        assert!(!enqueue_incident_alert(&conn, &settings, &incident(3), now + 20).unwrap());
    }

    #[test]
    fn dispatch_due_posts_signed_request_and_marks_sent() {
        let (port, server) = mock_server("HTTP/1.1 202 Accepted", r#"{"status":"accepted"}"#);
        let db = temp_db("dispatch-ok").0;
        let dir = db.path().parent().unwrap().to_path_buf();
        let now = 30_000_000;
        {
            let conn = db.lock().unwrap();
            let change = anomaly_change(AnomalyAction::Created, 7, "ssd_latency", "warning", Some("python.exe"));
            let payload = build_anomaly_payload(&change.anomaly, now).to_string();
            repository::insert_alert_outbox(&conn, now, "anomaly", 7, "anomaly:ssd_latency:python.exe", &payload, now).unwrap();
        }
        let mut settings = test_settings();
        settings.hermes_alerts_url = format!("http://127.0.0.1:{port}/webhooks/blackbox");

        assert_eq!(dispatch_due(&db, &settings, now).unwrap(), 1);
        let captured = server.join().unwrap();
        assert!(captured.head.starts_with("POST /webhooks/blackbox HTTP/1.1"));
        let timestamp = header_value(&captured.head, "X-Webhook-Timestamp").expect("timestamp header");
        let signature = header_value(&captured.head, "X-Webhook-Signature-V2").expect("signature header");
        assert_eq!(
            header_value(&captured.head, "X-Request-ID"),
            Some("blackbox-anomaly-1-30000000")
        );
        let expected = hmac_sha256_hex(settings.hermes_alerts_secret.trim(), format!("{timestamp}.{}", captured.body).as_bytes());
        assert_eq!(signature, expected);
        assert_eq!(captured.body, build_anomaly_payload(&anomaly_change(AnomalyAction::Created, 7, "ssd_latency", "warning", Some("python.exe")).anomaly, now).to_string());

        let conn = db.lock().unwrap();
        let row = repository::fetch_due_alerts(&conn, now + 100_000, 10).unwrap();
        assert!(row.is_empty(), "sent row is no longer due");
        let (status, attempts, sent_at, last_error): (String, i64, Option<i64>, Option<String>) = conn
            .query_row("SELECT status, attempts, sent_at, last_error FROM alert_outbox WHERE id = 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .unwrap();
        assert_eq!(status, "sent");
        assert_eq!(attempts, 1);
        assert!(sent_at.is_some());
        assert_eq!(last_error, None);
        drop(conn);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dispatch_failure_schedules_retry_then_marks_failed() {
        let (port, server) = mock_server("HTTP/1.1 401 Unauthorized", r#"{"error":"Invalid signature"}"#);
        let (db, dir) = temp_db("dispatch-fail");
        let now = 40_000_000;
        {
            let conn = db.lock().unwrap();
            repository::insert_alert_outbox(&conn, now, "anomaly", 1, "anomaly:ssd_latency:x.exe", "{}", now).unwrap();
        }
        let mut settings = test_settings();
        settings.hermes_alerts_url = format!("http://127.0.0.1:{port}/webhooks/blackbox");
        assert_eq!(dispatch_due(&db, &settings, now).unwrap(), 0);
        server.join().unwrap();
        {
            let conn = db.lock().unwrap();
            let row: (String, i64, Option<String>) = conn
                .query_row("SELECT status, attempts, last_error FROM alert_outbox WHERE id = 1", [], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .unwrap();
            assert_eq!(row.0, "pending");
            assert_eq!(row.1, 1);
            assert!(row.2.unwrap().contains("HTTP 401"));
            // Simulate a row already on its last allowed attempt.
            conn.execute("UPDATE alert_outbox SET attempts = 4, next_attempt_at = 0 WHERE id = 1", []).unwrap();
        }
        let (port2, server2) = mock_server("HTTP/1.1 401 Unauthorized", r#"{"error":"Invalid signature"}"#);
        settings.hermes_alerts_url = format!("http://127.0.0.1:{port2}/webhooks/blackbox");
        assert_eq!(dispatch_due(&db, &settings, now + 1_000).unwrap(), 0);
        server2.join().unwrap();
        {
            let conn = db.lock().unwrap();
            let row: (String, i64) = conn
                .query_row("SELECT status, attempts FROM alert_outbox WHERE id = 1", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .unwrap();
            assert_eq!(row, ("failed".to_string(), 5));
        }
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn test_alert_reports_validation_and_http_interpretation() {
        let mut settings = test_settings();
        settings.hermes_alerts_url = "https://example.com/hook".to_string();
        let invalid = send_test_alert(&settings);
        assert!(!invalid.ok);
        assert!(invalid.error.unwrap().contains("loopback"));

        settings.hermes_alerts_url = "http://127.0.0.1:8644/webhooks/blackbox".to_string();
        settings.hermes_alerts_secret = "short".to_string();
        assert!(!send_test_alert(&settings).ok);

        let (port, server) = mock_server("HTTP/1.1 202 Accepted", r#"{"status":"accepted"}"#);
        settings.hermes_alerts_url = format!("http://127.0.0.1:{port}/webhooks/blackbox");
        settings.hermes_alerts_secret = "0123456789abcdef0123456789abcdef".to_string();
        let ok = send_test_alert(&settings);
        assert!(ok.ok);
        assert_eq!(ok.status_code, Some(202));
        assert_eq!(ok.error, None);
        let captured = server.join().unwrap();
        assert!(captured.body.contains("\"event_type\":\"blackbox.test\""));

        assert!(interpret_response(200, r#"{"status":"ignored","reason":"filter"}"#).is_err());
        assert!(interpret_response(200, r#"{"status":"duplicate"}"#).is_ok());
        assert!(interpret_response(503, "Admission unavailable").is_err());
    }

    #[test]
    fn status_summary_counts_pending_failed_and_last_sent() {
        let (db, dir) = temp_db("status");
        let now = 50_000_000;
        {
            let conn = db.lock().unwrap();
            let first = repository::insert_alert_outbox(&conn, now, "anomaly", 1, "k1", "{}", now).unwrap();
            repository::insert_alert_outbox(&conn, now, "incident", 1, "k2", "{}", now).unwrap();
            repository::mark_alert_sent(&conn, first, now + 10).unwrap();
            repository::mark_alert_retry(&conn, first + 1, now + 500, "timeout").unwrap();
        }
        let status = collect_status(&db, &test_settings()).unwrap();
        assert!(status.enabled);
        assert_eq!(status.pending, 1);
        assert_eq!(status.failed, 0);
        assert_eq!(status.last_sent_at, Some(now + 10));
        assert_eq!(status.last_error.as_deref(), Some("timeout"));
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn send_test_on_closed_port_reports_network_error() {
        // Pick a free port and close it immediately: connection refused path.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut settings = test_settings();
        settings.hermes_alerts_url = format!("http://127.0.0.1:{port}/webhooks/blackbox");
        let result = send_test_alert(&settings);
        assert!(!result.ok);
        assert_eq!(result.status_code, None);
        assert!(result.error.unwrap().contains("conexión"));
    }
}
