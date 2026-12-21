//! Forward fleet anomalies to the local Hermes webhook.
//!
//! Hermes' webhook adapter listens only on loopback and verifies
//! `X-Webhook-Signature-V2 = hex(HMAC-SHA256(secret, "<timestamp>.<body>"))`.
//! Delivery runs on a bounded background queue so `/ingest` is never blocked
//! by Hermes and the shared secret is never printed or stored in payloads.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::domain::now_ms;
use crate::fleet_hub::{FleetAnomaly, MachineState};

const MAX_RESPONSE_BYTES: usize = 131_072;
const QUEUE_CAPACITY: usize = 64;
const DELIVERY_ATTEMPTS: u32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackTarget {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Parses only loopback HTTP targets (`http://127.0.0.1[:port]/path` or
/// `http://localhost[:port]/path`). Rejects credentials, queries, fragments,
/// control characters and non-loopback hosts.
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

/// HMAC-SHA256 as lowercase hex (`X-Webhook-Signature-V2`).
pub fn hmac_sha256_hex(secret: &str, message: &[u8]) -> String {
    hmac_sha256_bytes(secret.as_bytes(), message)
}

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
    request.push_str(&format!("User-Agent: blackboxd/{}\r\n", env!("CARGO_PKG_VERSION")));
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
                if buffer.len() > MAX_RESPONSE_BYTES {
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
        .ok_or_else(|| format!("respuesta HTTP inválida: {}", truncate(status_line, 80)))?;
    Ok((status, body.trim().to_string()))
}

fn truncate(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

/// 2xx is success except Hermes' explicit `{"status":"ignored"}`.
fn interpret_response(status: u16, body: &str) -> Result<(), String> {
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}: {}", truncate(body.trim(), 160)));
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

fn post_webhook(
    target: &LoopbackTarget,
    secret: &str,
    body: &str,
    request_id: &str,
    timestamp: i64,
) -> Result<(u16, String), String> {
    let request = build_request(target, secret, body, request_id, timestamp);
    http_post(target, &request)
}

fn severity_rank(severity: &str) -> u8 {
    match severity.to_ascii_lowercase().as_str() {
        "critical" => 2,
        "warning" => 1,
        _ => 0,
    }
}

fn sanitize_id(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(80)
        .collect()
}

/// Builds the Hermes `blackbox.fleet_anomaly` event. All evidence lives in
/// `anomaly` so the Hermes prompt can analyze it without local desktop MCP.
pub fn build_fleet_anomaly_payload(
    anomaly: &FleetAnomaly,
    machine: &MachineState,
    now: i64,
) -> Value {
    let hotspots: Vec<_> = machine.storage_hotspots.iter().take(5).cloned().collect();
    json!({
        "event_type": "blackbox.fleet_anomaly",
        "created_at": now,
        "source": "fleet_hub",
        "anomaly": {
            "id": format!("fleet-{}-{}-{}", anomaly.machine_id, anomaly.kind, anomaly.ts),
            "machine_id": anomaly.machine_id.clone(),
            "hostname": anomaly.hostname.clone(),
            "group": anomaly.group.clone(),
            "machine_type": machine.machine_type.clone(),
            "os": machine.os.clone(),
            "ts": anomaly.ts,
            "kind": anomaly.kind.clone(),
            "severity": anomaly.severity.clone(),
            "message": anomaly.message.clone(),
            "value": anomaly.value,
            "threshold": anomaly.threshold,
            "origin": anomaly.origin.clone(),
            "machine": {
                "cpu_pct": machine.cpu_pct,
                "ram_pct": machine.ram_pct,
                "ram_used_mb": machine.ram_used_mb,
                "ram_total_mb": machine.ram_total_mb,
                "load1": machine.load1,
                "disk_used_pct": machine.disk_used_pct,
                "disk_read_mb_s": machine.disk_read_mb_s,
                "disk_write_mb_s": machine.disk_write_mb_s,
                "cpu_temp_c": machine.cpu_temp_c,
                "top_process": machine.top_process.clone(),
                "status": machine.status.clone(),
                "last_seen_ms": machine.last_seen_ms,
                "sample_count": machine.sample_count,
                "storage_hotspots": hotspots,
                "net_rx_mbps": machine.net_rx_mbps,
                "net_tx_mbps": machine.net_tx_mbps,
                "net_latency_ms": machine.net_latency_ms,
                "net_jitter_ms": machine.net_jitter_ms,
                "net_loss_pct": machine.net_loss_pct,
                "speed_down_mbps": machine.speed_down_mbps,
                "speed_up_mbps": machine.speed_up_mbps,
                "speed_test_ts": machine.speed_test_ts,
            },
            "scaling": {
                "action": machine.scaling.action.clone(),
                "title": machine.scaling.title.clone(),
                "reason": machine.scaling.reason.clone(),
            },
        }
    })
}

/// Starts the async Hermes forwarding worker from environment variables:
/// `BLACKBOX_HERMES_WEBHOOK_URL`, `BLACKBOX_HERMES_WEBHOOK_SECRET`, optional
/// `BLACKBOX_HERMES_WEBHOOK_MIN_SEVERITY` (`warning` default, or `critical`).
pub fn start_from_env() -> Option<SyncSender<Value>> {
    let raw_url = std::env::var("BLACKBOX_HERMES_WEBHOOK_URL").ok()?;
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let Some(target) = parse_loopback_http_url(trimmed) else {
        eprintln!(
            "blackboxd hub: BLACKBOX_HERMES_WEBHOOK_URL inválida; solo se admite loopback http://127.0.0.1|localhost[:puerto]/ruta. Alertas Hermes desactivadas."
        );
        return None;
    };
    let secret = std::env::var("BLACKBOX_HERMES_WEBHOOK_SECRET")
        .unwrap_or_default()
        .trim()
        .to_string();
    if secret.len() < 16 {
        eprintln!(
            "blackboxd hub: BLACKBOX_HERMES_WEBHOOK_SECRET ausente o demasiado corto; alertas Hermes desactivadas."
        );
        return None;
    }
    let min_severity_rank = std::env::var("BLACKBOX_HERMES_WEBHOOK_MIN_SEVERITY")
        .ok()
        .map(|value| value.trim().to_ascii_lowercase())
        .and_then(|value| match value.as_str() {
            "warning" => Some(1),
            "critical" => Some(2),
            _ => None,
        })
        .unwrap_or(1);
    eprintln!(
        "blackboxd hub: alertas de flota hacia Hermes activas en http://{}:{}{}",
        target.host, target.port, target.path
    );
    Some(spawn_forwarder(target, secret, min_severity_rank))
}

pub fn spawn_forwarder(
    target: LoopbackTarget,
    secret: String,
    min_severity_rank: u8,
) -> SyncSender<Value> {
    let (tx, rx) = sync_channel::<Value>(QUEUE_CAPACITY);
    let spawned = thread::Builder::new()
        .name("blackboxd-fleet-alerts".into())
        .spawn(move || {
            for event in rx {
                let severity = event
                    .pointer("/anomaly/severity")
                    .and_then(Value::as_str)
                    .unwrap_or("warning")
                    .to_string();
                if severity_rank(&severity) < min_severity_rank {
                    continue;
                }
                let hostname = event
                    .pointer("/anomaly/hostname")
                    .and_then(Value::as_str)
                    .unwrap_or("?")
                    .to_string();
                let kind = event
                    .pointer("/anomaly/kind")
                    .and_then(Value::as_str)
                    .unwrap_or("?")
                    .to_string();
                let anomaly_id = event
                    .pointer("/anomaly/id")
                    .and_then(Value::as_str)
                    .unwrap_or("fleet-anomaly");
                let request_id = format!("blackbox-{}", sanitize_id(anomaly_id));
                let body = event.to_string();
                let mut last_error = String::new();
                let mut delivered = false;
                for attempt in 0..DELIVERY_ATTEMPTS {
                    let timestamp = now_ms() / 1000;
                    match post_webhook(&target, &secret, &body, &request_id, timestamp) {
                        Ok((status, response_body)) => {
                            match interpret_response(status, &response_body) {
                                Ok(()) => {
                                    delivered = true;
                                    break;
                                }
                                Err(err) => last_error = err,
                            }
                        }
                        Err(err) => last_error = err,
                    }
                    if attempt + 1 < DELIVERY_ATTEMPTS {
                        thread::sleep(Duration::from_millis(350 * u64::from(attempt + 1)));
                    }
                }
                if delivered {
                    eprintln!(
                        "blackboxd hub: alerta Hermes entregada para {hostname} ({kind}, {severity})"
                    );
                } else {
                    eprintln!(
                        "blackboxd hub: alerta Hermes falló para {hostname} ({kind}, {severity}): {last_error}"
                    );
                }
            }
        });
    if let Err(err) = spawned {
        eprintln!("blackboxd hub: no se pudo iniciar el worker de alertas Hermes: {err}");
    }
    tx
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet_hub::{FleetAnomaly, MachineState, ScalingAdvice};
    use std::net::TcpListener;
    use std::sync::mpsc;

    #[test]
    fn parses_only_loopback_webhook_urls() {
        let target = parse_loopback_http_url("http://127.0.0.1:8644/webhooks/blackbox").unwrap();
        assert_eq!(target.host, "127.0.0.1");
        assert_eq!(target.port, 8644);
        assert_eq!(target.path, "/webhooks/blackbox");
        assert_eq!(
            parse_loopback_http_url("http://localhost/hook").unwrap(),
            LoopbackTarget {
                host: "127.0.0.1".into(),
                port: 80,
                path: "/hook".into()
            }
        );
        for invalid in [
            "",
            "https://127.0.0.1:8644/hook",
            "http://192.168.1.10:8644/hook",
            "http://127.0.0.1.evil.com/hook",
            "http://user@127.0.0.1:8644/hook",
            "http://127.0.0.1:0/hook",
            "http://127.0.0.1:99999/hook",
            "http://127.0.0.1:8644/hook?x=1",
            "http://127.0.0.1:8644/hook#frag",
            "http://127.0.0.1:8644/hook with space",
        ] {
            assert!(parse_loopback_http_url(invalid).is_none(), "accepted {invalid}");
        }
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_vector() {
        assert_eq!(
            hmac_sha256_hex("Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn interprets_hermes_responses() {
        assert!(interpret_response(202, r#"{"status":"accepted"}"#).is_ok());
        assert!(interpret_response(200, r#"{"status":"ignored","reason":"no route"}"#).is_err());
        assert!(interpret_response(401, "Unauthorized").is_err());
    }

    fn machine() -> MachineState {
        MachineState {
            machine_id: "gabo".into(),
            hostname: "GABO-IDEAPAD1".into(),
            group: "Mis Laptops".into(),
            machine_type: "laptop".into(),
            os: "windows".into(),
            cpu_pct: 44.0,
            ram_pct: 88.0,
            ram_used_mb: 14188.0,
            ram_total_mb: 16108.0,
            load1: 0.0,
            disk_read_mb_s: 0.2,
            disk_write_mb_s: 1.1,
            disk_used_pct: Some(97.2),
            storage_hotspots: Vec::new(),
            cpu_temp_c: None,
            top_process: Some("robocopy.exe".into()),
            last_seen_ms: 10_000,
            status: "critical".into(),
            sample_count: 12,
            peak_hour_utc: Some(1),
            hourly_avg_cpu: vec![0.0; 24],
            scaling: ScalingAdvice {
                action: "storage".into(),
                title: "Ampliar almacenamiento / limpiar disco".into(),
                reason: "Disco raíz al 97%.".into(),
            },
            net_rx_mbps: Some(42.5),
            net_tx_mbps: Some(8.25),
            net_latency_ms: Some(23.4),
            net_jitter_ms: Some(1.8),
            net_loss_pct: Some(0.0),
            speed_down_mbps: Some(480.5),
            speed_up_mbps: Some(52.3),
            speed_test_ts: Some(9_000),
        }
    }

    fn anomaly() -> FleetAnomaly {
        FleetAnomaly {
            ts: 10_000,
            machine_id: "gabo".into(),
            hostname: "GABO-IDEAPAD1".into(),
            group: "Mis Laptops".into(),
            kind: "disk_pressure".into(),
            severity: "critical".into(),
            message: "Disco raíz: 97% — nivel crítico".into(),
            value: Some(97.2),
            threshold: Some(92.0),
            origin: "threshold".into(),
        }
    }

    #[test]
    fn fleet_payload_carries_anomaly_machine_and_advice() {
        let payload = build_fleet_anomaly_payload(&anomaly(), &machine(), 20_000);
        assert_eq!(payload["event_type"], "blackbox.fleet_anomaly");
        assert_eq!(payload["source"], "fleet_hub");
        assert_eq!(payload["anomaly"]["machine_id"], "gabo");
        assert_eq!(payload["anomaly"]["hostname"], "GABO-IDEAPAD1");
        assert_eq!(payload["anomaly"]["kind"], "disk_pressure");
        assert_eq!(payload["anomaly"]["severity"], "critical");
        assert_eq!(payload["anomaly"]["origin"], "threshold");
        assert_eq!(payload["anomaly"]["value"], 97.2);
        assert_eq!(payload["anomaly"]["machine"]["disk_used_pct"], 97.2);
        assert_eq!(payload["anomaly"]["machine"]["top_process"], "robocopy.exe");
        assert_eq!(payload["anomaly"]["scaling"]["action"], "storage");
    }

    #[test]
    fn fleet_payload_includes_network_and_speed_test_snapshot() {
        let payload = build_fleet_anomaly_payload(&anomaly(), &machine(), 20_000);
        let snapshot = &payload["anomaly"]["machine"];
        assert_eq!(snapshot["net_rx_mbps"], 42.5);
        assert_eq!(snapshot["net_tx_mbps"], 8.25);
        assert_eq!(snapshot["net_latency_ms"], 23.4);
        assert_eq!(snapshot["net_jitter_ms"], 1.8);
        assert_eq!(snapshot["net_loss_pct"], 0.0);
        assert_eq!(snapshot["speed_down_mbps"], 480.5);
        assert_eq!(snapshot["speed_up_mbps"], 52.3);
        assert_eq!(snapshot["speed_test_ts"], 9_000);

        let mut bare = machine();
        bare.net_rx_mbps = None;
        bare.net_tx_mbps = None;
        bare.net_latency_ms = None;
        bare.net_jitter_ms = None;
        bare.net_loss_pct = None;
        bare.speed_down_mbps = None;
        bare.speed_up_mbps = None;
        bare.speed_test_ts = None;
        let bare_payload = build_fleet_anomaly_payload(&anomaly(), &bare, 20_000);
        for key in [
            "net_rx_mbps",
            "net_tx_mbps",
            "net_latency_ms",
            "net_jitter_ms",
            "net_loss_pct",
            "speed_down_mbps",
            "speed_up_mbps",
            "speed_test_ts",
        ] {
            assert!(bare_payload["anomaly"]["machine"].get(key).is_some(), "missing {key}");
            assert!(
                bare_payload["anomaly"]["machine"][key].is_null(),
                "expected null for {key}"
            );
        }
    }

    #[test]
    fn forwarder_posts_signed_webhook_to_loopback() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (capture_tx, capture_rx) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(4)));
            let mut data = Vec::new();
            let mut chunk = [0u8; 4096];
            let header_end = loop {
                let read = stream.read(&mut chunk).unwrap_or(0);
                if read == 0 {
                    break None;
                }
                data.extend_from_slice(&chunk[..read]);
                if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos + 4);
                }
            };
            let header_end = header_end.expect("request headers");
            let head = String::from_utf8_lossy(&data[..header_end]).to_string();
            let length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while data.len() < header_end + length {
                let read = stream.read(&mut chunk).unwrap_or(0);
                if read == 0 {
                    break;
                }
                data.extend_from_slice(&chunk[..read]);
            }
            let body = data[header_end..header_end + length].to_vec();
            let response = "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: 21\r\nConnection: close\r\n\r\n{\"status\":\"accepted\"}";
            let _ = stream.write_all(response.as_bytes());
            let _ = capture_tx.send((head, body));
        });

        let secret = "0123456789abcdef0123456789abcdef".to_string();
        let target = LoopbackTarget {
            host: "127.0.0.1".into(),
            port,
            path: "/webhooks/blackbox".into(),
        };
        let tx = spawn_forwarder(target, secret.clone(), 1);
        let event = build_fleet_anomaly_payload(&anomaly(), &machine(), 20_000);
        tx.try_send(event).unwrap();
        let (head, body) = capture_rx
            .recv_timeout(Duration::from_secs(6))
            .expect("mock Hermes received request");
        server.join().unwrap();
        drop(tx);

        let body_text = String::from_utf8(body).unwrap();
        let value: Value = serde_json::from_str(&body_text).unwrap();
        assert_eq!(value["event_type"], "blackbox.fleet_anomaly");
        assert!(head.starts_with("POST /webhooks/blackbox HTTP/1.1\r\n"));
        assert!(head.lines().any(|line| line.eq_ignore_ascii_case("Content-Type: application/json")));
        let timestamp = head
            .lines()
            .find_map(|line| line.strip_prefix("X-Webhook-Timestamp: "))
            .expect("timestamp");
        let signature = head
            .lines()
            .find_map(|line| line.strip_prefix("X-Webhook-Signature-V2: "))
            .expect("signature");
        let request_id = head
            .lines()
            .find_map(|line| line.strip_prefix("X-Request-ID: "))
            .expect("request id");
        let expected = hmac_sha256_hex(&secret, format!("{timestamp}.{body_text}").as_bytes());
        assert_eq!(signature, expected);
        assert!(request_id.starts_with("blackbox-fleet-"));
        assert!(!head.contains(&secret));
        assert!(!body_text.contains(&secret));
    }
}
