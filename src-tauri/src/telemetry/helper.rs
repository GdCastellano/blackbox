//! Embedded hardware sensor helper client (loopback HTTP).
//!
//! The helper is a small BlackBox-owned process built on LibreHardwareMonitorLib
//! 0.9.6 that talks to PawnIO. It exposes `/health` and `/sensors` on
//! `127.0.0.1:47823`. This module only reads those endpoints with short
//! timeouts and converts the JSON rows into the existing `SensorReading`
//! classifier, so the rest of BlackBox does not care where sensors come from.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use wmi::Variant;

use crate::models::SensorReading;

/// Fixed loopback port of the embedded sensor helper.
pub const HELPER_PORT: u16 = 47823;
pub const HELPER_EXE: &str = "blackbox-sensor-helper.exe";
pub const HELPER_TASK: &str = "BlackBoxSensorHelper";
pub const HELPER_DIR: &str = "BlackBoxSensorHelper";
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct HelperHealth {
    pub ok: bool,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub pawnio: bool,
    #[serde(default)]
    pub pawnio_version: Option<String>,
    #[serde(default)]
    pub sensor_count: u32,
}

fn loopback(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// Minimal HTTP/1.1 GET over loopback. Returns the response body only for 200.
pub fn http_get(port: u16, path: &str, timeout: Duration) -> Option<String> {
    let connect_timeout = timeout.min(Duration::from_millis(700));
    let mut stream = TcpStream::connect_timeout(&loopback(port), connect_timeout).ok()?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    stream.flush().ok()?;

    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => {
                buffer.extend_from_slice(&chunk[..read]);
                if buffer.len() > MAX_RESPONSE_BYTES {
                    return None;
                }
            }
            Err(_) => break,
        }
    }
    let split = buffer.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&buffer[..split]).ok()?;
    let status = head.lines().next()?;
    if !status.starts_with("HTTP/1.1 200") && !status.starts_with("HTTP/1.0 200") {
        return None;
    }
    String::from_utf8(buffer[split + 4..].to_vec()).ok()
}

pub fn health(port: u16) -> Option<HelperHealth> {
    let body = http_get(port, "/health", Duration::from_millis(900))?;
    serde_json::from_str::<HelperHealth>(&body).ok()
}

/// True only when the helper answers and reports a ready PawnIO driver.
pub fn ready(port: u16) -> bool {
    health(port).is_some_and(|value| value.ok && value.pawnio)
}

/// Converts the helper `/sensors` array into the same rows WMI uses and
/// reuses the existing classifier.
pub fn parse_sensors_body(body: &str) -> Option<SensorReading> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let items = value.as_array()?;
    let mut rows: Vec<HashMap<String, Variant>> = Vec::with_capacity(items.len());
    for item in items {
        let identifier = item.get("identifier").and_then(|v| v.as_str())?;
        let name = item.get("name").and_then(|v| v.as_str())?;
        let sensor_type = item.get("sensorType").and_then(|v| v.as_str())?;
        let number = item.get("value").and_then(|v| v.as_f64())?;
        if !number.is_finite() {
            continue;
        }
        let mut row = HashMap::new();
        row.insert("Identifier".to_string(), Variant::String(identifier.to_string()));
        row.insert("Name".to_string(), Variant::String(name.to_string()));
        row.insert("SensorType".to_string(), Variant::String(sensor_type.to_string()));
        row.insert("Value".to_string(), Variant::R8(number));
        rows.push(row);
    }
    Some(crate::telemetry::sensors::parse_lhm_rows(&rows))
}

/// Reads and classifies sensors from the helper. `None` means the helper did
/// not answer or returned an invalid body (caller falls back/retries).
pub fn read_sensor_reading(port: u16) -> Option<SensorReading> {
    let body = http_get(port, "/sensors", Duration::from_millis(3500))?;
    parse_sensors_body(&body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn parses_helper_health_payload() {
        let health: HelperHealth = serde_json::from_str(
            r#"{"ok":true,"version":"0.1.0","pawnio":true,"pawnioVersion":"2.2.0.0","sensorCount":97}"#,
        )
        .unwrap();
        assert!(health.ok);
        assert!(health.pawnio);
        assert_eq!(health.version, "0.1.0");
        assert_eq!(health.pawnio_version.as_deref(), Some("2.2.0.0"));
        assert_eq!(health.sensor_count, 97);
        let missing_pawn: HelperHealth =
            serde_json::from_str(r#"{"ok":true,"version":"0.1.0","pawnio":false}"#).unwrap();
        assert!(!missing_pawn.pawnio);
        assert!(missing_pawn.sensor_count == 0);
    }

    #[test]
    fn helper_sensor_rows_reuse_the_lhm_classifier() {
        let body = r#"[
            {"identifier":"/intelcpu/0/temperature/6","name":"CPU Package","sensorType":"Temperature","value":66.5},
            {"identifier":"/intelcpu/0/power/0","name":"CPU Package","sensorType":"Power","value":12.345},
            {"identifier":"/intelcpu/0/clock/1","name":"CPU Core #1","sensorType":"Clock","value":3830.4},
            {"identifier":"/battery/X/level/0","name":"Charge Level","sensorType":"Level","value":99.0},
            {"identifier":"/hdd/0/load/0","name":"Used Space","sensorType":"Load","value":83.7},
            {"identifier":"/intelcpu/0/load/0","name":"CPU Total","sensorType":"Load","value":50.0},
            {"identifier":"/gpu-intel/0/temperature/0","name":"GPU Core","sensorType":"Temperature","value":55.0}
        ]"#;
        let reading = parse_sensors_body(body).expect("parsed");
        assert_eq!(reading.cpu_temp_c, Some(66.5));
        assert_eq!(reading.extras.len(), 5);
        let keys: Vec<&str> = reading.extras.iter().map(|e| e.key.as_str()).collect();
        assert!(keys.contains(&"cpu_package_power_w"));
        assert!(keys.contains(&"cpu_core_clock_mhz"));
        assert!(keys.contains(&"battery_charge_pct"));
        assert!(keys.contains(&"ssd_used_pct"));
        assert!(parse_sensors_body("not json").is_none());
        assert!(parse_sensors_body(r#"{"ok":true}"#).is_none());
    }

    #[test]
    fn http_client_reads_health_and_sensors_from_a_loopback_server() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buffer = Vec::new();
                let mut chunk = [0u8; 512];
                loop {
                    let read = stream.read(&mut chunk).unwrap_or(0);
                    if read == 0 {
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                    if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&buffer);
                let body = if text.starts_with("GET /health") {
                    r#"{"ok":true,"version":"0.1.0","pawnio":true,"pawnioVersion":"2.2"}"#
                } else {
                    r#"[{"identifier":"/intelcpu/0/temperature/6","name":"CPU Package","sensorType":"Temperature","value":61.0}]"#
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        let health = health(port).expect("health");
        assert!(health.ok && health.pawnio);
        assert!(ready(port));
        let reading = read_sensor_reading(port).expect("reading");
        assert_eq!(reading.cpu_temp_c, Some(61.0));
        server.join().unwrap();
    }

    #[test]
    fn missing_helper_returns_none_quickly() {
        // Bind then drop to get a port very likely closed.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        assert!(health(port).is_none());
        assert!(!ready(port));
        assert!(read_sensor_reading(port).is_none());
    }
}
