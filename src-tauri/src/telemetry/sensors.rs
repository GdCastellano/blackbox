//! Optional hardware sensors through LibreHardwareMonitor (WMI or HTTP) and
//! ACPI thermal zones.
//!
//! A dedicated worker thread (COM/WMI connections are thread-bound) probes,
//! in order:
//!   1. `ROOT\LibreHardwareMonitor` (`SELECT Name, SensorType, Value,
//!      Identifier FROM Sensor`) exposed by LibreHardwareMonitor <= 0.9.4;
//!   2. the LibreHardwareMonitor >= 0.9.5 loopback web server
//!      (`http://127.0.0.1:8085/data.json`, "Options -> Run web server");
//!   3. `ROOT\WMI` -> `MSAcpi_ThermalZoneTemperature` for ACPI zone
//!      temperatures (often requires elevation and usually has no SSD/fan data).
//!
//! If the active source stops answering, the worker drops it and re-probes so
//! BlackBox follows a LibreHardwareMonitor restart or upgrade. Anything
//! unavailable simply stays `None`; the UI shows the product fallback
//! message, never an error. The collector never blocks on this worker.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use wmi::{Variant, WMIConnection};

use crate::models::{ExtraSensor, SensorReading};

const RETRY_AFTER: Duration = Duration::from_secs(30);
const LHM_HTTP_ADDR: &str = "127.0.0.1:8085";
const LHM_HTTP_PATH: &str = "/data.json";
const LHM_HTTP_TIMEOUT: Duration = Duration::from_millis(1500);
const LHM_HTTP_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Active sensor source, reported through `get_current_health`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SensorProvider {
    None,
    Helper,
    Wmi,
    Http,
    Acpi,
}

impl SensorProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Helper => "helper",
            Self::Wmi => "wmi",
            Self::Http => "http",
            Self::Acpi => "acpi",
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Helper => 1,
            Self::Wmi => 2,
            Self::Http => 3,
            Self::Acpi => 4,
        }
    }

    fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Helper,
            2 => Self::Wmi,
            3 => Self::Http,
            4 => Self::Acpi,
            _ => Self::None,
        }
    }
}

#[derive(Clone)]
pub struct SensorHandle {
    latest: Arc<Mutex<SensorReading>>,
    provider: Arc<AtomicU8>,
    stop: Arc<AtomicBool>,
}

impl SensorHandle {
    /// No worker thread; always reports all sensors absent.
    pub fn disabled() -> Self {
        Self {
            latest: Arc::new(Mutex::new(SensorReading::default())),
            provider: Arc::new(AtomicU8::new(SensorProvider::None.code())),
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Starts the sensor worker. On spawn failure it degrades to an empty
    /// handle (fallback message in the UI).
    pub fn spawn(interval: Duration) -> Self {
        let latest = Arc::new(Mutex::new(SensorReading::default()));
        let provider = Arc::new(AtomicU8::new(SensorProvider::None.code()));
        let stop = Arc::new(AtomicBool::new(false));
        let latest_thread = Arc::clone(&latest);
        let provider_thread = Arc::clone(&provider);
        let stop_thread = Arc::clone(&stop);
        let handle = Self {
            latest,
            provider,
            stop,
        };
        match thread::Builder::new()
            .name("blackbox-sensors".into())
            .spawn(move || {
                worker_loop(interval, latest_thread, provider_thread, stop_thread);
            }) {
            Ok(_) => handle,
            Err(err) => {
                log::warn!("no se pudo iniciar el hilo de sensores: {err}");
                SensorHandle::disabled()
            }
        }
    }

    pub fn latest(&self) -> SensorReading {
        self.latest
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Provider that produced the latest reading (`none` when unavailable).
    pub fn provider(&self) -> SensorProvider {
        SensorProvider::from_code(self.provider.load(Ordering::Relaxed))
    }
}

impl Drop for SensorHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Deliberately not joining: a slow WMI/HTTP probe must never delay
        // shutdown. The detached worker observes the flag and exits after its
        // current call.
    }
}

fn worker_loop(
    interval: Duration,
    latest: Arc<Mutex<SensorReading>>,
    provider_slot: Arc<AtomicU8>,
    stop: Arc<AtomicBool>,
) {
    let mut provider: Option<ActiveProvider> = None;
    let mut next_probe: Instant = Instant::now();

    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }

        if Instant::now() >= next_probe {
            match &provider {
                None => {
                    provider = ActiveProvider::connect();
                    next_probe = Instant::now() + RETRY_AFTER;
                }
                Some(active) if !active.is_rich() => {
                    // BlackBox may start before the embedded helper or LHM:
                    // keep retrying the richer providers instead of staying on
                    // the ACPI fallback forever.
                    if let Some(rich) = ActiveProvider::connect_rich() {
                        provider = Some(rich);
                    }
                    next_probe = Instant::now() + RETRY_AFTER;
                }
                Some(_) => {}
            }
        }

        let mut failed = false;
        if let Some(active) = &provider {
            match active.read() {
                Some(reading) => {
                    provider_slot.store(active.kind().code(), Ordering::Relaxed);
                    if let Ok(mut guard) = latest.lock() {
                        *guard = reading;
                    }
                }
                None => failed = true,
            }
        }

        if failed {
            if provider.take().is_some() {
                log::warn!("sensores: el proveedor dejó de responder; se reintentará el sondeo");
            }
            provider_slot.store(SensorProvider::None.code(), Ordering::Relaxed);
            if let Ok(mut guard) = latest.lock() {
                *guard = SensorReading::default();
            }
            next_probe = Instant::now() + RETRY_AFTER;
        } else if provider.is_none() {
            provider_slot.store(SensorProvider::None.code(), Ordering::Relaxed);
            if let Ok(mut guard) = latest.lock() {
                *guard = SensorReading::default();
            }
        }

        let deadline = Instant::now() + interval;
        while Instant::now() < deadline {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            thread::sleep(remaining.min(Duration::from_millis(100)));
        }
    }
}

enum ActiveProvider {
    /// BlackBox embedded helper (LibreHardwareMonitorLib 0.9.6 + PawnIO).
    Helper,
    LhmWmi(WMIConnection),
    LhmHttp,
    Acpi(WMIConnection),
}

impl ActiveProvider {
    fn kind(&self) -> SensorProvider {
        match self {
            Self::Helper => SensorProvider::Helper,
            Self::LhmWmi(_) => SensorProvider::Wmi,
            Self::LhmHttp => SensorProvider::Http,
            Self::Acpi(_) => SensorProvider::Acpi,
        }
    }

    fn is_rich(&self) -> bool {
        !matches!(self, Self::Acpi(_))
    }

    fn connect_helper() -> Option<Self> {
        let helper_port = crate::telemetry::helper::HELPER_PORT;
        if let Some(health) = crate::telemetry::helper::health(helper_port) {
            if health.ok && health.pawnio {
                log::info!(
                    "sensores: proveedor integrado (helper) detectado (v{}, PawnIO {})",
                    health.version,
                    health.pawnio_version.as_deref().unwrap_or("?")
                );
                return Some(Self::Helper);
            }
            if health.ok {
                log::debug!(
                    "sensores: helper integrado sin PawnIO; se usa el fallback LHM WMI/HTTP/ACPI"
                );
            }
        }
        None
    }

    fn connect_rich() -> Option<Self> {
        Self::connect_helper().or_else(Self::connect_lhm)
    }

    fn connect_lhm() -> Option<Self> {
        Self::connect_lhm_wmi().or_else(Self::connect_lhm_http)
    }

    fn connect_lhm_wmi() -> Option<Self> {
        match WMIConnection::with_namespace_path("ROOT\\LibreHardwareMonitor") {
            Ok(conn) => {
                // The namespace/class can stay registered after LHM <= 0.9.4
                // exits (or when LHM >= 0.9.5 runs), with zero Sensor rows.
                // Only pick WMI when it actually yields sensors; otherwise
                // fall through to the HTTP provider.
                if read_lhm(&conn).is_some() {
                    log::info!("sensores: proveedor WMI LibreHardwareMonitor detectado");
                    Some(Self::LhmWmi(conn))
                } else {
                    log::debug!(
                        "sensores: namespace WMI LibreHardwareMonitor sin sensores; se ignora"
                    );
                    None
                }
            }
            Err(err) => {
                log::debug!("sensores: WMI de LibreHardwareMonitor no disponible: {err}");
                None
            }
        }
    }

    fn connect_lhm_http() -> Option<Self> {
        match fetch_lhm_sensors() {
            Ok(sensors) if !sensors.is_empty() => {
                log::info!(
                    "sensores: proveedor HTTP LibreHardwareMonitor detectado ({} sensores)",
                    sensors.len()
                );
                Some(Self::LhmHttp)
            }
            Ok(_) => {
                log::debug!(
                    "sensores: LHM responde en http://{LHM_HTTP_ADDR}{LHM_HTTP_PATH} pero sin sensores"
                );
                None
            }
            Err(err) => {
                log::debug!("sensores: LHM HTTP no disponible: {err}");
                None
            }
        }
    }

    fn connect_acpi() -> Option<Self> {
        match WMIConnection::with_namespace_path("ROOT\\WMI") {
            Ok(conn) => Some(Self::Acpi(conn)),
            Err(err) => {
                log::debug!("sensores: namespace ROOT\\WMI no disponible: {err}");
                None
            }
        }
    }

    fn connect() -> Option<Self> {
        if let Some(rich) = Self::connect_rich() {
            return Some(rich);
        }
        let acpi = Self::connect_acpi();
        if acpi.is_some() {
            log::info!(
                "sensores: sin helper ni LHM; se intentará ACPI (MSAcpi_ThermalZoneTemperature)"
            );
        }
        acpi
    }

    fn read(&self) -> Option<SensorReading> {
        match self {
            Self::Helper => {
                crate::telemetry::helper::read_sensor_reading(crate::telemetry::helper::HELPER_PORT)
            }
            Self::LhmWmi(conn) => read_lhm(conn),
            Self::LhmHttp => fetch_lhm_sensors()
                .ok()
                .map(|sensors| parse_lhm_sensors(&sensors)),
            Self::Acpi(conn) => read_acpi(conn),
        }
    }
}

fn read_lhm(conn: &WMIConnection) -> Option<SensorReading> {
    let rows: Vec<HashMap<String, Variant>> = conn
        .raw_query("SELECT Name, SensorType, Value, Identifier FROM Sensor")
        .ok()?;
    // An empty result means the provider is unloading (LHM closing or being
    // upgraded); report failure so the worker re-probes WMI then HTTP.
    if rows.is_empty() {
        return None;
    }
    Some(parse_lhm_rows(&rows))
}

fn read_acpi(conn: &WMIConnection) -> Option<SensorReading> {
    let rows: Vec<HashMap<String, Variant>> = conn
        .raw_query("SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature")
        .ok()?;
    let mut temps = Vec::new();
    for row in &rows {
        if let Some(raw) = number_field(row, "CurrentTemperature") {
            // CurrentTemperature is in tenths of Kelvin.
            let celsius = raw / 10.0 - 273.15;
            if valid_temperature(celsius).is_some() {
                temps.push(celsius);
            }
        }
    }
    if temps.is_empty() {
        return None;
    }
    Some(SensorReading {
        cpu_temp_c: max_temp(&temps),
        ..SensorReading::default()
    })
}

// ---------------------------------------------------------------------------
// LibreHardwareMonitor >= 0.9.5 loopback HTTP provider (/data.json)
// ---------------------------------------------------------------------------

fn fetch_lhm_sensors() -> Result<Vec<LhmSensor>, String> {
    let body = http_get_json(LHM_HTTP_ADDR, LHM_HTTP_PATH)?;
    parse_lhm_data_json(&body)
}

fn http_get_json(addr: &str, path: &str) -> Result<String, String> {
    let addr: SocketAddr = addr
        .parse()
        .map_err(|err| format!("dirección HTTP inválida: {err}"))?;
    let mut stream = TcpStream::connect_timeout(&addr, LHM_HTTP_TIMEOUT)
        .map_err(|err| format!("conexión rechazada: {err}"))?;
    stream
        .set_read_timeout(Some(LHM_HTTP_TIMEOUT))
        .map_err(|err| format!("timeout de lectura: {err}"))?;
    stream
        .set_write_timeout(Some(LHM_HTTP_TIMEOUT))
        .map_err(|err| format!("timeout de escritura: {err}"))?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .map_err(|err| format!("escritura HTTP: {err}"))?;

    let mut raw = Vec::with_capacity(64 * 1024);
    let mut chunk = [0u8; 8192];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > LHM_HTTP_MAX_BYTES {
                    return Err("respuesta HTTP demasiado grande".into());
                }
                raw.extend_from_slice(&chunk[..n]);
                // Stop as soon as a Content-Length body is complete instead of
                // relying on the server closing the connection.
                if let Some((head, body)) = split_http_head(&raw) {
                    if let Ok(head) = std::str::from_utf8(head) {
                        if let Some(len) = header_value(head, "content-length")
                            .and_then(|value| value.parse::<usize>().ok())
                        {
                            if body.len() >= len {
                                break;
                            }
                        }
                    }
                }
            }
            Err(err) => return Err(format!("lectura HTTP: {err}")),
        }
    }

    let body = parse_http_response(&raw)?;
    String::from_utf8(body).map_err(|err| format!("respuesta HTTP no UTF-8: {err}"))
}

fn split_http_head(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    raw.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| (&raw[..pos], &raw[pos + 4..]))
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then_some(value.trim())
    })
}

fn parse_http_response(raw: &[u8]) -> Result<Vec<u8>, String> {
    let Some((head, body)) = split_http_head(raw) else {
        return Err("respuesta HTTP incompleta".into());
    };
    let head = std::str::from_utf8(head).map_err(|_| "cabeceras HTTP no UTF-8".to_string())?;
    let status = head
        .split("\r\n")
        .next()
        .ok_or_else(|| "respuesta HTTP vacía".to_string())?;
    let code = status
        .split_whitespace()
        .nth(1)
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| format!("estado HTTP inválido: {status}"))?;
    if code != 200 {
        return Err(format!("HTTP {code}"));
    }
    let chunked = header_value(head, "transfer-encoding")
        .map(|value| value.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    if chunked {
        return decode_chunked_body(body);
    }
    if let Some(len) =
        header_value(head, "content-length").and_then(|value| value.parse::<usize>().ok())
    {
        if body.len() < len {
            return Err("cuerpo HTTP incompleto".into());
        }
        return Ok(body[..len].to_vec());
    }
    Ok(body.to_vec())
}

fn decode_chunked_body(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = data.windows(2).position(|window| window == b"\r\n") else {
            return Err("chunk HTTP incompleto".into());
        };
        let line = std::str::from_utf8(&data[..line_end])
            .map_err(|_| "tamaño de chunk no UTF-8".to_string())?;
        let size = usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
            .map_err(|_| format!("tamaño de chunk inválido: {line}"))?;
        data = &data[line_end + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err("chunk HTTP truncado".into());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

/// One leaf sensor flattened from LibreHardwareMonitor's `/data.json` tree.
#[derive(Debug, Clone, PartialEq)]
pub struct LhmSensor {
    pub identifier: String,
    pub name: String,
    pub sensor_type: String,
    pub value: f64,
}

/// Pure parser for LibreHardwareMonitor >= 0.9.5 `/data.json`.
///
/// The document is a tree (`Children`) where sensor leaves carry `SensorId`
/// (same identifier the WMI provider uses), `Type` (`SensorType`), `Text`
/// (name) and formatted `Value` / `RawValue` strings such as `"55.0 °C"`.
/// `RawValue` is preferred because it keeps the raw unit (e.g. Celsius even
/// when the LHM UI is set to Fahrenheit).
pub fn parse_lhm_data_json(body: &str) -> Result<Vec<LhmSensor>, String> {
    let root: serde_json::Value =
        serde_json::from_str(body).map_err(|err| format!("JSON inválido: {err}"))?;
    let mut sensors = Vec::new();
    collect_lhm_json_sensors(&root, &mut sensors);
    Ok(sensors)
}

fn collect_lhm_json_sensors(node: &serde_json::Value, out: &mut Vec<LhmSensor>) {
    if let Some(children) = node.get("Children").and_then(serde_json::Value::as_array) {
        for child in children {
            collect_lhm_json_sensors(child, out);
        }
    }
    let Some(identifier) = node
        .get("SensorId")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return;
    };
    let Some(sensor_type) = node
        .get("Type")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
    else {
        return;
    };
    let value = node
        .get("RawValue")
        .and_then(serde_json::Value::as_str)
        .and_then(parse_lhm_number)
        .or_else(|| {
            node.get("Value")
                .and_then(serde_json::Value::as_str)
                .and_then(parse_lhm_number)
        });
    let Some(value) = value else {
        return;
    };
    let name = node
        .get("Text")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .trim()
        .to_string();
    out.push(LhmSensor {
        identifier: identifier.to_string(),
        name,
        sensor_type: sensor_type.to_string(),
        value,
    });
}

/// Extracts the leading number from a formatted LibreHardwareMonitor value
/// (`"55.0 °C"`, comma decimal `"3,9 W"`, `"3913 RPM"`). `"-"` means the
/// sensor had no value.
pub fn parse_lhm_number(raw: &str) -> Option<f64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return None;
    }
    let mut token = String::new();
    let mut seen_digit = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_digit() {
            seen_digit = true;
            token.push(ch);
        } else if matches!(ch, '.' | ',') {
            token.push(ch);
        } else if matches!(ch, '+' | '-')
            && (token.is_empty() || token.ends_with('e') || token.ends_with('E'))
        {
            token.push(ch);
        } else if matches!(ch, 'e' | 'E') && seen_digit {
            token.push(ch);
        } else {
            break;
        }
    }
    if !seen_digit {
        return None;
    }
    let normalized = if token.contains('.') && token.contains(',') {
        token.replace(',', "")
    } else if token.matches(',').count() == 1 {
        token.replace(',', ".")
    } else {
        token.replace(',', "")
    };
    let value: f64 = normalized.parse().ok()?;
    value.is_finite().then_some(value)
}

// ---------------------------------------------------------------------------
// LibreHardwareMonitor sensor classification (shared by WMI and HTTP)
// ---------------------------------------------------------------------------

fn string_field(row: &HashMap<String, Variant>, key: &str) -> Option<String> {
    match row.get(key)? {
        Variant::String(value) => Some(value.clone()),
        _ => None,
    }
}

fn number_field(row: &HashMap<String, Variant>, key: &str) -> Option<f64> {
    let value = match row.get(key)? {
        Variant::R4(v) => f64::from(*v),
        Variant::R8(v) => *v,
        Variant::I1(v) => f64::from(*v),
        Variant::I2(v) => f64::from(*v),
        Variant::I4(v) => f64::from(*v),
        Variant::I8(v) => *v as f64,
        Variant::UI1(v) => f64::from(*v),
        Variant::UI2(v) => f64::from(*v),
        Variant::UI4(v) => f64::from(*v),
        Variant::UI8(v) => *v as f64,
        _ => return None,
    };
    value.is_finite().then_some(value)
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn is_storage_identifier(identifier: &str) -> bool {
    identifier.starts_with("/hdd/")
        || identifier.starts_with("/ssd/")
        || identifier.starts_with("/nvme/")
}

fn max_temp(values: &[f64]) -> Option<f64> {
    values
        .iter()
        .copied()
        .filter(|v| v.is_finite())
        .fold(None, |acc: Option<f64>, v| match acc {
            Some(current) if current >= v => Some(current),
            _ => Some(v),
        })
        .map(|v| (v * 10.0).round() / 10.0)
}

/// Rejects readings that hardware monitor providers use as sentinels for a
/// missing or failed read (for example 0 °C on laptops without a working EC
/// driver) and values outside physically plausible ranges.
fn valid_sensor_value(sensor_type: &str, value: f64) -> bool {
    if !value.is_finite() {
        return false;
    }
    match sensor_type {
        "Temperature" => valid_temperature(value).is_some(),
        "Fan" => value > 0.0 && value < 20_000.0,
        "Clock" => value > 0.0 && value <= 10_000.0,
        "Voltage" => value > 0.0 && value <= 30.0,
        "Load" | "Level" => (0.0..=100.0).contains(&value),
        "Power" => value.abs() <= 1_000.0,
        "Energy" => (0.0..=1_000_000.0).contains(&value),
        _ => true,
    }
}

/// Temperatures of 0 °C or below (and implausible values above 150 °C) are
/// treated as missing readings rather than real data.
pub(crate) fn valid_temperature(value: f64) -> Option<f64> {
    (value.is_finite() && value > 0.0 && value <= 150.0).then_some(value)
}

/// Curated extra sensors persisted for multi-day audits (key, label, unit).
/// Matched by LibreHardwareMonitor identifier prefix, sensor type and name so
/// they work across Intel/AMD CPUs, Intel/NVIDIA GPUs, batteries and disks.
fn classify_extra(
    identifier: &str,
    name: &str,
    sensor_type: &str,
) -> Option<(&'static str, &'static str, &'static str)> {
    let cpu = identifier.starts_with("/intelcpu/") || identifier.starts_with("/amdcpu/");
    let gpu = identifier.starts_with("/gpu");
    let battery = identifier.starts_with("/battery/");
    let storage = is_storage_identifier(identifier);
    match (sensor_type, cpu, gpu, battery, storage, name) {
        ("Power", true, _, _, _, "CPU Package") => {
            Some(("cpu_package_power_w", "CPU Package Power", "W"))
        }
        ("Power", true, _, _, _, "CPU Platform") => {
            Some(("cpu_platform_power_w", "CPU Platform Power", "W"))
        }
        ("Temperature", true, _, _, _, "CPU Package") => {
            Some(("cpu_package_temp_c", "CPU Package Temp", "°C"))
        }
        ("Clock", true, _, _, _, "CPU Core #1") => {
            Some(("cpu_core_clock_mhz", "CPU Core #1 Clock", "MHz"))
        }
        ("Voltage", true, _, _, _, "CPU Core") => {
            Some(("cpu_core_voltage_v", "CPU Core Voltage", "V"))
        }
        ("Load", _, true, _, _, "D3D 3D") => Some(("gpu_load_pct", "GPU D3D Load", "%")),
        ("Power", _, true, _, _, "GPU Power") => Some(("gpu_power_w", "GPU Power", "W")),
        ("Level", _, _, true, _, "Charge Level") => {
            Some(("battery_charge_pct", "Battery Charge", "%"))
        }
        ("Level", _, _, true, _, "Degradation Level") => {
            Some(("battery_degradation_pct", "Battery Degradation", "%"))
        }
        ("Energy", _, _, true, _, "Designed Capacity") => {
            Some(("battery_designed_mwh", "Battery Design Capacity", "mWh"))
        }
        ("Energy", _, _, true, _, "Fully-Charged Capacity") => {
            Some(("battery_fully_charged_mwh", "Battery Full Capacity", "mWh"))
        }
        ("Energy", _, _, true, _, "Remaining Capacity") => {
            Some(("battery_remaining_mwh", "Battery Remaining", "mWh"))
        }
        ("Power", _, _, true, _, "Charge/Discharge Rate") => {
            Some(("battery_power_w", "Battery Power", "W"))
        }
        ("Voltage", _, _, true, _, "Voltage") => {
            Some(("battery_voltage_v", "Battery Voltage", "V"))
        }
        ("Load", _, _, _, true, "Used Space") => Some(("ssd_used_pct", "SSD Used Space", "%")),
        ("Load", _, _, _, true, "Total Activity") => {
            Some(("ssd_activity_pct", "SSD Activity", "%"))
        }
        _ => None,
    }
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

/// Maps flattened LibreHardwareMonitor sensors into CPU temp, SSD temp, fan
/// RPM and the curated extra sensors. Pure function so classification can be
/// tested with fixtures from either provider (WMI rows or `/data.json`).
pub fn parse_lhm_sensors(sensors: &[LhmSensor]) -> SensorReading {
    let mut cpu_temps: Vec<f64> = Vec::new();
    let mut ssd_temps: Vec<f64> = Vec::new();
    let mut fans: Vec<f64> = Vec::new();
    let mut extras: Vec<ExtraSensor> = Vec::new();

    for sensor in sensors {
        let value = sensor.value;
        if !value.is_finite() {
            continue;
        }
        if !valid_sensor_value(&sensor.sensor_type, value) {
            continue;
        }
        if let Some((key, label, unit)) =
            classify_extra(&sensor.identifier, &sensor.name, &sensor.sensor_type)
        {
            if !extras.iter().any(|existing| existing.key == key) {
                extras.push(ExtraSensor {
                    key: key.to_string(),
                    name: label.to_string(),
                    sensor_type: sensor.sensor_type.clone(),
                    unit: unit.to_string(),
                    value: round3(value),
                });
            }
        }

        let name = sensor.name.to_ascii_lowercase();
        match sensor.sensor_type.as_str() {
            "Temperature" => {
                if is_storage_identifier(&sensor.identifier)
                    || contains_any(&name, &["ssd", "nvme", "drive", "disk", "hdd"])
                {
                    // LibreHardwareMonitor reports NVMe limits as temperature sensors.
                    if name == "warning temperature" || name == "critical temperature" {
                        continue;
                    }
                    ssd_temps.push(value);
                } else if contains_any(
                    &name,
                    &["cpu", "package", "tctl", "tdie", "core", "ccd", "soc"],
                ) {
                    cpu_temps.push(value);
                }
            }
            "Fan" => fans.push(value),
            _ => {}
        }
    }

    extras.sort_by(|a, b| a.key.cmp(&b.key));
    SensorReading {
        cpu_temp_c: max_temp(&cpu_temps),
        ssd_temp_c: max_temp(&ssd_temps),
        fan_rpm: fans
            .into_iter()
            .fold(None, |acc: Option<f64>, v| match acc {
                Some(current) if current >= v => Some(current),
                _ => Some(v),
            })
            .map(|v| v.round()),
        extras,
    }
}

/// Maps LibreHardwareMonitor `Sensor` WMI rows (<= 0.9.4) into CPU temp, SSD
/// temp, fan RPM and the curated extra sensors. Pure function so
/// classification can be tested with fixtures.
pub fn parse_lhm_rows(rows: &[HashMap<String, Variant>]) -> SensorReading {
    let sensors: Vec<LhmSensor> = rows
        .iter()
        .filter_map(|row| {
            let sensor_type = string_field(row, "SensorType")?;
            let value = number_field(row, "Value")?;
            let name = string_field(row, "Name").unwrap_or_default();
            let identifier = string_field(row, "Identifier").unwrap_or_default();
            Some(LhmSensor {
                identifier,
                name,
                sensor_type,
                value,
            })
        })
        .collect();
    parse_lhm_sensors(&sensors)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name: &str, sensor_type: &str, value: Variant) -> HashMap<String, Variant> {
        let mut map = HashMap::new();
        map.insert("Name".into(), Variant::String(name.into()));
        map.insert("SensorType".into(), Variant::String(sensor_type.into()));
        map.insert("Value".into(), value);
        map
    }

    #[test]
    fn classifies_cpu_ssd_and_fan_sensors() {
        let rows = vec![
            row("CPU Package", "Temperature", Variant::R4(71.5)),
            row("Core (Tctl/Tdie)", "Temperature", Variant::R4(74.0)),
            row("GPU Core", "Temperature", Variant::R4(60.0)),
            row("NVMe SSD 1", "Temperature", Variant::R4(48.25)),
            row("HDD", "Temperature", Variant::R4(41.0)),
            row("CPU Fan", "Fan", Variant::R4(1450.0)),
            row("GPU Fan", "Fan", Variant::R4(1200.0)),
            row("CPU Fan", "Control", Variant::R4(50.0)),
        ];
        let reading = parse_lhm_rows(&rows);
        assert_eq!(reading.cpu_temp_c, Some(74.0));
        assert_eq!(reading.ssd_temp_c, Some(48.3));
        assert_eq!(reading.fan_rpm, Some(1450.0));
        assert!(reading.is_available());
    }

    #[test]
    fn ignores_unrelated_controls_out_of_range_values_and_missing_fields() {
        let mut no_type = HashMap::new();
        no_type.insert("Name".into(), Variant::String("CPU".into()));
        no_type.insert("Value".into(), Variant::R4(80.0));
        let rows = vec![
            row("CPU Total", "Load", Variant::R4(95.0)),
            row("Bogus CPU", "Temperature", Variant::R4(-5.0)),
            row("Bogus CPU 2", "Temperature", Variant::R4(500.0)),
            row("Fan #1", "Fan", Variant::R4(0.0)),
            no_type,
        ];
        let reading = parse_lhm_rows(&rows);
        assert_eq!(reading, SensorReading::default());
        assert!(!reading.is_available());
    }

    fn row_with_id(
        name: &str,
        sensor_type: &str,
        identifier: &str,
        value: Variant,
    ) -> HashMap<String, Variant> {
        let mut map = row(name, sensor_type, value);
        map.insert("Identifier".into(), Variant::String(identifier.into()));
        map
    }

    #[test]
    fn rejects_zero_temperatures_and_zero_clock_extras() {
        let rows = vec![
            row_with_id(
                "CPU Package",
                "Temperature",
                "/intelcpu/0/temperature/6",
                Variant::R4(0.0),
            ),
            row_with_id(
                "CPU Package",
                "Temperature",
                "/intelcpu/0/temperature/6",
                Variant::R4(-1.0),
            ),
            row_with_id(
                "CPU Package",
                "Temperature",
                "/intelcpu/0/temperature/6",
                Variant::R4(150.1),
            ),
            row_with_id("CPU Package", "Power", "/intelcpu/0/power/0", Variant::R4(12.0)),
            row_with_id("CPU Core #1", "Clock", "/intelcpu/0/clock/1", Variant::R4(0.0)),
            row("CPU Fan", "Fan", Variant::R4(0.0)),
        ];
        let reading = parse_lhm_rows(&rows);
        assert_eq!(
            reading.cpu_temp_c, None,
            "0 °C and out-of-range temperatures must be rejected"
        );
        assert_eq!(reading.fan_rpm, None);
        let keys: Vec<&str> = reading.extras.iter().map(|e| e.key.as_str()).collect();
        assert!(!keys.contains(&"cpu_package_temp_c"));
        assert!(!keys.contains(&"cpu_core_clock_mhz"));
        assert!(keys.contains(&"cpu_package_power_w"));
    }

    #[test]
    fn valid_temperature_rejects_zero_and_out_of_range_boundaries() {
        assert_eq!(valid_temperature(0.0), None);
        assert_eq!(valid_temperature(-0.1), None);
        assert_eq!(valid_temperature(0.1), Some(0.1));
        assert_eq!(valid_temperature(150.0), Some(150.0));
        assert_eq!(valid_temperature(150.1), None);
        assert_eq!(valid_temperature(f64::NAN), None);
    }

    #[test]
    fn classifies_curated_extra_sensors_by_identifier() {
        let rows = vec![
            row_with_id(
                "CPU Package",
                "Power",
                "/intelcpu/0/power/0",
                Variant::R4(10.456),
            ),
            row_with_id(
                "CPU Platform",
                "Power",
                "/intelcpu/0/power/4",
                Variant::R4(20.2),
            ),
            row_with_id(
                "CPU Package",
                "Temperature",
                "/intelcpu/0/temperature/6",
                Variant::R4(66.0),
            ),
            row_with_id(
                "CPU Core #1",
                "Clock",
                "/intelcpu/0/clock/1",
                Variant::R4(3830.4),
            ),
            row_with_id(
                "CPU Core",
                "Voltage",
                "/intelcpu/0/voltage/0",
                Variant::R4(0.985),
            ),
            row_with_id(
                "D3D 3D",
                "Load",
                "/gpu-intel-integrated/abc/load/3",
                Variant::R4(1.7),
            ),
            row_with_id(
                "GPU Power",
                "Power",
                "/gpu-intel-integrated/abc/power/0",
                Variant::R4(0.085),
            ),
            row_with_id(
                "Charge Level",
                "Level",
                "/battery/DELL-PG8YJ21%00_1/level/0",
                Variant::R4(100.0),
            ),
            row_with_id(
                "Degradation Level",
                "Level",
                "/battery/DELL-PG8YJ21%00_1/level/1",
                Variant::R4(36.64),
            ),
            row_with_id(
                "Designed Capacity",
                "Energy",
                "/battery/DELL-PG8YJ21%00_1/energy/0",
                Variant::R4(40466.0),
            ),
            row_with_id(
                "Fully-Charged Capacity",
                "Energy",
                "/battery/DELL-PG8YJ21%00_1/energy/1",
                Variant::R4(25639.0),
            ),
            row_with_id(
                "Remaining Capacity",
                "Energy",
                "/battery/DELL-PG8YJ21%00_1/energy/2",
                Variant::R4(25639.0),
            ),
            row_with_id(
                "Charge/Discharge Rate",
                "Power",
                "/battery/DELL-PG8YJ21%00_1/power/0",
                Variant::R4(0.0),
            ),
            row_with_id(
                "Voltage",
                "Voltage",
                "/battery/DELL-PG8YJ21%00_1/voltage/0",
                Variant::R4(11.927),
            ),
            row_with_id("Used Space", "Load", "/hdd/0/load/0", Variant::R4(78.69)),
            row_with_id(
                "Total Activity",
                "Load",
                "/hdd/0/load/33",
                Variant::R4(1.39),
            ),
            row_with_id(
                "Bus Speed",
                "Clock",
                "/intelcpu/0/clock/0",
                Variant::R4(100.8),
            ),
            row_with_id("Used Space", "Load", "/nic/x/load/0", Variant::R4(50.0)),
        ];
        let reading = parse_lhm_rows(&rows);
        let keys: Vec<&str> = reading.extras.iter().map(|s| s.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "battery_charge_pct",
                "battery_degradation_pct",
                "battery_designed_mwh",
                "battery_fully_charged_mwh",
                "battery_power_w",
                "battery_remaining_mwh",
                "battery_voltage_v",
                "cpu_core_clock_mhz",
                "cpu_core_voltage_v",
                "cpu_package_power_w",
                "cpu_package_temp_c",
                "cpu_platform_power_w",
                "gpu_load_pct",
                "gpu_power_w",
                "ssd_activity_pct",
                "ssd_used_pct",
            ],
            "sorted curated keys; unrelated sensors excluded"
        );
        let get = |key: &str| reading.extras.iter().find(|s| s.key == key).expect(key);
        assert_eq!(get("cpu_package_power_w").value, 10.456);
        assert_eq!(get("cpu_package_power_w").unit, "W");
        assert_eq!(get("cpu_package_temp_c").value, 66.0);
        assert_eq!(get("gpu_power_w").value, 0.085);
        assert_eq!(get("battery_remaining_mwh").value, 25639.0);
        assert_eq!(get("battery_designed_mwh").value, 40466.0);
        assert_eq!(get("battery_fully_charged_mwh").value, 25639.0);
        assert_eq!(get("battery_degradation_pct").value, 36.64);
        assert_eq!(get("ssd_used_pct").value, 78.69);
        // CPU Package temperature also feeds the regular cpu_temp_c field.
        assert_eq!(reading.cpu_temp_c, Some(66.0));
    }

    #[test]
    fn storage_temperature_and_0_9_6_ssd_identifier_are_classified() {
        let rows = vec![
            row_with_id(
                "Temperature",
                "Temperature",
                "/ssd/0/temperature/0",
                Variant::R4(39.0),
            ),
            row_with_id(
                "Temperature",
                "Temperature",
                "/hdd/1/temperature/0",
                Variant::R4(42.0),
            ),
            row_with_id("Used Space", "Load", "/ssd/0/load/30", Variant::R4(15.6)),
            row_with_id("Used Space", "Load", "/hdd/1/load/30", Variant::R4(20.2)),
            row_with_id("Total Activity", "Load", "/ssd/0/load/53", Variant::R4(1.5)),
        ];
        let reading = parse_lhm_rows(&rows);
        assert_eq!(reading.ssd_temp_c, Some(42.0));
        let get = |key: &str| reading.extras.iter().find(|s| s.key == key).expect(key);
        assert_eq!(get("ssd_used_pct").value, 15.6);
        assert_eq!(get("ssd_activity_pct").value, 1.5);
    }

    #[test]
    fn nvme_temperature_excludes_limits_but_keeps_hot_readings() {
        let temperature = |index, name: &str, value| LhmSensor {
            identifier: format!("/nvme/0/temperature/{index}"),
            name: name.into(),
            sensor_type: "Temperature".into(),
            value,
        };
        let sensors = [
            temperature(0, "Composite Temperature", 47.0),
            temperature(10, "Warning Temperature", 82.0),
            temperature(11, "Critical Temperature", 89.0),
        ];
        assert_eq!(parse_lhm_sensors(&sensors).ssd_temp_c, Some(47.0));
        assert_eq!(parse_lhm_sensors(&sensors[1..]).ssd_temp_c, None);

        let hot = [temperature(0, "Composite Temperature", 89.0)];
        assert_eq!(parse_lhm_sensors(&hot).ssd_temp_c, Some(89.0));
    }

    #[test]
    fn parses_formatted_lhm_numbers_with_dot_or_comma_decimals() {
        assert_eq!(parse_lhm_number("55.0 °C"), Some(55.0));
        assert_eq!(parse_lhm_number("3,9 W"), Some(3.9));
        assert_eq!(parse_lhm_number("1,234.5 MHz"), Some(1234.5));
        assert_eq!(parse_lhm_number("-5.0 °C"), Some(-5.0));
        assert_eq!(parse_lhm_number("3913 RPM"), Some(3913.0));
        assert_eq!(parse_lhm_number("0 RPM"), Some(0.0));
        assert_eq!(parse_lhm_number("-"), None);
        assert_eq!(parse_lhm_number(""), None);
        assert_eq!(parse_lhm_number("N/A"), None);
        assert_eq!(parse_lhm_number("NaN"), None);
    }

    const LHM_096_FIXTURE: &str = r#"{
      "id": 0, "Text": "Sensor", "Min": "Min", "Value": "Value", "Max": "Max",
      "ImageURL": "", "Children": [{
        "id": 1, "Text": "PC", "Min": "", "Value": "", "Max": "", "ImageURL": "images_icon/computer.png",
        "Children": [
          {"id": 2, "Text": "Nuvoton NCT6776F", "Min": "", "Value": "", "Max": "",
           "HardwareId": "/lpc/nct6776f/0", "ImageURL": "images_icon/chip.png", "Children": [
            {"id": 3, "Text": "Temperature #1", "Min": "37.5 °C", "Value": "37.5 °C", "Max": "37.5 °C",
             "SensorId": "/lpc/nct6776f/0/temperature/1", "Type": "Temperature",
             "RawMin": "37.5 °C", "RawValue": "37.5 °C", "RawMax": "37.5 °C", "Children": []},
            {"id": 4, "Text": "Fan #1", "Min": "3890 RPM", "Value": "3913 RPM", "Max": "3913 RPM",
             "SensorId": "/lpc/nct6776f/0/fan/0", "Type": "Fan",
             "RawMin": "3890 RPM", "RawValue": "3913 RPM", "RawMax": "3913 RPM", "Children": []},
            {"id": 5, "Text": "Fan #4", "Min": "0 RPM", "Value": "0 RPM", "Max": "0 RPM",
             "SensorId": "/lpc/nct6776f/0/fan/3", "Type": "Fan",
             "RawMin": "0 RPM", "RawValue": "0 RPM", "RawMax": "0 RPM", "Children": []},
            {"id": 6, "Text": "CMOS Battery", "Min": "3.280 V", "Value": "3.280 V", "Max": "3.280 V",
             "SensorId": "/lpc/nct6776f/0/voltage/8", "Type": "Voltage",
             "RawMin": "3.280 V", "RawValue": "3.280 V", "RawMax": "3.280 V", "Children": []}
          ]},
          {"id": 10, "Text": "Intel Core i5-3475S", "Min": "", "Value": "", "Max": "",
           "HardwareId": "/intelcpu/0", "ImageURL": "images_icon/cpu.png", "Children": [
            {"id": 11, "Text": "CPU Package", "Min": "30.0 °C", "Value": "51.0 °C", "Max": "70.0 °C",
             "SensorId": "/intelcpu/0/temperature/6", "Type": "Temperature",
             "RawMin": "30.0 °C", "RawValue": "51.0 °C", "RawMax": "70.0 °C", "Children": []},
            {"id": 12, "Text": "Core Max", "Min": "28.0 °C", "Value": "47.0 °C", "Max": "66.0 °C",
             "SensorId": "/intelcpu/0/temperature/0", "Type": "Temperature",
             "RawMin": "28.0 °C", "RawValue": "47.0 °C", "RawMax": "66.0 °C", "Children": []},
            {"id": 13, "Text": "CPU Package", "Min": "10.0 W", "Value": "31.9 W", "Max": "48.0 W",
             "SensorId": "/intelcpu/0/power/0", "Type": "Power",
             "RawMin": "10.0 W", "RawValue": "31.9 W", "RawMax": "48.0 W", "Children": []},
            {"id": 14, "Text": "CPU Core #1", "Min": "800.0 MHz", "Value": "3192.7 MHz", "Max": "3292.5 MHz",
             "SensorId": "/intelcpu/0/clock/1", "Type": "Clock",
             "RawMin": "800.0 MHz", "RawValue": "3192.7 MHz", "RawMax": "3292.5 MHz", "Children": []},
            {"id": 15, "Text": "CPU Core", "Min": "0.700 V", "Value": "1.006 V", "Max": "1.100 V",
             "SensorId": "/intelcpu/0/voltage/0", "Type": "Voltage",
             "RawMin": "0.700 V", "RawValue": "1.006 V", "RawMax": "1.100 V", "Children": []}
          ]},
          {"id": 20, "Text": "MicroFrom 1TB SATA3 SSD", "Min": "", "Value": "", "Max": "",
           "HardwareId": "/ssd/0", "ImageURL": "images_icon/hdd.png", "Children": [
            {"id": 21, "Text": "Temperature", "Min": "38.0 °C", "Value": "39.0 °C", "Max": "45.0 °C",
             "SensorId": "/ssd/0/temperature/0", "Type": "Temperature",
             "RawMin": "38.0 °C", "RawValue": "39.0 °C", "RawMax": "45.0 °C", "Children": []},
            {"id": 22, "Text": "Used Space", "Min": "15.6 %", "Value": "15.6 %", "Max": "15.6 %",
             "SensorId": "/ssd/0/load/30", "Type": "Load",
             "RawMin": "15.6 %", "RawValue": "15.6 %", "RawMax": "15.6 %", "Children": []},
            {"id": 23, "Text": "Total Activity", "Min": "0.0 %", "Value": "0.0 %", "Max": "8.0 %",
             "SensorId": "/ssd/0/load/53", "Type": "Load",
             "RawMin": "0.0 %", "RawValue": "0.0 %", "RawMax": "8.0 %", "Children": []}
          ]},
          {"id": 30, "Text": "ST500DM002", "Min": "", "Value": "", "Max": "",
           "HardwareId": "/hdd/1", "ImageURL": "images_icon/hdd.png", "Children": [
            {"id": 31, "Text": "Temperature", "Min": "41.0 °C", "Value": "42.0 °C", "Max": "44.0 °C",
             "SensorId": "/hdd/1/temperature/0", "Type": "Temperature",
             "RawMin": "41.0 °C", "RawValue": "42.0 °C", "RawMax": "44.0 °C", "Children": []},
            {"id": 32, "Text": "Used Space", "Min": "20.2 %", "Value": "20.2 %", "Max": "20.2 %",
             "SensorId": "/hdd/1/load/30", "Type": "Load",
             "RawMin": "20.2 %", "RawValue": "20.2 %", "RawMax": "20.2 %", "Children": []}
          ]},
          {"id": 40, "Text": "Intel HD Graphics", "Min": "", "Value": "", "Max": "",
           "HardwareId": "/gpu-intel-integrated/0", "ImageURL": "images_icon/intel.png", "Children": [
            {"id": 41, "Text": "D3D 3D", "Min": "0.0 %", "Value": "12.5 %", "Max": "40.0 %",
             "SensorId": "/gpu-intel-integrated/0/load/3", "Type": "Load",
             "RawMin": "0.0 %", "RawValue": "12.5 %", "RawMax": "40.0 %", "Children": []},
            {"id": 42, "Text": "GPU Power", "Min": "0.5 W", "Value": "1,4 W", "Max": "5.0 W",
             "SensorId": "/gpu-intel-integrated/0/power/0", "Type": "Power",
             "RawMin": "0.5 W", "RawValue": "1,4 W", "RawMax": "5.0 W", "Children": []}
          ]},
          {"id": 50, "Text": "Battery", "Min": "", "Value": "", "Max": "",
           "HardwareId": "/battery/BAT0", "ImageURL": "images_icon/battery.png", "Children": [
            {"id": 51, "Text": "Charge Level", "Min": "50.0 %", "Value": "80.0 %", "Max": "100.0 %",
             "SensorId": "/battery/BAT0/level/0", "Type": "Level",
             "RawMin": "50.0 %", "RawValue": "80.0 %", "RawMax": "100.0 %", "Children": []}
          ]}
        ]
      }]
    }"#;

    #[test]
    fn parses_lhm_0_9_6_http_tree_into_same_sensor_model() {
        let sensors = parse_lhm_data_json(LHM_096_FIXTURE).expect("valid fixture");
        let reading = parse_lhm_sensors(&sensors);
        assert_eq!(reading.cpu_temp_c, Some(51.0));
        assert_eq!(reading.ssd_temp_c, Some(42.0));
        assert_eq!(reading.fan_rpm, Some(3913.0));
        let get = |key: &str| reading.extras.iter().find(|s| s.key == key).expect(key);
        assert_eq!(get("cpu_package_temp_c").value, 51.0);
        assert_eq!(get("cpu_package_power_w").value, 31.9);
        assert_eq!(get("cpu_core_clock_mhz").value, 3192.7);
        assert_eq!(get("cpu_core_voltage_v").value, 1.006);
        assert_eq!(get("gpu_load_pct").value, 12.5);
        assert_eq!(get("gpu_power_w").value, 1.4, "comma decimal separator");
        assert_eq!(get("battery_charge_pct").value, 80.0);
        assert_eq!(get("ssd_used_pct").value, 15.6, "/ssd/ identifier curated");
        assert_eq!(get("ssd_activity_pct").value, 0.0);
        // CMOS battery voltage is not a curated sensor.
        assert!(!reading.extras.iter().any(|s| s.key.contains("cmos")));
    }

    #[test]
    fn http_parser_falls_back_to_value_and_skips_empty_values() {
        let body = r#"{"Text":"Sensor","Children":[{"Text":"Sensor","Children":[
          {"Text":"CPU Package","SensorId":"/intelcpu/0/power/0","Type":"Power","RawValue":"-","Value":"3,9 W","Children":[]},
          {"Text":"CPU Package","SensorId":"/intelcpu/0/temperature/6","Type":"Temperature","RawValue":"","Value":"-","Children":[]},
          {"Text":"Broken","SensorId":"/intelcpu/0/clock/1","Type":"Clock","Children":[]}
        ]}]}"#;
        let sensors = parse_lhm_data_json(body).expect("valid JSON");
        assert_eq!(sensors.len(), 1);
        assert_eq!(sensors[0].identifier, "/intelcpu/0/power/0");
        assert_eq!(sensors[0].value, 3.9);
        let reading = parse_lhm_sensors(&sensors);
        assert_eq!(reading.extras.len(), 1);
        assert_eq!(reading.extras[0].key, "cpu_package_power_w");
        assert_eq!(reading.extras[0].value, 3.9);
        assert_eq!(reading.cpu_temp_c, None);
    }

    #[test]
    fn malformed_json_and_unrelated_documents_are_rejected_or_empty() {
        assert!(parse_lhm_data_json("not json").is_err());
        assert_eq!(parse_lhm_data_json("{}").unwrap().len(), 0);
        assert_eq!(parse_lhm_data_json(r#"{"Children":[]}"#).unwrap().len(), 0);
    }

    #[test]
    fn parses_http_responses_with_content_length_and_chunked_bodies() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\n\r\n{\"sensors\":[]}EXTRA";
        assert_eq!(parse_http_response(plain).unwrap(), b"{\"sensors\":[]}");

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n6\r\n:12345\r\n1\r\n}\r\n0\r\n\r\n";
        assert_eq!(parse_http_response(chunked).unwrap(), b"{\"a\":12345}");

        let unauthorized = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
        assert!(
            parse_http_response(unauthorized)
                .unwrap_err()
                .contains("401")
        );
        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\n").is_err());
        let short = b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n{}";
        assert!(parse_http_response(short).is_err());
    }

    #[test]
    fn provider_names_and_codes_round_trip() {
        for provider in [
            SensorProvider::None,
            SensorProvider::Helper,
            SensorProvider::Wmi,
            SensorProvider::Http,
            SensorProvider::Acpi,
        ] {
            assert_eq!(SensorProvider::from_code(provider.code()), provider);
        }
        assert_eq!(SensorProvider::Helper.as_str(), "helper");
        assert_eq!(SensorProvider::Wmi.as_str(), "wmi");
        assert_eq!(SensorProvider::Http.as_str(), "http");
        assert_eq!(SensorProvider::Acpi.as_str(), "acpi");
        assert_eq!(SensorProvider::None.as_str(), "none");
        assert_eq!(SensorProvider::from_code(255), SensorProvider::None);
    }

    #[test]
    fn missing_provider_handle_reports_empty_without_error() {
        let handle = SensorHandle::disabled();
        let reading = handle.latest();
        assert_eq!(reading, SensorReading::default());
        assert_eq!(handle.provider(), SensorProvider::None);
    }

    #[test]
    #[ignore = "consulta WMI/HTTP real; ejecutar manualmente con --ignored en la laptop"]
    fn live_probe_does_not_panic() {
        if let Some(provider) = ActiveProvider::connect() {
            println!(
                "lectura real ({}): {:?}",
                provider.kind().as_str(),
                provider.read()
            );
        } else {
            println!("sin proveedor de sensores disponible (fallback esperado)");
        }
    }

    #[test]
    #[ignore = "consulta HTTP real; ejecutar manualmente con --ignored contra LHM >= 0.9.5"]
    fn live_http_probe_does_not_panic() {
        match fetch_lhm_sensors() {
            Ok(sensors) => println!(
                "LHM HTTP: {} sensores, lectura: {:?}",
                sensors.len(),
                parse_lhm_sensors(&sensors)
            ),
            Err(err) => println!("LHM HTTP no disponible: {err}"),
        }
    }
}
