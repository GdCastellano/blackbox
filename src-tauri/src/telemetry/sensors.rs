//! Optional hardware sensors through WMI.
//!
//! A dedicated worker thread (COM/WMI connections are thread-bound) probes:
//!   1. `ROOT\LibreHardwareMonitor` (`SELECT Name, SensorType, Value FROM Sensor`)
//!      when LibreHardwareMonitor is running and exposing its WMI provider;
//!   2. otherwise `ROOT\WMI` -> `MSAcpi_ThermalZoneTemperature` for ACPI zone
//!      temperatures (often requires elevation and usually has no SSD/fan data).
//!
//! Anything unavailable simply stays `None`; the UI shows the product fallback
//! message, never an error. The collector never blocks on this worker.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use wmi::{Variant, WMIConnection};

use crate::models::{ExtraSensor, SensorReading};

const WMI_RETRY_AFTER: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct SensorHandle {
    latest: Arc<Mutex<SensorReading>>,
    stop: Arc<AtomicBool>,
}

impl SensorHandle {
    /// No worker thread; always reports all sensors absent.
    pub fn disabled() -> Self {
        Self {
            latest: Arc::new(Mutex::new(SensorReading::default())),
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Starts the sensor worker. On spawn failure it degrades to an empty
    /// handle (fallback message in the UI).
    pub fn spawn(interval: Duration) -> Self {
        let latest = Arc::new(Mutex::new(SensorReading::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let latest_thread = Arc::clone(&latest);
        let stop_thread = Arc::clone(&stop);
        let handle = Self { latest, stop };
        match thread::Builder::new()
            .name("blackbox-sensors".into())
            .spawn(move || worker_loop(interval, latest_thread, stop_thread))
        {
            Ok(_) => handle,
            Err(err) => {
                log::warn!("no se pudo iniciar el hilo de sensores WMI: {err}");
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
}

impl Drop for SensorHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // Deliberately not joining: a slow WMI probe must never delay shutdown.
        // The detached worker observes the flag and exits after its current call.
    }
}

fn worker_loop(interval: Duration, latest: Arc<Mutex<SensorReading>>, stop: Arc<AtomicBool>) {
    let mut provider: Option<SensorProvider> = None;
    let mut next_probe: Instant = Instant::now();

    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }

        if Instant::now() >= next_probe {
            let retry_rich = provider.as_ref().is_none_or(|active| !active.is_rich());
            if retry_rich {
                if let Some(rich) = SensorProvider::connect_rich() {
                    provider = Some(rich);
                } else if provider.is_none() {
                    if let Some(acpi) = WmiProvider::connect_acpi() {
                        log::info!(
                            "sensores: sin helper ni LHM; se intentará ACPI (MSAcpi_ThermalZoneTemperature)"
                        );
                        provider = Some(SensorProvider::Wmi(acpi));
                    }
                }
            }
            next_probe = Instant::now() + WMI_RETRY_AFTER;
        }

        if let Some(active) = &provider {
            match active.read() {
                Some(reading) => {
                    if let Ok(mut guard) = latest.lock() {
                        *guard = reading;
                    }
                }
                None => {
                    // The active provider stopped answering (helper closed,
                    // WMI namespace vanished): clear and retry shortly.
                    log::debug!("sensores: el proveedor activo dejó de responder; reintentando");
                    provider = None;
                    next_probe = Instant::now() + Duration::from_secs(5);
                    if let Ok(mut guard) = latest.lock() {
                        *guard = SensorReading::default();
                    }
                }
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

enum SensorProvider {
    /// BlackBox embedded helper (LibreHardwareMonitorLib 0.9.6 + PawnIO).
    Helper,
    Wmi(WmiProvider),
}

impl SensorProvider {
    fn is_rich(&self) -> bool {
        match self {
            Self::Helper => true,
            Self::Wmi(provider) => provider.is_lhm(),
        }
    }

    fn connect_rich() -> Option<Self> {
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
                    "sensores: helper integrado sin PawnIO; se usa el fallback LHM WMI/ACPI"
                );
            }
        }
        WmiProvider::connect_lhm().map(Self::Wmi)
    }

    fn read(&self) -> Option<SensorReading> {
        match self {
            Self::Helper => {
                crate::telemetry::helper::read_sensor_reading(crate::telemetry::helper::HELPER_PORT)
            }
            Self::Wmi(provider) => provider.read_optional(),
        }
    }
}

enum WmiProvider {
    LibreHardwareMonitor(WMIConnection),
    AcpiThermalZone(WMIConnection),
}

impl WmiProvider {
    fn is_lhm(&self) -> bool {
        matches!(self, Self::LibreHardwareMonitor(_))
    }

    fn connect_lhm() -> Option<Self> {
        match WMIConnection::with_namespace_path("ROOT\\LibreHardwareMonitor") {
            Ok(conn) => {
                log::info!("sensores: proveedor WMI LibreHardwareMonitor detectado");
                Some(Self::LibreHardwareMonitor(conn))
            }
            Err(err) => {
                log::debug!("sensores: LibreHardwareMonitor no disponible: {err}");
                None
            }
        }
    }

    fn connect_acpi() -> Option<Self> {
        match WMIConnection::with_namespace_path("ROOT\\WMI") {
            Ok(conn) => Some(Self::AcpiThermalZone(conn)),
            Err(err) => {
                log::debug!("sensores: namespace ROOT\\WMI no disponible: {err}");
                None
            }
        }
    }

    #[cfg(test)]
    fn connect() -> Option<Self> {
        if let Some(lhm) = Self::connect_lhm() {
            return Some(lhm);
        }
        let acpi = Self::connect_acpi();
        if acpi.is_some() {
            log::info!("sensores: sin LHM; se intentará ACPI (MSAcpi_ThermalZoneTemperature)");
        }
        acpi
    }

    #[cfg(test)]
    fn read(&self) -> SensorReading {
        self.read_optional().unwrap_or_default()
    }

    fn read_optional(&self) -> Option<SensorReading> {
        match self {
            Self::LibreHardwareMonitor(conn) => read_lhm(conn),
            Self::AcpiThermalZone(conn) => read_acpi(conn),
        }
    }
}

fn read_lhm(conn: &WMIConnection) -> Option<SensorReading> {
    let rows: Vec<HashMap<String, Variant>> = conn
        .raw_query("SELECT Name, SensorType, Value, Identifier FROM Sensor")
        .ok()?;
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
    let storage = identifier.starts_with("/hdd/") || identifier.starts_with("/nvme/");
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

/// Maps LibreHardwareMonitor `Sensor` rows into CPU temp, SSD temp, fan RPM
/// and the curated extra sensors. Pure function so classification can be
/// tested with fixtures.
pub fn parse_lhm_rows(rows: &[HashMap<String, Variant>]) -> SensorReading {
    let mut cpu_temps: Vec<f64> = Vec::new();
    let mut ssd_temps: Vec<f64> = Vec::new();
    let mut fans: Vec<f64> = Vec::new();
    let mut extras: Vec<ExtraSensor> = Vec::new();

    for row in rows {
        let Some(sensor_type) = string_field(row, "SensorType") else {
            continue;
        };
        let Some(value) = number_field(row, "Value") else {
            continue;
        };
        let raw_name = string_field(row, "Name").unwrap_or_default();
        let name = raw_name.to_ascii_lowercase();

        if !valid_sensor_value(&sensor_type, value) {
            continue;
        }

        let identifier = string_field(row, "Identifier").unwrap_or_default();
        if let Some((key, label, unit)) = classify_extra(&identifier, &raw_name, &sensor_type) {
            if !extras.iter().any(|existing| existing.key == key) {
                extras.push(ExtraSensor {
                    key: key.to_string(),
                    name: label.to_string(),
                    sensor_type: sensor_type.clone(),
                    unit: unit.to_string(),
                    value: round3(value),
                });
            }
        }

        match sensor_type.as_str() {
            "Temperature" => {
                if contains_any(&name, &["ssd", "nvme", "drive", "disk", "hdd"]) {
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
        fan_rpm: fans.into_iter().fold(None, |acc: Option<f64>, v| match acc {
            Some(current) if current >= v => Some(current),
            _ => Some(v),
        }).map(|v| v.round()),
        extras,
    }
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

    fn row_with_id(name: &str, sensor_type: &str, identifier: &str, value: Variant) -> HashMap<String, Variant> {
        let mut map = row(name, sensor_type, value);
        map.insert("Identifier".into(), Variant::String(identifier.into()));
        map
    }

    #[test]
    fn classifies_curated_extra_sensors_by_identifier() {
        let rows = vec![
            row_with_id("CPU Package", "Power", "/intelcpu/0/power/0", Variant::R4(10.456)),
            row_with_id("CPU Platform", "Power", "/intelcpu/0/power/4", Variant::R4(20.2)),
            row_with_id("CPU Package", "Temperature", "/intelcpu/0/temperature/6", Variant::R4(66.0)),
            row_with_id("CPU Core #1", "Clock", "/intelcpu/0/clock/1", Variant::R4(3830.4)),
            row_with_id("CPU Core", "Voltage", "/intelcpu/0/voltage/0", Variant::R4(0.985)),
            row_with_id("D3D 3D", "Load", "/gpu-intel-integrated/abc/load/3", Variant::R4(1.7)),
            row_with_id("GPU Power", "Power", "/gpu-intel-integrated/abc/power/0", Variant::R4(0.085)),
            row_with_id("Charge Level", "Level", "/battery/DELL-PG8YJ21%00_1/level/0", Variant::R4(100.0)),
            row_with_id("Degradation Level", "Level", "/battery/DELL-PG8YJ21%00_1/level/1", Variant::R4(36.64)),
            row_with_id("Designed Capacity", "Energy", "/battery/DELL-PG8YJ21%00_1/energy/0", Variant::R4(40466.0)),
            row_with_id("Fully-Charged Capacity", "Energy", "/battery/DELL-PG8YJ21%00_1/energy/1", Variant::R4(25639.0)),
            row_with_id("Remaining Capacity", "Energy", "/battery/DELL-PG8YJ21%00_1/energy/2", Variant::R4(25639.0)),
            row_with_id("Charge/Discharge Rate", "Power", "/battery/DELL-PG8YJ21%00_1/power/0", Variant::R4(0.0)),
            row_with_id("Voltage", "Voltage", "/battery/DELL-PG8YJ21%00_1/voltage/0", Variant::R4(11.927)),
            row_with_id("Used Space", "Load", "/hdd/0/load/0", Variant::R4(78.69)),
            row_with_id("Total Activity", "Load", "/hdd/0/load/33", Variant::R4(1.39)),
            row_with_id("Bus Speed", "Clock", "/intelcpu/0/clock/0", Variant::R4(100.8)),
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
        assert_eq!(get("battery_remaining_mwh").unit, "mWh");
        assert_eq!(get("battery_designed_mwh").value, 40466.0);
        assert_eq!(get("battery_fully_charged_mwh").value, 25639.0);
        assert_eq!(get("battery_degradation_pct").value, 36.64);
        assert_eq!(get("ssd_used_pct").value, 78.69);
        // CPU Package temperature also feeds the regular cpu_temp_c field.
        assert_eq!(reading.cpu_temp_c, Some(66.0));
    }

    #[test]
    fn missing_provider_handle_reports_empty_without_error() {
        let handle = SensorHandle::disabled();
        let reading = handle.latest();
        assert_eq!(reading, SensorReading::default());
    }

    #[test]
    #[ignore = "consulta WMI real; ejecutar manualmente con --ignored en la laptop"]
    fn live_wmi_probe_does_not_panic() {
        if let Some(provider) = WmiProvider::connect() {
            let reading = provider.read();
            println!("lectura WMI real: {reading:?}");
        } else {
            println!("sin proveedor WMI disponible (fallback esperado)");
        }
    }
}
