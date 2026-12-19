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

use crate::models::SensorReading;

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
    let mut provider: Option<WmiProvider> = None;
    let mut next_probe: Instant = Instant::now();

    loop {
        if stop.load(Ordering::Relaxed) {
            return;
        }

        if Instant::now() >= next_probe {
            match &provider {
                None => {
                    provider = WmiProvider::connect();
                    next_probe = Instant::now() + WMI_RETRY_AFTER;
                }
                Some(active) if !active.is_lhm() => {
                    // BlackBox may start before LibreHardwareMonitor: keep
                    // retrying the richer provider instead of staying on the
                    // ACPI fallback forever.
                    if let Some(lhm) = WmiProvider::connect_lhm() {
                        provider = Some(lhm);
                    }
                    next_probe = Instant::now() + WMI_RETRY_AFTER;
                }
                Some(_) => {}
            }
        }

        if let Some(active) = &provider {
            let reading = active.read();
            if let Ok(mut guard) = latest.lock() {
                *guard = reading;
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

    fn read(&self) -> SensorReading {
        match self {
            Self::LibreHardwareMonitor(conn) => read_lhm(conn).unwrap_or_default(),
            Self::AcpiThermalZone(conn) => read_acpi(conn).unwrap_or_default(),
        }
    }
}

fn read_lhm(conn: &WMIConnection) -> Option<SensorReading> {
    let rows: Vec<HashMap<String, Variant>> = conn
        .raw_query("SELECT Name, SensorType, Value FROM Sensor")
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
            if (0.0..=150.0).contains(&celsius) {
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

/// Maps LibreHardwareMonitor `Sensor` rows into CPU temp, SSD temp and fan RPM.
/// Pure function so classification can be tested with fixtures.
pub fn parse_lhm_rows(rows: &[HashMap<String, Variant>]) -> SensorReading {
    let mut cpu_temps: Vec<f64> = Vec::new();
    let mut ssd_temps: Vec<f64> = Vec::new();
    let mut fans: Vec<f64> = Vec::new();

    for row in rows {
        let Some(sensor_type) = string_field(row, "SensorType") else {
            continue;
        };
        let Some(value) = number_field(row, "Value") else {
            continue;
        };
        let name = string_field(row, "Name")
            .unwrap_or_default()
            .to_ascii_lowercase();

        match sensor_type.as_str() {
            "Temperature" => {
                if !(0.0..=150.0).contains(&value) {
                    continue;
                }
                if contains_any(&name, &["ssd", "nvme", "drive", "disk", "hdd"]) {
                    ssd_temps.push(value);
                } else if contains_any(
                    &name,
                    &["cpu", "package", "tctl", "tdie", "core", "ccd", "soc"],
                ) {
                    cpu_temps.push(value);
                }
            }
            "Fan" => {
                if value > 0.0 && value < 20_000.0 {
                    fans.push(value);
                }
            }
            _ => {}
        }
    }

    SensorReading {
        cpu_temp_c: max_temp(&cpu_temps),
        ssd_temp_c: max_temp(&ssd_temps),
        fan_rpm: fans.into_iter().fold(None, |acc: Option<f64>, v| match acc {
            Some(current) if current >= v => Some(current),
            _ => Some(v),
        }).map(|v| v.round()),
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
