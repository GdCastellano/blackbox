//! On-demand hardware profile detection via Windows CIM (PowerShell).
//!
//! Runs once when the UI opens the Hardware view (cached in memory via
//! `OnceLock`), so tray background footprint stays at zero extra memory.

use std::process::{Command, Stdio};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RamModuleInfo {
    pub manufacturer: String,
    pub part_number: String,
    pub capacity_gb: f64,
    pub speed_mhz: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DiskInfo {
    pub brand: String,
    pub model: String,
    pub size_gb: f64,
    pub is_nvme: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct HardwareProfile {
    pub system_vendor: String,
    pub system_model: String,
    pub is_laptop: bool,
    pub cpu_vendor: String,
    pub cpu_name: String,
    pub ram_modules: Vec<RamModuleInfo>,
    pub disks: Vec<DiskInfo>,
    pub has_battery: bool,
    pub battery_name: Option<String>,
}

static CACHED_PROFILE: OnceLock<HardwareProfile> = OnceLock::new();

fn decode_ram_vendor(raw: &str) -> String {
    let upper = raw.trim().to_ascii_uppercase();
    if upper.contains("MICRON") || upper.starts_with("802C") || upper == "0198" {
        return "Micron".into();
    }
    if upper.contains("SAMSUNG") || upper.starts_with("80CE") {
        return "Samsung".into();
    }
    if upper.contains("HYNIX") || upper.starts_with("80AD") {
        return "SK hynix".into();
    }
    if upper.contains("KINGSTON") || upper.starts_with("0198") || upper.starts_with("9801") {
        return "Kingston".into();
    }
    if upper.contains("CORSAIR") || upper.starts_with("029E") {
        return "Corsair".into();
    }
    if upper.contains("CRUCIAL") || upper.starts_with("059B") {
        return "Crucial".into();
    }
    if upper.contains("TEAM") || upper.starts_with("04EF") {
        return "TeamGroup".into();
    }
    if upper.contains("ADATA") || upper.starts_with("04CB") {
        return "ADATA".into();
    }
    if upper.is_empty() || upper == "UNKNOWN" {
        return "RAM".into();
    }
    raw.trim().to_string()
}

fn detect_disk_brand(model: &str) -> String {
    let upper = model.to_ascii_uppercase();
    for (needle, label) in [
        ("KINGSTON", "Kingston"),
        ("KIOXIA", "KIOXIA"),
        ("SAMSUNG", "Samsung"),
        ("WDC", "WD"),
        ("WESTERN DIGITAL", "WD"),
        ("CRUCIAL", "Crucial"),
        ("MICRON", "Micron"),
        ("SK HYNIX", "SK hynix"),
        ("HYNIX", "SK hynix"),
        ("SEAGATE", "Seagate"),
        ("TOSHIBA", "Toshiba"),
        ("INTEL", "Intel"),
        ("SANDISK", "SanDisk"),
        ("SABRENT", "Sabrent"),
        ("LEXAR", "Lexar"),
        ("ADATA", "ADATA"),
        ("PNY", "PNY"),
        ("CORSAIR", "Corsair"),
    ] {
        if upper.contains(needle) {
            return label.into();
        }
    }
    "NVMe".into()
}

fn detect_cpu_vendor(name: &str, manufacturer: &str) -> String {
    let combined = format!("{name} {manufacturer}").to_ascii_uppercase();
    if combined.contains("AMD") || combined.contains("RYZEN") {
        return "AMD".into();
    }
    if combined.contains("INTEL") || combined.contains("CORE") {
        return "Intel".into();
    }
    if combined.contains("QUALCOMM") || combined.contains("SNAPDRAGON") {
        return "Qualcomm".into();
    }
    manufacturer.trim().to_string()
}

fn as_vec(value: &Value) -> Vec<&Value> {
    match value {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => vec![value],
        _ => Vec::new(),
    }
}

fn probe_hardware_cim() -> Option<HardwareProfile> {
    let script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$cs = Get-CimInstance Win32_ComputerSystem | Select-Object -First 1 Manufacturer, Model
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1 Name, Manufacturer
$ram = @(Get-CimInstance Win32_PhysicalMemory | Select-Object Manufacturer, PartNumber, Capacity, Speed, ConfiguredClockSpeed)
$disk = @(Get-CimInstance Win32_DiskDrive | Select-Object Model, Size, InterfaceType)
$bat = Get-CimInstance Win32_Battery | Select-Object -First 1 Name
@{
  systemVendor = [string]$cs.Manufacturer
  systemModel  = [string]$cs.Model
  cpuName      = [string]$cpu.Name
  cpuMfg       = [string]$cpu.Manufacturer
  ram          = $ram
  disks        = $disk
  batteryName  = if ($bat) { [string]$bat.Name } else { $null }
} | ConvertTo-Json -Depth 4 -Compress
"#;

    let mut command = Command::new("powershell.exe");
    command
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }

    let output = command.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let parsed: Value = serde_json::from_str(text.trim()).ok()?;

    let system_vendor = parsed
        .get("systemVendor")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let system_model = parsed
        .get("systemModel")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let cpu_name = parsed
        .get("cpuName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let cpu_mfg = parsed
        .get("cpuMfg")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let battery_name = parsed
        .get("batteryName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let ram_modules = parsed
        .get("ram")
        .map(as_vec)
        .unwrap_or_default()
        .into_iter()
        .map(|item| {
            let mfg = item.get("Manufacturer").and_then(Value::as_str).unwrap_or("");
            let part = item
                .get("PartNumber")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let cap_bytes = item.get("Capacity").and_then(Value::as_f64).unwrap_or(0.0);
            let speed = item
                .get("ConfiguredClockSpeed")
                .or_else(|| item.get("Speed"))
                .and_then(Value::as_u64)
                .map(|v| v as u32);
            RamModuleInfo {
                manufacturer: decode_ram_vendor(mfg),
                part_number: part,
                capacity_gb: (cap_bytes / (1024.0 * 1024.0 * 1024.0) * 10.0).round() / 10.0,
                speed_mhz: speed,
            }
        })
        .collect();

    let disks = parsed
        .get("disks")
        .map(as_vec)
        .unwrap_or_default()
        .into_iter()
        .map(|item| {
            let model = item
                .get("Model")
                .and_then(Value::as_str)
                .unwrap_or("Storage")
                .trim()
                .to_string();
            let size_bytes = item.get("Size").and_then(Value::as_f64).unwrap_or(0.0);
            let iface = item
                .get("InterfaceType")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_uppercase();
            let is_nvme = model.to_ascii_uppercase().contains("NVME") || iface.contains("NVME");
            DiskInfo {
                brand: detect_disk_brand(&model),
                model,
                size_gb: (size_bytes / 1_000_000_000.0).round(),
                is_nvme,
            }
        })
        .collect();

    Some(HardwareProfile {
        system_vendor,
        system_model,
        is_laptop: battery_name.is_some(),
        cpu_vendor: detect_cpu_vendor(&cpu_name, &cpu_mfg),
        cpu_name,
        ram_modules,
        disks,
        has_battery: battery_name.is_some(),
        battery_name,
    })
}

pub fn get_hardware_profile() -> HardwareProfile {
    CACHED_PROFILE
        .get_or_init(|| probe_hardware_cim().unwrap_or_default())
        .clone()
}
