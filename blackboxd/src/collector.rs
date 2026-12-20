//! Linux `/proc` and `/sys` metric collection.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use crate::domain::{crypto_mining_indicator, MiningProcess};
use crate::domain::{now_ms, LinuxSensors, Sample, TopProcess};

#[derive(Debug, Clone, Default)]
pub struct PrevCounters {
    pub cpu_total: u64,
    pub cpu_idle: u64,
    pub disk_read_sectors: u64,
    pub disk_write_sectors: u64,
    pub ts_ms: i64,
}

pub fn read_hostname() -> String {
    #[cfg(target_os = "linux")]
    if let Ok(name) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "unknown-host".into())
}

#[cfg(target_os = "linux")]
pub fn parse_cpu_stat(content: &str) -> (u64, u64) {
    let Some(first) = content.lines().next() else {
        return (0, 0);
    };
    let nums: Vec<u64> = first
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    if nums.len() < 4 {
        return (0, 0);
    }
    let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
    let total: u64 = nums.iter().sum();
    (total, idle)
}

pub fn parse_psi_some_avg10(content: &str) -> Option<f64> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            continue;
        };
        if kind != "some" {
            continue;
        }
        for token in parts {
            if let Some(value) = token.strip_prefix("avg10=") {
                return value
                    .parse::<f64>()
                    .ok()
                    .filter(|parsed| parsed.is_finite());
            }
        }
    }
    None
}

pub fn parse_boot_time_s(content: &str) -> Option<i64> {
    for line in content.lines() {
        let Some(rest) = line.strip_prefix("btime") else {
            continue;
        };
        if !rest.chars().next().is_some_and(char::is_whitespace) {
            continue;
        }
        if let Some(token) = rest.split_whitespace().next() {
            return token.parse::<i64>().ok();
        }
    }
    None
}

fn read_trimmed(path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn read_sensor_f64(path: &Path) -> Option<f64> {
    let value = read_trimmed(path)?.parse::<f64>().ok()?;
    if value.is_finite() {
        Some(value)
    } else {
        None
    }
}

fn sorted_subdirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                dirs.push(path);
            }
        }
    }
    dirs.sort();
    dirs
}

fn max_temp_c_from_dir(dir: &Path) -> Option<f64> {
    let mut max: Option<f64> = None;
    let entries = std::fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        if !(name.starts_with("temp") && name.ends_with("_input")) {
            continue;
        }
        if let Some(millidegrees) = read_sensor_f64(&entry.path()) {
            if millidegrees > 0.0 {
                let celsius = millidegrees / 1000.0;
                max = Some(max.map_or(celsius, |current: f64| current.max(celsius)));
            }
        }
    }
    max
}

pub fn collect_sysfs_sensors(hwmon_root: &Path, power_root: &Path) -> LinuxSensors {
    let mut sensors = LinuxSensors::default();
    let mut preferred_cpu: Option<f64> = None;
    let mut fallback_cpu: Option<f64> = None;
    let mut nvme_temp: Option<f64> = None;
    let mut fan_rpm: Option<u32> = None;

    for dir in sorted_subdirs(hwmon_root) {
        let hwmon_name = read_trimmed(&dir.join("name")).unwrap_or_default();
        if matches!(
            hwmon_name.as_str(),
            "coretemp" | "k10temp" | "zenpower" | "cpu_thermal"
        ) {
            if let Some(temp) = max_temp_c_from_dir(&dir) {
                preferred_cpu = Some(preferred_cpu.map_or(temp, |current| current.max(temp)));
            }
        } else if hwmon_name == "acpitz" {
            if let Some(temp) = max_temp_c_from_dir(&dir) {
                fallback_cpu = Some(fallback_cpu.map_or(temp, |current| current.max(temp)));
            }
        }
        if hwmon_name == "nvme" {
            if let Some(millidegrees) = read_sensor_f64(&dir.join("temp1_input")) {
                if millidegrees > 0.0 {
                    let celsius = millidegrees / 1000.0;
                    nvme_temp = Some(nvme_temp.map_or(celsius, |current| current.max(celsius)));
                }
            }
        }
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let file_name = entry.file_name();
                let name = file_name.to_string_lossy();
                if !(name.starts_with("fan") && name.ends_with("_input")) {
                    continue;
                }
                if let Some(value) = read_trimmed(&entry.path())
                    .and_then(|text| text.parse::<u32>().ok())
                {
                    fan_rpm = Some(fan_rpm.map_or(value, |current| current.max(value)));
                }
            }
        }
    }

    sensors.cpu_temp_c = preferred_cpu.or(fallback_cpu);
    sensors.nvme_temp_c = nvme_temp;
    sensors.fan_rpm = fan_rpm;

    let power_dirs = sorted_subdirs(power_root);
    let mut battery_dir: Option<PathBuf> = None;
    let mut ac_dirs: Vec<PathBuf> = Vec::new();
    for dir in power_dirs {
        let name = dir
            .file_name()
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_default();
        if battery_dir.is_none() && name.starts_with("BAT") {
            battery_dir = Some(dir);
        } else if name.starts_with("AC") {
            ac_dirs.push(dir);
        }
    }

    if let Some(dir) = battery_dir {
        sensors.battery_pct = read_sensor_f64(&dir.join("capacity"));
        sensors.battery_status = read_trimmed(&dir.join("status"));
        let voltage_now = read_sensor_f64(&dir.join("voltage_now"));
        sensors.battery_voltage_v = voltage_now.map(|value| value / 1_000_000.0);
        let power_now = read_sensor_f64(&dir.join("power_now"));
        sensors.battery_power_w = power_now.map(|value| value / 1_000_000.0).or_else(|| {
            let current_now = read_sensor_f64(&dir.join("current_now"))?;
            let voltage_now = voltage_now?;
            Some((current_now * voltage_now) / 1e12)
        });
        let energy_health = match (
            read_sensor_f64(&dir.join("energy_full")),
            read_sensor_f64(&dir.join("energy_full_design")),
        ) {
            (Some(full), Some(design)) if design > 0.0 => Some(full / design * 100.0),
            _ => None,
        };
        sensors.battery_health_pct = energy_health.or_else(|| {
            let charge_full = read_sensor_f64(&dir.join("charge_full"))?;
            let charge_design = read_sensor_f64(&dir.join("charge_full_design"))?;
            if charge_design > 0.0 {
                Some(charge_full / charge_design * 100.0)
            } else {
                None
            }
        });
    }

    for dir in ac_dirs {
        if let Some(online) = read_sensor_f64(&dir.join("online")) {
            let is_online = online == 1.0;
            sensors.ac_online = Some(sensors.ac_online.unwrap_or(false) || is_online);
        }
    }

    sensors
}

pub fn collect_top_processes(
    proc_root: &Path,
    prev_pid_ticks: &mut HashMap<u32, u64>,
    d_total_cpu: u64,
) -> Vec<TopProcess> {
    let mut next_pid_ticks: HashMap<u32, u64> = HashMap::new();
    let mut rows: Vec<TopProcess> = Vec::new();
    let Ok(entries) = std::fs::read_dir(proc_root) else {
        prev_pid_ticks.clear();
        return rows;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let pid_text = file_name.to_string_lossy();
        if !is_ascii_digits(&pid_text) {
            continue;
        }
        let Ok(pid) = pid_text.parse::<u32>() else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(open) = stat.find('(') else {
            continue;
        };
        let Some(close) = stat.rfind(')') else {
            continue;
        };
        if close <= open {
            continue;
        }
        let comm = stat[open + 1..close].to_string();
        let fields: Vec<&str> = stat[close + 1..].split_whitespace().collect();
        if fields.len() < 13 {
            continue;
        }
        let utime = fields[11].parse::<u64>().unwrap_or(0);
        let stime = fields[12].parse::<u64>().unwrap_or(0);
        let total_ticks = utime.saturating_add(stime);
        let prev_ticks = prev_pid_ticks.get(&pid).copied().unwrap_or(0);
        let delta_ticks = total_ticks.saturating_sub(prev_ticks);
        let cpu_pct = if d_total_cpu > 0 {
            delta_ticks as f64 / d_total_cpu as f64 * 100.0
        } else {
            0.0
        };
        next_pid_ticks.insert(pid, total_ticks);
        rows.push(TopProcess {
            pid,
            name: comm,
            cpu_pct,
        });
    }
    *prev_pid_ticks = next_pid_ticks;
    rows.sort_by(|a, b| {
        b.cpu_pct
            .partial_cmp(&a.cpu_pct)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.pid.cmp(&b.pid))
    });
    rows.truncate(3);
    rows
}

#[cfg(target_os = "linux")]
pub fn parse_meminfo(content: &str) -> (f64, f64) {
    let mut total_kb: f64 = 0.0;
    let mut avail_kb: f64 = 0.0;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0.0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0.0);
        }
    }
    let total_mb = total_kb / 1024.0;
    let used_mb = (total_kb - avail_kb).max(0.0) / 1024.0;
    (used_mb, total_mb)
}

fn is_virtual_block_name(name: &str) -> bool {
    ["loop", "ram", "zram", "sr", "fd"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

fn is_ascii_lower_letters(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_lowercase())
}

fn is_ascii_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit())
}

fn matches_fallback_disk_name(name: &str) -> bool {
    if let Some(rest) = name
        .strip_prefix("sd")
        .or_else(|| name.strip_prefix("vd"))
        .or_else(|| name.strip_prefix("xvd"))
    {
        return is_ascii_lower_letters(rest);
    }
    if let Some(rest) = name.strip_prefix("nvme") {
        let Some((disk, part)) = rest.split_once('n') else {
            return false;
        };
        return is_ascii_digits(disk) && is_ascii_digits(part);
    }
    if let Some(rest) = name.strip_prefix("mmcblk") {
        return is_ascii_digits(rest);
    }
    false
}

pub fn is_physical_root_disk(name: &str, sys_block_root: &Path) -> bool {
    if is_virtual_block_name(name) {
        return false;
    }
    if sys_block_root.is_dir() {
        if !sys_block_root.join(name).exists() {
            return false;
        }
        if name.starts_with("dm-") || name.starts_with("md") {
            let slaves = sys_block_root.join(name).join("slaves");
            return match std::fs::read_dir(slaves) {
                Ok(mut entries) => entries.next().is_none(),
                Err(err) if err.kind() == ErrorKind::NotFound => true,
                Err(_) => false,
            };
        }
        return true;
    }
    matches_fallback_disk_name(name)
}

pub fn parse_diskstats_with_sys(content: &str, sys_block_root: &Path) -> (u64, u64) {
    let mut read_sectors = 0u64;
    let mut write_sectors = 0u64;
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let name = cols[2];
        if !is_physical_root_disk(name, sys_block_root) {
            continue;
        }
        read_sectors += cols[5].parse::<u64>().unwrap_or(0);
        write_sectors += cols[9].parse::<u64>().unwrap_or(0);
    }
    (read_sectors, write_sectors)
}

#[cfg(target_os = "linux")]
fn parse_diskstats(content: &str) -> (u64, u64) {
    parse_diskstats_with_sys(content, Path::new("/sys/block"))
}

pub fn read_boot_time() -> Option<i64> {
    std::fs::read_to_string("/proc/stat")
        .ok()
        .and_then(|content| parse_boot_time_s(&content))
}

pub fn collect_sample(prev: &mut PrevCounters) -> Sample {
    let ts = now_ms();
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string("/proc/stat").unwrap_or_default();
        let (cpu_total, cpu_idle) = parse_cpu_stat(&stat);
        let d_total = cpu_total.saturating_sub(prev.cpu_total);
        let d_idle = cpu_idle.saturating_sub(prev.cpu_idle);
        let cpu_pct = if prev.ts_ms > 0 && d_total > 0 {
            ((d_total.saturating_sub(d_idle)) as f64 / d_total as f64 * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };

        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let (ram_used_mb, ram_total_mb) = parse_meminfo(&meminfo);
        let ram_pct = if ram_total_mb > 0.0 {
            (ram_used_mb / ram_total_mb * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };

        let load1 = std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
            .unwrap_or(0.0);

        let diskstats = std::fs::read_to_string("/proc/diskstats").unwrap_or_default();
        let (r_sec, w_sec) = parse_diskstats(&diskstats);
        let dt_s = ((ts - prev.ts_ms) as f64 / 1000.0).max(0.1);
        let disk_read_mb_s = if prev.ts_ms > 0 {
            (r_sec.saturating_sub(prev.disk_read_sectors) as f64 * 512.0) / 1_048_576.0 / dt_s
        } else {
            0.0
        };
        let disk_write_mb_s = if prev.ts_ms > 0 {
            (w_sec.saturating_sub(prev.disk_write_sectors) as f64 * 512.0) / 1_048_576.0 / dt_s
        } else {
            0.0
        };

        let read_psi = |path: &str| {
            std::fs::read_to_string(path)
                .ok()
                .and_then(|content| parse_psi_some_avg10(&content))
                .map(|value| (value * 100.0).round() / 100.0)
        };
        let psi_cpu_pct = read_psi("/proc/pressure/cpu");
        let psi_mem_pct = read_psi("/proc/pressure/memory");
        let psi_io_pct = read_psi("/proc/pressure/io");

        prev.cpu_total = cpu_total;
        prev.cpu_idle = cpu_idle;
        prev.disk_read_sectors = r_sec;
        prev.disk_write_sectors = w_sec;
        prev.ts_ms = ts;

        Sample {
            ts,
            cpu_pct: (cpu_pct * 10.0).round() / 10.0,
            ram_pct: (ram_pct * 10.0).round() / 10.0,
            ram_used_mb: (ram_used_mb * 10.0).round() / 10.0,
            ram_total_mb: (ram_total_mb * 10.0).round() / 10.0,
            load1: (load1 * 100.0).round() / 100.0,
            disk_read_mb_s: (disk_read_mb_s * 100.0).round() / 100.0,
            disk_write_mb_s: (disk_write_mb_s * 100.0).round() / 100.0,
            psi_cpu_pct,
            psi_mem_pct,
            psi_io_pct,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        prev.ts_ms = ts;
        Sample {
            ts,
            cpu_pct: 0.0,
            ram_pct: 0.0,
            ram_used_mb: 0.0,
            ram_total_mb: 0.0,
            load1: 0.0,
            disk_read_mb_s: 0.0,
            disk_write_mb_s: 0.0,
            psi_cpu_pct: None,
            psi_mem_pct: None,
            psi_io_pct: None,
        }
    }
}

#[cfg(target_os = "linux")]
pub fn scan_mining_processes() -> Vec<MiningProcess> {
    let mut findings = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return findings;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let proc_dir = entry.path();
        let comm = std::fs::read_to_string(proc_dir.join("comm")).unwrap_or_default();
        let comm = comm.trim();
        let cmdline_bytes = std::fs::read(proc_dir.join("cmdline")).unwrap_or_default();
        let cmdline = String::from_utf8_lossy(&cmdline_bytes);
        if let Some(reason) = crypto_mining_indicator(comm, &cmdline) {
            let name = if comm.is_empty() {
                let argv0 = cmdline.split('\0').next().unwrap_or("");
                let base = argv0
                    .rsplit(|c| c == '/' || c == '\\')
                    .next()
                    .unwrap_or(argv0)
                    .trim();
                if base.is_empty() {
                    "unknown".to_string()
                } else {
                    base.to_string()
                }
            } else {
                comm.to_string()
            };
            findings.push(MiningProcess { pid, name, reason });
        }
    }
    findings
}
