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

pub fn collect_sysfs_sensors(hwmon_root: &Path) -> LinuxSensors {
    let mut sensors = LinuxSensors::default();
    let mut preferred_cpu: Option<f64> = None;
    let mut fallback_cpu: Option<f64> = None;
    let mut nvme_temp: Option<f64> = None;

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
    }

    sensors.cpu_temp_c = preferred_cpu.or(fallback_cpu);
    sensors.nvme_temp_c = nvme_temp;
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

pub fn parse_vmstat_oom_kill(content: &str) -> Option<u64> {
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() == Some("oom_kill") {
            return parts.next().and_then(|v| v.parse::<u64>().ok());
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub fn read_oom_kill_count() -> Option<u64> {
    let content = std::fs::read_to_string("/proc/vmstat").ok()?;
    parse_vmstat_oom_kill(&content)
}

pub fn detect_ssh_bruteforce_in_log(content: &str, threshold: usize) -> Option<(usize, Option<String>)> {
    let mut count = 0usize;
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    for line in content.lines() {
        if line.contains("Failed password") || line.contains("Invalid user") {
            count += 1;
            if let Some(idx) = line.find(" from ") {
                let rest = &line[idx + 6..];
                if let Some(ip) = rest.split_whitespace().next() {
                    if !ip.is_empty() {
                        *ip_counts.entry(ip.to_string()).or_insert(0) += 1;
                    }
                }
            }
        }
    }
    if count >= threshold {
        let top_ip = ip_counts
            .into_iter()
            .max_by_key(|(_, c)| *c)
            .map(|(ip, _)| ip);
        Some((count, top_ip))
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
pub fn scan_ssh_bruteforce() -> Option<(usize, Option<String>)> {
    use std::io::{Read, Seek, SeekFrom};
    for path in ["/var/log/auth.log", "/var/log/secure"] {
        let Ok(mut file) = std::fs::File::open(path) else {
            continue;
        };
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        let start = len.saturating_sub(32 * 1024);
        if file.seek(SeekFrom::Start(start)).is_err() {
            continue;
        }
        let mut buf = Vec::new();
        if file.read_to_end(&mut buf).is_err() {
            continue;
        }
        let text = String::from_utf8_lossy(&buf);
        if let Some(found) = detect_ssh_bruteforce_in_log(&text, 5) {
            return Some(found);
        }
    }
    None
}

pub fn classify_machine_type(dmi_product: Option<&str>, cpuinfo: Option<&str>, has_battery: bool) -> &'static str {
    if let Some(prod) = dmi_product {
        let lower = prod.to_ascii_lowercase();
        for kw in [
            "kvm",
            "qemu",
            "hetzner",
            "vmware",
            "virtualbox",
            "xen",
            "hyper-v",
            "amazon ec2",
            "google compute",
            "droplet",
            "openstack",
            "bhyve",
            "virtual machine",
        ] {
            if lower.contains(kw) {
                return "vps";
            }
        }
    }
    if let Some(info) = cpuinfo {
        if info.lines().any(|l| l.starts_with("flags") && l.contains("hypervisor")) {
            return "vps";
        }
    }
    if has_battery {
        "laptop"
    } else {
        "desktop"
    }
}

pub fn detect_machine_type() -> String {
    if let Ok(explicit) = std::env::var("BLACKBOX_MACHINE_TYPE") {
        let trimmed = explicit.trim().to_ascii_lowercase();
        if matches!(trimmed.as_str(), "vps" | "desktop" | "laptop") {
            return trimmed;
        }
    }
    #[cfg(target_os = "linux")]
    {
        let dmi = std::fs::read_to_string("/sys/class/dmi/id/product_name")
            .ok()
            .or_else(|| std::fs::read_to_string("/sys/class/dmi/id/sys_vendor").ok());
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").ok();
        let has_battery = std::fs::read_dir("/sys/class/power_supply")
            .ok()
            .map(|entries| {
                entries.flatten().any(|e| {
                    e.file_name()
                        .to_str()
                        .is_some_and(|n| n.starts_with("BAT"))
                })
            })
            .unwrap_or(false);
        return classify_machine_type(dmi.as_deref(), cpuinfo.as_deref(), has_battery).to_string();
    }
    #[cfg(not(target_os = "linux"))]
    {
        "desktop".to_string()
    }
}

pub fn parse_df_root_pct(output: &str) -> Option<f64> {
    for line in output.lines().skip(1) {
        for token in line.split_whitespace() {
            if let Some(pct_str) = token.strip_suffix('%') {
                if let Ok(v) = pct_str.parse::<f64>() {
                    if (0.0..=100.0).contains(&v) {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
pub fn read_root_disk_used_pct() -> Option<f64> {
    let out = std::process::Command::new("df")
        .args(["-P", "/"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_df_root_pct(&text)
}

#[cfg(not(target_os = "linux"))]
pub fn read_root_disk_used_pct() -> Option<f64> {
    None
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StorageHotspot {
    pub path: String,
    pub used_mb: u64,
}

pub fn parse_du_mb_line(output: &str) -> Option<u64> {
    let first = output.lines().next()?;
    first.split_whitespace().next()?.parse::<u64>().ok()
}

/// Strictly allowlisted, 100% read-only storage hotspot scan (never invokes a shell).
#[cfg(target_os = "linux")]
pub fn scan_storage_hotspots() -> Vec<StorageHotspot> {
    const ALLOWLIST: [&str; 6] = [
        "/var/lib/docker",
        "/var/log",
        "/var/cache",
        "/tmp",
        "/home",
        "/opt",
    ];
    let mut out = Vec::new();
    for dir in ALLOWLIST {
        if !Path::new(dir).exists() {
            continue;
        }
        let Ok(res) = std::process::Command::new("du")
            .args(["-sm", "--one-file-system", dir])
            .output()
        else {
            continue;
        };
        if let Some(mb) = parse_du_mb_line(&String::from_utf8_lossy(&res.stdout)) {
            if mb > 0 {
                out.push(StorageHotspot {
                    path: dir.to_string(),
                    used_mb: mb,
                });
            }
        }
    }
    out.sort_by(|a, b| b.used_mb.cmp(&a.used_mb));
    out
}

#[cfg(not(target_os = "linux"))]
pub fn scan_storage_hotspots() -> Vec<StorageHotspot> {
    Vec::new()
}

#[cfg(test)]
mod vps_detector_tests {
    use super::*;

    #[test]
    fn parses_du_megabytes_line() {
        assert_eq!(parse_du_mb_line("18432\t/var/lib/docker\n"), Some(18432));
        assert_eq!(parse_du_mb_line("invalid\n"), None);
    }

    #[test]
    fn parses_df_root_percentage() {
        let df_out = "Filesystem     1024-blocks     Used Available Capacity Mounted on\n/dev/sda1        40000000 34800000   5200000      87% /\n";
        assert_eq!(parse_df_root_pct(df_out), Some(87.0));
        assert_eq!(parse_df_root_pct("header only\n"), None);
    }

    #[test]
    fn classifies_vps_laptop_and_desktop() {
        assert_eq!(classify_machine_type(Some("Hetzner vServer"), None, false), "vps");
        assert_eq!(classify_machine_type(Some("Standard PC (QEMU)"), None, false), "vps");
        assert_eq!(classify_machine_type(None, Some("flags : fpu hypervisor"), false), "vps");
        assert_eq!(classify_machine_type(Some("Inspiron 15 3511"), None, true), "laptop");
        assert_eq!(classify_machine_type(Some("MS-7C91"), None, false), "desktop");
    }

    #[test]
    fn parses_vmstat_oom_kill() {
        let vmstat = "nr_free_pages 12345\noom_kill 3\npgfault 999\n";
        assert_eq!(parse_vmstat_oom_kill(vmstat), Some(3));
        assert_eq!(parse_vmstat_oom_kill("pgfault 999\n"), None);
    }

    #[test]
    fn detects_ssh_bruteforce_and_top_ip() {
        let log = "\
Dec 20 10:00:01 vps sshd[101]: Failed password for root from 203.0.113.42 port 55122 ssh2
Dec 20 10:00:03 vps sshd[102]: Failed password for root from 203.0.113.42 port 55123 ssh2
Dec 20 10:00:05 vps sshd[103]: Invalid user admin from 203.0.113.42 port 55124
Dec 20 10:00:07 vps sshd[104]: Failed password for invalid user admin from 198.51.100.9 port 44100 ssh2
Dec 20 10:00:09 vps sshd[105]: Failed password for root from 203.0.113.42 port 55125 ssh2
";
        let res = detect_ssh_bruteforce_in_log(log, 5);
        assert_eq!(res, Some((5, Some("203.0.113.42".to_string()))));
        assert_eq!(detect_ssh_bruteforce_in_log("Accepted publickey for ubuntu", 5), None);
    }
}
