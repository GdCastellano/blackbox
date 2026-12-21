pub mod collector;
pub mod hardware;
pub mod helper;
pub mod mining;
pub mod network;
pub mod pdh;
pub mod processes;
pub mod sensors;

use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows::Win32::System::SystemInformation::{
    GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX,
};

use crate::models::CommitMemory;

pub const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
pub const MIB: f64 = 1024.0 * 1024.0;

/// Windows boot time (epoch ms) derived from the uptime counter.
/// Two sessions with different `os_boot_time` are separated by a reboot.
pub fn os_boot_time_ms(now_ms: i64) -> Option<i64> {
    let uptime_ms = unsafe { GetTickCount64() };
    if uptime_ms > i64::MAX as u64 {
        return None;
    }
    Some(now_ms - uptime_ms as i64)
}

/// Commit charge (RAM + pagefile) from `GlobalMemoryStatusEx`.
/// `ullTotalPageFile - ullAvailPageFile` is the Windows "commit charge";
/// `pct` is the percentage of the commit limit in use.
pub fn read_commit_memory() -> Option<CommitMemory> {
    let mut status = MEMORYSTATUSEX {
        dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    unsafe { GlobalMemoryStatusEx(&mut status).ok()? };
    let total = status.ullTotalPageFile;
    if total == 0 {
        return None;
    }
    let used = total.saturating_sub(status.ullAvailPageFile);
    Some(CommitMemory {
        used_gb: used as f64 / GIB,
        pct: (used as f64 / total as f64) * 100.0,
    })
}

/// Maps the Win32 `ACLineStatus` byte: 0 = offline (battery), 1 = online (AC),
/// 255 = unknown.
fn ac_online_from_status(raw: u8) -> Option<bool> {
    match raw {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Used percentage of a volume with one decimal place; clamps nonsensical
/// free-space values and returns `None` for a missing volume.
fn root_used_pct_from_space(total_bytes: u64, free_bytes: u64) -> Option<f64> {
    if total_bytes == 0 {
        return None;
    }
    let used = total_bytes.saturating_sub(free_bytes);
    let pct = (used as f64 / total_bytes as f64) * 100.0;
    Some(((pct * 10.0).round() / 10.0).clamp(0.0, 100.0))
}

/// Percentage of used storage on the Windows system drive (`SystemDrive`,
/// usually `C:`). `None` when the volume cannot be queried.
pub fn read_root_disk_used_pct() -> Option<f64> {
    let drive = std::env::var("SystemDrive")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "C:".to_string());
    let root = format!("{}\\", drive.trim_end_matches(['\\', '/']));
    let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
    let mut total = 0u64;
    let mut free = 0u64;
    unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(wide.as_ptr()),
            None,
            Some(&mut total),
            Some(&mut free),
        )
    }
    .ok()?;
    root_used_pct_from_space(total, free)
}

/// AC line state sampled on every 1 Hz tick. `None` when Windows reports an
/// unknown status or the API call fails.
pub fn read_ac_online() -> Option<bool> {
    let mut status = SYSTEM_POWER_STATUS::default();
    unsafe { GetSystemPowerStatus(&mut status) }.ok()?;
    ac_online_from_status(status.ACLineStatus)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_ac_line_status_bytes() {
        assert_eq!(ac_online_from_status(0), Some(false));
        assert_eq!(ac_online_from_status(1), Some(true));
        assert_eq!(ac_online_from_status(255), None);
        assert_eq!(ac_online_from_status(2), None);
    }

    #[test]
    fn commit_memory_is_readable() {
        let commit = read_commit_memory().expect("GlobalMemoryStatusEx should succeed");
        assert!(commit.used_gb > 0.0);
        assert!((0.0..=100.0).contains(&commit.pct));
    }

    #[test]
    fn boot_time_is_in_the_past() {
        let now = crate::models::now_ms();
        let boot = os_boot_time_ms(now).expect("GetTickCount64 should succeed");
        assert!(boot <= now);
        assert!(now - boot > 60_000, "uptime should exceed one minute");
    }

    #[test]
    fn root_used_pct_rounds_and_edges() {
        assert_eq!(root_used_pct_from_space(1_000, 250), Some(75.0));
        assert_eq!(root_used_pct_from_space(1_000, 1_000), Some(0.0));
        assert_eq!(root_used_pct_from_space(1_000, 0), Some(100.0));
        assert_eq!(root_used_pct_from_space(1_000, 2_000), Some(0.0));
        assert_eq!(root_used_pct_from_space(0, 0), None);
        assert_eq!(root_used_pct_from_space(3, 2), Some(33.3));
        assert_eq!(root_used_pct_from_space(3, 1), Some(66.7));
    }

    #[test]
    fn root_disk_usage_is_readable() {
        let pct =
            read_root_disk_used_pct().expect("GetDiskFreeSpaceExW should read the system drive");
        assert!((0.0..=100.0).contains(&pct), "unexpected disk usage {pct}");
    }
}
