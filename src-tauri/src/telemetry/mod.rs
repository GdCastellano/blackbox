pub mod collector;
pub mod hardware;
pub mod helper;
pub mod mining;
pub mod pdh;
pub mod processes;
pub mod sensors;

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

#[cfg(test)]
mod tests {
    use super::*;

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
}
