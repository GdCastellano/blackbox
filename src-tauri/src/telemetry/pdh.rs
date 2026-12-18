//! Native PDH (Performance Data Helper) sampler for `\PhysicalDisk(_Total)`.
//!
//! Counter paths are added with `PdhAddEnglishCounterW`, so they resolve on
//! any Windows display language (including Spanish installs).
//!
//! Counters:
//!   * `\PhysicalDisk(_Total)\Avg. Disk sec/Transfer` -> ms (x1000)
//!   * `\PhysicalDisk(_Total)\Avg. Disk sec/Read`     -> ms (x1000)
//!   * `\PhysicalDisk(_Total)\Avg. Disk sec/Write`    -> ms (x1000)
//!   * `\PhysicalDisk(_Total)\Avg. Disk Queue Length`
//!   * `\PhysicalDisk(_Total)\Disk Read Bytes/sec`    -> MiB/s
//!   * `\PhysicalDisk(_Total)\Disk Write Bytes/sec`   -> MiB/s
//!   * `\PhysicalDisk(_Total)\% Disk Time`            -> % (uncapped, NOCAP100)

use windows::core::{w, PCWSTR};
use windows::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterValue,
    PdhOpenQueryW, PDH_CSTATUS_NEW_DATA, PDH_CSTATUS_VALID_DATA, PDH_FMT, PDH_FMT_COUNTERVALUE,
    PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY,
};

use super::MIB;

/// `PDH_FMT_NOCAP100` (0x8000) is not generated as a constant by the windows
/// crate; it prevents `% Disk Time` from being capped at 100.
const PDH_FMT_NOCAP100: u32 = 0x0000_8000;

fn read_format() -> PDH_FMT {
    PDH_FMT(PDH_FMT_DOUBLE.0 | PDH_FMT_NOCAP100)
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct DiskSnapshot {
    pub disk_latency_ms: Option<f64>,
    pub disk_read_latency_ms: Option<f64>,
    pub disk_write_latency_ms: Option<f64>,
    pub disk_queue_length: Option<f64>,
    pub disk_read_mb_s: Option<f64>,
    pub disk_write_mb_s: Option<f64>,
    pub disk_busy_pct: Option<f64>,
}

/// Owns a PDH query with the `_Total` physical disk counters.
///
/// The first `sample()` call only primes the rate counters (`PdhCollectQueryData`)
/// and returns an empty snapshot. Create and use it on the collector thread:
/// PDH handles are not moved between threads.
pub struct DiskSampler {
    query: PDH_HQUERY,
    latency: Option<PDH_HCOUNTER>,
    read_latency: Option<PDH_HCOUNTER>,
    write_latency: Option<PDH_HCOUNTER>,
    queue_length: Option<PDH_HCOUNTER>,
    read_bytes: Option<PDH_HCOUNTER>,
    write_bytes: Option<PDH_HCOUNTER>,
    busy: Option<PDH_HCOUNTER>,
    primed: bool,
}

impl DiskSampler {
    pub fn new() -> Self {
        let mut query = PDH_HQUERY::default();
        let status = unsafe { PdhOpenQueryW(PCWSTR::null(), 0, &mut query) };
        if status != 0 {
            log::warn!("PDH: PdhOpenQueryW falló (0x{status:08X}); contadores de disco deshabilitados");
            return Self::disabled();
        }

        let add = |path: PCWSTR| -> Option<PDH_HCOUNTER> {
            let mut counter = PDH_HCOUNTER::default();
            let status = unsafe { PdhAddEnglishCounterW(query, path, 0, &mut counter) };
            if status != 0 {
                log::warn!("PDH: contador no disponible (0x{status:08X})");
                None
            } else {
                Some(counter)
            }
        };

        let latency = add(w!("\\PhysicalDisk(_Total)\\Avg. Disk sec/Transfer"));
        let read_latency = add(w!("\\PhysicalDisk(_Total)\\Avg. Disk sec/Read"));
        let write_latency = add(w!("\\PhysicalDisk(_Total)\\Avg. Disk sec/Write"));
        let queue_length = add(w!("\\PhysicalDisk(_Total)\\Avg. Disk Queue Length"));
        let read_bytes = add(w!("\\PhysicalDisk(_Total)\\Disk Read Bytes/sec"));
        let write_bytes = add(w!("\\PhysicalDisk(_Total)\\Disk Write Bytes/sec"));
        let busy = add(w!("\\PhysicalDisk(_Total)\\% Disk Time"));

        Self {
            query,
            latency,
            read_latency,
            write_latency,
            queue_length,
            read_bytes,
            write_bytes,
            busy,
            primed: false,
        }
    }

    fn disabled() -> Self {
        Self {
            query: PDH_HQUERY::default(),
            latency: None,
            read_latency: None,
            write_latency: None,
            queue_length: None,
            read_bytes: None,
            write_bytes: None,
            busy: None,
            primed: false,
        }
    }

    /// Collects the query once and returns the formatted counters. The first
    /// call only primes the counters: rate counters need two collections.
    pub fn sample(&mut self) -> DiskSnapshot {
        if self.query.is_invalid() {
            return DiskSnapshot::default();
        }
        let status = unsafe { PdhCollectQueryData(self.query) };
        if status != 0 {
            return DiskSnapshot::default();
        }
        if !self.primed {
            self.primed = true;
            return DiskSnapshot::default();
        }

        DiskSnapshot {
            disk_latency_ms: self.latency.and_then(read_counter).map(|sec| (sec * 1000.0).max(0.0)),
            disk_read_latency_ms: self
                .read_latency
                .and_then(read_counter)
                .map(|sec| (sec * 1000.0).max(0.0)),
            disk_write_latency_ms: self
                .write_latency
                .and_then(read_counter)
                .map(|sec| (sec * 1000.0).max(0.0)),
            disk_queue_length: self.queue_length.and_then(read_counter).map(|v| v.max(0.0)),
            disk_read_mb_s: self
                .read_bytes
                .and_then(read_counter)
                .map(|bytes| (bytes / MIB).max(0.0)),
            disk_write_mb_s: self
                .write_bytes
                .and_then(read_counter)
                .map(|bytes| (bytes / MIB).max(0.0)),
            disk_busy_pct: self.busy.and_then(read_counter).map(|v| v.max(0.0)),
        }
    }
}

impl Default for DiskSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for DiskSampler {
    fn drop(&mut self) {
        if !self.query.is_invalid() {
            unsafe {
                let _ = PdhCloseQuery(self.query);
            }
        }
    }
}

/// Reads one formatted counter as `f64`. Invalid counter states (for example a
/// rate counter without a previous sample) become `None`, never an error.
fn read_counter(counter: PDH_HCOUNTER) -> Option<f64> {
    let mut value = PDH_FMT_COUNTERVALUE::default();
    let status = unsafe { PdhGetFormattedCounterValue(counter, read_format(), None, &mut value) };
    if status != 0 {
        return None;
    }
    if value.CStatus != PDH_CSTATUS_VALID_DATA && value.CStatus != PDH_CSTATUS_NEW_DATA {
        return None;
    }
    let value = unsafe { value.Anonymous.doubleValue };
    value.is_finite().then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::Duration;

    #[test]
    fn live_disk_sampler_reads_total_disk_counters() {
        let mut sampler = DiskSampler::new();
        let priming = sampler.sample();
        assert_eq!(priming, DiskSnapshot::default(), "first collect only primes counters");

        // Generate a little real disk I/O so the average counters are defined.
        let path = std::env::temp_dir().join(format!(
            "blackbox-pdh-test-{}-{}.bin",
            std::process::id(),
            crate::models::now_ms()
        ));
        {
            let mut file = std::fs::File::create(&path).expect("create temp file");
            file.write_all(&vec![0x5Au8; 4 * 1024 * 1024]).expect("write");
            file.sync_all().expect("flush to disk");
        }
        std::thread::sleep(Duration::from_millis(600));
        let snap = sampler.sample();
        let _ = std::fs::remove_file(&path);

        assert!(
            snap.disk_latency_ms.is_some(),
            "Avg. Disk sec/Transfer should be readable: {snap:?}"
        );
        assert!(snap.disk_queue_length.is_some(), "Avg. Disk Queue Length missing: {snap:?}");
        assert!(snap.disk_read_mb_s.is_some(), "Disk Read Bytes/sec missing: {snap:?}");
        assert!(snap.disk_write_mb_s.is_some(), "Disk Write Bytes/sec missing: {snap:?}");
        assert!(snap.disk_busy_pct.is_some(), "% Disk Time missing: {snap:?}");
        assert!(snap.disk_latency_ms.unwrap() >= 0.0);
        assert!(snap.disk_read_mb_s.unwrap() >= 0.0);
        // Sanity: the counters must have observed at least some of the 4 MiB write.
        assert!(snap.disk_write_mb_s.unwrap() > 0.1, "write rate too low: {snap:?}");
    }
}
