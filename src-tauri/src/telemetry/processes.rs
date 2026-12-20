//! CPU, RAM and per-process sampling through `sysinfo` (the `system` feature
//! only). The ranking logic is a pure function so it can be tested with
//! fixtures, without depending on what the machine is doing.

use std::collections::HashMap;
use std::time::Instant;

use sysinfo::{
    CpuRefreshKind, MemoryRefreshKind, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System,
    UpdateKind,
};

use crate::error::{AppError, AppResult};
use crate::models::ProcessUsage;
use super::mining::{build_hit, MiningHit};
use super::{GIB, MIB};

const TOP_N: usize = 5;
const MIN_CPU_PCT: f64 = 0.1;
const MIN_IO_MB_S: f64 = 0.01;

#[derive(Debug, Clone)]
pub struct RawProcess {
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f64,
    pub ram_mb: f64,
    pub read_bytes: u64,
    pub write_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct SysSnapshot {
    pub cpu_pct: f64,
    pub cpu_freq_mhz: Option<f64>,
    pub ram_used_gb: f64,
    pub ram_pct: f64,
    pub top_processes: Vec<ProcessUsage>,
    pub mining_hits: Vec<MiningHit>,
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn clamp_pct(value: f64) -> f64 {
    if value.is_finite() {
        value.clamp(0.0, 100.0)
    } else {
        0.0
    }
}

fn process_refresh_kind() -> ProcessRefreshKind {
    ProcessRefreshKind::nothing()
        .with_cpu()
        .with_memory()
        .with_disk_usage()
        // Cached after the first refresh per process (mining-signal matcher).
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet)
}

/// Union of the top `top_n` processes by CPU and the top `top_n` by disk I/O
/// (read + write bytes during the elapsed interval), merged by PID.
///
/// * `elapsed_secs`: time since the previous process refresh (used to turn byte
///   deltas into MiB/s).
/// * Processes below `min_cpu_pct` / `min_io_mb_s` are not ranked, so an idle
///   machine returns an empty (or short) list instead of noise.
pub fn rank_top_processes(
    entries: &[RawProcess],
    elapsed_secs: f64,
    top_n: usize,
    min_cpu_pct: f64,
    min_io_mb_s: f64,
) -> Vec<ProcessUsage> {
    let elapsed = if elapsed_secs.is_finite() && elapsed_secs > 0.05 {
        elapsed_secs
    } else {
        1.0
    };

    let io_mb_s = |p: &RawProcess| -> (f64, f64) {
        (
            (p.read_bytes as f64 / MIB) / elapsed,
            (p.write_bytes as f64 / MIB) / elapsed,
        )
    };

    let mut by_cpu: Vec<&RawProcess> = entries
        .iter()
        .filter(|p| p.cpu_pct >= min_cpu_pct)
        .collect();
    by_cpu.sort_by(|a, b| {
        b.cpu_pct
            .partial_cmp(&a.cpu_pct)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.pid.cmp(&b.pid))
    });
    by_cpu.truncate(top_n);

    let mut by_io: Vec<(&RawProcess, f64)> = entries
        .iter()
        .map(|p| {
            let (read, write) = io_mb_s(p);
            (p, read + write)
        })
        .filter(|(_, io)| *io >= min_io_mb_s)
        .collect();
    by_io.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.0.pid.cmp(&b.0.pid))
    });
    by_io.truncate(top_n);

    let mut merged: HashMap<u32, ProcessUsage> = HashMap::new();

    let base = |p: &RawProcess| -> ProcessUsage {
        let (read, write) = io_mb_s(p);
        ProcessUsage {
            pid: p.pid,
            name: p.name.clone(),
            cpu_pct: round2(p.cpu_pct),
            ram_mb: round2(p.ram_mb),
            disk_read_mb_s: round2(read),
            disk_write_mb_s: round2(write),
            rank_cpu: None,
            rank_io: None,
        }
    };

    for (index, p) in by_cpu.iter().enumerate() {
        let entry = merged.entry(p.pid).or_insert_with(|| base(p));
        entry.cpu_pct = round2(p.cpu_pct);
        entry.ram_mb = round2(p.ram_mb);
        entry.rank_cpu = Some((index + 1) as u32);
    }
    for (index, (p, _io)) in by_io.iter().enumerate() {
        let (read, write) = io_mb_s(p);
        let entry = merged.entry(p.pid).or_insert_with(|| base(p));
        entry.cpu_pct = round2(p.cpu_pct);
        entry.ram_mb = round2(p.ram_mb);
        entry.disk_read_mb_s = round2(read);
        entry.disk_write_mb_s = round2(write);
        entry.rank_io = Some((index + 1) as u32);
    }

    let mut ranked: Vec<ProcessUsage> = merged.into_values().collect();
    ranked.sort_by(|a, b| match (a.rank_cpu, b.rank_cpu) {
        (Some(ra), Some(rb)) => ra.cmp(&rb).then(a.pid.cmp(&b.pid)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a
            .rank_io
            .cmp(&b.rank_io)
            .then(a.pid.cmp(&b.pid)),
    });
    ranked
}

/// Logical CPU count and total RAM of this machine, read once at startup to
/// fill the new session row.
pub fn machine_totals() -> AppResult<(u32, f64)> {
    let sampler = SysinfoSampler::new()?;
    Ok((sampler.cpu_cores(), sampler.ram_total_gb()))
}

/// Stateful sysinfo wrapper. CPU usage is delta-based, so create it, wait at
/// least `MINIMUM_CPU_UPDATE_INTERVAL` (200 ms), and only then call `sample()`.
pub struct SysinfoSampler {
    system: System,
    last_refresh: Instant,
}

impl SysinfoSampler {
    pub fn new() -> AppResult<Self> {
        let kind = RefreshKind::nothing()
            .with_cpu(CpuRefreshKind::everything())
            .with_memory(MemoryRefreshKind::everything());
        let mut system = System::new_with_specifics(kind)
            .map_err(|err| AppError::Internal(format!("sysinfo: {err}")))?;
        // Baseline process refresh (CPU and disk deltas are computed from the
        // previous refresh).
        system.refresh_processes_specifics(ProcessesToUpdate::All, true, process_refresh_kind());
        Ok(Self {
            system,
            last_refresh: Instant::now(),
        })
    }

    pub fn cpu_cores(&self) -> u32 {
        self.system.cpus().len().max(1) as u32
    }

    pub fn ram_total_gb(&self) -> f64 {
        self.system.total_memory() as f64 / GIB
    }

    pub fn sample(&mut self) -> SysSnapshot {
        self.system.refresh_cpu_specifics(CpuRefreshKind::everything());
        self.system
            .refresh_memory_specifics(MemoryRefreshKind::everything());
        self.system
            .refresh_processes_specifics(ProcessesToUpdate::All, true, process_refresh_kind());

        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refresh).as_secs_f64();
        self.last_refresh = now;

        let cpu_pct = clamp_pct(self.system.global_cpu_usage() as f64);

        let frequencies: Vec<u64> = self
            .system
            .cpus()
            .iter()
            .map(|cpu| cpu.frequency())
            .filter(|freq| *freq > 0)
            .collect();
        let cpu_freq_mhz = if frequencies.is_empty() {
            None
        } else {
            let avg = frequencies.iter().sum::<u64>() as f64 / frequencies.len() as f64;
            Some(avg.round())
        };

        let total_bytes = self.system.total_memory();
        let used_bytes = self.system.used_memory();
        let ram_used_gb = used_bytes as f64 / GIB;
        let ram_pct = if total_bytes > 0 {
            clamp_pct(used_bytes as f64 / total_bytes as f64 * 100.0)
        } else {
            0.0
        };

        let mut raw: Vec<RawProcess> = Vec::with_capacity(self.system.processes().len());
        let mut mining_hits: Vec<MiningHit> = Vec::new();
        for (pid, process) in self.system.processes() {
            let disk = process.disk_usage();
            let name = process.name().to_string_lossy().into_owned();
            let cpu_pct = process.cpu_usage() as f64;
            let exe_path = process.exe().map(|path| path.to_string_lossy().into_owned());
            let cmd_line = process
                .cmd()
                .iter()
                .map(|part| part.to_string_lossy())
                .collect::<Vec<_>>()
                .join(" ");
            if let Some(hit) = build_hit(
                pid.as_u32(),
                &name,
                cpu_pct,
                exe_path.as_deref(),
                &cmd_line,
            ) {
                mining_hits.push(hit);
            }
            raw.push(RawProcess {
                pid: pid.as_u32(),
                name,
                cpu_pct,
                ram_mb: process.memory() as f64 / MIB,
                read_bytes: disk.read_bytes,
                write_bytes: disk.written_bytes,
            });
        }
        mining_hits.sort_by_key(|hit| hit.pid);

        let top_processes =
            rank_top_processes(&raw, elapsed, TOP_N, MIN_CPU_PCT, MIN_IO_MB_S);

        SysSnapshot {
            cpu_pct,
            cpu_freq_mhz,
            ram_used_gb,
            ram_pct,
            top_processes,
            mining_hits,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, name: &str, cpu: f64, read_mb: u64, write_mb: u64) -> RawProcess {
        RawProcess {
            pid,
            name: name.to_string(),
            cpu_pct: cpu,
            ram_mb: 100.0 + pid as f64,
            read_bytes: read_mb * 1024 * 1024,
            write_bytes: write_mb * 1024 * 1024,
        }
    }

    #[test]
    fn ranks_top_five_cpu_and_top_five_io_and_merges_by_pid() {
        let entries = vec![
            proc(1, "cpu1.exe", 50.0, 0, 0),
            proc(2, "cpu2.exe", 40.0, 0, 0),
            proc(3, "shared.exe", 30.0, 100, 0),
            proc(4, "cpu4.exe", 20.0, 0, 0),
            proc(5, "cpu5.exe", 10.0, 0, 0),
            proc(6, "cpu6.exe", 5.0, 0, 0),
            proc(7, "io1.exe", 0.5, 10, 10),
            proc(8, "io2.exe", 0.0, 5, 0),
            proc(9, "io3.exe", 0.0, 0, 3),
            proc(10, "io4.exe", 0.0, 1, 1),
            proc(11, "io5.exe", 0.0, 0, 1),
            proc(12, "io6.exe", 0.0, 0, 0),
        ];
        let ranked = rank_top_processes(&entries, 1.0, 5, 0.1, 0.01);

        // Top 5 CPU: 1,2,3,4,5. Top 5 IO: 3 (100), 7 (20), 8 (5), 9 (3), 10 (2).
        assert_eq!(ranked.len(), 9, "union of 5 + 5 minus 1 shared = 9");

        let shared = ranked.iter().find(|p| p.pid == 3).unwrap();
        assert_eq!(shared.rank_cpu, Some(3));
        assert_eq!(shared.rank_io, Some(1));
        assert_eq!(shared.disk_read_mb_s, 100.0);

        let cpu_only: Vec<u32> = ranked
            .iter()
            .filter(|p| p.rank_cpu.is_some())
            .map(|p| p.pid)
            .collect();
        assert_eq!(cpu_only, vec![1, 2, 3, 4, 5]);

        let io_only: Vec<u32> = ranked
            .iter()
            .filter(|p| p.rank_io.is_some())
            .map(|p| p.pid)
            .collect();
        assert_eq!(io_only, vec![3, 7, 8, 9, 10]);

        // The shared entry comes first (CPU rank 1..5 order), then IO-only by IO rank.
        assert_eq!(ranked[0].pid, 1);
        assert_eq!(ranked[4].pid, 5);
        assert_eq!(ranked[5].pid, 7);
        assert_eq!(ranked[8].pid, 10);

        // Never more than 10 rows for top_n = 5.
        assert!(ranked.len() <= 10);
    }

    #[test]
    fn normalises_disk_rates_by_elapsed_time() {
        let entries = vec![proc(1, "writer.exe", 1.0, 0, 4)];
        let ranked = rank_top_processes(&entries, 2.0, 5, 0.1, 0.01);
        let writer = ranked.iter().find(|p| p.pid == 1).unwrap();
        assert_eq!(writer.disk_write_mb_s, 2.0, "4 MiB over 2 s = 2 MiB/s");
    }

    #[test]
    fn idle_machine_produces_empty_ranking() {
        let entries = vec![
            proc(1, "idle1.exe", 0.0, 0, 0),
            proc(2, "idle2.exe", 0.04, 0, 0),
            proc(3, "idle3.exe", 0.0, 0, 0),
        ];
        let ranked = rank_top_processes(&entries, 1.0, 5, 0.1, 0.01);
        assert!(ranked.is_empty());
    }

    #[test]
    fn ties_are_broken_by_pid_for_deterministic_output() {
        let entries = vec![
            proc(9, "b.exe", 10.0, 0, 0),
            proc(3, "a.exe", 10.0, 0, 0),
        ];
        let ranked = rank_top_processes(&entries, 1.0, 5, 0.1, 0.01);
        assert_eq!(ranked[0].pid, 3);
        assert_eq!(ranked[1].pid, 9);
    }

    #[test]
    fn live_sysinfo_sampler_reports_plausible_values() {
        let mut sampler = SysinfoSampler::new().expect("sysinfo sampler");
        assert!(sampler.cpu_cores() >= 1);
        assert!(sampler.ram_total_gb() > 0.5);
        std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL + std::time::Duration::from_millis(250));
        let snap = sampler.sample();
        assert!((0.0..=100.0).contains(&snap.cpu_pct), "cpu: {}", snap.cpu_pct);
        assert!((0.0..=100.0).contains(&snap.ram_pct), "ram: {}", snap.ram_pct);
        assert!(snap.ram_used_gb > 0.0);
        assert!(snap.top_processes.len() <= 10);
    }
}
