//! Real-time anomaly rules (S7).
//!
//! Each rule is evaluated against every 1 Hz sample. Consecutive triggering
//! seconds are folded into a single `anomalies` row (one episode): the row is
//! inserted when the episode starts, its peak is updated while the episode
//! keeps producing worse values, and `ended_at` is written when the condition
//! clears. The sustained CPU rule only emits an episode once the run has
//! lasted at least `anomaly.cpu.sustained_seconds` seconds.
//!
//! Rules and defaults:
//!   * SSD latency  : disk_latency_ms > 100 AND read+write < 25 MB/s  (critical >= 500 ms)
//!   * CPU sustained: CPU > 90 % for >= 10 s continuously            (critical >= 98 %)
//!   * RAM pressure : RAM > 90 %                                      (critical >= 97 %)
//!   * Thermal      : max(cpu, ssd) temperature > 90 °C               (critical >= 95 °C)
//!   * Fan load     : average CPU over the last 60 s >= 40 % (sustained
//!                    load; proxy for a high fan when the laptop exposes no
//!                    RPM sensor), attributed to the dominant process
//!   * CPU throttle : LHM clock <= 1600 MHz while CPU >= 50 % for >= 5 s
//!                    (frequency capped under load; record-only)

use std::cmp::Ordering;
use std::collections::{HashMap, VecDeque};

use rusqlite::Connection;
use serde_json::{json, Value as JsonValue};

use crate::error::AppResult;
use crate::models::*;
use crate::storage::repository;
use crate::telemetry::mining::MiningHit;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RuleKind {
    SsdLatency,
    CpuSustained,
    RamPressure,
    Thermal,
    FanLoad,
    CpuThrottle,
    CryptoMining,
}

impl RuleKind {
    fn as_str(self) -> &'static str {
        match self {
            RuleKind::SsdLatency => "ssd_latency",
            RuleKind::CpuSustained => "cpu_sustained",
            RuleKind::RamPressure => "ram_pressure",
            RuleKind::Thermal => "thermal",
            RuleKind::FanLoad => "fan_load",
            RuleKind::CpuThrottle => "cpu_throttle",
            RuleKind::CryptoMining => "crypto_mining",
        }
    }
}

#[derive(Debug, Clone)]
struct RuleDraft {
    value: f64,
    threshold: f64,
    unit: &'static str,
    critical: bool,
    message: String,
    top: Option<(u32, String)>,
    context: JsonValue,
    /// Timestamp of the peak second for this draft (equals `sample.ts` except
    /// for the sustained CPU rule, whose peak may be earlier in the run).
    peak_at: i64,
}

#[derive(Debug, Clone)]
struct ActiveEpisode {
    anomaly: Anomaly,
    /// Last second in which the condition held (used as `ended_at` on close).
    last_ts: i64,
}

#[derive(Debug, Clone)]
struct HitRun {
    start_ts: i64,
    last_ts: i64,
    /// Worst draft seen during the run so the episode reports the peak and
    /// not the value at the moment the required duration was reached.
    peak: RuleDraft,
}

#[derive(Debug, Clone)]
struct CpuRun {
    start_ts: i64,
    last_above_ts: i64,
    peak_cpu: f64,
    peak_ts: i64,
    episode: Option<Anomaly>,
}

#[derive(Debug, Clone)]
struct FanWindowPoint {
    ts: i64,
    cpu_pct: f64,
    processes: Vec<(u32, String, f64)>,
}

#[derive(Debug, Clone)]
struct ThrottleRun {
    start_ts: i64,
    last_ts: i64,
    min_clock: f64,
    min_ts: i64,
    peak_load: f64,
    temp_at_min: Option<f64>,
    episode: Option<Anomaly>,
}

#[derive(Debug, Clone)]
struct MiningRun {
    pid: u32,
    name: String,
    start_ts: i64,
    last_ts: i64,
}

#[derive(Debug, Default)]
pub struct AnomalyEvaluator {
    active: HashMap<RuleKind, ActiveEpisode>,
    pending: HashMap<RuleKind, HitRun>,
    cpu_run: Option<CpuRun>,
    fan_window: VecDeque<FanWindowPoint>,
    cpu_clock_mhz: Option<f64>,
    throttle_run: Option<ThrottleRun>,
    mining_hits: Vec<MiningHit>,
    mining_run: Option<MiningRun>,
}

fn score(value: f64, threshold: f64) -> f64 {
    if threshold > 0.0 {
        ((value / threshold) * 1000.0).round() / 1000.0
    } else {
        0.0
    }
}

fn severity(critical: bool) -> String {
    if critical { "critical".to_string() } else { "warning".to_string() }
}

fn process_json(p: &ProcessUsage) -> JsonValue {
    json!({
        "pid": p.pid,
        "name": p.name,
        "cpuPct": p.cpu_pct,
        "ramMb": p.ram_mb,
        "diskReadMbS": p.disk_read_mb_s,
        "diskWriteMbS": p.disk_write_mb_s,
    })
}

fn top_by_cpu(processes: &[ProcessUsage]) -> Option<&ProcessUsage> {
    processes.iter().max_by(|a, b| {
        a.cpu_pct
            .partial_cmp(&b.cpu_pct)
            .unwrap_or(Ordering::Equal)
            .then(b.pid.cmp(&a.pid))
    })
}

fn top_by_ram(processes: &[ProcessUsage]) -> Option<&ProcessUsage> {
    processes.iter().max_by(|a, b| {
        a.ram_mb
            .partial_cmp(&b.ram_mb)
            .unwrap_or(Ordering::Equal)
            .then(b.pid.cmp(&a.pid))
    })
}

fn top_by_io(processes: &[ProcessUsage]) -> Option<&ProcessUsage> {
    processes
        .iter()
        .filter(|p| p.io_mb_s() > 0.0)
        .max_by(|a, b| {
            a.io_mb_s()
                .partial_cmp(&b.io_mb_s())
                .unwrap_or(Ordering::Equal)
                .then(b.pid.cmp(&a.pid))
        })
}

/// Compact snapshot stored in `anomalies.context_json`: the metrics of the
/// peak second plus the processes involved (top 3 by CPU and the primary one).
fn snapshot_context(sample: &Sample, processes: &[ProcessUsage], top: Option<&ProcessUsage>) -> JsonValue {
    let mut by_cpu: Vec<&ProcessUsage> = processes.iter().collect();
    by_cpu.sort_by(|a, b| {
        b.cpu_pct
            .partial_cmp(&a.cpu_pct)
            .unwrap_or(Ordering::Equal)
            .then(a.pid.cmp(&b.pid))
    });
    by_cpu.truncate(3);

    json!({
        "cpuPct": sample.cpu_pct,
        "cpuFreqMhz": sample.cpu_freq_mhz,
        "ramPct": sample.ram_pct,
        "ramUsedGb": sample.ram_used_gb,
        "commitPct": sample.commit_pct,
        "diskLatencyMs": sample.disk_latency_ms,
        "diskReadLatencyMs": sample.disk_read_latency_ms,
        "diskWriteLatencyMs": sample.disk_write_latency_ms,
        "diskQueueLength": sample.disk_queue_length,
        "diskReadMbS": sample.disk_read_mb_s,
        "diskWriteMbS": sample.disk_write_mb_s,
        "diskBusyPct": sample.disk_busy_pct,
        "throughputMbS": sample.throughput_mb_s(),
        "cpuTempC": sample.cpu_temp_c,
        "ssdTempC": sample.ssd_temp_c,
        "fanRpm": sample.fan_rpm,
        "acOnline": sample.ac_online,
        "topProcess": top.map(process_json),
        "topProcesses": by_cpu.iter().map(|p| process_json(p)).collect::<Vec<_>>(),
    })
}

impl AnomalyEvaluator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Keeps the latest LibreHardwareMonitor CPU core clock for the throttle
    /// rule. Called by the collector on every tick (extras refresh every 5 s).
    pub fn observe_sensor_extras(&mut self, extras: &[ExtraSensor]) {
        self.cpu_clock_mhz = extras
            .iter()
            .find(|sensor| sensor.key == "cpu_core_clock_mhz")
            .map(|sensor| sensor.value)
            .filter(|value| value.is_finite() && *value > 0.0);
    }

    /// Keeps the mining-signal hits scanned by the sampler for this tick.
    /// Called by the collector before `evaluate`.
    pub fn observe_mining_hits(&mut self, hits: &[MiningHit]) {
        self.mining_hits.clear();
        self.mining_hits.extend_from_slice(hits);
    }

    /// Evaluates all rules for one persisted sample and returns the episode
    /// changes to surface in the UI feed.
    pub fn evaluate(
        &mut self,
        conn: &Connection,
        sample: &Sample,
        processes: &[ProcessUsage],
        settings: &Settings,
    ) -> AppResult<Vec<AnomalyChange>> {
        let mut changes = Vec::new();
        self.eval_ssd(conn, sample, processes, settings, &mut changes)?;
        self.eval_cpu(conn, sample, processes, settings, &mut changes)?;
        self.eval_ram(conn, sample, processes, settings, &mut changes)?;
        self.eval_thermal(conn, sample, processes, settings, &mut changes)?;
        self.eval_fan_load(conn, sample, processes, settings, &mut changes)?;
        self.eval_throttle(conn, sample, processes, settings, &mut changes)?;
        self.eval_mining(conn, sample, processes, settings, &mut changes)?;
        Ok(changes)
    }

    // -- SSD latency --------------------------------------------------------

    fn eval_ssd(
        &mut self,
        conn: &Connection,
        sample: &Sample,
        processes: &[ProcessUsage],
        settings: &Settings,
        changes: &mut Vec<AnomalyChange>,
    ) -> AppResult<()> {
        let throughput = sample.throughput_mb_s();
        let draft = match sample.disk_latency_ms {
            Some(latency)
                if latency > settings.ssd_latency_ms
                    && throughput < settings.ssd_throughput_ceiling_mb_s =>
            {
                let top = top_by_io(processes);
                let suffix = top
                    .map(|p| format!(" — Proceso top: {}", p.name))
                    .unwrap_or_default();
                Some(RuleDraft {
                    value: latency,
                    threshold: settings.ssd_latency_ms,
                    unit: "ms",
                    critical: latency >= settings.ssd_latency_critical_ms,
                    message: format!(
                        "Pico de latencia SSD: {:.0} ms con solo {:.1} MB/s{}",
                        latency, throughput, suffix
                    ),
                    top: top.map(|p| (p.pid, p.name.clone())),
                    context: snapshot_context(sample, processes, top),
                    peak_at: sample.ts,
                })
            }
            _ => None,
        };
        self.apply_sustained_hit(
            conn,
            RuleKind::SsdLatency,
            draft,
            sample,
            settings.ssd_sustained_seconds,
            changes,
        )
    }

    // -- RAM pressure -------------------------------------------------------

    fn eval_ram(
        &mut self,
        conn: &Connection,
        sample: &Sample,
        processes: &[ProcessUsage],
        settings: &Settings,
        changes: &mut Vec<AnomalyChange>,
    ) -> AppResult<()> {
        let draft = if sample.ram_pct > settings.ram_pressure_pct {
            let top = top_by_ram(processes);
            let suffix = top
                .map(|p| format!(" — Proceso top: {}", p.name))
                .unwrap_or_default();
            Some(RuleDraft {
                value: sample.ram_pct,
                threshold: settings.ram_pressure_pct,
                unit: "%",
                critical: sample.ram_pct >= settings.ram_critical_pct,
                message: format!(
                    "Presión de memoria: {:.1}% de RAM en uso{}",
                    sample.ram_pct, suffix
                ),
                top: top.map(|p| (p.pid, p.name.clone())),
                context: snapshot_context(sample, processes, top),
                peak_at: sample.ts,
            })
        } else {
            None
        };
        self.apply_hit_rule(conn, RuleKind::RamPressure, draft, sample, sample.ts, changes)
    }

    // -- Thermal ------------------------------------------------------------

    fn eval_thermal(
        &mut self,
        conn: &Connection,
        sample: &Sample,
        processes: &[ProcessUsage],
        settings: &Settings,
        changes: &mut Vec<AnomalyChange>,
    ) -> AppResult<()> {
        let draft = match sample.max_temperature() {
            Some((temp, sensor)) if temp > settings.thermal_limit_c => Some(RuleDraft {
                value: temp,
                threshold: settings.thermal_limit_c,
                unit: "°C",
                critical: temp >= settings.thermal_critical_c,
                message: format!("Temperatura elevada: {:.1} °C ({})", temp, sensor),
                top: None,
                context: snapshot_context(sample, processes, None),
                peak_at: sample.ts,
            }),
            _ => None,
        };
        self.apply_sustained_hit(
            conn,
            RuleKind::Thermal,
            draft,
            sample,
            settings.thermal_sustained_seconds,
            changes,
        )
    }

    // -- Sustained CPU ------------------------------------------------------

    fn eval_cpu(
        &mut self,
        conn: &Connection,
        sample: &Sample,
        processes: &[ProcessUsage],
        settings: &Settings,
        changes: &mut Vec<AnomalyChange>,
    ) -> AppResult<()> {
        let above = sample.cpu_pct > settings.cpu_sustained_pct;

        if !above {
            if let Some(run) = self.cpu_run.take() {
                if let Some(mut anomaly) = run.episode {
                    repository::close_anomaly(conn, anomaly.id, run.last_above_ts)?;
                    anomaly.ended_at = Some(run.last_above_ts);
                    changes.push(AnomalyChange {
                        action: AnomalyAction::Closed,
                        anomaly,
                    });
                }
            }
            return Ok(());
        }

        let mut new_peak = false;
        match self.cpu_run.as_mut() {
            None => {
                self.cpu_run = Some(CpuRun {
                    start_ts: sample.ts,
                    last_above_ts: sample.ts,
                    peak_cpu: sample.cpu_pct,
                    peak_ts: sample.ts,
                    episode: None,
                });
                new_peak = true;
            }
            Some(run) => {
                run.last_above_ts = sample.ts;
                if sample.cpu_pct > run.peak_cpu {
                    run.peak_cpu = sample.cpu_pct;
                    run.peak_ts = sample.ts;
                    new_peak = true;
                }
            }
        }

        let run = self.cpu_run.as_ref().expect("cpu run exists");
        let elapsed_ms = sample.ts - run.start_ts;
        let needed_ms = (settings.cpu_sustained_seconds as i64) * 1000;
        let top = top_by_cpu(processes);
        let suffix = top
            .map(|p| format!(" — Proceso top: {}", p.name))
            .unwrap_or_default();

        let draft = RuleDraft {
            value: run.peak_cpu,
            threshold: settings.cpu_sustained_pct,
            unit: "%",
            critical: run.peak_cpu >= settings.cpu_critical_pct,
            message: format!(
                "CPU sostenida: pico de {:.1}% durante {:.0} s{}",
                run.peak_cpu,
                elapsed_ms as f64 / 1000.0,
                suffix
            ),
            top: top.map(|p| (p.pid, p.name.clone())),
            context: snapshot_context(sample, processes, top),
            peak_at: run.peak_ts,
        };

        if run.episode.is_none() {
            // Emit only once the run exceeds the configured duration.
            if elapsed_ms >= needed_ms {
                let started_at = run.start_ts;
                let anomaly =
                    self.insert_episode(conn, RuleKind::CpuSustained, started_at, &draft, sample)?;
                if let Some(capacity) = self.cpu_run.as_mut() {
                    capacity.episode = Some(anomaly.clone());
                }
                changes.push(AnomalyChange {
                    action: AnomalyAction::Created,
                    anomaly,
                });
            }
        } else if new_peak {
            let capacity = self.cpu_run.as_mut().expect("cpu run exists");
            let anomaly = capacity.episode.as_mut().expect("cpu episode exists");
            apply_draft_to_peak(anomaly, &draft, sample);
            repository::update_anomaly_peak(conn, anomaly)?;
            changes.push(AnomalyChange {
                action: AnomalyAction::Updated,
                anomaly: anomaly.clone(),
            });
        }

        Ok(())
    }

    // -- Sustained fan load --------------------------------------------------

    /// Fan-load episodes: the average CPU over the configured rolling window
    /// at or above the threshold. Used as a proxy for a high fan on machines
    /// that expose no RPM sensor, attributed to the process that accumulated
    /// the most CPU during the window.
    fn eval_fan_load(
        &mut self,
        conn: &Connection,
        sample: &Sample,
        processes: &[ProcessUsage],
        settings: &Settings,
        changes: &mut Vec<AnomalyChange>,
    ) -> AppResult<()> {
        let window_seconds = settings.fan_load_window_seconds.max(1);
        let window_ms = (window_seconds as i64) * 1_000;
        let cutoff = sample.ts - window_ms;
        self.fan_window.push_back(FanWindowPoint {
            ts: sample.ts,
            cpu_pct: sample.cpu_pct,
            processes: processes
                .iter()
                .map(|p| (p.pid, p.name.clone(), p.cpu_pct))
                .collect(),
        });
        while self
            .fan_window
            .front()
            .map(|point| point.ts <= cutoff)
            .unwrap_or(false)
        {
            self.fan_window.pop_front();
        }

        let newest = self.fan_window.back().map(|p| p.ts).unwrap_or(sample.ts);
        let oldest = self.fan_window.front().map(|p| p.ts).unwrap_or(sample.ts);
        let active = self.active.contains_key(&RuleKind::FanLoad);
        // Starting an episode needs a full window (~1 Hz samples; tolerate up
        // to 1.5 s of dropped ticks). Once active, a transient missed tick must
        // not close it: the hysteresis below decides when the load is over.
        let covered = newest - oldest >= window_ms.saturating_sub(1_500);
        let window_ready = covered || active;
        let avg_cpu = if self.fan_window.is_empty() {
            0.0
        } else {
            self.fan_window.iter().map(|point| point.cpu_pct).sum::<f64>()
                / self.fan_window.len() as f64
        };

        // Hysteresis once an episode exists: close only when the average drops
        // 20 % below the threshold, so oscillating around it does not flap.
        let trigger = if active {
            settings.fan_load_cpu_pct * 0.8
        } else {
            settings.fan_load_cpu_pct
        };
        let draft = if window_ready && avg_cpu >= trigger {
            let top = dominant_process(&self.fan_window);
            let suffix = top
                .as_ref()
                .map(|(_, name)| format!(" — Proceso top: {name}"))
                .unwrap_or_default();
            let fan_suffix = sample
                .fan_rpm
                .map(|rpm| format!(" · Ventilador: {:.0} rpm", rpm))
                .unwrap_or_default();
            Some(RuleDraft {
                value: (avg_cpu * 10.0).round() / 10.0,
                threshold: settings.fan_load_cpu_pct,
                unit: "%",
                critical: false,
                message: format!(
                    "Carga sostenida de CPU: {:.1}% promedio en {:.0} s{} (posible ventilador alto){}",
                    avg_cpu, window_seconds as f64, suffix, fan_suffix
                ),
                top: top.map(|(pid, name)| (pid, name)),
                context: snapshot_context(sample, processes, top_by_cpu(processes)),
                peak_at: sample.ts,
            })
        } else {
            None
        };
        self.apply_hit_rule(conn, RuleKind::FanLoad, draft, sample, sample.ts, changes)
    }

    // -- CPU throttling ------------------------------------------------------

    /// Detects frequency capped under load using the LHM clock: CPU load at or
    /// above the configured threshold while the core clock is at or below the
    /// configured MHz for at least the configured seconds. Record-only.
    fn eval_throttle(
        &mut self,
        conn: &Connection,
        sample: &Sample,
        processes: &[ProcessUsage],
        settings: &Settings,
        changes: &mut Vec<AnomalyChange>,
    ) -> AppResult<()> {
        let clock = self.cpu_clock_mhz;
        let throttled = sample.cpu_pct >= settings.cpu_throttle_load_pct
            && clock
                .map(|mhz| mhz <= settings.cpu_throttle_max_mhz)
                .unwrap_or(false);

        if !throttled {
            if let Some(run) = self.throttle_run.take() {
                if let Some(mut anomaly) = run.episode {
                    repository::close_anomaly(conn, anomaly.id, run.last_ts)?;
                    anomaly.ended_at = Some(run.last_ts);
                    changes.push(AnomalyChange {
                        action: AnomalyAction::Closed,
                        anomaly,
                    });
                }
            }
            return Ok(());
        }

        let clock = clock.unwrap_or(settings.cpu_throttle_max_mhz);
        let mut new_min = false;
        match self.throttle_run.as_mut() {
            None => {
                self.throttle_run = Some(ThrottleRun {
                    start_ts: sample.ts,
                    last_ts: sample.ts,
                    min_clock: clock,
                    min_ts: sample.ts,
                    peak_load: sample.cpu_pct,
                    temp_at_min: sample.cpu_temp_c,
                    episode: None,
                });
                new_min = true;
            }
            Some(run) => {
                run.last_ts = sample.ts;
                if clock < run.min_clock {
                    run.min_clock = clock;
                    run.min_ts = sample.ts;
                    run.peak_load = sample.cpu_pct;
                    run.temp_at_min = sample.cpu_temp_c;
                    new_min = true;
                }
            }
        }

        let run = self.throttle_run.as_ref().expect("throttle run exists");
        let elapsed_ms = sample.ts - run.start_ts;
        let needed_ms = (settings.cpu_throttle_seconds as i64) * 1_000;
        let top = top_by_cpu(processes);
        let suffix = top
            .map(|p| format!(" — Proceso top: {}", p.name))
            .unwrap_or_default();
        let temp_suffix = run
            .temp_at_min
            .map(|temp| format!(" · {:.0} °C", temp))
            .unwrap_or_default();
        let draft = RuleDraft {
            value: (run.min_clock * 10.0).round() / 10.0,
            threshold: settings.cpu_throttle_max_mhz,
            unit: "MHz",
            critical: false,
            message: format!(
                "CPU limitada: {:.0} MHz con carga {:.0}% durante {:.0} s{}{}",
                run.min_clock,
                run.peak_load,
                elapsed_ms as f64 / 1000.0,
                temp_suffix,
                suffix
            ),
            top: top.map(|p| (p.pid, p.name.clone())),
            context: snapshot_context(sample, processes, top),
            peak_at: run.min_ts,
        };

        if run.episode.is_none() {
            if elapsed_ms >= needed_ms {
                let started_at = run.start_ts;
                let anomaly =
                    self.insert_episode(conn, RuleKind::CpuThrottle, started_at, &draft, sample)?;
                if let Some(capacity) = self.throttle_run.as_mut() {
                    capacity.episode = Some(anomaly.clone());
                }
                changes.push(AnomalyChange {
                    action: AnomalyAction::Created,
                    anomaly,
                });
            }
        } else if new_min {
            let capacity = self.throttle_run.as_mut().expect("throttle run exists");
            let anomaly = capacity.episode.as_mut().expect("throttle episode exists");
            apply_draft_to_peak(anomaly, &draft, sample);
            repository::update_anomaly_peak(conn, anomaly)?;
            changes.push(AnomalyChange {
                action: AnomalyAction::Updated,
                anomaly: anomaly.clone(),
            });
        }
        Ok(())
    }

    // -- Crypto-mining guard -------------------------------------------------

    /// Requires a miner signal (binary name, Stratum URL, pool host or miner
    /// flags) kept at or above the configured process CPU threshold for the
    /// configured duration. Dominant hit wins; candidate changes reset the run.
    fn eval_mining(
        &mut self,
        conn: &Connection,
        sample: &Sample,
        processes: &[ProcessUsage],
        settings: &Settings,
        changes: &mut Vec<AnomalyChange>,
    ) -> AppResult<()> {
        let candidate = self
            .mining_hits
            .iter()
            .filter(|hit| {
                hit.cpu_pct.is_finite() && hit.cpu_pct >= settings.crypto_mining_cpu_pct
            })
            .max_by(|a, b| {
                a.cpu_pct
                    .partial_cmp(&b.cpu_pct)
                    .unwrap_or(Ordering::Equal)
                    .then_with(|| b.pid.cmp(&a.pid))
            })
            .cloned();

        let draft = match candidate {
            Some(hit) => {
                let same = self
                    .mining_run
                    .as_ref()
                    .is_some_and(|run| run.pid == hit.pid && run.name == hit.name);
                if !same {
                    self.mining_run = Some(MiningRun {
                        pid: hit.pid,
                        name: hit.name.clone(),
                        start_ts: sample.ts,
                        last_ts: sample.ts,
                    });
                } else if let Some(run) = self.mining_run.as_mut() {
                    run.last_ts = sample.ts;
                }
                let run = self.mining_run.as_ref().expect("mining run exists");
                let elapsed = sample.ts - run.start_ts;
                let needed = (settings.crypto_mining_seconds as i64).saturating_mul(1000);
                if elapsed >= needed {
                    let top = processes.iter().find(|p| p.pid == hit.pid);
                    let mut context = snapshot_context(sample, processes, top);
                    if let Some(obj) = context.as_object_mut() {
                        obj.insert(
                            "mining".into(),
                            json!({
                                "pid": hit.pid,
                                "name": hit.name,
                                "indicators": &hit.indicators,
                                "evidence": &hit.evidence,
                                "cpuPct": hit.cpu_pct,
                            }),
                        );
                    }
                    Some(RuleDraft {
                        value: hit.cpu_pct,
                        threshold: settings.crypto_mining_cpu_pct,
                        unit: "%",
                        critical: false,
                        message: format!(
                            "Posible minero: {} — {} · CPU {:.1}%",
                            hit.name,
                            hit.indicators.join(", "),
                            hit.cpu_pct
                        ),
                        top: Some((hit.pid, hit.name.clone())),
                        context,
                        peak_at: sample.ts,
                    })
                } else {
                    None
                }
            }
            None => {
                self.mining_run = None;
                None
            }
        };
        self.apply_hit_rule(conn, RuleKind::CryptoMining, draft, sample, sample.ts, changes)
    }

    // -- Shared episode lifecycle (SSD, RAM, thermal) -----------------------

    /// Rules that fire on a single sample (RAM) or after a sustained run
    /// (SSD, thermal) converge here once the episode can be opened.
    fn apply_hit_rule(
        &mut self,
        conn: &Connection,
        kind: RuleKind,
        draft: Option<RuleDraft>,
        sample: &Sample,
        started_at: i64,
        changes: &mut Vec<AnomalyChange>,
    ) -> AppResult<()> {
        match draft {
            Some(draft) => {
                if let Some(active) = self.active.get_mut(&kind) {
                    active.last_ts = sample.ts;
                    if draft.value > active.anomaly.value {
                        apply_draft_to_peak(&mut active.anomaly, &draft, sample);
                        repository::update_anomaly_peak(conn, &active.anomaly)?;
                        changes.push(AnomalyChange {
                            action: AnomalyAction::Updated,
                            anomaly: active.anomaly.clone(),
                        });
                    }
                } else {
                    let anomaly = self.insert_episode(conn, kind, started_at, &draft, sample)?;
                    changes.push(AnomalyChange {
                        action: AnomalyAction::Created,
                        anomaly: anomaly.clone(),
                    });
                    self.active.insert(
                        kind,
                        ActiveEpisode {
                            anomaly,
                            last_ts: sample.ts,
                        },
                    );
                }
            }
            None => {
                if let Some(active) = self.active.remove(&kind) {
                    let ended_at = active.last_ts;
                    repository::close_anomaly(conn, active.anomaly.id, ended_at)?;
                    let mut anomaly = active.anomaly;
                    anomaly.ended_at = Some(ended_at);
                    changes.push(AnomalyChange {
                        action: AnomalyAction::Closed,
                        anomaly,
                    });
                }
            }
        }
        Ok(())
    }

    /// Gated variant of `apply_hit_rule`: the condition must hold for
    /// `sustained_seconds` before an episode opens, so short spikes of a
    /// couple of seconds are ignored. While the run is pending, the worst
    /// draft is kept so the episode reports the peak (value, message and
    /// context from that second). The run starts at the first above-threshold
    /// second and resets as soon as the condition clears.
    fn apply_sustained_hit(
        &mut self,
        conn: &Connection,
        kind: RuleKind,
        draft: Option<RuleDraft>,
        sample: &Sample,
        sustained_seconds: u64,
        changes: &mut Vec<AnomalyChange>,
    ) -> AppResult<()> {
        match draft {
            None => {
                self.pending.remove(&kind);
                self.apply_hit_rule(conn, kind, None, sample, sample.ts, changes)
            }
            Some(draft) => {
                // An open episode keeps folding samples until it closes.
                if self.active.contains_key(&kind) || sustained_seconds == 0 {
                    self.pending.remove(&kind);
                    return self.apply_hit_rule(
                        conn,
                        kind,
                        Some(draft),
                        sample,
                        sample.ts,
                        changes,
                    );
                }
                let started_at = match self.pending.get_mut(&kind) {
                    Some(run) => {
                        run.last_ts = sample.ts;
                        if draft.value > run.peak.value {
                            run.peak = draft;
                        }
                        run.start_ts
                    }
                    None => {
                        let start = sample.ts;
                        self.pending.insert(
                            kind,
                            HitRun {
                                start_ts: start,
                                last_ts: start,
                                peak: draft,
                            },
                        );
                        start
                    }
                };
                let elapsed_ms = sample.ts - started_at;
                if elapsed_ms >= (sustained_seconds as i64) * 1000 {
                    let run = self.pending.remove(&kind).expect("pending run exists");
                    self.apply_hit_rule(conn, kind, Some(run.peak), sample, started_at, changes)
                } else {
                    Ok(())
                }
            }
        }
    }

    fn insert_episode(
        &self,
        conn: &Connection,
        kind: RuleKind,
        started_at: i64,
        draft: &RuleDraft,
        sample: &Sample,
    ) -> AppResult<Anomaly> {
        let mut anomaly = Anomaly {
            id: 0,
            session_id: sample.session_id,
            kind: kind.as_str().to_string(),
            severity: severity(draft.critical),
            started_at,
            peak_at: draft.peak_at,
            ended_at: None,
            value: draft.value,
            threshold: draft.threshold,
            unit: draft.unit.to_string(),
            score: score(draft.value, draft.threshold),
            message: draft.message.clone(),
            top_process_name: draft.top.as_ref().map(|(_, name)| name.clone()),
            top_process_pid: draft.top.as_ref().map(|(pid, _)| *pid),
            sample_id: Some(sample.id),
            context: draft.context.clone(),
        };
        anomaly.id = repository::insert_anomaly(conn, &anomaly)?;
        Ok(anomaly)
    }
}

/// Dominant process across the fan-load window: the one that accumulated the
/// most CPU (by summed per-second CPU %), with the pid of its peak second.
fn dominant_process(window: &VecDeque<FanWindowPoint>) -> Option<(u32, String)> {
    struct Accum {
        peak_pid: u32,
        display_name: String,
        total_cpu: f64,
        peak_cpu: f64,
    }
    let mut totals: HashMap<String, Accum> = HashMap::new();
    for point in window {
        for (pid, name, cpu) in &point.processes {
            if *cpu <= 0.0 {
                continue;
            }
            let entry = totals
                .entry(name.to_ascii_lowercase())
                .or_insert_with(|| Accum {
                    peak_pid: *pid,
                    display_name: name.clone(),
                    total_cpu: 0.0,
                    peak_cpu: *cpu,
                });
            entry.total_cpu += *cpu;
            if *cpu > entry.peak_cpu {
                entry.peak_cpu = *cpu;
                entry.peak_pid = *pid;
            }
        }
    }
    totals
        .into_values()
        .max_by(|a, b| {
            a.total_cpu
                .partial_cmp(&b.total_cpu)
                .unwrap_or(Ordering::Equal)
                .then_with(|| b.peak_pid.cmp(&a.peak_pid))
        })
        .map(|acc| (acc.peak_pid, acc.display_name))
}

fn apply_draft_to_peak(anomaly: &mut Anomaly, draft: &RuleDraft, sample: &Sample) {
    anomaly.severity = severity(draft.critical);
    anomaly.peak_at = draft.peak_at;
    anomaly.value = draft.value;
    anomaly.threshold = draft.threshold;
    anomaly.unit = draft.unit.to_string();
    anomaly.score = score(draft.value, draft.threshold);
    anomaly.message = draft.message.clone();
    anomaly.top_process_name = draft.top.as_ref().map(|(_, name)| name.clone());
    anomaly.top_process_pid = draft.top.as_ref().map(|(pid, _)| *pid);
    anomaly.sample_id = Some(sample.id);
    anomaly.context = draft.context.clone();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::migrations::test_connection;
    use rusqlite::params;

    struct Fixture {
        conn: Connection,
        session_id: i64,
        ts: i64,
    }

    impl Fixture {
        fn new() -> Self {
            let conn = test_connection();
            let session_id =
                repository::create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(100)).unwrap();
            Self { conn, session_id, ts: 10_000 }
        }

        /// Persists a sample (satisfying anomaly FKs) and returns it with its id.
        fn persist(&mut self, mut sample: Sample, procs: &[ProcessUsage]) -> Sample {
            sample.session_id = self.session_id;
            let id = repository::insert_sample_tx(&mut self.conn, self.session_id, &sample, procs)
                .unwrap();
            sample.id = id;
            sample
        }

        fn anomalies(&self) -> Vec<Anomaly> {
            repository::list_anomalies(&self.conn, &AnomalyFilter::default()).unwrap()
        }
    }

    fn proc(pid: u32, name: &str, cpu: f64, ram_mb: f64, io_mb_s: f64) -> ProcessUsage {
        ProcessUsage {
            pid,
            name: name.into(),
            cpu_pct: cpu,
            ram_mb,
            disk_read_mb_s: io_mb_s,
            disk_write_mb_s: 0.0,
            rank_cpu: Some(1),
            rank_io: None,
        }
    }

    fn base_sample(ts: i64) -> Sample {
        Sample {
            ts,
            cpu_pct: 10.0,
            ram_pct: 50.0,
            ram_used_gb: 8.0,
            disk_latency_ms: Some(1.0),
            disk_read_mb_s: Some(1.0),
            disk_write_mb_s: Some(1.0),
            ..Sample::default()
        }
    }

    #[test]
    fn ssd_latency_rule_requires_low_throughput_and_folds_episodes() {
        let mut fx = Fixture::new();
        let mut eval = AnomalyEvaluator::new();
        let mut settings = Settings::default();
        settings.ssd_sustained_seconds = 0; // older single-sample semantics
        let procs = vec![
            proc(100, "SearchIndexer.exe", 12.0, 210.0, 1.2),
            proc(200, "BlackBox.exe", 1.0, 40.0, 0.1),
        ];

        // Latency 120 ms with 2 MB/s total throughput -> warning, Created.
        let mut s = base_sample(fx.ts);
        s.disk_latency_ms = Some(120.0);
        s.disk_read_mb_s = Some(1.5);
        s.disk_write_mb_s = Some(0.5);
        let s = fx.persist(s, &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].action, AnomalyAction::Created);
        let a = &changes[0].anomaly;
        assert_eq!(a.kind, "ssd_latency");
        assert_eq!(a.severity, "warning");
        assert_eq!(a.unit, "ms");
        assert_eq!(a.value, 120.0);
        assert_eq!(a.threshold, 100.0);
        assert_eq!(a.started_at, s.ts);
        assert_eq!(a.top_process_name.as_deref(), Some("SearchIndexer.exe"));
        assert_eq!(a.top_process_pid, Some(100));
        assert_eq!(a.context["topProcess"]["name"], "SearchIndexer.exe");
        assert!(a.message.contains("120 ms"));
        assert!(a.message.contains("SearchIndexer.exe"));
        assert_eq!(a.ended_at, None);

        // Next second: 800 ms with 0.5 MB/s -> same episode updated to critical.
        fx.ts += 1_000;
        let mut s2 = base_sample(fx.ts);
        s2.disk_latency_ms = Some(800.0);
        s2.disk_read_mb_s = Some(0.4);
        s2.disk_write_mb_s = Some(0.1);
        let s2 = fx.persist(s2, &procs);
        let changes = eval.evaluate(&fx.conn, &s2, &procs, &settings).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].action, AnomalyAction::Updated);
        assert_eq!(changes[0].anomaly.id, a.id);
        assert_eq!(changes[0].anomaly.severity, "critical");
        assert_eq!(changes[0].anomaly.value, 800.0);
        assert_eq!(changes[0].anomaly.started_at, s.ts, "episode start stays");
        assert_eq!(changes[0].anomaly.peak_at, s2.ts);
        assert_eq!(fx.anomalies().len(), 1, "still a single row");

        // Same value again -> no duplicate change, no new row.
        fx.ts += 1_000;
        let mut s3 = base_sample(fx.ts);
        s3.disk_latency_ms = Some(800.0);
        s3.disk_read_mb_s = Some(0.4);
        s3.disk_write_mb_s = Some(0.1);
        let s3 = fx.persist(s3, &procs);
        let changes = eval.evaluate(&fx.conn, &s3, &procs, &settings).unwrap();
        assert!(changes.is_empty());
        assert_eq!(fx.anomalies().len(), 1);

        // Condition clears (latency back to 1 ms) -> Closed with ended_at = last triggering ts.
        fx.ts += 1_000;
        let s4 = fx.persist(base_sample(fx.ts), &procs);
        let changes = eval.evaluate(&fx.conn, &s4, &procs, &settings).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].action, AnomalyAction::Closed);
        assert_eq!(changes[0].anomaly.ended_at, Some(s3.ts));

        let stored = &fx.anomalies()[0];
        assert_eq!(stored.id, a.id);
        assert_eq!(stored.ended_at, Some(s3.ts));
        assert_eq!(stored.value, 800.0);
    }

    #[test]
    fn ssd_rule_ignores_high_latency_with_high_throughput_and_low_latency() {
        let mut fx = Fixture::new();
        let mut eval = AnomalyEvaluator::new();
        let settings = Settings::default();
        let procs: Vec<ProcessUsage> = vec![];

        // High throughput: not an anomaly even with 300 ms latency.
        let mut s = base_sample(fx.ts);
        s.disk_latency_ms = Some(300.0);
        s.disk_read_mb_s = Some(40.0);
        s.disk_write_mb_s = Some(10.0);
        let s = fx.persist(s, &procs);
        assert!(eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap().is_empty());

        // Low latency: not an anomaly.
        fx.ts += 1_000;
        let mut s2 = base_sample(fx.ts);
        s2.disk_latency_ms = Some(50.0);
        s2.disk_read_mb_s = Some(0.1);
        s2.disk_write_mb_s = Some(0.1);
        let s2 = fx.persist(s2, &procs);
        assert!(eval.evaluate(&fx.conn, &s2, &procs, &settings).unwrap().is_empty());

        // Missing disk latency: no anomaly.
        fx.ts += 1_000;
        let mut s3 = base_sample(fx.ts);
        s3.disk_latency_ms = None;
        let s3 = fx.persist(s3, &procs);
        assert!(eval.evaluate(&fx.conn, &s3, &procs, &settings).unwrap().is_empty());
        assert!(fx.anomalies().is_empty());
    }

    #[test]
    fn cpu_rule_needs_more_than_sustained_seconds_and_tracks_peak() {
        let mut fx = Fixture::new();
        let mut eval = AnomalyEvaluator::new();
        let settings = Settings::default(); // 90 % for 10 s
        let procs = vec![proc(7, "node.exe", 95.0, 300.0, 0.0)];

        // 10 samples above 90 % at t0..t0+9s => elapsed 9 s, still nothing.
        let start = fx.ts;
        for i in 0..10i64 {
            fx.ts = start + i * 1_000;
            let mut s = base_sample(fx.ts);
            s.cpu_pct = 92.0 + i as f64;
            let s = fx.persist(s, &procs);
            let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
            assert!(changes.is_empty(), "must not fire before 10 s (tick {i})");
        }
        assert!(fx.anomalies().is_empty());

        // 11th consecutive second: elapsed 10 s -> Created.
        fx.ts = start + 10_000;
        let mut s = base_sample(fx.ts);
        s.cpu_pct = 93.0;
        let s = fx.persist(s, &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].action, AnomalyAction::Created);
        let a = &changes[0].anomaly;
        assert_eq!(a.kind, "cpu_sustained");
        assert_eq!(a.started_at, start, "episode starts when CPU crossed the threshold");
        assert_eq!(a.peak_at, start + 9_000, "peak was at the 10th sample");
        assert_eq!(a.value, 101.0);
        assert_eq!(a.severity, "critical", "101 % peak >= 98 % critical threshold");
        assert!(a.message.contains("node.exe"));
        let id = a.id;

        // New higher peak at 102 % -> Updated on the same row.
        fx.ts = start + 11_000;
        let mut s = base_sample(fx.ts);
        s.cpu_pct = 102.0;
        let s = fx.persist(s, &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].action, AnomalyAction::Updated);
        assert_eq!(changes[0].anomaly.id, id);
        assert_eq!(changes[0].anomaly.value, 102.0);
        assert_eq!(changes[0].anomaly.peak_at, fx.ts);
        assert_eq!(fx.anomalies().len(), 1);

        // CPU drops -> Closed at last above-threshold second.
        fx.ts = start + 12_000;
        let s = fx.persist(base_sample(fx.ts), &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].action, AnomalyAction::Closed);
        assert_eq!(changes[0].anomaly.ended_at, Some(start + 11_000));

        // A second run of only 5 s must not create a new episode.
        let start2 = fx.ts + 5_000;
        for i in 0..5i64 {
            fx.ts = start2 + i * 1_000;
            let mut s = base_sample(fx.ts);
            s.cpu_pct = 95.0;
            let s = fx.persist(s, &procs);
            assert!(eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap().is_empty());
        }
        fx.ts += 1_000;
        let s = fx.persist(base_sample(fx.ts), &procs);
        assert!(eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap().is_empty());
        assert_eq!(fx.anomalies().len(), 1);
    }

    #[test]
    fn short_cpu_spike_below_duration_or_below_threshold_never_fires() {
        let mut fx = Fixture::new();
        let mut eval = AnomalyEvaluator::new();
        let settings = Settings::default();
        let procs = vec![proc(1, "burst.exe", 99.0, 10.0, 0.0)];

        // 9 seconds at 99 % (below the 10 s requirement).
        for i in 0..9i64 {
            let mut s = base_sample(fx.ts + i * 1_000);
            s.cpu_pct = 99.0;
            let s = fx.persist(s, &procs);
            assert!(eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap().is_empty());
        }
        // 10th tick drops below threshold.
        fx.ts += 9_000;
        let s = fx.persist(base_sample(fx.ts), &procs);
        assert!(eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap().is_empty());
        assert!(fx.anomalies().is_empty());
    }

    #[test]
    fn ram_pressure_episode_uses_top_memory_process_and_critical_threshold() {
        let mut fx = Fixture::new();
        let mut eval = AnomalyEvaluator::new();
        let settings = Settings::default();
        let procs = vec![
            proc(1, "chrome.exe", 10.0, 2200.0, 0.0),
            proc(2, "node.exe", 20.0, 900.0, 0.0),
        ];

        let mut s = base_sample(fx.ts);
        s.ram_pct = 92.0;
        let s = fx.persist(s, &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        assert_eq!(changes.len(), 1);
        let a = &changes[0].anomaly;
        assert_eq!(a.kind, "ram_pressure");
        assert_eq!(a.severity, "warning");
        assert_eq!(a.top_process_name.as_deref(), Some("chrome.exe"));
        assert!(a.message.contains("92.0%"));
        assert_eq!(a.unit, "%");

        fx.ts += 1_000;
        let mut s2 = base_sample(fx.ts);
        s2.ram_pct = 97.5;
        let s2 = fx.persist(s2, &procs);
        let changes = eval.evaluate(&fx.conn, &s2, &procs, &settings).unwrap();
        assert_eq!(changes[0].action, AnomalyAction::Updated);
        assert_eq!(changes[0].anomaly.severity, "critical");
        assert_eq!(changes[0].anomaly.value, 97.5);

        fx.ts += 1_000;
        let s3 = fx.persist(base_sample(fx.ts), &procs);
        let changes = eval.evaluate(&fx.conn, &s3, &procs, &settings).unwrap();
        assert_eq!(changes[0].action, AnomalyAction::Closed);
        assert_eq!(fx.anomalies().len(), 1);
    }

    #[test]
    fn thermal_rule_only_fires_when_a_sensor_is_available() {
        let mut fx = Fixture::new();
        let mut eval = AnomalyEvaluator::new();
        let mut settings = Settings::default();
        settings.thermal_sustained_seconds = 0; // older single-sample semantics
        let procs: Vec<ProcessUsage> = vec![];

        // No sensors -> thermal never fires.
        let s = fx.persist(base_sample(fx.ts), &procs);
        assert!(eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap().is_empty());

        // CPU sensor at 91 C -> warning.
        fx.ts += 1_000;
        let mut s = base_sample(fx.ts);
        s.cpu_temp_c = Some(91.0);
        let s = fx.persist(s, &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].action, AnomalyAction::Created);
        assert_eq!(changes[0].anomaly.kind, "thermal");
        assert_eq!(changes[0].anomaly.unit, "°C");
        assert_eq!(changes[0].anomaly.severity, "warning");
        assert!(changes[0].anomaly.message.contains("CPU"));

        // SSD hotter than CPU: 96.5 C -> Updated to critical with SSD label.
        fx.ts += 1_000;
        let mut s = base_sample(fx.ts);
        s.cpu_temp_c = Some(91.0);
        s.ssd_temp_c = Some(96.5);
        let s = fx.persist(s, &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        assert_eq!(changes[0].action, AnomalyAction::Updated);
        assert_eq!(changes[0].anomaly.severity, "critical");
        assert_eq!(changes[0].anomaly.value, 96.5);
        assert!(changes[0].anomaly.message.contains("SSD"));

        // Sensor disappears -> episode closes.
        fx.ts += 1_000;
        let s = fx.persist(base_sample(fx.ts), &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        assert_eq!(changes[0].action, AnomalyAction::Closed);
        assert_eq!(fx.anomalies().len(), 1);
    }

    #[test]
    fn short_ssd_spike_is_ignored_but_sustained_latency_opens_an_episode() {
        let mut fx = Fixture::new();
        let mut eval = AnomalyEvaluator::new();
        let settings = Settings::default(); // ssd_sustained_seconds = 3
        let procs = vec![proc(100, "msedgewebview2.exe", 5.0, 120.0, 0.2)];
        let start = fx.ts;

        // 2-second spike: below the 3 s requirement, no anomaly.
        for i in 0..2i64 {
            fx.ts = start + i * 1_000;
            let mut s = base_sample(fx.ts);
            s.disk_latency_ms = Some(400.0);
            s.disk_read_mb_s = Some(0.2);
            s.disk_write_mb_s = Some(0.1);
            let s = fx.persist(s, &procs);
            assert!(
                eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap().is_empty(),
                "short spike at tick {i}"
            );
        }
        // A normal sample clears the pending run.
        fx.ts = start + 2_000;
        let s = fx.persist(base_sample(fx.ts), &procs);
        assert!(eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap().is_empty());
        assert!(fx.anomalies().is_empty());

        // Sustained run 400, 600, 500, 450 ms at t3..t6 -> fires at elapsed 3 s.
        let vals = [400.0, 600.0, 500.0, 450.0];
        let mut created = None;
        for (i, value) in vals.iter().enumerate() {
            fx.ts = start + (3 + i as i64) * 1_000;
            let mut s = base_sample(fx.ts);
            s.disk_latency_ms = Some(*value);
            s.disk_read_mb_s = Some(0.2);
            s.disk_write_mb_s = Some(0.1);
            let s = fx.persist(s, &procs);
            let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
            if i < vals.len() - 1 {
                assert!(changes.is_empty(), "must wait for 3 s (tick {i})");
            } else {
                assert_eq!(changes.len(), 1);
                created = Some(changes[0].anomaly.clone());
            }
        }
        let a = created.expect("episode created");
        assert_eq!(a.kind, "ssd_latency");
        assert_eq!(a.started_at, start + 3_000, "starts at the first above-threshold second");
        assert_eq!(a.peak_at, start + 4_000, "peak is the 600 ms sample");
        assert_eq!(a.value, 600.0);
        assert_eq!(a.severity, "critical");
        assert_eq!(a.top_process_name.as_deref(), Some("msedgewebview2.exe"));
        assert!(a.message.contains("600 ms"));

        fx.ts = start + 7_000;
        let s = fx.persist(base_sample(fx.ts), &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].action, AnomalyAction::Closed);
        assert_eq!(changes[0].anomaly.ended_at, Some(start + 6_000));
        assert_eq!(fx.anomalies().len(), 1);
    }

    #[test]
    fn short_thermal_spike_is_ignored_but_sustained_heat_opens_an_episode() {
        let mut fx = Fixture::new();
        let mut eval = AnomalyEvaluator::new();
        let settings = Settings::default(); // thermal_sustained_seconds = 5
        let procs: Vec<ProcessUsage> = vec![];
        let start = fx.ts;

        // 4-second burst at 97 C: below the 5 s requirement.
        for i in 0..4i64 {
            fx.ts = start + i * 1_000;
            let mut s = base_sample(fx.ts);
            s.cpu_temp_c = Some(97.0);
            let s = fx.persist(s, &procs);
            assert!(
                eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap().is_empty(),
                "burst at tick {i}"
            );
        }
        fx.ts = start + 4_000;
        let s = fx.persist(base_sample(fx.ts), &procs);
        assert!(eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap().is_empty());
        assert!(fx.anomalies().is_empty());

        // Sustained heat: 92, 94, 96, 93, 91, 92 C at t5..t10 -> fires at elapsed 5 s.
        let temps = [92.0, 94.0, 96.0, 93.0, 91.0, 92.0];
        let mut a = None;
        for (i, temp) in temps.iter().enumerate() {
            fx.ts = start + (5 + i as i64) * 1_000;
            let mut s = base_sample(fx.ts);
            s.cpu_temp_c = Some(*temp);
            let s = fx.persist(s, &procs);
            let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
            if i < temps.len() - 1 {
                assert!(changes.is_empty(), "must wait for 5 s (tick {i})");
            } else {
                assert_eq!(changes.len(), 1);
                a = Some(changes[0].anomaly.clone());
            }
        }
        let a = a.expect("thermal episode");
        assert_eq!(a.kind, "thermal");
        assert_eq!(a.started_at, start + 5_000);
        assert_eq!(a.peak_at, start + 7_000, "peak 96 C at the third sample");
        assert_eq!(a.value, 96.0);
        assert_eq!(a.severity, "critical");
        assert!(a.message.contains("CPU"));
        assert_eq!(fx.anomalies().len(), 1);

        fx.ts = start + 11_000;
        let s = fx.persist(base_sample(fx.ts), &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        assert_eq!(changes[0].action, AnomalyAction::Closed);
        assert_eq!(changes[0].anomaly.ended_at, Some(start + 10_000));
    }

    #[test]
    fn rules_are_independent_within_the_same_tick() {
        let mut fx = Fixture::new();
        let mut eval = AnomalyEvaluator::new();
        let mut settings = Settings::default();
        settings.ssd_sustained_seconds = 0;
        settings.thermal_sustained_seconds = 0;
        let procs = vec![proc(5, "hot.exe", 99.0, 4000.0, 0.0)];

        let mut s = base_sample(fx.ts);
        s.cpu_pct = 95.0;
        s.ram_pct = 93.0;
        s.cpu_temp_c = Some(92.0);
        s.disk_latency_ms = Some(400.0);
        s.disk_read_mb_s = Some(0.2);
        s.disk_write_mb_s = Some(0.2);
        let s = fx.persist(s, &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        let created: Vec<&str> = changes
            .iter()
            .filter(|c| c.action == AnomalyAction::Created)
            .map(|c| c.anomaly.kind.as_str())
            .collect();
        assert_eq!(created.len(), 3, "ssd + ram + thermal fire on first tick; cpu waits 10 s: {created:?}");
        assert!(created.contains(&"ssd_latency"));
        assert!(created.contains(&"ram_pressure"));
        assert!(created.contains(&"thermal"));
        assert!(!created.contains(&"cpu_sustained"));

        // Cleanup: ensure there are exactly 3 rows.
        let count: i64 = fx
            .conn
            .query_row("SELECT COUNT(*) FROM anomalies", params![], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 3);
    }

    #[test]
    fn fan_load_episode_needs_full_window_attributes_top_process_and_closes_with_hysteresis() {
        let mut fx = Fixture::new();
        let mut eval = AnomalyEvaluator::new();
        let mut settings = Settings::default();
        settings.fan_load_window_seconds = 5;
        settings.fan_load_cpu_pct = 40.0;
        let warm_procs = vec![
            proc(10, "explorer.exe", 15.0, 120.0, 0.0),
            proc(11, "rustc.exe", 5.0, 300.0, 0.0),
        ];
        let hot_procs = vec![
            proc(12, "rustc.exe", 55.0, 500.0, 0.0),
            proc(10, "explorer.exe", 5.0, 120.0, 0.0),
        ];
        let start = fx.ts;
        // 4 warm samples (20 % CPU): not enough data for a full window yet.
        for i in 0..4i64 {
            fx.ts = start + i * 1_000;
            let mut s = base_sample(fx.ts);
            s.cpu_pct = 20.0;
            let s = fx.persist(s, &warm_procs);
            let changes = eval.evaluate(&fx.conn, &s, &warm_procs, &settings).unwrap();
            assert!(changes.is_empty(), "tick {i} must not fire");
        }
        // 5th sample at 70 %: window avg = (20*4 + 70) / 5 = 30 % -> below 40.
        fx.ts = start + 4_000;
        let mut s = base_sample(fx.ts);
        s.cpu_pct = 70.0;
        let s = fx.persist(s, &hot_procs);
        assert!(eval.evaluate(&fx.conn, &s, &hot_procs, &settings).unwrap().is_empty());
        // 6th sample at 70 %: window [20,20,20,70,70] avg 40 -> Created.
        fx.ts = start + 5_000;
        let mut s = base_sample(fx.ts);
        s.cpu_pct = 70.0;
        let s = fx.persist(s, &hot_procs);
        let changes = eval.evaluate(&fx.conn, &s, &hot_procs, &settings).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].action, AnomalyAction::Created);
        let a = &changes[0].anomaly;
        assert_eq!(a.kind, "fan_load");
        assert_eq!(a.severity, "warning");
        assert_eq!(a.unit, "%");
        assert_eq!(a.value, 40.0);
        assert_eq!(a.threshold, 40.0);
        assert_eq!(
            a.top_process_name.as_deref(),
            Some("rustc.exe"),
            "dominant CPU process over the window"
        );
        assert!(a.message.contains("Carga sostenida"));
        assert!(a.message.contains("rustc.exe"));
        assert!(a.message.contains("ventilador"));
        assert!(a.context["fanRpm"].is_null());
        let id = a.id;

        // 7th sample at 90 %: window [20,20,70,70,90] avg 54 -> Updated peak.
        fx.ts = start + 6_000;
        let mut s = base_sample(fx.ts);
        s.cpu_pct = 90.0;
        let s = fx.persist(s, &hot_procs);
        let changes = eval.evaluate(&fx.conn, &s, &hot_procs, &settings).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].action, AnomalyAction::Updated);
        assert_eq!(changes[0].anomaly.id, id);
        assert_eq!(changes[0].anomaly.value, 54.0);

        // Cooling: average falls below the 0.8 hysteresis band and closes.
        let cool_procs = vec![proc(10, "explorer.exe", 3.0, 120.0, 0.0)];
        let mut closed_at = None;
        for i in 7..12i64 {
            fx.ts = start + i * 1_000;
            let mut s = base_sample(fx.ts);
            s.cpu_pct = 5.0;
            let s = fx.persist(s, &cool_procs);
            let changes = eval.evaluate(&fx.conn, &s, &cool_procs, &settings).unwrap();
            if let Some(close) = changes.iter().find(|c| c.action == AnomalyAction::Closed) {
                closed_at = close.anomaly.ended_at;
                break;
            }
            assert!(
                changes.is_empty(),
                "no update while cooling below peak (tick {i})"
            );
        }
        assert!(closed_at.is_some(), "episode must close below the hysteresis band");
        assert_eq!(fx.anomalies().len(), 1, "single folded fan_load row");
        let stored = &fx.anomalies()[0];
        assert_eq!(stored.ended_at, closed_at);
        assert_eq!(stored.value, 54.0);
        assert_eq!(stored.top_process_name.as_deref(), Some("rustc.exe"));
    }

    #[test]
    fn active_fan_load_episode_survives_a_dropped_tick() {
        let mut fx = Fixture::new();
        let mut eval = AnomalyEvaluator::new();
        let settings = Settings::default(); // 60 s window, 40 % threshold
        let procs = vec![proc(7, "worker.exe", 55.0, 100.0, 0.0)];
        let start = fx.ts;
        let mut created = false;
        for sec in 0..=69i64 {
            if sec == 10 {
                continue; // one dropped 1 Hz tick during an active episode
            }
            fx.ts = start + sec * 1_000;
            let mut s = base_sample(fx.ts);
            s.cpu_pct = 55.0;
            let s = fx.persist(s, &procs);
            for change in eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap() {
                if change.action == AnomalyAction::Created && change.anomaly.kind == "fan_load" {
                    created = true;
                }
                assert!(
                    !(change.action == AnomalyAction::Closed && change.anomaly.kind == "fan_load"),
                    "active fan_load episode closed at sec {sec} with 55 % CPU (threshold 40 %)"
                );
            }
        }
        assert!(created);
        let rows = fx.anomalies();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].ended_at.is_none());
    }

    #[test]
    fn cpu_throttle_episode_requires_load_and_low_clock_for_sustained_seconds() {
        let mut fx = Fixture::new();
        let mut eval = AnomalyEvaluator::new();
        let settings = Settings::default(); // throttle: load >= 50 %, <= 1600 MHz, 5 s
        let procs = vec![proc(7, "rustc.exe", 80.0, 500.0, 0.0)];
        let clock = |mhz: f64| {
            vec![ExtraSensor {
                key: "cpu_core_clock_mhz".into(),
                name: "CPU Core #1 Clock".into(),
                sensor_type: "Clock".into(),
                unit: "MHz".into(),
                value: mhz,
            }]
        };
        let start = fx.ts;

        // Low load with low clock: no throttle.
        eval.observe_sensor_extras(&clock(1200.0));
        let mut s = base_sample(start);
        s.cpu_pct = 20.0;
        let s = fx.persist(s, &procs);
        assert!(eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap().is_empty());

        // High load with normal clock: no throttle.
        fx.ts = start + 1_000;
        eval.observe_sensor_extras(&clock(3000.0));
        let mut s = base_sample(fx.ts);
        s.cpu_pct = 80.0;
        let s = fx.persist(s, &procs);
        assert!(eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap().is_empty());

        // High load + low clock for 5 s: Created on the 6th sample.
        eval.observe_sensor_extras(&clock(1500.0));
        let throttled_start = start + 2_000;
        let mut created_id = None;
        for i in 0..6i64 {
            fx.ts = throttled_start + i * 1_000;
            let mut s = base_sample(fx.ts);
            s.cpu_pct = 80.0;
            s.cpu_temp_c = Some(87.0);
            let s = fx.persist(s, &procs);
            let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
            if i < 5 {
                assert!(
                    changes
                        .iter()
                        .all(|c| c.anomaly.kind != "cpu_throttle" || c.action != AnomalyAction::Created),
                    "must wait 5 s (tick {i})"
                );
            } else {
                let change = changes
                    .iter()
                    .find(|c| c.anomaly.kind == "cpu_throttle")
                    .expect("throttle episode created");
                assert_eq!(change.action, AnomalyAction::Created);
                let a = &change.anomaly;
                assert_eq!(a.unit, "MHz");
                assert_eq!(a.value, 1500.0);
                assert_eq!(a.threshold, 1600.0);
                assert_eq!(a.severity, "warning");
                assert_eq!(a.started_at, throttled_start);
                assert_eq!(a.top_process_name.as_deref(), Some("rustc.exe"));
                assert!(a.message.contains("CPU limitada"));
                assert!(a.message.contains("1500 MHz"));
                assert!(a.message.contains("87 °C"));
                created_id = Some(a.id);
            }
        }
        let created_id = created_id.expect("created");
        assert_eq!(fx.anomalies().len(), 1);

        // Lower clock while still throttled -> Updated peak on the same row.
        fx.ts = throttled_start + 6_000;
        eval.observe_sensor_extras(&clock(1100.0));
        let mut s = base_sample(fx.ts);
        s.cpu_pct = 80.0;
        s.cpu_temp_c = Some(89.0);
        let s = fx.persist(s, &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        let change = changes
            .iter()
            .find(|c| c.anomaly.kind == "cpu_throttle")
            .expect("throttle updated");
        assert_eq!(change.action, AnomalyAction::Updated);
        assert_eq!(change.anomaly.id, created_id);
        assert_eq!(change.anomaly.value, 1100.0);
        assert_eq!(change.anomaly.peak_at, fx.ts);

        // Load clears -> Closed with ended_at of the last throttled tick.
        fx.ts = throttled_start + 7_000;
        let mut s = base_sample(fx.ts);
        s.cpu_pct = 20.0;
        let s = fx.persist(s, &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        let change = changes
            .iter()
            .find(|c| c.anomaly.kind == "cpu_throttle")
            .expect("throttle closed");
        assert_eq!(change.action, AnomalyAction::Closed);
        assert_eq!(change.anomaly.ended_at, Some(throttled_start + 6_000));
        assert_eq!(fx.anomalies().len(), 1);
    }

    fn mining_hit(pid: u32, name: &str, cpu: f64, indicators: &[&'static str]) -> MiningHit {
        MiningHit {
            pid,
            name: name.into(),
            cpu_pct: cpu,
            indicators: indicators.to_vec(),
            evidence: vec!["scheme: stratum+tcp://".into()],
        }
    }

    #[test]
    fn crypto_mining_episode_requires_sustained_cpu_updates_peak_and_closes() {
        let mut fx = Fixture::new();
        let mut eval = AnomalyEvaluator::new();
        let settings = Settings::default(); // mining: cpu >= 1 %, 3 s
        let procs = vec![proc(77, "xmrig.exe", 42.0, 60.0, 0.0)];
        let start = fx.ts;

        // Two seconds of a miner signal above threshold: still pending.
        for i in 0..3i64 {
            fx.ts = start + i * 1_000;
            let cpu = 40.0 + i as f64;
            eval.observe_mining_hits(&[mining_hit(
                77,
                "xmrig.exe",
                cpu,
                &["miner_binary", "stratum_url"],
            )]);
            let s = fx.persist(base_sample(fx.ts), &procs);
            let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
            assert!(
                changes.iter().all(|c| c.anomaly.kind != "crypto_mining"),
                "must wait 3 s before opening the episode (tick {i})"
            );
        }

        // Third second: Created with the current peak.
        fx.ts = start + 3_000;
        eval.observe_mining_hits(&[mining_hit(
            77,
            "xmrig.exe",
            42.0,
            &["miner_binary", "stratum_url"],
        )]);
        let s = fx.persist(base_sample(fx.ts), &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        let created = changes
            .iter()
            .find(|c| c.anomaly.kind == "crypto_mining")
            .expect("crypto_mining created");
        assert_eq!(created.action, AnomalyAction::Created);
        let anomaly = &created.anomaly;
        assert_eq!(anomaly.severity, "warning");
        assert_eq!(anomaly.unit, "%");
        assert_eq!(anomaly.value, 42.0);
        assert_eq!(anomaly.threshold, 1.0);
        assert_eq!(anomaly.started_at, start + 3_000);
        assert_eq!(anomaly.top_process_name.as_deref(), Some("xmrig.exe"));
        assert_eq!(anomaly.top_process_pid, Some(77));
        assert!(anomaly.message.contains("Posible minero: xmrig.exe"));
        assert!(anomaly.message.contains("miner_binary, stratum_url"));
        assert!(anomaly.message.contains("CPU 42.0%"));
        let indicators = anomaly.context["mining"]["indicators"]
            .as_array()
            .expect("mining indicators in context");
        assert!(indicators.iter().any(|value| value == "miner_binary"));
        assert_eq!(anomaly.context["mining"]["evidence"][0], "scheme: stratum+tcp://");
        let created_id = anomaly.id;
        assert_eq!(fx.anomalies().len(), 1);

        // Higher CPU while the same miner runs: Updated peak on the same row.
        fx.ts = start + 4_000;
        eval.observe_mining_hits(&[mining_hit(
            77,
            "xmrig.exe",
            55.5,
            &["miner_binary", "stratum_url"],
        )]);
        let s = fx.persist(base_sample(fx.ts), &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        let updated = changes
            .iter()
            .find(|c| c.anomaly.kind == "crypto_mining")
            .expect("crypto_mining updated");
        assert_eq!(updated.action, AnomalyAction::Updated);
        assert_eq!(updated.anomaly.id, created_id);
        assert_eq!(updated.anomaly.value, 55.5);
        assert!(updated.anomaly.message.contains("CPU 55.5%"));

        // CPU drops below the minimum threshold: Closed at the last valid tick.
        fx.ts = start + 5_000;
        eval.observe_mining_hits(&[mining_hit(77, "xmrig.exe", 0.5, &["miner_binary"])]);
        let s = fx.persist(base_sample(fx.ts), &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        let closed = changes
            .iter()
            .find(|c| c.anomaly.kind == "crypto_mining")
            .expect("crypto_mining closed");
        assert_eq!(closed.action, AnomalyAction::Closed);
        assert_eq!(closed.anomaly.ended_at, Some(start + 4_000));
        assert_eq!(fx.anomalies().len(), 1);
    }

    #[test]
    fn crypto_mining_candidate_change_resets_the_run_and_threshold_gates_idle_hits() {
        let mut fx = Fixture::new();
        let mut eval = AnomalyEvaluator::new();
        let settings = Settings::default();
        let procs = vec![
            proc(77, "xmrig.exe", 30.0, 50.0, 0.0),
            proc(88, "helper.exe", 25.0, 40.0, 0.0),
        ];
        let start = fx.ts;

        // Below the 1 % CPU threshold: never opens even with a miner name.
        for i in 0..5i64 {
            fx.ts = start + i * 1_000;
            eval.observe_mining_hits(&[mining_hit(77, "xmrig.exe", 0.5, &["miner_binary"])]);
            let s = fx.persist(base_sample(fx.ts), &procs);
            let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
            assert!(changes.iter().all(|c| c.anomaly.kind != "crypto_mining"));
        }

        // Candidate A runs 2 s, then candidate B replaces it: the run resets.
        let base = start + 10_000;
        for (offset, hit) in [
            (0i64, mining_hit(77, "xmrig.exe", 30.0, &["miner_binary"])),
            (1_000, mining_hit(77, "xmrig.exe", 31.0, &["miner_binary"])),
            (2_000, mining_hit(88, "helper.exe", 25.0, &["miner_flags"])),
            (3_000, mining_hit(88, "helper.exe", 26.0, &["miner_flags"])),
            (4_000, mining_hit(88, "helper.exe", 27.0, &["miner_flags"])),
        ] {
            fx.ts = base + offset;
            eval.observe_mining_hits(&[hit]);
            let s = fx.persist(base_sample(fx.ts), &procs);
            let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
            assert!(
                changes.iter().all(|c| c.anomaly.kind != "crypto_mining"),
                "no episode before B reaches 3 s (offset {offset})"
            );
        }

        fx.ts = base + 5_000;
        eval.observe_mining_hits(&[mining_hit(88, "helper.exe", 28.0, &["miner_flags"])]);
        let s = fx.persist(base_sample(fx.ts), &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        let created = changes
            .iter()
            .find(|c| c.anomaly.kind == "crypto_mining")
            .expect("B episode created after its own 3 s");
        assert_eq!(created.action, AnomalyAction::Created);
        assert_eq!(created.anomaly.top_process_name.as_deref(), Some("helper.exe"));
        assert_eq!(created.anomaly.top_process_pid, Some(88));
        assert_eq!(created.anomaly.value, 28.0);
        assert!(created.anomaly.message.contains("miner_flags"));

        // No hits at all: the open episode closes and the run clears.
        fx.ts = base + 6_000;
        eval.observe_mining_hits(&[]);
        let s = fx.persist(base_sample(fx.ts), &procs);
        let changes = eval.evaluate(&fx.conn, &s, &procs, &settings).unwrap();
        let closed = changes
            .iter()
            .find(|c| c.anomaly.kind == "crypto_mining")
            .expect("closed when signal disappears");
        assert_eq!(closed.action, AnomalyAction::Closed);
        assert_eq!(closed.anomaly.ended_at, Some(base + 5_000));
    }
}
