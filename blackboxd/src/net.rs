//! Network telemetry for hub jobs: throughput from `/proc/net/dev` and TCP
//! probe latency/jitter/loss.
//!
//! Sampling runs on a background thread so the 1 Hz collector loop never waits
//! on network I/O. The thread refreshes a shared snapshot every
//! `SAMPLE_INTERVAL`; hub jobs read the latest snapshot, so values may lag by
//! up to one interval. Missing `/proc/net/dev` or failed probes degrade to
//! `None` and never block hub delivery.

use std::collections::VecDeque;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// How often the background sampler refreshes throughput and TCP probes.
/// Probe history keeps the last `PROBE_HISTORY_LIMIT` attempts, so loss and
/// jitter cover roughly the last 10 cycles (two probe targets per cycle).
pub const SAMPLE_INTERVAL: Duration = Duration::from_secs(5);
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(250);
pub const PROBE_HISTORY_LIMIT: usize = 20;
pub const PROBE_TARGETS: [([u8; 4], u16); 2] = [([1, 1, 1, 1], 443), ([8, 8, 8, 8], 443)];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct NetSnapshot {
    pub rx_mbps: Option<f64>,
    pub tx_mbps: Option<f64>,
    pub latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub loss_pct: Option<f64>,
}

fn round_to(value: f64, digits: i32) -> f64 {
    let factor = 10f64.powi(digits);
    (value * factor).round() / factor
}

/// Sums rx/tx byte counters across non-loopback interfaces in `/proc/net/dev`.
/// Loopback and malformed lines are skipped; returns `None` when no valid
/// interface line is present.
pub fn parse_proc_net_dev(content: &str) -> Option<NetCounters> {
    let mut total = NetCounters::default();
    let mut found = false;
    for line in content.lines() {
        let Some((name, rest)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.is_empty() || name == "lo" {
            continue;
        }
        let fields: Vec<&str> = rest.split_whitespace().collect();
        // rx_bytes is the first field after the interface name and tx_bytes the
        // ninth; anything shorter is malformed or truncated.
        if fields.len() < 9 {
            continue;
        }
        let (Ok(rx), Ok(tx)) = (fields[0].parse::<u64>(), fields[8].parse::<u64>()) else {
            continue;
        };
        total.rx_bytes = total.rx_bytes.saturating_add(rx);
        total.tx_bytes = total.tx_bytes.saturating_add(tx);
        found = true;
    }
    found.then_some(total)
}

pub fn read_proc_net_dev(path: &Path) -> Option<NetCounters> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|content| parse_proc_net_dev(&content))
}

/// Megabits per second from a byte-counter delta. Counter resets and zero
/// elapsed time have no valid rate and return `None`.
pub fn rate_mbps(prev_bytes: u64, curr_bytes: u64, elapsed: Duration) -> Option<f64> {
    if elapsed.is_zero() || curr_bytes < prev_bytes {
        return None;
    }
    let bits = (curr_bytes - prev_bytes) as f64 * 8.0;
    Some(round_to(bits / elapsed.as_secs_f64() / 1_000_000.0, 3))
}

/// Rolling TCP probe window: latency is the latest successful sample, jitter
/// the mean absolute delta between consecutive successful samples, and loss
/// the share of failed attempts in the window.
#[derive(Debug, Default)]
pub struct ProbeHistory {
    samples: VecDeque<Option<f64>>,
}

impl ProbeHistory {
    pub fn record(&mut self, latency_ms: Option<f64>) {
        self.samples.push_back(latency_ms);
        while self.samples.len() > PROBE_HISTORY_LIMIT {
            self.samples.pop_front();
        }
    }

    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn latency_ms(&self) -> Option<f64> {
        self.samples.iter().rev().find_map(|sample| *sample)
    }

    pub fn jitter_ms(&self) -> Option<f64> {
        let mut deltas = Vec::new();
        let mut previous: Option<f64> = None;
        for sample in self.samples.iter().flatten() {
            if let Some(prev) = previous {
                deltas.push((sample - prev).abs());
            }
            previous = Some(*sample);
        }
        if deltas.is_empty() {
            return None;
        }
        let mean = deltas.iter().sum::<f64>() / deltas.len() as f64;
        Some(round_to(mean, 2))
    }

    pub fn loss_pct(&self) -> Option<f64> {
        if self.samples.is_empty() {
            return None;
        }
        let failed = self.samples.iter().filter(|sample| sample.is_none()).count();
        Some(round_to(failed as f64 / self.samples.len() as f64 * 100.0, 2))
    }
}

#[derive(Debug, Default)]
pub struct NetSampler {
    prev: Option<(NetCounters, Instant)>,
    history: ProbeHistory,
    snapshot: NetSnapshot,
}

impl NetSampler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> NetSnapshot {
        self.snapshot
    }

    /// Advances one sampling cycle from already-collected inputs so tests can
    /// exercise the state machine without touching `/proc` or the network.
    pub fn step(
        &mut self,
        counters: Option<NetCounters>,
        probe_results: impl IntoIterator<Item = Option<f64>>,
        now: Instant,
    ) -> NetSnapshot {
        let (rx_mbps, tx_mbps) = match (counters, self.prev) {
            (Some(curr), Some((prev, prev_at))) => {
                let elapsed = now.saturating_duration_since(prev_at);
                (
                    rate_mbps(prev.rx_bytes, curr.rx_bytes, elapsed),
                    rate_mbps(prev.tx_bytes, curr.tx_bytes, elapsed),
                )
            }
            _ => (None, None),
        };
        self.prev = counters.map(|curr| (curr, now));
        for result in probe_results {
            self.history.record(result);
        }
        self.snapshot = NetSnapshot {
            rx_mbps,
            tx_mbps,
            latency_ms: self.history.latency_ms(),
            jitter_ms: self.history.jitter_ms(),
            loss_pct: self.history.loss_pct(),
        };
        self.snapshot
    }
}

pub fn default_probe_targets() -> Vec<SocketAddr> {
    PROBE_TARGETS
        .iter()
        .map(|(octets, port)| SocketAddr::from((*octets, *port)))
        .collect()
}

pub fn probe_targets<P: FnMut(SocketAddr) -> Option<f64>>(
    targets: &[SocketAddr],
    mut probe: P,
) -> Vec<Option<f64>> {
    targets.iter().map(|addr| probe(*addr)).collect()
}

fn tcp_connect_latency(addr: SocketAddr, timeout: Duration) -> Option<f64> {
    let started = Instant::now();
    TcpStream::connect_timeout(&addr, timeout)
        .ok()
        .map(|_| round_to(started.elapsed().as_secs_f64() * 1000.0, 1))
}

/// Starts the background sampler and returns the shared snapshot hub jobs read.
pub fn start_sampler() -> Arc<Mutex<NetSnapshot>> {
    let shared = Arc::new(Mutex::new(NetSnapshot::default()));
    let writer = Arc::clone(&shared);
    let spawned = thread::Builder::new()
        .name("blackboxd-net-sampler".into())
        .spawn(move || {
            let mut sampler = NetSampler::new();
            let targets = default_probe_targets();
            while !crate::shutdown_requested() {
                let counters = read_proc_net_dev(Path::new("/proc/net/dev"));
                let results =
                    probe_targets(&targets, |addr| tcp_connect_latency(addr, PROBE_TIMEOUT));
                let snapshot = sampler.step(counters, results, Instant::now());
                if let Ok(mut guard) = writer.lock() {
                    *guard = snapshot;
                }
                crate::sleep_interruptible(SAMPLE_INTERVAL);
            }
        });
    if let Err(err) = spawned {
        eprintln!("blackboxd: no se pudo iniciar el muestreo de red: {err}");
    }
    shared
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_proc_net_dev_sums_non_loopback_and_skips_malformed_lines() {
        let content = "Inter-|   Receive                                                |  Transmit\n\
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
    lo: 123456789 1000 0 0 0 0 0 0 987654321 1000 0 0 0 0 0 0\n\
  eth0: 1000000 100 0 0 0 0 0 0 250000 50 0 0 0 0 0 0\n\
  eth1: 500000 10 0 0 0 0 0 0 250000 5 0 0 0 0 0 0\n\
  docker0: garbage line here\n\
  wg0: 2000 1 0 0 0 0 0 0 1000 1 0 0 0 0 0 0\n\
  broken line without colon\n\
  badshort: 1 2 3\n";
        assert_eq!(
            parse_proc_net_dev(content),
            Some(NetCounters {
                rx_bytes: 1_502_000,
                tx_bytes: 501_000,
            })
        );
        assert_eq!(parse_proc_net_dev(""), None);
        assert_eq!(
            parse_proc_net_dev(
                "Inter-|\n face |\n    lo: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n"
            ),
            None,
            "loopback-only counters yield no sample"
        );
        assert_eq!(
            parse_proc_net_dev("  eth0: notanumber 0 0 0 0 0 0 0 5 0 0 0 0 0 0 0\n"),
            None,
            "non-numeric counters are malformed"
        );
    }

    #[test]
    fn rate_mbps_handles_elapsed_counter_reset_and_zero_delta() {
        assert_eq!(rate_mbps(0, 1_250_000, Duration::from_secs(1)), Some(10.0));
        assert_eq!(rate_mbps(1_000, 1_000, Duration::from_secs(2)), Some(0.0));
        assert_eq!(
            rate_mbps(0, 93_750, Duration::from_millis(500)),
            Some(1.5)
        );
        assert_eq!(rate_mbps(0, 125, Duration::from_secs(1)), Some(0.001));
        assert_eq!(rate_mbps(1_000, 1_000, Duration::ZERO), None);
        assert_eq!(rate_mbps(5_000, 4_999, Duration::from_secs(1)), None);
    }

    #[test]
    fn probe_history_tracks_latency_jitter_and_loss_over_window() {
        let mut history = ProbeHistory::default();
        assert_eq!(history.latency_ms(), None);
        assert_eq!(history.jitter_ms(), None);
        assert_eq!(history.loss_pct(), None);

        history.record(Some(20.0));
        assert_eq!(history.latency_ms(), Some(20.0));
        assert_eq!(history.jitter_ms(), None, "a single sample has no delta");
        assert_eq!(history.loss_pct(), Some(0.0));

        history.record(Some(24.0));
        history.record(Some(28.0));
        assert_eq!(history.latency_ms(), Some(28.0));
        assert_eq!(history.jitter_ms(), Some(4.0));
        assert_eq!(history.loss_pct(), Some(0.0));

        history.record(None);
        assert_eq!(history.latency_ms(), Some(28.0), "latest successful latency");
        assert_eq!(history.jitter_ms(), Some(4.0), "failed attempts add no jitter");
        assert_eq!(history.loss_pct(), Some(25.0));

        let mut window = ProbeHistory::default();
        for _ in 0..10 {
            window.record(None);
        }
        for i in 0..15 {
            window.record(Some(10.0 + i as f64));
        }
        assert_eq!(window.len(), 20);
        assert_eq!(window.latency_ms(), Some(24.0));
        assert_eq!(window.loss_pct(), Some(25.0), "5 failures + 15 successes in window");
        assert_eq!(window.jitter_ms(), Some(1.0));
    }

    #[test]
    fn net_sampler_step_combines_counters_and_probe_results_without_network() {
        let mut sampler = NetSampler::new();
        let t0 = Instant::now();
        let first = sampler.step(
            Some(NetCounters {
                rx_bytes: 1_000,
                tx_bytes: 500,
            }),
            vec![Some(30.0), Some(34.0)],
            t0,
        );
        assert_eq!(first.rx_mbps, None, "first counter reading has no baseline");
        assert_eq!(first.tx_mbps, None);
        assert_eq!(first.latency_ms, Some(34.0));
        assert_eq!(first.jitter_ms, Some(4.0));
        assert_eq!(first.loss_pct, Some(0.0));

        let second = sampler.step(
            Some(NetCounters {
                rx_bytes: 2_501_000,
                tx_bytes: 500_500,
            }),
            vec![None],
            t0 + Duration::from_secs(2),
        );
        assert_eq!(second.rx_mbps, Some(10.0));
        assert_eq!(second.tx_mbps, Some(2.0));
        assert_eq!(second.latency_ms, Some(34.0));
        assert_eq!(second.jitter_ms, Some(4.0), "failure ignored for jitter");
        assert_eq!(second.loss_pct, Some(33.33));
        assert_eq!(sampler.snapshot(), second);

        let third = sampler.step(None, vec![Some(40.0)], t0 + Duration::from_secs(4));
        assert_eq!(third.rx_mbps, None);
        assert_eq!(third.tx_mbps, None);
        assert_eq!(third.latency_ms, Some(40.0));
        assert_eq!(third.jitter_ms, Some(5.0), "consecutive successes span the failed attempt");
        assert_eq!(third.loss_pct, Some(25.0));

        let fourth = sampler.step(
            Some(NetCounters {
                rx_bytes: 10_000,
                tx_bytes: 10_000,
            }),
            Vec::new(),
            t0 + Duration::from_secs(6),
        );
        assert_eq!(fourth.rx_mbps, None, "missing counters reset the rate baseline");
        assert_eq!(fourth.tx_mbps, None);
    }

    #[test]
    fn probe_targets_uses_injected_probe_for_each_target() {
        let targets: Vec<SocketAddr> = vec![
            "1.1.1.1:443".parse().unwrap(),
            "8.8.8.8:443".parse().unwrap(),
        ];
        assert_eq!(default_probe_targets(), targets);

        let mut probed = Vec::new();
        let results = probe_targets(&targets, |addr| {
            probed.push(addr);
            if addr.ip().to_string() == "1.1.1.1" {
                Some(12.5)
            } else {
                None
            }
        });
        assert_eq!(probed, targets);
        assert_eq!(results, vec![Some(12.5), None]);
    }
}
