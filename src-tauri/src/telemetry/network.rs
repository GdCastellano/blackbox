//! Lightweight network sampler for the Live Monitor.
//!
//! Throughput sums cumulative `sysinfo::Networks` byte counters of non-loopback
//! interfaces and diffs them between ticks. Latency/jitter/loss come from
//! bounded synchronous TCP connect probes (250 ms each) to two public anchors,
//! so one tick can never stall the 1 Hz sampler beyond the probe timeouts.
//!
//! Window semantics:
//! * `latency_ms`: mean of the successful probe rounds in the last
//!   `LATENCY_WINDOW` rounds (anchors are averaged per round first).
//! * `jitter_ms`: mean absolute delta between consecutive successful rounds in
//!   the last `JITTER_WINDOW` rounds (failed rounds are skipped, not zeroed).
//! * `loss_pct`: failed rounds / rounds in the last `LOSS_WINDOW` rounds; a
//!   round succeeds when at least one anchor answered.

use std::collections::VecDeque;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use sysinfo::Networks;

use crate::models::NetworkStats;

const PROBE_TIMEOUT_MS: u64 = 250;
const LOSS_WINDOW: usize = 20;
const LATENCY_WINDOW: usize = 5;
const JITTER_WINDOW: usize = 10;
/// Ring capacity has to hold both the latency and the jitter window.
const ROUND_HISTORY: usize = if JITTER_WINDOW > LATENCY_WINDOW {
    JITTER_WINDOW
} else {
    LATENCY_WINDOW
};
const PROBE_ANCHORS: [&str; 2] = ["1.1.1.1:443", "8.8.8.8:443"];

type ProbeFn = Box<dyn FnMut() -> Vec<Option<f64>>>;

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

/// Converts bytes transferred over `elapsed_secs` into megabits per second,
/// rounded to two decimals. A non-positive or non-finite elapsed time has no
/// meaningful rate.
fn rate_mbps(bytes: u64, elapsed_secs: f64) -> Option<f64> {
    if !elapsed_secs.is_finite() || elapsed_secs <= 0.0 {
        return None;
    }
    Some(round2(bytes as f64 * 8.0 / elapsed_secs / 1_000_000.0))
}

/// Percentage of failed probe rounds; an empty history has no loss figure.
fn loss_pct(rounds: &[bool]) -> Option<f64> {
    if rounds.is_empty() {
        return None;
    }
    let failed = rounds.iter().filter(|success| !**success).count();
    Some(round2(failed as f64 * 100.0 / rounds.len() as f64))
}

/// Mean absolute latency delta between consecutive successful rounds.
/// Failed rounds (`None`) are skipped so the next success is compared against
/// the previous success instead of treating an outage as 0 ms latency.
fn jitter_ms(rounds: &[Option<f64>]) -> Option<f64> {
    let mut previous: Option<f64> = None;
    let mut total = 0.0;
    let mut deltas = 0usize;
    for latency in rounds.iter().flatten() {
        if let Some(previous) = previous {
            total += (latency - previous).abs();
            deltas += 1;
        }
        previous = Some(*latency);
    }
    if deltas == 0 {
        None
    } else {
        Some(round2(total / deltas as f64))
    }
}

/// Mean of successful latencies rounded to two decimals. Used both to
/// aggregate the anchors of one probe round and to aggregate the rolling
/// `LATENCY_WINDOW` reported as `latency_ms`.
fn mean_latency_ms(rounds: &[Option<f64>]) -> Option<f64> {
    let mut total = 0.0;
    let mut count = 0usize;
    for latency in rounds.iter().flatten() {
        total += latency;
        count += 1;
    }
    if count == 0 {
        None
    } else {
        Some(round2(total / count as f64))
    }
}

/// Loopback adapters are named `lo`/`lo:*` on Unix and contain "loopback"
/// ("Loopback Pseudo-Interface 1") on Windows.
fn is_loopback_interface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "lo" || lower.starts_with("lo:") || lower.contains("loopback")
}

/// Sums cumulative traffic counters of non-loopback interfaces, saturating on
/// overflow instead of wrapping.
fn sum_traffic<'a, I>(interfaces: I) -> (u64, u64)
where
    I: IntoIterator<Item = (&'a str, u64, u64)>,
{
    interfaces
        .into_iter()
        .filter(|(name, _, _)| !is_loopback_interface(name))
        .fold((0u64, 0u64), |(rx, tx), (_, iface_rx, iface_tx)| {
            (rx.saturating_add(iface_rx), tx.saturating_add(iface_tx))
        })
}

fn interface_traffic(networks: &Networks) -> (u64, u64) {
    let counters: Vec<(String, u64, u64)> = networks
        .iter()
        .map(|(name, data)| {
            (
                name.to_string_lossy().into_owned(),
                data.total_received(),
                data.total_transmitted(),
            )
        })
        .collect();
    sum_traffic(
        counters
            .iter()
            .map(|(name, rx, tx)| (name.as_str(), *rx, *tx)),
    )
}

/// TCP connect probe to one anchor; `None` on refusal, timeout or any other
/// connect error. Literal anchor IPs avoid blocking on DNS resolution.
fn probe_addr(addr: SocketAddr) -> Option<f64> {
    let started = Instant::now();
    let timeout = Duration::from_millis(PROBE_TIMEOUT_MS);
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => {
            drop(stream);
            Some(started.elapsed().as_secs_f64() * 1000.0)
        }
        Err(_) => None,
    }
}

fn default_probe() -> Vec<Option<f64>> {
    PROBE_ANCHORS
        .iter()
        .map(|anchor| anchor.parse::<SocketAddr>().ok().and_then(probe_addr))
        .collect()
}

fn push_bounded<T>(queue: &mut VecDeque<T>, value: T, capacity: usize) {
    queue.push_back(value);
    while queue.len() > capacity {
        queue.pop_front();
    }
}

fn tail<T: Copy>(queue: &VecDeque<T>, window: usize) -> Vec<T> {
    let skip = queue.len().saturating_sub(window);
    queue.iter().skip(skip).copied().collect()
}

pub struct NetworkSampler {
    networks: Option<Networks>,
    probe: ProbeFn,
    traffic_baseline: Option<(u64, u64, Instant)>,
    latency_rounds: VecDeque<Option<f64>>,
    loss_rounds: VecDeque<bool>,
}

impl NetworkSampler {
    pub fn new() -> Self {
        let mut networks = Networks::new().ok();
        if let Some(networks) = networks.as_mut() {
            networks.refresh(true);
        }
        Self {
            networks,
            probe: Box::new(default_probe),
            traffic_baseline: None,
            latency_rounds: VecDeque::with_capacity(ROUND_HISTORY),
            loss_rounds: VecDeque::with_capacity(LOSS_WINDOW),
        }
    }

    pub fn sample(&mut self) -> NetworkStats {
        let (rx_mbps, tx_mbps) = match self.networks.as_mut() {
            Some(networks) => {
                networks.refresh(true);
                let (rx_total, tx_total) = interface_traffic(networks);
                self.traffic_rates(rx_total, tx_total, Instant::now())
            }
            None => (None, None),
        };

        let probe_results = (self.probe)();
        let round_latency = mean_latency_ms(&probe_results);
        let round_success = round_latency.is_some();
        push_bounded(&mut self.latency_rounds, round_latency, ROUND_HISTORY);
        push_bounded(&mut self.loss_rounds, round_success, LOSS_WINDOW);

        let latency_window = tail(&self.latency_rounds, LATENCY_WINDOW);
        let jitter_window = tail(&self.latency_rounds, JITTER_WINDOW);
        let loss_window = tail(&self.loss_rounds, LOSS_WINDOW);

        NetworkStats {
            rx_mbps,
            tx_mbps,
            latency_ms: mean_latency_ms(&latency_window),
            jitter_ms: jitter_ms(&jitter_window),
            loss_pct: loss_pct(&loss_window),
        }
    }

    #[cfg(test)]
    fn with_probe(probe: impl FnMut() -> Vec<Option<f64>> + 'static) -> Self {
        Self {
            networks: None,
            probe: Box::new(probe),
            traffic_baseline: None,
            latency_rounds: VecDeque::with_capacity(ROUND_HISTORY),
            loss_rounds: VecDeque::with_capacity(LOSS_WINDOW),
        }
    }

    /// Converts cumulative interface counters to Mbps against the previous
    /// call. The first call only records the baseline; counter resets after
    /// adapter re-enumeration saturate to zero instead of underflowing.
    fn traffic_rates(
        &mut self,
        rx_total: u64,
        tx_total: u64,
        now: Instant,
    ) -> (Option<f64>, Option<f64>) {
        let rates = match self.traffic_baseline {
            Some((previous_rx, previous_tx, previous_at)) => {
                let elapsed = now.saturating_duration_since(previous_at).as_secs_f64();
                (
                    rate_mbps(rx_total.saturating_sub(previous_rx), elapsed),
                    rate_mbps(tx_total.saturating_sub(previous_tx), elapsed),
                )
            }
            None => (None, None),
        };
        self.traffic_baseline = Some((rx_total, tx_total, now));
        rates
    }
}

impl Default for NetworkSampler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn rate_converts_bytes_and_seconds_to_mbps() {
        assert_eq!(rate_mbps(1_250_000, 1.0), Some(10.0));
        assert_eq!(rate_mbps(500_000, 2.0), Some(2.0));
        assert_eq!(rate_mbps(1_000_000, 3.0), Some(2.67));
        assert_eq!(rate_mbps(0, 1.0), Some(0.0));
        assert_eq!(rate_mbps(100, 0.0), None);
        assert_eq!(rate_mbps(100, f64::NAN), None);
    }

    #[test]
    fn loss_pct_counts_failures_in_window() {
        assert_eq!(loss_pct(&[]), None);
        assert_eq!(loss_pct(&[true, true, true]), Some(0.0));
        assert_eq!(loss_pct(&[true, false, true, false]), Some(50.0));
        assert_eq!(loss_pct(&[false, false, false]), Some(100.0));
    }

    #[test]
    fn jitter_is_mean_absolute_delta_between_consecutive_successes() {
        assert_eq!(jitter_ms(&[]), None);
        assert_eq!(jitter_ms(&[Some(20.0)]), None);
        assert_eq!(
            jitter_ms(&[Some(20.0), Some(24.0), Some(22.0)]),
            Some(3.0)
        );
        assert_eq!(
            jitter_ms(&[Some(20.0), Some(30.0), Some(25.0)]),
            Some(7.5)
        );
        assert_eq!(jitter_ms(&[Some(20.0), None, Some(30.0)]), Some(10.0));
    }

    #[test]
    fn mean_latency_ignores_failures_and_rounds_to_two_decimals() {
        assert_eq!(mean_latency_ms(&[]), None);
        assert_eq!(mean_latency_ms(&[None, None]), None);
        assert_eq!(mean_latency_ms(&[Some(10.0)]), Some(10.0));
        assert_eq!(
            mean_latency_ms(&[Some(10.0), None, Some(20.0)]),
            Some(15.0)
        );
        assert_eq!(
            mean_latency_ms(&[Some(10.0), Some(20.0), Some(25.0)]),
            Some(18.33)
        );
    }

    #[test]
    fn interface_filter_skips_loopback_and_sums_counters() {
        assert!(is_loopback_interface("Loopback Pseudo-Interface 1"));
        assert!(is_loopback_interface("lo"));
        assert!(is_loopback_interface("LO:0"));
        assert!(!is_loopback_interface("Ethernet"));
        assert!(!is_loopback_interface("Wi-Fi"));
        assert!(!is_loopback_interface("Local Area Connection* 1"));
        assert_eq!(
            sum_traffic([
                ("Loopback Pseudo-Interface 1", 9_999u64, 9_999u64),
                ("Ethernet", 1_000u64, 500u64),
                ("Wi-Fi", 250u64, 100u64),
            ]),
            (1_250, 600)
        );
        assert_eq!(
            sum_traffic([("Ethernet", u64::MAX, 1u64), ("Wi-Fi", 1u64, 2u64)]),
            (u64::MAX, 3),
            "summing counters saturates instead of overflowing"
        );
    }

    #[test]
    fn sampler_aggregates_probe_rounds_into_latency_jitter_and_loss() {
        let scripted: Vec<Vec<Option<f64>>> = vec![
            vec![Some(40.0), Some(60.0)],
            vec![Some(30.0), None],
            vec![None, None],
            vec![None, Some(40.0)],
        ];
        let mut cursor = 0usize;
        let mut sampler = NetworkSampler::with_probe(move || {
            let round = scripted[cursor.min(scripted.len() - 1)].clone();
            cursor += 1;
            round
        });

        let first = sampler.sample();
        assert_eq!(
            first.rx_mbps, None,
            "first tick only establishes the traffic baseline"
        );
        assert_eq!(first.tx_mbps, None);
        assert_eq!(first.latency_ms, Some(50.0));
        assert_eq!(first.jitter_ms, None);
        assert_eq!(first.loss_pct, Some(0.0));

        let second = sampler.sample();
        assert_eq!(second.latency_ms, Some(40.0));
        assert_eq!(second.jitter_ms, Some(20.0));
        assert_eq!(second.loss_pct, Some(0.0));

        let third = sampler.sample();
        assert_eq!(
            third.latency_ms,
            Some(40.0),
            "failed round is ignored for latency"
        );
        assert_eq!(third.jitter_ms, Some(20.0));
        assert_eq!(third.loss_pct, Some(33.33));

        let fourth = sampler.sample();
        assert_eq!(fourth.latency_ms, Some(40.0));
        assert_eq!(fourth.jitter_ms, Some(15.0), "jitter bridges the failed round");
        assert_eq!(fourth.loss_pct, Some(25.0));
    }

    #[test]
    fn sampler_offline_probe_reports_missing_latency_and_full_loss() {
        let mut sampler = NetworkSampler::with_probe(|| vec![None, None]);
        let stats = sampler.sample();
        assert_eq!(stats.latency_ms, None);
        assert_eq!(stats.jitter_ms, None);
        assert_eq!(stats.loss_pct, Some(100.0));
        assert_eq!(stats.rx_mbps, None);
        assert_eq!(stats.tx_mbps, None);
    }

    #[test]
    fn sampler_throughput_diffs_interface_totals_between_calls() {
        let mut sampler = NetworkSampler::with_probe(|| vec![Some(10.0), Some(10.0)]);
        let t0 = Instant::now();
        assert_eq!(sampler.traffic_rates(1_000_000, 500_000, t0), (None, None));
        let t1 = t0 + Duration::from_secs(2);
        assert_eq!(
            sampler.traffic_rates(3_500_000, 1_500_000, t1),
            (Some(10.0), Some(4.0))
        );
        // Counter reset (interface re-enumeration) saturates to 0 instead of underflowing.
        let t2 = t1 + Duration::from_secs(1);
        assert_eq!(
            sampler.traffic_rates(100, 1_500_000, t2),
            (Some(0.0), Some(0.0))
        );
        // Zero elapsed time cannot produce a rate.
        assert_eq!(
            sampler.traffic_rates(200, 1_500_100, t2),
            (None, None)
        );
    }

    #[test]
    fn sampler_latency_uses_last_five_rounds() {
        let values = [10.0, 20.0, 30.0, 40.0, 50.0, 60.0];
        let mut cursor = 0usize;
        let mut sampler = NetworkSampler::with_probe(move || {
            let value = values[cursor.min(values.len() - 1)];
            cursor += 1;
            vec![Some(value), None]
        });
        let mut stats = NetworkStats::default();
        for _ in 0..values.len() {
            stats = sampler.sample();
        }
        assert_eq!(
            stats.latency_ms,
            Some(40.0),
            "mean of the last five rounds, not of all six"
        );
        assert_eq!(stats.jitter_ms, Some(10.0));
    }

    #[test]
    fn sampler_loss_uses_last_twenty_rounds() {
        let mut round = 0usize;
        let mut sampler = NetworkSampler::with_probe(move || {
            round += 1;
            if round == 21 {
                vec![None, None]
            } else {
                vec![Some(10.0), Some(10.0)]
            }
        });
        for _ in 0..20 {
            sampler.sample();
        }
        let twenty = sampler.sample();
        assert_eq!(twenty.loss_pct, Some(5.0), "1 failure in the last 20 rounds");
    }

    #[test]
    fn sampler_jitter_uses_last_ten_rounds() {
        let mut round = 0usize;
        let mut sampler = NetworkSampler::with_probe(move || {
            round += 1;
            let latency = if round <= 10 { 100.0 } else { 50.0 };
            vec![Some(latency), Some(latency)]
        });
        for _ in 0..10 {
            sampler.sample();
        }
        let mut stats = NetworkStats::default();
        for _ in 0..10 {
            stats = sampler.sample();
        }
        assert_eq!(
            stats.jitter_ms,
            Some(0.0),
            "transition left the ten-round jitter window"
        );
    }
}
