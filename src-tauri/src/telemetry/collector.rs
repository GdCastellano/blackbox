//! 1 Hz telemetry collector.
//!
//! Two threads keep sampling independent from disk latency:
//!
//! * **sampler** (`blackbox-sampler`): wakes up every second, gathers sysinfo,
//!   PDH and sensor values and pushes the tick into a bounded channel. It never
//!   touches SQLite, so a slow fsync (`synchronous = FULL`) cannot delay or
//!   skip samples — important on a machine whose SSD is exactly what we watch.
//! * **writer** (`blackbox-writer`): drains the channel, persists each tick in
//!   one durable transaction (sample + top processes + heartbeat), evaluates
//!   the anomaly rules, runs retention every 60 ticks and emits the Tauri
//!   events while the main window is visible.
//!
//! `spawn_collector` returns both join handles: on clean shutdown the sampler
//! stops first, the channel closes, and the writer persists whatever is still
//! queued before the session is marked `CLEAN_SHUTDOWN`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TrySendError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use tauri::{AppHandle, Emitter, Manager};

use crate::alerts::AlertDispatcher;
use crate::anomalies::evaluator::AnomalyEvaluator;
use crate::error::AppResult;
use crate::models::*;
use crate::state::SettingsStore;
use crate::storage::{repository, retention, Db};

use super::mining::MiningHit;
use super::network::NetworkSampler;
use super::pdh::DiskSampler;
use super::processes::SysinfoSampler;
use super::sensors::{valid_temperature, SensorHandle, SensorProvider};
use super::{read_ac_online, read_commit_memory};

pub const EVENT_TICK: &str = "blackbox://tick";
pub const EVENT_ANOMALY: &str = "blackbox://anomaly";
const MAINTENANCE_EVERY_PERSISTS: u32 = 60;
/// Pending samples the writer may lag behind. 120 s absorbs even a long fsync
/// stall without skipping a single 1 Hz sample.
const QUEUE_CAPACITY: usize = 120;
/// Log a warning with timing when a stage exceeds this threshold.
const SLOW_TICK_MS: u128 = 700;

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn round1(value: f64) -> f64 {
    (value * 10.0).round() / 10.0
}

struct TickSample {
    sample: Sample,
    top_processes: Vec<ProcessUsage>,
    extras: Vec<ExtraSensor>,
    sensor_provider: SensorProvider,
    mining_hits: Vec<MiningHit>,
    network: NetworkStats,
}

/// Gathers one second of telemetry. Lives on the sampler thread because PDH
/// handles are thread-bound and sysinfo is stateful.
pub struct Sampler {
    sysinfo: SysinfoSampler,
    disk: DiskSampler,
    sensors: SensorHandle,
    network: NetworkSampler,
}

impl Sampler {
    pub fn new(sensors: SensorHandle) -> AppResult<Self> {
        let sysinfo = SysinfoSampler::new()?;
        let mut disk = DiskSampler::new();
        // Prime the PDH rate counters; real values arrive on the next sample.
        let _ = disk.sample();
        Ok(Self {
            sysinfo,
            disk,
            sensors,
            network: NetworkSampler::new(),
        })
    }

    pub fn sample(
        &mut self,
        ts: i64,
    ) -> (
        Sample,
        Vec<ProcessUsage>,
        Vec<ExtraSensor>,
        SensorProvider,
        Vec<MiningHit>,
        NetworkStats,
    ) {
        let sys = self.sysinfo.sample();
        let disk = self.disk.sample();
        let sensors = self.sensors.latest();
        let sensor_provider = self.sensors.provider();
        let network = self.network.sample();
        let commit = read_commit_memory();
        let ac_online = read_ac_online();

        let sample = Sample {
            id: 0,
            session_id: 0,
            ts,
            cpu_pct: round2(sys.cpu_pct),
            cpu_freq_mhz: sys.cpu_freq_mhz,
            ram_used_gb: round2(sys.ram_used_gb),
            ram_pct: round2(sys.ram_pct),
            commit_used_gb: commit.as_ref().map(|c| round2(c.used_gb)),
            commit_pct: commit.as_ref().map(|c| round2(c.pct)),
            disk_latency_ms: disk.disk_latency_ms.map(round2),
            disk_read_latency_ms: disk.disk_read_latency_ms.map(round2),
            disk_write_latency_ms: disk.disk_write_latency_ms.map(round2),
            disk_queue_length: disk.disk_queue_length.map(round2),
            disk_read_mb_s: disk.disk_read_mb_s.map(round2),
            disk_write_mb_s: disk.disk_write_mb_s.map(round2),
            disk_busy_pct: disk.disk_busy_pct.map(round2),
            cpu_temp_c: sensors.cpu_temp_c.and_then(valid_temperature).map(round1),
            ssd_temp_c: sensors.ssd_temp_c.and_then(valid_temperature).map(round1),
            fan_rpm: sensors
                .fan_rpm
                .filter(|value| value.is_finite() && *value > 0.0)
                .map(round1),
            ac_online,
        };
        (
            sample,
            sys.top_processes,
            sensors.extras,
            sensor_provider,
            sys.mining_hits,
            network,
        )
    }
}

/// Emits an event only while the main window exists. Closing the window (X)
/// destroys it together with its WebView2, so existence is the visibility
/// gate: the writer thread must never call `window.is_visible()`, which is a
/// blocking round-trip to the main thread (Quit joins this thread from the
/// main thread, so that round-trip would deadlock).
fn emit_if_visible<S: serde::Serialize + Clone>(app: &AppHandle, event: &str, payload: &S) {
    let has_target = app.get_webview_window(crate::MAIN_WINDOW).is_some()
        || app.get_webview_window(crate::WIDGET_WINDOW).is_some();
    if !has_target {
        return;
    }
    if let Err(err) = app.emit(event, payload.clone()) {
        log::debug!("no se pudo emitir {event}: {err}");
    }
}

/// Persists one tick and evaluates the anomaly rules. The slow fsync happens
/// inside `insert_sample_tx`; callers run on the writer thread.
fn persist_tick(
    db: &Db,
    evaluator: &mut AnomalyEvaluator,
    session_id: i64,
    mut tick: TickSample,
    settings: &Settings,
    maintenance_counter: &mut u32,
    sensor_counter: &mut u32,
) -> AppResult<(TickPayload, Vec<AnomalyChange>)> {
    let mut conn = db.lock()?;
    tick.sample.session_id = session_id;

    let sample_id =
        repository::insert_sample_tx(&mut conn, session_id, &tick.sample, &tick.top_processes)?;
    tick.sample.id = sample_id;
    if let Err(err) =
        repository::insert_network_sample(&conn, session_id, tick.sample.ts, &tick.network)
    {
        log::warn!("no se pudo guardar la muestra de red: {err}");
    }
    let after_persist = Instant::now();

    evaluator.observe_sensor_extras(&tick.extras);
    evaluator.observe_mining_hits(&tick.mining_hits);
    let anomaly_changes = evaluator.evaluate(&conn, &tick.sample, &tick.top_processes, settings)?;
    let eval_ms = after_persist.elapsed().as_millis();

    if let Err(err) =
        repository::upsert_sensor_provider(&conn, tick.sensor_provider.as_str(), tick.sample.ts)
    {
        log::debug!("no se pudo registrar el proveedor de sensores: {err}");
    }

    // Curated LHM extra sensors: one batch every 15 s is enough for trend
    // audits and keeps the database small.
    *sensor_counter += 1;
    if *sensor_counter >= 15 {
        *sensor_counter = 0;
        if !tick.extras.is_empty() {
            if let Err(err) = repository::insert_sensor_samples(&conn, tick.sample.ts, &tick.extras)
            {
                log::warn!("no se pudieron guardar los sensores extra: {err}");
            }
        }
    }

    *maintenance_counter += 1;
    if *maintenance_counter >= MAINTENANCE_EVERY_PERSISTS {
        *maintenance_counter = 0;
        // Roll up completed hours before retention prunes raw sensor rows.
        if let Err(err) = repository::sync_sensor_hourly(&conn, tick.sample.ts) {
            log::warn!("no se pudieron actualizar los resúmenes horarios de sensores: {err}");
        }
        match retention::run(&mut conn, settings, tick.sample.ts) {
            Ok(report)
                if report.samples_deleted > 0
                    || report.anomalies_deleted > 0
                    || report.incidents_deleted > 0
                    || report.sensor_samples_deleted > 0
                    || report.network_samples_deleted > 0 =>
            {
                log::info!(
                    "retención: {} muestras, {} anomalías, {} incidentes, {} sensores, {} red eliminados",
                    report.samples_deleted,
                    report.anomalies_deleted,
                    report.incidents_deleted,
                    report.sensor_samples_deleted,
                    report.network_samples_deleted
                );
            }
            Ok(_) => {}
            Err(err) => log::warn!("la retención falló: {err}"),
        }
    }
    drop(conn);

    if eval_ms >= 200 {
        log::debug!("evaluación de anomalías lenta: {eval_ms}ms");
    }

    Ok((
        TickPayload {
            sample: tick.sample,
            top_processes: tick.top_processes,
            disk_used_pct: crate::telemetry::read_root_disk_used_pct(),
            network: Some(tick.network),
        },
        anomaly_changes,
    ))
}

fn writer_loop(
    app: AppHandle,
    db: Db,
    session_id: i64,
    settings: SettingsStore,
    receiver: Receiver<TickSample>,
    alerts: Arc<AlertDispatcher>,
) {
    let mut evaluator = AnomalyEvaluator::new();
    let mut maintenance_counter: u32 = 0;
    let mut sensor_counter: u32 = 0;
    log::info!("escritor de telemetría iniciado (sesión #{session_id})");

    while let Ok(tick) = receiver.recv() {
        let current = settings.get();
        let ts = tick.sample.ts;
        let started = Instant::now();

        match persist_tick(
            &db,
            &mut evaluator,
            session_id,
            tick,
            &current,
            &mut maintenance_counter,
            &mut sensor_counter,
        ) {
            Ok((payload, changes)) => {
                emit_if_visible(&app, EVENT_TICK, &payload);
                for change in &changes {
                    emit_if_visible(&app, EVENT_ANOMALY, change);
                }
                let alert_result = match db.lock() {
                    Ok(conn) => {
                        crate::alerts::enqueue_anomaly_alerts(&conn, &current, &changes, now_ms())
                    }
                    Err(err) => Err(err),
                };
                match alert_result {
                    Ok(enqueued) if enqueued > 0 => alerts.notify(),
                    Ok(_) => {}
                    Err(err) => log::warn!("no se pudieron encolar alertas Hermes: {err}"),
                }
            }
            Err(err) => log::error!("no se pudo persistir la muestra ts={ts}: {err}"),
        }

        let total = started.elapsed().as_millis();
        if total >= SLOW_TICK_MS {
            log::warn!(
                "persistencia lenta: {total}ms para ts={ts} (el muestreo a 1 Hz sigue en su propio hilo)"
            );
        }
    }

    log::info!("escritor de telemetría detenido (cola drenada)");
}

/// Starts the sampler and writer threads. Returns their join handles in
/// shutdown order: sampler first, then writer.
pub fn spawn_collector(
    app: AppHandle,
    db: Db,
    session_id: i64,
    sensors: SensorHandle,
    settings: SettingsStore,
    stop: Arc<AtomicBool>,
    alerts: Arc<AlertDispatcher>,
) -> std::io::Result<Vec<JoinHandle<()>>> {
    let (sender, receiver) = mpsc::sync_channel::<TickSample>(QUEUE_CAPACITY);

    let writer_app = app.clone();
    let writer_settings = settings.clone();
    let writer = std::thread::Builder::new()
        .name("blackbox-writer".into())
        .spawn(move || writer_loop(writer_app, db, session_id, writer_settings, receiver, alerts))?;

    let sampler = std::thread::Builder::new()
        .name("blackbox-sampler".into())
        .spawn(move || {
            let mut sampler = match Sampler::new(sensors) {
                Ok(sampler) => sampler,
                Err(err) => {
                    log::error!("no se pudo iniciar el muestreador de telemetría: {err}");
                    return;
                }
            };

            let mut interval =
                Duration::from_millis(settings.get().collector_interval_ms.max(250));
            let mut next_tick = Instant::now() + interval;
            let mut last_ts: i64 = 0;

            log::info!(
                "muestreador iniciado (sesión #{session_id}, intervalo {} ms)",
                interval.as_millis()
            );

            while !stop.load(Ordering::Relaxed) {
                let now = Instant::now();
                if now < next_tick {
                    // Short sleeps so Quit is honored quickly.
                    let wait = (next_tick - now).min(Duration::from_millis(100));
                    std::thread::sleep(wait);
                    continue;
                }

                let current = settings.get();
                interval = Duration::from_millis(current.collector_interval_ms.max(250));
                let ts = now_ms().max(last_ts + 1);
                last_ts = ts;

                let (sample, top_processes, extras, sensor_provider, mining_hits, network) =
                    sampler.sample(ts);
                match sender.try_send(TickSample {
                    sample,
                    top_processes,
                    extras,
                    sensor_provider,
                    mining_hits,
                    network,
                }) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => log::warn!(
                        "la cola de persistencia está llena ({QUEUE_CAPACITY}); muestra ts={ts} descartada"
                    ),
                    Err(TrySendError::Disconnected(_)) => break,
                }

                next_tick += interval;
                let after = Instant::now();
                if next_tick <= after {
                    // The sampler itself fell behind (system stall): resync
                    // instead of bursting missed samples.
                    next_tick = after + interval;
                }
            }

            log::info!("muestreador detenido");
            // `sender` drops here: the writer drains the queue and exits.
        })?;

    Ok(vec![sampler, writer])
}

#[cfg(test)]
mod phase8_regression_tests {
    use super::*;
    use crate::models::{ExtraSensor, Sample, Settings};
    use crate::storage::{repository as repo, Db};

    #[test]
    fn maintenance_rolls_up_before_retention_prunes_raw_sensor_samples() {
        const H: i64 = 200 * 3_600_000;
        let dir = std::env::temp_dir().join(format!(
            "blackbox-collector-regression-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("blackbox.db")).unwrap();
        let session_id;
        {
            let conn = db.lock().unwrap();
            session_id =
                repo::create_session(&conn, H - 10 * 3_600_000, "0.1.0", 8, 16.0, Some(1)).unwrap();
            let s = |value: f64| ExtraSensor {
                key: "cpu_package_power_w".into(),
                name: "CPU Package Power".into(),
                sensor_type: "Power".into(),
                unit: "W".into(),
                value,
            };
            for (ts, value) in [
                (H - 3_600_000 + 10_000, 10.0),
                (H - 3_600_000 + 600_000, 20.0),
                (H - 3_600_000 + 1_200_000, 30.0),
                (H - 3_600_000 + 1_860_000, 100.0),
            ] {
                repo::insert_sensor_samples(&conn, ts, &[s(value)]).unwrap();
            }
            repo::sync_sensor_hourly(&conn, H).unwrap();
        }
        let mut evaluator = AnomalyEvaluator::new();
        let settings = Settings {
            retention_telemetry_hours: 1,
            ..Settings::default()
        };
        let mut maintenance = 0u32;
        let mut sensor = 0u32;
        for i in 0..MAINTENANCE_EVERY_PERSISTS {
            let ts = H + 30 * 60_000 + i as i64 * 1_000;
            let tick = TickSample {
                sample: Sample {
                    ts,
                    ..Sample::default()
                },
                top_processes: Vec::new(),
                extras: Vec::new(),
                sensor_provider: SensorProvider::None,
                mining_hits: Vec::new(),
                network: NetworkStats::default(),
            };
            persist_tick(
                &db,
                &mut evaluator,
                session_id,
                tick,
                &settings,
                &mut maintenance,
                &mut sensor,
            )
            .unwrap();
        }
        let conn = db.lock().unwrap();
        let after: (f64, f64, f64, i64) = conn
            .query_row(
                "SELECT min, avg, max, count FROM sensor_hourly WHERE hour_start = ?1 AND sensor_key = 'cpu_package_power_w'",
                [H - 3_600_000],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            after,
            (10.0, 40.0, 100.0, 4),
            "complete previous-hour rollup must survive maintenance"
        );
        drop(conn);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persist_tick_stores_network_sample_and_emits_it_in_payload() {
        let dir = std::env::temp_dir().join(format!(
            "blackbox-collector-network-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("blackbox.db")).unwrap();
        let session_id = {
            let conn = db.lock().unwrap();
            repo::create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(500)).unwrap()
        };
        let stats = NetworkStats {
            rx_mbps: Some(12.34),
            tx_mbps: Some(2.5),
            latency_ms: Some(28.0),
            jitter_ms: Some(3.25),
            loss_pct: Some(0.0),
        };
        let ts = 5_000;
        let tick = TickSample {
            sample: Sample {
                ts,
                ..Sample::default()
            },
            top_processes: Vec::new(),
            extras: Vec::new(),
            sensor_provider: SensorProvider::None,
            mining_hits: Vec::new(),
            network: stats.clone(),
        };
        let mut evaluator = AnomalyEvaluator::new();
        let mut maintenance = 0u32;
        let mut sensor = 0u32;
        let (payload, _changes) = persist_tick(
            &db,
            &mut evaluator,
            session_id,
            tick,
            &Settings::default(),
            &mut maintenance,
            &mut sensor,
        )
        .unwrap();
        assert_eq!(payload.network, Some(stats.clone()));
        assert_eq!(payload.sample.ts, ts);
        let conn = db.lock().unwrap();
        assert_eq!(
            repo::fetch_network_sample(&conn, session_id, ts).unwrap(),
            Some(stats),
            "network metrics are persisted for the tick"
        );
        drop(conn);
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
