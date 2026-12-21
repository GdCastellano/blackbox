//! Regression tests for the crypto-mining guard (public API only).

use blackbox_lib::anomalies::evaluator::AnomalyEvaluator;
use blackbox_lib::models::*;
use blackbox_lib::storage::{migrations, repository};
use blackbox_lib::telemetry::mining::{match_process, MiningHit, INDICATOR_POOL_HOST};
use rusqlite::Connection;

fn mining_hit(cpu: f64) -> MiningHit {
    MiningHit {
        pid: 77,
        name: "xmrig.exe".into(),
        cpu_pct: cpu,
        indicators: vec!["miner_binary"],
        evidence: vec!["binary: xmrig.exe".into()],
    }
}

fn persist_and_evaluate(
    conn: &mut Connection,
    eval: &mut AnomalyEvaluator,
    session_id: i64,
    settings: &Settings,
    ts: i64,
    hit: MiningHit,
) -> Vec<AnomalyChange> {
    let mut sample = Sample {
        ts,
        cpu_pct: 10.0,
        ram_pct: 50.0,
        ram_used_gb: 8.0,
        ..Sample::default()
    };
    sample.session_id = session_id;
    let id = repository::insert_sample_tx(conn, session_id, &sample, &[]).unwrap();
    sample.id = id;
    eval.observe_mining_hits(&[hit]);
    eval.evaluate(conn, &sample, &[], settings).unwrap()
}

#[test]
fn pool_host_requires_a_domain_label_boundary() {
    for cmd in [
        "node w.js --url notminexmr.com:4444",
        "node w.js --url minexmr.com.evil.example:4444",
        "node w.js --url evil-minexmr.com:4444",
    ] {
        let (indicators, _) = match_process("node.exe", None, cmd);
        assert!(indicators.is_empty(), "{cmd} -> {indicators:?}");
    }
    let (indicators, _) = match_process("node.exe", None, "node w.js --url pool.minexmr.com:4444");
    assert!(indicators.contains(&INDICATOR_POOL_HOST));
}

#[test]
fn mining_seconds_boundary_and_exact_message() {
    let mut conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    migrations::apply(&mut conn).unwrap();
    let session_id = repository::create_session(&conn, 1_000, "0.1.0", 8, 16.0, Some(100)).unwrap();
    let mut eval = AnomalyEvaluator::new();
    let settings = Settings::default();

    for ts in [10_000, 11_000, 12_999] {
        let changes = persist_and_evaluate(
            &mut conn,
            &mut eval,
            session_id,
            &settings,
            ts,
            mining_hit(2.0),
        );
        assert!(
            changes.iter().all(|change| change.anomaly.kind != "crypto_mining"),
            "opens early at ts={ts}"
        );
    }

    let changes =
        persist_and_evaluate(&mut conn, &mut eval, session_id, &settings, 13_000, mining_hit(2.0));
    let created = changes
        .iter()
        .find(|change| change.anomaly.kind == "crypto_mining")
        .expect("created at exactly 3 s");
    assert_eq!(created.action, AnomalyAction::Created);
    assert_eq!(
        created.anomaly.message,
        "Posible minero: xmrig.exe — miner_binary · CPU 2.0%"
    );
    assert_eq!(created.anomaly.context["mining"]["indicators"][0], "miner_binary");
    assert_eq!(created.anomaly.value, 2.0);
    assert_eq!(created.anomaly.threshold, 1.0);
    assert_eq!(created.anomaly.severity, "warning");
}
