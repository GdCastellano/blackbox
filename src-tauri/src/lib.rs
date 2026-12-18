//! BlackBox library crate — Phase 2 slice 2: adds the anomaly evaluator and
//! the 1 Hz telemetry collector (PDH, sysinfo, WMI sensors).

pub mod anomalies;
pub mod error;
pub mod models;
pub mod state;
pub mod storage;
pub mod telemetry;

/// Label of the main application window.
pub const MAIN_WINDOW: &str = "main";
