//! BlackBox library crate — Phase 2 slice 1: error model, shared models,
//! settings store and the durable SQLite persistence layer. The collector,
//! post-mortem and Tauri wiring are added in the next slices.

pub mod error;
pub mod models;
pub mod state;
pub mod storage;
