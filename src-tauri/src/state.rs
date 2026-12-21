use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;

use crate::alerts::AlertDispatcher;
use crate::error::{AppError, AppResult};
use crate::mcp::McpManager;
use crate::models::Settings;
use crate::storage::{repository, Db};

/// Shared, thread-safe settings cache. `update` validates, persists every key
/// in one transaction and then publishes the new values to the collector.
#[derive(Clone)]
pub struct SettingsStore {
    inner: Arc<RwLock<Settings>>,
    db: Db,
}

impl SettingsStore {
    pub fn new(db: Db, initial: Settings) -> Self {
        Self {
            inner: Arc::new(RwLock::new(initial)),
            db,
        }
    }

    pub fn get(&self) -> Settings {
        self.inner
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn update(&self, candidate: Settings) -> AppResult<Settings> {
        let candidate = candidate.sanitized();
        candidate.validate().map_err(AppError::InvalidInput)?;
        let mut conn = self.db.lock()?;
        repository::save_settings(&mut conn, &candidate)?;
        drop(conn);
        let mut guard = self
            .inner
            .write()
            .map_err(|_| AppError::Internal("el store de ajustes quedó envenenado".into()))?;
        *guard = candidate.clone();
        Ok(candidate)
    }
}

/// Tauri managed state. All fields are cheap handles; the collector thread has
/// its own clones of `db` and `settings`.
pub struct AppState {
    pub db: Db,
    pub settings: SettingsStore,
    pub session_id: i64,
    pub started_at: i64,
    pub collector_stop: Arc<AtomicBool>,
    /// Join handles in shutdown order: sampler first, then writer.
    pub collector_handle: Mutex<Vec<JoinHandle<()>>>,
    /// Local read-only MCP server lifecycle (Phase 4).
    pub mcp: Arc<McpManager>,
    /// Hermes alert outbox dispatcher (Phase 5).
    pub alerts: Arc<AlertDispatcher>,
}

impl AppState {
    /// Signals the sampler to stop, waits for it, then lets the writer drain
    /// the queued ticks and exit, so no write can happen after the session is
    /// marked clean.
    pub fn stop_collector(&self) {
        self.collector_stop
            .store(true, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut guard) = self.collector_handle.lock() {
            for handle in guard.drain(..) {
                let _ = handle.join();
            }
        }
    }
}
