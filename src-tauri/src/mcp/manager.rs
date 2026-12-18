//! Lifecycle of the local read-only MCP HTTP server: starts, stops and
//! restarts the loopback listener when the MCP settings change, and reports
//! its status to the Settings view.

use std::net::SocketAddr;
use std::sync::Mutex;

use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::models::McpStatus;
use crate::storage::Db;

use super::server;

struct RuntimeState {
    shutdown: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
    enabled: bool,
    running: bool,
    addr: Option<SocketAddr>,
    port: u16,
    last_error: Option<String>,
}

pub struct McpManager {
    inner: Mutex<RuntimeState>,
}

impl McpManager {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(RuntimeState {
                shutdown: None,
                task: None,
                enabled: false,
                running: false,
                addr: None,
                port: 47821,
                last_error: None,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, RuntimeState> {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn status(&self) -> McpStatus {
        let guard = self.lock();
        McpStatus {
            enabled: guard.enabled,
            running: guard.running,
            address: guard.addr.map(|addr| format!("http://{addr}/mcp")),
            port: guard.port,
            last_error: guard.last_error.clone(),
        }
    }

    /// Best-effort stop used while the application exits (sends the graceful
    /// shutdown signal without awaiting the task).
    pub fn signal_shutdown(&self) {
        let (shutdown, task) = {
            let mut guard = self.lock();
            guard.running = false;
            (guard.shutdown.take(), guard.task.take())
        };
        if let Some(shutdown) = shutdown {
            let _ = shutdown.send(());
        }
        drop(task);
    }

    async fn stop_running(&self) {
        let (shutdown, task) = {
            let mut guard = self.lock();
            guard.running = false;
            guard.addr = None;
            (guard.shutdown.take(), guard.task.take())
        };
        if let Some(shutdown) = shutdown {
            let _ = shutdown.send(());
        }
        if let Some(task) = task {
            let _ = task.await;
        }
    }

    /// Applies the desired MCP configuration: stops any current listener and,
    /// when `enabled`, binds a fresh **loopback-only** listener on
    /// `127.0.0.1:<port>`. Bind failures are reported in `last_error` instead
    /// of failing the caller.
    pub async fn apply(&self, db: Db, enabled: bool, port: u16) -> McpStatus {
        self.stop_running().await;

        if !enabled {
            {
                let mut guard = self.lock();
                guard.enabled = false;
                guard.running = false;
                guard.addr = None;
                guard.port = port;
                guard.last_error = None;
            }
            log::info!("servidor MCP local desactivado por ajustes");
            return self.status();
        }

        let requested = SocketAddr::from(([127, 0, 0, 1], port));
        match TcpListener::bind(requested).await {
            Ok(listener) => {
                let addr = listener.local_addr().unwrap_or(requested);
                let router = server::router(db);
                let (shutdown, receiver) = oneshot::channel::<()>();
                let task = tokio::spawn(async move {
                    let result = axum::serve(listener, router)
                        .with_graceful_shutdown(async move {
                            let _ = receiver.await;
                        })
                        .await;
                    if let Err(err) = result {
                        log::error!("el servidor MCP terminó con error: {err}");
                    }
                });
                {
                    let mut guard = self.lock();
                    guard.shutdown = Some(shutdown);
                    guard.task = Some(task);
                    guard.enabled = true;
                    guard.running = true;
                    guard.addr = Some(addr);
                    guard.port = port;
                    guard.last_error = None;
                }
                let status = self.status();
                log::info!(
                    "servidor MCP de solo lectura escuchando en {}",
                    status.address.clone().unwrap_or_default()
                );
                status
            }
            Err(err) => {
                let message = format!("no se pudo abrir 127.0.0.1:{port}: {err}");
                log::error!("servidor MCP no iniciado: {message}");
                {
                    let mut guard = self.lock();
                    guard.enabled = true;
                    guard.running = false;
                    guard.addr = None;
                    guard.port = port;
                    guard.last_error = Some(message);
                }
                self.status()
            }
        }
    }
}

impl Default for McpManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn apply_starts_on_loopback_only_and_stops_cleanly() {
        static MANAGER_TEST_COUNTER: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let sequence = MANAGER_TEST_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "blackbox-mcp-manager-test-{}-{}-{}",
            std::process::id(),
            crate::models::now_ms(),
            sequence
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let db = Db::open(&dir.join("blackbox.db")).expect("db");
        let manager = McpManager::new();

        // Disabled: nothing listening, status reports disabled.
        let status = manager.apply(db.clone(), false, 0).await;
        assert!(!status.enabled);
        assert!(!status.running);
        assert!(status.address.is_none());

        // Pick a free port, then enable.
        let probe = TcpListener::bind("127.0.0.1:0").await.expect("probe");
        let port = probe.local_addr().expect("addr").port();
        drop(probe);

        let status = manager.apply(db.clone(), true, port).await;
        assert!(status.enabled);
        assert!(status.running, "server should be running: {:?}", status.last_error);
        assert_eq!(status.port, port);
        assert_eq!(
            status.address.as_deref(),
            Some(format!("http://127.0.0.1:{port}/mcp").as_str())
        );
        let listener = TcpListener::bind(("127.0.0.1", port)).await;
        assert!(listener.is_err(), "the port must be taken by the MCP server");

        // Re-applying on the same port restarts cleanly.
        let status = manager.apply(db.clone(), true, port).await;
        assert!(status.running, "restart failed: {:?}", status.last_error);

        // Disabling stops the listener and frees the port.
        let status = manager.apply(db.clone(), false, port).await;
        assert!(!status.running);
        let listener = TcpListener::bind(("127.0.0.1", port)).await;
        assert!(listener.is_ok(), "port should be free after disable");

        manager.signal_shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
