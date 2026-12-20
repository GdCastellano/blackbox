//! Loopback HTTP/1.1 server with bounded worker pool and graceful shutdown.

use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{sync_channel, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::json;

use crate::mcp::respond_mcp;
use crate::storage::SharedState;
use crate::{shutdown_requested, sleep_interruptible, RateLimitedLog};

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;
pub const HTTP_WORKERS: usize = 4;
pub const HTTP_QUEUE_CAPACITY: usize = 32;

static ACCEPT_ERROR_LOG: RateLimitedLog = RateLimitedLog::new(Duration::from_secs(60));
static HTTP_FULL_LOG: RateLimitedLog = RateLimitedLog::new(Duration::from_secs(60));

pub fn write_http(mut stream: TcpStream, status: &str, body: &str, head_only: bool) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    if !head_only {
        let _ = stream.write_all(body.as_bytes());
    }
}

pub fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
}

/// Reads one complete HTTP/1.x request, honoring `Content-Length` across
/// arbitrary TCP segmentation. Chunked bodies are rejected explicitly.
pub fn read_http_request<R: Read>(reader: &mut R) -> Result<String, (&'static str, &'static str)> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(("431 Request Header Fields Too Large", "headers too large"));
        }
        let n = reader
            .read(&mut chunk)
            .map_err(|_| ("400 Bad Request", "failed to read request"))?;
        if n == 0 {
            return Err(("400 Bad Request", "incomplete request"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    if header_end > MAX_HEADER_BYTES {
        return Err(("431 Request Header Fields Too Large", "headers too large"));
    }

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut content_length = 0usize;
    for line in head.lines().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding")
            && !value.eq_ignore_ascii_case("identity")
        {
            return Err((
                "501 Not Implemented",
                "transfer-encoding is not supported",
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            content_length = value
                .parse::<usize>()
                .map_err(|_| ("400 Bad Request", "invalid Content-Length"))?;
        }
    }

    let total = header_end
        .checked_add(content_length)
        .ok_or(("413 Payload Too Large", "request too large"))?;
    if total > MAX_REQUEST_BYTES {
        return Err(("413 Payload Too Large", "request too large"));
    }
    while buf.len() < total {
        let n = reader
            .read(&mut chunk)
            .map_err(|_| ("400 Bad Request", "failed to read request"))?;
        if n == 0 {
            return Err(("400 Bad Request", "incomplete body"));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_REQUEST_BYTES {
            return Err(("413 Payload Too Large", "request too large"));
        }
    }
    buf.truncate(total);
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn route_request(
    state: &SharedState,
    method: &str,
    raw_path: &str,
    body: &str,
) -> (&'static str, String, bool) {
    let path = raw_path.split('?').next().unwrap_or(raw_path);
    match (method, path) {
        ("GET", "/health") | ("HEAD", "/health") => {
            let body = json!({
                "status": "ok",
                "service": "blackboxd",
                "host": state.hostname
            })
            .to_string();
            ("200 OK", body, method == "HEAD")
        }
        ("GET", "/status") | ("HEAD", "/status") => {
            let latest = state.latest.lock().ok().and_then(|g| g.clone());
            let sensors = state
                .sensors
                .lock()
                .ok()
                .map(|guard| guard.clone())
                .unwrap_or_default();
            let body = json!({
                "host": state.hostname,
                "latest": latest,
                "sensors": sensors,
            })
            .to_string();
            ("200 OK", body, method == "HEAD")
        }
        ("POST", "/mcp") => {
            let (status, resp) = respond_mcp(state, body);
            (status, resp, false)
        }
        ("GET", "/mcp") => (
            "405 Method Not Allowed",
            r#"{"error":"use POST"}"#.to_string(),
            false,
        ),
        _ => (
            "404 Not Found",
            r#"{"error":"not found"}"#.to_string(),
            false,
        ),
    }
}

pub fn handle_client(mut stream: TcpStream, state: &SharedState) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let text = match read_http_request(&mut stream) {
        Ok(text) => text,
        Err((status, message)) => {
            write_http(
                stream,
                status,
                &json!({ "error": message }).to_string(),
                false,
            );
            return;
        }
    };
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut line = head.lines().next().unwrap_or("").split_whitespace();
    let method = line.next().unwrap_or("");
    let raw_path = line.next().unwrap_or("");
    let (status, resp, head_only) = route_request(state, method, raw_path, body);
    write_http(stream, status, &resp, head_only);
}

pub fn serve_http(listener: TcpListener, state: Arc<SharedState>) {
    let (tx, rx) = sync_channel::<TcpStream>(HTTP_QUEUE_CAPACITY);
    let rx = Arc::new(Mutex::new(rx));
    let mut worker_handles = Vec::with_capacity(HTTP_WORKERS);
    for _ in 0..HTTP_WORKERS {
        let rx = Arc::clone(&rx);
        let req_state = Arc::clone(&state);
        worker_handles.push(thread::spawn(move || loop {
            let next = {
                let guard = match rx.lock() {
                    Ok(guard) => guard,
                    Err(_) => break,
                };
                guard.recv()
            };
            match next {
                Ok(stream) => handle_client(stream, &req_state),
                Err(_) => break,
            }
        }));
    }

    while !shutdown_requested() {
        match listener.accept() {
            Ok((stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                match tx.try_send(stream) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        HTTP_FULL_LOG.warn("blackboxd: HTTP queue full; dropping connection");
                    }
                    Err(TrySendError::Disconnected(_)) => break,
                }
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                sleep_interruptible(Duration::from_millis(100));
            }
            Err(err) => {
                ACCEPT_ERROR_LOG.warn(&format!("blackboxd: accept error: {err}"));
                sleep_interruptible(Duration::from_millis(50));
            }
        }
    }

    drop(tx);
    for handle in worker_handles {
        let _ = handle.join();
    }
}
