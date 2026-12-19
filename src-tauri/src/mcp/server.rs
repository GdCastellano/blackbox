//! Stateless Streamable HTTP MCP endpoint (`POST /mcp`).
//!
//! * `POST /mcp` — JSON-RPC 2.0 requests (`initialize`, `ping`, `tools/list`,
//!   `tools/call`). Notifications (no `id`) are acknowledged with
//!   `202 Accepted` and an empty body.
//! * `GET` / `DELETE /mcp` — `405 Method Not Allowed` (no SSE stream and no
//!   server-side sessions; Hermes' preflight treats 405 as "POST-only MCP").
//! * Everything else — `404`.
//!
//! The router serves nine read-only telemetry/forensics/sensor/report tools
//! plus one feedback writer (`record_alert_feedback`) that only updates
//! BlackBox' local learning table.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::storage::Db;

use super::protocol;
use super::tools;

#[derive(Clone)]
struct McpAppState {
    db: Db,
}

pub fn router(db: Db) -> Router {
    Router::new()
        .route(
            "/mcp",
            post(handle_post)
                .get(handle_method_not_allowed)
                .delete(handle_method_not_allowed),
        )
        .with_state(McpAppState { db })
}

fn json_response(status: StatusCode, body: Value) -> Response {
    (status, Json(body)).into_response()
}

async fn handle_method_not_allowed() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response()
}

async fn handle_post(State(state): State<McpAppState>, body: Bytes) -> Response {
    let request: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                protocol::error_response(Value::Null, -32700, "Parse error"),
            )
        }
    };
    let Some(object) = request.as_object() else {
        return json_response(
            StatusCode::BAD_REQUEST,
            protocol::error_response(Value::Null, -32600, "Invalid Request"),
        );
    };

    let id = object.get("id").cloned();
    let method = object.get("method").and_then(Value::as_str).unwrap_or("");
    let params = object.get("params").cloned().unwrap_or(Value::Null);

    // JSON-RPC notification (no id): accepted, no body. This covers
    // `notifications/initialized` and any other notification the client sends.
    let Some(id) = id else {
        log::debug!("MCP notificación recibida: {method}");
        return StatusCode::ACCEPTED.into_response();
    };

    match method {
        "initialize" => {
            let requested = params.get("protocolVersion").and_then(Value::as_str);
            json_response(
                StatusCode::OK,
                protocol::result_response(id, protocol::initialize_result(requested)),
            )
        }
        "ping" => json_response(StatusCode::OK, protocol::result_response(id, json!({}))),
        "tools/list" => json_response(
            StatusCode::OK,
            protocol::result_response(id, json!({ "tools": protocol::tool_definitions() })),
        ),
        "tools/call" => handle_tool_call(&state, id, &params),
        other => json_response(
            StatusCode::OK,
            protocol::error_response(id, -32601, &format!("Method not found: {other}")),
        ),
    }
}

fn handle_tool_call(state: &McpAppState, id: Value, params: &Value) -> Response {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return json_response(
            StatusCode::OK,
            protocol::error_response(id, -32602, "Invalid params: missing tool name"),
        );
    };
    if !protocol::TOOL_NAMES.contains(&name) {
        return json_response(
            StatusCode::OK,
            protocol::error_response(id, -32602, &format!("Unknown tool: {name}")),
        );
    }
    let arguments = params.get("arguments").and_then(Value::as_object);

    match tools::call(&state.db, name, arguments) {
        Ok(result) => {
            // Compact single-line JSON to save tokens.
            let text = result.to_string();
            json_response(
                StatusCode::OK,
                protocol::result_response(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    }),
                ),
            )
        }
        Err(err) => {
            let text = format!("Error de BlackBox: {err}");
            json_response(
                StatusCode::OK,
                protocol::result_response(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": true
                    }),
                ),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    static HTTP_TEST_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    async fn start_server() -> (Db, SocketAddr, tokio::task::JoinHandle<()>, std::path::PathBuf) {
        let sequence = HTTP_TEST_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "blackbox-mcp-http-test-{}-{}-{}",
            std::process::id(),
            crate::models::now_ms(),
            sequence
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let db = Db::open(&dir.join("blackbox.db")).expect("open db");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let router = router(db.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        (db, addr, task, dir)
    }

    async fn http(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, String, String) {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let body = body.unwrap_or("");
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccept: application/json, text/event-stream\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut response = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => response.extend_from_slice(&buffer[..n]),
                _ => break,
            }
        }
        let text = String::from_utf8_lossy(&response).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), body.to_string())
    }

    async fn rpc(addr: SocketAddr, body: Value) -> Value {
        let (status, head, response_body) = http(addr, "POST", "/mcp", Some(&body.to_string())).await;
        assert_eq!(status, 200, "unexpected HTTP status: {head} / {response_body}");
        assert!(head.to_ascii_lowercase().contains("application/json"), "content-type: {head}");
        serde_json::from_str(&response_body).unwrap_or_else(|_| panic!("invalid JSON body: {response_body}"))
    }

    #[tokio::test]
    async fn mcp_handshake_tools_and_read_only_errors_over_http() {
        let (_db, addr, task, dir) = start_server().await;

        // initialize
        let init = rpc(
            addr,
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}),
        )
        .await;
        assert_eq!(init["jsonrpc"], "2.0");
        assert_eq!(init["id"], 1);
        assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(init["result"]["serverInfo"]["name"], "blackbox");
        assert!(init["result"]["capabilities"]["tools"].is_object());

        // notifications/initialized -> 202, empty body
        let (status, head, body) = http(
            addr,
            "POST",
            "/mcp",
            Some(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
        )
        .await;
        assert_eq!(status, 202);
        assert!(body.is_empty(), "notification must have no body: {head}");

        // ping
        let ping = rpc(addr, json!({"jsonrpc":"2.0","id":2,"method":"ping"})).await;
        assert_eq!(ping["result"], json!({}));

        // tools/list -> 9 read-only tools + 2 local learning/analysis writers
        let list = rpc(addr, json!({"jsonrpc":"2.0","id":3,"method":"tools/list"})).await;
        let tools = list["result"]["tools"].as_array().expect("tools");
        assert_eq!(tools.len(), 11);
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert_eq!(
            names,
            vec![
                "get_today_anomalies",
                "get_latest_postmortem",
                "get_current_health",
                "get_top_offenders",
                "get_anomaly_detail",
                "inspect_process",
                "get_process_activity",
                "record_alert_feedback",
                "get_sensor_history",
                "get_battery_thermal_report",
                "record_anomaly_analysis"
            ]
        );
        for tool in &tools[..7] {
            assert_eq!(tool["annotations"]["readOnlyHint"], true, "telemetry tools must be marked read-only");
        }
        assert_eq!(tools[7]["annotations"]["readOnlyHint"], false);
        assert_eq!(tools[7]["annotations"]["destructiveHint"], false);
        assert_eq!(tools[8]["annotations"]["readOnlyHint"], true);
        assert_eq!(tools[9]["annotations"]["readOnlyHint"], true);
        assert_eq!(tools[10]["annotations"]["readOnlyHint"], false);
        assert_eq!(tools[10]["annotations"]["destructiveHint"], false);

        // tools/call record_alert_feedback with missing args -> tool error, not a crash
        let bad_feedback = rpc(
            addr,
            json!({"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"record_alert_feedback","arguments":{}}}),
        )
        .await;
        assert_eq!(bad_feedback["result"]["isError"], true);
        let feedback_text = bad_feedback["result"]["content"][0]["text"].as_str().unwrap_or_default();
        assert!(feedback_text.contains("anomalyId"), "error should name the missing arg: {feedback_text}");

        // tools/call get_current_health on an empty DB -> compact JSON, available:false
        let call = rpc(
            addr,
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_current_health","arguments":{}}}),
        )
        .await;
        assert_eq!(call["result"]["isError"], false);
        let text = call["result"]["content"][0]["text"].as_str().expect("text content");
        assert!(!text.contains('\n'), "tool output should be compact single-line JSON");
        let health: Value = serde_json::from_str(text).expect("tool JSON");
        assert_eq!(health["available"], false);

        // tools/call unknown tool -> JSON-RPC invalid params
        let unknown = rpc(
            addr,
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"drop_everything","arguments":{}}}),
        )
        .await;
        assert_eq!(unknown["error"]["code"], -32602);

        // unknown method -> -32601
        let unknown_method = rpc(addr, json!({"jsonrpc":"2.0","id":6,"method":"resources/list"})).await;
        assert_eq!(unknown_method["error"]["code"], -32601);

        // GET and DELETE -> 405 (no SSE stream, no sessions)
        let (get_status, get_head, _) = http(addr, "GET", "/mcp", None).await;
        assert_eq!(get_status, 405);
        assert!(get_head.to_ascii_lowercase().contains("allow: post"), "Allow header: {get_head}");
        let (delete_status, _, _) = http(addr, "DELETE", "/mcp", None).await;
        assert_eq!(delete_status, 405);

        // invalid JSON -> 400 with parse error
        let (bad_status, _, bad_body) = http(addr, "POST", "/mcp", Some("{not json")).await;
        assert_eq!(bad_status, 400);
        let bad: Value = serde_json::from_str(&bad_body).expect("parse error JSON");
        assert_eq!(bad["error"]["code"], -32700);

        // unknown path -> 404
        let (not_found, _, _) = http(addr, "GET", "/other", None).await;
        assert_eq!(not_found, 404);

        task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
