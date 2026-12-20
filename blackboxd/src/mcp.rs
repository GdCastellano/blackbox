//! Read-only JSON-RPC 2.0 MCP endpoint.

use serde_json::{json, Value};

use crate::domain::AnomalyRecord;
use crate::storage::{
    query_latest_incident, query_recent_anomalies, query_recent_samples, SharedState,
};

pub fn mcp_tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "get_current_health",
                "description": "Latest 1 Hz telemetry snapshot from this Linux host (CPU, RAM, load average, disk I/O, PSI, sensors, top processes).",
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "get_recent_samples",
                "description": "Recent 1 Hz samples recorded in SQLite WAL.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 3600, "default": 60 } }
                }
            },
            {
                "name": "get_anomalies",
                "description": "Recent CPU/RAM/PSI I/O/thermal anomalies recorded on this host.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 200, "default": 20 } }
                }
            },
            {
                "name": "get_linux_sensors",
                "description": "Cached unprivileged Linux sysfs hardware and battery sensor readings.",
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "get_latest_postmortem",
                "description": "Latest post-mortem incident recorded for an unclean previous daemon shutdown.",
                "inputSchema": { "type": "object", "properties": {} }
            }
        ]
    })
}

pub fn parse_limit(args: &Value, default: i64, min: i64, max: i64) -> Result<i64, String> {
    match args.get("limit") {
        None | Some(Value::Null) => Ok(default),
        Some(value) => {
            let Some(limit) = value.as_i64() else {
                return Err("limit must be an integer".to_string());
            };
            if !(min..=max).contains(&limit) {
                return Err(format!("limit must be between {min} and {max}"));
            }
            Ok(limit)
        }
    }
}

pub fn handle_mcp_rpc(state: &SharedState, req: &Value) -> Option<Value> {
    let id = req.get("id")?.clone();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!({}));

    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2025-06-18",
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "blackboxd", "version": env!("CARGO_PKG_VERSION") }
        }),
        "ping" => json!({}),
        "tools/list" => mcp_tools_list(),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            let payload = match name {
                "get_current_health" => {
                    let latest = state.latest.lock().ok().and_then(|g| g.clone());
                    let sensors = state
                        .sensors
                        .lock()
                        .ok()
                        .map(|guard| guard.clone())
                        .unwrap_or_default();
                    let top_processes = state
                        .top_processes
                        .lock()
                        .ok()
                        .map(|guard| guard.clone())
                        .unwrap_or_default();
                    json!({
                        "host": state.hostname,
                        "latest": latest,
                        "sensors": sensors,
                        "topProcesses": top_processes,
                    })
                }
                "get_recent_samples" => {
                    let limit = match parse_limit(&args, 60, 1, 3600) {
                        Ok(limit) => limit,
                        Err(message) => {
                            return Some(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32602, "message": message }
                            }));
                        }
                    };
                    let rows: Vec<Value> = state
                        .db
                        .lock()
                        .ok()
                        .map(|conn| query_recent_samples(&conn, limit))
                        .unwrap_or_default();
                    json!({ "host": state.hostname, "samples": rows })
                }
                "get_anomalies" => {
                    let limit = match parse_limit(&args, 20, 1, 200) {
                        Ok(limit) => limit,
                        Err(message) => {
                            return Some(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "error": { "code": -32602, "message": message }
                            }));
                        }
                    };
                    let rows: Vec<Value> = state
                        .db
                        .lock()
                        .ok()
                        .map(|conn| {
                            query_recent_anomalies(&conn, limit)
                                .iter()
                                .map(AnomalyRecord::to_json)
                                .collect()
                        })
                        .unwrap_or_default();
                    json!({ "host": state.hostname, "anomalies": rows })
                }
                "get_linux_sensors" => {
                    let sensors = state
                        .sensors
                        .lock()
                        .ok()
                        .map(|guard| guard.clone())
                        .unwrap_or_default();
                    json!({ "host": state.hostname, "sensors": sensors })
                }
                "get_latest_postmortem" => {
                    let incident = state
                        .db
                        .lock()
                        .ok()
                        .and_then(|conn| query_latest_incident(&conn));
                    let has_incident = incident.is_some();
                    json!({
                        "host": state.hostname,
                        "hasIncident": has_incident,
                        "incident": incident.map(|record| record.to_json()).unwrap_or(Value::Null),
                    })
                }
                other => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": format!("Unknown tool: {other}") }
                    }));
                }
            };
            json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&payload).unwrap_or_default() }]
            })
        }
        other => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("Method not found: {other}") }
            }));
        }
    };

    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

pub fn respond_mcp(state: &SharedState, body: &str) -> (&'static str, String) {
    let Ok(req) = serde_json::from_str::<Value>(body.trim()) else {
        return (
            "400 Bad Request",
            r#"{"error":"invalid JSON"}"#.to_string(),
        );
    };
    if !req.is_object() {
        // MCP 2025-06-18 has no JSON-RPC batching; reject arrays instead of faking a 202.
        return (
            "400 Bad Request",
            r#"{"error":"invalid JSON-RPC request"}"#.to_string(),
        );
    }
    match handle_mcp_rpc(state, &req) {
        Some(resp) => ("200 OK", resp.to_string()),
        None => ("202 Accepted", String::new()),
    }
}
