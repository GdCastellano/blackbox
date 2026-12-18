//! MCP protocol constants, tool definitions and JSON-RPC envelopes.
//!
//! The server speaks stateless Streamable HTTP: JSON-RPC 2.0 requests arrive
//! as `POST /mcp` and are answered with `application/json`. Notifications are
//! acknowledged with `202 Accepted` and no body. `GET /mcp` answers 405 (the
//! spec's way of saying "no SSE stream offered"), which Hermes' preflight
//! accepts.

use serde_json::{json, Value};

pub const SERVER_NAME: &str = "blackbox";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Protocol revisions this server understands; the client's requested version
/// is echoed when supported.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
];
pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

pub const TOOL_TODAY: &str = "get_today_anomalies";
pub const TOOL_POSTMORTEM: &str = "get_latest_postmortem";
pub const TOOL_HEALTH: &str = "get_current_health";
pub const TOOL_OFFENDERS: &str = "get_top_offenders";

pub const TOOL_NAMES: [&str; 4] = [TOOL_TODAY, TOOL_POSTMORTEM, TOOL_HEALTH, TOOL_OFFENDERS];

fn read_only_annotations(title: &str) -> Value {
    json!({
        "title": title,
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

/// `tools/list` payload: every tool is read-only and takes at most a scalar
/// filter argument. Descriptions are in Spanish because Hermes answers the
/// (Spanish-speaking) user from them.
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": TOOL_TODAY,
            "description": "Resumen de las micro-anomalías registradas hoy (hora local): total, conteo por tipo (latencia SSD, CPU sostenida, presión de RAM, térmica), el pico más grave con su hora y procesos involucrados, más la lista de anomalías recientes. Solo lectura.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "default": 20,
                        "description": "Cantidad máxima de anomalías recientes a listar (1-100)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only_annotations("Anomalías de hoy")
        },
        {
            "name": TOOL_POSTMORTEM,
            "description": "Último incidente post-mortem (congelamiento, apagado súbito o cierre anormal de la app): línea de tiempo resumida de los últimos 60 s antes del último latido, proceso top en ese momento, picos de la ventana y errores críticos correlacionados del Visor de Eventos de Windows. Solo lectura.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": read_only_annotations("Último post-mortem")
        },
        {
            "name": TOOL_HEALTH,
            "description": "Último segundo capturado de telemetría: CPU %, frecuencia, RAM %, latencia de disco en ms, cola, MB/s de lectura/escritura, sensores disponibles, Top 3 procesos y umbrales activos. Incluye ageSeconds y stale para saber si el dato está fresco. Solo lectura.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": read_only_annotations("Salud actual")
        },
        {
            "name": TOOL_OFFENDERS,
            "description": "Procesos que más veces aparecieron como proceso top durante anomalías en las últimas N horas (por defecto 24 h), con conteo total, desglose por tipo, cuántas fueron críticas, peor score y última aparición. Solo lectura.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "hours": {
                        "type": "number",
                        "minimum": 1,
                        "maximum": 720,
                        "default": 24,
                        "description": "Ventana de tiempo en horas (1-720, por defecto 24)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only_annotations("Procesos reincidentes")
        }
    ])
}

/// `initialize` result: echoes the client's protocol version when it is one we
/// support, advertises only the `tools` capability and adds a short usage hint.
pub fn initialize_result(requested_protocol: Option<&str>) -> Value {
    let protocol = requested_protocol
        .filter(|version| SUPPORTED_PROTOCOL_VERSIONS.contains(version))
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);
    json!({
        "protocolVersion": protocol,
        "capabilities": {
            "tools": { "listChanged": false }
        },
        "serverInfo": {
            "name": SERVER_NAME,
            "version": SERVER_VERSION
        },
        "instructions": "BlackBox expone telemetría de solo lectura de esta laptop Windows (colector 1 Hz en SQLite). Usá get_current_health para el estado actual, get_today_anomalies para el resumen del día, get_top_offenders para procesos reincidentes y get_latest_postmortem para diagnosticar un congelamiento o cierre inesperado."
    })
}

pub fn result_response(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

pub fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_definitions_expose_four_read_only_tools() {
        let tools = tool_definitions();
        let list = tools.as_array().expect("array");
        assert_eq!(list.len(), 4);
        let names: Vec<&str> = list.iter().filter_map(|t| t["name"].as_str()).collect();
        assert_eq!(names, TOOL_NAMES);
        for tool in list {
            assert_eq!(tool["annotations"]["readOnlyHint"], true);
            assert_eq!(tool["annotations"]["destructiveHint"], false);
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
        // limits documented in the schemas
        assert_eq!(list[0]["inputSchema"]["properties"]["limit"]["maximum"], 100);
        assert_eq!(list[3]["inputSchema"]["properties"]["hours"]["default"], 24);
    }

    #[test]
    fn initialize_echoes_supported_versions_and_falls_back() {
        assert_eq!(initialize_result(Some("2025-06-18"))["protocolVersion"], "2025-06-18");
        assert_eq!(initialize_result(Some("2024-11-05"))["protocolVersion"], "2024-11-05");
        assert_eq!(initialize_result(Some("1999-01-01"))["protocolVersion"], DEFAULT_PROTOCOL_VERSION);
        assert_eq!(initialize_result(None)["protocolVersion"], DEFAULT_PROTOCOL_VERSION);
        let result = initialize_result(Some("2025-03-26"));
        assert_eq!(result["serverInfo"]["name"], "blackbox");
        assert!(result["capabilities"]["tools"].is_object());
    }
}
