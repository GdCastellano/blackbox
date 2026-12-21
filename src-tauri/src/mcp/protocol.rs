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
pub const TOOL_ANOMALY_DETAIL: &str = "get_anomaly_detail";
pub const TOOL_INSPECT_PROCESS: &str = "inspect_process";
pub const TOOL_PROCESS_ACTIVITY: &str = "get_process_activity";
pub const TOOL_RECORD_FEEDBACK: &str = "record_alert_feedback";
pub const TOOL_SENSORS: &str = "get_sensor_history";
pub const TOOL_BATTERY_THERMAL: &str = "get_battery_thermal_report";
pub const TOOL_RECORD_ANALYSIS: &str = "record_anomaly_analysis";

pub const TOOL_NAMES: [&str; 11] = [
    TOOL_TODAY,
    TOOL_POSTMORTEM,
    TOOL_HEALTH,
    TOOL_OFFENDERS,
    TOOL_ANOMALY_DETAIL,
    TOOL_INSPECT_PROCESS,
    TOOL_PROCESS_ACTIVITY,
    TOOL_RECORD_FEEDBACK,
    TOOL_SENSORS,
    TOOL_BATTERY_THERMAL,
    TOOL_RECORD_ANALYSIS,
];

fn read_only_annotations(title: &str) -> Value {
    json!({
        "title": title,
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    })
}

/// Annotations for the only write-capable tool: it only upserts a learned
/// rule in BlackBox' local learning table (never telemetry or the OS).
fn learning_write_annotations(title: &str) -> Value {
    json!({
        "title": title,
        "readOnlyHint": false,
        "destructiveHint": false,
        "idempotentHint": false,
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
            "description": "Resumen de las micro-anomalías registradas hoy (hora local): total, conteo por tipo (latencia SSD, CPU sostenida, presión de RAM, térmica, ventilador/carga sostenida, CPU limitada/throttling y posible minería `crypto_mining`), el pico más grave con su hora y procesos involucrados, más la lista de anomalías recientes. Solo lectura.",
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
            "description": "Último incidente post-mortem (congelamiento, apagado súbito o cierre anormal de la app): línea de tiempo resumida de los últimos 60 s antes del último latido (incluye `acOnline` por segundo), proceso top en ese momento, picos de la ventana, fuente de energía al último latido y último cambio AC/batería (`powerSource`, con `beforeLastHeartbeatMs`) y errores críticos correlacionados del Visor de Eventos de Windows. Solo lectura.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": read_only_annotations("Último post-mortem")
        },
        {
            "name": TOOL_HEALTH,
            "description": "Último segundo capturado de telemetría: CPU %, frecuencia, RAM %, latencia de disco en ms, cola, MB/s de lectura/escritura, fuente de energía (`acOnline`: true = cargador/AC, false = batería, null = desconocido), sensores disponibles (temperaturas y RPM del ventilador vía helper integrado, LibreHardwareMonitor WMI o su servidor web local; pueden faltar en algunas laptops), sensorsProvider activo (helper, wmi, http, acpi o none), Top 3 procesos y umbrales activos (incluye el umbral de fan_load: CPU promedio y ventana). Incluye ageSeconds y stale para saber si el dato está fresco. Solo lectura.",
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
        },
        {
            "name": TOOL_ANOMALY_DETAIL,
            "description": "Detalle completo de una anomalía por id: tipo, severidad, inicio/pico/fin (hora local), valor vs umbral, score, mensaje, proceso top, el snapshot de contexto del segundo pico (métricas y procesos top), si fue suprimida por una regla aprendida (suppression) y la regla vigente para ese tipo y proceso (learnedRule), si existe. Solo lectura.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "anomalyId": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Id de la anomalía (campo id en las alertas o get_today_anomalies)."
                    }
                },
                "required": ["anomalyId"],
                "additionalProperties": false
            },
            "annotations": read_only_annotations("Detalle de anomalía")
        },
        {
            "name": TOOL_INSPECT_PROCESS,
            "description": "Evidencia forense de solo lectura de un proceso vivo (por pid o nombre): ruta del ejecutable, línea de comando, inicio, padre y cadena de padres, SHA-256 del archivo, firma Authenticode y firmante, versión, conexiones TCP/UDP, prevalencia en el historial de BlackBox y banderas heurísticas (sin firma, ruta escribible por el usuario, nombre de sistema fuera de Windows; en minería: `miner_binary`, `stratum_url`, `pool_host`, `miner_flags`). Si no está corriendo, devuelve actividad histórica. No es un veredicto de malware.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "pid": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "PID exacto del proceso."
                    },
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 260,
                        "description": "Nombre exacto del proceso (p. ej. python.exe)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only_annotations("Inspeccionar proceso")
        },
        {
            "name": TOOL_PROCESS_ACTIVITY,
            "description": "Historial de un proceso en BlackBox en las últimas N horas (1-720, por defecto 24): veces que apareció como proceso top, primera/última vez, picos de CPU/RAM/lectura/escritura y anomalías atribuidas (total, críticas, por tipo e ids recientes). Solo lectura.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 260,
                        "description": "Nombre exacto del proceso (p. ej. python.exe)."
                    },
                    "hours": {
                        "type": "number",
                        "minimum": 1,
                        "maximum": 720,
                        "default": 24,
                        "description": "Ventana de tiempo en horas (1-720, por defecto 24)."
                    }
                },
                "required": ["name"],
                "additionalProperties": false
            },
            "annotations": read_only_annotations("Actividad de proceso")
        },
        {
            "name": TOOL_RECORD_FEEDBACK,
            "description": "Registra el aprendizaje de una alerta investigada (solo escribe la tabla local de reglas aprendidas; nunca modifica telemetría ni el sistema). Tras investigar una anomalía, ?sala para que BlackBox deje de alertar por falsos positivos recurrentes: verdict benign/expected con signatureValid=true y 2 corroboraciones de Hermes de anomalías distintas (o 3 si la firma no es válida o no se pudo verificar) activa la supresión automática; el usuario confirmándolo (userConfirmed=true) la activa de inmediato. verdict suspicious/malicious anula una regla benigna previa y nunca suprime. Las anomalías críticas y las que empeoran más de 2x el máximo benigno siempre alertan.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "anomalyId": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Id de la anomalía investigada (campo anomaly.id de la alerta o id de get_today_anomalies)."
                    },
                    "verdict": {
                        "type": "string",
                        "enum": ["benign", "expected", "suspicious", "malicious"],
                        "description": "benign/expected = normal o esperado; suspicious/malicious = raro o malicioso."
                    },
                    "reason": {
                        "type": "string",
                        "maxLength": 500,
                        "description": "Motivo breve del veredicto (evidencia observada)."
                    },
                    "confidence": {
                        "type": "number",
                        "minimum": 0,
                        "maximum": 1,
                        "description": "Confianza del veredicto (0 a 1)."
                    },
                    "signatureValid": {
                        "type": "boolean",
                        "description": "true solo si inspect_process confirmó firma Authenticode válida; false si no tiene firma válida; omitir si no se pudo verificar."
                    },
                    "exePath": {
                        "type": "string",
                        "maxLength": 512,
                        "description": "Ruta del ejecutable observada por inspect_process, si se conoce."
                    },
                    "sha256": {
                        "type": "string",
                        "maxLength": 128,
                        "description": "SHA-256 del ejecutable observado por inspect_process, si se conoce."
                    },
                    "userConfirmed": {
                        "type": "boolean",
                        "default": false,
                        "description": "true solo si el usuario confirmó explícitamente (por ejemplo respondiendo al mensaje de Telegram) que la anomalía es normal o esperada."
                    }
                },
                "required": ["anomalyId", "verdict"],
                "additionalProperties": false
            },
            "annotations": learning_write_annotations("Registrar aprendizaje de alerta")
        },
        {
            "name": TOOL_SENSORS,
            "description": "Historial de sensores extra del equipo vía LibreHardwareMonitor: potencia y temperatura de CPU, carga y potencia de GPU, batería (carga, degradación, capacidad restante, consumo y voltaje) y SSD (uso y actividad). Devuelve por sensor el último valor y min/avg/max de la ventana; con hourly=true agrega los resúmenes horarios para tendencias de varios días. Solo lectura.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "hours": {
                        "type": "number",
                        "minimum": 1,
                        "maximum": 720,
                        "default": 24,
                        "description": "Ventana en horas (1-720, por defecto 24)."
                    },
                    "keys": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Opcional: claves de sensor a incluir (p. ej. cpu_package_power_w, battery_degradation_pct)."
                    },
                    "hourly": {
                        "type": "boolean",
                        "default": false,
                        "description": "Si es true, incluye los buckets horarios (min/avg/max/count) por sensor."
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only_annotations("Historial de sensores")
        },
        {
            "name": TOOL_BATTERY_THERMAL,
            "description": "Informe de salud de batería y térmica para auditar la laptop: salud/capacidad y degradación de batería (Wh/mWh, carga %, ventana), temperaturas y potencias de CPU (mín/avg/máx en la ventana, muestras calientes), carga/potencia GPU y clock, episodios de CPU limitada (throttling: MHz mínimos con carga) y de carga sostenida (fan_load), más serie horaria de temperatura/potencia/degradación (hasta 72 puntos por serie). Solo lectura.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "hours": {
                        "type": "number",
                        "minimum": 1,
                        "maximum": 720,
                        "default": 24,
                        "description": "Ventana en horas (1-720, por defecto 24)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": read_only_annotations("Salud de batería y térmica")
        },
        {
            "name": TOOL_RECORD_ANALYSIS,
            "description": "Guarda el diagnóstico de Hermes para una anomalía puntual para que el usuario lo vea directamente dentro de la app BlackBox (en la vista Anomalías). Solo escribe en la tabla local anomaly_analyses.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "anomalyId": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "ID de la anomalía analizada."
                    },
                    "verdict": {
                        "type": "string",
                        "enum": ["benign", "expected", "suspicious", "malicious", "info", "unknown"],
                        "description": "Veredicto del análisis."
                    },
                    "summary": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 1200,
                        "description": "Resumen breve y claro (1-3 frases en español) explicando qué pasó."
                    },
                    "rootCause": {
                        "type": "string",
                        "maxLength": 600,
                        "description": "Causa probable observada en telemetría o evidencia forense."
                    },
                    "recommendation": {
                        "type": "string",
                        "maxLength": 600,
                        "description": "Acción recomendada para el usuario (o 'Nada por ahora' si es normal)."
                    },
                    "confidence": {
                        "type": "number",
                        "minimum": 0,
                        "maximum": 1,
                        "description": "Confianza estimada entre 0 y 1."
                    }
                },
                "required": ["anomalyId", "verdict", "summary"],
                "additionalProperties": false
            },
            "annotations": learning_write_annotations("Guardar análisis de anomalía")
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
        "instructions": "BlackBox expone telemetría de esta laptop Windows (colector 1 Hz en SQLite). Usa get_current_health para el estado actual, get_today_anomalies para el resumen del día (incluye episodios fan_load: carga sostenida de CPU como proxy del ventilador, con el proceso dominante), get_anomaly_detail para investigar una anomalía por id, get_top_offenders y get_process_activity para procesos reincidentes, inspect_process para evidencia forense de un proceso (ruta, firma, hash, red, prevalencia), get_latest_postmortem para diagnosticar un congelamiento o cierre inesperado, get_sensor_history para sensores extra y get_battery_thermal_report para salud de batería, térmica, throttling y drenaje en suspensión. Después de investigar una anomalía, guarda tu diagnóstico para la app con record_anomaly_analysis y registra tu veredicto de aprendizaje con record_alert_feedback."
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
    fn tool_definitions_expose_read_only_tools_feedback_writer_and_reports() {
        let tools = tool_definitions();
        let list = tools.as_array().expect("array");
        assert_eq!(list.len(), 11);
        let names: Vec<&str> = list.iter().filter_map(|t| t["name"].as_str()).collect();
        assert_eq!(names, TOOL_NAMES);
        assert!(names.contains(&"get_anomaly_detail"));
        assert!(names.contains(&"inspect_process"));
        assert!(names.contains(&"get_process_activity"));
        for tool in &list[..7] {
            assert_eq!(tool["annotations"]["readOnlyHint"], true);
            assert_eq!(tool["annotations"]["destructiveHint"], false);
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
        let feedback = &list[7];
        assert_eq!(feedback["name"], "record_alert_feedback");
        assert_eq!(feedback["annotations"]["readOnlyHint"], false);
        assert_eq!(feedback["annotations"]["destructiveHint"], false);
        assert_eq!(feedback["annotations"]["openWorldHint"], false);
        assert_eq!(feedback["inputSchema"]["required"], json!(["anomalyId", "verdict"]));
        assert_eq!(
            feedback["inputSchema"]["properties"]["verdict"]["enum"],
            json!(["benign", "expected", "suspicious", "malicious"])
        );
        let sensors = &list[8];
        assert_eq!(sensors["name"], "get_sensor_history");
        assert_eq!(sensors["annotations"]["readOnlyHint"], true);
        assert_eq!(sensors["inputSchema"]["properties"]["hours"]["default"], 24);
        assert_eq!(sensors["inputSchema"]["properties"]["hours"]["maximum"], 720);
        assert_eq!(sensors["inputSchema"]["properties"]["hourly"]["default"], false);
        let report = &list[9];
        assert_eq!(report["name"], "get_battery_thermal_report");
        assert_eq!(report["annotations"]["readOnlyHint"], true);
        assert_eq!(report["inputSchema"]["properties"]["hours"]["default"], 24);
        assert_eq!(report["inputSchema"]["properties"]["hours"]["maximum"], 720);
        // limits documented in the schemas
        assert_eq!(list[0]["inputSchema"]["properties"]["limit"]["maximum"], 100);
        assert_eq!(list[3]["inputSchema"]["properties"]["hours"]["default"], 24);
        assert_eq!(list[4]["inputSchema"]["required"], json!(["anomalyId"]));
        assert_eq!(list[5]["inputSchema"]["properties"]["pid"]["minimum"], 1);
        assert_eq!(list[6]["inputSchema"]["required"], json!(["name"]));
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
