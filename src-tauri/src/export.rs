//! Incident report export (JSON and Markdown) used by the Settings view.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{Local, TimeZone};
use serde_json::{json, Value as JsonValue};

use crate::error::{AppError, AppResult};
use crate::models::{IncidentDetail, IncidentProcess, Sample};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Markdown,
}

impl ExportFormat {
    pub fn parse(raw: &str) -> AppResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "md" | "markdown" => Ok(Self::Markdown),
            other => Err(AppError::InvalidInput(format!(
                "formato de exportación no soportado: {other} (usar json o markdown)"
            ))),
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Markdown => "md",
        }
    }
}

pub fn format_local(ms: i64) -> String {
    Local
        .timestamp_millis_opt(ms)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|| format!("{ms} ms"))
}

fn fmt_opt(value: Option<f64>, decimals: usize) -> String {
    match value {
        Some(v) => format!("{v:.decimals$}"),
        None => "—".to_string(),
    }
}

fn value_f64(value: &JsonValue) -> Option<f64> {
    value.as_f64()
}

/// Escapes a value for a Markdown table cell.
fn md_cell(value: &str) -> String {
    value
        .replace('|', "\\|")
        .replace(['\n', '\r'], " ")
        .trim()
        .to_string()
}

pub fn build_incident_json(detail: &IncidentDetail, exported_at: i64) -> AppResult<String> {
    let payload = json!({
        "exportedAt": exported_at,
        "exportedAtLocal": format_local(exported_at),
        "incident": &detail.incident,
        "samples": &detail.samples,
        "topProcesses": &detail.top_processes,
        "events": &detail.events,
    });
    Ok(serde_json::to_string_pretty(&payload)?)
}

pub fn build_incident_markdown(detail: &IncidentDetail, exported_at: i64) -> String {
    let incident = &detail.incident;
    let summary = &incident.summary;
    let peaks = &summary["peaks"];
    let top_at_heartbeat = summary["topProcessesAtHeartbeat"]
        .as_array()
        .cloned()
        .unwrap_or_default();

    let mut out = String::new();
    out.push_str(&format!(
        "# BlackBox — Reporte post-mortem del incidente #{}\n\n",
        incident.id
    ));
    out.push_str(&format!("**{}**\n\n", incident.headline));
    out.push_str(&format!("- Tipo: `{}`\n", incident.kind));
    out.push_str(&format!(
        "- Detectado: {} (hora local)\n",
        format_local(incident.detected_at)
    ));
    out.push_str(&format!(
        "- Último latido: {} (hora local)\n",
        format_local(incident.last_heartbeat_at)
    ));
    out.push_str(&format!(
        "- Ventana congelada: {} → {}\n",
        format_local(incident.window_start_at),
        format_local(incident.last_heartbeat_at)
    ));
    out.push_str(&format!("- Muestras congeladas: {}\n\n", detail.samples.len()));

    out.push_str("## Picos de la ventana\n\n");
    out.push_str("| Métrica | Valor |\n| --- | ---: |\n");
    out.push_str(&format!("| CPU | {} % |\n", fmt_opt(value_f64(&peaks["cpuPct"]), 1)));
    out.push_str(&format!("| RAM | {} % |\n", fmt_opt(value_f64(&peaks["ramPct"]), 1)));
    out.push_str(&format!(
        "| Latencia de disco | {} ms |\n",
        fmt_opt(value_f64(&peaks["diskLatencyMs"]), 1)
    ));
    out.push_str(&format!(
        "| Cola de disco | {} |\n",
        fmt_opt(value_f64(&peaks["diskQueueLength"]), 2)
    ));
    out.push_str(&format!(
        "| Temperatura | {} °C |\n",
        fmt_opt(value_f64(&peaks["temperatureC"]), 1)
    ));

    out.push_str("\n## Top procesos en el último latido\n\n");
    if top_at_heartbeat.is_empty() {
        out.push_str("_Sin procesos registrados en el último latido._\n");
    } else {
        out.push_str(
            "| PID | Proceso | CPU % | RAM MB | Lectura MB/s | Escritura MB/s |\n| ---: | --- | ---: | ---: | ---: | ---: |\n",
        );
        for p in &top_at_heartbeat {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                p["pid"].as_u64().unwrap_or(0),
                md_cell(p["name"].as_str().unwrap_or("?")),
                fmt_opt(value_f64(&p["cpuPct"]), 1),
                fmt_opt(value_f64(&p["ramMb"]), 1),
                fmt_opt(value_f64(&p["diskReadMbS"]), 2),
                fmt_opt(value_f64(&p["diskWriteMbS"]), 2),
            ));
        }
    }

    // Timeline: last 60 seconds before the last heartbeat, with the top CPU
    // process of every second.
    let timeline_from = incident.last_heartbeat_at - 60_000;
    let timeline: Vec<&Sample> = detail
        .samples
        .iter()
        .filter(|sample| sample.ts >= timeline_from)
        .collect();
    let mut processes_by_ts: HashMap<i64, Vec<&IncidentProcess>> = HashMap::new();
    for process in &detail.top_processes {
        processes_by_ts.entry(process.ts).or_default().push(process);
    }

    out.push_str("\n## Línea de tiempo (últimos 60 s antes del último latido)\n\n");
    if timeline.is_empty() {
        out.push_str("_Sin muestras en la ventana._\n");
    } else {
        out.push_str(
            "| Hora | CPU % | RAM % | Disco ms | Cola | Lect MB/s | Escr MB/s | Proceso top (CPU) |\n| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |\n",
        );
        for sample in &timeline {
            let top_cpu = processes_by_ts
                .get(&sample.ts)
                .and_then(|list| {
                    list.iter()
                        .filter(|p| p.rank_cpu.is_some())
                        .min_by_key(|p| p.rank_cpu)
                })
                .map(|p| format!("{} ({} %)", md_cell(&p.name), fmt_opt(Some(p.cpu_pct), 1)))
                .unwrap_or_else(|| "—".to_string());
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} |\n",
                format_local(sample.ts),
                fmt_opt(Some(sample.cpu_pct), 1),
                fmt_opt(Some(sample.ram_pct), 1),
                fmt_opt(sample.disk_latency_ms, 0),
                fmt_opt(sample.disk_queue_length, 2),
                fmt_opt(sample.disk_read_mb_s, 2),
                fmt_opt(sample.disk_write_mb_s, 2),
                top_cpu,
            ));
        }
    }

    out.push_str("\n## Eventos críticos del Visor de Eventos\n\n");
    if detail.events.is_empty() {
        out.push_str("_Sin eventos críticos correlacionados._\n");
    } else {
        out.push_str(
            "| Hora | Ámbito | Proveedor | ID | Nivel | Mensaje |\n| --- | --- | --- | ---: | ---: | --- |\n",
        );
        for event in &detail.events {
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} |\n",
                format_local(event.ts),
                event.scope,
                md_cell(&event.provider),
                event.event_id,
                event.level,
                md_cell(&event.message),
            ));
        }
    }

    out.push_str(&format!(
        "\n---\n\n_Generado por BlackBox el {} (hora local)._\n",
        format_local(exported_at)
    ));
    out
}

pub fn write_incident_export(
    detail: &IncidentDetail,
    dir: &Path,
    format: ExportFormat,
    exported_at: i64,
) -> AppResult<PathBuf> {
    fs::create_dir_all(dir)?;
    let stamp = Local
        .timestamp_millis_opt(exported_at)
        .single()
        .map(|dt| dt.format("%Y%m%d-%H%M%S").to_string())
        .unwrap_or_else(|| exported_at.to_string());
    let file_name = format!(
        "blackbox-incident-{}-{}.{}",
        detail.incident.id,
        stamp,
        format.extension()
    );
    let path = dir.join(file_name);
    let content = match format {
        ExportFormat::Json => build_incident_json(detail, exported_at)?,
        ExportFormat::Markdown => build_incident_markdown(detail, exported_at),
    };
    fs::write(&path, content)?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Incident, IncidentEvent, IncidentProcess, Sample};
    use serde_json::json;

    fn fixture() -> IncidentDetail {
        let last_hb = 1_797_612_000_000i64; // 2026-12-18T16:40:00Z
        let incident = Incident {
            id: 3,
            session_id: 9,
            detected_at: last_hb + 120_000,
            last_heartbeat_at: last_hb,
            window_start_at: last_hb - 300_000,
            kind: "sudden_shutdown".into(),
            headline: "Congelamiento o apagado súbito detectado".into(),
            summary: json!({
                "sampleCount": 2,
                "peaks": {"cpuPct": 22.5, "ramPct": 61.9, "diskLatencyMs": 773.0, "diskQueueLength": 14.0, "temperatureC": null},
                "topProcessesAtHeartbeat": [
                    {"pid": 4242, "name": "SearchIndexer.exe", "cpuPct": 18.0, "ramMb": 210.5, "diskReadMbS": 1.2, "diskWriteMbS": 0.8}
                ]
            }),
            created_at: last_hb + 120_000,
        };
        let samples = vec![
            Sample {
                id: 1,
                ts: last_hb - 1_000,
                cpu_pct: 8.0,
                ram_used_gb: 9.8,
                ram_pct: 61.9,
                disk_latency_ms: Some(1.4),
                disk_queue_length: Some(0.1),
                disk_read_mb_s: Some(42.0),
                disk_write_mb_s: Some(30.0),
                ..Default::default()
            },
            Sample {
                id: 2,
                ts: last_hb,
                cpu_pct: 22.5,
                ram_used_gb: 9.8,
                ram_pct: 61.9,
                disk_latency_ms: Some(773.0),
                disk_queue_length: Some(14.0),
                disk_read_mb_s: Some(1.2),
                disk_write_mb_s: Some(0.8),
                ..Default::default()
            },
        ];
        let top_processes = vec![IncidentProcess {
            ts: last_hb,
            pid: 4242,
            name: "SearchIndexer.exe".into(),
            cpu_pct: 18.0,
            ram_mb: 210.5,
            disk_read_mb_s: 1.2,
            disk_write_mb_s: 0.8,
            rank_cpu: Some(1),
            rank_io: Some(1),
        }];
        let events = vec![IncidentEvent {
            id: 1,
            incident_id: 3,
            ts: last_hb + 12_123,
            log_name: "System".into(),
            provider: "Microsoft-Windows-Kernel-Power".into(),
            event_id: 41,
            level: 1,
            record_id: Some(9001),
            scope: "boot".into(),
            message: "The system has rebooted without cleanly shutting down first | BugcheckCode=0".into(),
        }];
        IncidentDetail {
            incident,
            samples,
            top_processes,
            events,
        }
    }

    #[test]
    fn json_export_contains_all_sections_and_is_valid_json() {
        let detail = fixture();
        let text = build_incident_json(&detail, 1_797_612_200_000).unwrap();
        let parsed: JsonValue = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["incident"]["id"], 3);
        assert_eq!(parsed["incident"]["kind"], "sudden_shutdown");
        assert_eq!(parsed["samples"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["topProcesses"][0]["name"], "SearchIndexer.exe");
        assert_eq!(parsed["events"][0]["eventId"], 41);
        assert_eq!(parsed["exportedAt"], 1_797_612_200_000i64);
    }

    #[test]
    fn markdown_export_includes_summary_timeline_and_events() {
        let detail = fixture();
        let md = build_incident_markdown(&detail, 1_797_612_200_000);
        assert!(md.starts_with("# BlackBox — Reporte post-mortem del incidente #3"));
        assert!(md.contains("**Congelamiento o apagado súbito detectado**"));
        assert!(md.contains("| CPU | 22.5 % |"));
        assert!(md.contains("| Latencia de disco | 773.0 ms |"));
        assert!(md.contains("| Temperatura | — °C |"));
        assert!(md.contains("SearchIndexer.exe"));
        assert!(
            md.contains("SearchIndexer.exe (18.0 %)"),
            "timeline should show the top CPU process of the heartbeat second"
        );
        assert!(md.contains("Microsoft-Windows-Kernel-Power"));
        assert!(md.contains("| 41 |"));
        assert!(md.contains("BugcheckCode=0"));
        assert!(md.contains("\\|"), "pipes inside event messages must be escaped");
        assert!(md.contains("Generado por BlackBox"));
    }

    #[test]
    fn markdown_handles_incidents_without_events_or_processes() {
        let mut detail = fixture();
        detail.events.clear();
        detail.top_processes.clear();
        detail.incident.summary = json!({});
        let md = build_incident_markdown(&detail, 1_797_612_200_000);
        assert!(md.contains("_Sin eventos críticos correlacionados._"));
        assert!(md.contains("_Sin procesos registrados en el último latido._"));
    }

    #[test]
    fn format_parsing_accepts_json_md_and_markdown() {
        assert_eq!(ExportFormat::parse("JSON").unwrap(), ExportFormat::Json);
        assert_eq!(ExportFormat::parse(" md ").unwrap(), ExportFormat::Markdown);
        assert_eq!(ExportFormat::parse("markdown").unwrap(), ExportFormat::Markdown);
        assert!(ExportFormat::parse("pdf").is_err());
    }

    #[test]
    fn write_export_creates_file_with_expected_extension() {
        let detail = fixture();
        let dir = std::env::temp_dir().join(format!(
            "blackbox-export-test-{}-{}",
            std::process::id(),
            crate::models::now_ms()
        ));
        let json_path = write_incident_export(&detail, &dir, ExportFormat::Json, 1_797_612_200_000).unwrap();
        assert_eq!(json_path.extension().unwrap(), "json");
        let content = std::fs::read_to_string(&json_path).unwrap();
        assert!(content.contains("\"SearchIndexer.exe\""));
        let md_path = write_incident_export(&detail, &dir, ExportFormat::Markdown, 1_797_612_200_000).unwrap();
        assert_eq!(md_path.extension().unwrap(), "md");
        assert!(std::fs::read_to_string(&md_path).unwrap().contains("Kernel-Power"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
