//! Optional fire-and-forget BlackBox Hub upload worker.

use std::io::Write;
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use crate::collector::StorageHotspot;
use crate::domain::{Sample, HUB_QUEUE_CAPACITY};
use crate::net::NetSnapshot;
use crate::RateLimitedLog;

pub struct HubJob {
    pub sample: Sample,
    pub anomaly: Option<Value>,
    pub cpu_temp_c: Option<f64>,
    pub top_process: Option<String>,
    pub disk_used_pct: Option<f64>,
    pub storage_hotspots: Vec<StorageHotspot>,
    pub network: NetSnapshot,
}

static HUB_FULL_LOG: RateLimitedLog = RateLimitedLog::new(Duration::from_secs(60));

/// Builds a curl `-K -` config line that carries the hub token on stdin so the
/// secret never appears in `/proc/<pid>/cmdline`. Newlines are rejected to
/// prevent curl config-directive injection.
pub fn curl_header_config(token: &str) -> Option<String> {
    if token.contains('\r') || token.contains('\n') {
        return None;
    }
    let escaped = token.replace('\\', "\\\\").replace('"', "\\\"");
    Some(format!("header = \"X-BlackBox-Token: {escaped}\"\n"))
}

pub fn build_hub_payload(hostname: &str, job: &HubJob) -> Value {
    build_hub_payload_with_group(hostname, None, job)
}

pub fn build_hub_payload_with_group(hostname: &str, group: Option<&str>, job: &HubJob) -> Value {
    build_hub_payload_full(hostname, group, None, job)
}

pub fn build_hub_payload_full(
    hostname: &str,
    group: Option<&str>,
    machine_type: Option<&str>,
    job: &HubJob,
) -> Value {
    let mut payload = json!({
        "machineId": hostname,
        "hostname": hostname,
        "os": std::env::consts::OS,
        "cpuPct": job.sample.cpu_pct,
        "ramPct": job.sample.ram_pct,
        "ramUsedMb": job.sample.ram_used_mb,
        "ramTotalMb": job.sample.ram_total_mb,
        "load1": job.sample.load1,
        "diskReadMbS": job.sample.disk_read_mb_s,
        "diskWriteMbS": job.sample.disk_write_mb_s,
        "diskUsedPct": job.disk_used_pct,
        "storageHotspots": job.storage_hotspots,
        "cpuTempC": job.cpu_temp_c,
        "topProcess": job.top_process,
        "netRxMbps": job.network.rx_mbps,
        "netTxMbps": job.network.tx_mbps,
        "netLatencyMs": job.network.latency_ms,
        "netJitterMs": job.network.jitter_ms,
        "netLossPct": job.network.loss_pct,
    });
    if let Some(obj) = payload.as_object_mut() {
        if let Some(g) = group.map(str::trim).filter(|g| !g.is_empty()) {
            obj.insert("group".into(), json!(g));
        }
        if let Some(mt) = machine_type.map(str::trim).filter(|m| !m.is_empty()) {
            obj.insert("machineType".into(), json!(mt));
        }
        if let Some(anom) = job.anomaly.as_ref() {
            obj.insert("anomaly".into(), anom.clone());
        }
    }
    payload
}

pub fn push_to_hub(
    url: &str,
    token: &str,
    hostname: &str,
    group: Option<&str>,
    machine_type: Option<&str>,
    job: &HubJob,
) {
    let payload = build_hub_payload_full(hostname, group, machine_type, job);
    let Some(header_config) = curl_header_config(token) else {
        return;
    };
    let body = payload.to_string();
    let Ok(mut child) = std::process::Command::new("curl")
        .args([
            "-fsS",
            "--max-time",
            "5",
            "-X",
            "POST",
            url,
            "-H",
            "Content-Type: application/json",
            "-K",
            "-",
            "-d",
            &body,
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return;
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(header_config.as_bytes());
    }
    let _ = child.wait();
}

pub fn enqueue_hub_job(tx: &SyncSender<HubJob>, job: HubJob) {
    match tx.try_send(job) {
        Ok(()) => {}
        Err(TrySendError::Full(_)) => {
            HUB_FULL_LOG.warn("blackboxd: hub push queue full; dropping alert");
        }
        Err(TrySendError::Disconnected(_)) => {
            HUB_FULL_LOG.warn("blackboxd: hub push worker disconnected");
        }
    }
}

pub fn start_hub_worker(
    url: String,
    token: String,
    hostname: String,
    group: Option<String>,
    machine_type: String,
) -> SyncSender<HubJob> {
    let (tx, rx) = sync_channel::<HubJob>(HUB_QUEUE_CAPACITY);
    thread::spawn(move || {
        for job in rx {
            push_to_hub(
                &url,
                &token,
                &hostname,
                group.as_deref(),
                Some(machine_type.as_str()),
                &job,
            );
        }
    });
    tx
}

pub struct WebhookPayload {
    pub body: String,
    pub content_type: &'static str,
    pub extra_headers: Vec<(&'static str, String)>,
}

pub fn format_webhook_request(
    url: &str,
    hostname: &str,
    kind: &str,
    severity: &str,
    message: &str,
) -> WebhookPayload {
    let summary = format!("[BlackBox · {hostname}] ({severity}) {kind}: {message}");
    if url.contains("discord.com/api/webhooks") || url.contains("discordapp.com/api/webhooks") {
        return WebhookPayload {
            body: json!({ "content": summary }).to_string(),
            content_type: "application/json",
            extra_headers: Vec::new(),
        };
    }
    if url.contains("api.telegram.org/") {
        return WebhookPayload {
            body: json!({ "text": summary }).to_string(),
            content_type: "application/json",
            extra_headers: Vec::new(),
        };
    }
    if url.contains("ntfy.sh/") || url.contains("/ntfy") {
        let priority = if severity == "critical" { "high" } else { "default" };
        return WebhookPayload {
            body: format!("({severity}) {kind}: {message}"),
            content_type: "text/plain; charset=utf-8",
            extra_headers: vec![
                ("Title", format!("BlackBox · {hostname}")),
                ("Priority", priority.to_string()),
            ],
        };
    }
    WebhookPayload {
        body: json!({
            "hostname": hostname,
            "kind": kind,
            "severity": severity,
            "message": message,
        })
        .to_string(),
        content_type: "application/json",
        extra_headers: Vec::new(),
    }
}

pub fn fire_webhook_nonblocking(
    url: String,
    hostname: String,
    kind: String,
    severity: String,
    message: String,
) {
    thread::spawn(move || {
        let req = format_webhook_request(&url, &hostname, &kind, &severity, &message);
        let mut cmd = std::process::Command::new("curl");
        cmd.args([
            "-fsS",
            "--max-time",
            "5",
            "-X",
            "POST",
            &url,
            "-H",
            &format!("Content-Type: {}", req.content_type),
        ]);
        for (k, v) in req.extra_headers {
            cmd.args(["-H", &format!("{k}: {v}")]);
        }
        cmd.args(["-d", &req.body])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        if let Ok(mut child) = cmd.spawn() {
            let _ = child.wait();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_discord_telegram_ntfy_and_generic_webhooks() {
        let discord = format_webhook_request(
            "https://discord.com/api/webhooks/123/abc",
            "vps-01",
            "oom_kill",
            "critical",
            "OOM killer invoked",
        );
        assert_eq!(discord.content_type, "application/json");
        assert!(discord.body.contains("\"content\""));
        assert!(discord.body.contains("vps-01"));

        let tg = format_webhook_request(
            "https://api.telegram.org/bot123/sendMessage?chat_id=1",
            "vps-01",
            "ssh_bruteforce",
            "high",
            "6 failed logins",
        );
        assert!(tg.body.contains("\"text\""));

        let ntfy = format_webhook_request(
            "https://ntfy.sh/my-blackbox-alerts",
            "vps-01",
            "oom_kill",
            "critical",
            "OOM killer invoked",
        );
        assert_eq!(ntfy.content_type, "text/plain; charset=utf-8");
        assert!(ntfy.extra_headers.iter().any(|(k, v)| *k == "Priority" && v == "high"));

        let generic = format_webhook_request(
            "https://example.com/hook",
            "vps-01",
            "cpu",
            "high",
            "CPU 95%",
        );
        assert!(generic.body.contains("\"hostname\":\"vps-01\""));
    }

    #[test]
    fn hub_payload_serializes_network_metrics_matching_fleet_hub_schema() {
        let job_with = |network: NetSnapshot, anomaly: Option<Value>| HubJob {
            sample: Sample::default(),
            anomaly,
            cpu_temp_c: None,
            top_process: None,
            disk_used_pct: None,
            storage_hotspots: Vec::new(),
            network,
        };
        let network = NetSnapshot {
            rx_mbps: Some(12.5),
            tx_mbps: Some(3.25),
            latency_ms: Some(41.0),
            jitter_ms: Some(2.5),
            loss_pct: Some(5.0),
        };
        let payload = build_hub_payload("vps-1", &job_with(network, None));
        assert_eq!(payload["netRxMbps"], 12.5);
        assert_eq!(payload["netTxMbps"], 3.25);
        assert_eq!(payload["netLatencyMs"], 41.0);
        assert_eq!(payload["netJitterMs"], 2.5);
        assert_eq!(payload["netLossPct"], 5.0);

        let parsed: crate::fleet_hub::IngestPayload =
            serde_json::from_value(payload.clone()).expect("fleet hub accepts hub payload shape");
        assert_eq!(parsed.net_rx_mbps, Some(12.5));
        assert_eq!(parsed.net_tx_mbps, Some(3.25));
        assert_eq!(parsed.net_latency_ms, Some(41.0));
        assert_eq!(parsed.net_jitter_ms, Some(2.5));
        assert_eq!(parsed.net_loss_pct, Some(5.0));
        assert_eq!(parsed.speed_down_mbps, None);

        let alert_payload = build_hub_payload(
            "vps-1",
            &job_with(network, Some(serde_json::json!({ "kind": "cpu_spike" }))),
        );
        assert_eq!(alert_payload["netRxMbps"], 12.5);
        assert_eq!(alert_payload["anomaly"]["kind"], "cpu_spike");

        let empty = build_hub_payload("vps-1", &job_with(NetSnapshot::default(), None));
        for key in [
            "netRxMbps",
            "netTxMbps",
            "netLatencyMs",
            "netJitterMs",
            "netLossPct",
        ] {
            assert!(empty.get(key).is_some(), "missing key {key}");
            assert!(empty[key].is_null(), "expected null for {key}");
        }
    }
}
