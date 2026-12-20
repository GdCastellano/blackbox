//! Optional fire-and-forget BlackBox Hub upload worker.

use std::io::Write;
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use crate::domain::{Sample, HUB_QUEUE_CAPACITY};
use crate::RateLimitedLog;

pub struct HubJob {
    pub sample: Sample,
    pub anomaly: Option<Value>,
    pub cpu_temp_c: Option<f64>,
    pub top_process: Option<String>,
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
        "cpuTempC": job.cpu_temp_c,
        "topProcess": job.top_process,
    });
    if let (Some(obj), Some(anom)) = (payload.as_object_mut(), job.anomaly.as_ref()) {
        obj.insert("anomaly".into(), anom.clone());
    }
    payload
}

pub fn push_to_hub(url: &str, token: &str, hostname: &str, job: &HubJob) {
    let payload = build_hub_payload(hostname, job);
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

pub fn start_hub_worker(url: String, token: String, hostname: String) -> SyncSender<HubJob> {
    let (tx, rx) = sync_channel::<HubJob>(HUB_QUEUE_CAPACITY);
    thread::spawn(move || {
        for job in rx {
            push_to_hub(&url, &token, &hostname, &job);
        }
    });
    tx
}
