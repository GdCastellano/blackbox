//! Read-only forensic MCP tools (Phase 5).
//!
//! `get_anomaly_detail`, `inspect_process` and `get_process_activity` expose
//! the evidence Hermes needs to judge a spike: the anomaly snapshot, the live
//! process with its executable path, SHA-256, Authenticode signature, parent
//! chain, TCP/UDP endpoints and telemetry prevalence, plus historical activity
//! when the process is already gone. Everything here only reads SQLite (via a
//! read-only connection) and inspects the OS without modifying anything.

use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use chrono::{Local, TimeZone};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, RefreshKind, System, UpdateKind};

use crate::error::{AppError, AppResult};
use crate::models::now_ms;
use crate::storage::Db;

const MAX_MATCHES: usize = 3;
const MAX_CMD_CHARS: usize = 512;

fn round(value: f64, digits: i32) -> f64 {
    let factor = 10_f64.powi(digits);
    (value * factor).round() / factor
}

fn local_datetime(ms: i64) -> String {
    Local
        .timestamp_millis_opt(ms)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_default()
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    let mut out: String = value.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn sha256_file_hex(path: &Path) -> Result<(u64, String), String> {
    let mut file = std::fs::File::open(path)
        .map_err(|err| format!("no se pudo abrir el ejecutable: {err}"))?;
    let size = file.metadata().map(|meta| meta.len()).unwrap_or(0);
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|err| format!("no se pudo leer el ejecutable: {err}"))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let digest = hasher.finalize();
    Ok((size, to_hex(digest.as_slice())))
}

fn file_name_of(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// get_anomaly_detail
// ---------------------------------------------------------------------------

pub fn anomaly_detail(db_path: &Path, args: &Map<String, Value>) -> AppResult<Value> {
    let anomaly_id = args
        .get("anomalyId")
        .or_else(|| args.get("id"))
        .and_then(Value::as_u64)
        .filter(|id| *id > 0)
        .ok_or_else(|| AppError::InvalidInput("anomalyId requerido (entero positivo)".into()))?
        as i64;

    let conn = Db::open_read_only(db_path)?;
    let row = conn
        .query_row(
            "SELECT id, session_id, kind, severity, started_at, peak_at, ended_at, value, threshold,
                    unit, score, message, top_process_name, top_process_pid, context_json
             FROM anomalies WHERE id = ?1",
            params![anomaly_id],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, f64>(7)?,
                    row.get::<_, f64>(8)?,
                    row.get::<_, String>(9)?,
                    row.get::<_, f64>(10)?,
                    row.get::<_, String>(11)?,
                    row.get::<_, Option<String>>(12)?,
                    row.get::<_, Option<u32>>(13)?,
                    row.get::<_, String>(14)?,
                ))
            },
        )
        .optional()?;

    let Some((
        id,
        session_id,
        kind,
        severity,
        started_at,
        peak_at,
        ended_at,
        value,
        threshold,
        unit,
        score,
        message,
        top_process_name,
        top_process_pid,
        context_json,
    )) = row
    else {
        return Ok(json!({ "found": false, "anomalyId": anomaly_id }));
    };

    let context: Value = serde_json::from_str(&context_json).unwrap_or(Value::Null);
    let suppression = crate::learning::suppression_for_anomaly(&conn, id)?;
    let learned_rule = crate::learning::rule_for_anomaly(
        &conn,
        id,
        &kind,
        top_process_name.as_deref(),
    )?
    .map(|rule| {
        json!({
            "ruleId": rule.id,
            "verdict": rule.verdict,
            "source": rule.source,
            "corroborations": rule.corroborations,
            "autoSuppress": rule.auto_suppress,
            "enabled": rule.enabled,
            "hits": rule.hits,
            "expiresAt": rule.expires_at,
            "maxBenignValue": rule.max_benign_value,
            "maxBenignScore": rule.max_benign_score,
            "note": rule.note,
        })
    });
    let mut out = Map::new();
    out.insert("found".into(), json!(true));
    out.insert("id".into(), json!(id));
    out.insert("sessionId".into(), json!(session_id));
    out.insert("kind".into(), json!(kind));
    out.insert("severity".into(), json!(severity));
    out.insert("startedAt".into(), json!(started_at));
    out.insert("startedLocal".into(), json!(local_datetime(started_at)));
    out.insert("peakAt".into(), json!(peak_at));
    out.insert("peakLocal".into(), json!(local_datetime(peak_at)));
    out.insert(
        "endedAt".into(),
        ended_at.map(Value::from).unwrap_or(Value::Null),
    );
    out.insert(
        "endedLocal".into(),
        ended_at
            .map(|end| json!(local_datetime(end)))
            .unwrap_or(Value::Null),
    );
    out.insert("ongoing".into(), json!(ended_at.is_none()));
    out.insert("value".into(), json!(round(value, 2)));
    out.insert("threshold".into(), json!(round(threshold, 2)));
    out.insert("unit".into(), json!(unit));
    out.insert("score".into(), json!(round(score, 3)));
    out.insert("message".into(), json!(message));
    out.insert(
        "topProcess".into(),
        match top_process_name {
            Some(name) => json!({ "pid": top_process_pid, "name": name }),
            None => Value::Null,
        },
    );
    out.insert("context".into(), context);
    if let Some(suppression) = suppression {
        out.insert("suppression".into(), suppression);
    }
    if let Some(rule) = learned_rule {
        out.insert("learnedRule".into(), rule);
    }
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------------------
// get_process_activity
// ---------------------------------------------------------------------------

fn parse_activity_args(args: &Map<String, Value>) -> AppResult<(String, u64)> {
    let name = args
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| AppError::InvalidInput("name requerido (nombre del proceso)".into()))?;
    if name.len() > 260 {
        return Err(AppError::InvalidInput(
            "name demasiado largo (máximo 260 caracteres)".into(),
        ));
    }
    let hours = args
        .get("hours")
        .and_then(Value::as_f64)
        .filter(|hours| hours.is_finite())
        .map(|hours| hours.round().clamp(1.0, 720.0) as u64)
        .unwrap_or(24);
    Ok((name.to_string(), hours))
}

fn activity_for_connection(conn: &Connection, name: &str, hours: u64, now: i64) -> AppResult<Value> {
    let since = now - (hours as i64) * 3_600_000;

    let (
        samples_as_top,
        first_seen,
        last_seen,
        peak_cpu,
        peak_ram,
        peak_read,
        peak_write,
    ): (
        i64,
        Option<i64>,
        Option<i64>,
        Option<f64>,
        Option<f64>,
        Option<f64>,
        Option<f64>,
    ) = conn.query_row(
        "SELECT COUNT(DISTINCT tp.sample_id), MIN(s.ts), MAX(s.ts), MAX(tp.cpu_pct),
                MAX(tp.ram_mb), MAX(tp.disk_read_mb_s), MAX(tp.disk_write_mb_s)
         FROM top_processes tp JOIN samples s ON s.id = tp.sample_id
         WHERE tp.name = ?1 COLLATE NOCASE AND s.ts >= ?2",
        params![name, since],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
            ))
        },
    )?;

    let (anomaly_total, anomaly_critical, anomaly_first, anomaly_last): (
        i64,
        i64,
        Option<i64>,
        Option<i64>,
    ) = conn.query_row(
        "SELECT COUNT(*), COALESCE(SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END), 0),
                MIN(started_at), MAX(started_at)
         FROM anomalies
         WHERE top_process_name = ?1 COLLATE NOCASE AND started_at >= ?2",
        params![name, since],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;

    let mut by_kind = Map::new();
    {
        let mut stmt = conn.prepare(
            "SELECT kind, COUNT(*) FROM anomalies
             WHERE top_process_name = ?1 COLLATE NOCASE AND started_at >= ?2
             GROUP BY kind ORDER BY COUNT(*) DESC, kind ASC",
        )?;
        let rows = stmt.query_map(params![name, since], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (kind, count) = row?;
            by_kind.insert(kind, json!(count));
        }
    }

    let mut recent_ids: Vec<i64> = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT id FROM anomalies
             WHERE top_process_name = ?1 COLLATE NOCASE AND started_at >= ?2
             ORDER BY started_at DESC, id DESC LIMIT 5",
        )?;
        let rows = stmt.query_map(params![name, since], |row| row.get::<_, i64>(0))?;
        for row in rows {
            recent_ids.push(row?);
        }
    }

    let mut peaks = Map::new();
    for (key, value) in [
        ("cpuPct", peak_cpu),
        ("ramMb", peak_ram),
        ("diskReadMbS", peak_read),
        ("diskWriteMbS", peak_write),
    ] {
        if let Some(value) = value.filter(|value| value.is_finite()) {
            peaks.insert(key.to_string(), json!(round(value, 2)));
        }
    }

    Ok(json!({
        "found": samples_as_top > 0 || anomaly_total > 0,
        "name": name,
        "hours": hours,
        "sinceLocal": local_datetime(since),
        "untilLocal": local_datetime(now),
        "samplesAsTop": samples_as_top,
        "firstSeenAt": first_seen,
        "firstSeenLocal": first_seen.map(local_datetime),
        "lastSeenAt": last_seen,
        "lastSeenLocal": last_seen.map(local_datetime),
        "peaks": Value::Object(peaks),
        "anomalies": {
            "total": anomaly_total,
            "critical": anomaly_critical,
            "firstAt": anomaly_first,
            "lastAt": anomaly_last,
            "byKind": Value::Object(by_kind),
            "recentIds": recent_ids,
        }
    }))
}

pub fn process_activity(db_path: &Path, args: &Map<String, Value>) -> AppResult<Value> {
    let (name, hours) = parse_activity_args(args)?;
    let conn = Db::open_read_only(db_path)?;
    activity_for_connection(&conn, &name, hours, now_ms())
}

fn prevalence_for(conn: &Connection, name: &str, now: i64) -> AppResult<Value> {
    let day_ago = now - 24 * 3_600_000;
    let week_ago = now - 7 * 24 * 3_600_000;
    let samples_24h: i64 = conn.query_row(
        "SELECT COUNT(DISTINCT tp.sample_id) FROM top_processes tp
         JOIN samples s ON s.id = tp.sample_id
         WHERE tp.name = ?1 COLLATE NOCASE AND s.ts >= ?2",
        params![name, day_ago],
        |row| row.get(0),
    )?;
    let anomalies_24h: i64 = conn.query_row(
        "SELECT COUNT(*) FROM anomalies WHERE top_process_name = ?1 COLLATE NOCASE AND started_at >= ?2",
        params![name, day_ago],
        |row| row.get(0),
    )?;
    let anomalies_7d: i64 = conn.query_row(
        "SELECT COUNT(*) FROM anomalies WHERE top_process_name = ?1 COLLATE NOCASE AND started_at >= ?2",
        params![name, week_ago],
        |row| row.get(0),
    )?;
    Ok(json!({
        "samplesAsTop24h": samples_24h,
        "anomalies24h": anomalies_24h,
        "anomalies7d": anomalies_7d,
    }))
}

// ---------------------------------------------------------------------------
// inspect_process
// ---------------------------------------------------------------------------

struct LiveProcess {
    pid: u32,
    name: String,
    exe: Option<PathBuf>,
    cmd: String,
    start_ms: Option<i64>,
    run_time_secs: u64,
    parent: Option<(u32, Option<String>)>,
    parent_chain: Vec<Value>,
    status: String,
    memory_mb: f64,
    cpu_pct: f64,
}

fn refresh_live() -> AppResult<System> {
    let mut system = System::new_with_specifics(RefreshKind::nothing())
        .map_err(|err| AppError::Internal(format!("sysinfo: {err}")))?;
    let kind = ProcessRefreshKind::nothing()
        .with_cpu()
        .with_memory()
        .with_exe(UpdateKind::OnlyIfNotSet)
        .with_cmd(UpdateKind::OnlyIfNotSet);
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
    Ok(system)
}

fn live_process(system: &System, pid: Pid) -> Option<LiveProcess> {
    let process = system.process(pid)?;
    let mut chain = Vec::new();
    let mut parent = process.parent();
    let direct_parent = parent.map(|pp| {
        (
            pp.as_u32(),
            system
                .process(pp)
                .map(|p| p.name().to_string_lossy().into_owned()),
        )
    });
    let mut guard = 0;
    while let Some(pp) = parent {
        if guard >= 4 {
            break;
        }
        guard += 1;
        chain.push(json!({
            "pid": pp.as_u32(),
            "name": system.process(pp).map(|p| p.name().to_string_lossy().into_owned()),
        }));
        parent = system.process(pp).and_then(|p| p.parent());
    }
    let start_secs = process.start_time();
    let start_ms = if start_secs > 0 {
        Some((start_secs as i64).saturating_mul(1000))
    } else {
        None
    };
    let cmd = process
        .cmd()
        .iter()
        .map(|part| part.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    Some(LiveProcess {
        pid: pid.as_u32(),
        name: process.name().to_string_lossy().into_owned(),
        exe: process.exe().map(PathBuf::from),
        cmd: truncate_chars(&cmd, MAX_CMD_CHARS),
        start_ms,
        run_time_secs: process.run_time(),
        parent: direct_parent,
        parent_chain: chain,
        status: format!("{:?}", process.status()),
        memory_mb: round(process.memory() as f64 / 1_048_576.0, 2),
        cpu_pct: round(process.cpu_usage() as f64, 2),
    })
}

fn powershell_script() -> &'static str {
    r#"$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
$proc = Get-CimInstance Win32_Process -Filter "ProcessId = $($env:BBINSPECT_PID)"
$path = $env:BBINSPECT_PATH
if (-not $path -and $proc) { $path = $proc.ExecutablePath }
$sig = $null
$vi = $null
if ($path -and (Test-Path -LiteralPath $path)) {
  $sig = Get-AuthenticodeSignature -LiteralPath $path
  $vi = (Get-Item -LiteralPath $path).VersionInfo
}
$sigObj = $null
if ($sig) {
  $signer = $null
  if ($sig.SignerCertificate) { $signer = $sig.SignerCertificate }
  $sigObj = [ordered]@{
    status = [string]$sig.Status
    signerSubject = if ($signer) { [string]$signer.Subject } else { $null }
    signerThumbprint = if ($signer) { [string]$signer.Thumbprint } else { $null }
    signerIssuer = if ($signer) { [string]$signer.Issuer } else { $null }
  }
}
$verObj = $null
if ($vi) {
  $verObj = [ordered]@{
    companyName = [string]$vi.CompanyName
    productName = [string]$vi.ProductName
    fileDescription = [string]$vi.FileDescription
    fileVersion = [string]$vi.FileVersion
    originalFilename = [string]$vi.OriginalFilename
  }
}
$tcp = @(Get-NetTCPConnection -OwningProcess ([int]$env:BBINSPECT_PID) -ErrorAction SilentlyContinue | Select-Object -First 12 | ForEach-Object { [ordered]@{ localAddress = [string]$_.LocalAddress; localPort = [int]$_.LocalPort; remoteAddress = [string]$_.RemoteAddress; remotePort = [int]$_.RemotePort; state = [string]$_.State } })
$udp = @(Get-NetUDPEndpoint -OwningProcess ([int]$env:BBINSPECT_PID) -ErrorAction SilentlyContinue | Select-Object -First 12 | ForEach-Object { [ordered]@{ localAddress = [string]$_.LocalAddress; localPort = [int]$_.LocalPort } })
$out = [ordered]@{
  path = $path
  commandLine = if ($proc) { [string]$proc.CommandLine } else { $null }
  signature = $sigObj
  version = $verObj
  tcp = $tcp
  udp = $udp
}
$out | ConvertTo-Json -Depth 6 -Compress
"#
}

fn run_powershell_evidence(pid: u32, exe: Option<&Path>) -> Option<Value> {
    let powershell = std::env::var_os("SystemRoot")
        .map(|root| {
            PathBuf::from(root)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe")
        })
        .filter(|path| path.exists())
        .unwrap_or_else(|| PathBuf::from("powershell.exe"));
    let mut command = Command::new(powershell);
    command
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            powershell_script(),
        ])
        .env("BBINSPECT_PID", pid.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(exe) = exe {
        command.env("BBINSPECT_PATH", exe.as_os_str());
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command.spawn().ok()?;
    let deadline = Instant::now() + Duration::from_secs(8);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let mut stdout = Vec::new();
    if let Some(mut out) = child.stdout.take() {
        let _ = out.read_to_end(&mut stdout);
    }
    let text = String::from_utf8_lossy(&stdout);
    let trimmed = text.trim().trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str::<Value>(trimmed).ok()
}

fn is_user_writable_path(lower_path: &str) -> bool {
    let temp = std::env::temp_dir().to_string_lossy().to_ascii_lowercase();
    let mut needles = vec![
        temp.trim_end_matches('\\').to_string(),
        "\\appdata\\local\\temp\\".to_string(),
        "\\appdata\\local\\".to_string(),
        "\\appdata\\roaming\\".to_string(),
        "\\downloads\\".to_string(),
        "\\users\\public\\".to_string(),
        "\\windows\\temp\\".to_string(),
    ];
    needles.retain(|needle| !needle.is_empty());
    needles.iter().any(|needle| lower_path.contains(needle.as_str()))
}

fn system_binary_names() -> HashSet<&'static str> {
    [
        "svchost.exe",
        "lsass.exe",
        "csrss.exe",
        "services.exe",
        "winlogon.exe",
        "wininit.exe",
        "smss.exe",
        "explorer.exe",
        "taskhostw.exe",
        "dllhost.exe",
        "conhost.exe",
        "runtimebroker.exe",
        "searchindexer.exe",
        "msmpeng.exe",
        "spoolsv.exe",
        "sihost.exe",
        "ctfmon.exe",
        "fontdrvhost.exe",
        "dwm.exe",
        "system",
    ]
    .into_iter()
    .collect()
}

fn masquerades_system_binary(file_name: &str, lower_path: &str) -> bool {
    let lower_name = file_name.to_ascii_lowercase();
    if !system_binary_names().contains(lower_name.as_str()) {
        return false;
    }
    let system_root = std::env::var("SystemRoot")
        .unwrap_or_else(|_| "C:\\Windows".to_string())
        .to_ascii_lowercase();
    let system_root = system_root.trim_end_matches('\\').to_string();
    !lower_path.starts_with(&format!("{system_root}\\"))
}

fn indicators_for(
    name: &str,
    exe: Option<&Path>,
    cmd: &str,
    signature_status: Option<&str>,
    indicators: &mut Vec<String>,
    notes: &mut Vec<String>,
) {
    match signature_status {
        Some("Valid") => {}
        Some("NotSigned") => indicators.push("unsigned_file".into()),
        Some(other) => {
            indicators.push("signature_not_valid".into());
            notes.push(format!("Authenticode: {other}"));
        }
        None => {}
    }
    let exe_string = exe.map(|path| path.to_string_lossy().into_owned());
    let (mining_indicators, _) =
        crate::telemetry::mining::match_process(name, exe_string.as_deref(), cmd);
    indicators.extend(mining_indicators.into_iter().map(str::to_string));
    let Some(exe) = exe else {
        notes.push("no se pudo leer la ruta del ejecutable".into());
        return;
    };
    let lower_path = exe.to_string_lossy().to_ascii_lowercase();
    let file_name = file_name_of(exe);
    if is_user_writable_path(&lower_path) {
        indicators.push("user_writable_path".into());
    }
    if masquerades_system_binary(&file_name, &lower_path) {
        indicators.push("system_name_outside_system_dir".into());
    }
}

fn build_live_match(
    live: &LiveProcess,
    conn: &Connection,
    now: i64,
) -> AppResult<Value> {
    let ps = run_powershell_evidence(live.pid, live.exe.as_deref());
    let mut exe = live.exe.clone();
    let mut cmd = live.cmd.clone();
    if let Some(ps) = &ps {
        if exe.is_none() {
            if let Some(path) = ps.get("path").and_then(Value::as_str).filter(|p| !p.trim().is_empty()) {
                exe = Some(PathBuf::from(path));
            }
        }
        if cmd.is_empty() {
            if let Some(line) = ps.get("commandLine").and_then(Value::as_str).filter(|c| !c.trim().is_empty()) {
                cmd = truncate_chars(line, MAX_CMD_CHARS);
            }
        }
    }

    let signature = ps
        .as_ref()
        .and_then(|value| value.get("signature"))
        .filter(|value| !value.is_null())
        .cloned();
    let version = ps
        .as_ref()
        .and_then(|value| value.get("version"))
        .filter(|value| !value.is_null())
        .cloned();
    let signature_status = signature
        .as_ref()
        .and_then(|value| value.get("status"))
        .and_then(Value::as_str)
        .map(str::to_string);

    let mut indicators = Vec::new();
    let mut notes = Vec::new();
    indicators_for(
        &live.name,
        exe.as_deref(),
        &cmd,
        signature_status.as_deref(),
        &mut indicators,
        &mut notes,
    );

    let file = exe.as_deref().and_then(|path| {
        match sha256_file_hex(path) {
            Ok((size, sha256)) => Some(json!({
                "path": path.to_string_lossy(),
                "fileName": file_name_of(path),
                "exists": true,
                "sizeBytes": size,
                "sha256": sha256,
                "signature": signature.clone().unwrap_or(Value::Null),
                "version": version.clone().unwrap_or(Value::Null),
            })),
            Err(err) => {
                notes.push(err);
                Some(json!({
                    "path": path.to_string_lossy(),
                    "fileName": file_name_of(path),
                    "exists": path.exists(),
                    "sha256": Value::Null,
                    "signature": signature.clone().unwrap_or(Value::Null),
                    "version": version.clone().unwrap_or(Value::Null),
                }))
            }
        }
    });

    let network = ps.as_ref().map(|value| {
        json!({
            "tcp": value.get("tcp").cloned().unwrap_or_else(|| json!([])),
            "udp": value.get("udp").cloned().unwrap_or_else(|| json!([])),
        })
    });

    let parent_json = match &live.parent {
        Some((parent_pid, parent_name)) => json!({ "pid": parent_pid, "name": parent_name }),
        None => Value::Null,
    };

    Ok(json!({
        "pid": live.pid,
        "name": live.name,
        "exePath": exe.map(|path| path.to_string_lossy().into_owned()),
        "cmdLine": if cmd.is_empty() { Value::Null } else { json!(cmd) },
        "startTimeMs": live.start_ms,
        "startLocal": live.start_ms.map(local_datetime),
        "uptimeSeconds": live.run_time_secs,
        "status": live.status,
        "cpuPct": live.cpu_pct,
        "memoryMb": live.memory_mb,
        "parent": parent_json,
        "parentChain": live.parent_chain,
        "file": file,
        "network": network,
        "indicators": indicators,
        "notes": notes,
        "prevalence": prevalence_for(conn, &live.name, now)?,
    }))
}

pub fn inspect_process(db_path: &Path, args: &Map<String, Value>) -> AppResult<Value> {
    let pid_arg = args
        .get("pid")
        .and_then(Value::as_u64)
        .map(|pid| pid as u32)
        .filter(|pid| *pid > 0);
    let name_arg = args
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string);
    if pid_arg.is_none() && name_arg.is_none() {
        return Err(AppError::InvalidInput(
            "inspect_process requiere pid o name".into(),
        ));
    }
    if let Some(name) = &name_arg {
        if name.len() > 260 {
            return Err(AppError::InvalidInput(
                "name demasiado largo (máximo 260 caracteres)".into(),
            ));
        }
    }

    let now = now_ms();
    let conn = Db::open_read_only(db_path)?;
    let system = refresh_live()?;

    let mut matched_pids: Vec<Pid> = Vec::new();
    if let Some(pid) = pid_arg {
        let pid = Pid::from_u32(pid);
        if system.process(pid).is_some() {
            matched_pids.push(pid);
        }
    } else if let Some(name) = &name_arg {
        let mut found: Vec<(Pid, i64)> = system
            .processes()
            .iter()
            .filter(|(_, process)| {
                process
                    .name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case(name.as_str())
            })
            .map(|(pid, process)| (*pid, (process.start_time() as i64) * 1000))
            .collect();
        found.sort_by_key(|(_, start)| std::cmp::Reverse(*start));
        matched_pids = found.into_iter().map(|(pid, _)| pid).collect();
    }

    let query = json!({
        "pid": pid_arg,
        "name": name_arg,
    });
    if matched_pids.is_empty() {
        let resolve_name: Option<String> = if let Some(name) = &name_arg {
            Some(name.clone())
        } else if let Some(pid) = pid_arg {
            conn.query_row(
                "SELECT tp.name FROM top_processes tp JOIN samples s ON s.id = tp.sample_id
                 WHERE tp.pid = ?1 ORDER BY s.ts DESC LIMIT 1",
                params![pid],
                |row| row.get::<_, String>(0),
            )
            .optional()?
        } else {
            None
        };
        let historical = match &resolve_name {
            Some(name) => Some(activity_for_connection(&conn, name, 24, now)?),
            None => None,
        };
        let mut out = Map::new();
        out.insert("found".into(), json!(false));
        out.insert(
            "reason".into(),
            json!("el proceso no está en ejecución en este momento"),
        );
        out.insert("query".into(), query);
        out.insert(
            "historicalName".into(),
            resolve_name.map(Value::from).unwrap_or(Value::Null),
        );
        out.insert(
            "historical".into(),
            historical.unwrap_or(Value::Null),
        );
        return Ok(Value::Object(out));
    }

    let mut matches = Vec::new();
    for pid in matched_pids.into_iter().take(MAX_MATCHES) {
        if let Some(live) = live_process(&system, pid) {
            matches.push(build_live_match(&live, &conn, now)?);
        }
    }

    Ok(json!({
        "found": !matches.is_empty(),
        "query": query,
        "matches": matches,
        "heuristicsNote": "indicators son señales heurísticas de solo lectura, no un veredicto de malware",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Anomaly, Sample};
    use crate::storage::repository as repo;

    fn temp_db(tag: &str) -> (Db, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "blackbox-forensics-test-{}-{}-{tag}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::open(&dir.join("blackbox.db")).expect("open db");
        (db, dir)
    }

    fn args(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap_or_default()
    }

    fn seed_process_history(conn: &mut Connection) -> i64 {
        let now = now_ms();
        let session_id = repo::create_session(conn, now - 120_000, "0.1.0", 8, 16.0, Some(1)).unwrap();
        for i in 0..4i64 {
            let ts = now - (4 - i) * 1_000;
            let sample = Sample {
                ts,
                cpu_pct: 12.0,
                ram_pct: 60.0,
                ram_used_gb: 9.0,
                disk_latency_ms: Some(1.0),
                disk_read_mb_s: Some(0.1),
                disk_write_mb_s: Some(0.05),
                ..Sample::default()
            };
            let processes = vec![crate::models::ProcessUsage {
                pid: 4242,
                name: "searchindexer.exe".into(),
                cpu_pct: 5.0 + i as f64,
                ram_mb: 210.0 + i as f64,
                disk_read_mb_s: 0.5,
                disk_write_mb_s: if i == 3 { 12.0 } else { 0.1 },
                rank_cpu: Some(1),
                rank_io: if i == 3 { Some(1) } else { None },
            }];
            repo::insert_sample_tx(conn, session_id, &sample, &processes).unwrap();
        }
        let anomaly = Anomaly {
            id: 0,
            session_id,
            kind: "ssd_latency".into(),
            severity: "warning".into(),
            started_at: now - 2_000,
            peak_at: now - 2_000,
            ended_at: None,
            value: 150.0,
            threshold: 100.0,
            unit: "ms".into(),
            score: 1.5,
            message: "pico".into(),
            top_process_name: Some("SearchIndexer.exe".into()),
            top_process_pid: Some(4242),
            context: json!({"cpuPct": 12.0, "topProcess": {"name": "SearchIndexer.exe"}}),
            ..Anomaly::default()
        };
        repo::insert_anomaly(conn, &anomaly).unwrap()
    }

    #[test]
    fn anomaly_detail_returns_context_and_missing_fallback() {
        let (db, dir) = temp_db("detail");
        let anomaly_id = {
            let mut conn = db.lock().unwrap();
            seed_process_history(&mut conn)
        };
        let detail = anomaly_detail(db.path(), &args(json!({"anomalyId": anomaly_id}))).unwrap();
        assert_eq!(detail["found"], true);
        assert_eq!(detail["kind"], "ssd_latency");
        assert_eq!(detail["value"], 150.0);
        assert_eq!(detail["context"]["cpuPct"], 12.0);
        assert_eq!(detail["ongoing"], true);

        let missing = anomaly_detail(db.path(), &args(json!({"anomalyId": 9999}))).unwrap();
        assert_eq!(missing["found"], false);
        let invalid = anomaly_detail(db.path(), &args(json!({})));
        assert!(invalid.is_err());
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn anomaly_detail_exposes_suppression_and_learned_rule() {
        let (db, dir) = temp_db("detail-learning");
        let anomaly_id = {
            let mut conn = db.lock().unwrap();
            seed_process_history(&mut conn)
        };
        let rule = {
            let conn = db.lock().unwrap();
            let rule = crate::learning::record_feedback_user(
                &conn,
                anomaly_id,
                "benign",
                Some("pico normal"),
                5_000,
            )
            .unwrap();
            let anomaly = Anomaly {
                id: anomaly_id,
                kind: "ssd_latency".into(),
                severity: "warning".into(),
                value: 150.0,
                unit: "ms".into(),
                top_process_name: Some("SearchIndexer.exe".into()),
                ..Anomaly::default()
            };
            assert!(crate::learning::record_suppression(
                &conn,
                &anomaly,
                rule.id,
                "regla de prueba",
                5_100
            )
            .unwrap());
            rule
        };
        let detail = anomaly_detail(db.path(), &args(json!({"anomalyId": anomaly_id}))).unwrap();
        assert_eq!(detail["learnedRule"]["ruleId"], rule.id);
        assert_eq!(detail["learnedRule"]["verdict"], "benign");
        assert_eq!(detail["learnedRule"]["autoSuppress"], true);
        assert_eq!(detail["learnedRule"]["hits"], 1);
        assert_eq!(detail["suppression"]["reason"], "regla de prueba");
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn process_activity_aggregates_history_and_handles_unknown() {
        let (db, dir) = temp_db("activity");
        {
            let mut conn = db.lock().unwrap();
            seed_process_history(&mut conn);
        }
        let activity = process_activity(db.path(), &args(json!({"name": "SearchIndexer.exe", "hours": 24}))).unwrap();
        assert_eq!(activity["found"], true);
        assert_eq!(activity["samplesAsTop"], 4);
        assert_eq!(activity["anomalies"]["total"], 1);
        assert_eq!(activity["anomalies"]["byKind"]["ssd_latency"], 1);
        assert_eq!(activity["peaks"]["diskWriteMbS"], 12.0);
        assert_eq!(activity["anomalies"]["recentIds"].as_array().unwrap().len(), 1);

        let none = process_activity(db.path(), &args(json!({"name": "ghost.exe"}))).unwrap();
        assert_eq!(none["found"], false);
        assert_eq!(none["samplesAsTop"], 0);
        assert!(process_activity(db.path(), &args(json!({}))).is_err());
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn inspect_process_not_running_returns_history_for_pid_or_name() {
        let (db, dir) = temp_db("inspect-gone");
        {
            let mut conn = db.lock().unwrap();
            seed_process_history(&mut conn);
        }
        let by_name = inspect_process(db.path(), &args(json!({"name": "SearchIndexer.exe"}))).unwrap();
        // There could be a live SearchIndexer on the host; only assert the
        // historical branch when nothing is running under that exact name.
        if by_name["found"] == false {
            assert_eq!(by_name["historical"]["samplesAsTop"], 4);
        }
        let gone = inspect_process(db.path(), &args(json!({"pid": 987_654_321u32}))).unwrap();
        assert_eq!(gone["found"], false);
        assert!(gone.get("historical").is_some());
        assert!(inspect_process(db.path(), &args(json!({}))).is_err());
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn inspect_process_current_test_process_collects_file_and_signature_fields() {
        let (db, dir) = temp_db("inspect-self");
        let pid = std::process::id();
        let result = inspect_process(db.path(), &args(json!({"pid": pid}))).unwrap();
        assert_eq!(result["found"], true);
        let matches = result["matches"].as_array().unwrap();
        assert_eq!(matches.len(), 1);
        let matched = &matches[0];
        assert_eq!(matched["pid"], pid);
        assert!(matched["name"].is_string());
        let exe = matched["exePath"].as_str().expect("exePath present");
        assert!(Path::new(exe).exists(), "exe exists: {exe}");
        assert_eq!(matched["file"]["sha256"].as_str().unwrap().len(), 64);
        assert!(matched["file"]["sizeBytes"].as_u64().unwrap() > 0);
        assert!(matched["indicators"].is_array());
        assert!(matched["prevalence"]["samplesAsTop24h"].is_number());
        // The PowerShell probe may fail on restricted hosts; when it succeeds
        // the signature object must carry a status string.
        if let Some(signature) = matched["file"]["signature"].as_object() {
            assert!(signature.get("status").and_then(Value::as_str).is_some());
        }
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn mining_indicators_are_reported_by_process_forensics() {
        let mut indicators = Vec::new();
        let mut notes = Vec::new();
        indicators_for(
            "xmrig.exe",
            Some(Path::new(r"C:\Users\demo\AppData\Local\Temp\xmrig.exe")),
            r"C:\Users\demo\AppData\Local\Temp\xmrig.exe --donate-level 1 -o stratum+tcp://pool.example:3333",
            Some("NotSigned"),
            &mut indicators,
            &mut notes,
        );
        for expected in [
            "unsigned_file",
            "user_writable_path",
            "miner_binary",
            "stratum_url",
            "miner_flags",
        ] {
            assert!(
                indicators.iter().any(|item| item == expected),
                "missing {expected} in {indicators:?}"
            );
        }
        let mut benign_indicators = Vec::new();
        let mut benign_notes = Vec::new();
        indicators_for(
            "cargo.exe",
            Some(Path::new(r"C:\Users\demo\.cargo\bin\cargo.exe")),
            "cargo build --release",
            Some("Valid"),
            &mut benign_indicators,
            &mut benign_notes,
        );
        assert!(benign_indicators.is_empty(), "{benign_indicators:?}");
    }

    #[test]
    fn forensics_rejects_out_of_range_and_missing_args() {
        let (db, dir) = temp_db("bad-args");
        assert!(anomaly_detail(db.path(), &args(json!({"anomalyId": 0}))).is_err());
        assert!(anomaly_detail(db.path(), &args(json!({"anomalyId": "5"}))).is_err());
        assert!(inspect_process(db.path(), &args(json!({"pid": 0}))).is_err());
        assert!(process_activity(db.path(), &args(json!({"name": "  "}))).is_err());
        let clamped_low =
            process_activity(db.path(), &args(json!({"name": "ghost.exe", "hours": 0}))).unwrap();
        assert_eq!(clamped_low["hours"], 1);
        let clamped_high =
            process_activity(db.path(), &args(json!({"name": "ghost.exe", "hours": 9999}))).unwrap();
        assert_eq!(clamped_high["hours"], 720);
        drop(db);
        let _ = std::fs::remove_dir_all(dir);
    }
}
