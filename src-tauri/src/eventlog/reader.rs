//! Windows Event Log (`wevtapi`) reader used by the post-mortem detector.
//!
//! Two queries are made for a sudden shutdown:
//!   1. `around_heartbeat`: the System channel within
//!      `[last_heartbeat - event_window, last_heartbeat]` — captures storage,
//!      WHEA and display-driver errors logged while the machine was still
//!      alive.
//!   2. `boot`: the first minutes after the *next* Windows boot start — this is
//!      where `Kernel-Power 41`, `EventLog 6008` and `BugCheck 1001` are
//!      actually written, so the headline events named by the spec are found
//!      (assumption A1 in the feature document).
//!
//! Only events whose provider/ID/level match the diagnostic set are stored.

use chrono::{SecondsFormat, TimeZone, Utc};
use roxmltree::Document;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS};
use windows::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtRender, EvtRenderEventXml, EvtQueryChannelPath, EVT_HANDLE,
};

use crate::error::{AppError, AppResult};
use crate::models::{EventLogEntry, Incident};

const SYSTEM_CHANNEL: &str = "System";
const EVENT_BATCH: usize = 32;
const EVT_TIMEOUT_MS: u32 = 5_000;
const MAX_EVENTS: usize = 80;
/// Boot-phase records are logged within the first seconds of the new boot;
/// 5 minutes is a generous ceiling that keeps the query bounded.
const BOOT_PHASE_SPAN_MS: i64 = 300_000;

struct OwnedHandle(EVT_HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = EvtClose(self.0);
        }
    }
}

fn win32_code(err: &windows::core::Error) -> u32 {
    (err.code().0 as u32) & 0xFFFF
}

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// `2026-12-18T20:00:00.000Z` — the format used by `SystemTime` in XPath.
pub fn format_system_time(ms: i64) -> String {
    match Utc.timestamp_millis_opt(ms).single() {
        Some(dt) => dt.to_rfc3339_opts(SecondsFormat::Millis, true),
        None => "1970-01-01T00:00:00.000Z".to_string(),
    }
}

pub fn build_time_xpath(from_ms: i64, to_ms: i64) -> String {
    format!(
        "*[System[TimeCreated[@SystemTime>='{}' and @SystemTime<='{}']]]",
        format_system_time(from_ms),
        format_system_time(to_ms)
    )
}

/// Queries the System channel for events whose `TimeCreated` lies in
/// `[from_ms, to_ms]`. Oldest first (forward direction). Read-only.
pub fn query_system_events(from_ms: i64, to_ms: i64, max_events: usize) -> AppResult<Vec<EventLogEntry>> {
    if to_ms <= from_ms || max_events == 0 {
        return Ok(Vec::new());
    }
    let channel = to_wide(SYSTEM_CHANNEL);
    let xpath = to_wide(&build_time_xpath(from_ms, to_ms));
    // No reverse flag: oldest first so boot-phase records are found near the
    // start of the next boot instead of after hours of System log noise.
    let flags = EvtQueryChannelPath.0 as u32;

    let raw_query = unsafe {
        EvtQuery(
            None,
            PCWSTR(channel.as_ptr()),
            PCWSTR(xpath.as_ptr()),
            flags as u32,
        )
    }
    .map_err(|err| AppError::Internal(format!("EvtQuery falló: {err}")))?;
    let query = OwnedHandle(raw_query);

    let mut entries: Vec<EventLogEntry> = Vec::new();
    let mut batch = vec![0isize; EVENT_BATCH];

    while entries.len() < max_events {
        let mut returned: u32 = 0;
        match unsafe { EvtNext(query.0, &mut batch, EVT_TIMEOUT_MS, 0, &mut returned) } {
            Ok(()) => {}
            Err(err) if win32_code(&err) == ERROR_NO_MORE_ITEMS.0 => break,
            Err(err) => {
                return Err(AppError::Internal(format!(
                    "EvtNext falló tras {} eventos: {err}",
                    entries.len()
                )))
            }
        }
        if returned == 0 {
            break;
        }
        for &raw_handle in &batch[..returned as usize] {
            let handle = OwnedHandle(EVT_HANDLE(raw_handle));
            match render_event_xml(handle.0) {
                Ok(xml) => {
                    if let Some(entry) = parse_event_xml(&xml) {
                        // Defensive: XPath already bounded the range.
                        if entry.ts >= from_ms && entry.ts <= to_ms {
                            entries.push(entry);
                        }
                    }
                }
                Err(err) => log::warn!("no se pudo renderizar un evento del Visor: {err}"),
            }
            if entries.len() >= max_events {
                break;
            }
        }
    }

    entries.sort_by(|a, b| a.ts.cmp(&b.ts).then(a.record_id.cmp(&b.record_id)));
    Ok(entries)
}

fn render_event_xml(handle: EVT_HANDLE) -> AppResult<String> {
    let mut used: u32 = 0;
    let mut property_count: u32 = 0;
    let first = unsafe {
        EvtRender(
            None,
            handle,
            EvtRenderEventXml.0 as u32,
            0,
            None,
            &mut used,
            &mut property_count,
        )
    };
    match first {
        Ok(()) => {}
        Err(err) if win32_code(&err) == ERROR_INSUFFICIENT_BUFFER.0 => {}
        Err(err) => return Err(AppError::Internal(format!("EvtRender (tamaño) falló: {err}"))),
    }
    if used == 0 {
        return Err(AppError::Internal("EvtRender devolvió un tamaño de buffer 0".into()));
    }

    let mut buffer: Vec<u16> = vec![0u16; (used as usize) / 2 + 2];
    let mut used2: u32 = 0;
    unsafe {
        EvtRender(
            None,
            handle,
            EvtRenderEventXml.0 as u32,
            used,
            Some(buffer.as_mut_ptr() as *mut core::ffi::c_void),
            &mut used2,
            &mut property_count,
        )
    }
    .map_err(|err| AppError::Internal(format!("EvtRender falló: {err}")))?;

    let chars = ((used2 as usize) / 2).min(buffer.len());
    let mut text = String::from_utf16_lossy(&buffer[..chars]);
    while text.ends_with('\0') {
        text.pop();
    }
    Ok(text)
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    let mut shortened: String = value.chars().take(max_chars.saturating_sub(1)).collect();
    shortened.push('…');
    shortened
}

/// Parses the XML produced by `EvtRender(EvtRenderEventXml)`.
/// Returns `None` when the document is not a Windows Event.
pub fn parse_event_xml(xml: &str) -> Option<EventLogEntry> {
    let doc = Document::parse(xml).ok()?;
    let root = doc.root_element();
    if root.tag_name().name() != "Event" {
        return None;
    }

    let mut provider = String::new();
    let mut event_id: i64 = 0;
    let mut level: i64 = 0;
    let mut ts: i64 = 0;
    let mut record_id: Option<i64> = None;
    let mut channel = SYSTEM_CHANNEL.to_string();

    let system = root
        .children()
        .find(|node| node.is_element() && node.tag_name().name() == "System");
    if let Some(system) = system {
        for node in system.children().filter(|n| n.is_element()) {
            match node.tag_name().name() {
                "Provider" => {
                    if let Some(name) = node.attribute("Name") {
                        provider = name.to_string();
                    }
                }
                "EventID" => {
                    event_id = node
                        .text()
                        .and_then(|text| text.trim().parse::<i64>().ok())
                        .unwrap_or(0);
                }
                "Level" => {
                    level = node
                        .text()
                        .and_then(|text| text.trim().parse::<i64>().ok())
                        .unwrap_or(0);
                }
                "TimeCreated" => {
                    if let Some(raw) = node.attribute("SystemTime") {
                        ts = chrono::DateTime::parse_from_rfc3339(raw)
                            .map(|dt| dt.timestamp_millis())
                            .unwrap_or(0);
                    }
                }
                "EventRecordID" => {
                    record_id = node.text().and_then(|text| text.trim().parse::<i64>().ok());
                }
                "Channel" => {
                    if let Some(text) = node.text() {
                        let trimmed = text.trim();
                        if !trimmed.is_empty() {
                            channel = trimmed.to_string();
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if provider.is_empty() && event_id == 0 {
        return None;
    }

    let mut message = String::new();
    for node in root
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "RenderingInfo")
    {
        for child in node.children().filter(|n| n.is_element()) {
            if child.tag_name().name() == "Message" {
                if let Some(text) = child.text() {
                    message = text.trim().to_string();
                }
            }
        }
    }

    if message.is_empty() {
        let mut pairs: Vec<String> = Vec::new();
        for data in root
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "Data")
        {
            let value = data.text().map(str::trim).unwrap_or("");
            if value.is_empty() {
                continue;
            }
            match data.attribute("Name") {
                Some(name) if !name.is_empty() => pairs.push(format!("{name}={value}")),
                _ => pairs.push(value.to_string()),
            }
        }
        message = pairs.join("; ");
    }
    if message.is_empty() {
        message = format!("{provider} (evento {event_id})");
    }

    Some(EventLogEntry {
        ts,
        log_name: channel,
        provider,
        event_id,
        level,
        record_id,
        scope: String::new(),
        message: truncate_chars(&message, 600),
    })
}

/// Returns `true` when the event belongs to the critical diagnostic set:
/// unexpected shutdowns, WHEA, bug checks, storage-stack and display-driver
/// warnings/errors.
pub fn is_relevant_event(entry: &EventLogEntry) -> bool {
    let provider = entry.provider.to_ascii_lowercase();
    let id = entry.event_id;

    if provider.contains("kernel-power") && id == 41 {
        return true;
    }
    if provider.contains("eventlog") && id == 6008 {
        return true;
    }
    if provider.contains("whea") {
        return true;
    }
    if provider.contains("bugcheck")
        || (provider.contains("wer-systemerrorreporting") && id == 1001)
    {
        return true;
    }

    let warning_or_worse = (1..=3).contains(&entry.level);
    let storage = ["stornvme", "storahci", "storport", "disk", "ntfs", "volmgr"];
    if warning_or_worse && storage.iter().any(|needle| provider.contains(needle)) {
        return true;
    }
    let display = ["display", "igfx", "amdwddmg", "nvlddmkm", "dxgkrnl", "amdkmdag"];
    if warning_or_worse && display.iter().any(|needle| provider.contains(needle)) {
        return true;
    }
    false
}

fn is_duplicate(out: &[EventLogEntry], candidate: &EventLogEntry) -> bool {
    out.iter().any(|existing| match (existing.record_id, candidate.record_id) {
        (Some(a), Some(b)) => a == b,
        _ => {
            existing.ts == candidate.ts
                && existing.provider == candidate.provider
                && existing.event_id == candidate.event_id
        }
    })
}

/// Filters, deduplicates and orders the raw query results. Separated from the
/// Windows API so it can be unit-tested with fixtures.
pub fn assemble_incident_events(
    kind: &str,
    last_heartbeat_at: i64,
    around_events: Vec<EventLogEntry>,
    boot_events: Vec<EventLogEntry>,
) -> Vec<EventLogEntry> {
    let mut out: Vec<EventLogEntry> = Vec::new();

    for mut entry in around_events {
        if !is_relevant_event(&entry) {
            continue;
        }
        entry.scope = "around_heartbeat".into();
        if !is_duplicate(&out, &entry) {
            out.push(entry);
        }
    }

    if kind == "sudden_shutdown" {
        for mut entry in boot_events {
            if entry.ts <= last_heartbeat_at || !is_relevant_event(&entry) {
                continue;
            }
            entry.scope = "boot".into();
            if !is_duplicate(&out, &entry) {
                out.push(entry);
            }
        }
    }

    out.sort_by(|a, b| a.ts.cmp(&b.ts).then(a.record_id.cmp(&b.record_id)));
    out.truncate(MAX_EVENTS);
    out
}

/// Collects the correlated critical events for a freshly detected incident.
/// Never fails: a broken Event Log query yields an empty list and a log line.
pub fn collect_incident_events(
    incident: &Incident,
    event_window_seconds: u64,
    current_boot_time: Option<i64>,
) -> Vec<EventLogEntry> {
    let window_ms = (event_window_seconds as i64) * 1000;
    let heartbeat = incident.last_heartbeat_at;

    let around = match query_system_events(heartbeat - window_ms, heartbeat, MAX_EVENTS) {
        Ok(events) => events,
        Err(err) => {
            log::warn!("no se pudo consultar el Visor de Eventos (ventana del heartbeat): {err}");
            Vec::new()
        }
    };

    let boot = if incident.kind == "sudden_shutdown" {
        match current_boot_time {
            Some(boot_time) => {
                let from = boot_time - 2_000;
                let to = (boot_time + BOOT_PHASE_SPAN_MS).min(incident.detected_at.max(boot_time));
                if to > from {
                    match query_system_events(from, to, MAX_EVENTS) {
                        Ok(events) => events,
                        Err(err) => {
                            log::warn!("no se pudo consultar el Visor de Eventos (fase de arranque): {err}");
                            Vec::new()
                        }
                    }
                } else {
                    Vec::new()
                }
            }
            None => Vec::new(),
        }
    } else {
        Vec::new()
    };

    assemble_incident_events(&incident.kind, heartbeat, around, boot)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KERNEL_POWER_41: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Microsoft-Windows-Kernel-Power" Guid="{331c3b3a-2005-44c2-ac5e-77220c37d6b4}" />
        <EventID>41</EventID>
        <Version>6</Version>
        <Level>1</Level>
        <Task>63</Task>
        <Opcode>0</Opcode>
        <Keywords>0x8000400000000002</Keywords>
        <TimeCreated SystemTime="2026-12-18T16:40:12.1234567Z" />
        <EventRecordID>9001</EventRecordID>
        <Correlation />
        <Execution ProcessID="4" ThreadID="8" />
        <Channel>System</Channel>
        <Computer>LAPTOP</Computer>
        <Security UserID="S-1-5-18" />
      </System>
      <EventData>
        <Data Name="BugcheckCode">0</Data>
        <Data Name="PowerButtonTimestamp">0</Data>
        <Data Name="SleepInProgress">0</Data>
      </EventData>
    </Event>"#;

    const STORNVME_ERROR: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="stornvme" />
        <EventID>129</EventID>
        <Level>2</Level>
        <TimeCreated SystemTime="2026-12-18T16:31:59.5000000Z" />
        <EventRecordID>8990</EventRecordID>
        <Channel>System</Channel>
      </System>
      <EventData>
        <Data>Reset to device, \Device\RaidPort0, was issued.</Data>
      </EventData>
    </Event>"#;

    const DISK_WARNING: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="disk" />
        <EventID>153</EventID>
        <Level>3</Level>
        <TimeCreated SystemTime="2026-12-18T16:31:50.0000000Z" />
        <EventRecordID>8988</EventRecordID>
        <Channel>System</Channel>
      </System>
      <EventData>
        <Data Name="DiskNumber">0</Data>
        <Data Name="IOOperation">Read</Data>
      </EventData>
    </Event>"#;

    const UNRELATED_INFO: &str = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System>
        <Provider Name="Service Control Manager" />
        <EventID>7036</EventID>
        <Level>4</Level>
        <TimeCreated SystemTime="2026-12-18T16:32:00.0000000Z" />
        <EventRecordID>8989</EventRecordID>
        <Channel>System</Channel>
      </System>
      <EventData>
        <Data>Some service entered the running state.</Data>
      </EventData>
    </Event>"#;

    fn parse_at(xml: &str) -> EventLogEntry {
        parse_event_xml(xml).expect("event parses")
    }

    #[test]
    fn parses_kernel_power_event_with_event_data_message() {
        let entry = parse_at(KERNEL_POWER_41);
        assert_eq!(entry.provider, "Microsoft-Windows-Kernel-Power");
        assert_eq!(entry.event_id, 41);
        assert_eq!(entry.level, 1);
        assert_eq!(entry.record_id, Some(9001));
        assert_eq!(entry.log_name, "System");
        // 2026-12-18T16:40:12.123Z
        assert_eq!(entry.ts, 1_797_612_012_123);
        assert!(entry.message.contains("BugcheckCode=0"));
        assert!(entry.message.contains("PowerButtonTimestamp=0"));
    }

    #[test]
    fn parses_rendering_info_message_when_present() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <Provider Name="EventLog" />
            <EventID>6008</EventID>
            <Level>2</Level>
            <TimeCreated SystemTime="2026-12-18T16:44:01.0000000Z" />
            <EventRecordID>9010</EventRecordID>
            <Channel>System</Channel>
          </System>
          <EventData><Data>16:32:05</Data></EventData>
          <RenderingInfo Culture="es-ES"><Message>El apagado anterior del sistema a las 16:32:05 del 18/12/2026 no fue inesperado.</Message></RenderingInfo>
        </Event>"#;
        let entry = parse_at(xml);
        assert_eq!(entry.provider, "EventLog");
        assert_eq!(entry.event_id, 6008);
        assert!(entry.message.contains("El apagado anterior"));
    }

    #[test]
    fn rejects_documents_that_are_not_events() {
        assert!(parse_event_xml("<NotAnEvent/>").is_none());
        assert!(parse_event_xml("not xml at all").is_none());
    }

    #[test]
    fn relevance_keeps_critical_providers_and_drops_information_noise() {
        let kp = parse_at(KERNEL_POWER_41);
        assert!(is_relevant_event(&kp));
        let stornvme = parse_at(STORNVME_ERROR);
        assert!(is_relevant_event(&stornvme));
        let disk = parse_at(DISK_WARNING);
        assert!(is_relevant_event(&disk));
        let info = parse_at(UNRELATED_INFO);
        assert!(!is_relevant_event(&info));

        // Kernel-Power with another ID is not part of the set.
        let mut kp_other = kp.clone();
        kp_other.event_id = 42;
        assert!(!is_relevant_event(&kp_other));

        // Display TDR warning is kept, information-level display event is not.
        let mut tdr = EventLogEntry {
            provider: "Display".into(),
            event_id: 4101,
            level: 3,
            ..Default::default()
        };
        assert!(is_relevant_event(&tdr));
        tdr.level = 4;
        assert!(!is_relevant_event(&tdr));

        // WHEA-Logger is always relevant.
        let whea = EventLogEntry {
            provider: "Microsoft-Windows-WHEA-Logger".into(),
            event_id: 17,
            level: 2,
            ..Default::default()
        };
        assert!(is_relevant_event(&whea));
    }

    #[test]
    fn assembles_boot_and_heartbeat_events_in_order_without_duplicates() {
        let heartbeat = 1_797_612_000_000; // 16:40:00.000Z
        let mut kp = parse_at(KERNEL_POWER_41); // 16:40:12.123Z, after heartbeat (next boot)
        kp.record_id = Some(9001);
        let mut stornvme = parse_at(STORNVME_ERROR); // 16:31:59.5Z, inside the 2 min pre-window
        stornvme.record_id = Some(8990);
        let info = parse_at(UNRELATED_INFO);
        let duplicate = stornvme.clone();

        let assembled = assemble_incident_events(
            "sudden_shutdown",
            heartbeat,
            vec![stornvme.clone(), info.clone(), duplicate],
            vec![kp.clone(), info],
        );
        assert_eq!(assembled.len(), 2, "info events dropped, duplicate merged");
        assert_eq!(assembled[0].provider, "stornvme");
        assert_eq!(assembled[0].scope, "around_heartbeat");
        assert_eq!(assembled[1].provider, "Microsoft-Windows-Kernel-Power");
        assert_eq!(assembled[1].scope, "boot");

        // For app_terminated, boot-phase events are ignored.
        let assembled = assemble_incident_events(
            "app_terminated",
            heartbeat,
            vec![stornvme.clone()],
            vec![kp],
        );
        assert_eq!(assembled.len(), 1);
        assert_eq!(assembled[0].scope, "around_heartbeat");
    }

    #[test]
    fn xpath_and_system_time_formatting() {
        assert_eq!(format_system_time(0), "1970-01-01T00:00:00.000Z");
        let xpath = build_time_xpath(1_797_612_000_000, 1_797_612_120_000);
        assert!(xpath.contains("TimeCreated[@SystemTime>='2026-12-18T16:40:00.000Z'"));
        assert!(xpath.contains("@SystemTime<='2026-12-18T16:42:00.000Z'"));
    }

    #[test]
    #[ignore = "consulta el Visor de Eventos real; ejecutar manualmente con --ignored"]
    fn live_query_last_events_does_not_fail() {
        let now = crate::models::now_ms();
        match query_system_events(now - 3_600_000, now, 40) {
            Ok(events) => println!("eventos System en la última hora: {}", events.len()),
            Err(err) => panic!("consulta real falló: {err}"),
        }
    }
}
