//! Interactive terminal UI for `blackboxd --tui`.
//!
//! Reads the same SQLite WAL database the daemon writes at 1 Hz (read-only),
//! samples `/proc` and `/sys/class/hwmon` live for the top-process panel and
//! sensor temperatures, and paints views with ANSI truecolor or 256-color
//! sequences. No extra crates: layout, coloring and the Unix raw-mode driver
//! are implemented here.

#![cfg_attr(not(unix), allow(dead_code))]

use std::collections::HashMap;
use std::path::Path;

use serde_json::Value;

use crate::collector::{
    collect_sample, collect_sysfs_sensors, collect_top_processes, read_root_disk_used_pct,
    PrevCounters,
};
use crate::domain::{
    now_ms, AnomalyRecord, LinuxSensors, TopProcess, ANOMALY_CLOSE_THRESHOLD,
    ANOMALY_CRITICAL_THRESHOLD, ANOMALY_OPEN_THRESHOLD, IO_STALL_CLOSE_THRESHOLD,
    IO_STALL_CRITICAL_THRESHOLD, IO_STALL_OPEN_THRESHOLD, THERMAL_CLOSE_THRESHOLD,
    THERMAL_CRITICAL_THRESHOLD, THERMAL_OPEN_THRESHOLD,
};
use crate::storage::{open_readonly_db, query_recent_anomalies, query_recent_samples};

const MIN_WIDTH: usize = 92;
const MIN_HEIGHT: usize = 27;

// ---------------------------------------------------------------------------
// Theme
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

const C_BG: Rgb = Rgb(7, 8, 10);
const C_PANEL: Rgb = Rgb(16, 17, 21);
const C_PANEL_ALT: Rgb = Rgb(13, 14, 18);
const C_LINE: Rgb = Rgb(35, 38, 47);
const C_INK: Rgb = Rgb(248, 250, 252);
const C_MUTED: Rgb = Rgb(148, 163, 184);
const C_FAINT: Rgb = Rgb(135, 146, 165);
const C_ACCENT: Rgb = Rgb(52, 211, 153);
const C_CYAN: Rgb = Rgb(125, 211, 252);
const C_AMBER: Rgb = Rgb(245, 158, 11);
const C_RED: Rgb = Rgb(248, 113, 113);
const C_VIOLET: Rgb = Rgb(167, 139, 250);
const C_BAR_EMPTY: Rgb = Rgb(45, 50, 62);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    TrueColor,
    Ansi256,
}

impl ColorMode {
    pub fn detect() -> Self {
        let colorterm = std::env::var("COLORTERM")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if colorterm.contains("truecolor") || colorterm.contains("24bit") {
            ColorMode::TrueColor
        } else {
            ColorMode::Ansi256
        }
    }
}

// ---------------------------------------------------------------------------
// Data model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct SampleRow {
    pub ts: i64,
    pub cpu_pct: f64,
    pub ram_pct: f64,
    pub ram_used_mb: f64,
    pub ram_total_mb: f64,
    pub load1: f64,
    pub disk_read_mb_s: f64,
    pub disk_write_mb_s: f64,
    pub psi_cpu_pct: Option<f64>,
    pub psi_mem_pct: Option<f64>,
    pub psi_io_pct: Option<f64>,
}

impl SampleRow {
    fn disk_total_mb_s(&self) -> f64 {
        self.disk_read_mb_s + self.disk_write_mb_s
    }
}

#[derive(Debug, Clone, Default)]
pub struct SessionInfo {
    pub id: i64,
    pub started_ts: i64,
    pub status: String,
}

#[derive(Debug, Clone, Default)]
pub struct IncidentRow {
    pub id: i64,
    pub session_id: i64,
    pub detected_ts: i64,
    pub last_heartbeat_ts: i64,
    pub kind: String,
    pub peak_cpu_pct: f64,
    pub peak_ram_pct: f64,
    pub peak_psi_io_pct: Option<f64>,
    pub top_process_name: Option<String>,
    pub summary_json: Value,
}

#[derive(Debug, Clone, Default)]
pub struct TuiData {
    pub host: String,
    pub version: String,
    pub db_path: String,
    pub db_error: Option<String>,
    pub latest: Option<SampleRow>,
    pub history: Vec<SampleRow>,
    pub session: Option<SessionInfo>,
    pub samples_total: i64,
    pub anomalies_total: i64,
    pub anomaly_critical: i64,
    pub anomaly_warning: i64,
    pub anomaly_ongoing: i64,
    pub anomalies: Vec<AnomalyRecord>,
    pub incidents_total: i64,
    pub incidents: Vec<IncidentRow>,
    pub sensors: LinuxSensors,
    pub root_disk_used_pct: Option<f64>,
    pub top_processes: Vec<TopProcess>,
    pub host_uptime_s: Option<f64>,
    pub cores: usize,
    pub now_ms: i64,
}

fn sample_from_value(value: &Value) -> SampleRow {
    let f = |key: &str| value.get(key).and_then(Value::as_f64).unwrap_or(0.0);
    let opt = |key: &str| value.get(key).and_then(Value::as_f64);
    SampleRow {
        ts: value.get("ts").and_then(Value::as_i64).unwrap_or(0),
        cpu_pct: f("cpuPct"),
        ram_pct: f("ramPct"),
        ram_used_mb: f("ramUsedMb"),
        ram_total_mb: f("ramTotalMb"),
        load1: f("load1"),
        disk_read_mb_s: f("diskReadMbS"),
        disk_write_mb_s: f("diskWriteMbS"),
        psi_cpu_pct: opt("psiCpuPct"),
        psi_mem_pct: opt("psiMemPct"),
        psi_io_pct: opt("psiIoPct"),
    }
}

/// Live `/proc` + `/sys` collector owned by the TUI loop.
pub struct LiveCollector {
    prev: PrevCounters,
    last_cpu_total: u64,
    prev_pid_ticks: HashMap<u32, u64>,
    tick: u64,
    sensors: LinuxSensors,
    root_disk_used_pct: Option<f64>,
    top_processes: Vec<TopProcess>,
}

impl LiveCollector {
    pub fn new() -> Self {
        Self {
            prev: PrevCounters::default(),
            last_cpu_total: 0,
            prev_pid_ticks: HashMap::new(),
            tick: 0,
            sensors: LinuxSensors::default(),
            root_disk_used_pct: None,
            top_processes: Vec::new(),
        }
    }

    pub fn refresh(&mut self) {
        let _ = collect_sample(&mut self.prev);
        let d_total = self.prev.cpu_total.saturating_sub(self.last_cpu_total);
        self.last_cpu_total = self.prev.cpu_total;
        self.top_processes =
            collect_top_processes(Path::new("/proc"), &mut self.prev_pid_ticks, d_total);
        if self.tick % 5 == 0 {
            self.sensors = collect_sysfs_sensors(Path::new("/sys/class/hwmon"));
            self.root_disk_used_pct = read_root_disk_used_pct();
        }
        self.tick = self.tick.wrapping_add(1);
    }
}

impl Default for LiveCollector {
    fn default() -> Self {
        Self::new()
    }
}

fn read_host_uptime_s() -> Option<f64> {
    let text = std::fs::read_to_string("/proc/uptime").ok()?;
    text.split_whitespace().next()?.parse::<f64>().ok()
}

fn query_incidents(conn: &rusqlite::Connection, limit: i64) -> Vec<IncidentRow> {
    let mut rows = Vec::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, session_id, detected_ts, last_heartbeat_ts, kind, peak_cpu_pct, peak_ram_pct,
                peak_psi_io_pct, top_process_name, summary_json
         FROM incidents ORDER BY detected_ts DESC, id DESC LIMIT ?1",
    ) else {
        return rows;
    };
    if let Ok(iter) = stmt.query_map(rusqlite::params![limit], |r| {
        let raw: String = r.get(9)?;
        let summary_json = serde_json::from_str(&raw).unwrap_or(Value::Null);
        Ok(IncidentRow {
            id: r.get(0)?,
            session_id: r.get(1)?,
            detected_ts: r.get(2)?,
            last_heartbeat_ts: r.get(3)?,
            kind: r.get(4)?,
            peak_cpu_pct: r.get(5)?,
            peak_ram_pct: r.get(6)?,
            peak_psi_io_pct: r.get(7)?,
            top_process_name: r.get(8)?,
            summary_json,
        })
    }) {
        for row in iter.flatten() {
            rows.push(row);
        }
    }
    rows
}

pub fn load_snapshot(db_path: &Path, host: &str, version: &str, live: &LiveCollector) -> TuiData {
    let mut data = TuiData {
        host: host.to_string(),
        version: version.to_string(),
        db_path: db_path.display().to_string(),
        sensors: live.sensors.clone(),
        root_disk_used_pct: live.root_disk_used_pct,
        top_processes: live.top_processes.clone(),
        host_uptime_s: read_host_uptime_s(),
        cores: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(0),
        now_ms: now_ms(),
        ..Default::default()
    };
    let conn = match open_readonly_db(db_path) {
        Ok(conn) => conn,
        Err(err) => {
            data.db_error = Some(err.to_string());
            return data;
        }
    };
    data.history = query_recent_samples(&conn, 120)
        .iter()
        .map(sample_from_value)
        .collect();
    data.latest = data.history.last().cloned();
    data.session = conn
        .query_row(
            "SELECT id, started_ts, status FROM sessions ORDER BY id DESC LIMIT 1",
            [],
            |r| {
                Ok(SessionInfo {
                    id: r.get(0)?,
                    started_ts: r.get(1)?,
                    status: r.get(2)?,
                })
            },
        )
        .ok();
    data.samples_total = conn
        .query_row("SELECT COUNT(*) FROM samples", [], |r| r.get(0))
        .unwrap_or(0);
    data.anomalies_total = conn
        .query_row("SELECT COUNT(*) FROM anomalies", [], |r| r.get(0))
        .unwrap_or(0);
    data.anomaly_ongoing = conn
        .query_row(
            "SELECT COUNT(*) FROM anomalies WHERE ended_ts IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if let Ok(mut stmt) = conn.prepare("SELECT severity, COUNT(*) FROM anomalies GROUP BY severity")
    {
        if let Ok(iter) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
        {
            for row in iter.flatten() {
                match row.0.as_str() {
                    "critical" => data.anomaly_critical = row.1,
                    "warning" => data.anomaly_warning = row.1,
                    _ => {}
                }
            }
        }
    }
    data.anomalies = query_recent_anomalies(&conn, 200);
    data.incidents_total = conn
        .query_row("SELECT COUNT(*) FROM incidents", [], |r| r.get(0))
        .unwrap_or(0);
    data.incidents = query_incidents(&conn, 8);
    data
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// UTC date/time parts: (year, month, day, hour, minute, second, day-index).
fn utc_parts(ms: i64) -> (i64, u32, u32, u32, u32, u32, i64) {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    (
        y,
        m,
        d,
        (rem / 3_600) as u32,
        ((rem % 3_600) / 60) as u32,
        (rem % 60) as u32,
        days,
    )
}

fn format_utc_hms(ms: i64) -> String {
    let (_, _, _, h, m, s, _) = utc_parts(ms);
    format!("{h:02}:{m:02}:{s:02}")
}

fn format_datetime_utc(ms: i64) -> String {
    let (y, mo, d, h, mi, s, _) = utc_parts(ms);
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC")
}

fn format_short_ts(ts_ms: i64, now_ms: i64) -> String {
    let (_, mo, d, h, mi, s, days) = utc_parts(ts_ms);
    let (_, _, _, _, _, _, now_days) = utc_parts(now_ms);
    if days == now_days {
        format!("{h:02}:{mi:02}:{s:02}")
    } else {
        format!("{mo:02}-{d:02} {h:02}:{mi:02}")
    }
}

fn format_duration(total_secs: i64) -> String {
    let s = total_secs.max(0);
    if s >= 86_400 {
        format!("{}d {}h", s / 86_400, (s % 86_400) / 3_600)
    } else if s >= 3_600 {
        format!("{}h {:02}m", s / 3_600, (s % 3_600) / 60)
    } else if s >= 60 {
        format!("{}m {:02}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

fn format_count(n: i64) -> String {
    let raw = n.abs().to_string();
    let mut out = String::new();
    for (i, ch) in raw.chars().enumerate() {
        if i > 0 && (raw.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    if n < 0 {
        format!("-{out}")
    } else {
        out
    }
}

fn severity_color(severity: &str) -> Rgb {
    match severity {
        "critical" => C_RED,
        "warning" => C_AMBER,
        _ => C_MUTED,
    }
}

fn level_color(value: f64, open: f64, critical: f64) -> Rgb {
    if value >= critical {
        C_RED
    } else if value >= open {
        C_AMBER
    } else {
        C_ACCENT
    }
}

fn kind_short(kind: &str) -> String {
    match kind {
        "cpu_spike" => "cpu".into(),
        "ram_pressure" => "ram".into(),
        "io_stall" => "io_stall".into(),
        "thermal" => "thermal".into(),
        "crypto_mining" => "mining".into(),
        "oom_kill" => "oom_kill".into(),
        "ssh_bruteforce" => "ssh_brute".into(),
        other => other.chars().take(13).collect(),
    }
}

fn anomaly_value_text(a: &AnomalyRecord) -> String {
    match a.kind.as_str() {
        "cpu_spike" | "ram_pressure" | "io_stall" => {
            format!("{:.0}% / {:.0}%", a.value, a.threshold)
        }
        "thermal" => format!("{:.0}C / {:.0}C", a.value, a.threshold),
        "crypto_mining" => "signal".into(),
        "oom_kill" | "ssh_bruteforce" => "event".into(),
        _ => format!("{:.1} / {:.1}", a.value, a.threshold),
    }
}

fn incident_kind_info(kind: &str) -> (&'static str, Rgb, &'static str) {
    match kind {
        "sudden_shutdown" => (
            "SUDDEN SHUTDOWN",
            C_RED,
            "The host rebooted or lost power without a clean daemon shutdown.",
        ),
        "daemon_terminated" => (
            "DAEMON TERMINATED",
            C_AMBER,
            "The daemon stopped reporting while the host stayed up (crash, OOM or kill).",
        ),
        _ => (
            "UNCLEAN SHUTDOWN",
            C_AMBER,
            "The previous session ended without a clean shutdown.",
        ),
    }
}

fn sparkline(values: &[f64], width: usize, min: f64, max: f64) -> Vec<char> {
    const LEVELS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let mut out = vec![' '; width];
    if width == 0 || values.is_empty() {
        return out;
    }
    let start = values.len().saturating_sub(width);
    let slice = &values[start..];
    let offset = width - slice.len();
    let span = max - min;
    for (i, v) in slice.iter().enumerate() {
        if !v.is_finite() {
            continue;
        }
        let norm = if span.abs() < 1e-9 {
            0.5
        } else {
            ((v - min) / span).clamp(0.0, 1.0)
        };
        let idx = ((norm * 7.0).round() as isize).clamp(0, 7) as usize;
        out[offset + i] = LEVELS[idx];
    }
    out
}

fn rgb_to_256(c: Rgb) -> u8 {
    const LEVELS: [u8; 6] = [0, 95, 135, 175, 215, 255];
    let nearest = |v: u8| -> usize {
        (0..6)
            .min_by_key(|&i| (LEVELS[i] as i32 - v as i32).abs())
            .unwrap_or(0)
    };
    let sq = |a: u8, b: u8| -> i32 {
        let d = a as i32 - b as i32;
        d * d
    };
    let (ri, gi, bi) = (nearest(c.0), nearest(c.1), nearest(c.2));
    let cube_idx = 16 + 36 * ri + 6 * gi + bi;
    let cube_dist = sq(c.0, LEVELS[ri]) + sq(c.1, LEVELS[gi]) + sq(c.2, LEVELS[bi]);
    let avg = ((c.0 as u32 + c.1 as u32 + c.2 as u32) / 3) as u8;
    let gray_i = (((avg as i32 - 8) + 5) / 10).clamp(0, 23) as usize;
    let gray_v = 8 + 10 * gray_i as u8;
    let gray_dist = sq(c.0, gray_v) + sq(c.1, gray_v) + sq(c.2, gray_v);
    if gray_dist < cube_dist {
        232 + gray_i as u8
    } else {
        cube_idx as u8
    }
}

// ---------------------------------------------------------------------------
// Buffer + drawing primitives
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cell {
    ch: char,
    fg: Rgb,
    bg: Rgb,
    bold: bool,
    dim: bool,
}

#[derive(Debug, Clone, Copy)]
struct Style {
    fg: Rgb,
    bg: Rgb,
    bold: bool,
    dim: bool,
}

impl Style {
    fn new(fg: Rgb, bg: Rgb) -> Self {
        Self {
            fg,
            bg,
            bold: false,
            dim: false,
        }
    }

    fn bold(self) -> Self {
        Self { bold: true, ..self }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Rect {
    x: usize,
    y: usize,
    w: usize,
    h: usize,
}

impl Rect {
    fn inner(&self) -> Rect {
        Rect {
            x: self.x + 1,
            y: self.y + 1,
            w: self.w.saturating_sub(2),
            h: self.h.saturating_sub(2),
        }
    }

    fn right(&self) -> usize {
        self.x + self.w
    }

    fn bottom(&self) -> usize {
        self.y + self.h
    }
}

struct Buffer {
    width: usize,
    height: usize,
    cells: Vec<Cell>,
}

impl Buffer {
    fn new(width: usize, height: usize) -> Self {
        let cell = Cell {
            ch: ' ',
            fg: C_INK,
            bg: C_BG,
            bold: false,
            dim: false,
        };
        Self {
            width,
            height,
            cells: vec![cell; width * height],
        }
    }

    fn put_char(&mut self, x: usize, y: usize, ch: char, st: Style) {
        if x < self.width && y < self.height {
            self.cells[y * self.width + x] = Cell {
                ch,
                fg: st.fg,
                bg: st.bg,
                bold: st.bold,
                dim: st.dim,
            };
        }
    }

    fn text(&mut self, x: usize, y: usize, max_w: usize, text: &str, st: Style) -> usize {
        if y >= self.height {
            return 0;
        }
        let mut written = 0;
        for ch in text.chars() {
            if written >= max_w {
                break;
            }
            let cx = x + written;
            if cx >= self.width {
                break;
            }
            let c = if ch.is_control() { ' ' } else { ch };
            self.cells[y * self.width + cx] = Cell {
                ch: c,
                fg: st.fg,
                bg: st.bg,
                bold: st.bold,
                dim: st.dim,
            };
            written += 1;
        }
        written
    }

    fn text_right(&mut self, right_x: usize, y: usize, max_w: usize, text: &str, st: Style) {
        let len = text.chars().count().min(max_w);
        let start = right_x.saturating_sub(len);
        self.text(start, y, len, text, st);
    }

    fn fill(&mut self, rect: Rect, bg: Rgb) {
        for y in rect.y..rect.bottom().min(self.height) {
            for x in rect.x..rect.right().min(self.width) {
                let cell = &mut self.cells[y * self.width + x];
                cell.ch = ' ';
                cell.fg = C_INK;
                cell.bg = bg;
                cell.bold = false;
                cell.dim = false;
            }
        }
    }

    /// Draws a rounded panel, fills it, and returns its inner content rect.
    fn panel(
        &mut self,
        rect: Rect,
        title: Option<&str>,
        right: Option<&str>,
        title_color: Rgb,
        border: Rgb,
    ) -> Rect {
        if rect.w < 2 || rect.h < 2 {
            return Rect {
                x: rect.x,
                y: rect.y,
                w: 0,
                h: 0,
            };
        }
        self.fill(rect, C_PANEL);
        let x0 = rect.x;
        let y0 = rect.y;
        let x1 = rect.x + rect.w - 1;
        let y1 = rect.y + rect.h - 1;
        let border_st = Style::new(border, C_PANEL);
        self.put_char(x0, y0, '╭', border_st);
        self.put_char(x1, y0, '╮', border_st);
        self.put_char(x0, y1, '╰', border_st);
        self.put_char(x1, y1, '╯', border_st);
        for x in (x0 + 1)..x1 {
            self.put_char(x, y0, '─', border_st);
            self.put_char(x, y1, '─', border_st);
        }
        for y in (y0 + 1)..y1 {
            self.put_char(x0, y, '│', border_st);
            self.put_char(x1, y, '│', border_st);
        }
        let mut used_left = 0usize;
        if let Some(t) = title {
            if rect.w > 6 {
                let label = format!(" {} ", t);
                let label: String = label.chars().take(rect.w.saturating_sub(4)).collect();
                used_left = self.text(
                    x0 + 2,
                    y0,
                    rect.w.saturating_sub(4),
                    &label,
                    Style::new(title_color, C_PANEL).bold(),
                );
            }
        }
        if let Some(r) = right {
            let avail = rect.w.saturating_sub(used_left + 6);
            if avail > 2 {
                let label = format!(" {} ", r);
                let label: String = label.chars().take(avail).collect();
                let len = label.chars().count();
                let start_x = x1.saturating_sub(1 + len);
                if start_x > x0 + 2 + used_left {
                    self.text(start_x, y0, len, &label, Style::new(C_FAINT, C_PANEL));
                }
            }
        }
        rect.inner()
    }

    #[cfg(test)]
    fn plain(&self) -> String {
        let mut out = String::with_capacity((self.width + 1) * self.height);
        for y in 0..self.height {
            for x in 0..self.width {
                out.push(self.cells[y * self.width + x].ch);
            }
            out.push('\n');
        }
        out
    }
}

fn draw_bar(
    buf: &mut Buffer,
    x: usize,
    y: usize,
    width: usize,
    pct: f64,
    color: Rgb,
    bg: Rgb,
) -> usize {
    if width == 0 || y >= buf.height {
        return 0;
    }
    let filled = ((pct.clamp(0.0, 100.0) / 100.0) * width as f64).round() as usize;
    let filled = filled.min(width);
    for i in 0..width {
        let st = if i < filled {
            Style::new(color, bg)
        } else {
            Style::new(C_BAR_EMPTY, bg)
        };
        buf.put_char(x + i, y, if i < filled { '█' } else { '░' }, st);
    }
    filled
}

// ---------------------------------------------------------------------------
// UI state + keys
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Live,
    Anomalies,
    Incident,
    Help,
}

impl Tab {
    const ALL: [Tab; 4] = [Tab::Live, Tab::Anomalies, Tab::Incident, Tab::Help];

    fn index(self) -> usize {
        match self {
            Tab::Live => 0,
            Tab::Anomalies => 1,
            Tab::Incident => 2,
            Tab::Help => 3,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Tab::Live => "Live",
            Tab::Anomalies => "Anomalies",
            Tab::Incident => "Incident",
            Tab::Help => "Help",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Quit,
    NextTab,
    PrevTab,
    Tab(Tab),
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    Refresh,
    TogglePause,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyResult {
    None,
    Redraw,
    Refresh,
    Quit,
}

#[derive(Debug, Clone)]
pub struct UiState {
    pub tab: Tab,
    pub anomaly_scroll: usize,
    pub paused: bool,
    pub tick: u64,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            tab: Tab::Live,
            anomaly_scroll: 0,
            paused: false,
            tick: 0,
        }
    }
}

fn visible_anomaly_rows(height: usize) -> usize {
    // content height = height - 5; panel inner = content - 2; summary + header = 2.
    height.saturating_sub(9).max(1)
}

pub fn parse_key_bytes(bytes: &[u8]) -> Vec<Key> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'\t' => {
                out.push(Key::NextTab);
                i += 1;
            }
            0x03 => {
                out.push(Key::Quit);
                i += 1;
            }
            0x1b => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'[' {
                    let mut j = i + 2;
                    while j < bytes.len() && !(0x40..=0x7e).contains(&bytes[j]) {
                        j += 1;
                    }
                    if j < bytes.len() {
                        let seq = &bytes[i + 2..=j];
                        let key = match seq {
                            b"A" => Some(Key::Up),
                            b"B" => Some(Key::Down),
                            b"Z" => Some(Key::PrevTab),
                            b"H" => Some(Key::Home),
                            b"F" => Some(Key::End),
                            b"5~" => Some(Key::PageUp),
                            b"6~" => Some(Key::PageDown),
                            _ => None,
                        };
                        out.extend(key);
                        i = j + 1;
                    } else {
                        out.push(Key::Quit);
                        i = bytes.len();
                    }
                } else if i + 1 == bytes.len() {
                    out.push(Key::Quit);
                    i += 1;
                } else {
                    i += 2;
                }
            }
            b'q' | b'Q' => {
                out.push(Key::Quit);
                i += 1;
            }
            b'1' => {
                out.push(Key::Tab(Tab::Live));
                i += 1;
            }
            b'2' => {
                out.push(Key::Tab(Tab::Anomalies));
                i += 1;
            }
            b'3' => {
                out.push(Key::Tab(Tab::Incident));
                i += 1;
            }
            b'4' | b'?' | b'h' | b'H' => {
                out.push(Key::Tab(Tab::Help));
                i += 1;
            }
            b'p' | b'P' | b' ' => {
                out.push(Key::TogglePause);
                i += 1;
            }
            b'r' | b'R' => {
                out.push(Key::Refresh);
                i += 1;
            }
            b'j' | b'J' => {
                out.push(Key::Down);
                i += 1;
            }
            b'k' | b'K' => {
                out.push(Key::Up);
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    out
}

pub fn handle_key(
    state: &mut UiState,
    data: &TuiData,
    key: Key,
    _width: usize,
    height: usize,
) -> KeyResult {
    match key {
        Key::Quit => KeyResult::Quit,
        Key::NextTab => {
            state.tab = Tab::ALL[(state.tab.index() + 1) % Tab::ALL.len()];
            KeyResult::Redraw
        }
        Key::PrevTab => {
            state.tab = Tab::ALL[(state.tab.index() + Tab::ALL.len() - 1) % Tab::ALL.len()];
            KeyResult::Redraw
        }
        Key::Tab(tab) => {
            state.tab = tab;
            KeyResult::Redraw
        }
        Key::TogglePause => {
            state.paused = !state.paused;
            KeyResult::Redraw
        }
        Key::Refresh => KeyResult::Refresh,
        Key::Up | Key::Down | Key::PageUp | Key::PageDown | Key::Home | Key::End => {
            if state.tab == Tab::Anomalies {
                let rows = visible_anomaly_rows(height);
                let max_scroll = data.anomalies.len().saturating_sub(rows);
                let next = match key {
                    Key::Up => state.anomaly_scroll.saturating_sub(1),
                    Key::Down => state.anomaly_scroll.saturating_add(1),
                    Key::PageUp => state.anomaly_scroll.saturating_sub(rows),
                    Key::PageDown => state.anomaly_scroll.saturating_add(rows),
                    Key::Home => 0,
                    Key::End => max_scroll,
                    _ => state.anomaly_scroll,
                };
                state.anomaly_scroll = next.min(max_scroll);
                KeyResult::Redraw
            } else {
                KeyResult::None
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Frame composition
// ---------------------------------------------------------------------------

fn content_area(width: usize, height: usize) -> Rect {
    Rect {
        x: 1,
        y: 3,
        w: width.saturating_sub(2),
        h: height.saturating_sub(5),
    }
}

fn distribute(total: usize, parts: usize, gap: usize) -> Vec<usize> {
    if parts == 0 {
        return Vec::new();
    }
    let avail = total.saturating_sub(gap * (parts - 1));
    let base = avail / parts;
    let extra = avail % parts;
    (0..parts).map(|i| base + usize::from(i < extra)).collect()
}

fn draw_top(buf: &mut Buffer, data: &TuiData, ui: &UiState) {
    let w = buf.width;
    if w < 20 {
        return;
    }
    // Brand on the left.
    buf.text(1, 0, 2, "▌", Style::new(C_ACCENT, C_BG).bold());
    let used = 2 + buf.text(2, 0, 14, "BlackBox", Style::new(C_INK, C_BG).bold());
    if w > used + 30 {
        buf.text(
            used + 2,
            0,
            24,
            "VPS FLIGHT RECORDER",
            Style::new(C_FAINT, C_BG),
        );
    }

    // Status on the right.
    let sample_age_ms = data
        .latest
        .as_ref()
        .map(|s| (data.now_ms - s.ts).max(0))
        .unwrap_or(i64::MAX);
    let stale = sample_age_ms > 5_000;
    let (dot_color, status_text) = if ui.paused {
        (C_AMBER, " PAUSED".to_string())
    } else if data.latest.is_none() {
        (C_FAINT, " NO DATA".to_string())
    } else if stale {
        (C_AMBER, format!(" STALE {}s", sample_age_ms / 1000))
    } else {
        let pulse = if ui.tick % 2 == 0 {
            C_ACCENT
        } else {
            Rgb(24, 120, 92)
        };
        (pulse, " LIVE 1 Hz".to_string())
    };
    let host = data.host.as_str();
    let clock = format!("{} UTC", format_utc_hms(data.now_ms));
    let ver = format!("v{}", data.version);
    let tail = format!("{host}  ·  {ver}  ·  {clock}");
    let tail_len = tail.chars().count();
    let available_right = w.saturating_sub(used + 6);
    if available_right > tail_len + 14 {
        let start = w.saturating_sub(1 + tail_len + 3 + status_text.chars().count() + 2);
        let mut x = start.max(used + 4);
        x += buf.text(x, 0, 1, "●", Style::new(dot_color, C_BG));
        x += buf.text(
            x,
            0,
            status_text.chars().count(),
            &status_text,
            Style::new(C_MUTED, C_BG),
        );
        buf.text(x + 2, 0, tail_len, &tail, Style::new(C_FAINT, C_BG));
    } else {
        buf.text_right(
            w - 1,
            0,
            w / 2,
            &format!("{host} · {ver}"),
            Style::new(C_FAINT, C_BG),
        );
    }

    // Tabs row.
    let mut x = 1usize;
    for (i, tab) in Tab::ALL.iter().enumerate() {
        let mut label = format!(" {} {}", i + 1, tab.label());
        if *tab == Tab::Anomalies && data.anomalies_total > 0 {
            label.push_str(&format!(" ({})", data.anomalies_total));
        }
        label.push(' ');
        let st = if *tab == ui.tab {
            Style::new(C_BG, C_ACCENT).bold()
        } else {
            Style::new(C_MUTED, C_BG)
        };
        x += buf.text(x, 1, label.chars().count(), &label, st);
        x += 1;
    }
    // Rule under the header.
    for xx in 1..w.saturating_sub(1) {
        buf.put_char(xx, 2, '─', Style::new(C_LINE, C_BG));
    }
}

fn draw_footer(buf: &mut Buffer, data: &TuiData, ui: &UiState) {
    let w = buf.width;
    let h = buf.height;
    if h < 2 || w < 20 {
        return;
    }
    for xx in 1..w.saturating_sub(1) {
        buf.put_char(xx, h - 2, '─', Style::new(C_LINE, C_BG));
    }
    let hints = if ui.tab == Tab::Anomalies {
        "Tab / 1-4 view  ·  j/k / ↑↓ scroll  ·  PgUp PgDn page  ·  p pause  ·  r refresh  ·  q quit"
    } else {
        "Tab / 1-4 view  ·  p pause  ·  r refresh  ·  q quit"
    };
    let used = buf.text(
        1,
        h - 1,
        w.saturating_sub(24),
        hints,
        Style::new(C_FAINT, C_BG),
    );
    if let Some(latest) = &data.latest {
        let age = (data.now_ms - latest.ts).max(0) as f64 / 1000.0;
        let right = if ui.paused {
            "paused · p to resume".to_string()
        } else if age > 5.0 {
            format!("sample {:.1}s old", age)
        } else {
            format!("sample {:.1}s ago", age)
        };
        let color = if age > 5.0 && !ui.paused {
            C_AMBER
        } else {
            C_FAINT
        };
        if w > used + right.chars().count() + 8 {
            buf.text_right(
                w - 1,
                h - 1,
                right.chars().count(),
                &right,
                Style::new(color, C_BG),
            );
        }
    }
}

fn centered_rect(area: Rect, width: usize, height: usize) -> Rect {
    let w = width.min(area.w);
    let h = height.min(area.h);
    Rect {
        x: area.x + (area.w.saturating_sub(w)) / 2,
        y: area.y + (area.h.saturating_sub(h)) / 2,
        w,
        h,
    }
}

fn draw_waiting(buf: &mut Buffer, data: &TuiData, area: Rect) {
    let rect = centered_rect(area, 76, 10);
    let inner = buf.panel(rect, Some("WAITING FOR TELEMETRY"), None, C_AMBER, C_LINE);
    if inner.h < 4 {
        return;
    }
    let x = inner.x + 2;
    let w = inner.w.saturating_sub(4);
    buf.text(
        x,
        inner.y,
        w,
        "No 1 Hz samples yet in the database.",
        Style::new(C_INK, C_PANEL).bold(),
    );
    buf.text(
        x,
        inner.y + 1,
        w,
        "Start the daemon (blackboxd) and keep it running; this view refreshes each second.",
        Style::new(C_MUTED, C_PANEL),
    );
    buf.text(
        x,
        inner.y + 2,
        w,
        &format!("DB: {}", data.db_path),
        Style::new(C_FAINT, C_PANEL),
    );
    if let Some(err) = &data.db_error {
        buf.text(
            x,
            inner.y + 3,
            w,
            &format!("DB error: {err}"),
            Style::new(C_RED, C_PANEL),
        );
    } else if let Some(session) = &data.session {
        buf.text(
            x,
            inner.y + 4,
            w,
            &format!("Session #{} · {}", session.id, session.status),
            Style::new(C_FAINT, C_PANEL),
        );
    }
}

fn kpi_card(
    buf: &mut Buffer,
    rect: Rect,
    title: &str,
    value: &str,
    value_color: Rgb,
    sub: &str,
    bar: Option<(f64, Rgb)>,
) {
    let inner = buf.panel(rect, Some(title), None, C_MUTED, C_LINE);
    if inner.w < 4 || inner.h < 3 {
        return;
    }
    let w = inner.w.saturating_sub(2);
    buf.text(
        inner.x + 1,
        inner.y,
        w,
        value,
        Style::new(value_color, C_PANEL).bold(),
    );
    buf.text(
        inner.x + 1,
        inner.y + 1,
        w,
        sub,
        Style::new(C_MUTED, C_PANEL),
    );
    if let Some((pct, color)) = bar {
        if inner.h >= 4 {
            draw_bar(
                buf,
                inner.x + 1,
                inner.y + inner.h - 1,
                w,
                pct,
                color,
                C_PANEL,
            );
        }
    }
}

fn spark_box(
    buf: &mut Buffer,
    rect: Rect,
    title: &str,
    values: &[f64],
    min: f64,
    max: f64,
    color: Rgb,
    stats: &str,
    sub: &str,
) {
    let right = format!("{} pts", values.len());
    let inner = buf.panel(rect, Some(title), Some(&right), C_MUTED, C_LINE);
    if inner.w < 6 || inner.h < 2 {
        return;
    }
    let usable = inner.w.saturating_sub(2);
    let chars = sparkline(values, usable, min, max);
    for (i, ch) in chars.iter().enumerate() {
        if *ch == ' ' {
            continue;
        }
        buf.put_char(inner.x + 1 + i, inner.y, *ch, Style::new(color, C_PANEL));
    }
    if inner.h >= 2 {
        buf.text(
            inner.x + 1,
            inner.y + 1,
            usable,
            stats,
            Style::new(C_INK, C_PANEL),
        );
    }
    if inner.h >= 3 {
        buf.text(
            inner.x + 1,
            inner.y + 2,
            usable,
            sub,
            Style::new(C_FAINT, C_PANEL),
        );
    }
}

fn draw_live(buf: &mut Buffer, data: &TuiData, _ui: &UiState, area: Rect) {
    let Some(latest) = data.latest.as_ref() else {
        draw_waiting(buf, data, area);
        return;
    };
    let mut y = area.y;

    // --- KPI cards ---
    let kpi_h = 6usize;
    let widths = distribute(area.w, 5, 1);
    let mut x = area.x;
    let cpu_color = level_color(
        latest.cpu_pct,
        ANOMALY_OPEN_THRESHOLD,
        ANOMALY_CRITICAL_THRESHOLD,
    );
    let cpu_sub = if data.cores > 0 {
        format!("load1 {:.2} · {} cores", latest.load1, data.cores)
    } else {
        format!("load1 {:.2}", latest.load1)
    };
    kpi_card(
        buf,
        Rect {
            x,
            y,
            w: widths[0],
            h: kpi_h,
        },
        "CPU",
        &format!("{:.1}%", latest.cpu_pct),
        cpu_color,
        &cpu_sub,
        Some((latest.cpu_pct, cpu_color)),
    );
    x += widths[0] + 1;
    let ram_color = level_color(
        latest.ram_pct,
        ANOMALY_OPEN_THRESHOLD,
        ANOMALY_CRITICAL_THRESHOLD,
    );
    let ram_sub = format!(
        "{:.1} / {:.1} GB",
        latest.ram_used_mb / 1024.0,
        latest.ram_total_mb / 1024.0
    );
    kpi_card(
        buf,
        Rect {
            x,
            y,
            w: widths[1],
            h: kpi_h,
        },
        "RAM",
        &format!("{:.1}%", latest.ram_pct),
        ram_color,
        &ram_sub,
        Some((latest.ram_pct, ram_color)),
    );
    x += widths[1] + 1;
    let psi_vals = [latest.psi_cpu_pct, latest.psi_mem_pct, latest.psi_io_pct];
    if psi_vals.iter().any(Option::is_some) {
        let psi_max = psi_vals.iter().flatten().copied().fold(0.0_f64, f64::max);
        let psi_color = level_color(
            psi_max,
            IO_STALL_OPEN_THRESHOLD,
            IO_STALL_CRITICAL_THRESHOLD,
        );
        let fmt_opt = |v: Option<f64>| v.map(|x| format!("{x:.1}")).unwrap_or_else(|| "-".into());
        let sub = format!(
            "c {} · m {} · io {}",
            fmt_opt(latest.psi_cpu_pct),
            fmt_opt(latest.psi_mem_pct),
            fmt_opt(latest.psi_io_pct)
        );
        kpi_card(
            buf,
            Rect {
                x,
                y,
                w: widths[2],
                h: kpi_h,
            },
            "PRESSURE · PSI",
            &format!("{psi_max:.1}%"),
            psi_color,
            &sub,
            Some((psi_max, psi_color)),
        );
    } else {
        kpi_card(
            buf,
            Rect {
                x,
                y,
                w: widths[2],
                h: kpi_h,
            },
            "PRESSURE · PSI",
            "n/a",
            C_MUTED,
            "kernel without PSI",
            None,
        );
    }
    x += widths[2] + 1;
    let disk_total = latest.disk_total_mb_s();
    let disk_peak = data
        .history
        .iter()
        .map(SampleRow::disk_total_mb_s)
        .fold(1.0_f64, f64::max);
    kpi_card(
        buf,
        Rect {
            x,
            y,
            w: widths[3],
            h: kpi_h,
        },
        "DISK I/O",
        &format!("{disk_total:.2} MB/s"),
        C_CYAN,
        &format!(
            "R {:.2} · W {:.2} MB/s",
            latest.disk_read_mb_s, latest.disk_write_mb_s
        ),
        Some(((disk_total / disk_peak) * 100.0, C_CYAN)),
    );
    x += widths[3] + 1;
    let temp = data.sensors.cpu_temp_c.or(data.sensors.nvme_temp_c);
    let temp_color = temp
        .map(|t| level_color(t, THERMAL_OPEN_THRESHOLD, THERMAL_CRITICAL_THRESHOLD))
        .unwrap_or(C_MUTED);
    let temp_value = temp
        .map(|t| format!("{t:.0}°C"))
        .unwrap_or_else(|| "n/a".into());
    let mut sensor_sub = match (data.sensors.cpu_temp_c, data.sensors.nvme_temp_c) {
        (Some(_), Some(n)) | (None, Some(n)) => format!("NVMe {n:.0}°C"),
        _ => "no hwmon".into(),
    };
    if let Some(root) = data.root_disk_used_pct {
        sensor_sub.push_str(&format!(" · root {root:.0}%"));
    }
    let root_bar = data
        .root_disk_used_pct
        .map(|r| (r, level_color(r, 85.0, 92.0)));
    kpi_card(
        buf,
        Rect {
            x,
            y,
            w: widths[4],
            h: kpi_h,
        },
        "TEMP · ROOT DISK",
        &temp_value,
        temp_color,
        &sensor_sub,
        root_bar,
    );
    y += kpi_h;

    // --- Sparkline charts ---
    let chart_h = 5usize;
    if area.bottom().saturating_sub(y) > chart_h + 4 {
        let widths = distribute(area.w, 3, 1);
        let mut x = area.x;
        let cpu_vals: Vec<f64> = data.history.iter().map(|s| s.cpu_pct).collect();
        let ram_vals: Vec<f64> = data.history.iter().map(|s| s.ram_pct).collect();
        let disk_vals: Vec<f64> = data
            .history
            .iter()
            .map(SampleRow::disk_total_mb_s)
            .collect();
        let avg = |vals: &[f64]| -> f64 {
            if vals.is_empty() {
                0.0
            } else {
                vals.iter().sum::<f64>() / vals.len() as f64
            }
        };
        let peak = |vals: &[f64]| vals.iter().cloned().fold(0.0_f64, f64::max);
        let cpu_avg = avg(&cpu_vals);
        let cpu_peak = peak(&cpu_vals);
        spark_box(
            buf,
            Rect {
                x,
                y,
                w: widths[0],
                h: chart_h,
            },
            "CPU % · HISTORY",
            &cpu_vals,
            0.0,
            100.0,
            C_ACCENT,
            &format!(
                "now {:.1}% · avg {:.1}% · peak {:.1}%",
                latest.cpu_pct, cpu_avg, cpu_peak
            ),
            &format!(
                "alert {:.0}% · critical {:.0}%",
                ANOMALY_OPEN_THRESHOLD, ANOMALY_CRITICAL_THRESHOLD
            ),
        );
        x += widths[0] + 1;
        let ram_avg = avg(&ram_vals);
        let ram_peak = peak(&ram_vals);
        spark_box(
            buf,
            Rect {
                x,
                y,
                w: widths[1],
                h: chart_h,
            },
            "RAM % · HISTORY",
            &ram_vals,
            0.0,
            100.0,
            C_CYAN,
            &format!(
                "now {:.1}% · avg {:.1}% · peak {:.1}%",
                latest.ram_pct, ram_avg, ram_peak
            ),
            &format!(
                "used {:.1} GB of {:.1} GB",
                latest.ram_used_mb / 1024.0,
                latest.ram_total_mb / 1024.0
            ),
        );
        x += widths[1] + 1;
        let disk_chart_max = (peak(&disk_vals) * 1.15).max(1.0);
        spark_box(
            buf,
            Rect {
                x,
                y,
                w: widths[2],
                h: chart_h,
            },
            "DISK I/O · MB/s",
            &disk_vals,
            0.0,
            disk_chart_max,
            C_VIOLET,
            &format!(
                "now {:.2} MB/s · peak {:.2} MB/s",
                disk_total,
                peak(&disk_vals)
            ),
            &format!(
                "read {:.2} · write {:.2} MB/s",
                latest.disk_read_mb_s, latest.disk_write_mb_s
            ),
        );
        y += chart_h;
    }

    // --- Bottom: anomalies (left) + top processes & system (right) ---
    let bottom_h = area.bottom().saturating_sub(y);
    if bottom_h < 4 {
        return;
    }
    let right_w = ((area.w * 42) / 100).max(40).min(area.w.saturating_sub(30));
    let left_w = area.w.saturating_sub(right_w + 1);

    let left_rect = Rect {
        x: area.x,
        y,
        w: left_w,
        h: bottom_h,
    };
    let left_inner = buf.panel(
        left_rect,
        Some("RECENT ANOMALIES"),
        Some(&format!("{} total", format_count(data.anomalies_total))),
        C_MUTED,
        C_LINE,
    );
    if data.anomalies.is_empty() {
        if left_inner.h >= 2 {
            let dot = buf.text(
                left_inner.x + 1,
                left_inner.y + 1,
                2,
                "● ",
                Style::new(C_ACCENT, C_PANEL),
            );
            buf.text(
                left_inner.x + 1 + dot,
                left_inner.y + 1,
                left_inner.w.saturating_sub(4),
                "No anomalies recorded — all clear.",
                Style::new(C_MUTED, C_PANEL),
            );
        }
    } else {
        let rows = left_inner.h.saturating_sub(1).min(40);
        for (i, a) in data.anomalies.iter().take(rows).enumerate() {
            let yy = left_inner.y + i;
            let sev = severity_color(&a.severity);
            let mut xx = left_inner.x + 1;
            let max_x = left_inner.right().saturating_sub(1);
            xx += buf.text(xx, yy, 2, "● ", Style::new(sev, C_PANEL));
            let time = format_short_ts(a.ts, data.now_ms);
            xx += buf.text(xx, yy, 9, &time, Style::new(C_FAINT, C_PANEL));
            xx += buf.text(xx, yy, 2, "  ", Style::new(C_FAINT, C_PANEL));
            let label = if a.severity == "critical" {
                "CRIT"
            } else {
                "WARN"
            };
            xx += buf.text(xx, yy, 5, label, Style::new(sev, C_PANEL).bold());
            xx += buf.text(xx, yy, 2, "  ", Style::new(C_FAINT, C_PANEL));
            let kind = format!("{:<9}", kind_short(&a.kind));
            xx += buf.text(xx, yy, 10, &kind, Style::new(C_MUTED, C_PANEL));
            xx += buf.text(xx, yy, 1, " ", Style::new(C_FAINT, C_PANEL));
            let remaining = max_x.saturating_sub(xx);
            let mut msg = a.message.clone();
            if let Some(proc) = &a.top_process_name {
                msg.push_str(&format!(" [{proc}]"));
            }
            buf.text(xx, yy, remaining, &msg, Style::new(C_INK, C_PANEL));
        }
    }

    let top_h = 7usize.min(bottom_h);
    let top_rect = Rect {
        x: area.x + left_w + 1,
        y,
        w: right_w,
        h: top_h,
    };
    let top_inner = buf.panel(
        top_rect,
        Some("TOP PROCESSES · LIVE"),
        Some("/proc"),
        C_MUTED,
        C_LINE,
    );
    if data.top_processes.is_empty() {
        buf.text(
            top_inner.x + 1,
            top_inner.y,
            top_inner.w.saturating_sub(2),
            "sampling /proc ...",
            Style::new(C_FAINT, C_PANEL),
        );
    } else {
        let max_rows = top_inner.h.min(data.top_processes.len());
        let top_cpu = data
            .top_processes
            .iter()
            .map(|p| p.cpu_pct)
            .fold(0.0_f64, f64::max)
            .max(0.1);
        for (i, p) in data.top_processes.iter().take(max_rows).enumerate() {
            let yy = top_inner.y + i;
            let rank = format!("{}", i + 1);
            let mut xx = top_inner.x + 1;
            xx += buf.text(xx, yy, 2, &rank, Style::new(C_FAINT, C_PANEL).bold());
            xx += buf.text(xx, yy, 2, "  ", Style::new(C_FAINT, C_PANEL));
            let name = format!("{:<14}", p.name.chars().take(14).collect::<String>());
            xx += buf.text(xx, yy, 15, &name, Style::new(C_INK, C_PANEL));
            xx += buf.text(xx, yy, 1, " ", Style::new(C_FAINT, C_PANEL));
            let pid = format!("{:>6}", p.pid);
            xx += buf.text(xx, yy, 7, &pid, Style::new(C_FAINT, C_PANEL));
            xx += buf.text(xx, yy, 2, "  ", Style::new(C_FAINT, C_PANEL));
            let cpu_text = format!("{:>5.1}%", p.cpu_pct);
            let right_space = top_inner.right().saturating_sub(2);
            let bar_w = right_space
                .saturating_sub(xx + cpu_text.chars().count() + 2)
                .min(10);
            if bar_w >= 2 {
                let relative = (p.cpu_pct / top_cpu) * 100.0;
                draw_bar(buf, xx, yy, bar_w, relative, C_ACCENT, C_PANEL);
                xx += bar_w + 1;
            }
            buf.text(
                xx,
                yy,
                cpu_text.chars().count(),
                &cpu_text,
                Style::new(C_ACCENT, C_PANEL).bold(),
            );
        }
    }

    if bottom_h > top_h {
        let sys_rect = Rect {
            x: area.x + left_w + 1,
            y: y + top_h,
            w: right_w,
            h: bottom_h - top_h,
        };
        let inner = buf.panel(sys_rect, Some("SYSTEM"), None, C_MUTED, C_LINE);
        let mut rows: Vec<(String, String, Rgb)> = Vec::new();
        if let Some(session) = &data.session {
            let status_color = match session.status.as_str() {
                "ACTIVE" => C_ACCENT,
                "CLEAN_SHUTDOWN" => C_CYAN,
                "POSTMORTEM" => C_AMBER,
                _ => C_MUTED,
            };
            rows.push((
                "Session".into(),
                format!("#{} · {}", session.id, session.status),
                status_color,
            ));
            rows.push((
                "Started".into(),
                format!(
                    "{} ago · {} UTC",
                    format_duration((data.now_ms - session.started_ts) / 1000),
                    format_utc_hms(session.started_ts)
                ),
                C_INK,
            ));
        }
        if let Some(up) = data.host_uptime_s {
            rows.push(("Uptime".into(), format_duration(up as i64), C_INK));
        }
        rows.push((
            "Samples".into(),
            format!("{} · 1 Hz · 24 h buffer", format_count(data.samples_total)),
            C_INK,
        ));
        rows.push((
            "Anomalies".into(),
            format!(
                "{} recorded · {} ongoing",
                format_count(data.anomalies_total),
                data.anomaly_ongoing
            ),
            if data.anomaly_ongoing > 0 {
                C_AMBER
            } else {
                C_INK
            },
        ));
        if let Some(inc) = data.incidents.first() {
            rows.push((
                "Incident".into(),
                format!(
                    "#{} {} · {} ago",
                    inc.id,
                    inc.kind,
                    format_duration((data.now_ms - inc.detected_ts) / 1000)
                ),
                C_AMBER,
            ));
        } else {
            rows.push(("Incident".into(), "none recorded".into(), C_MUTED));
        }
        rows.push((
            "Thresholds".into(),
            format!(
                "CPU/RAM {:.0}% · IO {:.0}% · {:.0}°C",
                ANOMALY_OPEN_THRESHOLD, IO_STALL_OPEN_THRESHOLD, THERMAL_OPEN_THRESHOLD
            ),
            C_MUTED,
        ));
        rows.push((
            "Critical".into(),
            format!(
                "{:.0}% / {:.0}% / {:.0}% · {:.0}°C",
                ANOMALY_CRITICAL_THRESHOLD,
                IO_STALL_CRITICAL_THRESHOLD,
                IO_STALL_CRITICAL_THRESHOLD,
                THERMAL_CRITICAL_THRESHOLD
            ),
            C_FAINT,
        ));
        rows.push(("Database".into(), data.db_path.clone(), C_FAINT));
        rows.push(("Refresh".into(), "every 1 s · p pauses".into(), C_MUTED));
        for (i, (label, value, color)) in rows.into_iter().enumerate() {
            if i >= inner.h {
                break;
            }
            let yy = inner.y + i;
            buf.text(inner.x + 1, yy, 11, &label, Style::new(C_FAINT, C_PANEL));
            buf.text(
                inner.x + 13,
                yy,
                inner.w.saturating_sub(14),
                &value,
                Style::new(color, C_PANEL),
            );
        }
    }
}

fn draw_anomalies(buf: &mut Buffer, data: &TuiData, ui: &UiState, area: Rect) {
    let title = format!(
        "ANOMALIES · {} recorded",
        format_count(data.anomalies_total)
    );
    let rows = visible_anomaly_rows(buf.height);
    let total = data.anomalies.len();
    let start = ui.anomaly_scroll.min(total.saturating_sub(rows));
    let end = (start + rows).min(total);
    let right = if total > 0 {
        format!("showing {}-{} of {}", start + 1, end, total)
    } else {
        String::new()
    };
    let inner = buf.panel(area, Some(&title), Some(&right), C_MUTED, C_LINE);
    if inner.h < 3 {
        return;
    }
    let cx = inner.x + 1;
    let cw = inner.w.saturating_sub(2);
    let summary = format!(
        "{} critical · {} warning · {} ongoing   (retention: anomalies kept 7 days)",
        data.anomaly_critical, data.anomaly_warning, data.anomaly_ongoing
    );
    buf.text(cx, inner.y, cw, &summary, Style::new(C_MUTED, C_PANEL));

    let content_w = cw as isize;
    let time_w = 14usize;
    let sev_w = 5usize;
    let kind_w = 13usize;
    let val_w = 13usize;
    let proc_w = 14usize;
    let state_w = 6usize;
    let gap = 2usize;
    let fixed = time_w + sev_w + kind_w + val_w + proc_w + state_w + gap * 5 + gap * 2;
    let msg_w = (content_w - fixed as isize).max(10) as usize;
    let x_time = cx;
    let x_sev = x_time + time_w + gap;
    let x_kind = x_sev + sev_w + gap;
    let x_val = x_kind + kind_w + gap;
    let x_proc = x_val + val_w + gap;
    let x_msg = x_proc + proc_w + gap;
    let x_state = (cx + cw).saturating_sub(state_w);

    let header_y = inner.y + 1;
    let header_st = Style::new(C_FAINT, C_PANEL).bold();
    buf.text(x_time, header_y, time_w, "TIME", header_st);
    buf.text(x_sev, header_y, sev_w, "SEV", header_st);
    buf.text(x_kind, header_y, kind_w, "KIND", header_st);
    buf.text(x_val, header_y, val_w, "VALUE / THR", header_st);
    buf.text(x_proc, header_y, proc_w, "PROCESS", header_st);
    buf.text(x_msg, header_y, msg_w, "MESSAGE", header_st);
    buf.text(x_state, header_y, state_w, "STATE", header_st);

    let list_top = inner.y + 2;
    let list_rows = inner.h.saturating_sub(2);
    if total == 0 {
        buf.text(
            cx,
            list_top + 1,
            cw,
            "No anomalies recorded. All clear.",
            Style::new(C_MUTED, C_PANEL),
        );
        return;
    }
    for (i, a) in data
        .anomalies
        .iter()
        .skip(start)
        .take(list_rows.min(end.saturating_sub(start)))
        .enumerate()
    {
        let yy = list_top + i;
        let row_bg = if i % 2 == 0 { C_PANEL } else { C_PANEL_ALT };
        buf.fill(
            Rect {
                x: cx,
                y: yy,
                w: cw,
                h: 1,
            },
            row_bg,
        );
        let sev = severity_color(&a.severity);
        let time = format_short_ts(a.ts, data.now_ms);
        buf.text(x_time, yy, time_w, &time, Style::new(C_FAINT, row_bg));
        let sev_label = if a.severity == "critical" {
            "CRIT"
        } else {
            "WARN"
        };
        buf.text(x_sev, yy, sev_w, sev_label, Style::new(sev, row_bg).bold());
        buf.text(
            x_kind,
            yy,
            kind_w,
            &kind_short(&a.kind),
            Style::new(C_MUTED, row_bg),
        );
        let value_text = anomaly_value_text(a);
        buf.text(x_val, yy, val_w, &value_text, Style::new(C_INK, row_bg));
        let proc = a.top_process_name.clone().unwrap_or_else(|| "-".into());
        buf.text(x_proc, yy, proc_w, &proc, Style::new(C_CYAN, row_bg));
        buf.text(x_msg, yy, msg_w, &a.message, Style::new(C_INK, row_bg));
        if a.ended_ts.is_none() {
            buf.text(
                x_state,
                yy,
                state_w,
                "● live",
                Style::new(sev, row_bg).bold(),
            );
        } else {
            buf.text(x_state, yy, state_w, "ended", Style::new(C_FAINT, row_bg));
        }
    }
}

fn draw_incident(buf: &mut Buffer, data: &TuiData, area: Rect) {
    if data.incidents.is_empty() {
        let inner = buf.panel(area, Some("POST-MORTEM"), None, C_MUTED, C_LINE);
        let cy = inner.y + inner.h / 3;
        let cx = inner.x + 2;
        let w = inner.w.saturating_sub(4);
        buf.text(
            cx,
            cy,
            w,
            "No incidents recorded.",
            Style::new(C_INK, C_PANEL).bold(),
        );
        buf.text(
            cx,
            cy + 1,
            w,
            "Every daemon session has ended cleanly so far. An unclean exit is preserved here automatically.",
            Style::new(C_MUTED, C_PANEL),
        );
        return;
    }
    let inc = &data.incidents[0];
    let hero_h = 6usize;
    let hero = Rect {
        x: area.x,
        y: area.y,
        w: area.w,
        h: hero_h,
    };
    let right_tag = format!("incident #{}", inc.id);
    let inner = buf.panel(
        hero,
        Some("LATEST INCIDENT"),
        Some(&right_tag),
        C_MUTED,
        C_LINE,
    );
    let (label, color, blurb) = incident_kind_info(&inc.kind);
    let text_w = inner.w.saturating_sub(2);
    buf.text(
        inner.x + 1,
        inner.y,
        text_w,
        label,
        Style::new(color, C_PANEL).bold(),
    );
    let ago = format_duration((data.now_ms - inc.detected_ts) / 1000);
    buf.text_right(
        inner.right().saturating_sub(2),
        inner.y,
        30,
        &format!("{ago} ago"),
        Style::new(C_FAINT, C_PANEL),
    );
    buf.text(
        inner.x + 1,
        inner.y + 1,
        text_w,
        blurb,
        Style::new(C_MUTED, C_PANEL),
    );
    let silent = (inc.detected_ts - inc.last_heartbeat_ts).max(0) / 1000;
    buf.text(
        inner.x + 1,
        inner.y + 2,
        text_w,
        &format!(
            "Session #{} · last heartbeat {} UTC · silent for {}",
            inc.session_id,
            format_utc_hms(inc.last_heartbeat_ts),
            format_duration(silent)
        ),
        Style::new(C_INK, C_PANEL),
    );
    buf.text(
        inner.x + 1,
        inner.y + 3,
        text_w,
        &format!("Detected {}", format_datetime_utc(inc.detected_ts)),
        Style::new(C_FAINT, C_PANEL),
    );

    let mut y = area.y + hero_h;
    let kpi_h = 5usize;
    let widths = distribute(area.w, 4, 1);
    let mut x = area.x;
    let cpu_color = level_color(
        inc.peak_cpu_pct,
        ANOMALY_OPEN_THRESHOLD,
        ANOMALY_CRITICAL_THRESHOLD,
    );
    kpi_card(
        buf,
        Rect {
            x,
            y,
            w: widths[0],
            h: kpi_h,
        },
        "PEAK CPU",
        &format!("{:.1}%", inc.peak_cpu_pct),
        cpu_color,
        "in the frozen window",
        Some((inc.peak_cpu_pct, cpu_color)),
    );
    x += widths[0] + 1;
    let ram_color = level_color(
        inc.peak_ram_pct,
        ANOMALY_OPEN_THRESHOLD,
        ANOMALY_CRITICAL_THRESHOLD,
    );
    kpi_card(
        buf,
        Rect {
            x,
            y,
            w: widths[1],
            h: kpi_h,
        },
        "PEAK RAM",
        &format!("{:.1}%", inc.peak_ram_pct),
        ram_color,
        "in the frozen window",
        Some((inc.peak_ram_pct, ram_color)),
    );
    x += widths[1] + 1;
    if let Some(psi) = inc.peak_psi_io_pct {
        let psi_color = level_color(psi, IO_STALL_OPEN_THRESHOLD, IO_STALL_CRITICAL_THRESHOLD);
        kpi_card(
            buf,
            Rect {
                x,
                y,
                w: widths[2],
                h: kpi_h,
            },
            "PEAK PSI IO",
            &format!("{psi:.1}%"),
            psi_color,
            "I/O pressure",
            Some((psi, psi_color)),
        );
    } else {
        kpi_card(
            buf,
            Rect {
                x,
                y,
                w: widths[2],
                h: kpi_h,
            },
            "PEAK PSI IO",
            "n/a",
            C_MUTED,
            "not exposed by kernel",
            None,
        );
    }
    x += widths[2] + 1;
    let top = inc.top_process_name.clone().unwrap_or_else(|| "n/a".into());
    kpi_card(
        buf,
        Rect {
            x,
            y,
            w: widths[3],
            h: kpi_h,
        },
        "TOP PROCESS",
        &top,
        C_CYAN,
        "at last heartbeat",
        None,
    );
    y += kpi_h;

    let detail_h = area.bottom().saturating_sub(y);
    if detail_h < 4 {
        return;
    }
    let stored = if data.incidents_total == 1 {
        "1 total".to_string()
    } else {
        format!("{} total", data.incidents_total)
    };
    let detail = buf.panel(
        Rect {
            x: area.x,
            y,
            w: area.w,
            h: detail_h,
        },
        Some("INCIDENT DETAILS"),
        Some(&stored),
        C_MUTED,
        C_LINE,
    );
    let content_x = detail.x + 1;
    let content_w = detail.w.saturating_sub(2);
    let dh = detail.h;
    let mut row = 0usize;

    if row < dh {
        buf.text(
            content_x,
            detail.y + row,
            content_w,
            "Pressure peaks in the frozen window",
            Style::new(C_FAINT, C_PANEL),
        );
        row += 1;
    }
    let peak_rows = [
        ("Peak CPU", inc.peak_cpu_pct, cpu_color),
        ("Peak RAM", inc.peak_ram_pct, ram_color),
    ];
    for (label, value, color) in peak_rows {
        if row >= dh {
            break;
        }
        let yy = detail.y + row;
        buf.text(detail.x + 2, yy, 12, label, Style::new(C_MUTED, C_PANEL));
        buf.text(
            detail.x + 15,
            yy,
            8,
            &format!("{value:5.1}%"),
            Style::new(color, C_PANEL).bold(),
        );
        let bar_w = detail.w.saturating_sub(28).min(40);
        draw_bar(buf, detail.x + 24, yy, bar_w, value, color, C_PANEL);
        row += 1;
    }
    if let Some(psi) = inc.peak_psi_io_pct {
        if row < dh {
            let yy = detail.y + row;
            let color = level_color(psi, IO_STALL_OPEN_THRESHOLD, IO_STALL_CRITICAL_THRESHOLD);
            buf.text(
                detail.x + 2,
                yy,
                12,
                "Peak PSI IO",
                Style::new(C_MUTED, C_PANEL),
            );
            buf.text(
                detail.x + 15,
                yy,
                8,
                &format!("{psi:5.1}%"),
                Style::new(color, C_PANEL).bold(),
            );
            let bar_w = detail.w.saturating_sub(28).min(40);
            draw_bar(buf, detail.x + 24, yy, bar_w, psi, color, C_PANEL);
            row += 1;
        }
    }
    if row < dh {
        row += 1;
    }
    if row < dh {
        buf.text(
            content_x,
            detail.y + row,
            content_w,
            "Frozen summary",
            Style::new(C_FAINT, C_PANEL),
        );
        row += 1;
    }
    let summary = &inc.summary_json;
    let fmt_opt_num = |key: &str| {
        summary
            .get(key)
            .and_then(Value::as_f64)
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "n/a".into())
    };
    let window_start = summary.get("windowStartTs").and_then(Value::as_i64);
    let summary_lines: Vec<(&str, String)> = vec![
        (
            "window",
            match window_start {
                Some(ts) => format!(
                    "{} -> {} UTC (5 min before last heartbeat)",
                    format_utc_hms(ts),
                    format_utc_hms(inc.last_heartbeat_ts)
                ),
                None => "n/a".into(),
            },
        ),
        (
            "session",
            format!("#{} · kind {}", inc.session_id, inc.kind),
        ),
        (
            "peaks",
            format!(
                "cpu {}% · ram {}% · psi io {}%",
                fmt_opt_num("peakCpuPct"),
                fmt_opt_num("peakRamPct"),
                fmt_opt_num("peakPsiIoPct")
            ),
        ),
        (
            "top process",
            summary
                .get("topProcessName")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| "n/a".into()),
        ),
    ];
    for (k, v) in summary_lines {
        if row >= dh {
            break;
        }
        let yy = detail.y + row;
        buf.text(detail.x + 2, yy, 12, k, Style::new(C_FAINT, C_PANEL));
        buf.text(
            detail.x + 15,
            yy,
            detail.w.saturating_sub(17),
            &v,
            Style::new(C_INK, C_PANEL),
        );
        row += 1;
    }
    if row < dh {
        row += 1;
    }
    if row < dh {
        buf.text(
            content_x,
            detail.y + row,
            content_w,
            "Earlier incidents",
            Style::new(C_FAINT, C_PANEL),
        );
        row += 1;
    }
    if data.incidents.len() <= 1 {
        if row < dh {
            buf.text(
                detail.x + 2,
                detail.y + row,
                content_w.saturating_sub(2),
                "No earlier incidents recorded.",
                Style::new(C_MUTED, C_PANEL),
            );
        }
    } else {
        for prev in data.incidents.iter().skip(1) {
            if row >= dh {
                break;
            }
            let (plabel, pcolor, _) = incident_kind_info(&prev.kind);
            let yy = detail.y + row;
            let mut xx = detail.x + 2;
            xx += buf.text(
                xx,
                yy,
                8,
                &format!("#{} ", prev.id),
                Style::new(C_FAINT, C_PANEL),
            );
            xx += buf.text(
                xx,
                yy,
                18,
                &format!("{plabel:<17}"),
                Style::new(pcolor, C_PANEL),
            );
            xx += buf.text(
                xx,
                yy,
                22,
                &format!("  {} UTC", format_datetime_utc(prev.detected_ts)),
                Style::new(C_MUTED, C_PANEL),
            );
            xx += buf.text(
                xx,
                yy,
                20,
                &format!("  cpu {:.0}%", prev.peak_cpu_pct),
                Style::new(C_MUTED, C_PANEL),
            );
            if let Some(tp) = &prev.top_process_name {
                buf.text(
                    xx,
                    yy,
                    detail.right().saturating_sub(xx + 1),
                    &format!("  {tp}"),
                    Style::new(C_CYAN, C_PANEL),
                );
            }
            row += 1;
        }
    }
}

fn draw_help(buf: &mut Buffer, data: &TuiData, area: Rect) {
    let inner = buf.panel(area, Some("HELP · BLACKBOXD TUI"), None, C_MUTED, C_LINE);
    if inner.h < 4 {
        return;
    }
    let mut rows: Vec<(String, String, Rgb, bool)> = Vec::new();
    rows.push(("KEYS".into(), String::new(), C_ACCENT, true));
    rows.push((
        "Tab / Shift+Tab".into(),
        "Cycle Live → Anomalies → Incident → Help".into(),
        C_INK,
        false,
    ));
    rows.push((
        "1  2  3  4".into(),
        "Jump directly to Live / Anomalies / Incident / Help".into(),
        C_INK,
        false,
    ));
    rows.push((
        "j  k  /  Up Down".into(),
        "Scroll the anomaly list".into(),
        C_INK,
        false,
    ));
    rows.push((
        "PgUp / PgDn / Home / End".into(),
        "Page and jump through the anomaly list".into(),
        C_INK,
        false,
    ));
    rows.push((
        "p  /  Space".into(),
        "Pause or resume the 1 Hz auto refresh".into(),
        C_INK,
        false,
    ));
    rows.push((
        "r".into(),
        "Force an immediate refresh".into(),
        C_INK,
        false,
    ));
    rows.push((
        "q  /  Esc  /  Ctrl+C".into(),
        "Quit and restore the terminal".into(),
        C_INK,
        false,
    ));
    rows.push(("".into(), String::new(), C_INK, false));
    rows.push(("ABOUT".into(), String::new(), C_ACCENT, true));
    rows.push((
        "What am I seeing?".into(),
        "The same SQLite WAL database the blackboxd daemon writes at 1 Hz, plus live /proc and hwmon reads.".into(),
        C_MUTED,
        false,
    ));
    rows.push((
        "Data".into(),
        format!(
            "blackboxd v{} · host {} · DB {}",
            data.version, data.host, data.db_path
        ),
        C_MUTED,
        false,
    ));
    rows.push((
        "Samples".into(),
        "Retention: 24 h of raw 1 Hz samples · anomalies 7 days · incidents kept separately."
            .into(),
        C_MUTED,
        false,
    ));
    rows.push((
        "Thresholds".into(),
        format!(
            "CPU/RAM {:.0}/{:.0}/{:.0}% · IO stall {:.0}/{:.0}/{:.0}% · thermal {:.0}/{:.0}/{:.0}°C (open/close/crit).",
            ANOMALY_OPEN_THRESHOLD,
            ANOMALY_CLOSE_THRESHOLD,
            ANOMALY_CRITICAL_THRESHOLD,
            IO_STALL_OPEN_THRESHOLD,
            IO_STALL_CLOSE_THRESHOLD,
            IO_STALL_CRITICAL_THRESHOLD,
            THERMAL_OPEN_THRESHOLD,
            THERMAL_CLOSE_THRESHOLD,
            THERMAL_CRITICAL_THRESHOLD
        ),
        C_MUTED,
        false,
    ));
    rows.push((
        "Usage".into(),
        "Run `blackboxd` in one tmux window and `blackboxd --tui` in another (local or over SSH)."
            .into(),
        C_MUTED,
        false,
    ));
    rows.push((
        "Non-interactive".into(),
        "`blackboxd --status` prints a one-shot ASCII summary; `blackboxd --report` prints an HTML report.".into(),
        C_MUTED,
        false,
    ));
    for (i, (key, text, color, heading)) in rows.into_iter().enumerate() {
        if i >= inner.h {
            break;
        }
        let yy = inner.y + i;
        if heading {
            buf.text(
                inner.x + 1,
                yy,
                inner.w.saturating_sub(2),
                &key,
                Style::new(color, C_PANEL).bold(),
            );
            continue;
        }
        buf.text(inner.x + 2, yy, 26, &key, Style::new(C_FAINT, C_PANEL));
        buf.text(
            inner.x + 30,
            yy,
            inner.w.saturating_sub(32),
            &text,
            Style::new(color, C_PANEL),
        );
    }
}

fn compose(data: &TuiData, ui: &UiState, width: usize, height: usize) -> Buffer {
    let mut buf = Buffer::new(width.max(1), height.max(1));
    if width < MIN_WIDTH || height < MIN_HEIGHT {
        let msg1 = "Terminal too small";
        let msg2 = format!("current {width}x{height} — need at least {MIN_WIDTH}x{MIN_HEIGHT}");
        let y = height / 2;
        let x1 = width.saturating_sub(msg1.len()) / 2;
        buf.text(
            x1,
            y.saturating_sub(1),
            msg1.len(),
            msg1,
            Style::new(C_AMBER, C_BG).bold(),
        );
        let x2 = width.saturating_sub(msg2.chars().count()) / 2;
        buf.text(
            x2,
            y,
            msg2.chars().count(),
            &msg2,
            Style::new(C_MUTED, C_BG),
        );
        return buf;
    }
    draw_top(&mut buf, data, ui);
    let area = content_area(width, height);
    match ui.tab {
        Tab::Live => draw_live(&mut buf, data, ui, area),
        Tab::Anomalies => draw_anomalies(&mut buf, data, ui, area),
        Tab::Incident => draw_incident(&mut buf, data, area),
        Tab::Help => draw_help(&mut buf, data, area),
    }
    draw_footer(&mut buf, data, ui);
    buf
}

fn sgr_color(rgb: Rgb, foreground: bool, mode: ColorMode) -> String {
    let base = if foreground { 38 } else { 48 };
    match mode {
        ColorMode::TrueColor => format!("{base};2;{};{};{}", rgb.0, rgb.1, rgb.2),
        ColorMode::Ansi256 => format!("{base};5;{}", rgb_to_256(rgb)),
    }
}

fn serialize(buf: &Buffer, mode: ColorMode) -> String {
    let mut out = String::with_capacity(buf.width * buf.height * 10 + 64);
    out.push_str("\x1b[H");
    for y in 0..buf.height {
        out.push_str(&format!("\x1b[{};1H", y + 1));
        let mut current: Option<(Rgb, Rgb, bool, bool)> = None;
        for x in 0..buf.width {
            let cell = buf.cells[y * buf.width + x];
            let style = (cell.fg, cell.bg, cell.bold, cell.dim);
            if current != Some(style) {
                out.push_str("\x1b[0;");
                out.push_str(&sgr_color(cell.fg, true, mode));
                out.push(';');
                out.push_str(&sgr_color(cell.bg, false, mode));
                if cell.bold {
                    out.push_str(";1");
                }
                if cell.dim {
                    out.push_str(";2");
                }
                out.push('m');
                current = Some(style);
            }
            out.push(cell.ch);
        }
    }
    out.push_str("\x1b[0m");
    out
}

pub fn render_frame(
    data: &TuiData,
    ui: &UiState,
    width: usize,
    height: usize,
    mode: ColorMode,
) -> String {
    let buf = compose(data, ui, width, height);
    serialize(&buf, mode)
}

#[cfg(test)]
fn render_plain(data: &TuiData, ui: &UiState, width: usize, height: usize) -> String {
    compose(data, ui, width, height).plain()
}

// ---------------------------------------------------------------------------
// Runtime driver
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod term {
    use super::{parse_key_bytes, Key};

    pub struct Tty {
        orig: libc::termios,
        active: bool,
    }

    impl Tty {
        pub fn enter() -> Result<Self, String> {
            let fd = libc::STDIN_FILENO;
            let mut orig: libc::termios = unsafe { std::mem::zeroed() };
            if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
                return Err(
                    "stdin is not a terminal (run blackboxd --tui in a TTY or tmux)".into(),
                );
            }
            let mut raw = orig;
            raw.c_iflag &= !(libc::BRKINT | libc::ICRNL | libc::INPCK | libc::ISTRIP | libc::IXON);
            raw.c_oflag &= !libc::OPOST;
            raw.c_cflag |= libc::CS8;
            raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::IEXTEN | libc::ISIG);
            raw.c_cc[libc::VMIN as usize] = 0;
            raw.c_cc[libc::VTIME as usize] = 0;
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw) } != 0 {
                return Err("failed to switch the terminal to raw mode".into());
            }
            write_stdout("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")?;
            Ok(Self { orig, active: true })
        }

        pub fn restore(&mut self) {
            if self.active {
                let _ = write_stdout("\x1b[0m\x1b[?25h\x1b[?1049l");
                unsafe {
                    libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.orig);
                }
                self.active = false;
            }
        }

        pub fn size() -> (usize, usize) {
            unsafe {
                let mut ws: libc::winsize = std::mem::zeroed();
                if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0
                    && ws.ws_col > 0
                    && ws.ws_row > 0
                {
                    (ws.ws_col as usize, ws.ws_row as usize)
                } else {
                    (110, 34)
                }
            }
        }

        pub fn read_keys(timeout_ms: i32) -> Vec<Key> {
            let mut pfd = libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if ready <= 0 {
                return Vec::new();
            }
            let mut buf = [0u8; 64];
            let n = unsafe {
                libc::read(
                    libc::STDIN_FILENO,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n <= 0 {
                return Vec::new();
            }
            parse_key_bytes(&buf[..n as usize])
        }
    }

    impl Drop for Tty {
        fn drop(&mut self) {
            self.restore();
        }
    }

    fn write_stdout(s: &str) -> Result<(), String> {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        out.write_all(s.as_bytes()).map_err(|e| e.to_string())?;
        out.flush().map_err(|e| e.to_string())
    }
}

#[cfg(unix)]
pub fn run_tui(db_path: &Path) -> Result<(), String> {
    use std::io::Write;
    use std::time::{Duration, Instant};

    use crate::collector::read_hostname;
    use crate::storage::init_db;

    // Make sure the schema exists so a fresh install shows the waiting state
    // instead of an open error; the daemon keeps writing concurrently (WAL).
    let _ = init_db(db_path).map_err(|err| format!("failed to open SQLite database: {err}"))?;
    let host = read_hostname();
    let version = env!("CARGO_PKG_VERSION").to_string();
    let mode = ColorMode::detect();
    let mut live = LiveCollector::new();
    live.refresh();
    let mut data = load_snapshot(db_path, &host, &version, &live);
    let mut state = UiState::default();
    let (mut width, mut height) = term::Tty::size();
    let mut tty = term::Tty::enter()?;
    let outcome =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), String> {
            let mut needs_draw = true;
            let mut last_refresh = Instant::now() - Duration::from_secs(5);
            loop {
                let now = Instant::now();
                let auto_due = !state.paused
                    && now.saturating_duration_since(last_refresh) >= Duration::from_millis(1000);
                if auto_due {
                    live.refresh();
                    data = load_snapshot(db_path, &host, &version, &live);
                    last_refresh = Instant::now();
                    state.tick = state.tick.wrapping_add(1);
                    needs_draw = true;
                }
                if needs_draw {
                    let (w, h) = term::Tty::size();
                    width = w;
                    height = h;
                    let frame = render_frame(&data, &state, width, height, mode);
                    let mut out = std::io::stdout().lock();
                    out.write_all(frame.as_bytes()).map_err(|e| e.to_string())?;
                    out.flush().map_err(|e| e.to_string())?;
                    needs_draw = false;
                }
                let wait_ms = if state.paused { 250 } else { 120 };
                for key in term::Tty::read_keys(wait_ms) {
                    match handle_key(&mut state, &data, key, width, height) {
                        KeyResult::Quit => return Ok(()),
                        KeyResult::Redraw => needs_draw = true,
                        KeyResult::Refresh => {
                            live.refresh();
                            data = load_snapshot(db_path, &host, &version, &live);
                            last_refresh = Instant::now();
                            state.tick = state.tick.wrapping_add(1);
                            needs_draw = true;
                        }
                        KeyResult::None => {}
                    }
                }
                if crate::shutdown_requested() {
                    return Ok(());
                }
            }
        }));
    tty.restore();
    drop(tty);
    match outcome {
        Ok(result) => result,
        Err(payload) => {
            let msg = payload
                .downcast_ref::<&str>()
                .map(|s| (*s).to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".into());
            Err(format!("TUI crashed: {msg}"))
        }
    }
}

#[cfg(not(unix))]
pub fn run_tui(_db_path: &Path) -> Result<(), String> {
    Err("blackboxd --tui requires a Unix terminal (Linux/macOS). Use --status for a one-shot summary.".into())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(ts: i64, cpu: f64, ram: f64) -> SampleRow {
        SampleRow {
            ts,
            cpu_pct: cpu,
            ram_pct: ram,
            ram_used_mb: ram * 160.0,
            ram_total_mb: 16_000.0,
            load1: 0.42,
            disk_read_mb_s: 0.4,
            disk_write_mb_s: 1.1,
            psi_cpu_pct: Some(1.2),
            psi_mem_pct: Some(0.0),
            psi_io_pct: Some(4.7),
        }
    }

    fn base_data() -> TuiData {
        let now = 1_800_000_000_000i64;
        let history: Vec<SampleRow> = (0..30)
            .map(|i| {
                sample(
                    now - (29 - i) * 1000,
                    20.0 + i as f64,
                    60.0 + (i % 5) as f64,
                )
            })
            .collect();
        let latest = history.last().cloned();
        TuiData {
            host: "ANABELLA".into(),
            version: "0.5.1".into(),
            db_path: "/tmp/bb-tui.db".into(),
            db_error: None,
            latest,
            history,
            session: Some(SessionInfo {
                id: 40,
                started_ts: now - 7_200_000,
                status: "ACTIVE".into(),
            }),
            samples_total: 12_431,
            anomalies_total: 3,
            anomaly_critical: 1,
            anomaly_warning: 2,
            anomaly_ongoing: 1,
            anomalies: vec![
                AnomalyRecord {
                    id: 2,
                    ts: now - 120_000,
                    kind: "thermal".into(),
                    severity: "critical".into(),
                    value: 98.0,
                    threshold: 90.0,
                    message: "Temperature elevated: 98.0 °C".into(),
                    peak_ts: Some(now - 120_000),
                    ended_ts: None,
                    peak_value: Some(98.0),
                    top_process_pid: Some(42),
                    top_process_name: Some("python3".into()),
                },
                AnomalyRecord {
                    id: 1,
                    ts: now - 600_000,
                    kind: "cpu_spike".into(),
                    severity: "warning".into(),
                    value: 91.0,
                    threshold: 90.0,
                    message: "Sustained CPU 91%".into(),
                    peak_ts: None,
                    ended_ts: Some(now - 590_000),
                    peak_value: Some(91.0),
                    top_process_pid: None,
                    top_process_name: None,
                },
                AnomalyRecord {
                    id: 3,
                    ts: now - 30_000,
                    kind: "ram_pressure".into(),
                    severity: "warning".into(),
                    value: 92.0,
                    threshold: 90.0,
                    message: "RAM pressure 92%".into(),
                    peak_ts: None,
                    ended_ts: None,
                    peak_value: None,
                    top_process_pid: None,
                    top_process_name: None,
                },
            ],
            incidents_total: 1,
            incidents: vec![IncidentRow {
                id: 7,
                session_id: 39,
                detected_ts: now - 60_000,
                last_heartbeat_ts: now - 360_000,
                kind: "daemon_terminated".into(),
                peak_cpu_pct: 97.4,
                peak_ram_pct: 41.2,
                peak_psi_io_pct: Some(12.3),
                top_process_name: Some("python3".into()),
                summary_json: serde_json::json!({
                    "sessionId": 39,
                    "kind": "daemon_terminated",
                    "windowStartTs": now - 660_000,
                    "lastHeartbeatTs": now - 360_000,
                    "peakCpuPct": 97.4,
                    "peakRamPct": 41.2,
                    "peakPsiIoPct": 12.3,
                    "topProcessName": "python3"
                }),
            }],
            sensors: LinuxSensors {
                cpu_temp_c: Some(58.0),
                nvme_temp_c: Some(41.0),
            },
            root_disk_used_pct: Some(21.0),
            top_processes: vec![
                TopProcess {
                    pid: 4242,
                    name: "yes".into(),
                    cpu_pct: 49.0,
                },
                TopProcess {
                    pid: 101,
                    name: "python3".into(),
                    cpu_pct: 12.5,
                },
                TopProcess {
                    pid: 1,
                    name: "systemd".into(),
                    cpu_pct: 0.4,
                },
            ],
            host_uptime_s: Some(12_000.0),
            cores: 8,
            now_ms: now,
        }
    }

    #[test]
    fn formats_utc_time_and_durations() {
        assert_eq!(format_utc_hms(0), "00:00:00");
        assert_eq!(
            format_datetime_utc(1_700_000_000_000),
            "2023-11-14 22:13:20 UTC"
        );
        assert_eq!(format_utc_hms(1_700_000_000_000), "22:13:20");
        assert_eq!(format_duration(-5), "0s");
        assert_eq!(format_duration(59), "59s");
        assert_eq!(format_duration(61), "1m 01s");
        assert_eq!(format_duration(3_600 + 14 * 60), "1h 14m");
        assert_eq!(format_duration(2 * 86_400 + 3 * 3_600), "2d 3h");
        assert_eq!(format_count(1234567), "1,234,567");
        assert_eq!(
            format_short_ts(1_800_000_000_000, 1_800_000_060_000),
            "08:00:00"
        );
        assert_eq!(
            format_short_ts(1_800_000_000_000, 1_800_090_000_000),
            "01-15 08:00"
        );
        // 1_800_000_000_000 ms = 2027-01-15 08:00:00 UTC
        assert_eq!(
            format_datetime_utc(1_800_000_000_000),
            "2027-01-15 08:00:00 UTC"
        );
        let (_, _, _, _, _, _, days_a) = utc_parts(1_800_000_000_000);
        let (_, _, _, _, _, _, days_b) = utc_parts(1_800_000_060_000);
        assert_eq!(days_a, days_b);
    }

    #[test]
    fn sparkline_maps_values_and_pads() {
        let s = sparkline(&[0.0, 100.0], 4, 0.0, 100.0);
        assert_eq!(s, vec![' ', ' ', '▁', '█']);
        let flat = sparkline(&[50.0, 50.0], 2, 0.0, 100.0);
        assert_eq!(flat, vec!['▅', '▅']);
        assert_eq!(sparkline(&[], 3, 0.0, 100.0), vec![' '; 3]);
    }

    #[test]
    fn rgb_to_256_maps_theme_colors() {
        assert_eq!(rgb_to_256(Rgb(0, 0, 0)), 16);
        assert_eq!(rgb_to_256(Rgb(255, 255, 255)), 231);
        // Grayscale candidate wins for mid greys.
        let mid = rgb_to_256(Rgb(128, 128, 128));
        assert!(
            (232..=255).contains(&mid),
            "expected gray ramp index, got {mid}"
        );
    }

    #[test]
    fn live_frame_shows_kpis_charts_processes_and_anomalies() {
        let data = base_data();
        let ui = UiState::default();
        let plain = render_plain(&data, &ui, 140, 42);
        for needle in [
            "BlackBox",
            "ANABELLA",
            "VPS FLIGHT RECORDER",
            "LIVE 1 Hz",
            "CPU",
            "49.0%",
            "RAM",
            "PRESSURE · PSI",
            "4.7%",
            "DISK I/O",
            "TEMP · ROOT DISK",
            "58°C",
            "CPU % · HISTORY",
            "RAM % · HISTORY",
            "DISK I/O · MB/s",
            "TOP PROCESSES · LIVE",
            "yes",
            "49.0%",
            "RECENT ANOMALIES",
            "Temperature elevated",
            "SYSTEM",
            "#40 · ACTIVE",
            "/tmp/bb-tui.db",
            "q quit",
        ] {
            assert!(plain.contains(needle), "live frame missing {needle:?}");
        }
    }

    #[test]
    fn waiting_state_when_no_samples() {
        let mut data = base_data();
        data.latest = None;
        data.history.clear();
        data.anomalies.clear();
        data.anomalies_total = 0;
        let plain = render_plain(&data, &UiState::default(), 120, 36);
        assert!(plain.contains("WAITING FOR TELEMETRY"));
        assert!(plain.contains("No 1 Hz samples yet"));
        assert!(plain.contains("/tmp/bb-tui.db"));
        assert!(!plain.contains("TOP PROCESSES"));
    }

    #[test]
    fn too_small_terminal_message() {
        let data = base_data();
        let plain = render_plain(&data, &UiState::default(), 60, 20);
        assert!(plain.contains("Terminal too small"));
        assert!(plain.contains("60x20"));
        assert!(plain.contains("92x27"));
    }

    #[test]
    fn anomalies_tab_lists_rows_and_scrolls() {
        let mut data = base_data();
        let now = data.now_ms;
        data.anomalies = (0..40)
            .map(|i| AnomalyRecord {
                id: 100 - i,
                ts: now - i * 60_000,
                kind: if i % 2 == 0 {
                    "cpu_spike".into()
                } else {
                    "thermal".into()
                },
                severity: if i % 5 == 0 {
                    "critical".into()
                } else {
                    "warning".into()
                },
                value: 95.0 + i as f64,
                threshold: 90.0,
                message: format!("Event number {i:02}"),
                peak_ts: None,
                ended_ts: if i % 3 == 0 { None } else { Some(now) },
                peak_value: None,
                top_process_pid: None,
                top_process_name: Some(format!("proc{i}")),
            })
            .collect();
        let mut ui = UiState::default();
        let res = handle_key(&mut ui, &data, Key::Tab(Tab::Anomalies), 140, 40);
        assert_eq!(res, KeyResult::Redraw);
        let plain = render_plain(&data, &ui, 140, 42);
        assert!(plain.contains("ANOMALIES · 3 recorded"));
        assert!(plain.contains("Event number 00"));
        assert!(plain.contains("showing 1-"));
        assert!(plain.contains("● live"));
        assert!(plain.contains("ended"));
        assert!(!plain.contains("Event number 35"));

        // Scroll down beyond the first page.
        for _ in 0..30 {
            handle_key(&mut ui, &data, Key::Down, 140, 42);
        }
        assert!(ui.anomaly_scroll > 0);
        let plain2 = render_plain(&data, &ui, 140, 42);
        assert!(!plain2.contains("Event number 00"));
        assert!(plain2.contains("Event number 2"));
        // End jumps to the last page and clamps.
        handle_key(&mut ui, &data, Key::End, 140, 42);
        let max_scroll = data.anomalies.len() - visible_anomaly_rows(42);
        assert_eq!(ui.anomaly_scroll, max_scroll);
        let plain3 = render_plain(&data, &ui, 140, 42);
        assert!(plain3.contains("Event number 39"));
        handle_key(&mut ui, &data, Key::Home, 140, 42);
        assert_eq!(ui.anomaly_scroll, 0);
    }

    #[test]
    fn incident_tab_renders_latest_and_empty_state() {
        let data = base_data();
        let mut ui = UiState::default();
        ui.tab = Tab::Incident;
        let plain = render_plain(&data, &ui, 140, 42);
        for needle in [
            "LATEST INCIDENT",
            "DAEMON TERMINATED",
            "PEAK CPU",
            "97.4%",
            "PEAK RAM",
            "PEAK PSI IO",
            "python3",
            "INCIDENT DETAILS",
            "Peak CPU",
            "Frozen summary",
            "Earlier incidents",
            "No earlier incidents recorded",
        ] {
            assert!(plain.contains(needle), "incident frame missing {needle:?}");
        }
        let mut empty = base_data();
        empty.incidents.clear();
        let plain_empty = render_plain(&empty, &ui, 120, 36);
        assert!(plain_empty.contains("No incidents recorded"));
    }

    #[test]
    fn help_tab_lists_keys_and_usage() {
        let data = base_data();
        let mut ui = UiState::default();
        ui.tab = Tab::Help;
        let plain = render_plain(&data, &ui, 140, 42);
        for needle in [
            "HELP · BLACKBOXD TUI",
            "Tab / Shift+Tab",
            "Pause or resume",
            "blackboxd --tui",
            "blackboxd --status",
            "Thresholds",
            "0.5.1",
        ] {
            assert!(plain.contains(needle), "help frame missing {needle:?}");
        }
    }

    #[test]
    fn key_parser_handles_arrows_tabs_digits_and_quit() {
        assert_eq!(parse_key_bytes(b"\t"), vec![Key::NextTab]);
        assert_eq!(parse_key_bytes(b"\x1b[Z"), vec![Key::PrevTab]);
        assert_eq!(parse_key_bytes(b"\x1b[A"), vec![Key::Up]);
        assert_eq!(parse_key_bytes(b"\x1b[B"), vec![Key::Down]);
        assert_eq!(parse_key_bytes(b"\x1b[5~"), vec![Key::PageUp]);
        assert_eq!(parse_key_bytes(b"\x1b[6~"), vec![Key::PageDown]);
        assert_eq!(parse_key_bytes(b"2"), vec![Key::Tab(Tab::Anomalies)]);
        assert_eq!(parse_key_bytes(b"q"), vec![Key::Quit]);
        assert_eq!(parse_key_bytes(b"\x03"), vec![Key::Quit]);
        assert_eq!(parse_key_bytes(b"p"), vec![Key::TogglePause]);
        assert_eq!(parse_key_bytes(b"r"), vec![Key::Refresh]);
        assert_eq!(parse_key_bytes(b"jj"), vec![Key::Down, Key::Down]);
        assert_eq!(parse_key_bytes(b"\x1b"), vec![Key::Quit]);
        assert!(parse_key_bytes(b"z").is_empty());
    }

    #[test]
    fn tab_cycling_and_pause_toggle() {
        let data = base_data();
        let mut ui = UiState::default();
        assert_eq!(ui.tab, Tab::Live);
        for expected in [Tab::Anomalies, Tab::Incident, Tab::Help, Tab::Live] {
            handle_key(&mut ui, &data, Key::NextTab, 120, 36);
            assert_eq!(ui.tab, expected);
        }
        handle_key(&mut ui, &data, Key::PrevTab, 120, 36);
        assert_eq!(ui.tab, Tab::Help);
        assert!(!ui.paused);
        handle_key(&mut ui, &data, Key::TogglePause, 120, 36);
        assert!(ui.paused);
        assert_eq!(
            handle_key(&mut ui, &data, Key::Quit, 120, 36),
            KeyResult::Quit
        );
        assert_eq!(
            handle_key(&mut ui, &data, Key::Refresh, 120, 36),
            KeyResult::Refresh
        );
    }

    #[test]
    fn stale_sample_and_paused_states_are_visible() {
        let mut data = base_data();
        data.now_ms += 12_000;
        let plain = render_plain(&data, &UiState::default(), 140, 42);
        assert!(plain.contains("STALE 12s"));
        assert!(plain.contains("sample 12.0s old"));
        let mut ui = UiState::default();
        ui.paused = true;
        let plain_paused = render_plain(&data, &ui, 140, 42);
        assert!(plain_paused.contains("PAUSED"));
        assert!(plain_paused.contains("paused · p to resume"));
    }

    #[test]
    fn ansi_output_respects_color_mode() {
        let data = base_data();
        let ui = UiState::default();
        let truecolor = render_frame(&data, &ui, 140, 42, ColorMode::TrueColor);
        assert!(truecolor.starts_with("\x1b[H"));
        assert!(truecolor.contains("38;2;"));
        assert!(truecolor.contains("48;2;"));
        assert!(truecolor.ends_with("\x1b[0m"));
        let ansi256 = render_frame(&data, &ui, 140, 42, ColorMode::Ansi256);
        assert!(ansi256.contains("38;5;"));
        assert!(ansi256.contains("48;5;"));
        assert!(!ansi256.contains("38;2;"));
        // Every row must be painted for a full repaint.
        for row in 1..=42 {
            assert!(
                ansi256.contains(&format!("\x1b[{row};1H")),
                "missing row {row}"
            );
        }
    }
}
