//! Learned alert rules and feedback loop (Phase 6).
//!
//! Hermes (via the MCP `record_alert_feedback` tool) and the user (UI command
//! or Telegram reply through Hermes) record verdicts about anomaly episodes.
//! A benign/expected rule starts suppressing future alerts for the same
//! `kind + process_name` once it is corroborated (two distinct anomalies when
//! the executable is Authenticode-valid, three when the signature is invalid
//! or could not be verified) — or immediately when the user confirms.
//! Suspicious/malicious rules never suppress. Critical anomalies and events
//! whose value/score exceed twice the learned benign maximum still alert.

use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};

use crate::error::{AppError, AppResult};
use crate::models::*;
use crate::storage::Db;

/// Automatic suppression of a Hermes-sourced rule expires after 30 days.
pub const HERMES_TTL_MS: i64 = 30 * 86_400_000;
/// A user-confirmed rule expires after 90 days.
pub const USER_TTL_MS: i64 = 90 * 86_400_000;
/// Hermes-sourced benign verdicts need this many corroborations when the
/// executable has a valid Authenticode signature.
pub const CORROBORATIONS_FOR_AUTO: i64 = 2;
/// Unsigned/unverified processes need one more corroboration before Hermes
/// alone can auto-suppress the pattern.
pub const CORROBORATIONS_FOR_AUTO_UNVERIFIED: i64 = 3;
/// A warning that exceeds this factor over the learned benign maximum alerts.
pub const ESCALATION_FACTOR: f64 = 2.0;

/// Whether Hermes-sourced corroborations are enough to start auto-suppressing.
/// A valid signature needs two distinct anomalies; invalid or unverified
/// signatures need three.
fn auto_suppression_allowed(corroborations: i64, signature_valid: Option<bool>) -> bool {
    if signature_valid == Some(true) {
        corroborations >= CORROBORATIONS_FOR_AUTO
    } else {
        corroborations >= CORROBORATIONS_FOR_AUTO_UNVERIFIED
    }
}

const RULE_COLUMNS: &str = "id, created_at, updated_at, kind, process_name, verdict, source, confidence, note, signature_valid, exe_path, sha256, corroborations, auto_suppress, enabled, max_benign_value, max_benign_score, last_anomaly_id, expires_at, hits, last_hit_at, last_seen_at";
const VALID_VERDICTS: [&str; 4] = ["benign", "expected", "suspicious", "malicious"];

pub fn normalize_process(name: Option<&str>) -> String {
    match name.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) => value.to_ascii_lowercase(),
        None => "-".to_string(),
    }
}

fn is_benign(verdict: &str) -> bool {
    matches!(verdict, "benign" | "expected")
}

fn validate_verdict(verdict: &str) -> AppResult<()> {
    if VALID_VERDICTS.contains(&verdict) {
        Ok(())
    } else {
        Err(AppError::InvalidInput(format!(
            "verdict inválido: {verdict} (usar benign|expected|suspicious|malicious)"
        )))
    }
}

fn validate_confidence(confidence: Option<f64>) -> AppResult<()> {
    if let Some(value) = confidence {
        if !value.is_finite() || !(0.0..=1.0).contains(&value) {
            return Err(AppError::InvalidInput(
                "confidence debe estar entre 0 y 1".into(),
            ));
        }
    }
    Ok(())
}

fn clean_optional(value: Option<&str>, max_chars: usize, field: &str) -> AppResult<Option<String>> {
    let Some(text) = value.map(str::trim).filter(|text| !text.is_empty()) else {
        return Ok(None);
    };
    if text.chars().count() > max_chars {
        return Err(AppError::InvalidInput(format!(
            "{field} demasiado largo (máximo {max_chars} caracteres)"
        )));
    }
    Ok(Some(text.to_string()))
}

/// Learned rule that silenced an anomaly (by suppression record) or, when the
/// anomaly was never suppressed, the active rule for its current kind+process.
pub fn rule_for_anomaly(
    conn: &Connection,
    anomaly_id: i64,
    kind: &str,
    process_name: Option<&str>,
) -> AppResult<Option<LearnedRule>> {
    let suppressed_rule_id: Option<Option<i64>> = conn
        .query_row(
            "SELECT rule_id FROM alert_suppressions WHERE anomaly_id = ?1",
            params![anomaly_id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(Some(rule_id)) = suppressed_rule_id {
        if let Some(rule) = get_rule_by_id(conn, rule_id)? {
            return Ok(Some(rule));
        }
    }
    find_rule(conn, kind, &normalize_process(process_name))
}

fn rule_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<LearnedRule> {
    Ok(LearnedRule {
        id: row.get(0)?,
        created_at: row.get(1)?,
        updated_at: row.get(2)?,
        kind: row.get(3)?,
        process_name: row.get(4)?,
        verdict: row.get(5)?,
        source: row.get(6)?,
        confidence: row.get(7)?,
        note: row.get(8)?,
        signature_valid: row.get::<_, Option<i64>>(9)?.map(|value| value != 0),
        exe_path: row.get(10)?,
        sha256: row.get(11)?,
        corroborations: row.get(12)?,
        auto_suppress: row.get::<_, i64>(13)? != 0,
        enabled: row.get::<_, i64>(14)? != 0,
        max_benign_value: row.get(15)?,
        max_benign_score: row.get(16)?,
        last_anomaly_id: row.get(17)?,
        expires_at: row.get(18)?,
        hits: row.get(19)?,
        last_hit_at: row.get(20)?,
        last_seen_at: row.get(21)?,
    })
}

fn get_rule_by_id(conn: &Connection, id: i64) -> AppResult<Option<LearnedRule>> {
    let sql = format!("SELECT {RULE_COLUMNS} FROM learned_alert_rules WHERE id = ?1");
    Ok(conn
        .query_row(&sql, params![id], rule_from_row)
        .optional()?)
}

pub fn find_rule(conn: &Connection, kind: &str, process_name: &str) -> AppResult<Option<LearnedRule>> {
    let sql = format!(
        "SELECT {RULE_COLUMNS} FROM learned_alert_rules
         WHERE kind = ?1 COLLATE NOCASE AND process_name = ?2 COLLATE NOCASE"
    );
    Ok(conn
        .query_row(&sql, params![kind, process_name], rule_from_row)
        .optional()?)
}

pub fn list_rules(conn: &Connection) -> AppResult<Vec<LearnedRule>> {
    let sql = format!(
        "SELECT {RULE_COLUMNS} FROM learned_alert_rules
         ORDER BY auto_suppress DESC, updated_at DESC, id DESC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map([], rule_from_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

pub fn set_rule_enabled(conn: &Connection, id: i64, enabled: bool) -> AppResult<bool> {
    let changed = conn.execute(
        "UPDATE learned_alert_rules SET enabled = ?2, updated_at = ?3 WHERE id = ?1",
        params![id, enabled as i64, now_ms()],
    )?;
    Ok(changed > 0)
}

pub fn delete_rule(conn: &Connection, id: i64) -> AppResult<bool> {
    let changed = conn.execute("DELETE FROM learned_alert_rules WHERE id = ?1", params![id])?;
    Ok(changed > 0)
}

pub fn list_suppressions(conn: &Connection, limit: i64) -> AppResult<Vec<AlertSuppression>> {
    let mut stmt = conn.prepare(
        "SELECT id, anomaly_id, created_at, rule_id, kind, process_name, severity, value, unit, reason
         FROM alert_suppressions ORDER BY created_at DESC, id DESC LIMIT ?1",
    )?;
    let rows = stmt
        .query_map(params![limit], |row| {
            Ok(AlertSuppression {
                id: row.get(0)?,
                anomaly_id: row.get(1)?,
                created_at: row.get(2)?,
                rule_id: row.get(3)?,
                kind: row.get(4)?,
                process_name: row.get(5)?,
                severity: row.get(6)?,
                value: row.get(7)?,
                unit: row.get(8)?,
                reason: row.get(9)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Suppression record for one anomaly (used by `get_anomaly_detail`).
pub fn suppression_for_anomaly(conn: &Connection, anomaly_id: i64) -> AppResult<Option<Value>> {
    let row = conn
        .query_row(
            "SELECT rule_id, created_at, reason FROM alert_suppressions WHERE anomaly_id = ?1",
            params![anomaly_id],
            |row| {
                Ok((
                    row.get::<_, Option<i64>>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?;
    Ok(row.map(|(rule_id, created_at, reason)| {
        json!({ "ruleId": rule_id, "createdAt": created_at, "reason": reason })
    }))
}

struct AnomalyBasics {
    kind: String,
    top_process_name: Option<String>,
    value: f64,
    score: f64,
}

fn load_anomaly(conn: &Connection, anomaly_id: i64) -> AppResult<AnomalyBasics> {
    conn.query_row(
        "SELECT kind, top_process_name, value, score FROM anomalies WHERE id = ?1",
        params![anomaly_id],
        |row| {
            Ok(AnomalyBasics {
                kind: row.get(0)?,
                top_process_name: row.get(1)?,
                value: row.get(2)?,
                score: row.get(3)?,
            })
        },
    )
    .optional()?
    .ok_or_else(|| AppError::NotFound(format!("anomalía {anomaly_id}")))
}

pub struct Feedback<'a> {
    pub anomaly_id: i64,
    pub verdict: &'a str,
    pub source: &'a str,
    pub confidence: Option<f64>,
    pub note: Option<&'a str>,
    pub signature_valid: Option<bool>,
    pub exe_path: Option<&'a str>,
    pub sha256: Option<&'a str>,
    pub user_confirmed: bool,
}

/// Inserts or updates the learned rule for the anomaly's `kind + process`,
/// returning the resulting rule. Only learning tables are touched.
pub fn record_feedback(conn: &Connection, input: Feedback<'_>, now: i64) -> AppResult<LearnedRule> {
    validate_verdict(input.verdict)?;
    if input.source != "user" && input.source != "hermes" {
        return Err(AppError::InvalidInput("source inválido".into()));
    }
    validate_confidence(input.confidence)?;
    let anomaly = load_anomaly(conn, input.anomaly_id)?;
    let kind = anomaly.kind.trim().to_string();
    let process_name = normalize_process(anomaly.top_process_name.as_deref());
    let effective_source = if input.user_confirmed {
        "user"
    } else {
        input.source
    };
    let benign = is_benign(input.verdict);
    let note = clean_optional(input.note, 500, "reason")?;
    let exe_path = clean_optional(input.exe_path, 512, "exePath")?;
    let sha256 = clean_optional(input.sha256, 128, "sha256")?;
    let existing = find_rule(conn, &kind, &process_name)?;

    if let Some(prev) = existing {
        let class_same = is_benign(&prev.verdict) == benign;
        // One corroboration per (rule, anomaly) across history: repeating
        // feedback for an anomaly already counted must not add another, even
        // after other anomalies in between.
        let already_counted: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM learned_rule_corroborations WHERE rule_id = ?1 AND anomaly_id = ?2)",
            params![prev.id, input.anomaly_id],
            |row| row.get::<_, i64>(0),
        )? != 0;
        let corroborations = if class_same {
            if already_counted {
                prev.corroborations
            } else {
                prev.corroborations + 1
            }
        } else {
            1
        };
        if class_same {
            if !already_counted {
                conn.execute(
                    "INSERT OR IGNORE INTO learned_rule_corroborations (rule_id, anomaly_id, created_at)
                     VALUES (?1, ?2, ?3)",
                    params![prev.id, input.anomaly_id, now],
                )?;
            }
        } else {
            conn.execute(
                "DELETE FROM learned_rule_corroborations WHERE rule_id = ?1",
                params![prev.id],
            )?;
            conn.execute(
                "INSERT OR IGNORE INTO learned_rule_corroborations (rule_id, anomaly_id, created_at)
                 VALUES (?1, ?2, ?3)",
                params![prev.id, input.anomaly_id, now],
            )?;
        }
        let signature_valid = match input.signature_valid {
            Some(value) => Some(value),
            None if class_same => prev.signature_valid,
            None => None,
        };
        let confidence = input.confidence.or(prev.confidence);
        let note_value = note.clone().or_else(|| prev.note.clone());
        let exe_value = exe_path.clone().or_else(|| prev.exe_path.clone());
        let sha_value = sha256.clone().or_else(|| prev.sha256.clone());
        let enabled = if effective_source == "user" {
            true
        } else {
            prev.enabled
        };
        // A benign class the user just confirmed, or one already confirmed by
        // the user, stays user-sourced: benign Hermes feedback must not
        // downgrade its immediate suppression.
        let keep_user = benign
            && (effective_source == "user" || (class_same && prev.source == "user"));
        let stored_source = if keep_user { "user" } else { "hermes" };
        let (max_value, max_score, auto_suppress, expires_at) = if benign {
            let prev_max_value = if class_same { prev.max_benign_value } else { None };
            let prev_max_score = if class_same { prev.max_benign_score } else { None };
            let max_value = Some(match prev_max_value {
                Some(old) if old.is_finite() => old.max(anomaly.value),
                _ => anomaly.value,
            });
            let max_score = Some(match prev_max_score {
                Some(old) if old.is_finite() => old.max(anomaly.score),
                _ => anomaly.score,
            });
            let ttl = if stored_source == "user" {
                USER_TTL_MS
            } else {
                HERMES_TTL_MS
            };
            let auto = stored_source == "user"
                || auto_suppression_allowed(corroborations, signature_valid);
            (max_value, max_score, auto, now + ttl)
        } else {
            (None, None, false, now + USER_TTL_MS)
        };
        let stored_source = if benign { stored_source } else { effective_source };
        conn.execute(
            "UPDATE learned_alert_rules SET
                updated_at = ?2, verdict = ?3, source = ?4, confidence = ?5, note = ?6,
                signature_valid = ?7, exe_path = ?8, sha256 = ?9, corroborations = ?10,
                auto_suppress = ?11, enabled = ?12, max_benign_value = ?13, max_benign_score = ?14,
                last_anomaly_id = ?15, expires_at = ?16, last_seen_at = ?2
             WHERE id = ?1",
            params![
                prev.id,
                now,
                input.verdict,
                stored_source,
                confidence,
                note_value,
                signature_valid.map(|value| if value { 1i64 } else { 0i64 }),
                exe_value,
                sha_value,
                corroborations,
                auto_suppress as i64,
                enabled as i64,
                max_value,
                max_score,
                input.anomaly_id,
                expires_at,
            ],
        )?;
        return get_rule_by_id(conn, prev.id)?
            .ok_or_else(|| AppError::Internal("regla aprendida desapareció tras actualizar".into()));
    }

    let (max_value, max_score, auto_suppress, expires_at) = if benign {
        let ttl = if effective_source == "user" {
            USER_TTL_MS
        } else {
            HERMES_TTL_MS
        };
        let auto = effective_source == "user";
        (Some(anomaly.value), Some(anomaly.score), auto, now + ttl)
    } else {
        (None, None, false, now + USER_TTL_MS)
    };
    conn.execute(
        "INSERT INTO learned_alert_rules (
            created_at, updated_at, kind, process_name, verdict, source, confidence, note,
            signature_valid, exe_path, sha256, corroborations, auto_suppress, enabled,
            max_benign_value, max_benign_score, last_anomaly_id, expires_at, last_seen_at
         ) VALUES (?1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, ?11, 1, ?12, ?13, ?14, ?15, ?1)",
        params![
            now,
            kind,
            process_name,
            input.verdict,
            effective_source,
            input.confidence,
            note,
            input.signature_valid.map(|value| if value { 1i64 } else { 0i64 }),
            exe_path,
            sha256,
            auto_suppress as i64,
            max_value,
            max_score,
            input.anomaly_id,
            expires_at,
        ],
    )?;
    let id = conn.last_insert_rowid();
    conn.execute(
        "INSERT OR IGNORE INTO learned_rule_corroborations (rule_id, anomaly_id, created_at)
         VALUES (?1, ?2, ?3)",
        params![id, input.anomaly_id, now],
    )?;
    get_rule_by_id(conn, id)?
        .ok_or_else(|| AppError::Internal("no se pudo leer la regla aprendida recién creada".into()))
}

pub fn record_feedback_user(
    conn: &Connection,
    anomaly_id: i64,
    verdict: &str,
    note: Option<&str>,
    now: i64,
) -> AppResult<LearnedRule> {
    record_feedback(
        conn,
        Feedback {
            anomaly_id,
            verdict,
            source: "user",
            confidence: Some(1.0),
            note,
            signature_valid: None,
            exe_path: None,
            sha256: None,
            user_confirmed: true,
        },
        now,
    )
}

pub fn rule_summary(rule: &LearnedRule) -> Value {
    json!({
        "ok": true,
        "ruleId": rule.id,
        "kind": rule.kind,
        "processName": rule.process_name,
        "verdict": rule.verdict,
        "source": rule.source,
        "corroborations": rule.corroborations,
        "autoSuppress": rule.auto_suppress,
        "enabled": rule.enabled,
        "signatureValid": rule.signature_valid,
        "maxBenignValue": rule.max_benign_value,
        "maxBenignScore": rule.max_benign_score,
        "hits": rule.hits,
        "expiresAt": rule.expires_at,
        "note": rule.note,
    })
}

fn opt_bool_arg(args: &Map<String, Value>, key: &str) -> AppResult<Option<bool>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(AppError::InvalidInput(format!("{key} debe ser booleano"))),
    }
}

fn opt_str_arg<'a>(args: &'a Map<String, Value>, key: &str) -> AppResult<Option<&'a str>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.as_str())),
        Some(_) => Err(AppError::InvalidInput(format!("{key} debe ser texto"))),
    }
}

fn opt_f64_arg(args: &Map<String, Value>, key: &str) -> AppResult<Option<f64>> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(number)) => number
            .as_f64()
            .map(Some)
            .ok_or_else(|| AppError::InvalidInput(format!("{key} debe ser un número"))),
        Some(_) => Err(AppError::InvalidInput(format!("{key} debe ser un número"))),
    }
}

const FEEDBACK_ARG_KEYS: [&str; 8] = [
    "anomalyId",
    "verdict",
    "reason",
    "confidence",
    "signatureValid",
    "exePath",
    "sha256",
    "userConfirmed",
];

/// MCP tool gateway: validates args, writes the learning rule with the shared
/// writer connection and returns a compact summary. Only the learning tables
/// are written; telemetry and OS state are never touched.
pub fn record_feedback_tool(db: &Db, args: &Map<String, Value>) -> AppResult<Value> {
    if let Some(unknown) = args.keys().find(|key| !FEEDBACK_ARG_KEYS.contains(&key.as_str())) {
        return Err(AppError::InvalidInput(format!(
            "argumento desconocido: {unknown}"
        )));
    }
    let anomaly_id = args
        .get("anomalyId")
        .and_then(Value::as_u64)
        .filter(|id| *id > 0 && *id <= i64::MAX as u64)
        .ok_or_else(|| AppError::InvalidInput("anomalyId requerido (entero positivo)".into()))?
        as i64;
    let verdict = args
        .get("verdict")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| AppError::InvalidInput("verdict requerido".into()))?;
    let confidence = opt_f64_arg(args, "confidence")?;
    let signature_valid = opt_bool_arg(args, "signatureValid")?;
    let exe_path = opt_str_arg(args, "exePath")?;
    let sha256 = opt_str_arg(args, "sha256")?;
    let reason = opt_str_arg(args, "reason")?;
    let user_confirmed = opt_bool_arg(args, "userConfirmed")?.unwrap_or(false);
    let conn = db.lock()?;
    let rule = record_feedback(
        &conn,
        Feedback {
            anomaly_id,
            verdict,
            source: "hermes",
            confidence,
            note: reason,
            signature_valid,
            exe_path,
            sha256,
            user_confirmed,
        },
        now_ms(),
    )?;
    // If Hermes only called record_alert_feedback (older prompt), also seed a
    // fallback analysis row so the user still sees Hermes's opinion in the UI.
    if let Some(note_text) = reason.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = conn.execute(
            "INSERT OR IGNORE INTO anomaly_analyses
                (anomaly_id, created_at, updated_at, source, verdict, summary, confidence)
             VALUES (?1, ?2, ?2, 'hermes', ?3, ?4, ?5)",
            params![anomaly_id, now_ms(), rule.verdict, note_text, confidence],
        );
    }
    Ok(rule_summary(&rule))
}

#[derive(Debug, Clone, PartialEq)]
pub enum LearnedDecision {
    None,
    Suppress { rule_id: i64, reason: String },
    Escalated { rule_id: i64 },
}

fn rule_allows_suppression(rule: &LearnedRule) -> bool {
    rule.enabled && rule.auto_suppress && is_benign(&rule.verdict)
}

fn rule_expired(rule: &LearnedRule, now: i64) -> bool {
    rule.expires_at.map(|expires_at| expires_at <= now).unwrap_or(false)
}

fn exceeds_envelope(rule: &LearnedRule, anomaly: &Anomaly) -> bool {
    let value_worse = rule
        .max_benign_value
        .map(|max| max > 0.0 && anomaly.value > max * ESCALATION_FACTOR)
        .unwrap_or(false);
    let score_worse = rule
        .max_benign_score
        .map(|max| max > 0.0 && anomaly.score > max * ESCALATION_FACTOR)
        .unwrap_or(false);
    value_worse || score_worse
}

fn suppress_reason(rule: &LearnedRule) -> String {
    format!(
        "regla aprendida #{} ({} · {} · {}× confirmada)",
        rule.id, rule.verdict, rule.source, rule.corroborations
    )
}

/// Decides whether a new/updated anomaly is covered by an active learned
/// benign rule (suppress), exceeds its learned envelope (escalate/alert), or
/// has no applicable rule.
pub fn evaluate_learned_rule(
    conn: &Connection,
    anomaly: &Anomaly,
    now: i64,
) -> AppResult<LearnedDecision> {
    if anomaly.severity == "critical" {
        return Ok(LearnedDecision::None);
    }
    let process_name = normalize_process(anomaly.top_process_name.as_deref());
    let Some(rule) = find_rule(conn, &anomaly.kind, &process_name)? else {
        return Ok(LearnedDecision::None);
    };
    if !rule_allows_suppression(&rule) || rule_expired(&rule, now) {
        return Ok(LearnedDecision::None);
    }
    if exceeds_envelope(&rule, anomaly) {
        return Ok(LearnedDecision::Escalated { rule_id: rule.id });
    }
    Ok(LearnedDecision::Suppress {
        rule_id: rule.id,
        reason: suppress_reason(&rule),
    })
}

/// Continues the decision for an anomaly that already has a suppression row.
/// The episode's top process can change between ticks (another process may
/// lead the I/O ranking), so a suppressed episode stays suppressed under the
/// rule that silenced it unless it turns critical, the rule is disabled/expired
/// or the anomaly worsens beyond twice the learned benign envelope.
pub fn evaluate_existing_suppression(
    conn: &Connection,
    anomaly: &Anomaly,
    now: i64,
) -> AppResult<Option<LearnedDecision>> {
    if anomaly.severity == "critical" {
        return Ok(None);
    }
    let rule_id: Option<Option<i64>> = conn
        .query_row(
            "SELECT rule_id FROM alert_suppressions WHERE anomaly_id = ?1",
            params![anomaly.id],
            |row| row.get(0),
        )
        .optional()?;
    let Some(Some(rule_id)) = rule_id else {
        return Ok(None);
    };
    let Some(rule) = get_rule_by_id(conn, rule_id)? else {
        return Ok(None);
    };
    if !rule_allows_suppression(&rule) || rule_expired(&rule, now) {
        return Ok(None);
    }
    if exceeds_envelope(&rule, anomaly) {
        return Ok(Some(LearnedDecision::Escalated { rule_id }));
    }
    Ok(Some(LearnedDecision::Suppress {
        rule_id,
        reason: suppress_reason(&rule),
    }))
}

/// Records the suppression once per anomaly and increments the rule hits.
pub fn record_suppression(
    conn: &Connection,
    anomaly: &Anomaly,
    rule_id: i64,
    reason: &str,
    now: i64,
) -> AppResult<bool> {
    let changed = conn.execute(
        "INSERT OR IGNORE INTO alert_suppressions
            (anomaly_id, created_at, rule_id, kind, process_name, severity, value, unit, reason)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            anomaly.id,
            now,
            rule_id,
            anomaly.kind,
            anomaly.top_process_name,
            anomaly.severity,
            anomaly.value,
            anomaly.unit,
            reason
        ],
    )?;
    if changed > 0 {
        conn.execute(
            "UPDATE learned_alert_rules SET hits = hits + 1, last_hit_at = ?2 WHERE id = ?1",
            params![rule_id, now],
        )?;
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::migrations::test_connection;

    fn seed_anomaly(conn: &Connection, kind: &str, severity: &str, process: Option<&str>, value: f64, score: f64) -> i64 {
        let session_id = crate::storage::repository::create_session(conn, 1_000, "0.1.0", 8, 16.0, Some(1))
            .expect("session");
        conn.execute(
            "INSERT INTO anomalies (session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, top_process_name, context_json)
             VALUES (?1, ?2, ?3, 1000, 1000, ?4, 100.0, 'ms', ?5, 'prueba', ?6, '{}')",
            params![session_id, kind, severity, value, score, process],
        )
        .unwrap();
        conn.last_insert_rowid()
    }

    fn feedback<'a>(anomaly_id: i64, verdict: &'a str, source: &'a str) -> Feedback<'a> {
        Feedback {
            anomaly_id,
            verdict,
            source,
            confidence: Some(0.9),
            note: Some("prueba"),
            signature_valid: Some(true),
            exe_path: Some("C:\\Windows\\System32\\demo.exe"),
            sha256: Some("abc123"),
            user_confirmed: false,
        }
    }

    #[test]
    fn hermes_benign_rule_needs_two_signed_corroborations_before_suppressing() {
        let conn = test_connection();
        let a1 = seed_anomaly(&conn, "ssd_latency", "warning", Some("Demo.exe"), 120.0, 1.2);
        let a2 = seed_anomaly(&conn, "ssd_latency", "warning", Some("demo.exe"), 150.0, 1.5);
        let rule = record_feedback(&conn, feedback(a1, "benign", "hermes"), 10_000).unwrap();
        assert_eq!(rule.process_name, "demo.exe");
        assert_eq!(rule.corroborations, 1);
        assert!(!rule.auto_suppress);
        assert!(rule.signature_valid == Some(true));
        assert_eq!(rule.expires_at, Some(10_000 + HERMES_TTL_MS));

        let rule = record_feedback(&conn, feedback(a2, "benign", "hermes"), 20_000).unwrap();
        assert_eq!(rule.corroborations, 2);
        assert!(rule.auto_suppress);
        assert_eq!(rule.max_benign_value, Some(150.0));
        assert_eq!(rule.expires_at, Some(20_000 + HERMES_TTL_MS));
    }

    #[test]
    fn unsigned_hermes_benign_needs_three_corroborations_before_suppressing() {
        let conn = test_connection();
        let a1 = seed_anomaly(&conn, "cpu_sustained", "warning", Some("weird.exe"), 95.0, 1.05);
        let a2 = seed_anomaly(&conn, "cpu_sustained", "warning", Some("weird.exe"), 96.0, 1.07);
        let a3 = seed_anomaly(&conn, "cpu_sustained", "warning", Some("weird.exe"), 97.0, 1.08);
        let mut input = feedback(a1, "benign", "hermes");
        input.signature_valid = Some(false);
        let rule = record_feedback(&conn, input, 1_000).unwrap();
        assert!(!rule.auto_suppress);
        let mut input2 = feedback(a2, "benign", "hermes");
        input2.signature_valid = None;
        let rule = record_feedback(&conn, input2, 2_000).unwrap();
        assert_eq!(rule.corroborations, 2);
        assert!(
            !rule.auto_suppress,
            "two unsigned/unverified corroborations are not enough"
        );
        let mut input3 = feedback(a3, "benign", "hermes");
        input3.signature_valid = Some(false);
        let rule = record_feedback(&conn, input3, 3_000).unwrap();
        assert_eq!(rule.corroborations, 3);
        assert_eq!(rule.source, "hermes");
        assert!(rule.auto_suppress, "third distinct unsigned corroboration suppresses");
        assert_eq!(rule.expires_at, Some(3_000 + HERMES_TTL_MS));
    }

    #[test]
    fn unsigned_hermes_benign_user_confirmation_enables_immediately() {
        let conn = test_connection();
        let a1 = seed_anomaly(&conn, "cpu_sustained", "warning", Some("weird.exe"), 95.0, 1.05);
        let a2 = seed_anomaly(&conn, "cpu_sustained", "warning", Some("weird.exe"), 96.0, 1.07);
        let mut input = feedback(a1, "benign", "hermes");
        input.signature_valid = Some(false);
        let rule = record_feedback(&conn, input, 1_000).unwrap();
        assert!(!rule.auto_suppress);
        let rule = record_feedback_user(&conn, a2, "benign", Some("es normal"), 2_000).unwrap();
        assert_eq!(rule.source, "user");
        assert!(rule.auto_suppress);
        assert!(rule.enabled);
        assert_eq!(rule.expires_at, Some(2_000 + USER_TTL_MS));
    }

    #[test]
    fn suspicious_verdict_overrides_benign_rule_and_never_suppresses() {
        let conn = test_connection();
        let a1 = seed_anomaly(&conn, "ram_pressure", "warning", Some("tool.exe"), 92.0, 1.02);
        let a2 = seed_anomaly(&conn, "ram_pressure", "warning", Some("tool.exe"), 93.0, 1.03);
        record_feedback_user(&conn, a1, "benign", None, 1_000).unwrap();
        let rule = record_feedback(&conn, feedback(a2, "suspicious", "hermes"), 2_000).unwrap();
        assert_eq!(rule.verdict, "suspicious");
        assert_eq!(rule.corroborations, 1);
        assert!(!rule.auto_suppress);
        assert_eq!(rule.max_benign_value, None);
        let decision = evaluate_learned_rule(
            &conn,
            &Anomaly {
                id: a2,
                kind: "ram_pressure".into(),
                severity: "warning".into(),
                value: 93.0,
                score: 1.03,
                top_process_name: Some("tool.exe".into()),
                ..Anomaly::default()
            },
            3_000,
        )
        .unwrap();
        assert_eq!(decision, LearnedDecision::None);
    }

    #[test]
    fn suppression_respects_critical_expiry_toggle_and_worsening() {
        let conn = test_connection();
        let a1 = seed_anomaly(&conn, "ssd_latency", "warning", Some("demo.exe"), 120.0, 1.2);
        let rule = record_feedback_user(&conn, a1, "expected", None, 10_000).unwrap();
        assert!(rule.auto_suppress);

        let anomaly = Anomaly {
            id: 999,
            kind: "ssd_latency".into(),
            severity: "warning".into(),
            value: 130.0,
            score: 1.3,
            top_process_name: Some("Demo.exe".into()),
            ..Anomaly::default()
        };
        assert!(matches!(
            evaluate_learned_rule(&conn, &anomaly, 11_000).unwrap(),
            LearnedDecision::Suppress { .. }
        ));
        // Critical never consults the rule.
        let mut critical = anomaly.clone();
        critical.severity = "critical".into();
        assert_eq!(evaluate_learned_rule(&conn, &critical, 11_000).unwrap(), LearnedDecision::None);
        // Value > 2x the learned benign maximum escalates.
        let mut worse = anomaly.clone();
        worse.value = 250.0;
        assert!(matches!(
            evaluate_learned_rule(&conn, &worse, 11_000).unwrap(),
            LearnedDecision::Escalated { .. }
        ));
        // Score > 2x also escalates.
        let mut worse_score = anomaly.clone();
        worse_score.score = 2.5;
        assert!(matches!(
            evaluate_learned_rule(&conn, &worse_score, 11_000).unwrap(),
            LearnedDecision::Escalated { .. }
        ));
        // Expired rule no longer applies.
        assert_eq!(evaluate_learned_rule(&conn, &anomaly, 10_000 + USER_TTL_MS).unwrap(), LearnedDecision::None);
        // Disabled rule no longer applies.
        assert!(set_rule_enabled(&conn, rule.id, false).unwrap());
        assert_eq!(evaluate_learned_rule(&conn, &anomaly, 12_000).unwrap(), LearnedDecision::None);
        assert!(set_rule_enabled(&conn, rule.id, true).unwrap());
        // Suppression row is recorded once and hits increment once.
        assert!(record_suppression(&conn, &anomaly, rule.id, "test", 12_000).unwrap());
        assert!(!record_suppression(&conn, &anomaly, rule.id, "test", 13_000).unwrap());
        let listed = list_suppressions(&conn, 10).unwrap();
        assert_eq!(listed.len(), 1);
        let rules = list_rules(&conn).unwrap();
        assert_eq!(rules[0].hits, 1);
        assert!(suppression_for_anomaly(&conn, 999).unwrap().is_some());
    }

    #[test]
    fn tool_gateway_validates_arguments_and_user_confirmed_marks_user() {
        let sqlite_path = std::env::temp_dir().join(format!(
            "blackbox-learning-tool-test-{}-{}.db",
            std::process::id(),
            now_ms()
        ));
        let db = Db::open(&sqlite_path).unwrap();
        // Use the real writer Db for the tool test: seed a session + anomaly via its connection.
        {
            let c = db.lock().unwrap();
            crate::storage::repository::create_session(&c, 1_000, "0.1.0", 8, 16.0, Some(1)).unwrap();
            c.execute(
                "INSERT INTO anomalies (session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, top_process_name, context_json)
                 VALUES (1, 'cpu_sustained', 'warning', 1000, 1000, 95.0, 90.0, '%', 1.05, 'prueba', 'demo.exe', '{}')",
                [],
            )
            .unwrap();
        }
        let mut args = Map::new();
        args.insert("anomalyId".into(), json!(1));
        args.insert("verdict".into(), json!("benign"));
        args.insert("userConfirmed".into(), json!(true));
        args.insert("reason".into(), json!("el usuario dijo que es normal"));
        let out = record_feedback_tool(&db, &args).unwrap();
        assert_eq!(out["ruleId"], 1);
        assert_eq!(out["source"], "user");
        assert_eq!(out["autoSuppress"], true);
        assert_eq!(out["verdict"], "benign");

        let mut bad = args.clone();
        bad.insert("anomalyId".into(), json!(0));
        assert!(record_feedback_tool(&db, &bad).is_err());
        let mut bad_verdict = args.clone();
        bad_verdict.insert("verdict".into(), json!("muy-malo"));
        assert!(record_feedback_tool(&db, &bad_verdict).is_err());
        let mut missing = args.clone();
        missing.insert("anomalyId".into(), json!(999));
        assert!(record_feedback_tool(&db, &missing).is_err());
        let mut bad_conf = args.clone();
        bad_conf.insert("confidence".into(), json!(1.5));
        assert!(record_feedback_tool(&db, &bad_conf).is_err());
        let mut bad_type = args.clone();
        bad_type.insert("confidence".into(), json!("alta"));
        assert!(record_feedback_tool(&db, &bad_type).is_err());
        assert!(db.lock().unwrap().execute("DELETE FROM anomalies", []).is_ok());
        drop(db);
        let _ = std::fs::remove_file(&sqlite_path);
    }

    #[test]
    fn delete_rule_keeps_suppression_history_and_rules_are_listed() {
        let conn = test_connection();
        let a1 = seed_anomaly(&conn, "ram_pressure", "warning", Some("demo.exe"), 92.0, 1.02);
        let rule = record_feedback_user(&conn, a1, "benign", Some("normal"), 5_000).unwrap();
        let anomaly = Anomaly {
            id: 77,
            kind: "ram_pressure".into(),
            severity: "warning".into(),
            value: 93.0,
            score: 1.03,
            top_process_name: Some("demo.exe".into()),
            ..Anomaly::default()
        };
        record_suppression(&conn, &anomaly, rule.id, "r", 6_000).unwrap();
        let listed = list_rules(&conn).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].note.as_deref(), Some("normal"));
        assert!(delete_rule(&conn, rule.id).unwrap());
        assert!(list_rules(&conn).unwrap().is_empty());
        let suppressions = list_suppressions(&conn, 10).unwrap();
        assert_eq!(suppressions.len(), 1);
        assert_eq!(suppressions[0].rule_id, None, "FK sets rule_id NULL on delete");
        let _ = a1;
    }

    #[test]
    fn repeated_anomaly_does_not_corroborate_twice_after_another_anomaly() {
        let conn = test_connection();
        let a1 = seed_anomaly(&conn, "ssd_latency", "warning", Some("weird.exe"), 120.0, 1.2);
        let a2 = seed_anomaly(&conn, "ssd_latency", "warning", Some("weird.exe"), 125.0, 1.25);
        let a3 = seed_anomaly(&conn, "ssd_latency", "warning", Some("weird.exe"), 130.0, 1.3);
        let unsigned = |id: i64| {
            let mut input = feedback(id, "benign", "hermes");
            input.signature_valid = Some(false);
            input
        };
        let rule = record_feedback(&conn, unsigned(a1), 1_000).unwrap();
        assert_eq!((rule.corroborations, rule.auto_suppress), (1, false));
        let rule = record_feedback(&conn, unsigned(a2), 2_000).unwrap();
        assert_eq!((rule.corroborations, rule.auto_suppress), (2, false));
        let rule = record_feedback(&conn, unsigned(a1), 3_000).unwrap();
        assert_eq!(
            (rule.corroborations, rule.auto_suppress),
            (2, false),
            "repeating a1 after a2 must not corroborate twice"
        );
        let rule = record_feedback(&conn, unsigned(a3), 4_000).unwrap();
        assert_eq!((rule.corroborations, rule.auto_suppress), (3, true));
        let events: i64 = conn
            .query_row("SELECT COUNT(*) FROM learned_rule_corroborations", [], |row| row.get(0))
            .unwrap();
        assert_eq!(events, 3, "one tracked corroboration per distinct anomaly");
    }

    #[test]
    fn user_confirmed_rule_not_downgraded_by_benign_hermes_feedback() {
        let conn = test_connection();
        let a1 = seed_anomaly(&conn, "ssd_latency", "warning", Some("Demo.exe"), 120.0, 1.2);
        let a2 = seed_anomaly(&conn, "ssd_latency", "warning", Some("demo.exe"), 125.0, 1.25);
        let rule = record_feedback_user(&conn, a1, "benign", None, 1_000).unwrap();
        assert!(rule.auto_suppress);
        assert_eq!(rule.source, "user");

        // A later benign Hermes verdict on another anomaly (unsigned) must not
        // downgrade the user's immediate suppression.
        let mut hermes = feedback(a2, "benign", "hermes");
        hermes.signature_valid = Some(false);
        let rule = record_feedback(&conn, hermes, 2_000).unwrap();
        assert_eq!(rule.source, "user", "user confirmation is not downgraded");
        assert!(rule.auto_suppress, "auto-suppression stays on");
        assert_eq!(rule.corroborations, 2);
        assert_eq!(rule.expires_at, Some(2_000 + USER_TTL_MS));

        let anomaly = Anomaly {
            id: 900,
            kind: "ssd_latency".into(),
            severity: "warning".into(),
            value: 130.0,
            score: 1.3,
            top_process_name: Some("Demo.exe".into()),
            ..Anomaly::default()
        };
        assert!(matches!(
            evaluate_learned_rule(&conn, &anomaly, 3_000).unwrap(),
            LearnedDecision::Suppress { .. }
        ));
    }

    #[test]
    fn user_benign_verdict_after_nonbenign_rule_is_user_auto() {
        let conn = test_connection();
        let a1 = seed_anomaly(&conn, "cpu_sustained", "warning", Some("tool.exe"), 95.0, 1.05);
        let a2 = seed_anomaly(&conn, "cpu_sustained", "warning", Some("tool.exe"), 96.0, 1.06);
        let rule = record_feedback(&conn, feedback(a1, "suspicious", "hermes"), 1_000).unwrap();
        assert_eq!(rule.verdict, "suspicious");
        assert!(!rule.auto_suppress);

        let rule = record_feedback_user(&conn, a2, "benign", Some("es normal"), 2_000).unwrap();
        assert_eq!(rule.verdict, "benign");
        assert_eq!(rule.source, "user", "user benign verdict must be user-sourced");
        assert!(rule.auto_suppress);
        assert_eq!(rule.corroborations, 1);
        assert_eq!(rule.expires_at, Some(2_000 + USER_TTL_MS));

        let anomaly = Anomaly {
            id: 901,
            kind: "cpu_sustained".into(),
            severity: "warning".into(),
            value: 97.0,
            score: 1.08,
            top_process_name: Some("tool.exe".into()),
            ..Anomaly::default()
        };
        assert!(matches!(
            evaluate_learned_rule(&conn, &anomaly, 3_000).unwrap(),
            LearnedDecision::Suppress { .. }
        ));
    }

    #[test]
    fn record_feedback_rejects_unknown_args_and_counts_anomaly_corroborations_once() {
        let sqlite_path = std::env::temp_dir().join(format!(
            "blackbox-learning-corr-test-{}-{}.db",
            std::process::id(),
            now_ms()
        ));
        let db = Db::open(&sqlite_path).unwrap();
        {
            let c = db.lock().unwrap();
            crate::storage::repository::create_session(&c, 1_000, "0.1.0", 8, 16.0, Some(1)).unwrap();
            for (id, value) in [(1i64, 120.0f64), (2, 125.0)] {
                c.execute(
                    "INSERT INTO anomalies (id, session_id, kind, severity, started_at, peak_at, value, threshold, unit, score, message, top_process_name, context_json)
                     VALUES (?1, 1, 'cpu_sustained', 'warning', 1000, 1000, ?2, 100.0, '%', 1.2, 'prueba', 'demo.exe', '{}')",
                    rusqlite::params![id, value],
                )
                .unwrap();
            }
        }
        let mut args = Map::new();
        args.insert("anomalyId".into(), json!(1));
        args.insert("verdict".into(), json!("benign"));
        args.insert("signatureValid".into(), json!(true));
        let first = record_feedback_tool(&db, &args).unwrap();
        assert_eq!(first["corroborations"], 1);
        assert_eq!(first["autoSuppress"], false);
        let repeat = record_feedback_tool(&db, &args).unwrap();
        assert_eq!(repeat["corroborations"], 1, "same anomaly cannot corroborate twice");
        assert_eq!(repeat["autoSuppress"], false);

        let mut second = args.clone();
        second.insert("anomalyId".into(), json!(2));
        let second_out = record_feedback_tool(&db, &second).unwrap();
        assert_eq!(second_out["corroborations"], 2);
        assert_eq!(second_out["autoSuppress"], true);

        let mut unknown = args.clone();
        unknown.insert("source".into(), json!("user"));
        let err = record_feedback_tool(&db, &unknown).unwrap_err();
        assert!(
            matches!(err, AppError::InvalidInput(ref message) if message.contains("desconocido")),
            "unexpected error: {err:?}"
        );
        let mut too_long = args.clone();
        too_long.insert("reason".into(), json!("x".repeat(501)));
        assert!(matches!(
            record_feedback_tool(&db, &too_long).unwrap_err(),
            AppError::InvalidInput(_)
        ));
        drop(db);
        let _ = std::fs::remove_file(&sqlite_path);
    }
}
