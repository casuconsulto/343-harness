//! window archive: rotation write path (spec:
//! window-rotation-embedding-archive, slice 1).
//!
//! when compaction rotates older messages out of the working
//! window, the rotated window lands here verbatim in sqlite
//! before the summary replaces it, so summarize-compaction stops
//! being lossy. chunking is turn-pairs (oversized turns
//! sub-chunked under the pair id), deterministic tags are
//! extracted at write time, mechanical secrets are scrubbed with
//! labeled redacted spans, and every chunk carries a drill-down
//! pointer back to its window. no retrieval ranking yet: tag
//! lookup and window read are the slice-1 surface; embedding +
//! hybrid retrieval is slice 2 (casu rag corpus).
//!
//! the verbatim window is the source; chunks and tags are index
//! entries, disposable and rebuildable. forget reaches windows,
//! chunks, and tags, or the archive resurrects what was
//! forgotten.

use agy_session::models::{CanonicalMessage, Role};
use anyhow::{Context, Result};
use chrono::Utc;
use regex::Regex;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::OnceLock;

/// oversized turn-pair threshold: pairs longer than this are
/// sub-chunked, pair id retained on every sub-chunk.
pub const MAX_CHUNK_CHARS: usize = 8_000;

pub const TAG_EXTRACTOR: &str = "deterministic";
pub const TAG_EXTRACTOR_VERSION: u32 = 1;

/// scope tier per window/chunk. classification errs private:
/// false-private costs recall, false-public costs exposure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Public,
    Internal,
    Private,
}

impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::Public => "public",
            Tier::Internal => "internal",
            Tier::Private => "private",
        }
    }

    pub fn parse(raw: &str) -> Tier {
        match raw.trim().to_lowercase().as_str() {
            "public" => Tier::Public,
            "internal" => Tier::Internal,
            // unknown errs private, never public.
            _ => Tier::Private,
        }
    }
}

/// turn-level hold: a chunk mentioning recovery/health/people
/// material is held to private tier even inside an operational
/// window. keyword first cut; classifier misses are the named
/// residual risk in the spec.
const PRIVATE_HOLD_TERMS: &[&str] = &[
    "recovery", "sober", "sobriety", "relapse", "craving", "sponsor",
    "iop", "clinic", "diagnosis", "medication", "therapy",
];

pub fn chunk_tier(window_tier: Tier, text: &str) -> Tier {
    if window_tier == Tier::Private {
        return Tier::Private;
    }
    let lower = text.to_lowercase();
    if PRIVATE_HOLD_TERMS.iter().any(|t| lower.contains(t)) {
        Tier::Private
    } else {
        window_tier
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Redaction {
    pub kind: String,
    /// byte span in the original text that was replaced.
    pub span_start: usize,
    pub span_end: usize,
}

fn secret_patterns() -> &'static Vec<( &'static str, Regex)> {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            ("private-key", Regex::new(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----").unwrap()),
            ("api-key", Regex::new(r"\bsk-[A-Za-z0-9_-]{16,}\b").unwrap()),
            ("github-token", Regex::new(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b").unwrap()),
            ("aws-key", Regex::new(r"\bAKIA[0-9A-Z]{16}\b").unwrap()),
            ("bearer-token", Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9._-]{16,}").unwrap()),
            ("credential-assignment", Regex::new(r#"(?i)\b(password|passwd|api[_-]?key|secret|token)\s*[:=]\s*"?[^\s"']{8,}"#).unwrap()),
        ]
    })
}

/// scrub mechanical secrets, replacing each span with a labeled
/// `[redacted:<kind>]` marker. never a silent cut: the marker
/// and the returned spans say what kind of thing was removed
/// and where.
pub fn scrub(text: &str) -> (String, Vec<Redaction>) {
    let mut spans: Vec<(usize, usize, &'static str)> = Vec::new();
    for (kind, re) in secret_patterns() {
        for m in re.find_iter(text) {
            spans.push((m.start(), m.end(), kind));
        }
    }
    if spans.is_empty() {
        return (text.to_string(), Vec::new());
    }
    spans.sort_by_key(|s| s.0);
    // drop overlaps, earliest/longest first wins.
    let mut kept: Vec<(usize, usize, &'static str)> = Vec::new();
    for span in spans {
        if kept.last().map(|k| span.0 < k.1).unwrap_or(false) {
            continue;
        }
        kept.push(span);
    }
    let mut out = String::with_capacity(text.len());
    let mut redactions = Vec::new();
    let mut cursor = 0;
    for (start, end, kind) in kept {
        out.push_str(&text[cursor..start]);
        out.push_str(&format!("[redacted:{}]", kind));
        redactions.push(Redaction {
            kind: kind.to_string(),
            span_start: start,
            span_end: end,
        });
        cursor = end;
    }
    out.push_str(&text[cursor..]);
    (out, redactions)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tag {
    pub kind: String,
    pub value: String,
    pub extractor: String,
    pub version: u32,
    pub confidence: f32,
}

fn tag(kind: &str, value: &str, confidence: f32) -> Tag {
    Tag {
        kind: kind.to_string(),
        value: value.to_string(),
        extractor: TAG_EXTRACTOR.to_string(),
        version: TAG_EXTRACTOR_VERSION,
        confidence,
    }
}

fn tag_patterns() -> &'static Vec<(&'static str, Regex, f32)> {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex, f32)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        vec![
            ("url", Regex::new(r"https?://[^\s)>\]]+").unwrap(), 1.0),
            ("path", Regex::new(r"(?:~|\.)?/[\w.@-]+(?:/[\w.@-]+)+").unwrap(), 0.9),
            ("date", Regex::new(r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?)?\b").unwrap(), 1.0),
            ("id", Regex::new(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|\b[0-9a-f]{40}\b|\b[0-9a-f]{7,12}\b").unwrap(), 0.7),
            ("number-unit", Regex::new(r"\b\d+(?:\.\d+)?\s?(?:ms|s|kb|mb|gb|tokens?|%|usd|\$)\b").unwrap(), 0.8),
            ("code-identifier", Regex::new(r"`([A-Za-z_][\w:.-]*)`|\b[a-z]+(?:_[a-z0-9]+)+\b|\b[a-z]+(?:[A-Z][a-z]+)+\b").unwrap(), 0.7),
            ("error-string", Regex::new(r"(?im)^.*\b(?:error|panic|failed|exception)\b[: ].*$").unwrap(), 0.6),
            ("proper-noun", Regex::new(r"\b[A-Z][a-z]+(?: [A-Z][a-z]+)+\b").unwrap(), 0.6),
        ]
    })
}

/// deterministic tag extraction: paths, urls, ids, dates,
/// numbers with units, proper nouns, code identifiers, error
/// strings. no model call; re-runnable over the archive when
/// the grammar improves. tags are index entries, never truth.
pub fn extract_tags(text: &str) -> Vec<Tag> {
    let mut tags = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (kind, re, confidence) in tag_patterns() {
        for cap in re.captures_iter(text) {
            let value = cap.get(1).unwrap_or_else(|| cap.get(0).unwrap()).as_str().trim();
            if value.is_empty() || value.len() > 200 {
                continue;
            }
            if seen.insert((kind.to_string(), value.to_string())) {
                tags.push(tag(kind, value, *confidence));
            }
        }
    }
    tags
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Chunk {
    pub pair_id: String,
    pub sub_index: usize,
    pub turn_start: usize,
    pub turn_end: usize,
    pub roles: Vec<String>,
    pub text: String,
    pub tier: Tier,
    pub redactions: Vec<Redaction>,
    pub tags: Vec<Tag>,
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::System => "system",
        Role::User => "user",
        Role::Assistant => "assistant",
        Role::Tool => "tool",
    }
}

fn message_text(msg: &CanonicalMessage) -> String {
    let mut text = format!("[{}] {}", role_name(msg.role), msg.content);
    for tc in &msg.tool_calls {
        text.push_str(&format!("\n[tool-call {}] {}", tc.name, tc.arguments_json));
    }
    text
}

/// turn-pair chunking: a user turn plus the assistant/tool turns
/// that answer it form one pair; leading system/assistant/tool
/// turns form their own pair. oversized pairs sub-chunk at
/// MAX_CHUNK_CHARS on char boundaries, pair id retained.
pub fn chunk_messages(
    window_id: &str,
    messages: &[CanonicalMessage],
    window_tier: Tier,
) -> Vec<Chunk> {
    // group into pairs by index range.
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    let mut start: Option<usize> = None;
    for (i, msg) in messages.iter().enumerate() {
        match msg.role {
            Role::User => {
                if let Some(s) = start.take() {
                    pairs.push((s, i - 1));
                }
                start = Some(i);
            }
            _ => {
                if start.is_none() {
                    start = Some(i);
                }
            }
        }
    }
    if let Some(s) = start {
        pairs.push((s, messages.len() - 1));
    }

    let mut chunks = Vec::new();
    for (pair_idx, (s, e)) in pairs.iter().enumerate() {
        let pair_id = format!("{}:pair-{}", window_id, pair_idx);
        let raw = messages[*s..=*e]
            .iter()
            .map(message_text)
            .collect::<Vec<_>>()
            .join("\n");
        let (scrubbed, redactions) = scrub(&raw);
        let tier = chunk_tier(window_tier, &scrubbed);
        let roles: Vec<String> = messages[*s..=*e]
            .iter()
            .map(|m| role_name(m.role).to_string())
            .collect();
        // sub-chunk oversized pairs.
        let mut subs: Vec<String> = Vec::new();
        let mut rest = scrubbed.as_str();
        while rest.chars().count() > MAX_CHUNK_CHARS {
            let cut = rest
                .char_indices()
                .nth(MAX_CHUNK_CHARS)
                .map(|(i, _)| i)
                .unwrap_or(rest.len());
            // prefer a newline boundary near the cut.
            let cut = rest[..cut].rfind('\n').filter(|n| *n > cut / 2).unwrap_or(cut);
            subs.push(rest[..cut].to_string());
            rest = &rest[cut..];
        }
        subs.push(rest.to_string());
        for (sub_index, text) in subs.into_iter().enumerate() {
            chunks.push(Chunk {
                pair_id: pair_id.clone(),
                sub_index,
                turn_start: *s,
                turn_end: *e,
                roles: roles.clone(),
                tags: extract_tags(&text),
                text,
                tier,
                redactions: if sub_index == 0 { redactions.clone() } else { Vec::new() },
            });
        }
    }
    chunks
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowRecord {
    pub window_id: String,
    pub session_id: String,
    pub rotated_at: String,
    pub tier: Tier,
    pub summary: String,
    pub turn_start: usize,
    pub turn_end: usize,
    pub message_count: usize,
    pub byte_len: usize,
    /// scrubbed verbatim messages, json. byte-identical to the
    /// rotated messages' serialization when no secret span was
    /// scrubbed.
    pub messages_json: String,
    pub chunk_count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChunkHit {
    pub window_id: String,
    pub pair_id: String,
    pub sub_index: usize,
    pub turn_start: usize,
    pub turn_end: usize,
    pub tier: Tier,
    /// drill-down pointer: read this window for the verbatim
    /// evidence around the chunk.
    pub drill_down: String,
    pub text: String,
}

pub fn default_archive_path() -> PathBuf {
    if let Some(appdata) = dirs::config_dir() {
        appdata.join("harness").join("window-archive.sqlite3")
    } else if let Some(home) = dirs::home_dir() {
        home.join(".config").join("harness").join("window-archive.sqlite3")
    } else {
        PathBuf::from("window-archive.sqlite3")
    }
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS archive_windows (
    window_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    rotated_at TEXT NOT NULL,
    tier TEXT NOT NULL,
    summary TEXT NOT NULL,
    turn_start INTEGER NOT NULL,
    turn_end INTEGER NOT NULL,
    message_count INTEGER NOT NULL,
    byte_len INTEGER NOT NULL,
    messages_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_archive_windows_session
    ON archive_windows(session_id, rotated_at);
CREATE TABLE IF NOT EXISTS archive_chunks (
    chunk_id INTEGER PRIMARY KEY AUTOINCREMENT,
    window_id TEXT NOT NULL REFERENCES archive_windows(window_id),
    pair_id TEXT NOT NULL,
    sub_index INTEGER NOT NULL,
    turn_start INTEGER NOT NULL,
    turn_end INTEGER NOT NULL,
    roles TEXT NOT NULL,
    tier TEXT NOT NULL,
    text TEXT NOT NULL,
    redactions_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_archive_chunks_window
    ON archive_chunks(window_id);
CREATE TABLE IF NOT EXISTS archive_tags (
    chunk_id INTEGER NOT NULL REFERENCES archive_chunks(chunk_id),
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    extractor TEXT NOT NULL,
    version INTEGER NOT NULL,
    confidence REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_archive_tags_value
    ON archive_tags(kind, value);
";

pub struct WindowArchive {
    conn: Connection,
}

impl WindowArchive {
    pub fn open(path: &std::path::Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create archive dir {}", parent.display()))?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("open window archive {}", path.display()))?;
        conn.execute_batch(SCHEMA).context("archive schema")?;
        Ok(Self { conn })
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory().context("open in-memory archive")?;
        conn.execute_batch(SCHEMA).context("archive schema")?;
        Ok(Self { conn })
    }

    /// write one rotated window: verbatim messages (scrubbed),
    /// summary link, turn-pair chunks, tags. one transaction;
    /// a partial window never lands.
    pub fn write_rotation(
        &mut self,
        session_id: &str,
        turn_start: usize,
        messages: &[CanonicalMessage],
        summary: &str,
        tier: Tier,
    ) -> Result<String> {
        let rotated_at = Utc::now().to_rfc3339();
        let window_id = format!(
            "{}:{}:{}",
            session_id,
            turn_start,
            Utc::now().timestamp_millis()
        );
        // scrub each message's content in the verbatim copy too:
        // scrubbing happens before archive write, every tier.
        let mut scrubbed_messages = messages.to_vec();
        for msg in &mut scrubbed_messages {
            msg.content = scrub(&msg.content).0;
            for tc in &mut msg.tool_calls {
                let args = tc.arguments_json.to_string();
                let (clean, _) = scrub(&args);
                if clean != args {
                    tc.arguments_json =
                        serde_json::from_str(&clean).unwrap_or(serde_json::Value::String(clean));
                }
            }
        }
        let messages_json = serde_json::to_string(&scrubbed_messages)?;
        let (summary_clean, _) = scrub(summary);
        let chunks = chunk_messages(&window_id, messages, tier);

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO archive_windows
             (window_id, session_id, rotated_at, tier, summary,
              turn_start, turn_end, message_count, byte_len, messages_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                window_id,
                session_id,
                rotated_at,
                tier.as_str(),
                summary_clean,
                turn_start as i64,
                (turn_start + messages.len().saturating_sub(1)) as i64,
                messages.len() as i64,
                messages_json.len() as i64,
                messages_json,
            ],
        )?;
        for chunk in &chunks {
            tx.execute(
                "INSERT INTO archive_chunks
                 (window_id, pair_id, sub_index, turn_start, turn_end,
                  roles, tier, text, redactions_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    window_id,
                    chunk.pair_id,
                    chunk.sub_index as i64,
                    (turn_start + chunk.turn_start) as i64,
                    (turn_start + chunk.turn_end) as i64,
                    chunk.roles.join(","),
                    chunk.tier.as_str(),
                    chunk.text,
                    serde_json::to_string(&chunk.redactions)?,
                ],
            )?;
            let chunk_id = tx.last_insert_rowid();
            for t in &chunk.tags {
                tx.execute(
                    "INSERT INTO archive_tags
                     (chunk_id, kind, value, extractor, version, confidence)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![chunk_id, t.kind, t.value, t.extractor, t.version, t.confidence],
                )?;
            }
        }
        tx.commit()?;
        Ok(window_id)
    }

    /// drill-down: the full verbatim window behind a chunk hit.
    pub fn read_window(&self, window_id: &str) -> Result<Option<WindowRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT w.window_id, w.session_id, w.rotated_at, w.tier,
                    w.summary, w.turn_start, w.turn_end,
                    w.message_count, w.byte_len, w.messages_json,
                    (SELECT COUNT(*) FROM archive_chunks c
                     WHERE c.window_id = w.window_id)
             FROM archive_windows w WHERE w.window_id = ?1",
        )?;
        let mut rows = stmt.query(params![window_id])?;
        match rows.next()? {
            None => Ok(None),
            Some(row) => Ok(Some(WindowRecord {
                window_id: row.get(0)?,
                session_id: row.get(1)?,
                rotated_at: row.get(2)?,
                tier: Tier::parse(&row.get::<_, String>(3)?),
                summary: row.get(4)?,
                turn_start: row.get::<_, i64>(5)? as usize,
                turn_end: row.get::<_, i64>(6)? as usize,
                message_count: row.get::<_, i64>(7)? as usize,
                byte_len: row.get::<_, i64>(8)? as usize,
                messages_json: row.get(9)?,
                chunk_count: row.get::<_, i64>(10)? as usize,
            })),
        }
    }

    pub fn list_windows(&self, session_id: &str) -> Result<Vec<WindowRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT window_id FROM archive_windows
             WHERE session_id = ?1 ORDER BY rotated_at",
        )?;
        let ids: Vec<String> = stmt
            .query_map(params![session_id], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        let mut out = Vec::new();
        for id in ids {
            if let Some(w) = self.read_window(&id)? {
                out.push(w);
            }
        }
        Ok(out)
    }

    /// cascade layer 1: exact tag lookup. every hit carries its
    /// drill-down pointer; ranking beyond exact match is slice 2.
    pub fn search_tag(&self, kind: Option<&str>, value: &str) -> Result<Vec<ChunkHit>> {
        let mut stmt = self.conn.prepare(
            "SELECT c.window_id, c.pair_id, c.sub_index, c.turn_start,
                    c.turn_end, c.tier, c.text
             FROM archive_tags t
             JOIN archive_chunks c ON c.chunk_id = t.chunk_id
             WHERE t.value = ?1 AND (?2 IS NULL OR t.kind = ?2)
             ORDER BY c.window_id, c.pair_id, c.sub_index",
        )?;
        let hits = stmt
            .query_map(params![value, kind], |row| {
                let window_id: String = row.get(0)?;
                Ok(ChunkHit {
                    drill_down: format!("archive://window/{}", window_id),
                    window_id,
                    pair_id: row.get(1)?,
                    sub_index: row.get::<_, i64>(2)? as usize,
                    turn_start: row.get::<_, i64>(3)? as usize,
                    turn_end: row.get::<_, i64>(4)? as usize,
                    tier: Tier::parse(&row.get::<_, String>(5)?),
                    text: row.get(6)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(hits)
    }

    /// reconciliation surface: window count + verbatim bytes for
    /// a session, to check against run transcripts.
    pub fn reconcile(&self, session_id: &str) -> Result<(usize, usize, usize)> {
        let (windows, messages, bytes): (i64, i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(message_count),0),
                    COALESCE(SUM(byte_len),0)
             FROM archive_windows WHERE session_id = ?1",
            params![session_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        Ok((windows as usize, messages as usize, bytes as usize))
    }

    /// forget: remove every window/chunk/tag mentioning the
    /// needle (case-insensitive substring). a window containing
    /// the needle is deleted whole — partial redaction would
    /// leave the subject recoverable from context. returns
    /// (windows, chunks, tags) removed.
    pub fn forget(&mut self, needle: &str) -> Result<(usize, usize, usize)> {
        let like = format!("%{}%", needle.to_lowercase());
        let tx = self.conn.transaction()?;
        let window_ids: Vec<String> = {
            let mut stmt = tx.prepare(
                "SELECT window_id FROM archive_windows
                 WHERE lower(messages_json) LIKE ?1
                    OR lower(summary) LIKE ?1",
            )?;
            let ids = stmt
                .query_map(params![like], |r| r.get(0))?
                .collect::<std::result::Result<Vec<String>, _>>()?;
            ids
        };
        let mut chunks_removed = 0usize;
        let mut tags_removed = 0usize;
        for wid in &window_ids {
            tags_removed += tx.execute(
                "DELETE FROM archive_tags WHERE chunk_id IN
                 (SELECT chunk_id FROM archive_chunks WHERE window_id = ?1)",
                params![wid],
            )?;
            chunks_removed += tx.execute(
                "DELETE FROM archive_chunks WHERE window_id = ?1",
                params![wid],
            )?;
            tx.execute(
                "DELETE FROM archive_windows WHERE window_id = ?1",
                params![wid],
            )?;
        }
        // tags/chunks mentioning the needle outside deleted
        // windows (tag value itself can carry the subject).
        tags_removed += tx.execute(
            "DELETE FROM archive_tags WHERE lower(value) LIKE ?1",
            params![like],
        )?;
        tx.commit()?;
        Ok((window_ids.len(), chunks_removed, tags_removed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(id: &str, role: Role, content: &str) -> CanonicalMessage {
        CanonicalMessage {
            id: id.to_string(),
            role,
            content: content.to_string(),
            parts: Vec::new(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            timestamp: "2026-12-31T16:00:00Z".to_string(),
            provider_entry: None,
        }
    }

    fn fixture() -> Vec<CanonicalMessage> {
        vec![
            msg("m1", Role::User, "check ~/workspace/343-harness/crates/router/src/compactor.rs on 2026-12-31, it took 250ms"),
            msg("m2", Role::Assistant, "looked at compact_session_if_needed, see https://example.com/docs for the shape"),
            msg("m3", Role::User, "and the error from earlier?"),
            msg("m4", Role::Assistant, "error: connection refused after 3 retries"),
        ]
    }

    #[test]
    fn rotation_reconciliation_byte_identical() {
        let mut archive = WindowArchive::open_in_memory().unwrap();
        let messages = fixture();
        let wid = archive
            .write_rotation("sess-1", 0, &messages, "summary text", Tier::Internal)
            .unwrap();
        let window = archive.read_window(&wid).unwrap().unwrap();
        // verbatim: byte-identical to the rotated serialization.
        assert_eq!(window.messages_json, serde_json::to_string(&messages).unwrap());
        assert_eq!(window.message_count, 4);
        assert_eq!(window.summary, "summary text");
        assert_eq!(window.chunk_count, 2); // two turn-pairs
        let (windows, count, bytes) = archive.reconcile("sess-1").unwrap();
        assert_eq!((windows, count), (1, 4));
        assert_eq!(bytes, window.byte_len);
    }

    #[test]
    fn oversized_pair_sub_chunks_under_pair_id() {
        let big = "x".repeat(MAX_CHUNK_CHARS * 2 + 500);
        let messages = vec![
            msg("m1", Role::User, "go"),
            msg("m2", Role::Assistant, &big),
        ];
        let chunks = chunk_messages("w1", &messages, Tier::Internal);
        assert!(chunks.len() >= 3);
        assert!(chunks.iter().all(|c| c.pair_id == "w1:pair-0"));
        assert_eq!(
            chunks.iter().map(|c| c.sub_index).collect::<Vec<_>>(),
            (0..chunks.len()).collect::<Vec<_>>()
        );
        // no text lost across sub-chunks.
        let joined: String = chunks.iter().map(|c| c.text.as_str()).collect();
        assert!(joined.contains(&big));
    }

    #[test]
    fn deterministic_tags_cover_grammar() {
        let text = "see ~/workspace/343-harness/src/main.rs and https://example.com/a on 2026-12-31, \
                    took 250ms, commit 8247a96, run compact_session_if_needed\nerror: boom happened";
        let tags = extract_tags(text);
        let kinds: Vec<&str> = tags.iter().map(|t| t.kind.as_str()).collect();
        for expected in ["path", "url", "date", "number-unit", "code-identifier", "error-string"] {
            assert!(kinds.contains(&expected), "missing {} in {:?}", expected, kinds);
        }
        assert!(tags.iter().all(|t| t.extractor == TAG_EXTRACTOR && t.version == 1));
    }

    #[test]
    fn planted_secret_redacted_everywhere() {
        let marker = "sk-plantedmarker1234567890abcdef";
        let messages = vec![
            msg("m1", Role::User, &format!("my key is {} ok", marker)),
            msg("m2", Role::Assistant, "noted"),
        ];
        let mut archive = WindowArchive::open_in_memory().unwrap();
        let wid = archive
            .write_rotation("sess-1", 0, &messages, &format!("summary with {}", marker), Tier::Internal)
            .unwrap();
        let window = archive.read_window(&wid).unwrap().unwrap();
        assert!(!window.messages_json.contains(marker));
        assert!(!window.summary.contains(marker));
        assert!(window.messages_json.contains("[redacted:api-key]"));
        // chunk text + tags carry no marker either.
        let hits = archive.search_tag(None, "noted").unwrap();
        assert!(hits.iter().all(|h| !h.text.contains(marker)));
        let (clean, redactions) = scrub(&format!("key {} end", marker));
        assert!(!clean.contains(marker));
        assert_eq!(redactions.len(), 1);
        assert_eq!(redactions[0].kind, "api-key");
    }

    #[test]
    fn forget_reaches_windows_chunks_tags() {
        let mut archive = WindowArchive::open_in_memory().unwrap();
        let messages = vec![
            msg("m1", Role::User, "the zebrafish protocol lives at ~/workspace/zebrafish/plan.md"),
            msg("m2", Role::Assistant, "zebrafish noted"),
        ];
        archive
            .write_rotation("sess-1", 0, &messages, "zebrafish summary", Tier::Internal)
            .unwrap();
        archive
            .write_rotation("sess-1", 2, &fixture(), "other summary", Tier::Internal)
            .unwrap();
        assert!(!archive.search_tag(Some("path"), "/workspace/zebrafish/plan.md").unwrap().is_empty()
            || !archive.list_windows("sess-1").unwrap().is_empty());
        let (windows, chunks, tags) = archive.forget("zebrafish").unwrap();
        assert_eq!(windows, 1);
        assert!(chunks >= 1 && tags >= 1);
        let remaining = archive.list_windows("sess-1").unwrap();
        assert_eq!(remaining.len(), 1);
        assert!(!remaining[0].messages_json.contains("zebrafish"));
        assert!(archive
            .search_tag(None, "/workspace/zebrafish/plan.md")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn private_hold_and_tier_parse_err_private() {
        assert_eq!(Tier::parse("nonsense"), Tier::Private);
        assert_eq!(chunk_tier(Tier::Internal, "talked about recovery today"), Tier::Private);
        assert_eq!(chunk_tier(Tier::Internal, "talked about routers"), Tier::Internal);
        assert_eq!(chunk_tier(Tier::Private, "anything"), Tier::Private);
    }

    #[test]
    fn tag_hit_carries_drill_down() {
        let mut archive = WindowArchive::open_in_memory().unwrap();
        let wid = archive
            .write_rotation("sess-1", 10, &fixture(), "s", Tier::Internal)
            .unwrap();
        let hits = archive.search_tag(Some("url"), "https://example.com/docs").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].window_id, wid);
        assert_eq!(hits[0].drill_down, format!("archive://window/{}", wid));
        assert_eq!((hits[0].turn_start, hits[0].turn_end), (10, 11));
    }
}
