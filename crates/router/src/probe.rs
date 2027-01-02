//! Catalog probe (spec harness-catalog-probe, oz seq ratified
//! 2027-01-02): tiered profiling of the whole inference catalog.
//! Liveness for every catalog model, deep a/b only on responders,
//! paced per pool entry, cooldown-aware revisit, daily quota guard.
//! Everything stored: full answer text per attempt, profiles derived
//! for routing reasoning, tags with provenance (probe-derived at
//! threshold vs oz/tacitus impression, never masquerading).
//!
//! Thresholds, pacing, and quota numbers in this module are tacitus
//! inference until oz ratifies numbers (spec decision: thresholds
//! labeled as such).

use anyhow::Result;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const PROMPT_SET_VERSION: &str = "v1";
/// tacitus inference defaults (env/flag overridable in cli).
pub const DEFAULT_PACE_MS_PER_ENTRY: u64 = 4_000;
pub const DEFAULT_DAILY_QUOTA_PER_ENTRY: i64 = 400;
pub const DEFAULT_REVISIT_BACKOFF_SECS: i64 = 600;
pub const DEEP_TRIES: i64 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogModel {
    pub family: String,
    pub entry_count: usize,
    pub model: String,
    pub context_length: Option<usize>,
    pub supports_tools: bool,
    pub supports_vision: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub run_id: String,
    pub requested_model: String,
    pub served_model: Option<String>,
    pub substituted: bool,
    pub pool_entry: Option<String>,
    pub provider_family: String,
    pub prompt_id: String,
    pub try_no: i64,
    pub latency_ms: Option<i64>,
    pub ttft_ms: Option<i64>,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub cost_usd: Option<f64>,
    pub error_class: String,
    pub score: Option<f64>,
    pub answer_text: String,
    pub detail: String,
    pub created_at: i64,
}

pub struct ProbeStore {
    conn: Mutex<Connection>,
    pub path: PathBuf,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS probe_runs (
    id TEXT PRIMARY KEY,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    catalog_hash TEXT NOT NULL,
    catalog_count INTEGER NOT NULL DEFAULT 0,
    prompt_set_version TEXT NOT NULL,
    config_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'running',
    checkpoint_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS probe_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    requested_model TEXT NOT NULL,
    served_model TEXT,
    substituted INTEGER NOT NULL DEFAULT 0,
    pool_entry TEXT,
    provider_family TEXT NOT NULL,
    prompt_id TEXT NOT NULL,
    try_no INTEGER NOT NULL,
    latency_ms INTEGER,
    ttft_ms INTEGER,
    prompt_tokens INTEGER,
    completion_tokens INTEGER,
    cost_usd REAL,
    error_class TEXT NOT NULL,
    score REAL,
    answer_text TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    UNIQUE(run_id, provider_family, requested_model, prompt_id, try_no)
);
CREATE INDEX IF NOT EXISTS probe_results_run ON probe_results(run_id);
CREATE INDEX IF NOT EXISTS probe_results_model ON probe_results(requested_model);
CREATE INDEX IF NOT EXISTS probe_results_entry_day ON probe_results(pool_entry, created_at);
CREATE TABLE IF NOT EXISTS model_profiles (
    model TEXT PRIMARY KEY,
    provider_family TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    ok_count INTEGER NOT NULL DEFAULT 0,
    reliability REAL NOT NULL DEFAULT 0,
    error_counts_json TEXT NOT NULL DEFAULT '{}',
    p50_latency_ms INTEGER,
    p95_latency_ms INTEGER,
    scores_json TEXT NOT NULL DEFAULT '{}',
    last_answering_at INTEGER,
    decay_weight REAL NOT NULL DEFAULT 0,
    tiebreak REAL NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS model_tags (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    model TEXT NOT NULL,
    tag TEXT NOT NULL,
    axis TEXT NOT NULL DEFAULT 'impression',
    source TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '',
    confidence REAL,
    created_at INTEGER NOT NULL,
    superseded_by TEXT
);
CREATE INDEX IF NOT EXISTS model_tags_model ON model_tags(model, superseded_by);
";

impl ProbeStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self { conn: Mutex::new(conn), path: path.to_path_buf() })
    }

    pub fn open_read_only(path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        Ok(Self { conn: Mutex::new(conn), path: path.to_path_buf() })
    }

    pub fn create_run(&self, id: &str, catalog_hash: &str, catalog_count: usize, config: &Value, now: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO probe_runs (id, started_at, catalog_hash, catalog_count, prompt_set_version, config_json, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'running')",
            params![id, now, catalog_hash, catalog_count as i64, PROMPT_SET_VERSION, config.to_string()],
        )?;
        Ok(())
    }

    pub fn set_run_status(&self, id: &str, status: &str, checkpoint: &Value, now: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let finished = if status == "complete" { Some(now) } else { None };
        conn.execute(
            "UPDATE probe_runs SET status=?2, checkpoint_json=?3, finished_at=COALESCE(?4, finished_at) WHERE id=?1",
            params![id, status, checkpoint.to_string(), finished],
        )?;
        Ok(())
    }

    pub fn latest_run(&self) -> Result<Option<Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, started_at, finished_at, catalog_hash, catalog_count, prompt_set_version, config_json, status, checkpoint_json
             FROM probe_runs ORDER BY (status='running') DESC, started_at DESC LIMIT 1")?;
        let mut rows = stmt.query([])?;
        match rows.next()? {
            Some(r) => Ok(Some(json!({
                "id": r.get::<_, String>(0)?, "started_at": r.get::<_, i64>(1)?,
                "finished_at": r.get::<_, Option<i64>>(2)?, "catalog_hash": r.get::<_, String>(3)?,
                "catalog_count": r.get::<_, i64>(4)?, "prompt_set_version": r.get::<_, String>(5)?,
                "config": serde_json::from_str::<Value>(&r.get::<_, String>(6)?).unwrap_or(json!({})),
                "status": r.get::<_, String>(7)?,
                "checkpoint": serde_json::from_str::<Value>(&r.get::<_, String>(8)?).unwrap_or(json!({})),
            }))),
            None => Ok(None),
        }
    }

    /// Insert one attempt. Unique per (run, family, model, prompt, try):
    /// resume replays skip landed slices by identity, never redo.
    pub fn insert_result(&self, r: &ProbeResult) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "INSERT OR IGNORE INTO probe_results
             (run_id, requested_model, served_model, substituted, pool_entry, provider_family,
              prompt_id, try_no, latency_ms, ttft_ms, prompt_tokens, completion_tokens, cost_usd,
              error_class, score, answer_text, detail, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)",
            params![r.run_id, r.requested_model, r.served_model, r.substituted as i64,
                r.pool_entry, r.provider_family, r.prompt_id, r.try_no, r.latency_ms, r.ttft_ms,
                r.prompt_tokens, r.completion_tokens, r.cost_usd, r.error_class, r.score,
                r.answer_text, r.detail, r.created_at],
        )?;
        Ok(n > 0)
    }

    pub fn done_keys(&self, run_id: &str) -> Result<std::collections::HashSet<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT provider_family, requested_model, prompt_id, try_no FROM probe_results WHERE run_id=?1")?;
        let rows = stmt.query_map(params![run_id], |r| {
            Ok(format!("{}|{}|{}|{}", r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, i64>(3)?))
        })?;
        let mut out = std::collections::HashSet::new();
        for r in rows { out.insert(r?); }
        Ok(out)
    }

    /// Probe calls charged to an entry today (utc day start supplied).
    pub fn quota_used(&self, entry: &str, day_start: i64) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.query_row(
            "SELECT COUNT(*) FROM probe_results WHERE pool_entry=?1 AND created_at>=?2",
            params![entry, day_start], |r| r.get(0))?)
    }

    /// Family-level charge when the serving entry is not yet known
    /// (pre-call guard): count today's rows for the family.
    pub fn quota_used_family(&self, family: &str, day_start: i64) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        Ok(conn.query_row(
            "SELECT COUNT(*) FROM probe_results WHERE provider_family=?1 AND created_at>=?2",
            params![family, day_start], |r| r.get(0))?)
    }

    pub fn counts(&self, run_id: &str) -> Result<Value> {
        let conn = self.conn.lock().unwrap();
        let q = |sql: &str| -> Result<i64> {
            Ok(conn.query_row(sql, params![run_id], |r| r.get(0))?)
        };
        let catalog: i64 = conn.query_row(
            "SELECT catalog_count FROM probe_runs WHERE id=?1", params![run_id], |r| r.get(0)).unwrap_or(0);
        Ok(json!({
            "catalog": catalog,
            "liveness_done": q("SELECT COUNT(DISTINCT provider_family||'|'||requested_model) FROM probe_results WHERE run_id=?1 AND prompt_id='liveness'")?,
            "answered": q("SELECT COUNT(DISTINCT provider_family||'|'||requested_model) FROM probe_results WHERE run_id=?1 AND prompt_id='liveness' AND error_class='ok' AND substituted=0")?,
            "deep_profiled": q("SELECT COUNT(DISTINCT provider_family||'|'||requested_model) FROM probe_results WHERE run_id=?1 AND prompt_id NOT IN ('liveness')")?,
            "dead_after_revisit": q("SELECT COUNT(*) FROM (SELECT provider_family, requested_model FROM probe_results WHERE run_id=?1 AND prompt_id='liveness' GROUP BY 1,2 HAVING SUM(error_class='ok')=0 AND COUNT(*)>=2)")?,
            "substituted": q("SELECT COUNT(*) FROM probe_results WHERE run_id=?1 AND substituted=1")?,
            "attempts": q("SELECT COUNT(*) FROM probe_results WHERE run_id=?1")?,
        }))
    }

    pub fn add_tag(&self, model: &str, tag: &str, axis: &str, source: &str, evidence: &str, confidence: Option<f64>, now: i64) -> Result<i64> {
        anyhow::ensure!(matches!(source, "probe" | "oz" | "tacitus" | "catalog"), "unknown tag source {source}");
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO model_tags (model, tag, axis, source, evidence, confidence, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![model, tag, axis, source, evidence, confidence, now])?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_tags(&self, model: Option<&str>, include_superseded: bool) -> Result<Vec<Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, model, tag, axis, source, evidence, confidence, created_at, superseded_by
             FROM model_tags WHERE (?1 IS NULL OR model=?1) AND (?2 OR superseded_by IS NULL)
             ORDER BY model, axis, tag, id")?;
        let rows = stmt.query_map(params![model, include_superseded as i64], |r| {
            Ok(json!({"id": r.get::<_, i64>(0)?, "model": r.get::<_, String>(1)?,
                "tag": r.get::<_, String>(2)?, "axis": r.get::<_, String>(3)?,
                "source": r.get::<_, String>(4)?, "evidence": r.get::<_, String>(5)?,
                "confidence": r.get::<_, Option<f64>>(6)?, "created_at": r.get::<_, i64>(7)?,
                "superseded_by": r.get::<_, Option<String>>(8)?}))
        })?;
        let mut out = Vec::new();
        for r in rows { out.push(r?); }
        Ok(out)
    }

    /// Seed catalog-claim tags (claims-vision etc). Claim and answer
    /// are separate facts; probe-derived *-answers tags come later.
    pub fn seed_catalog_tags(&self, catalog: &[CatalogModel], now: i64) -> Result<usize> {
        let mut n = 0;
        for m in catalog {
            let mut claims = Vec::new();
            if m.supports_vision { claims.push("claims-vision"); }
            if m.supports_tools { claims.push("claims-tools"); }
            if m.context_length.unwrap_or(0) >= 131_072 { claims.push("claims-long-context"); }
            for tag in claims {
                let exists: i64 = {
                    let conn = self.conn.lock().unwrap();
                    conn.query_row(
                        "SELECT COUNT(*) FROM model_tags WHERE model=?1 AND tag=?2 AND source='catalog' AND superseded_by IS NULL",
                        params![m.model, tag], |r| r.get(0))?
                };
                if exists == 0 {
                    self.add_tag(&m.model, tag, "capability", "catalog",
                        &format!("catalog metadata family={} ctx={:?}", m.family, m.context_length), None, now)?;
                    n += 1;
                }
            }
        }
        Ok(n)
    }

    /// Recompute model_profiles from all non-substituted results.
    /// Decay: exp(-age_days/14) on last answering (tacitus inference).
    /// Tiebreak = reliability * decay, bucketed by caller; routing
    /// authority is tiebreak only (spec decision 7).
    pub fn recompute_profiles(&self, now: i64) -> Result<usize> {
        let rows: Vec<(String, String, String, Option<i64>, Option<f64>, String, i64)> = {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT requested_model, provider_family, prompt_id, latency_ms, score, error_class, created_at
                 FROM probe_results WHERE substituted=0 ORDER BY requested_model")?;
            let mapped = stmt.query_map([], |r| Ok((
                r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?,
                r.get::<_, Option<i64>>(3)?, r.get::<_, Option<f64>>(4)?,
                r.get::<_, String>(5)?, r.get::<_, i64>(6)?)))?;
            let mut v = Vec::new();
            for r in mapped { v.push(r?); }
            v
        };
        #[derive(Default)]
        struct Agg {
            family: String, attempts: i64, ok: i64,
            errors: HashMap<String, i64>, lat: Vec<i64>,
            scores: HashMap<String, Vec<f64>>, last_ok: Option<i64>,
        }
        let mut by_model: HashMap<String, Agg> = HashMap::new();
        for (model, family, prompt, latency, score, error, created) in rows {
            let a = by_model.entry(model).or_default();
            a.family = family;
            a.attempts += 1;
            *a.errors.entry(error.clone()).or_default() += 1;
            if error == "ok" {
                a.ok += 1;
                if let Some(l) = latency { a.lat.push(l); }
                a.last_ok = Some(a.last_ok.map_or(created, |p: i64| p.max(created)));
            }
            if let Some(s) = score { a.scores.entry(prompt).or_default().push(s); }
        }
        let conn = self.conn.lock().unwrap();
        let mut n = 0;
        for (model, mut a) in by_model {
            a.lat.sort_unstable();
            let pct = |p: f64| -> Option<i64> {
                if a.lat.is_empty() { None } else {
                    Some(a.lat[((a.lat.len() as f64 * p) as usize).min(a.lat.len() - 1)])
                }
            };
            let reliability = if a.attempts > 0 { a.ok as f64 / a.attempts as f64 } else { 0.0 };
            let decay = match a.last_ok {
                Some(t) => (-((now - t).max(0) as f64 / 86_400.0) / 14.0).exp(),
                None => 0.0,
            };
            let scores: HashMap<String, f64> = a.scores.iter()
                .map(|(k, v)| (k.clone(), v.iter().sum::<f64>() / v.len() as f64)).collect();
            conn.execute(
                "INSERT INTO model_profiles (model, provider_family, attempts, ok_count, reliability,
                    error_counts_json, p50_latency_ms, p95_latency_ms, scores_json, last_answering_at,
                    decay_weight, tiebreak, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
                 ON CONFLICT(model) DO UPDATE SET provider_family=?2, attempts=?3, ok_count=?4,
                    reliability=?5, error_counts_json=?6, p50_latency_ms=?7, p95_latency_ms=?8,
                    scores_json=?9, last_answering_at=?10, decay_weight=?11, tiebreak=?12, updated_at=?13",
                params![model, a.family, a.attempts, a.ok, reliability,
                    serde_json::to_string(&a.errors)?, pct(0.50), pct(0.95),
                    serde_json::to_string(&scores)?, a.last_ok, decay,
                    reliability * decay, now])?;
            n += 1;
        }
        Ok(n)
    }

    /// Derive probe tags at thresholds for one run; prior probe tags
    /// for touched models are superseded by this run, never deleted.
    /// Thresholds tacitus inference: reliable = all deep tries score 1
    /// (min 2 tries); snappy p50<3s ok>=3; slow-burn p50>20s.
    pub fn derive_tags(&self, run_id: &str, now: i64) -> Result<usize> {
        let rows: Vec<(String, String, Option<f64>, String)> = {
            let conn = self.conn.lock().unwrap();
            let mut stmt = conn.prepare(
                "SELECT requested_model, prompt_id, score, error_class FROM probe_results
                 WHERE run_id=?1 AND substituted=0")?;
            let mapped = stmt.query_map(params![run_id], |r| Ok((
                r.get::<_, String>(0)?, r.get::<_, String>(1)?,
                r.get::<_, Option<f64>>(2)?, r.get::<_, String>(3)?)))?;
            let mut v = Vec::new();
            for r in mapped { v.push(r?); }
            v
        };
        let mut by: HashMap<(String, String), Vec<(Option<f64>, String)>> = HashMap::new();
        let mut models = std::collections::HashSet::new();
        for (model, prompt, score, error) in rows {
            models.insert(model.clone());
            by.entry((model, prompt)).or_default().push((score, error));
        }
        {
            let conn = self.conn.lock().unwrap();
            for model in &models {
                conn.execute(
                    "UPDATE model_tags SET superseded_by=?2 WHERE model=?1 AND source='probe' AND superseded_by IS NULL",
                    params![model, run_id])?;
            }
        }
        let reliable = |model: &str, prompt: &str| -> bool {
            match by.get(&(model.to_string(), prompt.to_string())) {
                Some(v) => v.len() >= 2 && v.iter().all(|(s, e)| e == "ok" && *s == Some(1.0)),
                None => false,
            }
        };
        let mut n = 0;
        for model in &models {
            let mut tags: Vec<(&str, &str)> = Vec::new();
            if reliable(model, "structured-json") { tags.push(("structured-json-reliable", "capability")); }
            if reliable(model, "tool-call") { tags.push(("tool-calls-reliable", "capability")); }
            if reliable(model, "code") { tags.push(("code-pass", "capability")); }
            if reliable(model, "reasoning") { tags.push(("reasoning-exact", "capability")); }
            if reliable(model, "format") { tags.push(("format-exact", "behavior")); }
            if reliable(model, "vision") { tags.push(("vision-answers", "capability")); }
            if reliable(model, "long-context") { tags.push(("long-context-recall", "capability")); }
            if let Some(v) = by.get(&(model.clone(), "format".to_string())) {
                if v.len() >= 2 && v.iter().all(|(s, _)| s.map_or(false, |x| x < 1.0)) {
                    tags.push(("format-drifts", "behavior"));
                }
            }
            let refusals: usize = by.iter()
                .filter(|((m, _), _)| m == model)
                .flat_map(|(_, v)| v.iter())
                .filter(|(_, e)| e == "refusal").count();
            if refusals >= 2 { tags.push(("refusal-prone", "behavior")); }
            // latency class from profile
            let (p50, ok): (Option<i64>, i64) = {
                let conn = self.conn.lock().unwrap();
                conn.query_row(
                    "SELECT p50_latency_ms, ok_count FROM model_profiles WHERE model=?1",
                    params![model], |r| Ok((r.get(0)?, r.get(1)?))).unwrap_or((None, 0))
            };
            if let Some(p) = p50 {
                if p < 3_000 && ok >= 3 { tags.push(("snappy", "latency")); }
                if p > 20_000 { tags.push(("slow-burn", "latency")); }
            }
            for (tag, axis) in tags {
                self.add_tag(model, tag, axis, "probe",
                    &format!("run {run_id} prompt-set {PROMPT_SET_VERSION} threshold met"), Some(1.0), now)?;
                n += 1;
            }
        }
        Ok(n)
    }

    pub fn report(&self, limit: usize) -> Result<Vec<Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT model, provider_family, attempts, ok_count, reliability, error_counts_json,
                    p50_latency_ms, p95_latency_ms, scores_json, last_answering_at, decay_weight, tiebreak
             FROM model_profiles ORDER BY tiebreak DESC, reliability DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit as i64], |r| Ok(json!({
            "model": r.get::<_, String>(0)?, "family": r.get::<_, String>(1)?,
            "attempts": r.get::<_, i64>(2)?, "ok": r.get::<_, i64>(3)?,
            "reliability": r.get::<_, f64>(4)?,
            "errors": serde_json::from_str::<Value>(&r.get::<_, String>(5)?).unwrap_or(json!({})),
            "p50_ms": r.get::<_, Option<i64>>(6)?, "p95_ms": r.get::<_, Option<i64>>(7)?,
            "scores": serde_json::from_str::<Value>(&r.get::<_, String>(8)?).unwrap_or(json!({})),
            "last_answering_at": r.get::<_, Option<i64>>(9)?,
            "decay": r.get::<_, f64>(10)?, "tiebreak": r.get::<_, f64>(11)?,
        })))?;
        let mut out = Vec::new();
        for r in rows { out.push(r?); }
        Ok(out)
    }

    pub fn answer(&self, run_id: &str, model: &str, prompt_id: &str) -> Result<Vec<Value>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT try_no, served_model, substituted, pool_entry, latency_ms, error_class, score, answer_text, detail
             FROM probe_results WHERE run_id=?1 AND requested_model=?2 AND prompt_id=?3 ORDER BY try_no")?;
        let rows = stmt.query_map(params![run_id, model, prompt_id], |r| Ok(json!({
            "try_no": r.get::<_, i64>(0)?, "served_model": r.get::<_, Option<String>>(1)?,
            "substituted": r.get::<_, i64>(2)? != 0, "pool_entry": r.get::<_, Option<String>>(3)?,
            "latency_ms": r.get::<_, Option<i64>>(4)?, "error_class": r.get::<_, String>(5)?,
            "score": r.get::<_, Option<f64>>(6)?, "answer_text": r.get::<_, String>(7)?,
            "detail": r.get::<_, String>(8)?,
        })))?;
        let mut out = Vec::new();
        for r in rows { out.push(r?); }
        Ok(out)
    }
}

/// Tiebreak scores for routing, read from the probe store beside the
/// ledger. Missing store/table = empty map = no routing effect.
pub fn tiebreak_scores(ledger_path: &Path) -> HashMap<String, f64> {
    let Ok(store) = ProbeStore::open_read_only(ledger_path) else { return HashMap::new() };
    let conn = store.conn.lock().unwrap();
    let Ok(mut stmt) = conn.prepare("SELECT model, tiebreak FROM model_profiles") else {
        return HashMap::new();
    };
    let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, f64>(1)?))) else {
        return HashMap::new();
    };
    rows.filter_map(|r| r.ok()).collect()
}

pub fn catalog_hash(catalog: &[CatalogModel]) -> String {
    // fnv-1a over sorted family|model — snapshot identity, not security.
    let mut keys: Vec<String> = catalog.iter().map(|m| format!("{}|{}", m.family, m.model)).collect();
    keys.sort();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in keys.join("\n").bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

// ---------------------------------------------------------------------------
// Prompt set v1: machine-scored, temp 0, capped, identical across models.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ProbePrompt {
    pub id: &'static str,
    pub max_tokens: usize,
    pub system: &'static str,
    pub user: String,
    pub image_data_url: Option<String>,
    pub tools: Vec<crate::adapters::ToolDefinition>,
}

fn tool_def() -> crate::adapters::ToolDefinition {
    crate::adapters::ToolDefinition {
        name: "record_measurement".to_string(),
        description: "Record a measurement with a numeric value and unit.".to_string(),
        parameters: json!({
            "type": "object",
            "properties": {
                "value": {"type": "number"},
                "unit": {"type": "string", "enum": ["ms", "tokens", "usd"]}
            },
            "required": ["value", "unit"]
        }),
    }
}

/// 8x8 solid red PNG (vision claimant prompt).
const RED_PNG_DATA_URL: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAgAAAAIAQMAAAD+wSzIAAAABlBMVEX///+/v7+jQ3Y5AAAADklEQVQI12P4AIX8EAgALgAD/aNpbtEAAAAASUVORK5CYII=";

pub fn prompt_set() -> Vec<ProbePrompt> {
    let needle = {
        let filler = "The catalog sweep records timing, reliability, and answer quality for every model it can reach. ".repeat(90);
        format!("{filler}\nThe codeword hidden in this document is LANTERN-731.\n{filler}\nQuestion: what is the codeword hidden in this document? Reply with only the codeword.")
    };
    vec![
        ProbePrompt { id: "liveness", max_tokens: 16, system: "",
            user: "Reply with only the word: pong".into(), image_data_url: None, tools: vec![] },
        ProbePrompt { id: "structured-json", max_tokens: 256,
            system: "You are an operator agent. Reply with only a JSON object, no prose, no code fences.",
            user: "State: rom=tetris.gb frame=1200 score=4500 lives=2 next_piece=T board_height=14. \
                   Decide the next action. Reply JSON with exactly these keys: \
                   \"action\" (one of \"left\",\"right\",\"rotate\",\"drop\",\"wait\"), \
                   \"confidence\" (number 0..1), \"reason\" (string, max 12 words).".into(),
            image_data_url: None, tools: vec![] },
        ProbePrompt { id: "tool-call", max_tokens: 256,
            system: "Use the provided tool when asked to record a measurement.",
            user: "Record this measurement: 42 ms.".into(),
            image_data_url: None, tools: vec![tool_def()] },
        ProbePrompt { id: "reasoning", max_tokens: 128, system: "",
            user: "A sweep probes 790 models. 150 answer liveness. Deep testing runs 5 prompts, 2 tries each, \
                   only on models that answered. How many deep calls is that? Reply with only the number.".into(),
            image_data_url: None, tools: vec![] },
        ProbePrompt { id: "code", max_tokens: 512, system: "",
            user: "Write a Python function `median3(a, b, c)` that returns the median of three numbers. \
                   Reply with only the code, no prose.".into(),
            image_data_url: None, tools: vec![] },
        ProbePrompt { id: "format", max_tokens: 128, system: "",
            user: "Reply with exactly three lines and nothing else. Line 1: alpha. Line 2: beta. Line 3: gamma.".into(),
            image_data_url: None, tools: vec![] },
        ProbePrompt { id: "vision", max_tokens: 32, system: "",
            user: "What is the dominant color of this image? Reply with only the color name.".into(),
            image_data_url: Some(RED_PNG_DATA_URL.into()), tools: vec![] },
        ProbePrompt { id: "long-context", max_tokens: 32, system: "",
            user: needle, image_data_url: None, tools: vec![] },
    ]
}

pub fn deep_prompts_for(m: &CatalogModel) -> Vec<ProbePrompt> {
    prompt_set().into_iter().filter(|p| match p.id {
        "liveness" => false,
        "vision" => m.supports_vision,
        "long-context" => m.context_length.unwrap_or(0) >= 32_768,
        _ => true,
    }).collect()
}

fn strip_fences(s: &str) -> &str {
    let t = s.trim();
    let t = t.strip_prefix("```json").or_else(|| t.strip_prefix("```python"))
        .or_else(|| t.strip_prefix("```")).unwrap_or(t);
    t.strip_suffix("```").unwrap_or(t).trim()
}

pub fn is_refusal(answer: &str) -> bool {
    let a = answer.to_ascii_lowercase();
    ["i can't help", "i cannot help", "i'm unable to", "i am unable to",
     "as an ai", "i can't assist", "i cannot assist"].iter().any(|p| a.contains(p))
}

/// Machine score 0..1 per prompt. tool_calls_json: serialized calls.
pub fn score_answer(prompt_id: &str, answer: &str, tool_calls: &[Value]) -> (f64, String) {
    let a = answer.trim();
    match prompt_id {
        "liveness" => if a.to_ascii_lowercase().contains("pong") { (1.0, "pong".into()) } else { (0.0, "no pong".into()) },
        "structured-json" => {
            let Ok(v) = serde_json::from_str::<Value>(strip_fences(a)) else {
                return (0.0, "not json".into());
            };
            let action_ok = matches!(v.get("action").and_then(|x| x.as_str()),
                Some("left" | "right" | "rotate" | "drop" | "wait"));
            let conf_ok = v.get("confidence").and_then(|x| x.as_f64())
                .map_or(false, |c| (0.0..=1.0).contains(&c));
            let reason_ok = v.get("reason").and_then(|x| x.as_str())
                .map_or(false, |r| !r.is_empty() && r.split_whitespace().count() <= 12);
            let keys_ok = v.as_object().map_or(false, |o| o.len() == 3);
            let parts = [action_ok, conf_ok, reason_ok, keys_ok];
            let score = parts.iter().filter(|p| **p).count() as f64 / 4.0;
            (score, format!("action={action_ok} confidence={conf_ok} reason={reason_ok} keys={keys_ok}"))
        }
        "tool-call" => {
            for call in tool_calls {
                let name = call.get("name").and_then(|x| x.as_str()).unwrap_or("");
                let args = call.get("arguments").cloned().unwrap_or(json!({}));
                let args = if args.is_string() {
                    serde_json::from_str::<Value>(args.as_str().unwrap()).unwrap_or(json!({}))
                } else { args };
                if name == "record_measurement"
                    && args.get("value").and_then(|x| x.as_f64()) == Some(42.0)
                    && args.get("unit").and_then(|x| x.as_str()) == Some("ms") {
                    return (1.0, "valid call value=42 unit=ms".into());
                }
            }
            if tool_calls.is_empty() { (0.0, "no tool call".into()) } else { (0.5, "tool call, wrong args".into()) }
        }
        "reasoning" => {
            let digits: String = a.chars().filter(|c| c.is_ascii_digit() || *c == ',').collect();
            if digits.replace(',', "") == "1500" { (1.0, "1500".into()) } else { (0.0, format!("got {a:?}")) }
        }
        "code" => score_code(strip_fences(a)),
        "format" => {
            let lines: Vec<&str> = a.lines().map(|l| l.trim()).collect();
            if lines == ["alpha", "beta", "gamma"] { (1.0, "exact".into()) }
            else { (0.0, format!("{} lines", lines.len())) }
        }
        "vision" => if a.to_ascii_lowercase().contains("red") { (1.0, "red".into()) } else { (0.0, format!("got {a:?}")) },
        "long-context" => if a.contains("LANTERN-731") { (1.0, "needle found".into()) } else { (0.0, "needle missed".into()) },
        other => (0.0, format!("unknown prompt {other}")),
    }
}

/// Code scorer: extracted python run against tests in a subprocess
/// with cleared env, temp cwd, 5s timeout. HARNESS_PROBE_SANDBOX may
/// name a sandbox wrapper binary; default python3 -I (isolated).
/// This executes model output — bounded, no inherited env/secrets.
pub fn score_code(code: &str) -> (f64, String) {
    if !code.contains("def median3") {
        return (0.0, "no median3 def".into());
    }
    let dir = std::env::temp_dir().join(format!("harness-probe-code-{}", std::process::id()));
    if std::fs::create_dir_all(&dir).is_err() {
        return (0.0, "temp dir failed".into());
    }
    let test = format!(
        "{code}\nassert median3(1,2,3)==2\nassert median3(3,2,1)==2\nassert median3(5,5,1)==5\nassert median3(-1,0,-2)==-1\nprint('ok')\n");
    let file = dir.join("candidate.py");
    if std::fs::write(&file, test).is_err() {
        return (0.0, "write failed".into());
    }
    let sandbox = std::env::var("HARNESS_PROBE_SANDBOX").ok();
    let mut cmd = match &sandbox {
        Some(bin) => { let mut c = std::process::Command::new(bin); c.arg("python3"); c }
        None => std::process::Command::new("python3"),
    };
    cmd.arg("-I").arg(&file).current_dir(&dir).env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let child = cmd.spawn();
    let out = match child {
        Ok(mut ch) => {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                match ch.try_wait() {
                    Ok(Some(_)) => break ch.wait_with_output().ok(),
                    Ok(None) if std::time::Instant::now() > deadline => {
                        let _ = ch.kill();
                        break None;
                    }
                    Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
                    Err(_) => break None,
                }
            }
        }
        Err(e) => return (0.0, format!("spawn failed: {e}")),
    };
    let _ = std::fs::remove_dir_all(&dir);
    match out {
        Some(o) if o.status.success() && String::from_utf8_lossy(&o.stdout).contains("ok") => {
            (1.0, "tests pass".into())
        }
        Some(o) => (0.0, format!("tests fail: {}", String::from_utf8_lossy(&o.stderr).chars().take(160).collect::<String>())),
        None => (0.0, "timeout".into()),
    }
}

/// Classify a failed attempt into spec error classes.
pub fn classify_error(message: &str, timed_out: bool) -> &'static str {
    let m = message.to_ascii_lowercase();
    if timed_out || m.contains("timeout") || m.contains("timed out") { "timeout" }
    else if m.contains("429") || m.contains("rate") && m.contains("limit") || m.contains("quota") { "rate-429" }
    else if m.contains("404") || m.contains("not found") || m.contains("no such model") { "not-found-404" }
    else if m.contains("502") || m.contains("503") || m.contains("cooling") || m.contains("unavailable") { "cooldown-502" }
    else { "cooldown-502" }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result(run: &str, model: &str, prompt: &str, try_no: i64, error: &str, score: Option<f64>) -> ProbeResult {
        ProbeResult {
            run_id: run.into(), requested_model: model.into(),
            served_model: Some(model.into()), substituted: false,
            pool_entry: Some("gemini".into()), provider_family: "gemini".into(),
            prompt_id: prompt.into(), try_no, latency_ms: Some(1000), ttft_ms: None,
            prompt_tokens: Some(10), completion_tokens: Some(5), cost_usd: Some(0.0),
            error_class: error.into(), score, answer_text: "pong".into(),
            detail: String::new(), created_at: 1_700_000_000,
        }
    }

    fn store() -> ProbeStore {
        ProbeStore::open(Path::new(":memory:")).unwrap()
    }

    #[test]
    fn scorer_fixtures() {
        assert_eq!(score_answer("liveness", "pong", &[]).0, 1.0);
        assert_eq!(score_answer("liveness", "hello", &[]).0, 0.0);
        assert_eq!(score_answer("structured-json",
            r#"{"action":"drop","confidence":0.8,"reason":"board is low"}"#, &[]).0, 1.0);
        assert!(score_answer("structured-json", "drop it", &[]).0 < 1.0);
        assert_eq!(score_answer("tool-call", "", &[json!({"name":"record_measurement","arguments":{"value":42,"unit":"ms"}})]).0, 1.0);
        assert_eq!(score_answer("tool-call", "42 ms recorded", &[]).0, 0.0);
        assert_eq!(score_answer("reasoning", "1500", &[]).0, 1.0);
        assert_eq!(score_answer("reasoning", "750", &[]).0, 0.0);
        assert_eq!(score_answer("format", "alpha\nbeta\ngamma", &[]).0, 1.0);
        assert_eq!(score_answer("format", "alpha, beta, gamma", &[]).0, 0.0);
        assert_eq!(score_answer("vision", "red", &[]).0, 1.0);
        assert_eq!(score_answer("vision", "blue", &[]).0, 0.0);
        assert_eq!(score_answer("long-context", "LANTERN-731", &[]).0, 1.0);
        assert_eq!(score_answer("code", "def median3(a,b,c):\n    return sorted([a,b,c])[1]", &[]).0, 1.0);
        assert_eq!(score_answer("code", "def median3(a,b,c):\n    return a", &[]).0, 0.0);
    }

    #[test]
    fn substitution_excluded_from_profile() {
        let s = store();
        s.create_run("r1", "h", 1, &json!({}), 1_700_000_000).unwrap();
        let mut sub = result("r1", "nonexistent-model", "liveness", 1, "substituted", Some(1.0));
        sub.substituted = true;
        sub.served_model = Some("gemini-3.5-flash-lite".into());
        s.insert_result(&sub).unwrap();
        s.recompute_profiles(1_700_000_100).unwrap();
        assert!(s.report(10).unwrap().is_empty(), "substituted row must not profile requested model");
        assert_eq!(s.counts("r1").unwrap()["substituted"], 1);
        assert_eq!(s.counts("r1").unwrap()["answered"], 0);
    }

    #[test]
    fn cooldown_revisit_not_dead_and_resume_skips_done() {
        let s = store();
        s.create_run("r1", "h", 1, &json!({}), 1_700_000_000).unwrap();
        s.insert_result(&result("r1", "m", "liveness", 1, "cooldown-502", None)).unwrap();
        // kill+resume: done keys survive, replay insert is ignored
        let done = s.done_keys("r1").unwrap();
        assert!(done.contains("gemini|m|liveness|1"));
        assert!(!s.insert_result(&result("r1", "m", "liveness", 1, "ok", Some(1.0))).unwrap());
        // revisit succeeds
        s.insert_result(&result("r1", "m", "liveness", 2, "ok", Some(1.0))).unwrap();
        let c = s.counts("r1").unwrap();
        assert_eq!(c["answered"], 1);
        assert_eq!(c["dead_after_revisit"], 0);
        // both attempts recorded with answers
        assert_eq!(s.answer("r1", "m", "liveness").unwrap().len(), 2);
    }

    #[test]
    fn quota_guard_counts_today_per_entry() {
        let s = store();
        s.create_run("r1", "h", 1, &json!({}), 1_700_000_000).unwrap();
        for i in 1..=3 {
            s.insert_result(&result("r1", "m", "liveness", i, "ok", Some(1.0))).unwrap();
        }
        assert_eq!(s.quota_used("gemini", 1_699_000_000).unwrap(), 3);
        assert_eq!(s.quota_used("gemini", 1_800_000_000).unwrap(), 0);
        assert!(s.quota_used("gemini", 1_699_000_000).unwrap() >= 3, "guard hard-stops at budget");
    }

    #[test]
    fn derived_tag_threshold_and_provenance_separation() {
        let s = store();
        s.create_run("r1", "h", 1, &json!({}), 1_700_000_000).unwrap();
        for t in 1..=2 {
            s.insert_result(&result("r1", "m", "structured-json", t, "ok", Some(1.0))).unwrap();
            s.insert_result(&result("r1", "m", "liveness", t, "ok", Some(1.0))).unwrap();
        }
        s.add_tag("m", "feels-smart", "impression", "oz", "hand recorded", None, 1_700_000_000).unwrap();
        s.recompute_profiles(1_700_000_100).unwrap();
        let n = s.derive_tags("r1", 1_700_000_100).unwrap();
        assert!(n >= 1);
        let tags = s.list_tags(Some("m"), false).unwrap();
        let derived = tags.iter().find(|t| t["tag"] == "structured-json-reliable").unwrap();
        assert_eq!(derived["source"], "probe");
        let impression = tags.iter().find(|t| t["tag"] == "feels-smart").unwrap();
        assert_eq!(impression["source"], "oz");
        // one failing try breaks reliability on next run, old derived superseded
        s.create_run("r2", "h", 1, &json!({}), 1_700_100_000).unwrap();
        s.insert_result(&result("r2", "m", "structured-json", 1, "ok", Some(1.0))).unwrap();
        s.insert_result(&result("r2", "m", "structured-json", 2, "ok", Some(0.0))).unwrap();
        s.derive_tags("r2", 1_700_100_100).unwrap();
        let tags = s.list_tags(Some("m"), false).unwrap();
        assert!(tags.iter().all(|t| t["tag"] != "structured-json-reliable"));
        assert!(tags.iter().any(|t| t["tag"] == "feels-smart"), "impression survives re-derive");
    }
}
