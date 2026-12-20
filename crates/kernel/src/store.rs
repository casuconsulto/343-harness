//! Durable kernel store: sqlite (WAL, FK on, busy timeout,
//! synchronous FULL), versioned migrations, hybrid current-state
//! tables + append-only events. Every state change and its event
//! append commit in one transaction (spec §5.3, §7.2, §7.3).

use crate::model::*;
use crate::redact::Redactor;
use crate::sha256::sha256_hex;
use anyhow::{anyhow, Context, Result};
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const SCHEMA_VERSION: i64 = 1;

const MIGRATION_1: &str = r#"
CREATE TABLE IF NOT EXISTS tasks(
  id TEXT PRIMARY KEY,
  idempotency_key TEXT UNIQUE,
  title TEXT,
  prompt TEXT NOT NULL,
  status TEXT NOT NULL,
  source_kind TEXT NOT NULL,
  source_ref TEXT,
  repo_path TEXT,
  repo_key TEXT,
  workspace_mode TEXT NOT NULL,
  base_ref TEXT,
  base_commit TEXT,
  routing_json TEXT NOT NULL,
  budget_json TEXT NOT NULL,
  verification_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  completed_at_ms INTEGER
);
CREATE TABLE IF NOT EXISTS runs(
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id),
  parent_run_id TEXT REFERENCES runs(id),
  resumed_from_run_id TEXT REFERENCES runs(id),
  attempt_index INTEGER NOT NULL,
  status TEXT NOT NULL,
  priority INTEGER NOT NULL DEFAULT 0,
  worker_id TEXT,
  boot_id TEXT,
  lease_expires_at_ms INTEGER,
  heartbeat_at_ms INTEGER,
  session_id TEXT,
  worktree_path TEXT,
  workspace_path TEXT,
  branch_name TEXT,
  base_commit TEXT,
  head_commit TEXT,
  routing_json TEXT NOT NULL,
  budget_json TEXT NOT NULL,
  usage_json TEXT NOT NULL DEFAULT '{}',
  result_summary TEXT,
  failure_kind TEXT,
  failure_detail TEXT,
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  created_at_ms INTEGER NOT NULL,
  started_at_ms INTEGER,
  finished_at_ms INTEGER,
  UNIQUE(task_id, attempt_index)
);
CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  task_id TEXT REFERENCES tasks(id),
  run_id TEXT REFERENCES runs(id),
  kind TEXT NOT NULL,
  schema_version INTEGER NOT NULL,
  actor_kind TEXT NOT NULL,
  actor_id TEXT,
  payload_json TEXT NOT NULL,
  idempotency_key TEXT UNIQUE,
  created_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS run_checkpoints(
  run_id TEXT PRIMARY KEY REFERENCES runs(id),
  session_json TEXT NOT NULL,
  session_sha256 TEXT NOT NULL,
  last_event_seq INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS approvals(
  id TEXT PRIMARY KEY,
  task_id TEXT REFERENCES tasks(id),
  run_id TEXT REFERENCES runs(id),
  tool_call_id TEXT,
  kind TEXT NOT NULL,
  summary TEXT NOT NULL,
  detail_json TEXT NOT NULL,
  requested_scope_json TEXT NOT NULL,
  status TEXT NOT NULL,
  decided_by TEXT,
  decided_scope_json TEXT,
  decision_note TEXT,
  expires_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL,
  decided_at_ms INTEGER
);
CREATE TABLE IF NOT EXISTS tool_calls(
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES runs(id),
  provider_tool_call_id TEXT,
  tool_name TEXT NOT NULL,
  arguments_json TEXT NOT NULL,
  risk_class TEXT NOT NULL,
  status TEXT NOT NULL,
  idempotency_key TEXT UNIQUE,
  approval_id TEXT REFERENCES approvals(id),
  result_json TEXT,
  started_at_ms INTEGER,
  finished_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS grants(
  id TEXT PRIMARY KEY,
  task_id TEXT REFERENCES tasks(id),
  run_id TEXT REFERENCES runs(id),
  scope_json TEXT NOT NULL,
  source TEXT NOT NULL,
  approval_id TEXT REFERENCES approvals(id),
  expires_at_ms INTEGER,
  revoked_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS artifacts(
  id TEXT PRIMARY KEY,
  task_id TEXT REFERENCES tasks(id),
  run_id TEXT REFERENCES runs(id),
  kind TEXT NOT NULL,
  media_type TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  byte_len INTEGER NOT NULL,
  storage_path TEXT NOT NULL,
  summary TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS processes(
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL REFERENCES runs(id),
  tool_call_id TEXT REFERENCES tool_calls(id),
  purpose TEXT NOT NULL,
  argv_json TEXT,
  shell_kind TEXT,
  command_text TEXT,
  cwd TEXT NOT NULL,
  pid INTEGER,
  process_start_fingerprint TEXT,
  boot_id TEXT,
  status TEXT NOT NULL,
  exit_code INTEGER,
  stdout_artifact_id TEXT REFERENCES artifacts(id),
  stderr_artifact_id TEXT REFERENCES artifacts(id),
  required_for_completion INTEGER NOT NULL DEFAULT 0,
  keep_alive_after_run INTEGER NOT NULL DEFAULT 0,
  started_at_ms INTEGER,
  finished_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS verifications(
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL REFERENCES tasks(id),
  run_id TEXT NOT NULL REFERENCES runs(id),
  name TEXT NOT NULL,
  required INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL,
  process_id TEXT REFERENCES processes(id),
  artifact_id TEXT REFERENCES artifacts(id),
  summary TEXT,
  created_at_ms INTEGER NOT NULL,
  finished_at_ms INTEGER
);
CREATE TABLE IF NOT EXISTS commands(
  idempotency_key TEXT PRIMARY KEY,
  command_kind TEXT NOT NULL,
  target_id TEXT,
  request_sha256 TEXT NOT NULL,
  response_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runs_status ON runs(status, priority DESC, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_runs_task ON runs(task_id, attempt_index);
CREATE INDEX IF NOT EXISTS idx_events_run ON events(run_id, seq);
CREATE INDEX IF NOT EXISTS idx_events_task ON events(task_id, seq);
CREATE INDEX IF NOT EXISTS idx_tool_calls_run ON tool_calls(run_id, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status, expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_artifacts_run ON artifacts(run_id, kind, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_processes_run ON processes(run_id, status);
CREATE INDEX IF NOT EXISTS idx_verifications_run ON verifications(run_id, status);
"#;

#[derive(Debug)]
pub enum StoreError {
    Conflict(String),
    NotFound(String),
    InvalidTransition(String),
    Other(anyhow::Error),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Conflict(m) => write!(f, "conflict: {m}"),
            StoreError::NotFound(m) => write!(f, "not found: {m}"),
            StoreError::InvalidTransition(m) => write!(f, "invalid transition: {m}"),
            StoreError::Other(e) => write!(f, "{e:#}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<anyhow::Error> for StoreError {
    fn from(e: anyhow::Error) -> Self {
        StoreError::Other(e)
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError::Other(e.into())
    }
}

pub type StoreResult<T> = std::result::Result<T, StoreError>;

fn other<T>(r: Result<T>) -> StoreResult<T> {
    r.map_err(StoreError::Other)
}

/// Resolve the harness state home (spec §4): HARNESS_HOME, then
/// platform data dir + harness, then ./.harness.
pub fn resolve_state_home() -> PathBuf {
    if let Ok(home) = std::env::var("HARNESS_HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home);
        }
    }
    if let Some(data) = dirs::data_dir() {
        return data.join("harness");
    }
    PathBuf::from(".harness")
}

#[derive(Clone)]
pub struct KernelStore {
    conn: Arc<Mutex<Connection>>,
    home: PathBuf,
    redactor: Redactor,
}

impl KernelStore {
    pub fn open(home: &Path, redactor: Redactor) -> Result<Self> {
        std::fs::create_dir_all(home)
            .with_context(|| format!("create kernel state home {:?}", home))?;
        for sub in ["artifacts/sha256", "worktrees", "logs"] {
            std::fs::create_dir_all(home.join(sub))?;
        }
        set_owner_only(home);
        let db_path = home.join("kernel.sqlite3");
        let mut conn = Connection::open(&db_path)
            .with_context(|| format!("open kernel store {:?}", db_path))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             PRAGMA busy_timeout=5000;
             PRAGMA synchronous=FULL;",
        )?;
        Self::migrate(&mut conn)?;
        set_owner_only(&db_path);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            home: home.to_path_buf(),
            redactor,
        })
    }

    fn migrate(conn: &mut Connection) -> Result<()> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations(
               version INTEGER PRIMARY KEY,
               applied_at_ms INTEGER NOT NULL,
               checksum TEXT NOT NULL
             );",
        )?;
        let applied: Option<String> = conn
            .query_row(
                "SELECT checksum FROM schema_migrations WHERE version = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let checksum = sha256_hex(MIGRATION_1.as_bytes());
        match applied {
            Some(existing) if existing == checksum => Ok(()),
            Some(_) => Err(anyhow!(
                "kernel schema migration 1 checksum mismatch; refusing to open"
            )),
            None => {
                let tx = conn.transaction()?;
                tx.execute_batch(MIGRATION_1)?;
                tx.execute(
                    "INSERT INTO schema_migrations(version, applied_at_ms, checksum) VALUES(1, ?1, ?2)",
                    params![now_ms(), checksum],
                )?;
                tx.commit()?;
                Ok(())
            }
        }
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn redactor(&self) -> &Redactor {
        &self.redactor
    }

    pub fn schema_version(&self) -> i64 {
        SCHEMA_VERSION
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Append one event inside an open transaction. Payload is
    /// redacted before it can reach disk.
    fn append_event_tx(
        &self,
        tx: &Transaction,
        task_id: Option<&str>,
        run_id: Option<&str>,
        kind: &str,
        actor_kind: &str,
        actor_id: Option<&str>,
        payload: Value,
    ) -> StoreResult<i64> {
        let payload = self.redactor.redact_value(&payload);
        tx.execute(
            "INSERT INTO events(id, task_id, run_id, kind, schema_version, actor_kind, actor_id, payload_json, created_at_ms)
             VALUES(?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8)",
            params![
                new_id("evt"),
                task_id,
                run_id,
                kind,
                actor_kind,
                actor_id,
                payload.to_string(),
                now_ms()
            ],
        )?;
        Ok(tx.last_insert_rowid())
    }

    pub fn append_event(
        &self,
        task_id: Option<&str>,
        run_id: Option<&str>,
        kind: &str,
        actor_kind: &str,
        payload: Value,
    ) -> StoreResult<i64> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let seq = self.append_event_tx(&tx, task_id, run_id, kind, actor_kind, None, payload)?;
        tx.commit()?;
        Ok(seq)
    }
}

fn set_owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn task_from_row(row: &rusqlite::Row) -> rusqlite::Result<TaskRow> {
    Ok(TaskRow {
        id: row.get("id")?,
        idempotency_key: row.get("idempotency_key")?,
        title: row.get("title")?,
        prompt: row.get("prompt")?,
        status: row.get("status")?,
        source_kind: row.get("source_kind")?,
        source_ref: row.get("source_ref")?,
        repo_path: row.get("repo_path")?,
        repo_key: row.get("repo_key")?,
        workspace_mode: row.get("workspace_mode")?,
        base_ref: row.get("base_ref")?,
        base_commit: row.get("base_commit")?,
        routing_json: row.get("routing_json")?,
        budget_json: row.get("budget_json")?,
        verification_json: row.get("verification_json")?,
        created_at_ms: row.get("created_at_ms")?,
        updated_at_ms: row.get("updated_at_ms")?,
        completed_at_ms: row.get("completed_at_ms")?,
    })
}

fn run_from_row(row: &rusqlite::Row) -> rusqlite::Result<RunRow> {
    Ok(RunRow {
        id: row.get("id")?,
        task_id: row.get("task_id")?,
        parent_run_id: row.get("parent_run_id")?,
        resumed_from_run_id: row.get("resumed_from_run_id")?,
        attempt_index: row.get("attempt_index")?,
        status: row.get("status")?,
        priority: row.get("priority")?,
        worker_id: row.get("worker_id")?,
        boot_id: row.get("boot_id")?,
        lease_expires_at_ms: row.get("lease_expires_at_ms")?,
        heartbeat_at_ms: row.get("heartbeat_at_ms")?,
        session_id: row.get("session_id")?,
        worktree_path: row.get("worktree_path")?,
        workspace_path: row.get("workspace_path")?,
        branch_name: row.get("branch_name")?,
        base_commit: row.get("base_commit")?,
        head_commit: row.get("head_commit")?,
        routing_json: row.get("routing_json")?,
        budget_json: row.get("budget_json")?,
        usage_json: row.get("usage_json")?,
        result_summary: row.get("result_summary")?,
        failure_kind: row.get("failure_kind")?,
        failure_detail: row.get("failure_detail")?,
        cancel_requested: row.get::<_, i64>("cancel_requested")? != 0,
        created_at_ms: row.get("created_at_ms")?,
        started_at_ms: row.get("started_at_ms")?,
        finished_at_ms: row.get("finished_at_ms")?,
    })
}

fn event_from_row(row: &rusqlite::Row) -> rusqlite::Result<EventRow> {
    let payload_json: String = row.get("payload_json")?;
    Ok(EventRow {
        seq: row.get("seq")?,
        id: row.get("id")?,
        task_id: row.get("task_id")?,
        run_id: row.get("run_id")?,
        kind: row.get("kind")?,
        schema_version: row.get("schema_version")?,
        actor_kind: row.get("actor_kind")?,
        actor_id: row.get("actor_id")?,
        payload: serde_json::from_str(&payload_json).unwrap_or(Value::Null),
        created_at_ms: row.get("created_at_ms")?,
    })
}

pub struct CreatedTask {
    pub task: TaskRow,
    pub run: RunRow,
    pub event_seq: i64,
    pub replayed: bool,
}

impl KernelStore {
    /// Create task + first run + events + initial grants/checkpoint
    /// in one transaction. Idempotency key with same payload replays
    /// the original; same key with different payload conflicts
    /// (spec §8.1, S1-02).
    pub fn create_task(
        &self,
        req: &CreateTaskRequest,
        idempotency_key: Option<&str>,
        repo_key: Option<&str>,
        base_commit: Option<&str>,
    ) -> StoreResult<CreatedTask> {
        let request_hash = sha256_hex(serde_json::to_string(req).unwrap_or_default().as_bytes());
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        if let Some(key) = idempotency_key {
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT request_sha256, response_json FROM commands WHERE idempotency_key = ?1",
                    params![key],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((hash, response_json)) = existing {
                if hash != request_hash {
                    return Err(StoreError::Conflict(format!(
                        "idempotency key '{key}' was used with a different request"
                    )));
                }
                let resp: Value = serde_json::from_str(&response_json).unwrap_or(Value::Null);
                let task_id = resp["task_id"].as_str().unwrap_or_default().to_string();
                let run_id = resp["run_id"].as_str().unwrap_or_default().to_string();
                let task = get_task_tx(&tx, &task_id)?
                    .ok_or_else(|| StoreError::NotFound(task_id.clone()))?;
                let run = get_run_tx(&tx, &run_id)?
                    .ok_or_else(|| StoreError::NotFound(run_id.clone()))?;
                return Ok(CreatedTask {
                    task,
                    run,
                    event_seq: resp["event_seq"].as_i64().unwrap_or(0),
                    replayed: true,
                });
            }
        }
        let now = now_ms();
        let task_id = new_id("task");
        let run_id = new_id("run");
        let routing_json = self.redactor.redact_value(&req.routing).to_string();
        let budget_json = serde_json::to_string(&req.budget).unwrap_or_else(|_| "{}".into());
        let verification_json =
            serde_json::to_string(&req.verification).unwrap_or_else(|_| "[]".into());
        tx.execute(
            "INSERT INTO tasks(id, idempotency_key, title, prompt, status, source_kind, source_ref, repo_path, repo_key, workspace_mode, base_ref, base_commit, routing_json, budget_json, verification_json, created_at_ms, updated_at_ms)
             VALUES(?1, ?2, ?3, ?4, 'queued', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)",
            params![
                task_id,
                idempotency_key,
                req.title,
                self.redactor.redact(&req.prompt),
                req.source_kind,
                req.source_ref,
                req.repo_path,
                repo_key,
                req.workspace_mode.as_str(),
                req.base_ref,
                base_commit,
                routing_json,
                budget_json,
                verification_json,
                now
            ],
        )?;
        tx.execute(
            "INSERT INTO runs(id, task_id, attempt_index, status, priority, session_id, base_commit, routing_json, budget_json, created_at_ms)
             VALUES(?1, ?2, 0, 'queued', ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                run_id,
                task_id,
                req.priority,
                req.session_id,
                base_commit,
                routing_json,
                budget_json,
                now
            ],
        )?;
        for scope in &req.grants {
            tx.execute(
                "INSERT INTO grants(id, task_id, run_id, scope_json, source, created_at_ms) VALUES(?1, ?2, NULL, ?3, 'cli', ?4)",
                params![
                    new_id("grant"),
                    task_id,
                    serde_json::to_string(scope).unwrap_or_else(|_| "{}".into()),
                    now
                ],
            )?;
        }
        if let Some(session_json) = &req.seed_session_json {
            let redacted = self.redactor.redact(session_json);
            tx.execute(
                "INSERT INTO run_checkpoints(run_id, session_json, session_sha256, last_event_seq, updated_at_ms) VALUES(?1, ?2, ?3, 0, ?4)",
                params![run_id, redacted, sha256_hex(redacted.as_bytes()), now],
            )?;
        }
        let seq = self.append_event_tx(
            &tx,
            Some(&task_id),
            Some(&run_id),
            "task.created",
            "human",
            None,
            json!({
                "title": req.title,
                "source_kind": req.source_kind,
                "source_ref": req.source_ref,
                "repo_path": req.repo_path,
                "workspace_mode": req.workspace_mode.as_str(),
                "base_ref": req.base_ref,
                "base_commit": base_commit,
                "verification": req.verification.iter().map(|v| json!({"name": v.name, "required": v.required})).collect::<Vec<_>>(),
            }),
        )?;
        self.append_event_tx(
            &tx,
            Some(&task_id),
            Some(&run_id),
            "run.queued",
            "kernel",
            None,
            json!({"attempt_index": 0, "priority": req.priority}),
        )?;
        if let Some(key) = idempotency_key {
            tx.execute(
                "INSERT INTO commands(idempotency_key, command_kind, target_id, request_sha256, response_json, created_at_ms) VALUES(?1, 'create_task', ?2, ?3, ?4, ?5)",
                params![
                    key,
                    task_id,
                    request_hash,
                    json!({"task_id": task_id, "run_id": run_id, "event_seq": seq}).to_string(),
                    now
                ],
            )?;
        }
        let task = get_task_tx(&tx, &task_id)?.expect("just inserted");
        let run = get_run_tx(&tx, &run_id)?.expect("just inserted");
        tx.commit()?;
        Ok(CreatedTask {
            task,
            run,
            event_seq: seq,
            replayed: false,
        })
    }

    pub fn get_task(&self, id: &str) -> StoreResult<Option<TaskRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM tasks WHERE id = ?1",
                params![id],
                task_from_row,
            )
            .optional()?)
    }

    pub fn get_run(&self, id: &str) -> StoreResult<Option<RunRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM runs WHERE id = ?1",
                params![id],
                run_from_row,
            )
            .optional()?)
    }

    pub fn list_tasks(&self, status: Option<&str>, limit: i64) -> StoreResult<Vec<TaskRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM tasks WHERE (?1 IS NULL OR status = ?1) ORDER BY created_at_ms DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![status, limit], task_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_runs(
        &self,
        status: Option<&str>,
        task_id: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<RunRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM runs WHERE (?1 IS NULL OR status = ?1) AND (?2 IS NULL OR task_id = ?2) ORDER BY created_at_ms DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![status, task_id, limit], run_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn runs_for_task(&self, task_id: &str) -> StoreResult<Vec<RunRow>> {
        let conn = self.lock();
        let mut stmt =
            conn.prepare("SELECT * FROM runs WHERE task_id = ?1 ORDER BY attempt_index")?;
        let rows = stmt.query_map(params![task_id], run_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn events_after(
        &self,
        after_seq: i64,
        run_id: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<EventRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM events WHERE seq > ?1 AND (?2 IS NULL OR run_id = ?2) ORDER BY seq LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![after_seq, run_id, limit], event_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn latest_event_seq(&self) -> StoreResult<i64> {
        let conn = self.lock();
        Ok(
            conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM events", [], |row| {
                row.get(0)
            })?,
        )
    }

    /// Transition a run and derive the task status from it, with
    /// events, in one transaction. Terminal runs never transition
    /// back (spec §7.4).
    pub fn transition_run(
        &self,
        run_id: &str,
        new_status: &str,
        actor_kind: &str,
        reason: &str,
        extra: Value,
    ) -> StoreResult<RunRow> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let run = get_run_tx(&tx, run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
        if run.status == new_status {
            return Ok(run);
        }
        if run_is_terminal(&run.status) {
            return Err(StoreError::InvalidTransition(format!(
                "run {run_id} is {} (terminal), cannot become {new_status}",
                run.status
            )));
        }
        let now = now_ms();
        let finished = if run_is_terminal(new_status) {
            Some(now)
        } else {
            run.finished_at_ms
        };
        let started = if run.started_at_ms.is_none()
            && matches!(new_status, "preparing" | "running" | "verifying")
        {
            Some(now)
        } else {
            run.started_at_ms
        };
        tx.execute(
            "UPDATE runs SET status = ?1, started_at_ms = ?2, finished_at_ms = ?3 WHERE id = ?4",
            params![new_status, started, finished, run_id],
        )?;
        let task_status = derive_task_status(new_status);
        tx.execute(
            "UPDATE tasks SET status = ?1, updated_at_ms = ?2, completed_at_ms = ?3 WHERE id = ?4",
            params![
                task_status,
                now,
                if run_is_terminal(new_status) {
                    Some(now)
                } else {
                    None
                },
                run.task_id
            ],
        )?;
        let kind = match new_status {
            "cancelled" => "run.cancelled",
            "interrupted" => "run.interrupted",
            s if run_is_terminal(s) => "run.finished",
            _ => "run.status_changed",
        };
        let mut payload = json!({
            "previous_status": run.status,
            "new_status": new_status,
            "reason": reason,
        });
        if let (Some(obj), Some(extra_obj)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in extra_obj {
                obj.insert(k.clone(), v.clone());
            }
        }
        self.append_event_tx(
            &tx,
            Some(&run.task_id),
            Some(run_id),
            kind,
            actor_kind,
            None,
            payload,
        )?;
        let updated = get_run_tx(&tx, run_id)?.expect("exists");
        tx.commit()?;
        Ok(updated)
    }

    pub fn update_run_fields(
        &self,
        run_id: &str,
        worktree_path: Option<&str>,
        workspace_path: Option<&str>,
        branch_name: Option<&str>,
        base_commit: Option<&str>,
        head_commit: Option<&str>,
        result_summary: Option<&str>,
        failure: Option<(&str, &str)>,
        usage_json: Option<&str>,
    ) -> StoreResult<()> {
        let conn = self.lock();
        conn.execute(
            "UPDATE runs SET
               worktree_path = COALESCE(?1, worktree_path),
               workspace_path = COALESCE(?2, workspace_path),
               branch_name = COALESCE(?3, branch_name),
               base_commit = COALESCE(?4, base_commit),
               head_commit = COALESCE(?5, head_commit),
               result_summary = COALESCE(?6, result_summary),
               failure_kind = COALESCE(?7, failure_kind),
               failure_detail = COALESCE(?8, failure_detail),
               usage_json = COALESCE(?9, usage_json)
             WHERE id = ?10",
            params![
                worktree_path,
                workspace_path,
                branch_name,
                base_commit.map(|s| s.to_string()),
                head_commit,
                result_summary.map(|s| self.redactor.redact(s)),
                failure.map(|f| f.0),
                failure.map(|f| self.redactor.redact(f.1)),
                usage_json,
                run_id
            ],
        )?;
        Ok(())
    }

    pub fn save_checkpoint(
        &self,
        run_id: &str,
        task_id: &str,
        session_json: &str,
    ) -> StoreResult<i64> {
        let redacted = self.redactor.redact(session_json);
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let seq = self.append_event_tx(
            &tx,
            Some(task_id),
            Some(run_id),
            "run.checkpointed",
            "kernel",
            None,
            json!({"session_sha256": sha256_hex(redacted.as_bytes())}),
        )?;
        tx.execute(
            "INSERT INTO run_checkpoints(run_id, session_json, session_sha256, last_event_seq, updated_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(run_id) DO UPDATE SET session_json = ?2, session_sha256 = ?3, last_event_seq = ?4, updated_at_ms = ?5",
            params![run_id, redacted, sha256_hex(redacted.as_bytes()), seq, now_ms()],
        )?;
        tx.commit()?;
        Ok(seq)
    }

    pub fn load_checkpoint(&self, run_id: &str) -> StoreResult<Option<String>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT session_json FROM run_checkpoints WHERE run_id = ?1",
                params![run_id],
                |row| row.get(0),
            )
            .optional()?)
    }
}

fn derive_task_status(run_status: &str) -> &str {
    match run_status {
        "queued" => "queued",
        "preparing" | "running" | "verifying" => "running",
        "waiting_approval" => "waiting_approval",
        "interrupted" | "needs_attention" => "needs_attention",
        other => other,
    }
}

fn get_task_tx(tx: &Transaction, id: &str) -> StoreResult<Option<TaskRow>> {
    Ok(tx
        .query_row(
            "SELECT * FROM tasks WHERE id = ?1",
            params![id],
            task_from_row,
        )
        .optional()?)
}

fn get_run_tx(tx: &Transaction, id: &str) -> StoreResult<Option<RunRow>> {
    Ok(tx
        .query_row(
            "SELECT * FROM runs WHERE id = ?1",
            params![id],
            run_from_row,
        )
        .optional()?)
}

impl KernelStore {
    /// Transactionally claim the next queued run honoring the
    /// per-repo writing limit. Returns None when nothing claimable.
    pub fn claim_next_run(
        &self,
        worker_id: &str,
        boot_id: &str,
        lease_ms: i64,
        max_writing_per_repo: usize,
    ) -> StoreResult<Option<RunRow>> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let mut stmt = tx.prepare(
            "SELECT r.*, t.workspace_mode AS t_mode, t.repo_key AS t_repo_key
             FROM runs r JOIN tasks t ON t.id = r.task_id
             WHERE r.status = 'queued' AND r.cancel_requested = 0
             ORDER BY r.priority DESC, r.created_at_ms ASC LIMIT 64",
        )?;
        let candidates: Vec<(RunRow, String, Option<String>)> = stmt
            .query_map([], |row| {
                Ok((
                    run_from_row(row)?,
                    row.get::<_, String>("t_mode")?,
                    row.get::<_, Option<String>>("t_repo_key")?,
                ))
            })?
            .collect::<std::result::Result<_, _>>()?;
        drop(stmt);
        for (run, mode, repo_key) in candidates {
            if mode != "read_only_shared" {
                if let Some(key) = &repo_key {
                    let active_writing: i64 = tx.query_row(
                        "SELECT COUNT(*) FROM runs r JOIN tasks t ON t.id = r.task_id
                         WHERE t.repo_key = ?1 AND t.workspace_mode != 'read_only_shared'
                           AND r.status IN ('preparing','running','verifying')",
                        params![key],
                        |row| row.get(0),
                    )?;
                    if active_writing as usize >= max_writing_per_repo {
                        continue;
                    }
                }
            }
            let now = now_ms();
            let changed = tx.execute(
                "UPDATE runs SET status = 'preparing', worker_id = ?1, boot_id = ?2,
                   lease_expires_at_ms = ?3, heartbeat_at_ms = ?4, started_at_ms = COALESCE(started_at_ms, ?4)
                 WHERE id = ?5 AND status = 'queued'",
                params![worker_id, boot_id, now + lease_ms, now, run.id],
            )?;
            if changed == 0 {
                continue;
            }
            tx.execute(
                "UPDATE tasks SET status = 'running', updated_at_ms = ?1 WHERE id = ?2",
                params![now, run.task_id],
            )?;
            self.append_event_tx(
                &tx,
                Some(&run.task_id),
                Some(&run.id),
                "run.claimed",
                "kernel",
                Some(worker_id),
                json!({"boot_id": boot_id, "lease_expires_at_ms": now + lease_ms}),
            )?;
            let claimed = get_run_tx(&tx, &run.id)?.expect("claimed");
            tx.commit()?;
            return Ok(Some(claimed));
        }
        Ok(None)
    }

    pub fn heartbeat(&self, run_id: &str, lease_ms: i64) -> StoreResult<()> {
        let conn = self.lock();
        let now = now_ms();
        conn.execute(
            "UPDATE runs SET heartbeat_at_ms = ?1, lease_expires_at_ms = ?2 WHERE id = ?3",
            params![now, now + lease_ms, run_id],
        )?;
        Ok(())
    }

    pub fn active_run_count(&self) -> StoreResult<i64> {
        let conn = self.lock();
        Ok(conn.query_row(
            "SELECT COUNT(*) FROM runs WHERE status IN ('preparing','running','verifying')",
            [],
            |row| row.get(0),
        )?)
    }

    pub fn request_cancel(&self, run_id: &str, actor: &str) -> StoreResult<RunRow> {
        let run = self
            .get_run(run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
        if run_is_terminal(&run.status) {
            return Ok(run);
        }
        {
            let conn = self.lock();
            conn.execute(
                "UPDATE runs SET cancel_requested = 1 WHERE id = ?1",
                params![run_id],
            )?;
        }
        self.append_event(
            Some(&run.task_id),
            Some(run_id),
            "run.cancel_requested",
            actor,
            json!({}),
        )?;
        if run.status == "queued" {
            return self.transition_run(
                run_id,
                "cancelled",
                actor,
                "cancelled while queued",
                json!({}),
            );
        }
        self.get_run(run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))
    }

    /// Queue a retry/resume run linked to the previous run, copying
    /// checkpoint + worktree/branch by default (spec §7.4, §7.6).
    pub fn queue_resume_run(
        &self,
        from_run_id: &str,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
    ) -> StoreResult<(RunRow, bool)> {
        let request_hash = sha256_hex(format!("resume:{from_run_id}:{fresh_worktree}").as_bytes());
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        if let Some(key) = idempotency_key {
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT request_sha256, response_json FROM commands WHERE idempotency_key = ?1",
                    params![key],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            if let Some((hash, response_json)) = existing {
                if hash != request_hash {
                    return Err(StoreError::Conflict(format!(
                        "idempotency key '{key}' was used with a different request"
                    )));
                }
                let resp: Value = serde_json::from_str(&response_json).unwrap_or(Value::Null);
                let run_id = resp["run_id"].as_str().unwrap_or_default();
                let run = get_run_tx(&tx, run_id)?
                    .ok_or_else(|| StoreError::NotFound(run_id.to_string()))?;
                return Ok((run, true));
            }
        }
        let from = get_run_tx(&tx, from_run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {from_run_id}")))?;
        let next_attempt: i64 = tx.query_row(
            "SELECT COALESCE(MAX(attempt_index), -1) + 1 FROM runs WHERE task_id = ?1",
            params![from.task_id],
            |row| row.get(0),
        )?;
        let run_id = new_id("run");
        let now = now_ms();
        tx.execute(
            "INSERT INTO runs(id, task_id, parent_run_id, resumed_from_run_id, attempt_index, status, priority, session_id, worktree_path, workspace_path, branch_name, base_commit, routing_json, budget_json, created_at_ms)
             VALUES(?1, ?2, ?3, ?3, ?4, 'queued', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                run_id,
                from.task_id,
                from_run_id,
                next_attempt,
                from.priority,
                from.session_id,
                if fresh_worktree { None } else { from.worktree_path.clone() },
                if fresh_worktree { None } else { from.workspace_path.clone() },
                if fresh_worktree { None } else { from.branch_name.clone() },
                from.base_commit,
                from.routing_json,
                from.budget_json,
                now
            ],
        )?;
        // Copy the checkpoint so the new run continues the session.
        tx.execute(
            "INSERT INTO run_checkpoints(run_id, session_json, session_sha256, last_event_seq, updated_at_ms)
             SELECT ?1, session_json, session_sha256, last_event_seq, ?2 FROM run_checkpoints WHERE run_id = ?3",
            params![run_id, now, from_run_id],
        )?;
        tx.execute(
            "UPDATE tasks SET status = 'queued', updated_at_ms = ?1, completed_at_ms = NULL WHERE id = ?2",
            params![now, from.task_id],
        )?;
        self.append_event_tx(
            &tx,
            Some(&from.task_id),
            Some(&run_id),
            "run.resumed",
            "human",
            None,
            json!({"resumed_from_run_id": from_run_id, "attempt_index": next_attempt, "fresh_worktree": fresh_worktree}),
        )?;
        self.append_event_tx(
            &tx,
            Some(&from.task_id),
            Some(&run_id),
            "run.queued",
            "kernel",
            None,
            json!({"attempt_index": next_attempt}),
        )?;
        if let Some(key) = idempotency_key {
            tx.execute(
                "INSERT INTO commands(idempotency_key, command_kind, target_id, request_sha256, response_json, created_at_ms) VALUES(?1, 'resume_run', ?2, ?3, ?4, ?5)",
                params![key, run_id, request_hash, json!({"run_id": run_id}).to_string(), now],
            )?;
        }
        let run = get_run_tx(&tx, &run_id)?.expect("inserted");
        tx.commit()?;
        Ok((run, false))
    }

    pub fn active_run_for_session(&self, session_id: &str) -> StoreResult<Option<RunRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM runs WHERE session_id = ?1 AND status IN ('queued','preparing','running','waiting_approval','verifying') ORDER BY created_at_ms DESC LIMIT 1",
                params![session_id],
                run_from_row,
            )
            .optional()?)
    }

    // ---- tool calls ----

    pub fn create_tool_call(
        &self,
        run_id: &str,
        task_id: &str,
        provider_tool_call_id: Option<&str>,
        tool_name: &str,
        arguments: &Value,
        risk_class: &str,
    ) -> StoreResult<ToolCallRow> {
        let id = new_id("tool");
        let args_json = self.redactor.redact_value(arguments).to_string();
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO tool_calls(id, run_id, provider_tool_call_id, tool_name, arguments_json, risk_class, status, created_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, 'proposed', ?7)",
            params![id, run_id, provider_tool_call_id, tool_name, args_json, risk_class, now_ms()],
        )?;
        self.append_event_tx(
            &tx,
            Some(task_id),
            Some(run_id),
            "tool.proposed",
            "agent",
            None,
            json!({"tool_call_id": id, "tool_name": tool_name, "risk_class": risk_class, "arguments": self.redactor.redact_value(arguments)}),
        )?;
        tx.commit()?;
        drop(conn);
        self.get_tool_call(&id)?
            .ok_or_else(|| StoreError::NotFound(id))
    }

    pub fn get_tool_call(&self, id: &str) -> StoreResult<Option<ToolCallRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM tool_calls WHERE id = ?1",
                params![id],
                tool_call_from_row,
            )
            .optional()?)
    }

    pub fn tool_calls_for_run(&self, run_id: &str) -> StoreResult<Vec<ToolCallRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT * FROM tool_calls WHERE run_id = ?1 ORDER BY created_at_ms, rowid")?;
        let rows = stmt.query_map(params![run_id], tool_call_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn update_tool_call(
        &self,
        id: &str,
        status: &str,
        approval_id: Option<&str>,
        result: Option<&Value>,
        task_id: &str,
        run_id: &str,
        event_kind: Option<&str>,
        event_payload: Value,
    ) -> StoreResult<()> {
        let now = now_ms();
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE tool_calls SET status = ?1,
               approval_id = COALESCE(?2, approval_id),
               result_json = COALESCE(?3, result_json),
               started_at_ms = CASE WHEN ?1 = 'running' THEN COALESCE(started_at_ms, ?4) ELSE started_at_ms END,
               finished_at_ms = CASE WHEN ?1 IN ('succeeded','failed','denied','interrupted_unknown') THEN ?4 ELSE finished_at_ms END
             WHERE id = ?5",
            params![
                status,
                approval_id,
                result.map(|r| self.redactor.redact_value(r).to_string()),
                now,
                id
            ],
        )?;
        if let Some(kind) = event_kind {
            self.append_event_tx(
                &tx,
                Some(task_id),
                Some(run_id),
                kind,
                "kernel",
                None,
                event_payload,
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    // ---- approvals and grants ----

    pub fn create_approval(
        &self,
        task_id: &str,
        run_id: &str,
        tool_call_id: Option<&str>,
        kind: &str,
        summary: &str,
        detail: Value,
        requested_scope: &GrantScope,
        expires_at_ms: Option<i64>,
    ) -> StoreResult<ApprovalRow> {
        let id = new_id("approval");
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO approvals(id, task_id, run_id, tool_call_id, kind, summary, detail_json, requested_scope_json, status, expires_at_ms, created_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, ?10)",
            params![
                id,
                task_id,
                run_id,
                tool_call_id,
                kind,
                self.redactor.redact(summary),
                self.redactor.redact_value(&detail).to_string(),
                serde_json::to_string(requested_scope).unwrap_or_else(|_| "{}".into()),
                expires_at_ms,
                now_ms()
            ],
        )?;
        self.append_event_tx(
            &tx,
            Some(task_id),
            Some(run_id),
            "tool.approval_requested",
            "kernel",
            None,
            json!({"approval_id": id, "kind": kind, "summary": summary, "tool_call_id": tool_call_id}),
        )?;
        tx.commit()?;
        drop(conn);
        self.get_approval(&id)?
            .ok_or_else(|| StoreError::NotFound(id))
    }

    pub fn get_approval(&self, id: &str) -> StoreResult<Option<ApprovalRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM approvals WHERE id = ?1",
                params![id],
                approval_from_row,
            )
            .optional()?)
    }

    pub fn list_approvals(
        &self,
        status: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<ApprovalRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM approvals WHERE (?1 IS NULL OR status = ?1) ORDER BY created_at_ms DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![status, limit], approval_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn pending_approval_for_run(&self, run_id: &str) -> StoreResult<Option<ApprovalRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM approvals WHERE run_id = ?1 AND status = 'pending' ORDER BY created_at_ms DESC LIMIT 1",
                params![run_id],
                approval_from_row,
            )
            .optional()?)
    }

    /// Decide an approval. Idempotent: deciding an already-decided
    /// approval returns the existing decision (spec §7.10).
    /// `grant_scope`/`grant_for` create a scoped grant on approval:
    /// grant_for = "once" | "run" | "task".
    pub fn decide_approval(
        &self,
        approval_id: &str,
        approve: bool,
        decided_by: &str,
        note: Option<&str>,
        grant_scope: Option<GrantScope>,
        grant_for: &str,
        grant_expires_at_ms: Option<i64>,
    ) -> StoreResult<ApprovalRow> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let approval: Option<ApprovalRow> = tx
            .query_row(
                "SELECT * FROM approvals WHERE id = ?1",
                params![approval_id],
                approval_from_row,
            )
            .optional()?;
        let approval =
            approval.ok_or_else(|| StoreError::NotFound(format!("approval {approval_id}")))?;
        if approval.status != "pending" {
            return Ok(approval);
        }
        let now = now_ms();
        if let Some(exp) = approval.expires_at_ms {
            if exp <= now {
                tx.execute(
                    "UPDATE approvals SET status = 'expired', decided_at_ms = ?1 WHERE id = ?2",
                    params![now, approval_id],
                )?;
                tx.commit()?;
                drop(conn);
                return self
                    .get_approval(approval_id)?
                    .ok_or_else(|| StoreError::NotFound(approval_id.to_string()));
            }
        }
        let status = if approve { "approved" } else { "denied" };
        tx.execute(
            "UPDATE approvals SET status = ?1, decided_by = ?2, decision_note = ?3, decided_scope_json = ?4, decided_at_ms = ?5 WHERE id = ?6",
            params![
                status,
                decided_by,
                note.map(|n| self.redactor.redact(n)),
                grant_scope
                    .as_ref()
                    .map(|s| serde_json::to_string(s).unwrap_or_else(|_| "{}".into())),
                now,
                approval_id
            ],
        )?;
        if approve {
            if let Some(scope) = &grant_scope {
                if grant_for == "run" || grant_for == "task" {
                    tx.execute(
                        "INSERT INTO grants(id, task_id, run_id, scope_json, source, approval_id, expires_at_ms, created_at_ms)
                         VALUES(?1, ?2, ?3, ?4, 'approval', ?5, ?6, ?7)",
                        params![
                            new_id("grant"),
                            approval.task_id,
                            if grant_for == "run" {
                                approval.run_id.clone()
                            } else {
                                None
                            },
                            serde_json::to_string(scope).unwrap_or_else(|_| "{}".into()),
                            approval_id,
                            grant_expires_at_ms,
                            now
                        ],
                    )?;
                }
            }
        }
        self.append_event_tx(
            &tx,
            approval.task_id.as_deref(),
            approval.run_id.as_deref(),
            if approve {
                "tool.approved"
            } else {
                "tool.denied"
            },
            "human",
            Some(decided_by),
            json!({"approval_id": approval_id, "grant_for": grant_for, "note": note}),
        )?;
        tx.commit()?;
        drop(conn);
        self.get_approval(approval_id)?
            .ok_or_else(|| StoreError::NotFound(approval_id.to_string()))
    }

    pub fn grants_for(&self, task_id: &str, run_id: &str) -> StoreResult<Vec<GrantRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM grants WHERE task_id = ?1 AND (run_id IS NULL OR run_id = ?2) ORDER BY created_at_ms",
        )?;
        let rows = stmt.query_map(params![task_id, run_id], grant_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn revoke_grant(&self, grant_id: &str) -> StoreResult<bool> {
        let conn = self.lock();
        let changed = conn.execute(
            "UPDATE grants SET revoked_at_ms = ?1 WHERE id = ?2 AND revoked_at_ms IS NULL",
            params![now_ms(), grant_id],
        )?;
        Ok(changed > 0)
    }
}

fn tool_call_from_row(row: &rusqlite::Row) -> rusqlite::Result<ToolCallRow> {
    Ok(ToolCallRow {
        id: row.get("id")?,
        run_id: row.get("run_id")?,
        provider_tool_call_id: row.get("provider_tool_call_id")?,
        tool_name: row.get("tool_name")?,
        arguments_json: row.get("arguments_json")?,
        risk_class: row.get("risk_class")?,
        status: row.get("status")?,
        approval_id: row.get("approval_id")?,
        result_json: row.get("result_json")?,
        started_at_ms: row.get("started_at_ms")?,
        finished_at_ms: row.get("finished_at_ms")?,
        created_at_ms: row.get("created_at_ms")?,
    })
}

fn approval_from_row(row: &rusqlite::Row) -> rusqlite::Result<ApprovalRow> {
    Ok(ApprovalRow {
        id: row.get("id")?,
        task_id: row.get("task_id")?,
        run_id: row.get("run_id")?,
        tool_call_id: row.get("tool_call_id")?,
        kind: row.get("kind")?,
        summary: row.get("summary")?,
        detail_json: row.get("detail_json")?,
        requested_scope_json: row.get("requested_scope_json")?,
        status: row.get("status")?,
        decided_by: row.get("decided_by")?,
        decided_scope_json: row.get("decided_scope_json")?,
        decision_note: row.get("decision_note")?,
        expires_at_ms: row.get("expires_at_ms")?,
        created_at_ms: row.get("created_at_ms")?,
        decided_at_ms: row.get("decided_at_ms")?,
    })
}

fn grant_from_row(row: &rusqlite::Row) -> rusqlite::Result<GrantRow> {
    let scope_json: String = row.get("scope_json")?;
    Ok(GrantRow {
        id: row.get("id")?,
        task_id: row.get("task_id")?,
        run_id: row.get("run_id")?,
        scope: serde_json::from_str(&scope_json).unwrap_or_default(),
        source: row.get("source")?,
        approval_id: row.get("approval_id")?,
        expires_at_ms: row.get("expires_at_ms")?,
        revoked_at_ms: row.get("revoked_at_ms")?,
        created_at_ms: row.get("created_at_ms")?,
    })
}

impl KernelStore {
    // ---- artifacts ----

    /// Store content-addressed artifact bytes (redacted first) and
    /// record the row + event. Identical content shares one file;
    /// each run gets its own row (spec §7.3).
    pub fn create_artifact(
        &self,
        task_id: Option<&str>,
        run_id: Option<&str>,
        kind: &str,
        media_type: &str,
        bytes: &[u8],
        summary: Option<&str>,
        metadata: Value,
    ) -> StoreResult<ArtifactRow> {
        let redacted = self.redactor.redact_bytes(bytes);
        let hash = sha256_hex(&redacted);
        let rel = format!("artifacts/sha256/{}/{}", &hash[..2], hash);
        let abs = self.home.join(&rel);
        if let Some(parent) = abs.parent() {
            other(std::fs::create_dir_all(parent).map_err(anyhow::Error::from))?;
        }
        if !abs.exists() {
            let tmp = abs.with_extension(format!("tmp{}", std::process::id()));
            other(std::fs::write(&tmp, &redacted).map_err(anyhow::Error::from))?;
            set_owner_only(&tmp);
            // Rename is atomic; a racing identical write is fine.
            let _ = std::fs::rename(&tmp, &abs);
            let _ = std::fs::remove_file(&tmp);
        }
        let id = new_id("artifact");
        let mut metadata = metadata;
        if let Some(obj) = metadata.as_object_mut() {
            obj.insert("redaction".into(), json!("best_effort"));
        }
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO artifacts(id, task_id, run_id, kind, media_type, sha256, byte_len, storage_path, summary, metadata_json, created_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                id,
                task_id,
                run_id,
                kind,
                media_type,
                hash,
                redacted.len() as i64,
                rel,
                summary.map(|s| self.redactor.redact(s)),
                self.redactor.redact_value(&metadata).to_string(),
                now_ms()
            ],
        )?;
        self.append_event_tx(
            &tx,
            task_id,
            run_id,
            "artifact.created",
            "kernel",
            None,
            json!({"artifact_id": id, "kind": kind, "sha256": hash, "byte_len": redacted.len()}),
        )?;
        tx.commit()?;
        drop(conn);
        self.get_artifact(&id)?
            .ok_or_else(|| StoreError::NotFound(id))
    }

    pub fn get_artifact(&self, id: &str) -> StoreResult<Option<ArtifactRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM artifacts WHERE id = ?1",
                params![id],
                artifact_from_row,
            )
            .optional()?)
    }

    pub fn artifacts_for_run(&self, run_id: &str) -> StoreResult<Vec<ArtifactRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT * FROM artifacts WHERE run_id = ?1 ORDER BY created_at_ms, rowid")?;
        let rows = stmt.query_map(params![run_id], artifact_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Read artifact bytes by id only — client-supplied paths are
    /// never accepted (spec §9). The stored path is validated to
    /// stay under the artifact root.
    pub fn read_artifact_bytes(&self, id: &str) -> StoreResult<Option<(ArtifactRow, Vec<u8>)>> {
        let Some(row) = self.get_artifact(id)? else {
            return Ok(None);
        };
        let root = self.home.join("artifacts");
        let abs = self.home.join(&row.storage_path);
        let canonical_root = other(root.canonicalize().map_err(anyhow::Error::from))?;
        let canonical = other(abs.canonicalize().map_err(anyhow::Error::from))?;
        if !canonical.starts_with(&canonical_root) {
            return Err(StoreError::Conflict(
                "artifact path escapes artifact root".into(),
            ));
        }
        let bytes = other(std::fs::read(&canonical).map_err(anyhow::Error::from))?;
        Ok(Some((row, bytes)))
    }

    // ---- processes ----

    #[allow(clippy::too_many_arguments)]
    pub fn create_process(
        &self,
        run_id: &str,
        task_id: &str,
        tool_call_id: Option<&str>,
        purpose: &str,
        argv: Option<&[String]>,
        shell_kind: Option<&str>,
        command_text: Option<&str>,
        cwd: &str,
        boot_id: &str,
        required_for_completion: bool,
        keep_alive_after_run: bool,
    ) -> StoreResult<ProcessRow> {
        let id = new_id("process");
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO processes(id, run_id, tool_call_id, purpose, argv_json, shell_kind, command_text, cwd, boot_id, status, required_for_completion, keep_alive_after_run, created_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'starting', ?10, ?11, ?12)",
            params![
                id,
                run_id,
                tool_call_id,
                purpose,
                argv.map(|a| self.redactor.redact(&serde_json::to_string(a).unwrap_or_default())),
                shell_kind,
                command_text.map(|c| self.redactor.redact(c)),
                cwd,
                boot_id,
                required_for_completion as i64,
                keep_alive_after_run as i64,
                now_ms()
            ],
        )?;
        tx.commit()?;
        drop(conn);
        let _ = task_id;
        self.get_process(&id)?
            .ok_or_else(|| StoreError::NotFound(id))
    }

    pub fn get_process(&self, id: &str) -> StoreResult<Option<ProcessRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM processes WHERE id = ?1",
                params![id],
                process_from_row,
            )
            .optional()?)
    }

    pub fn processes_for_run(&self, run_id: &str) -> StoreResult<Vec<ProcessRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT * FROM processes WHERE run_id = ?1 ORDER BY created_at_ms, rowid")?;
        let rows = stmt.query_map(params![run_id], process_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_process(
        &self,
        id: &str,
        task_id: &str,
        run_id: &str,
        status: &str,
        pid: Option<i64>,
        fingerprint: Option<&str>,
        exit_code: Option<i64>,
        stdout_artifact_id: Option<&str>,
        stderr_artifact_id: Option<&str>,
        event_kind: Option<&str>,
        event_payload: Value,
    ) -> StoreResult<()> {
        let now = now_ms();
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE processes SET status = ?1,
               pid = COALESCE(?2, pid),
               process_start_fingerprint = COALESCE(?3, process_start_fingerprint),
               exit_code = COALESCE(?4, exit_code),
               stdout_artifact_id = COALESCE(?5, stdout_artifact_id),
               stderr_artifact_id = COALESCE(?6, stderr_artifact_id),
               started_at_ms = CASE WHEN ?1 = 'running' THEN COALESCE(started_at_ms, ?7) ELSE started_at_ms END,
               finished_at_ms = CASE WHEN ?1 IN ('exited','killed','failed','interrupted_unknown') THEN ?7 ELSE finished_at_ms END
             WHERE id = ?8",
            params![
                status,
                pid,
                fingerprint,
                exit_code,
                stdout_artifact_id,
                stderr_artifact_id,
                now,
                id
            ],
        )?;
        if let Some(kind) = event_kind {
            self.append_event_tx(
                &tx,
                Some(task_id),
                Some(run_id),
                kind,
                "process",
                None,
                event_payload,
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    // ---- verifications ----

    pub fn create_verification(
        &self,
        task_id: &str,
        run_id: &str,
        name: &str,
        required: bool,
    ) -> StoreResult<VerificationRow> {
        let id = new_id("verify");
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO verifications(id, task_id, run_id, name, required, status, created_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, 'running', ?6)",
            params![id, task_id, run_id, name, required as i64, now_ms()],
        )?;
        self.append_event_tx(
            &tx,
            Some(task_id),
            Some(run_id),
            "verification.started",
            "kernel",
            None,
            json!({"verification_id": id, "name": name, "required": required}),
        )?;
        tx.commit()?;
        drop(conn);
        self.get_verification(&id)?
            .ok_or_else(|| StoreError::NotFound(id))
    }

    pub fn get_verification(&self, id: &str) -> StoreResult<Option<VerificationRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM verifications WHERE id = ?1",
                params![id],
                verification_from_row,
            )
            .optional()?)
    }

    pub fn verifications_for_run(&self, run_id: &str) -> StoreResult<Vec<VerificationRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM verifications WHERE run_id = ?1 ORDER BY created_at_ms, rowid",
        )?;
        let rows = stmt.query_map(params![run_id], verification_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn finish_verification(
        &self,
        id: &str,
        task_id: &str,
        run_id: &str,
        status: &str,
        process_id: Option<&str>,
        artifact_id: Option<&str>,
        summary: &str,
    ) -> StoreResult<()> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE verifications SET status = ?1, process_id = COALESCE(?2, process_id),
               artifact_id = COALESCE(?3, artifact_id), summary = ?4, finished_at_ms = ?5
             WHERE id = ?6",
            params![
                status,
                process_id,
                artifact_id,
                self.redactor.redact(summary),
                now_ms(),
                id
            ],
        )?;
        self.append_event_tx(
            &tx,
            Some(task_id),
            Some(run_id),
            "verification.finished",
            "kernel",
            None,
            json!({"verification_id": id, "status": status, "summary": summary}),
        )?;
        tx.commit()?;
        Ok(())
    }

    // ---- recovery and health ----

    /// Boot reconciliation (spec §7.5, §7.9, step 1.6): previous-boot
    /// active runs become interrupted, running tool calls become
    /// interrupted_unknown (never replayed), previous-boot processes
    /// become interrupted_unknown and are never killed by pid,
    /// expired pending approvals expire, waiting_approval runs with
    /// a live pending approval stay waiting.
    pub fn recover(&self, boot_id: &str) -> StoreResult<Value> {
        let now = now_ms();
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        self.append_event_tx(
            &tx,
            None,
            None,
            "recovery.started",
            "kernel",
            None,
            json!({"boot_id": boot_id}),
        )?;
        let interrupted_runs: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT id, task_id FROM runs WHERE status IN ('preparing','running','verifying')
                   AND (boot_id IS NULL OR boot_id != ?1)",
            )?;
            let rows = stmt.query_map(params![boot_id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        for (run_id, task_id) in &interrupted_runs {
            tx.execute(
                "UPDATE runs SET status = 'interrupted' WHERE id = ?1",
                params![run_id],
            )?;
            tx.execute(
                "UPDATE tasks SET status = 'needs_attention', updated_at_ms = ?1 WHERE id = ?2",
                params![now, task_id],
            )?;
            self.append_event_tx(
                &tx,
                Some(task_id),
                Some(run_id),
                "run.interrupted",
                "kernel",
                None,
                json!({"reason": "previous boot ended while run was active", "resumable": true}),
            )?;
        }
        let unknown_tools: Vec<(String, String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT tc.id, tc.run_id, r.task_id FROM tool_calls tc JOIN runs r ON r.id = tc.run_id
                 WHERE tc.status IN ('running','proposed') AND r.status IN ('interrupted','needs_attention')",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        for (tool_id, run_id, task_id) in &unknown_tools {
            tx.execute(
                "UPDATE tool_calls SET status = 'interrupted_unknown', finished_at_ms = ?1 WHERE id = ?2",
                params![now, tool_id],
            )?;
            self.append_event_tx(
                &tx,
                Some(task_id),
                Some(run_id),
                "tool.interrupted_unknown",
                "kernel",
                None,
                json!({"tool_call_id": tool_id, "replayed": false}),
            )?;
        }
        let unknown_processes: Vec<(String, String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT p.id, p.run_id, r.task_id FROM processes p JOIN runs r ON r.id = p.run_id
                 WHERE p.status IN ('starting','running') AND (p.boot_id IS NULL OR p.boot_id != ?1)",
            )?;
            let rows = stmt.query_map(params![boot_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        for (process_id, run_id, task_id) in &unknown_processes {
            tx.execute(
                "UPDATE processes SET status = 'interrupted_unknown', finished_at_ms = ?1 WHERE id = ?2",
                params![now, process_id],
            )?;
            self.append_event_tx(
                &tx,
                Some(task_id),
                Some(run_id),
                "process.interrupted_unknown",
                "kernel",
                None,
                json!({"process_id": process_id, "pid_killed": false, "reason": "identity not provable after restart"}),
            )?;
        }
        let expired = tx.execute(
            "UPDATE approvals SET status = 'expired', decided_at_ms = ?1 WHERE status = 'pending' AND expires_at_ms IS NOT NULL AND expires_at_ms <= ?1",
            params![now],
        )?;
        let waiting: i64 = tx.query_row(
            "SELECT COUNT(*) FROM runs WHERE status = 'waiting_approval'",
            [],
            |row| row.get(0),
        )?;
        let report = json!({
            "boot_id": boot_id,
            "interrupted_runs": interrupted_runs.len(),
            "interrupted_unknown_tool_calls": unknown_tools.len(),
            "interrupted_unknown_processes": unknown_processes.len(),
            "expired_approvals": expired,
            "waiting_approval_runs": waiting,
        });
        self.append_event_tx(
            &tx,
            None,
            None,
            "recovery.finished",
            "kernel",
            None,
            report.clone(),
        )?;
        tx.commit()?;
        Ok(report)
    }

    pub fn health_counts(&self) -> StoreResult<Value> {
        let conn = self.lock();
        let count =
            |sql: &str| -> StoreResult<i64> { Ok(conn.query_row(sql, [], |row| row.get(0))?) };
        Ok(json!({
            "schema_version": SCHEMA_VERSION,
            "store_path": self.home.join("kernel.sqlite3").display().to_string(),
            "queued_runs": count("SELECT COUNT(*) FROM runs WHERE status = 'queued'")?,
            "active_runs": count("SELECT COUNT(*) FROM runs WHERE status IN ('preparing','running','verifying')")?,
            "waiting_approval_runs": count("SELECT COUNT(*) FROM runs WHERE status = 'waiting_approval'")?,
            "pending_approvals": count("SELECT COUNT(*) FROM approvals WHERE status = 'pending'")?,
            "latest_event_seq": count("SELECT COALESCE(MAX(seq),0) FROM events")?,
        }))
    }

    pub fn worker_heartbeats(&self) -> StoreResult<Vec<Value>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT id, status, worker_id, heartbeat_at_ms, lease_expires_at_ms FROM runs
             WHERE status IN ('preparing','running','verifying','waiting_approval') ORDER BY created_at_ms",
        )?;
        let now = now_ms();
        let rows = stmt.query_map([], |row| {
            let heartbeat: Option<i64> = row.get(3)?;
            Ok(json!({
                "run_id": row.get::<_, String>(0)?,
                "status": row.get::<_, String>(1)?,
                "worker_id": row.get::<_, Option<String>>(2)?,
                "heartbeat_age_ms": heartbeat.map(|hb| now - hb),
                "lease_expires_at_ms": row.get::<_, Option<i64>>(4)?,
            }))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Runs whose lease expired under this boot with no live
    /// executor: scheduler marks them needs_attention instead of
    /// starting a second executor (spec §7.5).
    pub fn expired_lease_runs(&self, boot_id: &str) -> StoreResult<Vec<RunRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM runs WHERE boot_id = ?1 AND status IN ('preparing','running','verifying')
               AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms < ?2",
        )?;
        let rows = stmt.query_map(params![boot_id, now_ms()], run_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn waiting_approval_runs(&self) -> StoreResult<Vec<RunRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM runs WHERE status = 'waiting_approval' ORDER BY created_at_ms",
        )?;
        let rows = stmt.query_map([], run_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

fn artifact_from_row(row: &rusqlite::Row) -> rusqlite::Result<ArtifactRow> {
    Ok(ArtifactRow {
        id: row.get("id")?,
        task_id: row.get("task_id")?,
        run_id: row.get("run_id")?,
        kind: row.get("kind")?,
        media_type: row.get("media_type")?,
        sha256: row.get("sha256")?,
        byte_len: row.get("byte_len")?,
        storage_path: row.get("storage_path")?,
        summary: row.get("summary")?,
        metadata_json: row.get("metadata_json")?,
        created_at_ms: row.get("created_at_ms")?,
    })
}

fn process_from_row(row: &rusqlite::Row) -> rusqlite::Result<ProcessRow> {
    Ok(ProcessRow {
        id: row.get("id")?,
        run_id: row.get("run_id")?,
        tool_call_id: row.get("tool_call_id")?,
        purpose: row.get("purpose")?,
        argv_json: row.get("argv_json")?,
        shell_kind: row.get("shell_kind")?,
        command_text: row.get("command_text")?,
        cwd: row.get("cwd")?,
        pid: row.get("pid")?,
        process_start_fingerprint: row.get("process_start_fingerprint")?,
        boot_id: row.get("boot_id")?,
        status: row.get("status")?,
        exit_code: row.get("exit_code")?,
        stdout_artifact_id: row.get("stdout_artifact_id")?,
        stderr_artifact_id: row.get("stderr_artifact_id")?,
        required_for_completion: row.get::<_, i64>("required_for_completion")? != 0,
        keep_alive_after_run: row.get::<_, i64>("keep_alive_after_run")? != 0,
        started_at_ms: row.get("started_at_ms")?,
        finished_at_ms: row.get("finished_at_ms")?,
        created_at_ms: row.get("created_at_ms")?,
    })
}

fn verification_from_row(row: &rusqlite::Row) -> rusqlite::Result<VerificationRow> {
    Ok(VerificationRow {
        id: row.get("id")?,
        task_id: row.get("task_id")?,
        run_id: row.get("run_id")?,
        name: row.get("name")?,
        required: row.get::<_, i64>("required")? != 0,
        status: row.get("status")?,
        process_id: row.get("process_id")?,
        artifact_id: row.get("artifact_id")?,
        summary: row.get("summary")?,
        created_at_ms: row.get("created_at_ms")?,
        finished_at_ms: row.get("finished_at_ms")?,
    })
}
