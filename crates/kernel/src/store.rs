//! Durable kernel store: sqlite (WAL, FK on, busy timeout,
//! synchronous FULL), versioned migrations, hybrid current-state
//! tables + append-only events. Every state change and its event
//! append commit in one transaction (spec §5.3, §7.2, §7.3).

use crate::accretion::{
    authorize_transition, parse_semver, reject_secret_shaped, validate_manifest,
    validate_provider_candidate_definition, validate_skill_allowlist, Actor, ActorSurface,
    ArtifactKind, AuthorKind, Channel, ExecutionMode, Manifest, PinViolation, PromotionRequestRow,
    ProviderCandidateRow, ProviderCandidateState, QuirkFixtureRow, RegistryArtifactRow,
    RegistryPromotionRow, RiskClass, TaskArtifactPinRow,
};
use crate::model::*;
use crate::redact::Redactor;
use crate::sha256::sha256_hex;
use crate::views::{ViewBundle, ViewPatchRecord, ViewRecord, ViewSessionRecord, ViewVersionRecord};
use anyhow::{anyhow, Context, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Transaction};
use serde_json::{json, Value};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub const SCHEMA_VERSION: i64 = 4;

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
  decided_at_ms INTEGER,
  grant_id TEXT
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

/// Slice 2 schema v2 (spec §5.1/§8.2/§14): tree columns on
/// `tasks`, grant-inheritance provenance on `grants`, and the
/// `budget_reservations` ledger. Applied additively: columns
/// are added only when missing (sqlite has no ADD COLUMN IF
/// NOT EXISTS), existing tasks backfill as roots, and every
/// existing task gains a root budget reservation. The literal
/// is the checksum input; the ALTERs below are derived from
/// the column list in `apply_migration_2`, kept in sync by the
/// v2 object verification.
const MIGRATION_2: &str = r#"
ALTER TABLE tasks ADD COLUMN parent_task_id TEXT REFERENCES tasks(id);
ALTER TABLE tasks ADD COLUMN parent_run_id TEXT REFERENCES runs(id);
ALTER TABLE tasks ADD COLUMN root_task_id TEXT;
ALTER TABLE tasks ADD COLUMN depth INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN spawn_seq INTEGER;
ALTER TABLE tasks ADD COLUMN role TEXT;
ALTER TABLE tasks ADD COLUMN brief_artifact_id TEXT REFERENCES artifacts(id);
ALTER TABLE tasks ADD COLUMN budget_allocation_json TEXT;
ALTER TABLE tasks ADD COLUMN child_policy TEXT NOT NULL DEFAULT 'allow';
ALTER TABLE tasks ADD COLUMN integration_status TEXT NOT NULL DEFAULT 'pending';
ALTER TABLE grants ADD COLUMN inherited_from_grant_id TEXT REFERENCES grants(id);
CREATE TABLE IF NOT EXISTS budget_reservations(
  id TEXT PRIMARY KEY,
  root_task_id TEXT NOT NULL REFERENCES tasks(id),
  task_id TEXT NOT NULL UNIQUE REFERENCES tasks(id),
  parent_task_id TEXT REFERENCES tasks(id),
  allocated_json TEXT NOT NULL,
  consumed_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'active',
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_root ON tasks(root_task_id, depth, spawn_seq);
CREATE INDEX IF NOT EXISTS idx_tasks_parent ON tasks(parent_task_id, spawn_seq);
CREATE INDEX IF NOT EXISTS idx_tasks_parent_run ON tasks(parent_run_id);
CREATE INDEX IF NOT EXISTS idx_budget_reservations_root ON budget_reservations(root_task_id, status);
CREATE INDEX IF NOT EXISTS idx_budget_reservations_parent ON budget_reservations(parent_task_id, status);
CREATE INDEX IF NOT EXISTS idx_grants_inherited_from ON grants(inherited_from_grant_id);
"#;

/// Slice 3 schema v3 (representation layer): view registry
/// tables, applied after v2. Additive only; bundles live
/// content-addressed in the artifact store (kind
/// `view_bundle`), sessions store token hashes only. The
/// literal is byte-identical to slice 3's original
/// MIGRATION_2, so its checksum still matches a slice-3-only
/// DB that recorded the view registry as schema v2 (see the
/// renumber path in `apply_migration_2`).
const MIGRATION_3: &str = r#"
CREATE TABLE IF NOT EXISTS views(
  view_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  author TEXT NOT NULL,
  contract_version INTEGER NOT NULL,
  capabilities_json TEXT NOT NULL,
  binding_json TEXT NOT NULL DEFAULT '{}',
  entry TEXT NOT NULL,
  pinned_version INTEGER,
  latest_version INTEGER NOT NULL,
  retired INTEGER NOT NULL DEFAULT 0,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS view_versions(
  view_id TEXT NOT NULL REFERENCES views(view_id),
  version INTEGER NOT NULL,
  manifest_json TEXT NOT NULL,
  components_json TEXT NOT NULL,
  skin_json TEXT NOT NULL DEFAULT '{}',
  bundle_hash TEXT NOT NULL,
  artifact_id TEXT REFERENCES artifacts(id),
  byte_len INTEGER NOT NULL,
  author TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  event_seq INTEGER NOT NULL,
  PRIMARY KEY(view_id, version)
);
CREATE TABLE IF NOT EXISTS view_patches(
  patch_id TEXT PRIMARY KEY,
  view_id TEXT NOT NULL REFERENCES views(view_id),
  base_version INTEGER NOT NULL,
  description TEXT NOT NULL,
  author TEXT NOT NULL,
  task_id TEXT REFERENCES tasks(id),
  status TEXT NOT NULL,
  applied_version INTEGER,
  diff_json TEXT NOT NULL DEFAULT '{}',
  bundle_hash TEXT NOT NULL,
  artifact_id TEXT REFERENCES artifacts(id),
  bundle_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  applied_at_ms INTEGER,
  event_seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS view_sessions(
  session_id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  view_id TEXT NOT NULL REFERENCES views(view_id),
  version INTEGER NOT NULL,
  capabilities_json TEXT NOT NULL,
  operator TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  expires_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_view_versions_view ON view_versions(view_id, version);
CREATE INDEX IF NOT EXISTS idx_view_patches_view ON view_patches(view_id, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_view_sessions_view ON view_sessions(view_id, expires_at_ms);
"#;

/// Slice 4 schema v4 (self-building accretion, spec §11):
/// registry artifacts/promotions, provider candidates, quirk
/// fixtures, promotion requests, per-task artifact pins.
/// Additive only; applied after v3 with the same checksum
/// discipline. Downgrade refuses via the recorded-version
/// guard (default 7): an older binary never opens a v4 DB.
const MIGRATION_4: &str = r#"
CREATE TABLE IF NOT EXISTS registry_artifacts(
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  manifest_json TEXT NOT NULL,
  channel TEXT NOT NULL DEFAULT 'proposed',
  provenance_task_id TEXT REFERENCES tasks(id),
  provenance_run_id TEXT REFERENCES runs(id),
  author TEXT NOT NULL,
  risk TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  revoked_at_ms INTEGER,
  UNIQUE(kind, name, version)
);
CREATE TABLE IF NOT EXISTS registry_promotions(
  id TEXT PRIMARY KEY,
  artifact_id TEXT NOT NULL REFERENCES registry_artifacts(id),
  from_channel TEXT NOT NULL,
  to_channel TEXT NOT NULL,
  actor TEXT NOT NULL,
  actor_surface TEXT NOT NULL,
  evidence_artifact_id TEXT REFERENCES artifacts(id),
  rollback_target_json TEXT NOT NULL,
  created_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS provider_candidates(
  entry_name TEXT PRIMARY KEY,
  definition_json TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'candidate',
  probe_artifact_ids_json TEXT NOT NULL DEFAULT '[]',
  tier TEXT,
  tier_evidence_artifact_id TEXT REFERENCES artifacts(id),
  rejection_reason TEXT,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS quirk_fixtures(
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  name TEXT NOT NULL,
  fixture_artifact_id TEXT REFERENCES artifacts(id),
  fix_commit TEXT,
  detail_json TEXT NOT NULL DEFAULT '{}',
  created_at_ms INTEGER NOT NULL,
  UNIQUE(provider, name)
);
CREATE TABLE IF NOT EXISTS promotion_requests(
  id TEXT PRIMARY KEY,
  task_id TEXT REFERENCES tasks(id),
  kind TEXT NOT NULL,
  artifact_id TEXT REFERENCES registry_artifacts(id),
  provider_entry_name TEXT,
  target_channel TEXT,
  gates_json TEXT NOT NULL DEFAULT '{}',
  rollback_target_json TEXT NOT NULL DEFAULT 'null',
  state TEXT NOT NULL DEFAULT 'pending',
  requested_by TEXT NOT NULL,
  decided_by TEXT,
  decided_at_ms INTEGER,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS task_artifact_pins(
  task_id TEXT NOT NULL REFERENCES tasks(id),
  artifact_id TEXT NOT NULL REFERENCES registry_artifacts(id),
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  pinned_at_ms INTEGER NOT NULL,
  PRIMARY KEY(task_id, kind, name)
);
CREATE INDEX IF NOT EXISTS idx_registry_artifacts_kind_name ON registry_artifacts(kind, name, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_registry_artifacts_channel ON registry_artifacts(channel, kind);
CREATE INDEX IF NOT EXISTS idx_registry_promotions_artifact ON registry_promotions(artifact_id, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_provider_candidates_state ON provider_candidates(state);
CREATE INDEX IF NOT EXISTS idx_quirk_fixtures_provider ON quirk_fixtures(provider, name);
CREATE INDEX IF NOT EXISTS idx_promotion_requests_state ON promotion_requests(state, created_at_ms);
CREATE INDEX IF NOT EXISTS idx_task_artifact_pins_artifact ON task_artifact_pins(artifact_id);
"#;

#[derive(Debug)]
pub enum StoreError {
    Conflict(String),
    NotFound(String),
    /// State-machine guard rejected the command (B4/H9). The api
    /// layer maps this to 409.
    InvalidTransition(String),
    /// Caller input is invalid independent of current state
    /// (M9/H2: bad minimum_tier, missing grant expiry, wider
    /// decided scope, garbage grant scope string). Maps to 400.
    Validation(String),
    /// A run is already live for this session (H11). Carries the
    /// active run id so the api layer can return it with the 409.
    SessionConflict {
        session_id: String,
        active_run_id: String,
        active_status: String,
    },
    /// Stored checkpoint bytes do not match their recorded
    /// sha256 (M16). The executor turns this into
    /// needs_attention; it must never silently start fresh.
    CheckpointCorrupt {
        run_id: String,
        detail: String,
    },
    Other(anyhow::Error),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::Conflict(m) => write!(f, "conflict: {m}"),
            StoreError::NotFound(m) => write!(f, "not found: {m}"),
            StoreError::InvalidTransition(m) => write!(f, "invalid transition: {m}"),
            StoreError::Validation(m) => write!(f, "validation: {m}"),
            StoreError::SessionConflict {
                session_id,
                active_run_id,
                active_status,
            } => write!(
                f,
                "session {session_id} already has live run {active_run_id} ({active_status})"
            ),
            StoreError::CheckpointCorrupt { run_id, detail } => {
                write!(f, "checkpoint for run {run_id} is corrupt: {detail}")
            }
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

/// Outcome of `KernelStore::try_admit_run`: approval re-entry
/// either holds a slot (transition committed), waits queued in
/// `waiting_approval` because a cap is full, or discovers the
/// run was cancelled / already terminal while parked.
#[derive(Debug, Clone)]
pub enum Admission {
    Admitted(RunRow),
    Queued { reason: String },
    Cancelled,
    Terminal(String),
}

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

/// Exclusive single-instance lock on `$HARNESS_HOME/kernel.lock`
/// (B3). Held for the lifetime of a read-write `KernelStore`
/// (and therefore of the `Kernel` built on it): boot recovery,
/// the scheduler, and every executor assume exactly one kernel
/// per state home, and this is what enforces it. A second
/// read-write open fails naming the holder pid recorded in the
/// lock file.
///
/// Unix: `flock(LOCK_EX|LOCK_NB)` on the lock file; the OS
/// releases it when the holding process exits, however it exits,
/// so there is no stale-lock state to reconcile. The file itself
/// is never unlinked (unlinking would let a second process lock
/// a fresh inode while the first still holds the old one).
///
/// Non-unix fallback: `create_new` (O_EXCL) lock file containing
/// the holder pid, removed on drop. A crashed holder leaves the
/// file behind; the error names the recorded pid and the path so
/// a human can verify the pid is dead and remove it. Weaker than
/// flock (no OS cleanup, pid reuse can mislead) — documented
/// rather than silent.
pub struct InstanceLock {
    path: PathBuf,
    #[allow(dead_code)]
    file: std::fs::File,
    holder_pid: u32,
}

impl InstanceLock {
    pub(crate) fn acquire(home: &Path) -> Result<Self> {
        let path = home.join("kernel.lock");
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .read(true)
                .write(true)
                .truncate(false)
                .open(&path)
                .with_context(|| format!("open kernel lock {:?}", path))?;
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let holder = read_lock_holder(&mut file);
                return Err(anyhow!(
                    "another kernel already holds {} (holder pid {}); refusing to open a second kernel on this state home",
                    path.display(),
                    holder
                        .map(|pid| pid.to_string())
                        .unwrap_or_else(|| "unknown".to_string())
                ));
            }
            write_lock_holder(&mut file);
            set_owner_only(&path);
            Ok(Self {
                path,
                file,
                holder_pid: std::process::id(),
            })
        }
        #[cfg(not(unix))]
        {
            match std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&path)
            {
                Ok(mut file) => {
                    write_lock_holder(&mut file);
                    Ok(Self {
                        path,
                        file,
                        holder_pid: std::process::id(),
                    })
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let holder = std::fs::read_to_string(&path)
                        .ok()
                        .and_then(|text| text.trim().parse::<u32>().ok());
                    Err(anyhow!(
                        "another kernel already holds {} (holder pid {}); if that pid is dead, remove the lock file and retry",
                        path.display(),
                        holder
                            .map(|pid| pid.to_string())
                            .unwrap_or_else(|| "unknown".to_string())
                    ))
                }
                Err(e) => Err(e).with_context(|| format!("open kernel lock {:?}", path)),
            }
        }
    }

    pub fn holder_pid(&self) -> u32 {
        self.holder_pid
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(not(unix))]
impl Drop for InstanceLock {
    fn drop(&mut self) {
        // Only remove the file if it still names us; a human may
        // have replaced it while diagnosing a stale lock.
        if let Ok(text) = std::fs::read_to_string(&self.path) {
            if text.trim() == self.holder_pid.to_string() {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

fn write_lock_holder(file: &mut std::fs::File) {
    let _ = file.set_len(0);
    let _ = file.seek(SeekFrom::Start(0));
    let _ = write!(file, "{}\n", std::process::id());
    let _ = file.flush();
}

fn read_lock_holder(file: &mut std::fs::File) -> Option<u32> {
    let _ = file.seek(SeekFrom::Start(0));
    let mut text = String::new();
    file.read_to_string(&mut text).ok()?;
    text.trim().parse().ok()
}

/// Who a store clone speaks for (verdict 3, store-clone
/// bypass). Cloning preserves access, so a read-only view can
/// never upgrade itself. `Kernel::store()` is the owner
/// surface (external clone, closed at shutdown start);
/// in-process consumers that only read (child agents) get
/// the explicit read-only view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoreAccess {
    /// Explicit read-only view/open: every mutation refuses.
    ReadOnly,
    /// Owner clone from `KernelStore::open`: mutations refuse
    /// once the shared closed flag is set at shutdown/Drop
    /// start, so an old clone cannot write
    /// into a successor kernel's DB.
    External,
    /// Kernel-internal clone (executor/process/scheduler):
    /// mutations are allowed while shutdown drains (process
    /// monitors finalize rows before the lock is released) and
    /// refuse once sealed at lock release.
    Internal,
}

/// The store core. Crate-private since slice 2 (§13 store
/// type split): outside the kernel crate the only handles are
/// `OwnerStore` (full mutators, daemon owner) and
/// `ReadOnlyStore` (queries only, the only handle
/// child-adjacent code may hold). Inside the crate the core
/// is still shared by executor/process/scheduler through
/// `OwnerStore` clones with access-level gating below.
#[derive(Clone)]
pub(crate) struct KernelStore {
    conn: Arc<Mutex<Connection>>,
    pub(crate) home: PathBuf,
    pub(crate) redactor: Redactor,
    /// Single-instance lock, shared by clones. `None` for
    /// read-only opens and after `release_instance_lock`.
    instance_lock: Arc<Mutex<Option<InstanceLock>>>,
    /// Actual schema version recorded in the DB (M15), not the
    /// binary's constant.
    db_schema_version: i64,
    access: StoreAccess,
    /// Kernel config (child caps etc.), shared by clones so
    /// `KernelBuilder` setting it once reaches every clone.
    /// Spawn/budget transactions read caps from here: caps are
    /// enforced in the store transaction, never executor-side
    /// (spec §5.2).
    kernel_config: Arc<Mutex<KernelConfig>>,
    /// Shared generation flag: set at shutdown/Drop start.
    /// External clones refuse mutations from that moment.
    closed: Arc<AtomicBool>,
    /// Shared seal: set when the instance lock is released.
    /// Every clone, internal included, refuses mutations after
    /// this; nothing from a dead generation writes again.
    sealed: Arc<AtomicBool>,
}

/// Full-authority store handle (slice 2 §13): the daemon
/// owner's surface. Forwards the crate-private core's full
/// surface explicitly (no Deref: a deref would leak the core
/// type and its Clone). This type must never be handed to
/// child-adjacent code; they get `ReadOnlyStore`. Mutations
/// still obey the generation gates (closed/sealed/read-only
/// access level inside the core clone).
#[derive(Clone)]
pub struct OwnerStore {
    inner: KernelStore,
}

impl OwnerStore {
    pub fn open(home: &Path, redactor: Redactor) -> Result<Self> {
        Ok(Self {
            inner: KernelStore::open(home, redactor)?,
        })
    }

    pub fn open_with_config(home: &Path, redactor: Redactor, config: KernelConfig) -> Result<Self> {
        Ok(Self {
            inner: KernelStore::open_with_config(home, redactor, config)?,
        })
    }

    pub(crate) fn from_inner(inner: KernelStore) -> Self {
        Self { inner }
    }

    pub(crate) fn internal_clone(&self) -> Self {
        Self {
            inner: self.inner.internal_clone(),
        }
    }
    pub(crate) fn external_clone(&self) -> Self {
        Self {
            inner: self.inner.external_clone(),
        }
    }
    pub(crate) fn close_for_shutdown(&self) {
        self.inner.close_for_shutdown()
    }
    pub(crate) fn release_instance_lock(&self) {
        self.inner.release_instance_lock()
    }
    pub(crate) fn acquire_instance_lock(&self) -> Result<()> {
        self.inner.acquire_instance_lock()
    }

    /// Downgrade to the children-safe query handle. There is
    /// no upgrade path back.
    pub fn read_only_view(&self) -> ReadOnlyStore {
        ReadOnlyStore {
            inner: self.inner.read_only_view(),
        }
    }

    pub fn home(&self) -> &Path {
        self.inner.home()
    }
    pub fn redactor(&self) -> &Redactor {
        self.inner.redactor()
    }
    pub fn schema_version(&self) -> i64 {
        self.inner.schema_version()
    }
    pub fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
    pub fn instance_lock_holder_pid(&self) -> Option<u32> {
        self.inner.instance_lock_holder_pid()
    }
    pub fn kernel_config(&self) -> KernelConfig {
        self.inner.kernel_config()
    }
    pub fn set_kernel_config(&self, config: KernelConfig) {
        self.inner.set_kernel_config(config)
    }
    pub fn command_request_hash(parts: &[&str]) -> String {
        KernelStore::command_request_hash(parts)
    }

    // Full core surface, forwarded explicitly. Keep in sync
    // when adding store methods (a missing forward is a
    // compile error at the call site, never a silent
    // capability gap).
    pub fn append_event(
        &self,
        task_id: Option<&str>,
        run_id: Option<&str>,
        kind: &str,
        actor_kind: &str,
        payload: Value,
    ) -> StoreResult<i64> {
        self.inner
            .append_event(task_id, run_id, kind, actor_kind, payload)
    }
    pub fn create_task_replay(
        &self,
        req: &CreateTaskRequest,
        idempotency_key: &str,
    ) -> StoreResult<Option<CreatedTask>> {
        self.inner.create_task_replay(req, idempotency_key)
    }
    pub fn create_task(
        &self,
        req: &CreateTaskRequest,
        idempotency_key: Option<&str>,
        repo_key: Option<&str>,
        base_commit: Option<&str>,
    ) -> StoreResult<CreatedTask> {
        self.inner
            .create_task(req, idempotency_key, repo_key, base_commit)
    }
    pub fn get_task(&self, id: &str) -> StoreResult<Option<TaskRow>> {
        self.inner.get_task(id)
    }
    pub fn get_run(&self, id: &str) -> StoreResult<Option<RunRow>> {
        self.inner.get_run(id)
    }
    pub fn list_tasks(&self, status: Option<&str>, limit: i64) -> StoreResult<Vec<TaskRow>> {
        self.inner.list_tasks(status, limit)
    }
    pub fn list_runs(
        &self,
        status: Option<&str>,
        task_id: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<RunRow>> {
        self.inner.list_runs(status, task_id, limit)
    }
    pub fn runs_for_task(&self, task_id: &str) -> StoreResult<Vec<RunRow>> {
        self.inner.runs_for_task(task_id)
    }
    pub fn events_after(
        &self,
        after_seq: i64,
        run_id: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<EventRow>> {
        self.inner.events_after(after_seq, run_id, limit)
    }
    /// Events in one tree (slice 2 §12.3 sse root filter):
    /// every event whose task belongs to `root_task_id`.
    pub fn events_after_root(
        &self,
        after_seq: i64,
        root_task_id: &str,
        limit: i64,
    ) -> StoreResult<Vec<EventRow>> {
        self.inner.events_after_root(after_seq, root_task_id, limit)
    }
    pub fn latest_event_seq(&self) -> StoreResult<i64> {
        self.inner.latest_event_seq()
    }
    pub fn transition_run(
        &self,
        run_id: &str,
        new_status: &str,
        actor_kind: &str,
        reason: &str,
        extra: Value,
    ) -> StoreResult<RunRow> {
        self.inner
            .transition_run(run_id, new_status, actor_kind, reason, extra)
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
        self.inner.update_run_fields(
            run_id,
            worktree_path,
            workspace_path,
            branch_name,
            base_commit,
            head_commit,
            result_summary,
            failure,
            usage_json,
        )
    }
    pub fn save_checkpoint(
        &self,
        run_id: &str,
        task_id: &str,
        session_json: &str,
    ) -> StoreResult<i64> {
        self.inner.save_checkpoint(run_id, task_id, session_json)
    }
    pub fn load_checkpoint(&self, run_id: &str) -> StoreResult<Option<String>> {
        self.inner.load_checkpoint(run_id)
    }
    pub fn reconcile_cancel_requested(&self) -> StoreResult<Vec<String>> {
        self.inner.reconcile_cancel_requested()
    }
    pub fn writing_slot_available(
        &self,
        run_id: &str,
        max_writing_per_repo: usize,
    ) -> StoreResult<bool> {
        self.inner
            .writing_slot_available(run_id, max_writing_per_repo)
    }
    pub fn writing_active_count(&self, run_id: &str) -> StoreResult<i64> {
        self.inner.writing_active_count(run_id)
    }
    pub fn try_admit_run(
        &self,
        run_id: &str,
        target_status: &str,
        worker_id: &str,
        boot_id: &str,
        lease_ms: i64,
        max_concurrent_runs: usize,
        max_writing_per_repo: usize,
        reason: &str,
    ) -> StoreResult<Admission> {
        self.inner.try_admit_run(
            run_id,
            target_status,
            worker_id,
            boot_id,
            lease_ms,
            max_concurrent_runs,
            max_writing_per_repo,
            reason,
        )
    }
    pub fn claim_next_run(
        &self,
        worker_id: &str,
        boot_id: &str,
        lease_ms: i64,
        max_concurrent_runs: usize,
        max_writing_per_repo: usize,
    ) -> StoreResult<Option<RunRow>> {
        self.inner.claim_next_run(
            worker_id,
            boot_id,
            lease_ms,
            max_concurrent_runs,
            max_writing_per_repo,
        )
    }
    pub fn heartbeat(&self, run_id: &str, lease_ms: i64) -> StoreResult<()> {
        self.inner.heartbeat(run_id, lease_ms)
    }
    pub fn heartbeat_for(&self, run_id: &str, boot_id: &str, lease_ms: i64) -> StoreResult<bool> {
        self.inner.heartbeat_for(run_id, boot_id, lease_ms)
    }
    pub fn active_run_count(&self) -> StoreResult<i64> {
        self.inner.active_run_count()
    }
    pub fn request_cancel(&self, run_id: &str, actor: &str) -> StoreResult<RunRow> {
        self.inner.request_cancel(run_id, actor)
    }
    pub fn request_cancel_with_key(
        &self,
        run_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
    ) -> StoreResult<RunRow> {
        self.inner
            .request_cancel_with_key(run_id, actor, idempotency_key)
    }
    pub fn request_cancel_with_key_seq(
        &self,
        run_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
    ) -> StoreResult<(RunRow, Option<i64>)> {
        self.inner
            .request_cancel_with_key_seq(run_id, actor, idempotency_key)
    }
    pub fn message_run(
        &self,
        run_id: &str,
        message: &str,
        actor: &str,
        idempotency_key: Option<&str>,
    ) -> StoreResult<i64> {
        self.inner
            .message_run(run_id, message, actor, idempotency_key)
    }
    pub fn queue_resume_run(
        &self,
        from_run_id: &str,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
    ) -> StoreResult<(RunRow, bool)> {
        self.inner
            .queue_resume_run(from_run_id, idempotency_key, fresh_worktree)
    }
    pub fn queue_resume_run_with_options(
        &self,
        from_run_id: &str,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
        force: bool,
    ) -> StoreResult<(RunRow, bool)> {
        self.inner.queue_resume_run_with_options(
            from_run_id,
            idempotency_key,
            fresh_worktree,
            force,
        )
    }
    pub fn queue_resume_run_with_options_seq(
        &self,
        from_run_id: &str,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
        force: bool,
    ) -> StoreResult<(RunRow, bool, Option<i64>)> {
        self.inner.queue_resume_run_with_options_seq(
            from_run_id,
            idempotency_key,
            fresh_worktree,
            force,
        )
    }
    pub fn queue_run_for_task(
        &self,
        task_id: &str,
        from_run_id: Option<&str>,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
        force: bool,
    ) -> StoreResult<(RunRow, bool)> {
        self.inner
            .queue_run_for_task(task_id, from_run_id, idempotency_key, fresh_worktree, force)
    }
    pub fn queue_run_for_task_seq(
        &self,
        task_id: &str,
        from_run_id: Option<&str>,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
        force: bool,
    ) -> StoreResult<(RunRow, bool, Option<i64>)> {
        self.inner.queue_run_for_task_seq(
            task_id,
            from_run_id,
            idempotency_key,
            fresh_worktree,
            force,
        )
    }
    pub fn active_run_for_session(&self, session_id: &str) -> StoreResult<Option<RunRow>> {
        self.inner.active_run_for_session(session_id)
    }
    pub fn latest_run_for_session(&self, session_id: &str) -> StoreResult<Option<RunRow>> {
        self.inner.latest_run_for_session(session_id)
    }
    pub fn command_replay(&self, key: &str, request_hash: &str) -> StoreResult<Option<Value>> {
        self.inner.command_replay(key, request_hash)
    }
    pub fn command_record(
        &self,
        key: &str,
        kind: &str,
        target_id: Option<&str>,
        request_hash: &str,
        response: Value,
    ) -> StoreResult<()> {
        self.inner
            .command_record(key, kind, target_id, request_hash, response)
    }
    pub fn create_tool_call(
        &self,
        run_id: &str,
        task_id: &str,
        provider_tool_call_id: Option<&str>,
        tool_name: &str,
        arguments: &Value,
        risk_class: &str,
    ) -> StoreResult<ToolCallRow> {
        self.inner.create_tool_call(
            run_id,
            task_id,
            provider_tool_call_id,
            tool_name,
            arguments,
            risk_class,
        )
    }
    pub fn get_tool_call(&self, id: &str) -> StoreResult<Option<ToolCallRow>> {
        self.inner.get_tool_call(id)
    }
    pub fn tool_calls_for_run(&self, run_id: &str) -> StoreResult<Vec<ToolCallRow>> {
        self.inner.tool_calls_for_run(run_id)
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
        self.inner.update_tool_call(
            id,
            status,
            approval_id,
            result,
            task_id,
            run_id,
            event_kind,
            event_payload,
        )
    }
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
        self.inner.create_approval(
            task_id,
            run_id,
            tool_call_id,
            kind,
            summary,
            detail,
            requested_scope,
            expires_at_ms,
        )
    }
    pub fn get_approval(&self, id: &str) -> StoreResult<Option<ApprovalRow>> {
        self.inner.get_approval(id)
    }
    pub fn list_approvals(
        &self,
        status: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<ApprovalRow>> {
        self.inner.list_approvals(status, limit)
    }
    pub fn pending_approval_for_run(&self, run_id: &str) -> StoreResult<Option<ApprovalRow>> {
        self.inner.pending_approval_for_run(run_id)
    }
    pub fn reusable_non_tool_approval(
        &self,
        run_id: &str,
        kind: &str,
        requested_scope_json: &str,
        detail_json: &str,
    ) -> StoreResult<Option<ApprovalRow>> {
        self.inner
            .reusable_non_tool_approval(run_id, kind, requested_scope_json, detail_json)
    }
    pub fn approvals_for_run(&self, run_id: &str) -> StoreResult<Vec<ApprovalRow>> {
        self.inner.approvals_for_run(run_id)
    }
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
        self.inner.decide_approval(
            approval_id,
            approve,
            decided_by,
            note,
            grant_scope,
            grant_for,
            grant_expires_at_ms,
        )
    }
    pub fn decide_approval_with_key(
        &self,
        approval_id: &str,
        approve: bool,
        decided_by: &str,
        note: Option<&str>,
        grant_scope: Option<GrantScope>,
        grant_for: &str,
        grant_expires_at_ms: Option<i64>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<ApprovalRow> {
        self.inner.decide_approval_with_key(
            approval_id,
            approve,
            decided_by,
            note,
            grant_scope,
            grant_for,
            grant_expires_at_ms,
            idempotency_key,
        )
    }
    pub fn decide_approval_with_key_seq(
        &self,
        approval_id: &str,
        approve: bool,
        decided_by: &str,
        note: Option<&str>,
        grant_scope: Option<GrantScope>,
        grant_for: &str,
        grant_expires_at_ms: Option<i64>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<(ApprovalRow, Option<i64>)> {
        self.inner.decide_approval_with_key_seq(
            approval_id,
            approve,
            decided_by,
            note,
            grant_scope,
            grant_for,
            grant_expires_at_ms,
            idempotency_key,
        )
    }
    pub fn create_grant(
        &self,
        task_id: &str,
        run_id: Option<&str>,
        scope: &GrantScope,
        source: &str,
        expires_at_ms: Option<i64>,
    ) -> StoreResult<GrantRow> {
        self.inner
            .create_grant(task_id, run_id, scope, source, expires_at_ms)
    }
    pub fn ensure_checkout_grant(
        &self,
        scope: &GrantScope,
        source: &str,
        expires_at_ms: Option<i64>,
    ) -> StoreResult<(GrantRow, bool)> {
        self.inner
            .ensure_checkout_grant(scope, source, expires_at_ms)
    }
    pub fn active_checkout_grant(
        &self,
        capability: &str,
        checkout: &Path,
    ) -> StoreResult<Option<GrantRow>> {
        self.inner.active_checkout_grant(capability, checkout)
    }
    pub fn get_grant(&self, grant_id: &str) -> StoreResult<Option<GrantRow>> {
        self.inner.get_grant(grant_id)
    }
    pub fn grants_for(&self, task_id: &str, run_id: &str) -> StoreResult<Vec<GrantRow>> {
        self.inner.grants_for(task_id, run_id)
    }
    pub fn list_grants(&self, limit: i64) -> StoreResult<Vec<GrantRow>> {
        self.inner.list_grants(limit)
    }
    pub fn revoke_grant(&self, grant_id: &str) -> StoreResult<bool> {
        self.inner.revoke_grant(grant_id)
    }
    pub fn revoke_grant_seq(&self, grant_id: &str) -> StoreResult<(bool, Option<i64>)> {
        self.inner.revoke_grant_seq(grant_id)
    }
    pub fn expire_grants(&self) -> StoreResult<Vec<String>> {
        self.inner.expire_grants()
    }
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
        self.inner
            .create_artifact(task_id, run_id, kind, media_type, bytes, summary, metadata)
    }
    pub fn get_artifact(&self, id: &str) -> StoreResult<Option<ArtifactRow>> {
        self.inner.get_artifact(id)
    }
    pub fn artifacts_for_run(&self, run_id: &str) -> StoreResult<Vec<ArtifactRow>> {
        self.inner.artifacts_for_run(run_id)
    }
    pub fn read_artifact_bytes(&self, id: &str) -> StoreResult<Option<(ArtifactRow, Vec<u8>)>> {
        self.inner.read_artifact_bytes(id)
    }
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
        self.inner.create_process(
            run_id,
            task_id,
            tool_call_id,
            purpose,
            argv,
            shell_kind,
            command_text,
            cwd,
            boot_id,
            required_for_completion,
            keep_alive_after_run,
        )
    }
    pub fn get_process(&self, id: &str) -> StoreResult<Option<ProcessRow>> {
        self.inner.get_process(id)
    }
    pub fn processes_for_run(&self, run_id: &str) -> StoreResult<Vec<ProcessRow>> {
        self.inner.processes_for_run(run_id)
    }
    pub fn processes_for_task(&self, task_id: &str) -> StoreResult<Vec<ProcessRow>> {
        self.inner.processes_for_task(task_id)
    }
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
        self.inner.update_process(
            id,
            task_id,
            run_id,
            status,
            pid,
            fingerprint,
            exit_code,
            stdout_artifact_id,
            stderr_artifact_id,
            event_kind,
            event_payload,
        )
    }
    pub fn waive_required_process(
        &self,
        task_id: &str,
        process_id: &str,
        actor: &str,
        reason: Option<&str>,
    ) -> StoreResult<RequiredProcessWaive> {
        self.inner
            .waive_required_process(task_id, process_id, actor, reason)
    }
    pub fn required_process_waives(&self, task_id: &str) -> StoreResult<Vec<RequiredProcessWaive>> {
        self.inner.required_process_waives(task_id)
    }
    pub fn required_process_blockers(&self, task_id: &str) -> StoreResult<Vec<ProcessRow>> {
        self.inner.required_process_blockers(task_id)
    }
    pub fn approved_waiting_approval_run_ids(&self) -> StoreResult<Vec<String>> {
        self.inner.approved_waiting_approval_run_ids()
    }
    pub fn create_verification(
        &self,
        task_id: &str,
        run_id: &str,
        name: &str,
        required: bool,
    ) -> StoreResult<VerificationRow> {
        self.inner
            .create_verification(task_id, run_id, name, required)
    }
    pub fn get_verification(&self, id: &str) -> StoreResult<Option<VerificationRow>> {
        self.inner.get_verification(id)
    }
    pub fn verifications_for_run(&self, run_id: &str) -> StoreResult<Vec<VerificationRow>> {
        self.inner.verifications_for_run(run_id)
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
        self.inner.finish_verification(
            id,
            task_id,
            run_id,
            status,
            process_id,
            artifact_id,
            summary,
        )
    }
    pub fn recover(&self, boot_id: &str) -> StoreResult<Value> {
        self.inner.recover(boot_id)
    }
    pub fn health_counts(&self) -> StoreResult<Value> {
        self.inner.health_counts()
    }
    pub fn worker_heartbeats(&self) -> StoreResult<Vec<Value>> {
        self.inner.worker_heartbeats()
    }
    pub fn expired_lease_runs(&self, boot_id: &str) -> StoreResult<Vec<RunRow>> {
        self.inner.expired_lease_runs(boot_id)
    }
    pub fn waiting_approval_runs(&self) -> StoreResult<Vec<RunRow>> {
        self.inner.waiting_approval_runs()
    }
    pub fn waiting_children_runs(&self) -> StoreResult<Vec<RunRow>> {
        self.inner.waiting_children_runs()
    }
    pub fn terminal_children_without_handoff(
        &self,
        limit: i64,
    ) -> StoreResult<Vec<(TaskRow, RunRow)>> {
        self.inner.terminal_children_without_handoff(limit)
    }
    pub fn latest_provider_entry_for_run(&self, run_id: &str) -> StoreResult<Option<String>> {
        self.inner.latest_provider_entry_for_run(run_id)
    }
    pub fn integration_accepted_unverified(&self, child_task_id: &str) -> StoreResult<bool> {
        self.inner.integration_accepted_unverified(child_task_id)
    }
    pub fn spawn_child(
        &self,
        parent_run_id: &str,
        req: &SpawnChildRequest,
        idempotency_key: &str,
    ) -> StoreResult<SpawnedChild> {
        self.inner.spawn_child(parent_run_id, req, idempotency_key)
    }
    pub fn record_budget_consumption(
        &self,
        task_id: &str,
        consumption: &BudgetConsumption,
    ) -> StoreResult<Option<BudgetStatus>> {
        self.inner.record_budget_consumption(task_id, consumption)
    }
    pub fn release_budget(
        &self,
        task_id: &str,
        reason: &str,
        actor_kind: &str,
    ) -> StoreResult<BudgetRelease> {
        self.inner.release_budget(task_id, reason, actor_kind)
    }
    pub fn allocate_budget(
        &self,
        parent_task_id: &str,
        child_task_id: &str,
        additional: &Budget,
        use_reserve: bool,
    ) -> StoreResult<(BudgetReservationRow, Option<i64>, bool)> {
        self.inner
            .allocate_budget(parent_task_id, child_task_id, additional, use_reserve)
    }
    pub fn topup_child_budget(
        &self,
        parent_task_id: &str,
        child_task_id: &str,
        additional: &Budget,
        use_reserve: bool,
        idempotency_key: Option<&str>,
    ) -> StoreResult<(BudgetReservationRow, Option<i64>, bool)> {
        self.inner.topup_child_budget(
            parent_task_id,
            child_task_id,
            additional,
            use_reserve,
            idempotency_key,
        )
    }
    pub fn budget_reservation_for(
        &self,
        task_id: &str,
    ) -> StoreResult<Option<BudgetReservationRow>> {
        self.inner.budget_reservation_for(task_id)
    }
    pub fn budget_reservations_for_tree(
        &self,
        root_task_id: &str,
    ) -> StoreResult<Vec<BudgetReservationRow>> {
        self.inner.budget_reservations_for_tree(root_task_id)
    }
    pub fn budget_status(&self, task_id: &str) -> StoreResult<Option<BudgetStatus>> {
        self.inner.budget_status(task_id)
    }
    pub fn parent_remainder(&self, parent_task_id: &str) -> StoreResult<Option<Budget>> {
        self.inner.parent_remainder(parent_task_id)
    }
    pub fn children_of(&self, task_id: &str) -> StoreResult<Vec<TaskRow>> {
        self.inner.children_of(task_id)
    }
    pub fn children_of_run(&self, parent_run_id: &str) -> StoreResult<Vec<TaskRow>> {
        self.inner.children_of_run(parent_run_id)
    }
    pub fn tree_tasks(&self, task_id: &str) -> StoreResult<Vec<TaskRow>> {
        self.inner.tree_tasks(task_id)
    }
    pub fn tree(&self, task_id: &str) -> StoreResult<Option<TaskTreeNode>> {
        self.inner.tree(task_id)
    }
    pub fn roots(&self, limit: i64) -> StoreResult<Vec<RootSummary>> {
        self.inner.roots(limit)
    }
    pub fn ancestry_path(&self, task_id: &str) -> StoreResult<Vec<TaskRow>> {
        self.inner.ancestry_path(task_id)
    }
    pub fn is_descendant(&self, ancestor_task_id: &str, task_id: &str) -> StoreResult<bool> {
        self.inner.is_descendant(ancestor_task_id, task_id)
    }
    pub fn review_queue(&self, parent_task_id: &str) -> StoreResult<Vec<TaskRow>> {
        self.inner.review_queue(parent_task_id)
    }
    pub fn message_child(
        &self,
        parent_task_id: &str,
        child_task_id: &str,
        message: &str,
        idempotency_key: Option<&str>,
    ) -> StoreResult<i64> {
        self.inner
            .message_child(parent_task_id, child_task_id, message, idempotency_key)
    }
    pub fn cancel_task_tree(
        &self,
        target_task_id: &str,
        actor_kind: &str,
        reason: &str,
        idempotency_key: Option<&str>,
    ) -> StoreResult<CancelCascadeResult> {
        self.inner
            .cancel_task_tree(target_task_id, actor_kind, reason, idempotency_key)
    }
    pub fn cancel_child(
        &self,
        parent_task_id: &str,
        child_task_id: &str,
        reason: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<CancelCascadeResult> {
        self.inner
            .cancel_child(parent_task_id, child_task_id, reason, idempotency_key)
    }
    pub fn mark_integration(
        &self,
        child_task_id: &str,
        status: IntegrationStatus,
        actor_kind: &str,
        note: Option<&str>,
        accept_unverified: bool,
    ) -> StoreResult<IntegrationMark> {
        self.inner
            .mark_integration(child_task_id, status, actor_kind, note, accept_unverified)
    }
    pub fn mark_integration_for_parent(
        &self,
        parent_task_id: &str,
        child_task_id: &str,
        status: IntegrationStatus,
        note: Option<&str>,
        accept_unverified: bool,
    ) -> StoreResult<IntegrationMark> {
        self.inner.mark_integration_for_parent(
            parent_task_id,
            child_task_id,
            status,
            note,
            accept_unverified,
        )
    }
    pub fn inherit_grants(
        &self,
        parent_task_id: &str,
        parent_run_id: &str,
        child_task_id: &str,
        requests: &[InheritedGrantRequest],
    ) -> StoreResult<Vec<GrantRow>> {
        self.inner
            .inherit_grants(parent_task_id, parent_run_id, child_task_id, requests)
    }
    pub fn record_child_wait_started(
        &self,
        parent_task_id: &str,
        parent_run_id: &str,
        child_task_ids: &[String],
        timeout_secs: Option<u64>,
    ) -> StoreResult<i64> {
        self.inner.record_child_wait_started(
            parent_task_id,
            parent_run_id,
            child_task_ids,
            timeout_secs,
        )
    }
    pub fn record_child_wait_finished(
        &self,
        parent_task_id: &str,
        parent_run_id: &str,
        child_task_ids: &[String],
        outcome: &str,
    ) -> StoreResult<i64> {
        self.inner.record_child_wait_finished(
            parent_task_id,
            parent_run_id,
            child_task_ids,
            outcome,
        )
    }
    pub fn record_child_handoff(
        &self,
        child_task_id: &str,
        child_run_id: Option<&str>,
        handoff_artifact_id: &str,
        status: &str,
    ) -> StoreResult<i64> {
        self.inner
            .record_child_handoff(child_task_id, child_run_id, handoff_artifact_id, status)
    }
    // Slice 3 view registry surface (views.rs impls on the
    // crate-private core; forwarded here so the owner handle
    // is the only external mutator, same as every other store
    // method). Read-only forwards are below on ReadOnlyStore.
    pub fn register_view(
        &self,
        bundle: &ViewBundle,
        actor: &str,
        pin: bool,
        confirm_capability_widening: bool,
        max_bytes: usize,
    ) -> StoreResult<ViewRecord> {
        self.inner
            .register_view(bundle, actor, pin, confirm_capability_widening, max_bytes)
    }
    pub fn ensure_builtin_view(
        &self,
        bundle: &ViewBundle,
        max_bytes: usize,
    ) -> StoreResult<ViewRecord> {
        self.inner.ensure_builtin_view(bundle, max_bytes)
    }
    pub fn get_view(&self, view_id: &str) -> StoreResult<Option<ViewRecord>> {
        self.inner.get_view(view_id)
    }
    pub fn list_views(&self, include_retired: bool) -> StoreResult<Vec<ViewRecord>> {
        self.inner.list_views(include_retired)
    }
    pub fn get_view_version(
        &self,
        view_id: &str,
        version: i64,
    ) -> StoreResult<Option<ViewVersionRecord>> {
        self.inner.get_view_version(view_id, version)
    }
    pub fn list_view_versions(&self, view_id: &str) -> StoreResult<Vec<ViewVersionRecord>> {
        self.inner.list_view_versions(view_id)
    }
    pub fn get_view_bundle(
        &self,
        view_id: &str,
        version: Option<i64>,
    ) -> StoreResult<Option<ViewBundle>> {
        self.inner.get_view_bundle(view_id, version)
    }
    pub fn pin_view(
        &self,
        view_id: &str,
        version: i64,
        actor: &str,
        confirm_capability_widening: bool,
    ) -> StoreResult<ViewRecord> {
        self.inner
            .pin_view(view_id, version, actor, confirm_capability_widening)
    }
    pub fn retire_view(&self, view_id: &str, actor: &str) -> StoreResult<ViewRecord> {
        self.inner.retire_view(view_id, actor)
    }
    pub fn rollback_view(
        &self,
        view_id: &str,
        to_version: i64,
        actor: &str,
        confirm_capability_widening: bool,
    ) -> StoreResult<ViewRecord> {
        self.inner
            .rollback_view(view_id, to_version, actor, confirm_capability_widening)
    }
    pub fn propose_view_patch(
        &self,
        view_id: &str,
        base_version: i64,
        description: &str,
        author: &str,
        task_id: Option<&str>,
        bundle: &ViewBundle,
        max_bytes: usize,
    ) -> StoreResult<ViewPatchRecord> {
        self.inner.propose_view_patch(
            view_id,
            base_version,
            description,
            author,
            task_id,
            bundle,
            max_bytes,
        )
    }
    pub fn get_view_patch(&self, patch_id: &str) -> StoreResult<Option<ViewPatchRecord>> {
        self.inner.get_view_patch(patch_id)
    }
    pub fn list_view_patches(&self, view_id: &str) -> StoreResult<Vec<ViewPatchRecord>> {
        self.inner.list_view_patches(view_id)
    }
    pub fn apply_view_patch(
        &self,
        patch_id: &str,
        actor: &str,
        auto_skin: bool,
        confirm_capability_widening: bool,
        rebase: bool,
        max_bytes: usize,
    ) -> StoreResult<ViewPatchRecord> {
        self.inner.apply_view_patch(
            patch_id,
            actor,
            auto_skin,
            confirm_capability_widening,
            rebase,
            max_bytes,
        )
    }
    pub fn mint_view_session(
        &self,
        view_id: &str,
        version: Option<i64>,
        capabilities: &[String],
        ttl_secs: i64,
        operator: &str,
    ) -> StoreResult<(String, ViewSessionRecord)> {
        self.inner
            .mint_view_session(view_id, version, capabilities, ttl_secs, operator)
    }
    pub fn validate_view_session(&self, token: &str) -> StoreResult<Option<ViewSessionRecord>> {
        self.inner.validate_view_session(token)
    }
    pub fn revoke_view_session(&self, session_id: &str) -> StoreResult<bool> {
        self.inner.revoke_view_session(session_id)
    }
    pub fn views_snapshot(
        &self,
        all: bool,
        tree_id: Option<&str>,
        status: Option<&str>,
    ) -> StoreResult<Value> {
        self.inner.views_snapshot(all, tree_id, status)
    }

    // Slice 4 accretion registry (owner mutators + reads).
    pub fn register_artifact(
        &self,
        actor: &Actor,
        manifest: &Manifest,
        payload: Option<&[u8]>,
    ) -> StoreResult<RegistryArtifactRow> {
        self.inner.register_artifact(actor, manifest, payload)
    }
    pub fn get_registry_artifact(
        &self,
        artifact_id: &str,
    ) -> StoreResult<Option<RegistryArtifactRow>> {
        self.inner.get_registry_artifact(artifact_id)
    }
    pub fn get_registry_artifact_by(
        &self,
        kind: &str,
        name: &str,
        version: &str,
    ) -> StoreResult<Option<RegistryArtifactRow>> {
        self.inner.get_registry_artifact_by(kind, name, version)
    }
    pub fn latest_registry_artifact(
        &self,
        kind: &str,
        name: &str,
    ) -> StoreResult<Option<RegistryArtifactRow>> {
        self.inner.latest_registry_artifact(kind, name)
    }
    pub fn list_registry_artifacts(
        &self,
        kind: Option<&str>,
        channel: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<RegistryArtifactRow>> {
        self.inner.list_registry_artifacts(kind, channel, limit)
    }
    pub fn registry_history(&self, artifact_id: &str) -> StoreResult<Vec<RegistryPromotionRow>> {
        self.inner.registry_history(artifact_id)
    }
    pub fn promote_artifact(
        &self,
        actor: &Actor,
        artifact_id: &str,
        to: Channel,
        evidence_artifact_id: Option<&str>,
        rollback_target: Option<Value>,
    ) -> StoreResult<RegistryArtifactRow> {
        self.inner.promote_artifact(
            actor,
            artifact_id,
            to,
            evidence_artifact_id,
            rollback_target,
        )
    }
    pub fn revoke_artifact(
        &self,
        actor: &Actor,
        artifact_id: &str,
        reason: Option<&str>,
    ) -> StoreResult<RegistryArtifactRow> {
        self.inner.revoke_artifact(actor, artifact_id, reason)
    }
    pub fn rollback_artifact(
        &self,
        actor: &Actor,
        artifact_id: &str,
        evidence_artifact_id: Option<&str>,
    ) -> StoreResult<RegistryArtifactRow> {
        self.inner
            .rollback_artifact(actor, artifact_id, evidence_artifact_id)
    }
    pub fn pin_task_artifacts(
        &self,
        actor: &Actor,
        task_id: &str,
        pins: &[(String, String, String)],
    ) -> StoreResult<Vec<TaskArtifactPinRow>> {
        self.inner.pin_task_artifacts(actor, task_id, pins)
    }
    pub fn task_artifact_pins(&self, task_id: &str) -> StoreResult<Vec<TaskArtifactPinRow>> {
        self.inner.task_artifact_pins(task_id)
    }
    pub fn check_task_pins(&self, task_id: &str) -> StoreResult<Vec<PinViolation>> {
        self.inner.check_task_pins(task_id)
    }
    pub fn set_task_source_kind(&self, task_id: &str, source_kind: &str) -> StoreResult<()> {
        self.inner.set_task_source_kind(task_id, source_kind)
    }
    pub fn upsert_provider_candidate(
        &self,
        actor: &Actor,
        entry_name: &str,
        definition: &Value,
    ) -> StoreResult<ProviderCandidateRow> {
        self.inner
            .upsert_provider_candidate(actor, entry_name, definition)
    }
    pub fn get_provider_candidate(
        &self,
        entry_name: &str,
    ) -> StoreResult<Option<ProviderCandidateRow>> {
        self.inner.get_provider_candidate(entry_name)
    }
    pub fn list_provider_candidates(
        &self,
        state: Option<&str>,
    ) -> StoreResult<Vec<ProviderCandidateRow>> {
        self.inner.list_provider_candidates(state)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn update_provider_candidate(
        &self,
        actor: &Actor,
        entry_name: &str,
        to_state: Option<ProviderCandidateState>,
        probe_artifact_id: Option<&str>,
        tier: Option<&str>,
        tier_evidence_artifact_id: Option<&str>,
        rejection_reason: Option<&str>,
    ) -> StoreResult<ProviderCandidateRow> {
        self.inner.update_provider_candidate(
            actor,
            entry_name,
            to_state,
            probe_artifact_id,
            tier,
            tier_evidence_artifact_id,
            rejection_reason,
        )
    }
    pub fn add_quirk_fixture(
        &self,
        actor: &Actor,
        provider: &str,
        name: &str,
        fixture_artifact_id: Option<&str>,
        fix_commit: Option<&str>,
        detail: &Value,
    ) -> StoreResult<QuirkFixtureRow> {
        self.inner.add_quirk_fixture(
            actor,
            provider,
            name,
            fixture_artifact_id,
            fix_commit,
            detail,
        )
    }
    pub fn list_quirk_fixtures(&self, provider: Option<&str>) -> StoreResult<Vec<QuirkFixtureRow>> {
        self.inner.list_quirk_fixtures(provider)
    }
    pub fn get_quirk_fixture(&self, id: &str) -> StoreResult<Option<QuirkFixtureRow>> {
        self.inner.get_quirk_fixture(id)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn create_promotion_request(
        &self,
        actor: &Actor,
        task_id: Option<&str>,
        kind: &str,
        artifact_id: Option<&str>,
        provider_entry_name: Option<&str>,
        target_channel: Option<&str>,
        gates: &Value,
        rollback_target: &Value,
    ) -> StoreResult<PromotionRequestRow> {
        self.inner.create_promotion_request(
            actor,
            task_id,
            kind,
            artifact_id,
            provider_entry_name,
            target_channel,
            gates,
            rollback_target,
        )
    }
    pub fn get_promotion_request(&self, id: &str) -> StoreResult<Option<PromotionRequestRow>> {
        self.inner.get_promotion_request(id)
    }
    pub fn list_promotion_requests(
        &self,
        state: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<PromotionRequestRow>> {
        self.inner.list_promotion_requests(state, limit)
    }
    pub fn decide_promotion_request(
        &self,
        actor: &Actor,
        id: &str,
        approve: bool,
    ) -> StoreResult<PromotionRequestRow> {
        self.inner.decide_promotion_request(actor, id, approve)
    }
    pub fn decide_and_apply_promotion_request(
        &self,
        actor: &Actor,
        id: &str,
        approve: bool,
    ) -> StoreResult<PromotionRequestRow> {
        self.inner
            .decide_and_apply_promotion_request(actor, id, approve)
    }
}

/// Query-only store handle (slice 2 §13): the only store type
/// child-adjacent code may hold. It forwards reads explicitly
/// and names no mutator, so a child tool handler holding one
/// cannot compile a write — the split is by type, not by
/// convention or access-level flag (the flag remains as
/// defense in depth inside the core).
#[derive(Clone)]
pub struct ReadOnlyStore {
    inner: KernelStore,
}

impl ReadOnlyStore {
    /// Read-only open for `--direct` inspection: no instance
    /// lock, no directory/DB creation, no migrations.
    pub fn open_read_only(home: &Path, redactor: Redactor) -> Result<Self> {
        Ok(Self {
            inner: KernelStore::open_read_only(home, redactor)?,
        })
    }

    pub fn home(&self) -> &Path {
        self.inner.home()
    }
    pub fn redactor(&self) -> &Redactor {
        self.inner.redactor()
    }
    pub fn schema_version(&self) -> i64 {
        self.inner.schema_version()
    }
    pub fn is_read_only(&self) -> bool {
        true
    }
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
    pub fn instance_lock_holder_pid(&self) -> Option<u32> {
        self.inner.instance_lock_holder_pid()
    }
    pub fn kernel_config(&self) -> KernelConfig {
        self.inner.kernel_config()
    }
    pub fn get_task(&self, id: &str) -> StoreResult<Option<TaskRow>> {
        self.inner.get_task(id)
    }
    pub fn get_run(&self, id: &str) -> StoreResult<Option<RunRow>> {
        self.inner.get_run(id)
    }
    pub fn list_tasks(&self, status: Option<&str>, limit: i64) -> StoreResult<Vec<TaskRow>> {
        self.inner.list_tasks(status, limit)
    }
    pub fn list_runs(
        &self,
        status: Option<&str>,
        task_id: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<RunRow>> {
        self.inner.list_runs(status, task_id, limit)
    }
    pub fn runs_for_task(&self, task_id: &str) -> StoreResult<Vec<RunRow>> {
        self.inner.runs_for_task(task_id)
    }
    pub fn events_after(
        &self,
        after_seq: i64,
        run_id: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<EventRow>> {
        self.inner.events_after(after_seq, run_id, limit)
    }
    /// Events in one tree (slice 2 §12.3 sse root filter):
    /// every event whose task belongs to `root_task_id`.
    pub fn events_after_root(
        &self,
        after_seq: i64,
        root_task_id: &str,
        limit: i64,
    ) -> StoreResult<Vec<EventRow>> {
        self.inner.events_after_root(after_seq, root_task_id, limit)
    }
    pub fn latest_event_seq(&self) -> StoreResult<i64> {
        self.inner.latest_event_seq()
    }
    pub fn load_checkpoint(&self, run_id: &str) -> StoreResult<Option<String>> {
        self.inner.load_checkpoint(run_id)
    }
    pub fn active_run_count(&self) -> StoreResult<i64> {
        self.inner.active_run_count()
    }
    pub fn writing_slot_available(
        &self,
        run_id: &str,
        max_writing_per_repo: usize,
    ) -> StoreResult<bool> {
        self.inner
            .writing_slot_available(run_id, max_writing_per_repo)
    }
    pub fn writing_active_count(&self, run_id: &str) -> StoreResult<i64> {
        self.inner.writing_active_count(run_id)
    }
    pub fn active_run_for_session(&self, session_id: &str) -> StoreResult<Option<RunRow>> {
        self.inner.active_run_for_session(session_id)
    }
    pub fn latest_run_for_session(&self, session_id: &str) -> StoreResult<Option<RunRow>> {
        self.inner.latest_run_for_session(session_id)
    }
    pub fn get_tool_call(&self, id: &str) -> StoreResult<Option<ToolCallRow>> {
        self.inner.get_tool_call(id)
    }
    pub fn tool_calls_for_run(&self, run_id: &str) -> StoreResult<Vec<ToolCallRow>> {
        self.inner.tool_calls_for_run(run_id)
    }
    pub fn get_approval(&self, id: &str) -> StoreResult<Option<ApprovalRow>> {
        self.inner.get_approval(id)
    }
    pub fn list_approvals(
        &self,
        status: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<ApprovalRow>> {
        self.inner.list_approvals(status, limit)
    }
    pub fn pending_approval_for_run(&self, run_id: &str) -> StoreResult<Option<ApprovalRow>> {
        self.inner.pending_approval_for_run(run_id)
    }
    pub fn approvals_for_run(&self, run_id: &str) -> StoreResult<Vec<ApprovalRow>> {
        self.inner.approvals_for_run(run_id)
    }
    pub fn active_checkout_grant(
        &self,
        capability: &str,
        checkout: &Path,
    ) -> StoreResult<Option<GrantRow>> {
        self.inner.active_checkout_grant(capability, checkout)
    }
    pub fn get_grant(&self, grant_id: &str) -> StoreResult<Option<GrantRow>> {
        self.inner.get_grant(grant_id)
    }
    pub fn grants_for(&self, task_id: &str, run_id: &str) -> StoreResult<Vec<GrantRow>> {
        self.inner.grants_for(task_id, run_id)
    }
    pub fn list_grants(&self, limit: i64) -> StoreResult<Vec<GrantRow>> {
        self.inner.list_grants(limit)
    }
    pub fn get_artifact(&self, id: &str) -> StoreResult<Option<ArtifactRow>> {
        self.inner.get_artifact(id)
    }
    pub fn artifacts_for_run(&self, run_id: &str) -> StoreResult<Vec<ArtifactRow>> {
        self.inner.artifacts_for_run(run_id)
    }
    pub fn read_artifact_bytes(&self, id: &str) -> StoreResult<Option<(ArtifactRow, Vec<u8>)>> {
        self.inner.read_artifact_bytes(id)
    }
    pub fn get_process(&self, id: &str) -> StoreResult<Option<ProcessRow>> {
        self.inner.get_process(id)
    }
    pub fn processes_for_run(&self, run_id: &str) -> StoreResult<Vec<ProcessRow>> {
        self.inner.processes_for_run(run_id)
    }
    pub fn processes_for_task(&self, task_id: &str) -> StoreResult<Vec<ProcessRow>> {
        self.inner.processes_for_task(task_id)
    }
    pub fn required_process_waives(&self, task_id: &str) -> StoreResult<Vec<RequiredProcessWaive>> {
        self.inner.required_process_waives(task_id)
    }
    pub fn required_process_blockers(&self, task_id: &str) -> StoreResult<Vec<ProcessRow>> {
        self.inner.required_process_blockers(task_id)
    }
    pub fn approved_waiting_approval_run_ids(&self) -> StoreResult<Vec<String>> {
        self.inner.approved_waiting_approval_run_ids()
    }
    pub fn get_verification(&self, id: &str) -> StoreResult<Option<VerificationRow>> {
        self.inner.get_verification(id)
    }
    pub fn verifications_for_run(&self, run_id: &str) -> StoreResult<Vec<VerificationRow>> {
        self.inner.verifications_for_run(run_id)
    }
    pub fn health_counts(&self) -> StoreResult<Value> {
        self.inner.health_counts()
    }
    pub fn worker_heartbeats(&self) -> StoreResult<Vec<Value>> {
        self.inner.worker_heartbeats()
    }
    pub fn expired_lease_runs(&self, boot_id: &str) -> StoreResult<Vec<RunRow>> {
        self.inner.expired_lease_runs(boot_id)
    }
    pub fn waiting_approval_runs(&self) -> StoreResult<Vec<RunRow>> {
        self.inner.waiting_approval_runs()
    }
    pub fn waiting_children_runs(&self) -> StoreResult<Vec<RunRow>> {
        self.inner.waiting_children_runs()
    }
    pub fn latest_provider_entry_for_run(&self, run_id: &str) -> StoreResult<Option<String>> {
        self.inner.latest_provider_entry_for_run(run_id)
    }
    pub fn integration_accepted_unverified(&self, child_task_id: &str) -> StoreResult<bool> {
        self.inner.integration_accepted_unverified(child_task_id)
    }
    // Slice 2 tree/budget queries (defined in child_store.rs).
    pub fn children_of(&self, task_id: &str) -> StoreResult<Vec<TaskRow>> {
        self.inner.children_of(task_id)
    }
    pub fn children_of_run(&self, parent_run_id: &str) -> StoreResult<Vec<TaskRow>> {
        self.inner.children_of_run(parent_run_id)
    }
    pub fn tree_tasks(&self, task_id: &str) -> StoreResult<Vec<TaskRow>> {
        self.inner.tree_tasks(task_id)
    }
    pub fn tree(&self, task_id: &str) -> StoreResult<Option<TaskTreeNode>> {
        self.inner.tree(task_id)
    }
    pub fn roots(&self, limit: i64) -> StoreResult<Vec<RootSummary>> {
        self.inner.roots(limit)
    }
    pub fn ancestry_path(&self, task_id: &str) -> StoreResult<Vec<TaskRow>> {
        self.inner.ancestry_path(task_id)
    }
    pub fn is_descendant(&self, ancestor_task_id: &str, task_id: &str) -> StoreResult<bool> {
        self.inner.is_descendant(ancestor_task_id, task_id)
    }
    pub fn review_queue(&self, parent_task_id: &str) -> StoreResult<Vec<TaskRow>> {
        self.inner.review_queue(parent_task_id)
    }
    pub fn budget_reservation_for(
        &self,
        task_id: &str,
    ) -> StoreResult<Option<BudgetReservationRow>> {
        self.inner.budget_reservation_for(task_id)
    }
    pub fn budget_reservations_for_tree(
        &self,
        root_task_id: &str,
    ) -> StoreResult<Vec<BudgetReservationRow>> {
        self.inner.budget_reservations_for_tree(root_task_id)
    }
    pub fn budget_status(&self, task_id: &str) -> StoreResult<Option<BudgetStatus>> {
        self.inner.budget_status(task_id)
    }
    pub fn parent_remainder(&self, parent_task_id: &str) -> StoreResult<Option<Budget>> {
        self.inner.parent_remainder(parent_task_id)
    }

    // Slice 3 view registry reads (queries only; register /
    // pin / patch / session mint+revoke stay owner-only).
    // On a pre-v3 DB opened read-only these error on the
    // missing view tables rather than returning empty.
    pub fn get_view(&self, view_id: &str) -> StoreResult<Option<ViewRecord>> {
        self.inner.get_view(view_id)
    }
    pub fn list_views(&self, include_retired: bool) -> StoreResult<Vec<ViewRecord>> {
        self.inner.list_views(include_retired)
    }
    pub fn get_view_version(
        &self,
        view_id: &str,
        version: i64,
    ) -> StoreResult<Option<ViewVersionRecord>> {
        self.inner.get_view_version(view_id, version)
    }
    pub fn list_view_versions(&self, view_id: &str) -> StoreResult<Vec<ViewVersionRecord>> {
        self.inner.list_view_versions(view_id)
    }
    pub fn get_view_bundle(
        &self,
        view_id: &str,
        version: Option<i64>,
    ) -> StoreResult<Option<ViewBundle>> {
        self.inner.get_view_bundle(view_id, version)
    }
    pub fn get_view_patch(&self, patch_id: &str) -> StoreResult<Option<ViewPatchRecord>> {
        self.inner.get_view_patch(patch_id)
    }
    pub fn list_view_patches(&self, view_id: &str) -> StoreResult<Vec<ViewPatchRecord>> {
        self.inner.list_view_patches(view_id)
    }
    pub fn validate_view_session(&self, token: &str) -> StoreResult<Option<ViewSessionRecord>> {
        self.inner.validate_view_session(token)
    }
    pub fn views_snapshot(
        &self,
        all: bool,
        tree_id: Option<&str>,
        status: Option<&str>,
    ) -> StoreResult<Value> {
        self.inner.views_snapshot(all, tree_id, status)
    }

    // Slice 4 accretion registry reads (queries only;
    // register/promote/revoke/pin/candidate/quirk/promotion
    // mutations stay owner-only). On a pre-v4 DB opened
    // read-only these error on the missing tables.
    pub fn get_registry_artifact(
        &self,
        artifact_id: &str,
    ) -> StoreResult<Option<RegistryArtifactRow>> {
        self.inner.get_registry_artifact(artifact_id)
    }
    pub fn get_registry_artifact_by(
        &self,
        kind: &str,
        name: &str,
        version: &str,
    ) -> StoreResult<Option<RegistryArtifactRow>> {
        self.inner.get_registry_artifact_by(kind, name, version)
    }
    pub fn latest_registry_artifact(
        &self,
        kind: &str,
        name: &str,
    ) -> StoreResult<Option<RegistryArtifactRow>> {
        self.inner.latest_registry_artifact(kind, name)
    }
    pub fn list_registry_artifacts(
        &self,
        kind: Option<&str>,
        channel: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<RegistryArtifactRow>> {
        self.inner.list_registry_artifacts(kind, channel, limit)
    }
    pub fn registry_history(&self, artifact_id: &str) -> StoreResult<Vec<RegistryPromotionRow>> {
        self.inner.registry_history(artifact_id)
    }
    pub fn task_artifact_pins(&self, task_id: &str) -> StoreResult<Vec<TaskArtifactPinRow>> {
        self.inner.task_artifact_pins(task_id)
    }
    pub fn check_task_pins(&self, task_id: &str) -> StoreResult<Vec<PinViolation>> {
        self.inner.check_task_pins(task_id)
    }
    pub fn get_provider_candidate(
        &self,
        entry_name: &str,
    ) -> StoreResult<Option<ProviderCandidateRow>> {
        self.inner.get_provider_candidate(entry_name)
    }
    pub fn list_provider_candidates(
        &self,
        state: Option<&str>,
    ) -> StoreResult<Vec<ProviderCandidateRow>> {
        self.inner.list_provider_candidates(state)
    }
    pub fn list_quirk_fixtures(&self, provider: Option<&str>) -> StoreResult<Vec<QuirkFixtureRow>> {
        self.inner.list_quirk_fixtures(provider)
    }
    pub fn get_quirk_fixture(&self, id: &str) -> StoreResult<Option<QuirkFixtureRow>> {
        self.inner.get_quirk_fixture(id)
    }
    pub fn get_promotion_request(&self, id: &str) -> StoreResult<Option<PromotionRequestRow>> {
        self.inner.get_promotion_request(id)
    }
    pub fn list_promotion_requests(
        &self,
        state: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<PromotionRequestRow>> {
        self.inner.list_promotion_requests(state, limit)
    }
}

impl KernelStore {
    /// Read-write open: creates the state home, takes the
    /// exclusive instance lock (B3) *before* opening/migrating
    /// the DB, so boot recovery in the caller only ever runs
    /// under the lock. Fails if another kernel holds the home.
    pub fn open(home: &Path, redactor: Redactor) -> Result<Self> {
        Self::open_with_config(home, redactor, KernelConfig::default())
    }

    pub fn open_with_config(home: &Path, redactor: Redactor, config: KernelConfig) -> Result<Self> {
        std::fs::create_dir_all(home)
            .with_context(|| format!("create kernel state home {:?}", home))?;
        for sub in ["artifacts/sha256", "worktrees", "logs"] {
            std::fs::create_dir_all(home.join(sub))?;
        }
        set_owner_only(home);
        let lock = InstanceLock::acquire(home)?;
        let db_path = home.join("kernel.sqlite3");
        let mut conn = Connection::open(&db_path)
            .with_context(|| format!("open kernel store {:?}", db_path))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA foreign_keys=ON;
             PRAGMA busy_timeout=5000;
             PRAGMA synchronous=FULL;",
        )?;
        let db_schema_version = Self::migrate(&mut conn)?;
        set_owner_only(&db_path);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            home: home.to_path_buf(),
            redactor,
            instance_lock: Arc::new(Mutex::new(Some(lock))),
            db_schema_version,
            access: StoreAccess::External,
            kernel_config: Arc::new(Mutex::new(config)),
            closed: Arc::new(AtomicBool::new(false)),
            sealed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Read-only open for `--direct` inspection paths (B3): takes
    /// no instance lock, creates no directories or DB, runs no
    /// migrations, and opens sqlite read-only with query_only
    /// set so writes fail instead of mutating a live kernel's
    /// state. Fails if the home/DB does not exist or the DB
    /// schema is newer than this binary (M15).
    pub fn open_read_only(home: &Path, redactor: Redactor) -> Result<Self> {
        let db_path = home.join("kernel.sqlite3");
        if !db_path.is_file() {
            return Err(anyhow!(
                "no kernel store at {:?}; read-only open does not create one",
                db_path
            ));
        }
        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("open kernel store read-only {:?}", db_path))?;
        conn.execute_batch(
            "PRAGMA foreign_keys=ON;
             PRAGMA busy_timeout=5000;
             PRAGMA query_only=ON;",
        )?;
        let db_schema_version = Self::check_db_version(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            home: home.to_path_buf(),
            redactor,
            instance_lock: Arc::new(Mutex::new(None)),
            db_schema_version,
            access: StoreAccess::ReadOnly,
            kernel_config: Arc::new(Mutex::new(KernelConfig::default())),
            closed: Arc::new(AtomicBool::new(false)),
            sealed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Install the daemon's kernel config (child caps) on this
    /// store generation; clones share it. Called by
    /// `KernelBuilder::build` before recovery.
    pub fn set_kernel_config(&self, config: KernelConfig) {
        *self.kernel_config.lock().unwrap_or_else(|e| e.into_inner()) = config;
    }

    pub fn kernel_config(&self) -> KernelConfig {
        self.kernel_config
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn is_read_only(&self) -> bool {
        self.access == StoreAccess::ReadOnly
    }

    /// Explicit read-only view of this store (children-safe
    /// api): reads work, every mutation refuses, and cloning
    /// the view stays read-only.
    pub fn read_only_view(&self) -> Self {
        let mut view = self.clone();
        view.access = StoreAccess::ReadOnly;
        view
    }

    /// Owner clone handed out by `Kernel::store()`: mutations
    /// work while the generation is open and refuse from
    /// shutdown/Drop start (closed flag), so it can never
    /// write into a successor's DB. Readers/children use
    /// `read_only_view()` instead.
    pub(crate) fn external_clone(&self) -> Self {
        let mut external = self.clone();
        if external.access == StoreAccess::Internal {
            external.access = StoreAccess::External;
        }
        external
    }

    /// Kernel-internal clone: may write during the shutdown
    /// drain, never after the seal at lock release.
    pub(crate) fn internal_clone(&self) -> Self {
        let mut internal = self.clone();
        if internal.access != StoreAccess::ReadOnly {
            internal.access = StoreAccess::Internal;
        }
        internal
    }

    /// Whether this store generation is closed (shutdown/Drop
    /// started): external clones refuse
    /// mutations, and the instance lock can never be
    /// re-acquired by this generation.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst) || self.sealed.load(Ordering::SeqCst)
    }

    /// Close this store generation to external mutations.
    /// Kernel shutdown/Drop call this at the very start, before
    /// draining, so a clone taken earlier cannot write into a
    /// successor's DB. Crate-private and the only close path:
    /// an external clone handed out by `Kernel::store()` must
    /// not be able to close the generation it merely borrows
    /// (owner DoS); the former pub `close()` had no callers.
    pub(crate) fn close_for_shutdown(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    /// Mutation gate (verdict 3). Read-only views never write;
    /// external clones stop at closed; internal clones stop at
    /// the seal. Idempotency replay reads are checked by
    /// callers before this gate where a replay is a pure read.
    ///
    /// Every mutator calls this twice: once before any pre-lock
    /// work (fast fail; artifact bytes are not written for a
    /// dead generation) and again under the conn lock via
    /// `lock_writable`. The pre-lock check alone was
    /// sequential-only (rereview3 verdict 3): a mutator that
    /// passed it, then spent time in redact/hash/file-write or
    /// blocked on the conn mutex while shutdown sealed and a
    /// successor opened, committed into the successor. The
    /// under-lock recheck plus seal-under-conn-lock make the
    /// gate linearizable: a mutator either holds the conn
    /// before the seal (commits before any successor can open)
    /// or acquires it after and refuses.
    pub(crate) fn ensure_writable(&self) -> StoreResult<()> {
        if self.sealed.load(Ordering::SeqCst) {
            return Err(StoreError::Conflict(
                "kernel store is shut down (generation sealed); mutations from a previous kernel instance are refused"
                    .to_string(),
            ));
        }
        match self.access {
            StoreAccess::ReadOnly => Err(StoreError::Conflict(
                "kernel store is read-only; mutations require the kernel command surface"
                    .to_string(),
            )),
            StoreAccess::External if self.closed.load(Ordering::SeqCst) => {
                Err(StoreError::Conflict(
                    "kernel store is closed (shutdown started); mutations from an old store clone are refused"
                        .to_string(),
                ))
            }
            _ => Ok(()),
        }
    }

    /// Pid recorded as holding the instance lock, when this
    /// store holds it.
    pub fn instance_lock_holder_pid(&self) -> Option<u32> {
        self.instance_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|lock| lock.holder_pid())
    }

    /// Release the instance lock without dropping the store.
    /// `Kernel::shutdown` calls this after aborting scheduler
    /// and executor tasks: shutdown is terminal for the
    /// instance, and releasing synchronously lets a successor
    /// kernel open the same home without racing task teardown.
    /// The store must not be used for writes afterwards.
    pub(crate) fn release_instance_lock(&self) {
        // Seal under the conn lock, before releasing the
        // instance lock (rereview3 verdict 3): a mutator
        // already holding the conn commits before the seal
        // (and before any successor can open); a mutator still
        // in its pre-lock phase or blocked on the conn mutex
        // rechecks under the lock after the seal and refuses.
        // No clone of this generation (internal monitors
        // included) writes from here, so a successor opening
        // the home cannot race a stale writer.
        let _conn = self.lock();
        self.closed.store(true, Ordering::SeqCst);
        self.sealed.store(true, Ordering::SeqCst);
        let mut guard = self.instance_lock.lock().unwrap_or_else(|e| e.into_inner());
        *guard = None;
    }

    /// Re-acquire the instance lock after a release (kernel
    /// restart in-process). No-op if already held; read-only
    /// stores never take the lock.
    pub(crate) fn acquire_instance_lock(&self) -> Result<()> {
        if self.access == StoreAccess::ReadOnly {
            return Ok(());
        }
        if self.is_closed() {
            return Err(anyhow!(
                "kernel store generation is closed; a shut-down kernel cannot re-acquire the instance lock"
            ));
        }
        let mut guard = self.instance_lock.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(InstanceLock::acquire(&self.home)?);
        }
        Ok(())
    }

    /// Recorded DB schema version; refuses a DB newer than this
    /// binary understands (M15 downgrade guard) and a DB with no
    /// migration record at all.
    fn check_db_version(conn: &Connection) -> Result<i64> {
        let has_table: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations')",
            [],
            |row| row.get(0),
        )?;
        if !has_table {
            return Err(anyhow!(
                "kernel store has no schema_migrations table; not a migrated kernel DB, refusing to open"
            ));
        }
        let version: Option<i64> =
            conn.query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
                row.get(0)
            })?;
        let version = version
            .ok_or_else(|| anyhow!("kernel store schema_migrations is empty; refusing to open"))?;
        if version > SCHEMA_VERSION {
            return Err(anyhow!(
                "kernel store schema version {version} is newer than this binary supports ({SCHEMA_VERSION}); refusing to open a downgraded binary against it"
            ));
        }
        Ok(version)
    }

    /// Apply/verify migrations sequentially: v1 (slice 1),
    /// v2 (slice 2 tree/budget), v3 (slice 3 view registry).
    /// Returns the DB's recorded schema version.
    ///
    /// Checksum policy (M15): a recorded checksum that differs
    /// from the current migration literal is not automatically
    /// corruption — the literal may have been edited
    /// (whitespace/comments) or the schema moved forward. If
    /// `PRAGMA integrity_check` passes and every expected schema
    /// object (tables, columns, indexes) is present, the schema
    /// is accepted as a forward migration: the recorded checksum
    /// is updated and a `schema.checksum_updated` event records
    /// old → new. If integrity or objects do not verify, the DB
    /// is corrupt and open refuses. A DB recorded newer than
    /// this binary always refuses (downgrade).
    fn migrate(conn: &mut Connection) -> Result<i64> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations(
               version INTEGER PRIMARY KEY,
               applied_at_ms INTEGER NOT NULL,
               checksum TEXT NOT NULL
             );",
        )?;
        let recorded = Self::recorded_migrations(conn)?;
        if let Some((max_version, _)) = recorded.last() {
            if *max_version > SCHEMA_VERSION {
                return Err(anyhow!(
                    "kernel store schema version {max_version} is newer than this binary supports ({SCHEMA_VERSION}); refusing to open a downgraded binary against it"
                ));
            }
        }
        // Additive column (rereview3 verdict 2): approvals.grant_id
        // records the minted/reused grant per decision. Existing
        // DBs gain it here so the checksum-change verification
        // below sees the full current shape; fresh DBs get it
        // from the migration literal. Schema version stays 1.
        // Pre-fix decisions backfill grant_id from their decision
        // event payload below (spot re-review blocker 3), so a
        // carried DB is safe; fresh DB remains the deploy
        // preference, not a requirement.
        let has_approvals: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='approvals')",
            [],
            |row| row.get(0),
        )?;
        if has_approvals
            && !table_columns(conn, "approvals")
                .map_err(|e| anyhow!(e))?
                .iter()
                .any(|c| c == "grant_id")
        {
            conn.execute_batch("ALTER TABLE approvals ADD COLUMN grant_id TEXT")?;
        }
        // Backfill grant provenance for approvals decided before
        // the grant_id column existed (spot re-review blocker 3):
        // the decision event payload already carried grant_id
        // (minted and reused shapes alike), so copy it onto the
        // row. Runs on every open, idempotent (only NULL rows),
        // which also covers DBs a pre-backfill binary already
        // migrated. Rows with no payload grant stay NULL; the
        // executor fails closed for those when a decided scope
        // says a grant decision happened (re-card, never
        // approve-once by default).
        let has_events: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='events')",
            [],
            |row| row.get(0),
        )?;
        if has_approvals && has_events {
            let backfilled = conn.execute(
                "UPDATE approvals SET grant_id = (
                     SELECT json_extract(e.payload_json, '$.grant_id')
                     FROM events e
                     WHERE e.kind = 'tool.approved'
                       AND json_valid(e.payload_json)
                       AND json_extract(e.payload_json, '$.approval_id') = approvals.id
                       AND typeof(json_extract(e.payload_json, '$.grant_id')) = 'text'
                     ORDER BY e.seq DESC LIMIT 1)
                 WHERE grant_id IS NULL AND status = 'approved'
                   AND EXISTS (
                     SELECT 1 FROM events e
                     WHERE e.kind = 'tool.approved'
                       AND json_valid(e.payload_json)
                       AND json_extract(e.payload_json, '$.approval_id') = approvals.id
                       AND typeof(json_extract(e.payload_json, '$.grant_id')) = 'text')",
                [],
            )?;
            if backfilled > 0 {
                tracing::info!(
                    backfilled,
                    "backfilled approvals.grant_id from decision event payloads"
                );
            }
        }
        let checksum = sha256_hex(MIGRATION_1.as_bytes());
        match recorded.iter().find(|(version, _)| *version == 1) {
            Some((_, existing)) if *existing == checksum => {}
            Some((_, existing)) => {
                Self::verify_schema_objects_for(conn, MIGRATION_1).map_err(|detail| {
                    anyhow!(
                        "kernel schema migration 1 checksum mismatch and schema does not verify ({detail}); refusing to open corrupt store"
                    )
                })?;
                let tx = conn.transaction()?;
                tx.execute(
                    "UPDATE schema_migrations SET checksum = ?1 WHERE version = 1",
                    params![checksum],
                )?;
                insert_schema_event_tx(
                    &tx,
                    "schema.checksum_updated",
                    json!({
                        "version": 1,
                        "previous_checksum": existing,
                        "checksum": checksum,
                        "reason": "forward migration: integrity_check passed and schema objects verified",
                    }),
                )?;
                tx.commit()?;
                tracing::warn!(
                    "kernel schema migration 1 checksum updated after forward-migration verification"
                );
            }
            None => {
                // No record: either a fresh DB, or tables exist
                // without a migration row (interrupted first
                // open under an older binary). Existing verified
                // objects are adopted with a recorded checksum;
                // anything else is created from scratch.
                let has_tasks: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='tasks')",
                    [],
                    |row| row.get(0),
                )?;
                if has_tasks {
                    Self::verify_schema_objects_for(conn, MIGRATION_1).map_err(|detail| {
                        anyhow!(
                            "kernel store has schema objects but no migration record and they do not verify ({detail}); refusing to open"
                        )
                    })?;
                    let tx = conn.transaction()?;
                    tx.execute(
                        "INSERT INTO schema_migrations(version, applied_at_ms, checksum) VALUES(1, ?1, ?2)",
                        params![now_ms(), checksum],
                    )?;
                    insert_schema_event_tx(
                        &tx,
                        "schema.checksum_updated",
                        json!({
                            "version": 1,
                            "previous_checksum": Value::Null,
                            "checksum": checksum,
                            "reason": "adopted existing verified schema with no migration record",
                        }),
                    )?;
                    tx.commit()?;
                } else {
                    let tx = conn.transaction()?;
                    tx.execute_batch(MIGRATION_1)?;
                    tx.execute(
                        "INSERT INTO schema_migrations(version, applied_at_ms, checksum) VALUES(1, ?1, ?2)",
                        params![now_ms(), checksum],
                    )?;
                    tx.commit()?;
                }
            }
        }
        Self::apply_migration_2(conn, &recorded)?;
        // Re-read the recorded set: `apply_migration_2` may
        // have renumbered a slice-3-only DB's view-registry
        // record from v2 to v3, and v3 verification must see
        // the post-v2 state, not the stale snapshot.
        let recorded = Self::recorded_migrations(conn)?;
        Self::apply_migration_3(conn, &recorded)?;
        let recorded = Self::recorded_migrations(conn)?;
        Self::apply_migration_4(conn, &recorded)?;
        Ok(SCHEMA_VERSION)
    }

    fn recorded_migrations(conn: &Connection) -> Result<Vec<(i64, String)>> {
        let mut stmt =
            conn.prepare("SELECT version, checksum FROM schema_migrations ORDER BY version")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Apply/verify schema v2 (slice 2 §14). Forward-only and
    /// additive: a v1 DB gains tree columns (existing tasks
    /// become roots), grant-inheritance provenance, and the
    /// budget-reservation ledger with root reservations
    /// backfilled from task budgets + latest-run usage, all in
    /// one transaction with a `schema.migrated` event. A
    /// recorded v2 checksum that differs follows the v1
    /// policy: verify objects, then update + event; unverified
    /// shapes refuse to open.
    fn apply_migration_2(conn: &mut Connection, recorded: &[(i64, String)]) -> Result<()> {
        let checksum = sha256_hex(MIGRATION_2.as_bytes());
        // Slice-3-only DB: slice 3 shipped the view registry
        // as its schema v2, so a DB that only ever ran slice 3
        // records version 2 with the MIGRATION_3 checksum and
        // has view tables but no tree/budget objects. That
        // record is not corruption and not a v2 checksum
        // mismatch to refuse: verify the view objects, apply
        // the tree/budget migration as v2 below, and in the
        // same transaction renumber the views record to v3
        // (v2 row rewritten to the tree checksum, v3 row
        // inserted with the views checksum) so the DB ends in
        // exactly the sequential v1+v2+v3 shape, atomically —
        // a crash mid-migration leaves the slice-3-only shape
        // untouched and the next open retries. If the view
        // objects do not verify, refuse without touching
        // anything.
        let views_checksum = sha256_hex(MIGRATION_3.as_bytes());
        let mut renumber_views_v2 = false;
        if let Some((_, existing)) = recorded.iter().find(|(version, _)| *version == 2) {
            if *existing == checksum {
                return Ok(());
            }
            if *existing == views_checksum {
                Self::verify_schema_objects_for(conn, MIGRATION_3).map_err(|detail| {
                    anyhow!(
                        "kernel store records the slice-3 view registry as schema v2 but its objects do not verify ({detail}); refusing to open corrupt store"
                    )
                })?;
                renumber_views_v2 = true;
            } else {
                Self::verify_v2_objects(conn).map_err(|detail| {
                anyhow!(
                    "kernel schema migration 2 checksum mismatch and schema does not verify ({detail}); refusing to open corrupt store"
                )
            })?;
                let tx = conn.transaction()?;
                tx.execute(
                    "UPDATE schema_migrations SET checksum = ?1 WHERE version = 2",
                    params![checksum],
                )?;
                insert_schema_event_tx(
                    &tx,
                    "schema.checksum_updated",
                    json!({
                        "version": 2,
                        "previous_checksum": existing,
                        "checksum": checksum,
                        "reason": "forward migration: integrity_check passed and v2 schema objects verified",
                    }),
                )?;
                tx.commit()?;
                return Ok(());
            }
        }
        let from_version = recorded.last().map(|(version, _)| *version).unwrap_or(1);
        let tx = conn.transaction()?;
        // Additive columns, only when missing, so a DB that a
        // partial/forward shape already extended still migrates.
        let task_columns = table_columns(&tx, "tasks").map_err(|e| anyhow!(e))?;
        for (column, ddl) in [
            ("parent_task_id", "TEXT REFERENCES tasks(id)"),
            ("parent_run_id", "TEXT REFERENCES runs(id)"),
            ("root_task_id", "TEXT"),
            ("depth", "INTEGER NOT NULL DEFAULT 0"),
            ("spawn_seq", "INTEGER"),
            ("role", "TEXT"),
            ("brief_artifact_id", "TEXT REFERENCES artifacts(id)"),
            ("budget_allocation_json", "TEXT"),
            ("child_policy", "TEXT NOT NULL DEFAULT 'allow'"),
            ("integration_status", "TEXT NOT NULL DEFAULT 'pending'"),
        ] {
            if !task_columns.iter().any(|c| c == column) {
                tx.execute_batch(&format!("ALTER TABLE tasks ADD COLUMN {column} {ddl}"))?;
            }
        }
        let grant_columns = table_columns(&tx, "grants").map_err(|e| anyhow!(e))?;
        if !grant_columns.iter().any(|c| c == "inherited_from_grant_id") {
            tx.execute_batch(
                "ALTER TABLE grants ADD COLUMN inherited_from_grant_id TEXT REFERENCES grants(id)",
            )?;
        }
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS budget_reservations(
               id TEXT PRIMARY KEY,
               root_task_id TEXT NOT NULL REFERENCES tasks(id),
               task_id TEXT NOT NULL UNIQUE REFERENCES tasks(id),
               parent_task_id TEXT REFERENCES tasks(id),
               allocated_json TEXT NOT NULL,
               consumed_json TEXT NOT NULL DEFAULT '{}',
               status TEXT NOT NULL DEFAULT 'active',
               created_at_ms INTEGER NOT NULL,
               updated_at_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_tasks_root ON tasks(root_task_id, depth, spawn_seq);
             CREATE INDEX IF NOT EXISTS idx_tasks_parent ON tasks(parent_task_id, spawn_seq);
             CREATE INDEX IF NOT EXISTS idx_tasks_parent_run ON tasks(parent_run_id);
             CREATE INDEX IF NOT EXISTS idx_budget_reservations_root ON budget_reservations(root_task_id, status);
             CREATE INDEX IF NOT EXISTS idx_budget_reservations_parent ON budget_reservations(parent_task_id, status);
             CREATE INDEX IF NOT EXISTS idx_grants_inherited_from ON grants(inherited_from_grant_id);",
        )?;
        // Existing tasks become roots of their own trees.
        tx.execute(
            "UPDATE tasks SET root_task_id = id WHERE root_task_id IS NULL OR root_task_id = ''",
            [],
        )?;
        tx.execute(
            "UPDATE tasks SET depth = 0 WHERE parent_task_id IS NULL",
            [],
        )?;
        // Backfill one reservation per existing task: allocated
        // is the task budget, consumed is the latest run's
        // task-cumulative usage (best durable record; a corrupt
        // budget/usage degrades to defaults here rather than
        // refusing the migration, and the task itself will
        // surface needs_attention on its own corrupt JSON).
        let existing_tasks: Vec<(String, String, i64)> = {
            let mut stmt = tx.prepare(
                "SELECT id, budget_json, created_at_ms FROM tasks ORDER BY created_at_ms",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            })?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let now = now_ms();
        let mut reservations_backfilled = 0i64;
        for (task_id, budget_json, created_at_ms) in &existing_tasks {
            let allocated_json = match parse_budget_json(budget_json) {
                Ok(budget) => serde_json::to_string(&budget).unwrap_or_else(|_| "{}".into()),
                Err(_) => serde_json::to_string(&Budget::default()).unwrap_or_else(|_| "{}".into()),
            };
            let usage_json: Option<String> = tx
                .query_row(
                    "SELECT usage_json FROM runs WHERE task_id = ?1 ORDER BY attempt_index DESC LIMIT 1",
                    params![task_id],
                    |row| row.get(0),
                )
                .optional()?;
            let consumed = usage_json
                .as_deref()
                .and_then(BudgetConsumption::from_usage_json)
                .unwrap_or_default();
            let inserted = tx.execute(
                "INSERT OR IGNORE INTO budget_reservations(id, root_task_id, task_id, parent_task_id, allocated_json, consumed_json, status, created_at_ms, updated_at_ms)
                 VALUES(?1, ?2, ?2, NULL, ?3, ?4, 'active', ?5, ?6)",
                params![
                    new_id("budget"),
                    task_id,
                    allocated_json,
                    serde_json::to_string(&consumed).unwrap_or_else(|_| "{}".into()),
                    created_at_ms,
                    now
                ],
            )?;
            reservations_backfilled += inserted as i64;
        }
        if renumber_views_v2 {
            tx.execute(
                "UPDATE schema_migrations SET applied_at_ms = ?1, checksum = ?2 WHERE version = 2",
                params![now, checksum],
            )?;
            // OR IGNORE: a v3 row may already exist alongside
            // the mis-numbered v2 (partial manual repair);
            // `apply_migration_3` verifies/adopts it next.
            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at_ms, checksum) VALUES(3, ?1, ?2)",
                params![now, views_checksum],
            )?;
            insert_schema_event_tx(
                &tx,
                "schema.checksum_updated",
                json!({
                    "version": 3,
                    "previous_checksum": views_checksum,
                    "checksum": views_checksum,
                    "reason": "slice-3-only DB: view registry recorded as schema v2 renumbered to v3 while slice-2 tree/budget applied as v2",
                }),
            )?;
        } else {
            tx.execute(
                "INSERT INTO schema_migrations(version, applied_at_ms, checksum) VALUES(2, ?1, ?2)",
                params![now, checksum],
            )?;
        }
        insert_schema_event_tx(
            &tx,
            "schema.migrated",
            json!({
                "from_version": from_version,
                "to_version": 2,
                "existing_tasks_became_roots": existing_tasks.len(),
                "budget_reservations_backfilled": reservations_backfilled,
                "renumbered_views_v2_to_v3": renumber_views_v2,
            }),
        )?;
        tx.commit()?;
        Ok(())
    }

    fn verify_v2_objects(conn: &Connection) -> std::result::Result<(), String> {
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        if integrity != "ok" {
            return Err(format!("integrity_check: {integrity}"));
        }
        let task_columns = table_columns(conn, "tasks")?;
        for column in [
            "parent_task_id",
            "parent_run_id",
            "root_task_id",
            "depth",
            "spawn_seq",
            "role",
            "brief_artifact_id",
            "budget_allocation_json",
            "child_policy",
            "integration_status",
        ] {
            if !task_columns.iter().any(|c| c == column) {
                return Err(format!("table tasks missing column {column}"));
            }
        }
        if !table_columns(conn, "grants")?
            .iter()
            .any(|c| c == "inherited_from_grant_id")
        {
            return Err("table grants missing column inherited_from_grant_id".into());
        }
        let reservation_columns = table_columns(conn, "budget_reservations")?;
        for column in [
            "id",
            "root_task_id",
            "task_id",
            "parent_task_id",
            "allocated_json",
            "consumed_json",
            "status",
            "created_at_ms",
            "updated_at_ms",
        ] {
            if !reservation_columns.iter().any(|c| c == column) {
                return Err(format!("table budget_reservations missing column {column}"));
            }
        }
        Ok(())
    }

    /// Migration 3 (slice 3 view registry), applied after v2, same checksum
    /// discipline as migration 1: recorded+matching is done,
    /// recorded+differing is accepted only if every expected
    /// object verifies (checksum updated, event recorded),
    /// absent applies the additive literal in one transaction
    /// with its migration row. An absent record with partial
    /// view tables present (interrupted apply under another
    /// binary) must verify before adoption, never silently
    /// adopt a wrong shape via IF NOT EXISTS.
    fn apply_migration_3(conn: &mut Connection, recorded: &[(i64, String)]) -> Result<()> {
        let checksum = sha256_hex(MIGRATION_3.as_bytes());
        match recorded.iter().find(|(version, _)| *version == 3) {
            Some((_, existing)) if *existing == checksum => Ok(()),
            Some((_, existing)) => {
                Self::verify_schema_objects_for(conn, MIGRATION_3).map_err(|detail| {
                    anyhow!(
                        "kernel schema migration 3 checksum mismatch and schema does not verify ({detail}); refusing to open corrupt store"
                    )
                })?;
                let tx = conn.transaction()?;
                tx.execute(
                    "UPDATE schema_migrations SET checksum = ?1 WHERE version = 3",
                    params![checksum],
                )?;
                insert_schema_event_tx(
                    &tx,
                    "schema.checksum_updated",
                    json!({
                        "version": 3,
                        "previous_checksum": existing,
                        "checksum": checksum,
                        "reason": "forward migration: integrity_check passed and schema objects verified",
                    }),
                )?;
                tx.commit()?;
                tracing::warn!(
                    "kernel schema migration 3 checksum updated after forward-migration verification"
                );
                Ok(())
            }
            None => {
                let has_views: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='views')",
                    [],
                    |row| row.get(0),
                )?;
                if has_views {
                    Self::verify_schema_objects_for(conn, MIGRATION_3).map_err(|detail| {
                        anyhow!(
                            "kernel store has view registry objects but no migration 3 record and they do not verify ({detail}); refusing to open"
                        )
                    })?;
                }
                let tx = conn.transaction()?;
                tx.execute_batch(MIGRATION_3)?;
                tx.execute(
                    "INSERT INTO schema_migrations(version, applied_at_ms, checksum) VALUES(3, ?1, ?2)",
                    params![now_ms(), checksum],
                )?;
                if has_views {
                    insert_schema_event_tx(
                        &tx,
                        "schema.checksum_updated",
                        json!({
                            "version": 3,
                            "previous_checksum": Value::Null,
                            "checksum": checksum,
                            "reason": "adopted existing verified view registry schema with no migration record",
                        }),
                    )?;
                }
                tx.commit()?;
                Ok(())
            }
        }
    }

    /// Migration 4 (slice 4 accretion registry), applied
    /// after v3, same checksum discipline as migration 3:
    /// recorded+matching is done, recorded+differing is
    /// accepted only if every expected object verifies
    /// (checksum updated, event recorded), absent applies the
    /// additive literal in one transaction with its migration
    /// row and a `schema.migrated` event. Partial objects
    /// with no record must verify before adoption.
    fn apply_migration_4(conn: &mut Connection, recorded: &[(i64, String)]) -> Result<()> {
        let checksum = sha256_hex(MIGRATION_4.as_bytes());
        match recorded.iter().find(|(version, _)| *version == 4) {
            Some((_, existing)) if *existing == checksum => Ok(()),
            Some((_, existing)) => {
                Self::verify_schema_objects_for(conn, MIGRATION_4).map_err(|detail| {
                    anyhow!(
                        "kernel schema migration 4 checksum mismatch and schema does not verify ({detail}); refusing to open corrupt store"
                    )
                })?;
                let tx = conn.transaction()?;
                tx.execute(
                    "UPDATE schema_migrations SET checksum = ?1 WHERE version = 4",
                    params![checksum],
                )?;
                insert_schema_event_tx(
                    &tx,
                    "schema.checksum_updated",
                    json!({
                        "version": 4,
                        "previous_checksum": existing,
                        "checksum": checksum,
                        "reason": "forward migration: integrity_check passed and schema objects verified",
                    }),
                )?;
                tx.commit()?;
                tracing::warn!(
                    "kernel schema migration 4 checksum updated after forward-migration verification"
                );
                Ok(())
            }
            None => {
                // Any v4 object triggers verification, not
                // just registry_artifacts: a partial shape
                // missing that one table but carrying a
                // wrong-shaped sibling must refuse, never be
                // adopted unverified via IF NOT EXISTS.
                let has_registry: bool = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name IN \
                     ('registry_artifacts','registry_promotions','provider_candidates',\
                      'quirk_fixtures','promotion_requests','task_artifact_pins',\
                      'idx_registry_artifacts_kind_name','idx_registry_artifacts_channel',\
                      'idx_registry_promotions_artifact','idx_provider_candidates_state',\
                      'idx_quirk_fixtures_provider','idx_promotion_requests_state',\
                      'idx_task_artifact_pins_artifact'))",
                    [],
                    |row| row.get(0),
                )?;
                if has_registry {
                    Self::verify_schema_objects_for(conn, MIGRATION_4).map_err(|detail| {
                        anyhow!(
                            "kernel store has accretion registry objects but no migration 4 record and they do not verify ({detail}); refusing to open"
                        )
                    })?;
                }
                let from_version = recorded.last().map(|(version, _)| *version).unwrap_or(3);
                let tx = conn.transaction()?;
                tx.execute_batch(MIGRATION_4)?;
                tx.execute(
                    "INSERT INTO schema_migrations(version, applied_at_ms, checksum) VALUES(4, ?1, ?2)",
                    params![now_ms(), checksum],
                )?;
                insert_schema_event_tx(
                    &tx,
                    "schema.migrated",
                    json!({
                        "from_version": from_version,
                        "to_version": 4,
                        "adopted_existing_objects": has_registry,
                    }),
                )?;
                tx.commit()?;
                Ok(())
            }
        }
    }

    /// Verify the live schema contains everything the given
    /// migration declares (superset allowed: forward-migrated
    /// DBs may carry extra columns/objects) and sqlite
    /// integrity holds.
    fn verify_schema_objects_for(
        conn: &Connection,
        migration: &str,
    ) -> std::result::Result<(), String> {
        let integrity: String = conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .map_err(|e| e.to_string())?;
        if integrity != "ok" {
            return Err(format!("integrity_check: {integrity}"));
        }
        // Expected shape derived from the migration literal
        // itself, applied to a scratch in-memory DB, so the
        // check can never drift from the migration.
        let expected = Connection::open_in_memory().map_err(|e| e.to_string())?;
        expected
            .execute_batch(migration)
            .map_err(|e| e.to_string())?;
        let expected_objects: Vec<(String, String)> = {
            let mut stmt = expected
                .prepare(
                    "SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                .map_err(|e| e.to_string())?;
            rows.collect::<std::result::Result<_, _>>()
                .map_err(|e: rusqlite::Error| e.to_string())?
        };
        for (kind, name) in &expected_objects {
            let present: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = ?1 AND name = ?2)",
                    params![kind, name],
                    |row| row.get(0),
                )
                .map_err(|e| e.to_string())?;
            if !present {
                return Err(format!("missing {kind} {name}"));
            }
            if kind == "table" {
                let expected_cols = table_columns(&expected, name)?;
                let actual_cols = table_columns(conn, name)?;
                for col in &expected_cols {
                    if !actual_cols.contains(col) {
                        return Err(format!("table {name} missing column {col}"));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn redactor(&self) -> &Redactor {
        &self.redactor
    }

    /// Actual schema version recorded in the DB (M15).
    pub fn schema_version(&self) -> i64 {
        self.db_schema_version
    }

    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Conn lock + mutation-gate recheck under it (rereview3
    /// verdict 3). Every mutator acquires the conn through
    /// here, never `lock()` directly, so closed/sealed state
    /// that landed during pre-lock work or while blocked on
    /// the mutex is honored before any write.
    pub(crate) fn lock_writable(&self) -> StoreResult<std::sync::MutexGuard<'_, Connection>> {
        let conn = self.lock();
        self.ensure_writable()?;
        Ok(conn)
    }

    /// Append one event inside an open transaction. Payload is
    /// redacted before it can reach disk.
    pub(crate) fn append_event_tx(
        &self,
        tx: &Transaction,
        task_id: Option<&str>,
        run_id: Option<&str>,
        kind: &str,
        actor_kind: &str,
        actor_id: Option<&str>,
        payload: Value,
    ) -> StoreResult<i64> {
        let mut payload = self.redactor.redact_value(&payload);
        // Slice 2 §12.2: existing task/run/approval/process
        // events gain root/parent/depth in payload (additive).
        // Enriched centrally here so no call site can forget;
        // payloads that already carry tree fields (child_store)
        // are left untouched.
        if self.db_schema_version >= 2 {
            if let (Some(task_id), Some(obj)) = (task_id, payload.as_object_mut()) {
                if !obj.contains_key("root_task_id") {
                    let tree: Option<(String, Option<String>, i64)> = tx
                        .query_row(
                            "SELECT root_task_id, parent_task_id, depth FROM tasks WHERE id = ?1",
                            params![task_id],
                            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                        )
                        .optional()
                        .unwrap_or(None);
                    if let Some((root_task_id, parent_task_id, depth)) = tree {
                        obj.insert("root_task_id".into(), json!(root_task_id));
                        obj.insert("parent_task_id".into(), json!(parent_task_id));
                        obj.insert("depth".into(), json!(depth));
                    }
                }
            }
        }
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
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let seq = self.append_event_tx(&tx, task_id, run_id, kind, actor_kind, None, payload)?;
        tx.commit()?;
        Ok(seq)
    }
}

fn table_columns(conn: &Connection, table: &str) -> std::result::Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| e.to_string())?;
    rows.collect::<std::result::Result<_, _>>()
        .map_err(|e: rusqlite::Error| e.to_string())
}

/// Event insert usable during migration, before a KernelStore
/// (and its redactor) exists. Payloads here are static schema
/// facts, never user content.
fn insert_schema_event_tx(tx: &Transaction, kind: &str, payload: Value) -> Result<()> {
    tx.execute(
        "INSERT INTO events(id, task_id, run_id, kind, schema_version, actor_kind, actor_id, payload_json, created_at_ms)
         VALUES(?1, NULL, NULL, ?2, 1, 'kernel', NULL, ?3, ?4)",
        params![new_id("evt"), kind, payload.to_string(), now_ms()],
    )?;
    Ok(())
}

pub(crate) fn set_owner_only(path: &Path) {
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

pub(crate) fn task_from_row(row: &rusqlite::Row) -> rusqlite::Result<TaskRow> {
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
        // Tolerate a pre-v2 DB opened read-only (no migration
        // runs there): missing tree columns read as a root.
        parent_task_id: row.get("parent_task_id").unwrap_or(None),
        parent_run_id: row.get("parent_run_id").unwrap_or(None),
        root_task_id: row
            .get::<_, Option<String>>("root_task_id")
            .unwrap_or(None)
            .filter(|root| !root.is_empty())
            .unwrap_or_else(|| row.get::<_, String>("id").unwrap_or_default()),
        depth: row.get("depth").unwrap_or(0),
        spawn_seq: row.get("spawn_seq").unwrap_or(None),
        role: row.get("role").unwrap_or(None),
        brief_artifact_id: row.get("brief_artifact_id").unwrap_or(None),
        budget_allocation_json: row.get("budget_allocation_json").unwrap_or(None),
        child_policy: row
            .get::<_, Option<String>>("child_policy")
            .unwrap_or(None)
            .unwrap_or_else(|| "allow".to_string()),
        integration_status: row
            .get::<_, Option<String>>("integration_status")
            .unwrap_or(None)
            .unwrap_or_else(|| "pending".to_string()),
    })
}

pub(crate) fn run_from_row(row: &rusqlite::Row) -> rusqlite::Result<RunRow> {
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

/// Idempotency command lookup inside a transaction (M11).
/// Returns the stored response when `key` was already used for
/// exactly this request; conflicts when the key was used for a
/// different request. Callers check this *before* any other
/// validation so a retry replays the original result even if
/// the world (repo path, run status) has since moved.
pub(crate) fn command_replay_tx(
    tx: &Transaction,
    key: &str,
    request_hash: &str,
) -> StoreResult<Option<Value>> {
    let existing: Option<(String, String)> = tx
        .query_row(
            "SELECT request_sha256, response_json FROM commands WHERE idempotency_key = ?1",
            params![key],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    match existing {
        None => Ok(None),
        Some((hash, _)) if hash != request_hash => Err(StoreError::Conflict(format!(
            "idempotency key '{key}' was used with a different request"
        ))),
        Some((_, response_json)) => Ok(Some(
            serde_json::from_str(&response_json).unwrap_or(Value::Null),
        )),
    }
}

pub(crate) fn command_record_tx(
    tx: &Transaction,
    key: &str,
    kind: &str,
    target_id: Option<&str>,
    request_hash: &str,
    response: Value,
) -> StoreResult<()> {
    tx.execute(
        "INSERT INTO commands(idempotency_key, command_kind, target_id, request_sha256, response_json, created_at_ms) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
        params![key, kind, target_id, request_hash, response.to_string(), now_ms()],
    )?;
    Ok(())
}

pub(crate) fn command_hash(parts: &[&str]) -> String {
    sha256_hex(parts.join("\u{1f}").as_bytes())
}

/// Already-active identical checkout grant (task/run NULL,
/// same capability+path, enforceable), if one exists.
fn active_checkout_grant_tx(
    tx: &Transaction,
    scope: &GrantScope,
    at_ms: i64,
) -> StoreResult<Option<GrantRow>> {
    let mut stmt = tx.prepare(
        "SELECT * FROM grants WHERE task_id IS NULL AND run_id IS NULL AND revoked_at_ms IS NULL ORDER BY created_at_ms",
    )?;
    let rows = stmt.query_map([], grant_from_row)?;
    for row in rows {
        let grant = row?;
        if grant.scope == *scope && grant.is_enforceable(at_ms) {
            return Ok(Some(grant));
        }
    }
    Ok(None)
}

/// Identical-checkout-grant reuse extends expiry (rereview2
/// seam 5 low): re-approving "always" for 24h must mean 24h
/// from now, not whatever minutes remained on the reused row.
/// Extension is capped at created + 30d so the row stays
/// enforceable; returns the (possibly extended) grant.
fn extend_checkout_grant_tx(
    store: &KernelStore,
    tx: &Transaction,
    existing: GrantRow,
    requested_expires_at_ms: Option<i64>,
    task_id: Option<&str>,
    run_id: Option<&str>,
) -> StoreResult<GrantRow> {
    let Some(requested) = requested_expires_at_ms else {
        return Ok(existing);
    };
    let cap = existing.created_at_ms.saturating_add(MAX_GRANT_TTL_MS);
    let extended = requested.min(cap);
    if existing
        .expires_at_ms
        .map(|exp| exp >= extended)
        .unwrap_or(false)
    {
        return Ok(existing);
    }
    tx.execute(
        "UPDATE grants SET expires_at_ms = ?1 WHERE id = ?2",
        params![extended, existing.id],
    )?;
    store.append_event_tx(
        tx,
        task_id,
        run_id,
        "grant.expiry_extended",
        "human",
        None,
        json!({
            "grant_id": existing.id,
            "previous_expires_at_ms": existing.expires_at_ms,
            "expires_at_ms": extended,
        }),
    )?;
    let mut grant = existing;
    grant.expires_at_ms = Some(extended);
    Ok(grant)
}

/// Reject degenerate grant scopes at mint time (seam 6): the
/// store enforces exactly the well-formedness the executor
/// honors — empty/root-path/capability-only (non-checkout)/
/// destructive-without-hash scopes never persist.
pub(crate) fn validate_grant_scope(scope: &GrantScope) -> StoreResult<()> {
    match scope.well_formed_error() {
        Some(reason) => Err(StoreError::Validation(reason)),
        None => Ok(()),
    }
}

/// Grants minted through the store must expire, at most 30
/// days out (seam 6: a 100-year expiry is rejected at mint,
/// not merely ignored at enforcement).
fn require_grant_expiry(expires_at_ms: Option<i64>, what: &str) -> StoreResult<i64> {
    match expires_at_ms {
        None => Err(StoreError::Validation(format!(
            "{what} requires an expiry (grant_expires_at_ms); grants do not live forever"
        ))),
        Some(exp) if exp <= now_ms() => Err(StoreError::Validation(format!(
            "{what} expiry {exp} is not in the future"
        ))),
        Some(exp) if exp > now_ms() + MAX_GRANT_TTL_MS => Err(StoreError::Validation(format!(
            "{what} expiry {exp} exceeds the 30-day grant ceiling"
        ))),
        Some(exp) => Ok(exp),
    }
}

/// Validate a create request's typed fields (M9/H2). Runs after
/// idempotency replay, before any row is written; every failure
/// is a 400-able Validation error, never a silent downgrade.
fn validate_create_request(req: &CreateTaskRequest) -> StoreResult<()> {
    let routing = req.merged_routing();
    // Nested routing keys allowlisted + typed (M9): unknown
    // nested field or wrong-typed value is a named 400, never
    // a silent drop/default.
    validate_routing_value(&routing).map_err(StoreError::Validation)?;
    for spec in &req.verification {
        if spec.name.trim().is_empty() {
            return Err(StoreError::Validation(
                "verification spec name must not be empty".into(),
            ));
        }
        let has_argv = !spec.argv.is_empty();
        let has_shell = spec
            .shell
            .as_deref()
            .map(|shell| !shell.trim().is_empty())
            .unwrap_or(false);
        if has_argv == has_shell {
            return Err(StoreError::Validation(format!(
                "verification spec '{}' must set exactly one of argv or shell",
                spec.name
            )));
        }
    }
    req.budget.validate().map_err(StoreError::Validation)?;
    if !req.grants.is_empty() {
        require_grant_expiry(req.grant_expires_at_ms, "task grants")?;
        for scope in &req.grants {
            validate_grant_scope(scope)?;
        }
    }
    Ok(())
}

/// The live run for a session inside a transaction, if any
/// (H11). Callers hold the store mutex via the transaction, and
/// the instance lock excludes other processes, so check-then-
/// insert here is race-free.
fn live_run_for_session_tx(tx: &Transaction, session_id: &str) -> StoreResult<Option<RunRow>> {
    Ok(tx
        .query_row(
            "SELECT * FROM runs WHERE session_id = ?1 AND status IN ('queued','preparing','running','waiting_approval','waiting_children','verifying') ORDER BY created_at_ms DESC LIMIT 1",
            params![session_id],
            run_from_row,
        )
        .optional()?)
}

fn session_conflict(session_id: &str, active: &RunRow) -> StoreError {
    StoreError::SessionConflict {
        session_id: session_id.to_string(),
        active_run_id: active.id.clone(),
        active_status: active.status.clone(),
    }
}

impl KernelStore {
    fn create_request_hash(req: &CreateTaskRequest) -> String {
        // Grant expiry is server-computed for explicit
        // checkout-grant creates (now + 24h); excluding it
        // keeps a same-key retry replaying instead of
        // conflicting on a fresh timestamp.
        let mut req = req.clone();
        req.grant_expires_at_ms = None;
        // Seed checkpoint is server-derived (web turn seeds from
        // the latest checkpoint); a retry after the checkpoint
        // advanced must replay, not conflict on its own success.
        req.seed_session_json = None;
        sha256_hex(serde_json::to_string(&req).unwrap_or_default().as_bytes())
    }

    /// Idempotency replay for create, checked before repo/workspace
    /// validation in the kernel facade (M11): a retry after the
    /// repo moved still returns the original task.
    pub fn create_task_replay(
        &self,
        req: &CreateTaskRequest,
        idempotency_key: &str,
    ) -> StoreResult<Option<CreatedTask>> {
        let request_hash = Self::create_request_hash(req);
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let Some(resp) = command_replay_tx(&tx, idempotency_key, &request_hash)? else {
            return Ok(None);
        };
        let task_id = resp["task_id"].as_str().unwrap_or_default().to_string();
        let run_id = resp["run_id"].as_str().unwrap_or_default().to_string();
        let task =
            get_task_tx(&tx, &task_id)?.ok_or_else(|| StoreError::NotFound(task_id.clone()))?;
        let run = get_run_tx(&tx, &run_id)?.ok_or_else(|| StoreError::NotFound(run_id.clone()))?;
        Ok(Some(CreatedTask {
            task,
            run,
            event_seq: resp["event_seq"].as_i64().unwrap_or(0),
            replayed: true,
        }))
    }

    /// Create task + first run + events + initial grants/checkpoint
    /// in one transaction. Idempotency key with same payload replays
    /// the original; same key with different payload conflicts
    /// (spec §8.1, S1-02). One live run per session_id is enforced
    /// inside the transaction (H11).
    pub fn create_task(
        &self,
        req: &CreateTaskRequest,
        idempotency_key: Option<&str>,
        repo_key: Option<&str>,
        base_commit: Option<&str>,
    ) -> StoreResult<CreatedTask> {
        self.ensure_writable()?;
        let request_hash = Self::create_request_hash(req);
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        if let Some(key) = idempotency_key {
            if let Some(resp) = command_replay_tx(&tx, key, &request_hash)? {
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
        validate_create_request(req)?;
        if let Some(session_id) = &req.session_id {
            // Stored session_id is pattern-redacted; conflict
            // lookup uses the same form.
            let stored_session = self.redactor.redact(session_id);
            if let Some(active) = live_run_for_session_tx(&tx, &stored_session)? {
                return Err(session_conflict(&stored_session, &active));
            }
        }
        let now = now_ms();
        let task_id = new_id("task");
        let run_id = new_id("run");
        let routing_json = self
            .redactor
            .redact_value(&req.merged_routing())
            .to_string();
        let budget_json = serde_json::to_string(&req.budget).unwrap_or_else(|_| "{}".into());
        // Store-layer redaction (rereview3 verdict 7):
        // source_ref/base_ref/verification persist redacted
        // even on direct store create, not only when http
        // pre-redacts. Verification execution semantics are
        // unchanged on the http path (it already pre-redacts
        // verification before the store sees it).
        let verification_json = self
            .redactor
            .redact_value(&serde_json::to_value(&req.verification).unwrap_or(json!([])))
            .to_string();
        tx.execute(
            "INSERT INTO tasks(id, idempotency_key, title, prompt, status, source_kind, source_ref, repo_path, repo_key, workspace_mode, base_ref, base_commit, routing_json, budget_json, verification_json, created_at_ms, updated_at_ms, root_task_id, depth, child_policy, integration_status)
             VALUES(?1, ?2, ?3, ?4, 'queued', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15, ?1, 0, ?16, 'pending')",
            params![
                task_id,
                idempotency_key,
                req.title.as_deref().map(|t| self.redactor.redact(t)),
                self.redactor.redact(&req.prompt),
                self.redactor.redact(&req.source_kind),
                req.source_ref.as_deref().map(|v| self.redactor.redact(v)),
                req.repo_path.as_deref().map(|v| self.redactor.redact(v)),
                repo_key,
                req.workspace_mode.as_str(),
                req.base_ref.as_deref().map(|v| self.redactor.redact(v)),
                base_commit,
                routing_json,
                budget_json,
                verification_json,
                now,
                req.child_policy.as_str()
            ],
        )?;
        // Root budget reservation (slice 2 §8.2): the root
        // reserves its whole task budget; children subdivide
        // from it. Same transaction as the task row.
        tx.execute(
            "INSERT INTO budget_reservations(id, root_task_id, task_id, parent_task_id, allocated_json, consumed_json, status, created_at_ms, updated_at_ms)
             VALUES(?1, ?2, ?2, NULL, ?3, '{}', 'active', ?4, ?4)",
            params![new_id("budget"), task_id, budget_json, now],
        )?;
        tx.execute(
            "INSERT INTO runs(id, task_id, attempt_index, status, priority, session_id, base_commit, routing_json, budget_json, created_at_ms)
             VALUES(?1, ?2, 0, 'queued', ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                run_id,
                task_id,
                req.priority,
                req.session_id.as_deref().map(|v| self.redactor.redact(v)),
                base_commit,
                routing_json,
                budget_json,
                now
            ],
        )?;
        for scope in &req.grants {
            // Checkout-scoped grants persist task/run NULL so
            // they cover later tasks/turns in the same checkout
            // until expiry/revoke (seam 5); an already-active
            // identical checkout grant is reused, not duplicated.
            if scope.is_checkout_scope() {
                if let Some(existing) = active_checkout_grant_tx(&tx, scope, now)? {
                    extend_checkout_grant_tx(
                        self,
                        &tx,
                        existing,
                        req.grant_expires_at_ms,
                        Some(&task_id),
                        Some(&run_id),
                    )?;
                    continue;
                }
            }
            let grant_id = new_id("grant");
            tx.execute(
                "INSERT INTO grants(id, task_id, run_id, scope_json, source, expires_at_ms, created_at_ms) VALUES(?1, ?2, NULL, ?3, 'cli', ?4, ?5)",
                params![
                    grant_id,
                    if scope.is_checkout_scope() {
                        None::<String>
                    } else {
                        Some(task_id.clone())
                    },
                    serde_json::to_string(scope).unwrap_or_else(|_| "{}".into()),
                    req.grant_expires_at_ms,
                    now
                ],
            )?;
            self.append_event_tx(
                &tx,
                Some(&task_id),
                Some(&run_id),
                "grant.created",
                "human",
                None,
                json!({
                    "grant_id": grant_id,
                    "scope": scope,
                    "source": "cli",
                    "grant_for": if scope.is_checkout_scope() { "checkout" } else { "task" },
                    "expires_at_ms": req.grant_expires_at_ms,
                }),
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
                "source_kind": self.redactor.redact(&req.source_kind),
                "source_ref": req.source_ref.as_deref().map(|v| self.redactor.redact(v)),
                "repo_path": req.repo_path.as_deref().map(|v| self.redactor.redact(v)),
                "workspace_mode": req.workspace_mode.as_str(),
                "budget": req.budget,
                "routing": req.merged_routing(),
                "base_ref": req.base_ref,
                "base_commit": base_commit,
                "verification": req.verification.iter().map(|v| json!({"name": v.name, "required": v.required})).collect::<Vec<_>>(),
                "root_task_id": task_id,
                "depth": 0,
                "child_policy": req.child_policy.as_str(),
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
            command_record_tx(
                &tx,
                key,
                "create_task",
                Some(&task_id),
                &request_hash,
                json!({"task_id": task_id, "run_id": run_id, "event_seq": seq}),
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

    /// Tree-filtered event read for the sse `?root_task_id=`
    /// filter (§12.3). Membership is by the event's task row
    /// (join on `tasks.root_task_id`), not by payload, so
    /// slice-1-shaped events without tree fields in the
    /// payload are still included. Events with no task
    /// (kernel-global) are excluded: they belong to no tree.
    /// On a pre-v2 read-only DB every task is its own root,
    /// so the filter degrades to that task's events.
    pub fn events_after_root(
        &self,
        after_seq: i64,
        root_task_id: &str,
        limit: i64,
    ) -> StoreResult<Vec<EventRow>> {
        let conn = self.lock();
        let sql = if self.db_schema_version >= 2 {
            "SELECT e.* FROM events e JOIN tasks t ON t.id = e.task_id
             WHERE e.seq > ?1 AND t.root_task_id = ?2 ORDER BY e.seq LIMIT ?3"
        } else {
            "SELECT e.* FROM events e JOIN tasks t ON t.id = e.task_id
             WHERE e.seq > ?1 AND t.id = ?2 ORDER BY e.seq LIMIT ?3"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(params![after_seq, root_task_id, limit], event_from_row)?;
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
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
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
            "started_at_ms": started,
            "finished_at_ms": finished,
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
        self.release_child_budget_on_terminal_tx(&tx, &run.task_id, new_status)?;
        if new_status == "cancelled" {
            // A wait_children park tool call on a cancelled run
            // is denied, never left waiting/interrupted_unknown:
            // its outcome is known (the wait was cancelled).
            tx.execute(
                "UPDATE tool_calls SET status = 'denied', finished_at_ms = ?1
                 WHERE run_id = ?2 AND status = 'waiting'",
                params![now, run_id],
            )?;
        }
        let updated = get_run_tx(&tx, run_id)?.expect("exists");
        tx.commit()?;
        Ok(updated)
    }

    /// Slice 2 §8.1: a child reaching `succeeded_*` or
    /// `cancelled` returns its unused allocation to the
    /// parent in the same transaction as the transition.
    /// `failed` / `failed_verification` deliberately keep the
    /// allocation held: the parent may resume/top up the
    /// child, and releasing would let the remainder be spent
    /// twice. The executor releases explicitly when it
    /// abandons a failed child.
    pub(crate) fn release_child_budget_on_terminal_tx(
        &self,
        tx: &Transaction,
        task_id: &str,
        new_status: &str,
    ) -> StoreResult<()> {
        if !matches!(
            new_status,
            "succeeded_verified" | "succeeded_unverified" | "cancelled"
        ) {
            return Ok(());
        }
        if self.db_schema_version < 2 {
            return Ok(());
        }
        if let Some(task) = get_task_tx(tx, task_id)? {
            if task.parent_task_id.is_some() {
                crate::child_store::release_budget_tx(self, tx, &task, "child_terminal", "kernel")?;
            }
        }
        Ok(())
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
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        tx.execute(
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
        // Slice 2 §8.2: consumption rides the checkpoint
        // persistence. The executor's task-cumulative usage
        // syncs into the budget reservation in the same
        // transaction, so tree totals never lag a checkpoint
        // and a crash cannot double-spend.
        if let Some(usage_json) = usage_json {
            if self.db_schema_version >= 2 {
                if let Some(consumption) = BudgetConsumption::from_usage_json(usage_json) {
                    if let Some(run) = get_run_tx(&tx, run_id)? {
                        if let Some(task) = get_task_tx(&tx, &run.task_id)? {
                            crate::child_store::record_consumption_tx(
                                self,
                                &tx,
                                &task,
                                &consumption,
                            )?;
                        }
                    }
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn save_checkpoint(
        &self,
        run_id: &str,
        task_id: &str,
        session_json: &str,
    ) -> StoreResult<i64> {
        self.ensure_writable()?;
        let redacted = self.redactor.redact(session_json);
        let mut conn = self.lock_writable()?;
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

    /// Load a checkpoint, verifying the stored sha256 (M16).
    /// A mismatch is a typed `CheckpointCorrupt` error: callers
    /// must surface needs_attention, never silently start a
    /// fresh session over lost history.
    pub fn load_checkpoint(&self, run_id: &str) -> StoreResult<Option<String>> {
        let conn = self.lock();
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT session_json, session_sha256 FROM run_checkpoints WHERE run_id = ?1",
                params![run_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((session_json, recorded_sha)) => {
                verify_checkpoint_sha(run_id, &session_json, &recorded_sha)?;
                Ok(Some(session_json))
            }
        }
    }
}

fn verify_checkpoint_sha(run_id: &str, session_json: &str, recorded_sha: &str) -> StoreResult<()> {
    let actual = sha256_hex(session_json.as_bytes());
    if actual != recorded_sha {
        return Err(StoreError::CheckpointCorrupt {
            run_id: run_id.to_string(),
            detail: format!("session_sha256 mismatch (recorded {recorded_sha}, actual {actual})"),
        });
    }
    Ok(())
}

pub(crate) fn derive_task_status(run_status: &str) -> &str {
    match run_status {
        "queued" => "queued",
        "preparing" | "running" | "verifying" => "running",
        "waiting_approval" => "waiting_approval",
        "waiting_children" => "waiting_children",
        "interrupted" | "needs_attention" => "needs_attention",
        other => other,
    }
}

pub(crate) fn get_task_tx(tx: &Transaction, id: &str) -> StoreResult<Option<TaskRow>> {
    Ok(tx
        .query_row(
            "SELECT * FROM tasks WHERE id = ?1",
            params![id],
            task_from_row,
        )
        .optional()?)
}

pub(crate) fn get_run_tx(tx: &Transaction, id: &str) -> StoreResult<Option<RunRow>> {
    Ok(tx
        .query_row(
            "SELECT * FROM runs WHERE id = ?1",
            params![id],
            run_from_row,
        )
        .optional()?)
}

/// Writing-capacity bucket for a run (M14). Worktree runs cap
/// per repo; existing-checkout and shared-workspace runs are
/// exclusive per canonical workspace path — two writers in one
/// checkout is the one-writer violation regardless of repo cap.
/// Read-only runs take no bucket.
#[derive(Debug, Clone, PartialEq, Eq)]
enum WritingBucket {
    Repo(String),
    Workspace(String),
}

fn canonical_path_key(path: &str) -> String {
    std::fs::canonicalize(path)
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| path.to_string())
}

fn writing_bucket(
    workspace_mode: &str,
    repo_key: Option<&str>,
    repo_path: Option<&str>,
    workspace_path: Option<&str>,
) -> Option<(WritingBucket, usize)> {
    // (bucket, limit) with limit usize::MAX meaning "caller's
    // per-repo cap".
    match workspace_mode {
        "read_only_shared" => None,
        "existing_checkout" => {
            let path = workspace_path.or(repo_path)?;
            Some((WritingBucket::Workspace(canonical_path_key(path)), 1))
        }
        _ => match repo_key {
            Some(key) => Some((WritingBucket::Repo(key.to_string()), usize::MAX)),
            // Worktree mode without git = shared workspace:
            // exclusive per canonical path.
            None => {
                let path = workspace_path.or(repo_path)?;
                Some((WritingBucket::Workspace(canonical_path_key(path)), 1))
            }
        },
    }
}

/// Buckets occupied by currently active writing runs
/// (preparing/running/verifying), excluding one run.
fn active_writing_buckets_tx(
    tx: &Transaction,
    exclude_run_id: Option<&str>,
) -> StoreResult<Vec<WritingBucket>> {
    let mut stmt = tx.prepare(
        "SELECT r.id, r.workspace_path, t.workspace_mode, t.repo_key, t.repo_path
         FROM runs r JOIN tasks t ON t.id = r.task_id
         WHERE r.status IN ('preparing','running','verifying')",
    )?;
    let rows: Vec<(
        String,
        Option<String>,
        String,
        Option<String>,
        Option<String>,
    )> = stmt
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })?
        .collect::<std::result::Result<_, _>>()?;
    drop(stmt);
    let mut buckets = Vec::new();
    for (run_id, workspace_path, mode, repo_key, repo_path) in rows {
        if Some(run_id.as_str()) == exclude_run_id {
            continue;
        }
        if let Some((bucket, _)) = writing_bucket(
            &mode,
            repo_key.as_deref(),
            repo_path.as_deref(),
            workspace_path.as_deref(),
        ) {
            buckets.push(bucket);
        }
    }
    Ok(buckets)
}

/// Approved waiting-approval runs in waiting order, each with
/// whether its writing bucket currently has room
/// (bucket-admissible). A bucket-admissible approved run is
/// queued only on the global cap (or on its executor's next
/// admission poll) and holds priority for the next global /
/// bucket slot; a bucket-blocked approved run holds no such
/// reservation, so unrelated claimable work proceeds instead
/// of head-of-line blocking behind its full bucket
/// (rereview3 verdict 4). Same approved definition as
/// `approved_waiting_approval_run_ids`, evaluated inside the
/// caller's transaction so claim/admission races cannot
/// slip a slot past the reservation.
fn approved_waiting_priority_tx(
    tx: &Transaction,
    max_writing_per_repo: usize,
    occupied: &[WritingBucket],
) -> StoreResult<Vec<(String, bool)>> {
    let mut stmt = tx.prepare(
        "SELECT r.id, r.workspace_path, t.workspace_mode, t.repo_key, t.repo_path
         FROM runs r JOIN tasks t ON t.id = r.task_id
         WHERE r.status = 'waiting_approval' AND r.cancel_requested = 0
           AND EXISTS (SELECT 1 FROM approvals a
                       WHERE a.run_id = r.id AND a.status = 'approved')
           AND NOT EXISTS (SELECT 1 FROM approvals a
                           WHERE a.run_id = r.id AND a.status = 'pending')
         ORDER BY r.created_at_ms, r.rowid",
    )?;
    let rows: Vec<(
        String,
        Option<String>,
        String,
        Option<String>,
        Option<String>,
    )> = stmt
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })?
        .collect::<std::result::Result<_, _>>()?;
    drop(stmt);
    let mut out = Vec::new();
    for (run_id, workspace_path, mode, repo_key, repo_path) in rows {
        let bucket_admissible = match writing_bucket(
            &mode,
            repo_key.as_deref(),
            repo_path.as_deref(),
            workspace_path.as_deref(),
        ) {
            None => true,
            Some((bucket, limit)) => {
                let limit = if limit == usize::MAX {
                    max_writing_per_repo
                } else {
                    limit
                };
                occupied.iter().filter(|b| *b == &bucket).count() < limit
            }
        };
        out.push((run_id, bucket_admissible));
    }
    Ok(out)
}

impl KernelStore {
    /// Cancel every pending approval for a run inside `tx`,
    /// marking its tool call denied, with one event per approval
    /// (H9). Returns how many were cancelled.
    pub(crate) fn cancel_pending_approvals_tx(
        &self,
        tx: &Transaction,
        run: &RunRow,
    ) -> StoreResult<usize> {
        let pending: Vec<(String, Option<String>)> = {
            let mut stmt = tx.prepare(
                "SELECT id, tool_call_id FROM approvals WHERE run_id = ?1 AND status = 'pending'",
            )?;
            let rows = stmt.query_map(params![run.id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
            })?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let now = now_ms();
        for (approval_id, tool_call_id) in &pending {
            tx.execute(
                "UPDATE approvals SET status = 'cancelled', decided_at_ms = ?1 WHERE id = ?2 AND status = 'pending'",
                params![now, approval_id],
            )?;
            if let Some(tool_call_id) = tool_call_id {
                tx.execute(
                    "UPDATE tool_calls SET status = 'denied', finished_at_ms = ?1
                     WHERE id = ?2 AND status = 'awaiting_approval'",
                    params![now, tool_call_id],
                )?;
            }
            self.append_event_tx(
                tx,
                Some(&run.task_id),
                Some(&run.id),
                "approval.cancelled",
                "kernel",
                None,
                json!({"approval_id": approval_id, "reason": "run cancelled"}),
            )?;
        }
        Ok(pending.len())
    }

    /// Transition a run inside an open transaction (status +
    /// derived task status + event). Caller has already checked
    /// the transition is legal for the run's current status.
    pub(crate) fn transition_run_tx(
        &self,
        tx: &Transaction,
        run: &RunRow,
        new_status: &str,
        actor_kind: &str,
        reason: &str,
        extra: Value,
    ) -> StoreResult<()> {
        let now = now_ms();
        let finished = if run_is_terminal(new_status) {
            Some(now)
        } else {
            run.finished_at_ms
        };
        tx.execute(
            "UPDATE runs SET status = ?1, finished_at_ms = ?2 WHERE id = ?3",
            params![new_status, finished, run.id],
        )?;
        tx.execute(
            "UPDATE tasks SET status = ?1, updated_at_ms = ?2, completed_at_ms = ?3 WHERE id = ?4",
            params![
                derive_task_status(new_status),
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
            "started_at_ms": run.started_at_ms,
            "finished_at_ms": finished,
        });
        if let (Some(obj), Some(extra_obj)) = (payload.as_object_mut(), extra.as_object()) {
            for (k, v) in extra_obj {
                obj.insert(k.clone(), v.clone());
            }
        }
        self.append_event_tx(
            tx,
            Some(&run.task_id),
            Some(&run.id),
            kind,
            actor_kind,
            None,
            payload,
        )?;
        self.release_child_budget_on_terminal_tx(tx, &run.task_id, new_status)?;
        if new_status == "cancelled" {
            tx.execute(
                "UPDATE tool_calls SET status = 'denied', finished_at_ms = ?1
                 WHERE run_id = ?2 AND status = 'waiting'",
                params![now, run.id],
            )?;
        }
        Ok(())
    }

    /// Reconcile runs whose cancel was requested but whose
    /// transition never landed (legacy rows, crash windows):
    /// queued/waiting_approval/needs_attention/interrupted runs
    /// with cancel_requested set become cancelled, pending
    /// approvals cancelled with them (H9). Active runs are left
    /// to their executor. Called from boot recovery and from
    /// every claim; the scheduler may also call it directly.
    fn reconcile_cancel_requested_tx(&self, tx: &Transaction) -> StoreResult<Vec<String>> {
        let stuck: Vec<RunRow> = {
            let mut stmt = tx.prepare(
                "SELECT * FROM runs WHERE cancel_requested = 1
                   AND status IN ('queued','waiting_approval','waiting_children','needs_attention','interrupted')
                 ORDER BY created_at_ms",
            )?;
            let rows = stmt.query_map([], run_from_row)?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let mut reconciled = Vec::new();
        for run in &stuck {
            self.cancel_pending_approvals_tx(tx, run)?;
            self.transition_run_tx(
                tx,
                run,
                "cancelled",
                "kernel",
                "cancel requested; reconciled",
                json!({}),
            )?;
            reconciled.push(run.id.clone());
        }
        Ok(reconciled)
    }

    pub fn reconcile_cancel_requested(&self) -> StoreResult<Vec<String>> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let reconciled = self.reconcile_cancel_requested_tx(&tx)?;
        tx.commit()?;
        Ok(reconciled)
    }

    /// Whether a writing slot is available for this run under
    /// the per-repo cap / workspace exclusivity rules (M14).
    /// The executor checks this before transitioning a
    /// waiting_approval run back to running, so an approval
    /// burst cannot exceed the writing limits that claim
    /// enforces; if unavailable it should keep parking (or park
    /// in needs_attention with the reason) rather than run.
    pub fn writing_slot_available(
        &self,
        run_id: &str,
        max_writing_per_repo: usize,
    ) -> StoreResult<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let run = get_run_tx(&tx, run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
        let task = get_task_tx(&tx, &run.task_id)?
            .ok_or_else(|| StoreError::NotFound(run.task_id.clone()))?;
        let Some((bucket, limit)) = writing_bucket(
            &task.workspace_mode,
            task.repo_key.as_deref(),
            task.repo_path.as_deref(),
            run.workspace_path.as_deref(),
        ) else {
            return Ok(true);
        };
        let limit = if limit == usize::MAX {
            max_writing_per_repo
        } else {
            limit
        };
        let occupied = active_writing_buckets_tx(&tx, Some(run_id))?
            .iter()
            .filter(|b| *b == &bucket)
            .count();
        Ok(occupied < limit)
    }

    /// Count of active writing runs in this run's bucket
    /// (excluding itself), for health/diagnostics.
    pub fn writing_active_count(&self, run_id: &str) -> StoreResult<i64> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        let run = get_run_tx(&tx, run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
        let task = get_task_tx(&tx, &run.task_id)?
            .ok_or_else(|| StoreError::NotFound(run.task_id.clone()))?;
        let Some((bucket, _)) = writing_bucket(
            &task.workspace_mode,
            task.repo_key.as_deref(),
            task.repo_path.as_deref(),
            run.workspace_path.as_deref(),
        ) else {
            return Ok(0);
        };
        Ok(active_writing_buckets_tx(&tx, Some(run_id))?
            .iter()
            .filter(|b| *b == &bucket)
            .count() as i64)
    }

    /// Atomically re-acquire admission for a waiting-approval
    /// run (verdict 3 / H10): global `max_concurrent_runs` and
    /// the per-repo / exclusive-workspace writing bucket are
    /// checked and the transition to `target_status`
    /// (preparing/running/verifying) commits in ONE
    /// transaction, adopting boot_id/worker/lease/heartbeat in
    /// the same transaction (H8). Approved waiting runs hold
    /// FIFO admission priority while bucket-admissible;
    /// bucket-blocked approved runs reserve nothing
    /// (rereview3 verdict 4). Check-then-transition in
    /// separate store calls let two approved same-bucket runs
    /// both run; this is the only re-entry path. When a cap is
    /// full the run stays `waiting_approval` (`Queued`) and the
    /// caller polls — queued re-entry waits, never
    /// over-admits. A run already in an active status already
    /// holds its slot and is re-adopted in place.
    #[allow(clippy::too_many_arguments)]
    pub fn try_admit_run(
        &self,
        run_id: &str,
        target_status: &str,
        worker_id: &str,
        boot_id: &str,
        lease_ms: i64,
        max_concurrent_runs: usize,
        max_writing_per_repo: usize,
        reason: &str,
    ) -> StoreResult<Admission> {
        self.ensure_writable()?;
        if !matches!(target_status, "preparing" | "running" | "verifying") {
            return Err(StoreError::Validation(format!(
                "admission target must be preparing/running/verifying (got {target_status})"
            )));
        }
        if max_concurrent_runs == 0 || max_writing_per_repo == 0 {
            return Err(StoreError::Validation(
                "admission caps must be >= 1 (max_concurrent_runs and max_concurrent_writing_runs_per_repo)"
                    .to_string(),
            ));
        }
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        self.reconcile_cancel_requested_tx(&tx)?;
        let run = get_run_tx(&tx, run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
        if run.cancel_requested || run.status == "cancelled" {
            tx.commit()?;
            return Ok(Admission::Cancelled);
        }
        if run_is_terminal(&run.status) {
            tx.commit()?;
            return Ok(Admission::Terminal(run.status));
        }
        let already_active = matches!(run.status.as_str(), "preparing" | "running" | "verifying");
        // Slice 2 §9.3: waiting_children parents re-enter
        // through the same admission as waiting_approval —
        // park released every slot, re-entry re-acquires
        // global + writing bucket + per-tree share atomically.
        if !already_active
            && !matches!(run.status.as_str(), "waiting_approval" | "waiting_children")
        {
            return Err(StoreError::InvalidTransition(format!(
                "run {run_id} is {}; only waiting_approval/waiting_children runs re-enter through admission",
                run.status
            )));
        }
        if !already_active {
            let active: i64 = tx.query_row(
                "SELECT COUNT(*) FROM runs
                 WHERE status IN ('preparing','running','verifying') AND id != ?1",
                params![run_id],
                |row| row.get(0),
            )?;
            if active as usize >= max_concurrent_runs {
                tx.commit()?;
                return Ok(Admission::Queued {
                    reason: format!(
                        "global max_concurrent_runs {max_concurrent_runs} reached ({active} active)"
                    ),
                });
            }
            let task = get_task_tx(&tx, &run.task_id)?
                .ok_or_else(|| StoreError::NotFound(run.task_id.clone()))?;
            // Per-tree share (§9.3): a tree at its cap queues
            // its re-entry; unrelated trees are unaffected
            // (claim skips tree-capped candidates the same way).
            if let Some(tree_cap) = self.kernel_config().max_concurrent_runs_per_tree {
                let tree_active: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM runs r JOIN tasks t ON t.id = r.task_id
                     WHERE t.root_task_id = ?1 AND r.id != ?2
                       AND r.status IN ('preparing','running','verifying')",
                    params![task.root_task_id, run_id],
                    |row| row.get(0),
                )?;
                if tree_active as usize >= tree_cap {
                    tx.commit()?;
                    return Ok(Admission::Queued {
                        reason: format!(
                            "per-tree max_concurrent_runs_per_tree {tree_cap} reached ({tree_active} active in tree)"
                        ),
                    });
                }
            }
            if let Some((bucket, limit)) = writing_bucket(
                &task.workspace_mode,
                task.repo_key.as_deref(),
                task.repo_path.as_deref(),
                run.workspace_path.as_deref(),
            ) {
                let limit = if limit == usize::MAX {
                    max_writing_per_repo
                } else {
                    limit
                };
                let occupied = active_writing_buckets_tx(&tx, Some(run_id))?
                    .iter()
                    .filter(|b| *b == &bucket)
                    .count();
                if occupied >= limit {
                    tx.commit()?;
                    return Ok(Admission::Queued {
                        reason: format!("writing bucket full ({occupied}/{limit} active writers)"),
                    });
                }
            }
            // Approved-waiting priority (rereview3 verdict 4):
            // a bucket-admissible approved run queued ahead of
            // this one (earlier in waiting order, or any such
            // run when this admission is not itself an approved
            // re-entry — pending adoption) reserves the next
            // global/bucket slot. Bucket-blocked approved runs
            // reserve nothing, so unrelated admission proceeds
            // while their bucket is full; when the bucket frees
            // they become bucket-admissible and this check
            // gives them the next slot ahead of queued work.
            let occupied = active_writing_buckets_tx(&tx, Some(run_id))?;
            let priority = approved_waiting_priority_tx(&tx, max_writing_per_repo, &occupied)?;
            let self_index = priority.iter().position(|(id, _)| id == run_id);
            let ahead = priority
                .iter()
                .enumerate()
                .any(|(index, (id, admissible))| {
                    *admissible && id != run_id && self_index.map(|own| index < own).unwrap_or(true)
                });
            if ahead {
                tx.commit()?;
                return Ok(Admission::Queued {
                    reason: "approved waiting-approval run ahead in admission priority".to_string(),
                });
            }
        }
        let now = now_ms();
        tx.execute(
            "UPDATE runs SET worker_id = ?1, boot_id = ?2,
               lease_expires_at_ms = ?3, heartbeat_at_ms = ?4,
               started_at_ms = COALESCE(started_at_ms, ?4)
             WHERE id = ?5",
            params![worker_id, boot_id, now + lease_ms, now, run_id],
        )?;
        if run.status != target_status {
            self.transition_run_tx(
                &tx,
                &run,
                target_status,
                "kernel",
                reason,
                json!({
                    "admission": true,
                    "boot_id": boot_id,
                    "lease_expires_at_ms": now + lease_ms,
                }),
            )?;
        }
        let admitted = get_run_tx(&tx, run_id)?.expect("admitted run exists");
        tx.commit()?;
        Ok(Admission::Admitted(admitted))
    }

    /// Transactionally claim the next queued run honoring the
    /// global concurrency cap, the per-repo writing limit, and
    /// existing-checkout/shared-workspace exclusivity (M14).
    /// The global cap is checked inside the claim transaction:
    /// checking `active_run_count` in a separate call raced
    /// approval re-entry admission and could over-admit.
    /// Candidates are scanned in priority order in batches
    /// until one is claimable, so capped runs never
    /// head-of-line block claimable ones behind them. An
    /// approved waiting-approval run that is bucket-admissible
    /// reserves the next slot (claim returns None); a
    /// bucket-blocked one reserves nothing and unrelated
    /// candidates claim normally (rereview3 verdict 4).
    /// Returns None when nothing claimable.
    pub fn claim_next_run(
        &self,
        worker_id: &str,
        boot_id: &str,
        lease_ms: i64,
        max_concurrent_runs: usize,
        max_writing_per_repo: usize,
    ) -> StoreResult<Option<RunRow>> {
        self.ensure_writable()?;
        if max_concurrent_runs == 0 || max_writing_per_repo == 0 {
            return Err(StoreError::Validation(
                "claim caps must be >= 1 (max_concurrent_runs and max_concurrent_writing_runs_per_repo)"
                    .to_string(),
            ));
        }
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        self.reconcile_cancel_requested_tx(&tx)?;
        let active: i64 = tx.query_row(
            "SELECT COUNT(*) FROM runs WHERE status IN ('preparing','running','verifying')",
            [],
            |row| row.get(0),
        )?;
        if active as usize >= max_concurrent_runs {
            tx.commit()?;
            return Ok(None);
        }
        let occupied = active_writing_buckets_tx(&tx, None)?;
        // Approved-waiting priority (rereview3 verdict 4):
        // claim is blocked only while an approved waiting run
        // is bucket-admissible — queued on the global cap or
        // its admission poll — because any claim would take
        // the global (and possibly bucket) slot it is first in
        // line for. While every approved waiting run is
        // bucket-blocked, unrelated claimable candidates
        // proceed; candidates competing for a blocked bucket
        // are already skipped by the bucket count below. When
        // capacity frees, the approved run turns
        // bucket-admissible and this reservation hands it the
        // next slot ahead of queued work (no starvation).
        let priority = approved_waiting_priority_tx(&tx, max_writing_per_repo, &occupied)?;
        if priority.iter().any(|(_, admissible)| *admissible) {
            tx.commit()?;
            return Ok(None);
        }
        // Per-tree share (§9.3): active counts by root, read
        // inside the claim transaction. A tree-capped
        // candidate is skipped, never head-of-line blocking
        // unrelated trees behind it.
        let tree_cap = self.kernel_config().max_concurrent_runs_per_tree;
        let tree_active: std::collections::HashMap<String, i64> = if tree_cap.is_some() {
            let mut stmt = tx.prepare(
                "SELECT t.root_task_id, COUNT(*) FROM runs r JOIN tasks t ON t.id = r.task_id
                 WHERE r.status IN ('preparing','running','verifying')
                 GROUP BY t.root_task_id",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            rows.collect::<std::result::Result<_, _>>()?
        } else {
            std::collections::HashMap::new()
        };
        let mut offset: i64 = 0;
        loop {
            let candidates: Vec<(RunRow, String, Option<String>, Option<String>, String)> = {
                let mut stmt = tx.prepare(
                    "SELECT r.*, t.workspace_mode AS t_mode, t.repo_key AS t_repo_key, t.repo_path AS t_repo_path, t.root_task_id AS t_root
                     FROM runs r JOIN tasks t ON t.id = r.task_id
                     WHERE r.status = 'queued' AND r.cancel_requested = 0
                     ORDER BY r.priority DESC, r.created_at_ms ASC, r.rowid ASC LIMIT 64 OFFSET ?1",
                )?;
                let rows = stmt.query_map(params![offset], |row| {
                    Ok((
                        run_from_row(row)?,
                        row.get::<_, String>("t_mode")?,
                        row.get::<_, Option<String>>("t_repo_key")?,
                        row.get::<_, Option<String>>("t_repo_path")?,
                        row.get::<_, String>("t_root").unwrap_or_default(),
                    ))
                })?;
                rows.collect::<std::result::Result<_, _>>()?
            };
            if candidates.is_empty() {
                // Commit so cancel reconciliation above is not
                // rolled back with the empty claim.
                tx.commit()?;
                return Ok(None);
            }
            let batch_len = candidates.len() as i64;
            for (run, mode, repo_key, repo_path, root_task_id) in candidates {
                if let Some(tree_cap) = tree_cap {
                    let active_in_tree = tree_active.get(&root_task_id).copied().unwrap_or(0);
                    if active_in_tree as usize >= tree_cap {
                        continue;
                    }
                }
                if let Some((bucket, limit)) = writing_bucket(
                    &mode,
                    repo_key.as_deref(),
                    repo_path.as_deref(),
                    run.workspace_path.as_deref(),
                ) {
                    let limit = if limit == usize::MAX {
                        max_writing_per_repo
                    } else {
                        limit
                    };
                    let count = occupied.iter().filter(|b| *b == &bucket).count();
                    if count >= limit {
                        continue;
                    }
                }
                let now = now_ms();
                let changed = tx.execute(
                    "UPDATE runs SET status = 'preparing', worker_id = ?1, boot_id = ?2,
                       lease_expires_at_ms = ?3, heartbeat_at_ms = ?4, started_at_ms = COALESCE(started_at_ms, ?4)
                     WHERE id = ?5 AND status = 'queued' AND cancel_requested = 0",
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
                    json!({"boot_id": boot_id, "lease_expires_at_ms": now + lease_ms, "new_status": "preparing", "started_at_ms": now}),
                )?;
                let claimed = get_run_tx(&tx, &run.id)?.expect("claimed");
                tx.commit()?;
                return Ok(Some(claimed));
            }
            offset += batch_len;
        }
    }

    pub fn heartbeat(&self, run_id: &str, lease_ms: i64) -> StoreResult<()> {
        self.ensure_writable()?;
        let conn = self.lock_writable()?;
        let now = now_ms();
        conn.execute(
            "UPDATE runs SET heartbeat_at_ms = ?1, lease_expires_at_ms = ?2 WHERE id = ?3",
            params![now, now + lease_ms, run_id],
        )?;
        Ok(())
    }

    /// Heartbeat conditioned on boot + active status (H8): a
    /// zombie executor from a previous boot, or one whose run
    /// already left an active status, cannot extend the lease.
    /// Returns whether the heartbeat landed.
    pub fn heartbeat_for(&self, run_id: &str, boot_id: &str, lease_ms: i64) -> StoreResult<bool> {
        self.ensure_writable()?;
        let conn = self.lock_writable()?;
        let now = now_ms();
        let changed = conn.execute(
            "UPDATE runs SET heartbeat_at_ms = ?1, lease_expires_at_ms = ?2
             WHERE id = ?3 AND boot_id = ?4 AND status IN ('preparing','running','verifying','waiting_approval')",
            params![now, now + lease_ms, run_id, boot_id],
        )?;
        Ok(changed > 0)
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
        self.request_cancel_with_key(run_id, actor, None)
    }

    /// Cancel a run atomically (H9): flag, event, direct
    /// transition for queued/waiting_approval/needs_attention/
    /// interrupted runs, and pending-approval cancellation all
    /// commit in one transaction — no crash window leaves a
    /// flagged-but-queued run or a live approval on a cancelled
    /// run. Active runs get the flag + event; their executor
    /// performs the terminal transition. Duplicate cancel is
    /// idempotent: no second event. With an idempotency key
    /// (M11), replay returns the original outcome and a key
    /// reused for a different cancel conflicts.
    pub fn request_cancel_with_key(
        &self,
        run_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
    ) -> StoreResult<RunRow> {
        Ok(self
            .request_cancel_with_key_seq(run_id, actor, idempotency_key)?
            .0)
    }

    /// Cancel plus the seq of this command's own
    /// `run.cancel_requested` event (None for duplicate/
    /// terminal no-op cancels, which append nothing).
    pub fn request_cancel_with_key_seq(
        &self,
        run_id: &str,
        actor: &str,
        idempotency_key: Option<&str>,
    ) -> StoreResult<(RunRow, Option<i64>)> {
        self.ensure_writable()?;
        let request_hash = command_hash(&["cancel_run", run_id, actor]);
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        if let Some(key) = idempotency_key {
            if let Some(resp) = command_replay_tx(&tx, key, &request_hash)? {
                let run = get_run_tx(&tx, run_id)?
                    .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
                return Ok((run, resp["event_seq"].as_i64()));
            }
        }
        let run = get_run_tx(&tx, run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
        if run_is_terminal(&run.status) {
            if let Some(key) = idempotency_key {
                command_record_tx(
                    &tx,
                    key,
                    "cancel_run",
                    Some(run_id),
                    &request_hash,
                    json!({"run_id": run_id, "status": run.status}),
                )?;
                tx.commit()?;
            }
            return Ok((run, None));
        }
        if run.cancel_requested {
            // Duplicate cancel of an active run: already flagged
            // and evented; do not append a second event.
            if let Some(key) = idempotency_key {
                command_record_tx(
                    &tx,
                    key,
                    "cancel_run",
                    Some(run_id),
                    &request_hash,
                    json!({"run_id": run_id, "status": run.status}),
                )?;
                tx.commit()?;
            }
            return Ok((run, None));
        }
        tx.execute(
            "UPDATE runs SET cancel_requested = 1 WHERE id = ?1",
            params![run_id],
        )?;
        let seq = self.append_event_tx(
            &tx,
            Some(&run.task_id),
            Some(run_id),
            "run.cancel_requested",
            actor,
            None,
            json!({"previous_status": run.status}),
        )?;
        self.cancel_pending_approvals_tx(&tx, &run)?;
        let direct = matches!(
            run.status.as_str(),
            "queued" | "waiting_approval" | "waiting_children" | "needs_attention" | "interrupted"
        );
        if direct {
            self.transition_run_tx(
                &tx,
                &run,
                "cancelled",
                actor,
                "cancelled before executor finished",
                json!({}),
            )?;
        }
        let updated = get_run_tx(&tx, run_id)?.expect("exists");
        if let Some(key) = idempotency_key {
            command_record_tx(
                &tx,
                key,
                "cancel_run",
                Some(run_id),
                &request_hash,
                json!({"run_id": run_id, "status": updated.status, "event_seq": seq}),
            )?;
        }
        tx.commit()?;
        Ok((updated, Some(seq)))
    }

    /// Queue a human message for a run (M11): terminal runs
    /// reject, and an idempotency key makes a retried post
    /// return the original event seq instead of duplicating the
    /// message. Lookup happens before validation.
    pub fn message_run(
        &self,
        run_id: &str,
        message: &str,
        actor: &str,
        idempotency_key: Option<&str>,
    ) -> StoreResult<i64> {
        self.ensure_writable()?;
        let request_hash = command_hash(&["message_run", run_id, actor, message]);
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        if let Some(key) = idempotency_key {
            if let Some(resp) = command_replay_tx(&tx, key, &request_hash)? {
                return Ok(resp["event_seq"].as_i64().unwrap_or(0));
            }
        }
        let run = get_run_tx(&tx, run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
        if run_is_terminal(&run.status) {
            return Err(StoreError::InvalidTransition(format!(
                "run {run_id} is {} (terminal); resume it instead of messaging",
                run.status
            )));
        }
        let seq = self.append_event_tx(
            &tx,
            Some(&run.task_id),
            Some(run_id),
            "message.user",
            actor,
            None,
            json!({"content": message, "queued": true}),
        )?;
        if let Some(key) = idempotency_key {
            command_record_tx(
                &tx,
                key,
                "message_run",
                Some(run_id),
                &request_hash,
                json!({"run_id": run_id, "event_seq": seq}),
            )?;
        }
        tx.commit()?;
        Ok(seq)
    }

    pub fn queue_resume_run(
        &self,
        from_run_id: &str,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
    ) -> StoreResult<(RunRow, bool)> {
        self.queue_resume_run_with_options(from_run_id, idempotency_key, fresh_worktree, false)
    }

    /// Queue a retry/resume run linked to the previous run,
    /// copying checkpoint + worktree/branch by default
    /// (spec §7.4, §7.6), with the B4 status guard in the same
    /// transaction:
    /// - live source (queued/preparing/running/waiting_approval/
    ///   verifying) always rejects — resuming it would put two
    ///   executors in one worktree, force or not;
    /// - succeeded_verified / failed_verification reject unless
    ///   `force`;
    /// - interrupted / needs_attention / cancelled /
    ///   succeeded_unverified / failed are resumable;
    /// - any other live run of the same task rejects (double
    ///   resume, resume alongside a queued retry);
    /// - a live run holding the copied session_id rejects with
    ///   SessionConflict (H11).
    /// Rejection is InvalidTransition (409). Idempotency replay
    /// is checked before the guard. Cumulative usage carries to
    /// the new run so budgets are durable per task across runs.
    pub fn queue_resume_run_with_options(
        &self,
        from_run_id: &str,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
        force: bool,
    ) -> StoreResult<(RunRow, bool)> {
        let (run, replayed, _seq) = self.queue_resume_run_with_options_seq(
            from_run_id,
            idempotency_key,
            fresh_worktree,
            force,
        )?;
        Ok((run, replayed))
    }

    /// Resume plus the seq of this command's own
    /// `run.resumed` event (replay returns the original seq).
    pub fn queue_resume_run_with_options_seq(
        &self,
        from_run_id: &str,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
        force: bool,
    ) -> StoreResult<(RunRow, bool, Option<i64>)> {
        self.ensure_writable()?;
        let request_hash = command_hash(&[
            "resume_run",
            from_run_id,
            if fresh_worktree { "fresh" } else { "reuse" },
            if force { "force" } else { "noforce" },
        ]);
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        if let Some(key) = idempotency_key {
            if let Some(resp) = command_replay_tx(&tx, key, &request_hash)? {
                let run_id = resp["run_id"].as_str().unwrap_or_default();
                let run = get_run_tx(&tx, run_id)?
                    .ok_or_else(|| StoreError::NotFound(run_id.to_string()))?;
                return Ok((run, true, resp["event_seq"].as_i64()));
            }
        }
        let from = get_run_tx(&tx, from_run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {from_run_id}")))?;
        let result = self.queue_resume_tx(
            &tx,
            &from,
            fresh_worktree,
            force,
            idempotency_key,
            &request_hash,
        )?;
        tx.commit()?;
        Ok(result)
    }

    /// Queue-run-from-task path (POST /api/tasks/{id}/runs):
    /// same B4 guard as resume, plus `from_run_id` must belong
    /// to the task. Without `from_run_id`, resumes the task's
    /// latest run.
    pub fn queue_run_for_task(
        &self,
        task_id: &str,
        from_run_id: Option<&str>,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
        force: bool,
    ) -> StoreResult<(RunRow, bool)> {
        let (run, replayed, _seq) = self.queue_run_for_task_seq(
            task_id,
            from_run_id,
            idempotency_key,
            fresh_worktree,
            force,
        )?;
        Ok((run, replayed))
    }

    pub fn queue_run_for_task_seq(
        &self,
        task_id: &str,
        from_run_id: Option<&str>,
        idempotency_key: Option<&str>,
        fresh_worktree: bool,
        force: bool,
    ) -> StoreResult<(RunRow, bool, Option<i64>)> {
        self.ensure_writable()?;
        let request_hash = command_hash(&[
            "queue_run_for_task",
            task_id,
            from_run_id.unwrap_or(""),
            if fresh_worktree { "fresh" } else { "reuse" },
            if force { "force" } else { "noforce" },
        ]);
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        if let Some(key) = idempotency_key {
            if let Some(resp) = command_replay_tx(&tx, key, &request_hash)? {
                let run_id = resp["run_id"].as_str().unwrap_or_default();
                let run = get_run_tx(&tx, run_id)?
                    .ok_or_else(|| StoreError::NotFound(run_id.to_string()))?;
                return Ok((run, true, resp["event_seq"].as_i64()));
            }
        }
        let task = get_task_tx(&tx, task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {task_id}")))?;
        let from = match from_run_id {
            Some(run_id) => {
                let run = get_run_tx(&tx, run_id)?
                    .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
                if run.task_id != task.id {
                    return Err(StoreError::Validation(format!(
                        "from_run_id {run_id} does not belong to task {task_id}"
                    )));
                }
                run
            }
            None => tx
                .query_row(
                    "SELECT * FROM runs WHERE task_id = ?1 ORDER BY attempt_index DESC LIMIT 1",
                    params![task_id],
                    run_from_row,
                )
                .optional()?
                .ok_or_else(|| StoreError::NotFound(format!("task {task_id} has no runs")))?,
        };
        let result = self.queue_resume_tx(
            &tx,
            &from,
            fresh_worktree,
            force,
            idempotency_key,
            &request_hash,
        )?;
        tx.commit()?;
        Ok(result)
    }

    fn queue_resume_tx(
        &self,
        tx: &Transaction,
        from: &RunRow,
        fresh_worktree: bool,
        force: bool,
        idempotency_key: Option<&str>,
        request_hash: &str,
    ) -> StoreResult<(RunRow, bool, Option<i64>)> {
        if run_is_live(&from.status) {
            return Err(StoreError::InvalidTransition(format!(
                "run {} is {} (live); cannot resume a live run",
                from.id, from.status
            )));
        }
        if RUN_FORCE_RESUMABLE.contains(&from.status.as_str()) && !force {
            return Err(StoreError::InvalidTransition(format!(
                "run {} is {}; resuming it requires explicit force",
                from.id, from.status
            )));
        }
        if !RUN_RESUMABLE.contains(&from.status.as_str())
            && !RUN_FORCE_RESUMABLE.contains(&from.status.as_str())
        {
            return Err(StoreError::InvalidTransition(format!(
                "run {} is {}; status is not resumable",
                from.id, from.status
            )));
        }
        let other_live: Option<RunRow> = tx
            .query_row(
                "SELECT * FROM runs WHERE task_id = ?1 AND id != ?2
                   AND status IN ('queued','preparing','running','waiting_approval','waiting_children','verifying')
                 ORDER BY created_at_ms LIMIT 1",
                params![from.task_id, from.id],
                run_from_row,
            )
            .optional()?;
        if let Some(other) = other_live {
            return Err(StoreError::InvalidTransition(format!(
                "task {} already has live run {} ({}); cannot queue another",
                from.task_id, other.id, other.status
            )));
        }
        if let Some(session_id) = &from.session_id {
            if let Some(active) = live_run_for_session_tx(tx, session_id)? {
                return Err(session_conflict(session_id, &active));
            }
        }
        // Verify the checkpoint being copied (M16): corruption
        // must stop the resume, not propagate into the new run.
        let checkpoint: Option<(String, String)> = tx
            .query_row(
                "SELECT session_json, session_sha256 FROM run_checkpoints WHERE run_id = ?1",
                params![from.id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((session_json, recorded_sha)) = &checkpoint {
            verify_checkpoint_sha(&from.id, session_json, recorded_sha)?;
        }
        let next_attempt: i64 = tx.query_row(
            "SELECT COALESCE(MAX(attempt_index), -1) + 1 FROM runs WHERE task_id = ?1",
            params![from.task_id],
            |row| row.get(0),
        )?;
        // Slice 2 §8.1: a released child allocation must
        // still fit the parent remainder before resume
        // reactivates it; no fresh budget is minted.
        crate::child_store::reactivate_reservation_on_resume_tx(self, tx, &from.task_id)?;
        let run_id = new_id("run");
        let now = now_ms();
        tx.execute(
            "INSERT INTO runs(id, task_id, parent_run_id, resumed_from_run_id, attempt_index, status, priority, session_id, worktree_path, workspace_path, branch_name, base_commit, routing_json, budget_json, usage_json, created_at_ms)
             VALUES(?1, ?2, ?3, ?3, ?4, 'queued', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                run_id,
                from.task_id,
                from.id,
                next_attempt,
                from.priority,
                from.session_id,
                if fresh_worktree { None } else { from.worktree_path.clone() },
                if fresh_worktree { None } else { from.workspace_path.clone() },
                if fresh_worktree { None } else { from.branch_name.clone() },
                from.base_commit,
                from.routing_json,
                from.budget_json,
                from.usage_json,
                now
            ],
        )?;
        // Copy the checkpoint so the new run continues the session.
        tx.execute(
            "INSERT INTO run_checkpoints(run_id, session_json, session_sha256, last_event_seq, updated_at_ms)
             SELECT ?1, session_json, session_sha256, last_event_seq, ?2 FROM run_checkpoints WHERE run_id = ?3",
            params![run_id, now, from.id],
        )?;
        tx.execute(
            "UPDATE tasks SET status = 'queued', updated_at_ms = ?1, completed_at_ms = NULL WHERE id = ?2",
            params![now, from.task_id],
        )?;
        let seq = self.append_event_tx(
            tx,
            Some(&from.task_id),
            Some(&run_id),
            "run.resumed",
            "human",
            None,
            json!({
                    "resumed_from_run_id": from.id,
                    "attempt_index": next_attempt,
                    "fresh_worktree": fresh_worktree,
                    "force": force,
                    "provider_alias": serde_json::from_str::<Value>(&from.routing_json).ok().and_then(|r| r.get("provider").cloned()).unwrap_or(Value::Null),
                    "model_alias": serde_json::from_str::<Value>(&from.routing_json).ok().and_then(|r| r.get("model").cloned()).unwrap_or(Value::Null),
                    "budget": serde_json::from_str::<Value>(&from.budget_json).unwrap_or_else(|_| json!({})),
                }),
        )?;
        self.append_event_tx(
            tx,
            Some(&from.task_id),
            Some(&run_id),
            "run.queued",
            "kernel",
            None,
            json!({"attempt_index": next_attempt}),
        )?;
        if let Some(key) = idempotency_key {
            command_record_tx(
                tx,
                key,
                "resume_run",
                Some(&run_id),
                request_hash,
                json!({"run_id": run_id, "event_seq": seq}),
            )?;
        }
        let run = get_run_tx(tx, &run_id)?.expect("inserted");
        Ok((run, false, Some(seq)))
    }

    pub fn active_run_for_session(&self, session_id: &str) -> StoreResult<Option<RunRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM runs WHERE session_id = ?1 AND status IN ('queued','preparing','running','waiting_approval','waiting_children','verifying') ORDER BY created_at_ms DESC LIMIT 1",
                params![session_id],
                run_from_row,
            )
            .optional()?)
    }

    /// Latest run (any status) bound to a web session, for
    /// session-cache sync-from-checkpoint on load (M12).
    pub fn latest_run_for_session(&self, session_id: &str) -> StoreResult<Option<RunRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM runs WHERE session_id = ?1 ORDER BY created_at_ms DESC, rowid DESC LIMIT 1",
                params![session_id],
                run_from_row,
            )
            .optional()?)
    }

    /// Generic idempotency replay/record for commands whose
    /// effect lives outside a single store transaction
    /// (process kill/input, M11). Callers serialize keyed
    /// commands in-process; the record is the durable replay.
    pub fn command_replay(&self, key: &str, request_hash: &str) -> StoreResult<Option<Value>> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        command_replay_tx(&tx, key, request_hash)
    }

    pub fn command_record(
        &self,
        key: &str,
        kind: &str,
        target_id: Option<&str>,
        request_hash: &str,
        response: Value,
    ) -> StoreResult<()> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        command_record_tx(&tx, key, kind, target_id, request_hash, response)?;
        tx.commit()?;
        Ok(())
    }

    pub fn command_request_hash(parts: &[&str]) -> String {
        command_hash(parts)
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
        self.ensure_writable()?;
        let id = new_id("tool");
        let args_json = self.redactor.redact_value(arguments).to_string();
        let mut conn = self.lock_writable()?;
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
        self.ensure_writable()?;
        let now = now_ms();
        let mut conn = self.lock_writable()?;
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
        self.ensure_writable()?;
        let id = new_id("approval");
        let mut conn = self.lock_writable()?;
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
            json!({
                "approval_id": id,
                "kind": kind,
                "summary": summary,
                "tool_call_id": tool_call_id,
                "risk": detail.get("risk_class").and_then(|v| v.as_str()).unwrap_or(kind),
                "requested_scope": requested_scope,
                "expires_at_ms": expires_at_ms,
            }),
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

    /// Latest non-tool approval (`tool_call_id IS NULL`) for
    /// this run matching kind + requested scope + detail
    /// exactly, in any decidable/decided state. Restart reuse
    /// for approved-once prep/verification approvals: an
    /// approved decision is reused instead of re-parking and
    /// re-spending the human's answer, a pending one stays
    /// answerable under its original expiry, and a
    /// denied/expired one surfaces as that outcome instead of
    /// being re-asked fresh past its timeout. Cancelled
    /// approvals are not reused (the run was cancelled).
    pub fn reusable_non_tool_approval(
        &self,
        run_id: &str,
        kind: &str,
        requested_scope_json: &str,
        detail_json: &str,
    ) -> StoreResult<Option<ApprovalRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM approvals
                 WHERE run_id = ?1 AND tool_call_id IS NULL AND kind = ?2
                   AND requested_scope_json = ?3 AND detail_json = ?4
                   AND status IN ('pending','approved','denied','expired')
                 ORDER BY created_at_ms DESC, rowid DESC LIMIT 1",
                params![run_id, kind, requested_scope_json, detail_json],
                approval_from_row,
            )
            .optional()?)
    }

    /// All approvals recorded for a run, oldest first
    /// (diagnostics/tests: restart reuse must not mint a
    /// second approval for the same logical step).
    pub fn approvals_for_run(&self, run_id: &str) -> StoreResult<Vec<ApprovalRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT * FROM approvals WHERE run_id = ?1 ORDER BY created_at_ms, rowid")?;
        let rows = stmt.query_map(params![run_id], approval_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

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
        self.decide_approval_with_key(
            approval_id,
            approve,
            decided_by,
            note,
            grant_scope,
            grant_for,
            grant_expires_at_ms,
            None,
        )
    }

    /// Decide an approval (H2/H9/M11).
    ///
    /// - `grant_for` must be "once" | "run" | "task" |
    ///   "checkout"; anything else is a Validation error, not
    ///   a silent "once". "checkout" mints a task/run-NULL
    ///   checkout-scoped grant (capability+path) that covers
    ///   benign calls in that checkout across tasks/turns
    ///   until expiry/revoke (seam 5); it is only valid when
    ///   the requested scope is itself checkout-shaped.
    /// - Already approved/denied approvals return the existing
    ///   decision (idempotent re-decide, spec §7.10). Cancelled
    ///   approvals refuse with InvalidTransition, as does a
    ///   pending approval whose run is terminal or
    ///   cancel-requested (the approval is cancelled in the
    ///   same transaction) — a decision after cancel must never
    ///   mint a grant.
    /// - A decided grant scope must be a subset of the
    ///   requested scope (narrower or equal on every dimension
    ///   the request named; path may narrow to a subpath, cost
    ///   cap may only shrink). Wider scopes are Validation.
    /// - Run/task/checkout grants require a future expiry at
    ///   most 30 days out.
    /// - With an idempotency key, replay returns the original
    ///   decision and key reuse with a different decision
    ///   conflicts; lookup precedes validation.
    #[allow(clippy::too_many_arguments)]
    pub fn decide_approval_with_key(
        &self,
        approval_id: &str,
        approve: bool,
        decided_by: &str,
        note: Option<&str>,
        grant_scope: Option<GrantScope>,
        grant_for: &str,
        grant_expires_at_ms: Option<i64>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<ApprovalRow> {
        Ok(self
            .decide_approval_with_key_seq(
                approval_id,
                approve,
                decided_by,
                note,
                grant_scope,
                grant_for,
                grant_expires_at_ms,
                idempotency_key,
            )?
            .0)
    }

    /// Decide plus the seq of this command's own decision
    /// event (None for an already-decided no-op re-decide).
    #[allow(clippy::too_many_arguments)]
    pub fn decide_approval_with_key_seq(
        &self,
        approval_id: &str,
        approve: bool,
        decided_by: &str,
        note: Option<&str>,
        grant_scope: Option<GrantScope>,
        grant_for: &str,
        grant_expires_at_ms: Option<i64>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<(ApprovalRow, Option<i64>)> {
        self.ensure_writable()?;
        let scope_json = grant_scope
            .as_ref()
            .map(|s| serde_json::to_string(s).unwrap_or_default())
            .unwrap_or_default();
        // Grant expiry is server-computed per call (now + 24h
        // on the web/cli approve paths); excluding it from the
        // idempotency hash keeps a same-key retry replaying the
        // original decision instead of conflicting on a fresh
        // timestamp (B4, same rule as create).
        let request_hash = command_hash(&[
            "decide_approval",
            approval_id,
            if approve { "approve" } else { "deny" },
            decided_by,
            note.unwrap_or(""),
            &scope_json,
            grant_for,
        ]);
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        if let Some(key) = idempotency_key {
            if let Some(resp) = command_replay_tx(&tx, key, &request_hash)? {
                let approval = get_approval_tx(&tx, approval_id)?
                    .ok_or_else(|| StoreError::NotFound(format!("approval {approval_id}")))?;
                return Ok((approval, resp["event_seq"].as_i64()));
            }
        }
        if !matches!(grant_for, "once" | "run" | "task" | "checkout") {
            return Err(StoreError::Validation(format!(
                "invalid grant scope '{grant_for}'; expected once, run, task, or checkout"
            )));
        }
        let approval = get_approval_tx(&tx, approval_id)?
            .ok_or_else(|| StoreError::NotFound(format!("approval {approval_id}")))?;
        // Slice 2 §9.2: the parent agent is never an approver.
        // Agent-surface provenance (decided_by naming an agent,
        // the parent task/run, or any ancestor) is refused at
        // the store for descendant approvals, whatever surface
        // presents it. User surfaces derive decided_by from
        // auth (http/cli/human); kernel expiry passes "kernel".
        {
            let agent_surface = decided_by == "agent"
                || decided_by.starts_with("agent:")
                || decided_by.starts_with("agent/")
                || decided_by == "parent_agent";
            let ancestor_surface = match &approval.task_id {
                Some(task_id) => {
                    let mut cursor = get_task_tx(&tx, task_id)?;
                    let mut found = false;
                    while let Some(task) = cursor {
                        if task.parent_task_id.as_deref() == Some(decided_by)
                            || task.parent_run_id.as_deref() == Some(decided_by)
                        {
                            found = true;
                            break;
                        }
                        cursor = match &task.parent_task_id {
                            Some(parent_id) => get_task_tx(&tx, parent_id)?,
                            None => None,
                        };
                    }
                    found
                }
                None => false,
            };
            if agent_surface || ancestor_surface {
                return Err(StoreError::Validation(format!(
                    "agent_decide_refused: approvals bubble to the user; decided_by '{decided_by}' is an agent/ancestor surface and cannot decide approval {approval_id}"
                )));
            }
        }
        match approval.status.as_str() {
            "approved" | "denied" | "expired" => {
                if let Some(key) = idempotency_key {
                    command_record_tx(
                        &tx,
                        key,
                        "decide_approval",
                        Some(approval_id),
                        &request_hash,
                        json!({"approval_id": approval_id, "status": approval.status}),
                    )?;
                    tx.commit()?;
                }
                return Ok((approval, None));
            }
            "cancelled" => {
                return Err(StoreError::InvalidTransition(format!(
                    "approval {approval_id} was cancelled (run cancelled); it cannot be decided"
                )));
            }
            "pending" => {}
            other => {
                return Err(StoreError::InvalidTransition(format!(
                    "approval {approval_id} is {other}; it cannot be decided"
                )));
            }
        }
        let now = now_ms();
        if let Some(exp) = approval.expires_at_ms {
            if exp <= now {
                tx.execute(
                    "UPDATE approvals SET status = 'expired', decided_at_ms = ?1 WHERE id = ?2",
                    params![now, approval_id],
                )?;
                let seq = self.append_event_tx(
                    &tx,
                    approval.task_id.as_deref(),
                    approval.run_id.as_deref(),
                    "approval.expired",
                    "kernel",
                    None,
                    json!({"approval_id": approval_id}),
                )?;
                if let Some(key) = idempotency_key {
                    command_record_tx(
                        &tx,
                        key,
                        "decide_approval",
                        Some(approval_id),
                        &request_hash,
                        json!({"approval_id": approval_id, "status": "expired", "event_seq": seq}),
                    )?;
                }
                tx.commit()?;
                drop(conn);
                let approval = self
                    .get_approval(approval_id)?
                    .ok_or_else(|| StoreError::NotFound(approval_id.to_string()))?;
                return Ok((approval, Some(seq)));
            }
        }
        // Refuse decisions for terminal/cancel-requested runs
        // (H9): cancel the approval in the same transaction so
        // no grant can be minted for a dead run.
        if let Some(run_id) = &approval.run_id {
            if let Some(run) = get_run_tx(&tx, run_id)? {
                if run_is_terminal(&run.status) || run.cancel_requested {
                    self.cancel_pending_approvals_tx(&tx, &run)?;
                    tx.commit()?;
                    return Err(StoreError::InvalidTransition(format!(
                        "run {run_id} is {} {}; approval {approval_id} cancelled, decision refused",
                        run.status,
                        if run.cancel_requested {
                            "(cancel requested)"
                        } else {
                            ""
                        }
                    )));
                }
            }
        }
        if approve && grant_for != "once" && grant_scope.is_none() {
            return Err(StoreError::Validation(format!(
                "{grant_for} grant from approval requires an explicit grant scope"
            )));
        }
        if approve {
            if let Some(scope) = &grant_scope {
                validate_grant_scope(scope)?;
                let requested: GrantScope = serde_json::from_str(&approval.requested_scope_json)
                    .map_err(|e| {
                        StoreError::Other(anyhow!(
                            "approval {approval_id} requested_scope_json is corrupt: {e}"
                        ))
                    })?;
                validate_scope_subset(scope, &requested)?;
                if grant_for == "checkout" && !scope.is_checkout_scope() {
                    return Err(StoreError::Validation(
                        "checkout grant requires a checkout-shaped scope (capability + checkout path)"
                            .into(),
                    ));
                }
                if matches!(grant_for, "run" | "task" | "checkout") {
                    require_grant_expiry(
                        grant_expires_at_ms,
                        &format!("{grant_for} grant from approval"),
                    )?;
                }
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
        let mut minted_grant_id: Option<String> = None;
        if approve {
            if let Some(scope) = &grant_scope {
                if matches!(grant_for, "run" | "task" | "checkout") {
                    // Reuse an identical active checkout grant
                    // instead of stacking duplicates per turn.
                    let existing = if grant_for == "checkout" {
                        active_checkout_grant_tx(&tx, scope, now)?
                    } else {
                        None
                    };
                    if let Some(existing) = existing {
                        let existing = extend_checkout_grant_tx(
                            self,
                            &tx,
                            existing,
                            grant_expires_at_ms,
                            approval.task_id.as_deref(),
                            approval.run_id.as_deref(),
                        )?;
                        minted_grant_id = Some(existing.id);
                    } else {
                        let grant_id = new_id("grant");
                        tx.execute(
                            "INSERT INTO grants(id, task_id, run_id, scope_json, source, approval_id, expires_at_ms, created_at_ms)
                             VALUES(?1, ?2, ?3, ?4, 'approval', ?5, ?6, ?7)",
                            params![
                                grant_id,
                                if grant_for == "checkout" {
                                    None
                                } else {
                                    approval.task_id.clone()
                                },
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
                        self.append_event_tx(
                            &tx,
                            approval.task_id.as_deref(),
                            approval.run_id.as_deref(),
                            "grant.created",
                            "human",
                            Some(decided_by),
                            json!({
                                "grant_id": grant_id,
                                "approval_id": approval_id,
                                "grant_for": grant_for,
                                "source": "approval",
                                "scope": scope,
                                "expires_at_ms": grant_expires_at_ms,
                            }),
                        )?;
                        minted_grant_id = Some(grant_id);
                    }
                }
            }
        }
        if let Some(grant_id) = &minted_grant_id {
            // Persist minted *or reused* grant provenance on the
            // approval row in the decision transaction
            // (rereview3 verdict 2): a reused grant keeps its
            // original approval_id (or none), so approval-linked
            // grant lookup cannot distinguish reuse from
            // approve-once; this column can.
            tx.execute(
                "UPDATE approvals SET grant_id = ?1 WHERE id = ?2",
                params![grant_id, approval_id],
            )?;
        }
        let seq = self.append_event_tx(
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
            json!({"approval_id": approval_id, "grant_for": grant_for, "grant_id": minted_grant_id, "note": note}),
        )?;
        if let Some(key) = idempotency_key {
            command_record_tx(
                &tx,
                key,
                "decide_approval",
                Some(approval_id),
                &request_hash,
                json!({"approval_id": approval_id, "status": status, "event_seq": seq}),
            )?;
        }
        tx.commit()?;
        drop(conn);
        let approval = self
            .get_approval(approval_id)?
            .ok_or_else(|| StoreError::NotFound(approval_id.to_string()))?;
        Ok((approval, Some(seq)))
    }

    /// Mint a grant directly (H2). The grant must bind to a
    /// task (run_id None = task grant) or a run, carry a
    /// non-degenerate scope, and expire in the future.
    pub fn create_grant(
        &self,
        task_id: &str,
        run_id: Option<&str>,
        scope: &GrantScope,
        source: &str,
        expires_at_ms: Option<i64>,
    ) -> StoreResult<GrantRow> {
        self.ensure_writable()?;
        validate_grant_scope(scope)?;
        let expires = require_grant_expiry(
            expires_at_ms,
            if run_id.is_some() {
                "run grant"
            } else {
                "task grant"
            },
        )?;
        let id = new_id("grant");
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        if get_task_tx(&tx, task_id)?.is_none() {
            return Err(StoreError::NotFound(format!("task {task_id}")));
        }
        if let Some(run_id) = run_id {
            let run = get_run_tx(&tx, run_id)?
                .ok_or_else(|| StoreError::NotFound(format!("run {run_id}")))?;
            if run.task_id != task_id {
                return Err(StoreError::Validation(format!(
                    "run {run_id} does not belong to task {task_id}"
                )));
            }
        }
        tx.execute(
            "INSERT INTO grants(id, task_id, run_id, scope_json, source, expires_at_ms, created_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                if scope.is_checkout_scope() {
                    None
                } else {
                    Some(task_id)
                },
                if scope.is_checkout_scope() {
                    None
                } else {
                    run_id
                },
                serde_json::to_string(scope).unwrap_or_else(|_| "{}".into()),
                source,
                expires,
                now_ms()
            ],
        )?;
        self.append_event_tx(
            &tx,
            Some(task_id),
            run_id,
            "grant.created",
            "human",
            None,
            json!({"grant_id": id, "scope": scope, "source": source, "expires_at_ms": expires}),
        )?;
        let grant = get_grant_tx(&tx, &id)?.expect("inserted");
        tx.commit()?;
        Ok(grant)
    }

    /// Mint or reuse the checkout-scoped grant for an explicit
    /// recorded approval mode (`harness ui --yes`, cli
    /// grant-at-create flag): task/run NULL, expiring,
    /// revocable, evented. Returns (grant, minted).
    pub fn ensure_checkout_grant(
        &self,
        scope: &GrantScope,
        source: &str,
        expires_at_ms: Option<i64>,
    ) -> StoreResult<(GrantRow, bool)> {
        self.ensure_writable()?;
        validate_grant_scope(scope)?;
        if !scope.is_checkout_scope() {
            return Err(StoreError::Validation(
                "checkout grant requires a checkout-shaped scope (capability + checkout path)"
                    .into(),
            ));
        }
        let expires = require_grant_expiry(expires_at_ms, "checkout grant")?;
        let now = now_ms();
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        if let Some(existing) = active_checkout_grant_tx(&tx, scope, now)? {
            let existing =
                extend_checkout_grant_tx(self, &tx, existing, Some(expires), None, None)?;
            tx.commit()?;
            return Ok((existing, false));
        }
        let id = new_id("grant");
        tx.execute(
            "INSERT INTO grants(id, task_id, run_id, scope_json, source, expires_at_ms, created_at_ms)
             VALUES(?1, NULL, NULL, ?2, ?3, ?4, ?5)",
            params![
                id,
                serde_json::to_string(scope).unwrap_or_else(|_| "{}".into()),
                source,
                expires,
                now
            ],
        )?;
        self.append_event_tx(
            &tx,
            None,
            None,
            "grant.created",
            "human",
            None,
            json!({
                "grant_id": id,
                "scope": scope,
                "source": source,
                "grant_for": "checkout",
                "expires_at_ms": expires,
            }),
        )?;
        let grant = get_grant_tx(&tx, &id)?.expect("inserted");
        tx.commit()?;
        Ok((grant, true))
    }

    /// Active checkout grant covering `checkout` for
    /// `capability`, if any (web turn approval-mode surfacing).
    pub fn active_checkout_grant(
        &self,
        capability: &str,
        checkout: &Path,
    ) -> StoreResult<Option<GrantRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM grants WHERE task_id IS NULL AND run_id IS NULL AND revoked_at_ms IS NULL ORDER BY created_at_ms",
        )?;
        let rows = stmt.query_map([], grant_from_row)?;
        let now = now_ms();
        for row in rows {
            let grant = row?;
            if grant.is_enforceable(now)
                && grant.scope.is_checkout_scope()
                && grant.scope.capability.as_deref() == Some(capability)
                && grant
                    .scope
                    .path
                    .as_deref()
                    .map(|path| {
                        let bound = Path::new(path);
                        checkout == bound || checkout.starts_with(bound)
                    })
                    .unwrap_or(false)
            {
                return Ok(Some(grant));
            }
        }
        Ok(None)
    }

    pub fn get_grant(&self, grant_id: &str) -> StoreResult<Option<GrantRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM grants WHERE id = ?1",
                params![grant_id],
                grant_from_row,
            )
            .optional()?)
    }

    /// Grants applying to a run: task/run-bound grants plus
    /// checkout-scoped grants (task/run NULL) whose path covers
    /// this task's repo — those are the grants that persist
    /// across web turns for the same checkout (seam 5).
    pub fn grants_for(&self, task_id: &str, run_id: &str) -> StoreResult<Vec<GrantRow>> {
        let conn = self.lock();
        let repo_path: Option<String> = conn
            .query_row(
                "SELECT repo_path FROM tasks WHERE id = ?1",
                params![task_id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let repo_canonical = repo_path.as_deref().map(|repo| {
            Path::new(repo)
                .canonicalize()
                .unwrap_or_else(|_| PathBuf::from(repo))
        });
        let mut stmt = conn.prepare(
            "SELECT * FROM grants WHERE (task_id = ?1 AND (run_id IS NULL OR run_id = ?2))
                OR (task_id IS NULL AND run_id IS NULL)
             ORDER BY created_at_ms",
        )?;
        let rows = stmt.query_map(params![task_id, run_id], grant_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            let grant = row?;
            if grant.task_id.is_none() {
                // Checkout grant: only when it covers this
                // task's checkout (never leak other checkouts'
                // grants into a run's grant list).
                let covers = match (&repo_canonical, grant.scope.path.as_deref()) {
                    (Some(repo), Some(path)) if grant.scope.is_checkout_scope() => {
                        let bound = Path::new(path);
                        repo.as_path() == bound || repo.starts_with(bound)
                    }
                    _ => false,
                };
                if !covers {
                    continue;
                }
            }
            out.push(grant);
        }
        // Slice 2 §9.1: an inherited grant is void when its
        // source chain is revoked/expired. Revocation cascades
        // eagerly; expiry is rechecked here at use time.
        if self.db_schema_version >= 2 {
            let now = now_ms();
            let mut filtered = Vec::new();
            for grant in out {
                if grant.inherited_from_grant_id.is_some() {
                    if !crate::child_store::grant_source_chain_live_tx(&conn, &grant, now)? {
                        continue;
                    }
                }
                filtered.push(grant);
            }
            return Ok(filtered);
        }
        Ok(out)
    }

    /// All grants, newest last (checkout grants included, for
    /// list/revoke surfaces without a task/run context).
    pub fn list_grants(&self, limit: i64) -> StoreResult<Vec<GrantRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare("SELECT * FROM grants ORDER BY created_at_ms DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit.clamp(1, 1000)], grant_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out.reverse();
        Ok(out)
    }

    /// Revoke a grant, appending a `grant.revoked` event in the
    /// same transaction. Idempotent: revoking an already-revoked
    /// grant returns false and appends nothing.
    pub fn revoke_grant(&self, grant_id: &str) -> StoreResult<bool> {
        Ok(self.revoke_grant_seq(grant_id)?.0)
    }

    /// Revoke plus the seq of this command's own
    /// `grant.revoked` event (None when nothing was revoked).
    pub fn revoke_grant_seq(&self, grant_id: &str) -> StoreResult<(bool, Option<i64>)> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let grant = get_grant_tx(&tx, grant_id)?;
        let Some(grant) = grant else {
            return Ok((false, None));
        };
        if grant.revoked_at_ms.is_some() {
            return Ok((false, None));
        }
        tx.execute(
            "UPDATE grants SET revoked_at_ms = ?1 WHERE id = ?2 AND revoked_at_ms IS NULL",
            params![now_ms(), grant_id],
        )?;
        let seq = self.append_event_tx(
            &tx,
            grant.task_id.as_deref(),
            grant.run_id.as_deref(),
            "grant.revoked",
            "human",
            None,
            json!({"grant_id": grant_id}),
        )?;
        // Slice 2 §9.1: revoking a source grant voids every
        // grant inherited from it, in the same transaction.
        if self.db_schema_version >= 2 {
            crate::child_store::void_inherited_tx(self, &tx, grant_id, "source_revoked")?;
        }
        tx.commit()?;
        Ok((true, Some(seq)))
    }

    /// Append a `grant.expired` event for every grant whose
    /// expiry has passed and which has no expiry event yet
    /// (H2/low). Grants stop matching at expiry regardless
    /// (is_active); this makes the transition visible in the
    /// event log exactly once. Called from boot recovery; the
    /// scheduler may call it periodically. Returns grant ids
    /// newly evented.
    pub fn expire_grants(&self) -> StoreResult<Vec<String>> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let expired = self.expire_grants_tx(&tx)?;
        tx.commit()?;
        Ok(expired)
    }

    fn expire_grants_tx(&self, tx: &Transaction) -> StoreResult<Vec<String>> {
        let now = now_ms();
        let grants: Vec<GrantRow> = {
            let mut stmt = tx.prepare(
                "SELECT * FROM grants
                 WHERE expires_at_ms IS NOT NULL AND expires_at_ms <= ?1
                   AND revoked_at_ms IS NULL
                   AND NOT EXISTS (
                     SELECT 1 FROM events
                     WHERE kind = 'grant.expired'
                       AND json_extract(payload_json, '$.grant_id') = grants.id
                   )
                 ORDER BY expires_at_ms",
            )?;
            let rows = stmt.query_map(params![now], grant_from_row)?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        let mut ids = Vec::new();
        for grant in &grants {
            // A grant voided as an inheritance earlier in this
            // pass reports grant.inheritance_void, not expiry.
            if let Some(current) = get_grant_tx(tx, &grant.id)? {
                if current.revoked_at_ms.is_some() {
                    continue;
                }
            }
            self.append_event_tx(
                tx,
                grant.task_id.as_deref(),
                grant.run_id.as_deref(),
                "grant.expired",
                "kernel",
                None,
                json!({"grant_id": grant.id, "expires_at_ms": grant.expires_at_ms}),
            )?;
            ids.push(grant.id.clone());
            // Slice 2 §9.1: source expiry voids inheritances.
            if self.db_schema_version >= 2 {
                crate::child_store::void_inherited_tx(self, tx, &grant.id, "source_expired")?;
            }
        }
        Ok(ids)
    }
}

/// Decided scope must be a subset of the requested scope
/// (seam 6): shared `GrantScope::is_subset_of` so store, http,
/// and executor enforce identical dimension rules (command
/// hash, path bounds, network, cost, capability, checkout
/// shape). Wider scopes are Validation.
fn validate_scope_subset(decided: &GrantScope, requested: &GrantScope) -> StoreResult<()> {
    if decided.is_subset_of(requested) {
        Ok(())
    } else {
        Err(StoreError::Validation(
            "decided grant scope is wider than requested; only narrower scopes may be granted"
                .into(),
        ))
    }
}

fn get_approval_tx(tx: &Transaction, id: &str) -> StoreResult<Option<ApprovalRow>> {
    Ok(tx
        .query_row(
            "SELECT * FROM approvals WHERE id = ?1",
            params![id],
            approval_from_row,
        )
        .optional()?)
}

pub(crate) fn get_grant_tx(tx: &rusqlite::Connection, id: &str) -> StoreResult<Option<GrantRow>> {
    Ok(tx
        .query_row(
            "SELECT * FROM grants WHERE id = ?1",
            params![id],
            grant_from_row,
        )
        .optional()?)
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
        // Tolerate a pre-grant_id DB opened read-only (no
        // migration runs there): missing column reads as None.
        grant_id: row.get("grant_id").unwrap_or(None),
    })
}

pub(crate) fn grant_from_row(row: &rusqlite::Row) -> rusqlite::Result<GrantRow> {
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
        inherited_from_grant_id: row.get("inherited_from_grant_id").unwrap_or(None),
    })
}

impl KernelStore {
    // ---- artifacts ----

    /// Store content-addressed artifact bytes (redacted first) and
    /// record the row + event. Identical content shares one file;
    /// each run gets its own row (spec §7.3). The file write is
    /// pre-lock (holding the conn across it would stall every
    /// store op); if the generation seals during it, the
    /// under-lock recheck refuses the row and the
    /// content-addressed file is an orphan with no row —
    /// harmless, and a successor writing identical content
    /// reuses it.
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
        self.ensure_writable()?;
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
        let mut conn = self.lock_writable()?;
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
        self.ensure_writable()?;
        let id = new_id("process");
        let mut conn = self.lock_writable()?;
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

    /// Every process spawned by any run of the task (H7):
    /// required-process settle is task-wide, so a required
    /// process from a prior run cannot be bypassed by resuming
    /// into a new run that never spawned it.
    pub fn processes_for_task(&self, task_id: &str) -> StoreResult<Vec<ProcessRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT p.* FROM processes p JOIN runs r ON r.id = p.run_id
             WHERE r.task_id = ?1 ORDER BY p.created_at_ms, p.rowid",
        )?;
        let rows = stmt.query_map(params![task_id], process_from_row)?;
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
        self.ensure_writable()?;
        let now = now_ms();
        let mut conn = self.lock_writable()?;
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

    // ---- required-process waive / supersede (verdict 8) ----

    /// Waive a failed required process so it no longer blocks
    /// `succeeded_*` for its task. Explicit human act only:
    /// there is no agent tool surface for this, and agent/model
    /// actors are refused here too, so a future tool wiring
    /// cannot self-waive. Durable record is a
    /// `process.required_waived` event (actor, reason, process
    /// id, timestamp) committed in the same transaction as the
    /// check. Idempotent: replaying the same waive returns the
    /// original record with `replayed: true`, no second event.
    /// Only a required process that already failed
    /// (exited nonzero / killed / failed / interrupted_unknown)
    /// can be waived; a running one must finish first, and an
    /// exited-0 one needs no waive.
    pub fn waive_required_process(
        &self,
        task_id: &str,
        process_id: &str,
        actor: &str,
        reason: Option<&str>,
    ) -> StoreResult<RequiredProcessWaive> {
        self.ensure_writable()?;
        let actor = actor.trim();
        if actor.is_empty()
            || matches!(
                actor.to_ascii_lowercase().as_str(),
                "agent" | "model" | "tool" | "assistant"
            )
        {
            return Err(StoreError::Validation(
                "required-process waive requires an explicit human actor; the agent cannot waive its own required process"
                    .to_string(),
            ));
        }
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let process = tx
            .query_row(
                "SELECT * FROM processes WHERE id = ?1",
                params![process_id],
                process_from_row,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("process {process_id}")))?;
        let run = get_run_tx(&tx, &process.run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {}", process.run_id)))?;
        if run.task_id != task_id {
            return Err(StoreError::Validation(format!(
                "process {process_id} does not belong to task {task_id}"
            )));
        }
        if !process.required_for_completion {
            return Err(StoreError::Validation(format!(
                "process {process_id} is not required_for_completion; nothing to waive"
            )));
        }
        // Replay first: the original waive stands even if the
        // retry carries a different reason.
        if let Some(existing) = self.waive_for_process_tx(&tx, process_id)? {
            return Ok(existing);
        }
        let failed = match process.status.as_str() {
            "exited" => process.exit_code != Some(0),
            "killed" | "failed" | "interrupted_unknown" => true,
            _ => false,
        };
        if !failed {
            return Err(StoreError::InvalidTransition(format!(
                "required process {process_id} is {} (exit {:?}); only a failed required process can be waived",
                process.status, process.exit_code
            )));
        }
        let now = now_ms();
        let seq = self.append_event_tx(
            &tx,
            Some(task_id),
            Some(&process.run_id),
            "process.required_waived",
            "human",
            Some(actor),
            json!({
                "process_id": process_id,
                "task_id": task_id,
                "run_id": process.run_id,
                "actor": actor,
                "reason": reason,
                "process_status": process.status,
                "exit_code": process.exit_code,
                "waived_at_ms": now,
            }),
        )?;
        tx.commit()?;
        Ok(RequiredProcessWaive {
            task_id: task_id.to_string(),
            process_id: process_id.to_string(),
            run_id: process.run_id.clone(),
            actor: actor.to_string(),
            reason: reason.map(|r| r.to_string()),
            waived_at_ms: now,
            event_seq: seq,
            replayed: false,
        })
    }

    fn waive_for_process_tx(
        &self,
        tx: &Transaction,
        process_id: &str,
    ) -> StoreResult<Option<RequiredProcessWaive>> {
        let row: Option<(i64, Option<String>, Option<String>, String, i64)> = tx
            .query_row(
                "SELECT seq, task_id, run_id, payload_json, created_at_ms FROM events
                 WHERE kind = 'process.required_waived'
                   AND json_extract(payload_json, '$.process_id') = ?1
                 ORDER BY seq LIMIT 1",
                params![process_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        Ok(
            row.map(|(seq, task_id, run_id, payload_json, created_at_ms)| {
                let payload: Value = serde_json::from_str(&payload_json).unwrap_or(Value::Null);
                RequiredProcessWaive {
                    task_id: task_id.unwrap_or_default(),
                    process_id: process_id.to_string(),
                    run_id: run_id.unwrap_or_default(),
                    actor: payload
                        .get("actor")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    reason: payload
                        .get("reason")
                        .and_then(|v| v.as_str())
                        .map(|r| r.to_string()),
                    waived_at_ms: payload
                        .get("waived_at_ms")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(created_at_ms),
                    event_seq: seq,
                    replayed: true,
                }
            }),
        )
    }

    /// All durable required-process waives for a task, oldest
    /// first (display/audit surface for the api lane).
    pub fn required_process_waives(&self, task_id: &str) -> StoreResult<Vec<RequiredProcessWaive>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT seq, run_id, payload_json, created_at_ms FROM events
             WHERE kind = 'process.required_waived' AND task_id = ?1
             ORDER BY seq",
        )?;
        let rows: Vec<(i64, Option<String>, String, i64)> = stmt
            .query_map(params![task_id], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        Ok(rows
            .into_iter()
            .map(|(seq, run_id, payload_json, created_at_ms)| {
                let payload: Value = serde_json::from_str(&payload_json).unwrap_or(Value::Null);
                RequiredProcessWaive {
                    task_id: task_id.to_string(),
                    process_id: payload
                        .get("process_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    run_id: run_id.unwrap_or_default(),
                    actor: payload
                        .get("actor")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    reason: payload
                        .get("reason")
                        .and_then(|v| v.as_str())
                        .map(|r| r.to_string()),
                    waived_at_ms: payload
                        .get("waived_at_ms")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(created_at_ms),
                    event_seq: seq,
                    replayed: false,
                }
            })
            .collect())
    }

    /// Required processes of a task that still block
    /// `succeeded_*` (verdict 8 gate, single source for settle
    /// + terminal edge + resume-unknown check): a required
    /// process blocks unless it exited 0, was explicitly
    /// waived by a human, or was superseded — a *later*
    /// required process (spawn order) rerunning the same work
    /// (identical stored argv/shell/command/cwd) exited 0. A
    /// different command exiting 0 supersedes nothing. A
    /// rerun that is still running, failed, or unknown
    /// supersedes nothing.
    /// Running/starting required processes always block here;
    /// settle waits on the live ones before consulting this.
    pub fn required_process_blockers(&self, task_id: &str) -> StoreResult<Vec<ProcessRow>> {
        let processes: Vec<ProcessRow> = self
            .processes_for_task(task_id)?
            .into_iter()
            .filter(|p| p.required_for_completion)
            .collect();
        let waived: std::collections::HashSet<String> = self
            .required_process_waives(task_id)?
            .into_iter()
            .map(|w| w.process_id)
            .collect();
        Ok(required_blockers(&processes, &waived))
    }

    /// Waiting-approval runs whose approval already decided
    /// approved and which have no pending approval: ready to
    /// run, only admission stands between them and execution.
    /// The scheduler adopts these ahead of claiming new queued
    /// work (boot-adoption starvation, rereview2 verdict 7).
    pub fn approved_waiting_approval_run_ids(&self) -> StoreResult<Vec<String>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT r.id FROM runs r
             WHERE r.status = 'waiting_approval'
               AND EXISTS (SELECT 1 FROM approvals a
                           WHERE a.run_id = r.id AND a.status = 'approved')
               AND NOT EXISTS (SELECT 1 FROM approvals a
                               WHERE a.run_id = r.id AND a.status = 'pending')
             ORDER BY r.created_at_ms, r.rowid",
        )?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    // ---- verifications ----

    pub fn create_verification(
        &self,
        task_id: &str,
        run_id: &str,
        name: &str,
        required: bool,
    ) -> StoreResult<VerificationRow> {
        self.ensure_writable()?;
        let id = new_id("verify");
        let mut conn = self.lock_writable()?;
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
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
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
    /// expired pending approvals expire (with events), expired
    /// grants get their expiry event, cancel-requested
    /// non-active runs reconcile to cancelled (H9),
    /// waiting_approval runs with a live pending approval stay
    /// waiting. Must only run under the instance lock (B3):
    /// `Kernel::build` acquires it in `KernelStore::open` before
    /// calling this.
    pub fn recover(&self, boot_id: &str) -> StoreResult<Value> {
        self.ensure_writable()?;
        let now = now_ms();
        let mut conn = self.lock_writable()?;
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
        // Cancel-requested runs that never transitioned (H9),
        // including any just-interrupted above.
        let reconciled_cancels = self.reconcile_cancel_requested_tx(&tx)?;
        let expired_approvals: Vec<(String, Option<String>, Option<String>)> = {
            let mut stmt = tx.prepare(
                "SELECT id, task_id, run_id FROM approvals
                 WHERE status = 'pending' AND expires_at_ms IS NOT NULL AND expires_at_ms <= ?1",
            )?;
            let rows = stmt.query_map(params![now], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            })?;
            rows.collect::<std::result::Result<_, _>>()?
        };
        for (approval_id, task_id, run_id) in &expired_approvals {
            tx.execute(
                "UPDATE approvals SET status = 'expired', decided_at_ms = ?1 WHERE id = ?2",
                params![now, approval_id],
            )?;
            self.append_event_tx(
                &tx,
                task_id.as_deref(),
                run_id.as_deref(),
                "approval.expired",
                "kernel",
                None,
                json!({"approval_id": approval_id}),
            )?;
        }
        let expired_grants = self.expire_grants_tx(&tx)?;
        let waiting: i64 = tx.query_row(
            "SELECT COUNT(*) FROM runs WHERE status = 'waiting_approval'",
            [],
            |row| row.get(0),
        )?;
        // Slice 2 §10.3: waiting_children parents recover as
        // parked rows (no executor to interrupt); the
        // scheduler reconciles children states and re-admits
        // when the wait settles. Counted, never transitioned.
        let waiting_children: i64 = tx.query_row(
            "SELECT COUNT(*) FROM runs WHERE status = 'waiting_children'",
            [],
            |row| row.get(0),
        )?;
        let report = json!({
            "boot_id": boot_id,
            "interrupted_runs": interrupted_runs.len(),
            "interrupted_unknown_tool_calls": unknown_tools.len(),
            "interrupted_unknown_processes": unknown_processes.len(),
            "expired_approvals": expired_approvals.len(),
            "expired_grants": expired_grants.len(),
            "reconciled_cancels": reconciled_cancels.len(),
            "waiting_approval_runs": waiting,
            "waiting_children_runs": waiting_children,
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
            // Actual DB version (M15), plus what this binary
            // supports, so a downgrade/forward state is visible.
            "schema_version": self.db_schema_version,
            "binary_schema_version": SCHEMA_VERSION,
            "read_only": self.is_read_only(),
            "instance_lock_holder_pid": self.instance_lock_holder_pid(),
            "store_path": self.home.join("kernel.sqlite3").display().to_string(),
            "queued_runs": count("SELECT COUNT(*) FROM runs WHERE status = 'queued'")?,
            "active_runs": count("SELECT COUNT(*) FROM runs WHERE status IN ('preparing','running','verifying')")?,
            "waiting_approval_runs": count("SELECT COUNT(*) FROM runs WHERE status = 'waiting_approval'")?,
            "waiting_children_runs": count("SELECT COUNT(*) FROM runs WHERE status = 'waiting_children'")?,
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

    /// Parents parked in `waiting_children` (slice 2 §9.3):
    /// rows, not held permits. The scheduler checks wait
    /// readiness and re-admits through `try_admit_run`.
    pub fn waiting_children_runs(&self) -> StoreResult<Vec<RunRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM runs WHERE status = 'waiting_children' ORDER BY created_at_ms",
        )?;
        let rows = stmt.query_map([], run_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Terminal child tasks whose latest run has no
    /// `child_handoff` artifact yet, or has the artifact but
    /// crashed before its `child.handoff` event (slice 2
    /// §12.1): direct
    /// store transitions (queued/parked cancel cascade,
    /// recovery reconcile) bypass the executor finish path,
    /// so the scheduler sweeps these and writes the handoff.
    /// Returns (task, latest run) pairs, bounded by `limit`.
    pub fn terminal_children_without_handoff(
        &self,
        limit: i64,
    ) -> StoreResult<Vec<(TaskRow, RunRow)>> {
        if self.db_schema_version < 2 {
            return Ok(Vec::new());
        }
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT t.*, r.id AS latest_run_id FROM tasks t
             JOIN runs r ON r.task_id = t.id
             WHERE t.parent_task_id IS NOT NULL
               AND t.status IN ('succeeded_verified','succeeded_unverified','failed','failed_verification','cancelled')
               AND r.attempt_index = (SELECT MAX(attempt_index) FROM runs WHERE task_id = t.id)
               AND r.status IN ('succeeded_verified','succeeded_unverified','failed','failed_verification','cancelled')
               AND (NOT EXISTS (SELECT 1 FROM artifacts a WHERE a.run_id = r.id AND a.kind = 'child_handoff')
                    OR NOT EXISTS (SELECT 1 FROM events e WHERE e.kind = 'child.handoff' AND e.task_id = t.id AND e.run_id = r.id))
             ORDER BY t.updated_at_ms LIMIT ?1",
        )?;
        let rows: Vec<(TaskRow, String)> = stmt
            .query_map(params![limit], |row| {
                Ok((task_from_row(row)?, row.get::<_, String>("latest_run_id")?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        drop(stmt);
        let mut out = Vec::new();
        for (task, run_id) in rows {
            if let Some(run) = conn
                .query_row(
                    "SELECT * FROM runs WHERE id = ?1",
                    params![run_id],
                    run_from_row,
                )
                .optional()?
            {
                out.push((task, run));
            }
        }
        Ok(out)
    }

    /// Provider entry of a run's latest finished inference
    /// (slice 2 §10.1 prefer_distinct_entry sibling check).
    pub fn latest_provider_entry_for_run(&self, run_id: &str) -> StoreResult<Option<String>> {
        let conn = self.lock();
        let payload: Option<String> = conn
            .query_row(
                "SELECT payload_json FROM events WHERE run_id = ?1 AND kind = 'inference.finished'
                 ORDER BY seq DESC LIMIT 1",
                params![run_id],
                |row| row.get(0),
            )
            .optional()?;
        Ok(payload.and_then(|text| {
            serde_json::from_str::<Value>(&text)
                .ok()?
                .get("provider_entry")?
                .as_str()
                .map(str::to_string)
        }))
    }

    /// Whether an integration marking for this child recorded
    /// explicit accept_unverified (slice 2 §11.2 parent gate).
    pub fn integration_accepted_unverified(&self, child_task_id: &str) -> StoreResult<bool> {
        let conn = self.lock();
        let found: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM events WHERE task_id = ?1
               AND kind = 'child.integration_marked'
               AND payload_json LIKE '%\"accept_unverified\":true%')",
            params![child_task_id],
            |row| row.get(0),
        )?;
        Ok(found)
    }
}

/// Same-work identity for supersede (rereview3 §2): stored
/// argv, shell kind, shell command text, and cwd must match
/// exactly. Stored argv/command are already redacted at
/// create, so commands differing only inside a redacted
/// secret share an identity — the existing normalization,
/// kept conservative: no shell-string normalization beyond
/// it (`cargo test` vs `cargo  test` are different work and
/// do not supersede; waive is the human path for those).
/// Env is not stored on the row and is not part of identity.
fn same_required_work(a: &ProcessRow, b: &ProcessRow) -> bool {
    a.argv_json == b.argv_json
        && a.shell_kind == b.shell_kind
        && a.command_text == b.command_text
        && a.cwd == b.cwd
}

/// Pure required-process gate (verdict 8): see
/// `KernelStore::required_process_blockers`. `processes` is in
/// spawn order; supersede compares positions, never timestamps
/// alone (same-ms spawns keep rowid order from the query), and
/// binds to same work (`same_required_work`): a later required
/// exit-0 supersedes only an earlier failure of the identical
/// argv/shell/cwd, never an unrelated command's failure.
fn required_blockers(
    processes: &[ProcessRow],
    waived: &std::collections::HashSet<String>,
) -> Vec<ProcessRow> {
    let mut blockers = Vec::new();
    for (index, process) in processes.iter().enumerate() {
        if process.status == "exited" && process.exit_code == Some(0) {
            continue;
        }
        if waived.contains(&process.id) {
            continue;
        }
        let failed = match process.status.as_str() {
            "exited" => process.exit_code != Some(0),
            "killed" | "failed" | "interrupted_unknown" => true,
            _ => false,
        };
        if failed
            && processes[index + 1..].iter().any(|later| {
                later.status == "exited"
                    && later.exit_code == Some(0)
                    && same_required_work(process, later)
            })
        {
            continue;
        }
        blockers.push(process.clone());
    }
    blockers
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

// ---- slice 4 accretion registry (spec §§6, 7, 11) ----
//
// Mutators live on the owner surface; reads forward to
// ReadOnlyStore too. Every state change appends its event in
// the same transaction. Prod transitions are operator-only by
// actor surface type (accretion::authorize_transition), never
// by caller convention.

fn registry_artifact_from_row(row: &rusqlite::Row) -> rusqlite::Result<RegistryArtifactRow> {
    let manifest_json: String = row.get("manifest_json")?;
    let manifest: Manifest = serde_json::from_str(&manifest_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("corrupt registry manifest_json: {e}"),
            )),
        )
    })?;
    Ok(RegistryArtifactRow {
        id: row.get("id")?,
        kind: row.get("kind")?,
        name: row.get("name")?,
        version: row.get("version")?,
        content_hash: row.get("content_hash")?,
        manifest,
        channel: row.get("channel")?,
        provenance_task_id: row.get("provenance_task_id")?,
        provenance_run_id: row.get("provenance_run_id")?,
        author: row.get("author")?,
        risk: row.get("risk")?,
        created_at_ms: row.get("created_at_ms")?,
        updated_at_ms: row.get("updated_at_ms")?,
        revoked_at_ms: row.get("revoked_at_ms")?,
    })
}

fn registry_promotion_from_row(row: &rusqlite::Row) -> rusqlite::Result<RegistryPromotionRow> {
    let rollback_json: String = row.get("rollback_target_json")?;
    Ok(RegistryPromotionRow {
        id: row.get("id")?,
        artifact_id: row.get("artifact_id")?,
        from_channel: row.get("from_channel")?,
        to_channel: row.get("to_channel")?,
        actor: row.get("actor")?,
        actor_surface: row.get("actor_surface")?,
        evidence_artifact_id: row.get("evidence_artifact_id")?,
        rollback_target: serde_json::from_str(&rollback_json).unwrap_or(Value::Null),
        created_at_ms: row.get("created_at_ms")?,
    })
}

fn provider_candidate_from_row(row: &rusqlite::Row) -> rusqlite::Result<ProviderCandidateRow> {
    let definition_json: String = row.get("definition_json")?;
    let probe_json: String = row.get("probe_artifact_ids_json")?;
    Ok(ProviderCandidateRow {
        entry_name: row.get("entry_name")?,
        definition: serde_json::from_str(&definition_json).unwrap_or(Value::Null),
        state: row.get("state")?,
        probe_artifact_ids: serde_json::from_str(&probe_json).unwrap_or_default(),
        tier: row.get("tier")?,
        tier_evidence_artifact_id: row.get("tier_evidence_artifact_id")?,
        rejection_reason: row.get("rejection_reason")?,
        created_at_ms: row.get("created_at_ms")?,
        updated_at_ms: row.get("updated_at_ms")?,
    })
}

fn quirk_fixture_from_row(row: &rusqlite::Row) -> rusqlite::Result<QuirkFixtureRow> {
    let detail_json: String = row.get("detail_json")?;
    Ok(QuirkFixtureRow {
        id: row.get("id")?,
        provider: row.get("provider")?,
        name: row.get("name")?,
        fixture_artifact_id: row.get("fixture_artifact_id")?,
        fix_commit: row.get("fix_commit")?,
        detail: serde_json::from_str(&detail_json).unwrap_or(Value::Null),
        created_at_ms: row.get("created_at_ms")?,
    })
}

fn promotion_request_from_row(row: &rusqlite::Row) -> rusqlite::Result<PromotionRequestRow> {
    let gates_json: String = row.get("gates_json")?;
    let rollback_json: String = row.get("rollback_target_json")?;
    Ok(PromotionRequestRow {
        id: row.get("id")?,
        task_id: row.get("task_id")?,
        kind: row.get("kind")?,
        artifact_id: row.get("artifact_id")?,
        provider_entry_name: row.get("provider_entry_name")?,
        target_channel: row.get("target_channel")?,
        gates: serde_json::from_str(&gates_json).unwrap_or(Value::Null),
        rollback_target: serde_json::from_str(&rollback_json).unwrap_or(Value::Null),
        state: row.get("state")?,
        requested_by: row.get("requested_by")?,
        decided_by: row.get("decided_by")?,
        decided_at_ms: row.get("decided_at_ms")?,
        created_at_ms: row.get("created_at_ms")?,
        updated_at_ms: row.get("updated_at_ms")?,
    })
}

fn task_pin_from_row(row: &rusqlite::Row) -> rusqlite::Result<TaskArtifactPinRow> {
    Ok(TaskArtifactPinRow {
        task_id: row.get("task_id")?,
        artifact_id: row.get("artifact_id")?,
        kind: row.get("kind")?,
        name: row.get("name")?,
        version: row.get("version")?,
        pinned_at_ms: row.get("pinned_at_ms")?,
    })
}

/// Risk ordering for server-stamped manifest risk (review
/// H3): the claimed risk is a floor the server raises from
/// capabilities/entrypoint/execution, never a value the caller
/// can lower by assertion (`risk=read` with all capabilities).
fn risk_rank(risk: RiskClass) -> u8 {
    match risk {
        RiskClass::Read => 0,
        RiskClass::Write => 1,
        RiskClass::Process => 2,
        RiskClass::Network => 3,
        RiskClass::External => 4,
        RiskClass::Unknown => 5,
    }
}

fn derived_risk_floor(manifest: &Manifest) -> RiskClass {
    let mut floor = RiskClass::Read;
    let mut raise = |risk: RiskClass| {
        if risk_rank(risk) > risk_rank(floor) {
            floor = risk;
        }
    };
    for capability in &manifest.capabilities {
        match capability.as_str() {
            "fs.write.workspace" | "artifact.write" => raise(RiskClass::Write),
            "fs.write.outside_workspace" | "fs.read.outside_workspace" => {
                raise(RiskClass::External)
            }
            "process.spawn.argv" | "process.spawn.shell" | "view.command" => {
                raise(RiskClass::Process)
            }
            "network.http" | "network.listen.loopback" => raise(RiskClass::Network),
            "provider.probe" | "registry.propose" => raise(RiskClass::External),
            "env.read.allowlist" => raise(RiskClass::Write),
            _ => {}
        }
    }
    // An entrypoint executes something; in-process executes in
    // the daemon. Neither is ever `read`.
    if manifest.entrypoint.is_some()
        && matches!(
            manifest.kind,
            ArtifactKind::Tool | ArtifactKind::Adapter | ArtifactKind::View
        )
    {
        raise(RiskClass::Process);
    }
    if manifest.execution.is_some() {
        raise(RiskClass::Process);
    }
    floor
}

/// Canonical content hash (review H3): sha256 over the
/// canonical (key-sorted) stamped manifest JSON with
/// `content_hash` removed, a newline, and the payload bytes.
/// The hash binds entrypoint/capabilities/author/risk AND the
/// payload; a hash of unrelated bytes binds nothing and is
/// replaced server-side at registration.
fn canonical_manifest_hash(manifest: &Manifest, payload: &[u8]) -> StoreResult<String> {
    let mut value = serde_json::to_value(manifest)
        .map_err(|e| StoreError::Validation(format!("manifest does not serialize: {e}")))?;
    if let Some(obj) = value.as_object_mut() {
        obj.remove("content_hash");
    }
    let canonical = serde_json::to_string(&value)
        .map_err(|e| StoreError::Validation(format!("manifest does not serialize: {e}")))?;
    let mut bytes = canonical.into_bytes();
    bytes.push(b'\n');
    bytes.extend_from_slice(payload);
    Ok(format!("sha256:{}", sha256_hex(&bytes)))
}

/// Stamp manifest authority from the acting principal (review
/// H3): author derives from actor surface (agent can never
/// claim oz/import; operator may record an import), risk is
/// raised to the derived floor, in-process execution is
/// rejected by actor (not by claimed author), and agent
/// entrypoints must be payload-relative (no `/bin/sh`).
fn stamp_manifest(actor: &Actor, manifest: &Manifest) -> StoreResult<Manifest> {
    let mut stamped = manifest.clone();
    stamped.provenance.author = match actor.surface {
        ActorSurface::Agent => AuthorKind::Agent,
        ActorSurface::Operator => {
            if manifest.provenance.author == AuthorKind::Import {
                AuthorKind::Import
            } else {
                AuthorKind::Oz
            }
        }
        ActorSurface::View => {
            return Err(StoreError::Validation(
                "view surface may not register registry artifacts; views are clients".into(),
            ))
        }
    };
    if actor.surface == ActorSurface::Agent && stamped.execution == Some(ExecutionMode::InProcess) {
        return Err(StoreError::Validation(format!(
            "agent-authored tool '{}' declares in_process execution: agent-authored code never runs in-process in the daemon; declare managed_process (spec §§7.2, 14.4)",
            stamped.name
        )));
    }
    if actor.surface == ActorSurface::Agent {
        if let Some(entry) = &stamped.entrypoint {
            let path = Path::new(entry);
            if path.is_absolute() || entry.split(['/', '\\']).any(|segment| segment == "..") {
                return Err(StoreError::Validation(format!(
                    "agent manifest '{}' entrypoint '{entry}' must be payload-relative; absolute/system entrypoints (e.g. /bin/sh) are not payload-addressed",
                    stamped.name
                )));
            }
        }
    }
    let floor = derived_risk_floor(&stamped);
    if risk_rank(floor) > risk_rank(stamped.risk) {
        stamped.risk = floor;
    }
    Ok(stamped)
}

/// Agent ownership of a registry artifact: provenance run/task
/// matching the actor id. Unowned agent-authored artifacts
/// (registered through a surface that recorded no provenance)
/// are promotable to dev by an agent, but never revocable/
/// rollback-able by one — those are the destructive directions
/// review probed against other agents' artifacts.
fn agent_owns(actor: &Actor, artifact: &RegistryArtifactRow) -> bool {
    artifact.provenance_run_id.as_deref() == Some(actor.id.as_str())
        || artifact.provenance_task_id.as_deref() == Some(actor.id.as_str())
}

fn agent_may_promote(actor: &Actor, artifact: &RegistryArtifactRow) -> bool {
    agent_owns(actor, artifact)
        || (artifact.author == AuthorKind::Agent.as_str()
            && artifact.provenance_run_id.is_none()
            && artifact.provenance_task_id.is_none())
}

/// Caller-supplied rollback extras that may ride along with
/// the server-derived target (deploy bookkeeping). Everything
/// else — channel, version, artifact identity — is
/// server-derived and caller values are ignored (review H4).
const ROLLBACK_EXTRA_KEYS: &[&str] = &[
    "db_backup_id",
    "backup_id",
    "binary_hash",
    "prior_binary_hash",
    "deploy_id",
    "revoke_reason",
];

fn rollback_extras(caller: Option<&Value>) -> StoreResult<serde_json::Map<String, Value>> {
    let mut extras = serde_json::Map::new();
    if let Some(value) = caller {
        if !value.is_object() {
            return Err(StoreError::Validation(
                "rollback_target must be a JSON object; the recorded target is server-derived, caller extras are deploy bookkeeping only".into(),
            ));
        }
        reject_secret_shaped(value, "rollback target").map_err(StoreError::Validation)?;
        if let Some(obj) = value.as_object() {
            for key in ROLLBACK_EXTRA_KEYS {
                if let Some(extra) = obj.get(*key) {
                    extras.insert(key.to_string(), extra.clone());
                }
            }
        }
    }
    Ok(extras)
}

impl KernelStore {
    /// Register a manifest (spec §7): authority is stamped
    /// from the acting principal, never asserted (review H3) —
    /// author derives from actor surface, risk is raised to
    /// the capability/entrypoint floor, in-process is rejected
    /// by actor, and `content_hash` is recomputed server-side
    /// over the canonical stamped manifest + payload. Payload
    /// is required: a manifest without payload bytes binds
    /// nothing. Lands in `proposed`. Re-registering the same
    /// (kind, name, version) with the same canonical hash is
    /// an idempotent replay; a different hash under the same
    /// version is a conflict — versions are immutable.
    pub fn register_artifact(
        &self,
        actor: &Actor,
        manifest: &Manifest,
        payload: Option<&[u8]>,
    ) -> StoreResult<RegistryArtifactRow> {
        self.ensure_writable()?;
        if actor.surface == ActorSurface::View {
            return Err(StoreError::Validation(
                "view surface may not register registry artifacts; views are clients".into(),
            ));
        }
        let payload = payload.ok_or_else(|| {
            StoreError::Validation(
                "registry registration requires payload bytes: content_hash is computed server-side over the canonical manifest + payload, and a payload-less manifest binds nothing (review H3)"
                    .into(),
            )
        })?;
        let mut stamped = stamp_manifest(actor, manifest)?;
        // Validate the stamped manifest (claimed hash shape
        // included); payload binding is the canonical hash
        // below, not the caller's claimed hash.
        validate_manifest(&stamped, None).map_err(StoreError::Validation)?;
        stamped.content_hash = canonical_manifest_hash(&stamped, payload)?;
        let manifest = &stamped;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        if manifest.kind == ArtifactKind::Skill {
            // Skills narrow, never widen (review medium): the
            // allowlist universe is benign builtins (no spawn/
            // shell/process/child tools) plus live registered
            // tools, and dangerous capabilities on the skill
            // itself reject (the probed bypass).
            for capability in &manifest.capabilities {
                if matches!(
                    capability.as_str(),
                    "fs.read.outside_workspace"
                        | "fs.write.workspace"
                        | "fs.write.outside_workspace"
                        | "view.command"
                        | "env.read.allowlist"
                        | "registry.read"
                        | "registry.propose"
                        | "provider.probe"
                ) || capability.starts_with("process.")
                    || capability.starts_with("network.")
                {
                    return Err(StoreError::Validation(format!(
                        "skill '{}' declares capability '{capability}': skills shape context and narrow tools, they grant nothing",
                        manifest.name
                    )));
                }
            }
            const SKILL_FORBIDDEN_TOOLS: &[&str] = &[
                "spawn_child",
                "run_shell",
                "run_process",
                "process_control",
                "wait_children",
                "message_child",
                "cancel_child",
                "list_children",
                "topup_child",
                "mark_integrated",
                "resume_child",
                "finish",
            ];
            for tool in &manifest.tool_allowlist {
                if SKILL_FORBIDDEN_TOOLS.contains(&tool.as_str()) {
                    return Err(StoreError::Validation(format!(
                        "skill '{}' tool_allowlist names '{tool}': process/child tools are never skill-allowlistable",
                        manifest.name
                    )));
                }
            }
            let mut available: Vec<String> = tools::path_safety::BUILTIN_TOOL_NAMES
                .iter()
                .filter(|name| !SKILL_FORBIDDEN_TOOLS.contains(name))
                .map(|s| s.to_string())
                .collect();
            let mut stmt = tx.prepare(
                "SELECT name FROM registry_artifacts WHERE kind = 'tool' AND channel NOT IN ('rejected', 'revoked')",
            )?;
            let names = stmt.query_map([], |row| row.get::<_, String>(0))?;
            for name in names {
                available.push(name?);
            }
            drop(stmt);
            validate_skill_allowlist(manifest, &available).map_err(StoreError::Validation)?;
        }
        let existing: Option<RegistryArtifactRow> = tx
            .query_row(
                "SELECT * FROM registry_artifacts WHERE kind = ?1 AND name = ?2 AND version = ?3",
                params![manifest.kind.as_str(), manifest.name, manifest.version],
                registry_artifact_from_row,
            )
            .optional()?;
        if let Some(existing) = existing {
            if existing.content_hash == manifest.content_hash {
                return Ok(existing);
            }
            return Err(StoreError::Conflict(format!(
                "registry {} {} {} already registered with content_hash {}; versions are immutable, bump the version",
                manifest.kind.as_str(),
                manifest.name,
                manifest.version,
                existing.content_hash
            )));
        }
        // Provenance ids must resolve; a dangling claim is a
        // named validation error, not an FK failure.
        if let Some(task_id) = &manifest.provenance.task {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM tasks WHERE id = ?1)",
                params![task_id],
                |row| row.get(0),
            )?;
            if !exists {
                return Err(StoreError::Validation(format!(
                    "manifest provenance task {task_id} does not exist"
                )));
            }
        }
        if let Some(run_id) = &manifest.provenance.run {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM runs WHERE id = ?1)",
                params![run_id],
                |row| row.get(0),
            )?;
            if !exists {
                return Err(StoreError::Validation(format!(
                    "manifest provenance run {run_id} does not exist"
                )));
            }
        }
        let now = now_ms();
        let id = new_id("reg");
        let manifest_json = serde_json::to_string(manifest)
            .map_err(|e| StoreError::Validation(format!("manifest does not serialize: {e}")))?;
        tx.execute(
            "INSERT INTO registry_artifacts(id, kind, name, version, content_hash, manifest_json, channel, provenance_task_id, provenance_run_id, author, risk, created_at_ms, updated_at_ms, revoked_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, 'proposed', ?7, ?8, ?9, ?10, ?11, ?11, NULL)",
            params![
                id,
                manifest.kind.as_str(),
                manifest.name,
                manifest.version,
                manifest.content_hash,
                manifest_json,
                manifest.provenance.task,
                manifest.provenance.run,
                manifest.provenance.author.as_str(),
                manifest.risk.as_str(),
                now
            ],
        )?;
        self.append_event_tx(
            &tx,
            manifest.provenance.task.as_deref(),
            manifest.provenance.run.as_deref(),
            "registry.registered",
            actor.surface.as_str(),
            Some(&actor.id),
            json!({
                "schema_version": 1,
                "artifact_id": id,
                "kind": manifest.kind.as_str(),
                "name": manifest.name,
                "version": manifest.version,
                "content_hash": manifest.content_hash,
                "channel": "proposed",
                "author": manifest.provenance.author.as_str(),
                "risk": manifest.risk.as_str(),
                "actor": actor.provenance(),
            }),
        )?;
        let row = tx.query_row(
            "SELECT * FROM registry_artifacts WHERE id = ?1",
            params![id],
            registry_artifact_from_row,
        )?;
        tx.commit()?;
        Ok(row)
    }

    pub fn get_registry_artifact(
        &self,
        artifact_id: &str,
    ) -> StoreResult<Option<RegistryArtifactRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM registry_artifacts WHERE id = ?1",
                params![artifact_id],
                registry_artifact_from_row,
            )
            .optional()?)
    }

    pub fn get_registry_artifact_by(
        &self,
        kind: &str,
        name: &str,
        version: &str,
    ) -> StoreResult<Option<RegistryArtifactRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM registry_artifacts WHERE kind = ?1 AND name = ?2 AND version = ?3",
                params![kind, name, version],
                registry_artifact_from_row,
            )
            .optional()?)
    }

    /// Highest semver registered for (kind, name) in a live
    /// channel (revoked/rejected never resolve as latest;
    /// a release outranks its prereleases).
    pub fn latest_registry_artifact(
        &self,
        kind: &str,
        name: &str,
    ) -> StoreResult<Option<RegistryArtifactRow>> {
        fn version_key(version: &str) -> ((u64, u64, u64), u8, String) {
            let core = parse_semver(version).unwrap_or((0, 0, 0));
            match version.split_once('-') {
                Some((_, pre)) => (core, 0, pre.to_string()),
                None => (core, 1, String::new()),
            }
        }
        let rows = self.list_registry_artifacts(Some(kind), None, 10_000)?;
        Ok(rows
            .into_iter()
            .filter(|r| r.name == name && !matches!(r.channel.as_str(), "revoked" | "rejected"))
            .max_by_key(|r| version_key(&r.version)))
    }

    pub fn list_registry_artifacts(
        &self,
        kind: Option<&str>,
        channel: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<RegistryArtifactRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM registry_artifacts
             WHERE (?1 IS NULL OR kind = ?1) AND (?2 IS NULL OR channel = ?2)
             ORDER BY kind, name, created_at_ms LIMIT ?3",
        )?;
        let rows = stmt.query_map(
            params![kind, channel, limit.clamp(1, 10_000)],
            registry_artifact_from_row,
        )?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn registry_history(&self, artifact_id: &str) -> StoreResult<Vec<RegistryPromotionRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT * FROM registry_promotions WHERE artifact_id = ?1 ORDER BY rowid")?;
        let rows = stmt.query_map(params![artifact_id], registry_promotion_from_row)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Promote/reject/revoke one artifact along the lifecycle
    /// (spec §7.3). The rollback target is server-derived and
    /// recorded in the promotion row before the channel moves
    /// (review H4): prior channel/version/hash of this
    /// artifact plus the incumbent version holding the
    /// destination channel (preview/prod are single-holder per
    /// kind+name; the incumbent demotes to the vacated channel
    /// and rollback restores it). Caller `rollback_target` is
    /// advisory deploy bookkeeping only — allowlisted extras
    /// ride along, identity/channel/version keys are ignored,
    /// secret-shaped values reject. Promotion rows carry a
    /// monotonic seq (sqlite rowid, recorded in the target);
    /// history/rollback order by seq, never wall-clock+uuid.
    /// Agent surface: own artifacts only, preview only via
    /// the recorded auto_preview policy actor.
    pub fn promote_artifact(
        &self,
        actor: &Actor,
        artifact_id: &str,
        to: Channel,
        evidence_artifact_id: Option<&str>,
        rollback_target: Option<Value>,
    ) -> StoreResult<RegistryArtifactRow> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let row = self.promote_artifact_tx(
            &tx,
            actor,
            artifact_id,
            to,
            evidence_artifact_id,
            rollback_target,
        )?;
        tx.commit()?;
        Ok(row)
    }

    /// Channel move inside a caller-owned transaction, so a
    /// promotion decision can move the artifact and mark its
    /// request decided atomically (one commit, no
    /// moved-but-pending window).
    fn promote_artifact_tx(
        &self,
        tx: &Transaction,
        actor: &Actor,
        artifact_id: &str,
        to: Channel,
        evidence_artifact_id: Option<&str>,
        rollback_target: Option<Value>,
    ) -> StoreResult<RegistryArtifactRow> {
        let extras = rollback_extras(rollback_target.as_ref())?;
        let auto_preview = self.kernel_config().accretion.auto_preview;
        let current: RegistryArtifactRow = tx
            .query_row(
                "SELECT * FROM registry_artifacts WHERE id = ?1",
                params![artifact_id],
                registry_artifact_from_row,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("registry artifact {artifact_id}")))?;
        let from = Channel::parse(&current.channel).ok_or_else(|| {
            StoreError::Other(anyhow!(
                "registry artifact {artifact_id} has corrupt channel '{}'",
                current.channel
            ))
        })?;
        if !from.can_transition_to(to) {
            return Err(StoreError::InvalidTransition(format!(
                "registry {} {} {} cannot move {} -> {}; lifecycle is proposed -> dev -> preview -> prod, -> rejected, -> revoked (rollback is its own recorded path)",
                current.kind,
                current.name,
                current.version,
                from.as_str(),
                to.as_str()
            )));
        }
        authorize_transition(actor, from, to, auto_preview).map_err(StoreError::Validation)?;
        if actor.surface == ActorSurface::Agent {
            // Preview by agent is policy machinery only
            // (recorded auto_preview), not any agent actor
            // (review medium: auto_preview unscoped).
            if to == Channel::Preview && actor.id != "auto_preview" {
                return Err(StoreError::Validation(
                    "dev -> preview by an agent requires the recorded auto_preview policy actor; a task agent may not preview its own artifact".into(),
                ));
            }
            if matches!(to, Channel::Rejected | Channel::Revoked) {
                if !agent_owns(actor, &current) {
                    return Err(StoreError::Validation(format!(
                        "agent may {} only its own artifacts (provenance run/task must match the actor); {} {} {} belongs to another principal",
                        to.as_str(),
                        current.kind,
                        current.name,
                        current.version
                    )));
                }
                if matches!(from, Channel::Preview | Channel::Prod) {
                    return Err(StoreError::Validation(format!(
                        "agent may not {} an artifact in {}; preview/prod revocation is the operator's",
                        to.as_str(),
                        from.as_str()
                    )));
                }
            } else if !agent_may_promote(actor, &current) {
                return Err(StoreError::Validation(format!(
                    "agent may promote only its own artifacts; {} {} {} belongs to another principal",
                    current.kind, current.name, current.version
                )));
            }
        }
        // Incumbent holder of the destination channel
        // (preview/prod single-holder): recorded for
        // version-restoring rollback, demoted to the vacated
        // channel in the same transaction.
        let incumbent: Option<RegistryArtifactRow> = if matches!(
            to,
            Channel::Preview | Channel::Prod
        ) {
            tx.query_row(
                    "SELECT * FROM registry_artifacts WHERE kind = ?1 AND name = ?2 AND channel = ?3 AND id != ?4 ORDER BY updated_at_ms DESC, rowid DESC LIMIT 1",
                    params![current.kind, current.name, to.as_str(), artifact_id],
                    registry_artifact_from_row,
                )
                .optional()?
        } else {
            None
        };
        let now = now_ms();
        let mut target = serde_json::Map::new();
        target.insert("artifact_id".into(), json!(current.id));
        target.insert("kind".into(), json!(current.kind));
        target.insert("name".into(), json!(current.name));
        target.insert("version".into(), json!(current.version));
        target.insert("content_hash".into(), json!(current.content_hash));
        target.insert("channel".into(), json!(from.as_str()));
        target.insert(
            "restore_artifact".into(),
            match &incumbent {
                Some(inc) => json!({
                    "artifact_id": inc.id,
                    "version": inc.version,
                    "content_hash": inc.content_hash,
                    "channel": to.as_str(),
                }),
                None => Value::Null,
            },
        );
        for (key, value) in extras {
            target.insert(key, value);
        }
        let rollback_target = Value::Object(target);
        tx.execute(
            "INSERT INTO registry_promotions(id, artifact_id, from_channel, to_channel, actor, actor_surface, evidence_artifact_id, rollback_target_json, created_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                new_id("promo"),
                artifact_id,
                from.as_str(),
                to.as_str(),
                actor.provenance(),
                actor.surface.as_str(),
                evidence_artifact_id,
                rollback_target.to_string(),
                now
            ],
        )?;
        // Monotonic seq = promotion rowid, stamped into the
        // recorded target in the same transaction.
        let seq = tx.last_insert_rowid();
        let mut target = rollback_target.as_object().cloned().unwrap_or_default();
        target.insert("seq".into(), json!(seq));
        let rollback_target = Value::Object(target);
        tx.execute(
            "UPDATE registry_promotions SET rollback_target_json = ?1 WHERE rowid = ?2",
            params![rollback_target.to_string(), seq],
        )?;
        if let Some(inc) = &incumbent {
            tx.execute(
                "UPDATE registry_artifacts SET channel = ?1, updated_at_ms = ?2 WHERE id = ?3",
                params![from.as_str(), now, inc.id],
            )?;
        }
        tx.execute(
            "UPDATE registry_artifacts SET channel = ?1, updated_at_ms = ?2,
                    revoked_at_ms = CASE WHEN ?1 = 'revoked' THEN ?2 ELSE revoked_at_ms END
             WHERE id = ?3",
            params![to.as_str(), now, artifact_id],
        )?;
        let event_kind = if to == Channel::Revoked {
            "registry.revoked"
        } else {
            "registry.promoted"
        };
        self.append_event_tx(
            tx,
            current.provenance_task_id.as_deref(),
            current.provenance_run_id.as_deref(),
            event_kind,
            actor.surface.as_str(),
            Some(&actor.id),
            json!({
                "schema_version": 1,
                "artifact_id": artifact_id,
                "kind": current.kind,
                "name": current.name,
                "version": current.version,
                "from_channel": from.as_str(),
                "to_channel": to.as_str(),
                "evidence_artifact_id": evidence_artifact_id,
                "rollback_target": rollback_target,
                "seq": seq,
                "actor": actor.provenance(),
            }),
        )?;
        let row = tx.query_row(
            "SELECT * FROM registry_artifacts WHERE id = ?1",
            params![artifact_id],
            registry_artifact_from_row,
        )?;
        Ok(row)
    }

    /// Revocation is immediate and recorded (spec §7.3).
    /// Idempotent: revoking an already-revoked artifact returns
    /// it unchanged. The reason is secret-shape checked before
    /// it is stored/evented (review medium).
    pub fn revoke_artifact(
        &self,
        actor: &Actor,
        artifact_id: &str,
        reason: Option<&str>,
    ) -> StoreResult<RegistryArtifactRow> {
        if let Some(reason) = reason {
            reject_secret_shaped(&json!({ "revoke_reason": reason }), "revoke reason")
                .map_err(StoreError::Validation)?;
        }
        if let Some(current) = self.get_registry_artifact(artifact_id)? {
            if current.channel == Channel::Revoked.as_str() {
                // Idempotent for the operator; an agent still
                // may not claim another principal's revocation.
                if actor.surface == ActorSurface::Agent && !agent_owns(actor, &current) {
                    return Err(StoreError::Validation(
                        "agent may revoke only its own artifacts".into(),
                    ));
                }
                return Ok(current);
            }
        }
        self.promote_artifact(
            actor,
            artifact_id,
            Channel::Revoked,
            None,
            reason.map(|reason| json!({ "revoke_reason": reason })),
        )
    }

    /// Roll back using the latest promotion's recorded
    /// server-derived target (spec §5.5, review H4): this
    /// artifact returns to its recorded prior channel and the
    /// recorded incumbent version is restored to the channel
    /// being vacated — version-restoring, not channel-only.
    /// The recorded target must match the artifact's current
    /// channel (a stale/repeated rollback errors instead of
    /// walking history). Leaving prod is an operator act.
    pub fn rollback_artifact(
        &self,
        actor: &Actor,
        artifact_id: &str,
        evidence_artifact_id: Option<&str>,
    ) -> StoreResult<RegistryArtifactRow> {
        self.ensure_writable()?;
        if actor.surface == ActorSurface::View {
            return Err(StoreError::Validation(
                "view surface may not roll back registry artifacts".into(),
            ));
        }
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let current: RegistryArtifactRow = tx
            .query_row(
                "SELECT * FROM registry_artifacts WHERE id = ?1",
                params![artifact_id],
                registry_artifact_from_row,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("registry artifact {artifact_id}")))?;
        let from = Channel::parse(&current.channel).ok_or_else(|| {
            StoreError::Other(anyhow!(
                "registry artifact {artifact_id} has corrupt channel '{}'",
                current.channel
            ))
        })?;
        // Latest by monotonic seq (rowid), never created_at+uuid.
        let latest: Option<RegistryPromotionRow> = tx
            .query_row(
                "SELECT * FROM registry_promotions WHERE artifact_id = ?1 ORDER BY rowid DESC LIMIT 1",
                params![artifact_id],
                registry_promotion_from_row,
            )
            .optional()?;
        let latest = latest.ok_or_else(|| {
            StoreError::Conflict(format!(
                "registry artifact {artifact_id} has no recorded rollback target; a rollback with no recorded target is an operator incident, not a command (spec §5.5)"
            ))
        })?;
        let target = &latest.rollback_target;
        let target_channel = target
            .get("channel")
            .and_then(|v| v.as_str())
            .and_then(Channel::parse)
            .ok_or_else(|| {
                StoreError::Conflict(format!(
                    "registry artifact {artifact_id} recorded rollback target names no channel; operator incident, not a command (spec §5.5)"
                ))
            })?;
        // The recorded target must describe this artifact at
        // its current channel; otherwise it is stale (already
        // rolled back, or tampered pre-fix rows) and refuses.
        if target.get("artifact_id").and_then(|v| v.as_str()) != Some(artifact_id)
            || latest.to_channel != from.as_str()
            || latest.from_channel != target_channel.as_str()
        {
            return Err(StoreError::Conflict(format!(
                "registry artifact {artifact_id} latest recorded promotion ({} -> {}) does not match its current channel {}; rollback target is stale and refuses to walk history",
                latest.from_channel,
                latest.to_channel,
                from.as_str()
            )));
        }
        if !from.is_rollback_to(target_channel) {
            return Err(StoreError::InvalidTransition(format!(
                "registry artifact {artifact_id} in {} cannot roll back to recorded target {}; rollback returns to a strictly earlier live channel",
                from.as_str(),
                target_channel.as_str()
            )));
        }
        if from == Channel::Prod && actor.surface != ActorSurface::Operator {
            return Err(StoreError::Validation(
                "rolling back the prod channel is oz's call, like promoting to it: operator surface required".into(),
            ));
        }
        if actor.surface == ActorSurface::Agent && !agent_owns(actor, &current) {
            return Err(StoreError::Validation(
                "agent may roll back only its own artifacts".into(),
            ));
        }
        // Restore the recorded incumbent version to the vacated
        // channel, unless it has since been revoked/rejected.
        let restore_id = target
            .get("restore_artifact")
            .and_then(|v| v.get("artifact_id"))
            .and_then(|v| v.as_str())
            .map(str::to_string);
        let mut restored: Option<RegistryArtifactRow> = None;
        if let Some(restore_id) = &restore_id {
            if let Some(incumbent) = tx
                .query_row(
                    "SELECT * FROM registry_artifacts WHERE id = ?1",
                    params![restore_id],
                    registry_artifact_from_row,
                )
                .optional()?
            {
                if !matches!(incumbent.channel.as_str(), "revoked" | "rejected") {
                    restored = Some(incumbent);
                }
            }
        }
        let now = now_ms();
        let rollback_target = json!({
            "artifact_id": current.id,
            "kind": current.kind,
            "name": current.name,
            "version": current.version,
            "content_hash": current.content_hash,
            "channel": from.as_str(),
            "restore_artifact": match &restored {
                Some(inc) => json!({
                    "artifact_id": inc.id,
                    "version": inc.version,
                    "content_hash": inc.content_hash,
                    "channel": target_channel.as_str(),
                }),
                None => Value::Null,
            },
        });
        tx.execute(
            "INSERT INTO registry_promotions(id, artifact_id, from_channel, to_channel, actor, actor_surface, evidence_artifact_id, rollback_target_json, created_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                new_id("promo"),
                artifact_id,
                from.as_str(),
                target_channel.as_str(),
                actor.provenance(),
                actor.surface.as_str(),
                evidence_artifact_id,
                rollback_target.to_string(),
                now
            ],
        )?;
        let seq = tx.last_insert_rowid();
        let mut target_map = rollback_target.as_object().cloned().unwrap_or_default();
        target_map.insert("seq".into(), json!(seq));
        let rollback_target = Value::Object(target_map);
        tx.execute(
            "UPDATE registry_promotions SET rollback_target_json = ?1 WHERE rowid = ?2",
            params![rollback_target.to_string(), seq],
        )?;
        tx.execute(
            "UPDATE registry_artifacts SET channel = ?1, updated_at_ms = ?2 WHERE id = ?3",
            params![target_channel.as_str(), now, artifact_id],
        )?;
        if let Some(incumbent) = &restored {
            tx.execute(
                "UPDATE registry_artifacts SET channel = ?1, updated_at_ms = ?2 WHERE id = ?3",
                params![from.as_str(), now, incumbent.id],
            )?;
        }
        self.append_event_tx(
            &tx,
            current.provenance_task_id.as_deref(),
            current.provenance_run_id.as_deref(),
            "promotion.rolled_back",
            actor.surface.as_str(),
            Some(&actor.id),
            json!({
                "schema_version": 1,
                "artifact_id": artifact_id,
                "kind": current.kind,
                "name": current.name,
                "version": current.version,
                "from_channel": from.as_str(),
                "to_channel": target_channel.as_str(),
                "restored_artifact_id": restored.as_ref().map(|r| r.id.clone()),
                "restored_version": restored.as_ref().map(|r| r.version.clone()),
                "evidence_artifact_id": evidence_artifact_id,
                "rollback_target": rollback_target,
                "seq": seq,
                "actor": actor.provenance(),
            }),
        )?;
        let row = tx.query_row(
            "SELECT * FROM registry_artifacts WHERE id = ?1",
            params![artifact_id],
            registry_artifact_from_row,
        )?;
        tx.commit()?;
        Ok(row)
    }

    /// Pin exact artifact versions to a task (spec §7.3).
    /// Pins are immutable once set: re-pinning the same
    /// version replays, a different version conflicts —
    /// upgrades apply to new tasks.
    pub fn pin_task_artifacts(
        &self,
        actor: &Actor,
        task_id: &str,
        pins: &[(String, String, String)],
    ) -> StoreResult<Vec<TaskArtifactPinRow>> {
        self.ensure_writable()?;
        if actor.surface == ActorSurface::View {
            return Err(StoreError::Validation(
                "view surface may not pin task artifacts".into(),
            ));
        }
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let task_exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM tasks WHERE id = ?1)",
            params![task_id],
            |row| row.get(0),
        )?;
        if !task_exists {
            return Err(StoreError::NotFound(format!("task {task_id}")));
        }
        if actor.surface == ActorSurface::Agent {
            // Pin squat (review medium): an agent pins only its
            // own task (actor id is the task or one of its
            // runs), never another task's immutable pin slot.
            let own_task: bool = actor.id == task_id
                || tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM runs WHERE id = ?1 AND task_id = ?2)",
                    params![actor.id, task_id],
                    |row| row.get(0),
                )?;
            if !own_task {
                return Err(StoreError::Validation(format!(
                    "agent may pin artifacts only to its own task; {task_id} belongs to another principal"
                )));
            }
        }
        let now = now_ms();
        for (kind, name, version) in pins {
            let artifact: RegistryArtifactRow = tx
                .query_row(
                    "SELECT * FROM registry_artifacts WHERE kind = ?1 AND name = ?2 AND version = ?3",
                    params![kind, name, version],
                    registry_artifact_from_row,
                )
                .optional()?
                .ok_or_else(|| {
                    StoreError::NotFound(format!(
                        "registry artifact {kind}/{name}@{version} to pin"
                    ))
                })?;
            // Proposed is not runnable and not pinnable,
            // whoever asks (review medium): a pin resolves to
            // dev/preview/prod only. Agent pins stay
            // preview/prod-only below.
            if matches!(
                artifact.channel.as_str(),
                "proposed" | "revoked" | "rejected"
            ) {
                return Err(StoreError::Validation(format!(
                    "cannot pin {kind}/{name}@{version}: channel is {}; pins resolve to dev/preview/prod only",
                    artifact.channel
                )));
            }
            if actor.surface == ActorSurface::Agent
                && !matches!(artifact.channel.as_str(), "preview" | "prod")
            {
                return Err(StoreError::Validation(format!(
                    "agent may pin only preview/prod artifacts; {kind}/{name}@{version} is {}",
                    artifact.channel
                )));
            }
            let existing: Option<TaskArtifactPinRow> = tx
                .query_row(
                    "SELECT * FROM task_artifact_pins WHERE task_id = ?1 AND kind = ?2 AND name = ?3",
                    params![task_id, kind, name],
                    task_pin_from_row,
                )
                .optional()?;
            match existing {
                Some(pin) if pin.version == *version => {}
                Some(pin) => {
                    return Err(StoreError::Conflict(format!(
                        "task {task_id} already pins {kind}/{name}@{}; pins are exact and immutable, upgrades apply to new tasks",
                        pin.version
                    )));
                }
                None => {
                    tx.execute(
                        "INSERT INTO task_artifact_pins(task_id, artifact_id, kind, name, version, pinned_at_ms)
                         VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                        params![task_id, artifact.id, kind, name, version, now],
                    )?;
                }
            }
        }
        self.append_event_tx(
            &tx,
            Some(task_id),
            None,
            "registry.pinned",
            actor.surface.as_str(),
            Some(&actor.id),
            json!({
                "schema_version": 1,
                "task_id": task_id,
                "pins": pins
                    .iter()
                    .map(|(kind, name, version)| json!({"kind": kind, "name": name, "version": version}))
                    .collect::<Vec<_>>(),
                "actor": actor.provenance(),
            }),
        )?;
        let mut stmt =
            tx.prepare("SELECT * FROM task_artifact_pins WHERE task_id = ?1 ORDER BY kind, name")?;
        let rows = stmt.query_map(params![task_id], task_pin_from_row)?;
        let pins_out = rows.collect::<std::result::Result<_, _>>()?;
        drop(stmt);
        tx.commit()?;
        Ok(pins_out)
    }

    pub fn task_artifact_pins(&self, task_id: &str) -> StoreResult<Vec<TaskArtifactPinRow>> {
        let conn = self.lock();
        let mut stmt = conn
            .prepare("SELECT * FROM task_artifact_pins WHERE task_id = ?1 ORDER BY kind, name")?;
        let rows = stmt.query_map(params![task_id], task_pin_from_row)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Revoked/rejected/missing pins for a task. The executor
    /// checks this before work: a run pinning a revoked
    /// version fails honestly at next use, never silently
    /// swaps versions mid-run (spec §7.3).
    pub fn check_task_pins(&self, task_id: &str) -> StoreResult<Vec<PinViolation>> {
        let pins = self.task_artifact_pins(task_id)?;
        let mut violations = Vec::new();
        for pin in pins {
            match self.get_registry_artifact(&pin.artifact_id)? {
                None => violations.push(PinViolation {
                    kind: pin.kind,
                    name: pin.name,
                    version: pin.version,
                    problem: "missing".to_string(),
                }),
                Some(artifact) if matches!(artifact.channel.as_str(), "revoked" | "rejected") => {
                    violations.push(PinViolation {
                        kind: pin.kind,
                        name: pin.name,
                        version: pin.version,
                        problem: artifact.channel.clone(),
                    });
                }
                Some(_) => {}
            }
        }
        Ok(violations)
    }

    /// Stamp a task's derived source_kind (slice 4 §5.1:
    /// self-modification is kernel-derived, including for
    /// children spawned from a self-task whose row the child
    /// store creates as plain `child`).
    pub fn set_task_source_kind(&self, task_id: &str, source_kind: &str) -> StoreResult<()> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE tasks SET source_kind = ?1, updated_at_ms = ?2 WHERE id = ?3",
            params![source_kind, now_ms(), task_id],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound(format!("task {task_id}")));
        }
        self.append_event_tx(
            &tx,
            Some(task_id),
            None,
            "task.source_kind_derived",
            "kernel",
            None,
            json!({
                "schema_version": 1,
                "task_id": task_id,
                "source_kind": source_kind,
            }),
        )?;
        tx.commit()?;
        Ok(())
    }

    // ---- provider candidates (spec §6) ----

    /// Create (or, while still a candidate/rejected, revise)
    /// a provider candidate definition. Candidates start
    /// disabled: present in the registry, absent from
    /// rotation. Definitions carry env-var names only.
    pub fn upsert_provider_candidate(
        &self,
        actor: &Actor,
        entry_name: &str,
        definition: &Value,
    ) -> StoreResult<ProviderCandidateRow> {
        self.ensure_writable()?;
        if actor.surface == ActorSurface::View {
            return Err(StoreError::Validation(
                "view surface may not propose provider candidates".into(),
            ));
        }
        validate_provider_candidate_definition(entry_name, definition)
            .map_err(StoreError::Validation)?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let existing: Option<ProviderCandidateRow> = tx
            .query_row(
                "SELECT * FROM provider_candidates WHERE entry_name = ?1",
                params![entry_name],
                provider_candidate_from_row,
            )
            .optional()?;
        let now = now_ms();
        match &existing {
            None => {
                tx.execute(
                    "INSERT INTO provider_candidates(entry_name, definition_json, state, probe_artifact_ids_json, tier, tier_evidence_artifact_id, rejection_reason, created_at_ms, updated_at_ms)
                     VALUES(?1, ?2, 'candidate', '[]', NULL, NULL, NULL, ?3, ?3)",
                    params![entry_name, definition.to_string(), now],
                )?;
            }
            Some(row) if matches!(row.state.as_str(), "candidate" | "rejected") => {
                tx.execute(
                    "UPDATE provider_candidates SET definition_json = ?1, state = 'candidate',
                            rejection_reason = NULL, updated_at_ms = ?2 WHERE entry_name = ?3",
                    params![definition.to_string(), now, entry_name],
                )?;
            }
            Some(row) => {
                return Err(StoreError::Conflict(format!(
                    "provider candidate '{entry_name}' is in state {}; its definition is frozen once probing starts",
                    row.state
                )));
            }
        }
        self.append_event_tx(
            &tx,
            None,
            None,
            "provider.candidate_registered",
            actor.surface.as_str(),
            Some(&actor.id),
            json!({
                "schema_version": 1,
                "entry_name": entry_name,
                "state": "candidate",
                "actor": actor.provenance(),
            }),
        )?;
        let row = tx.query_row(
            "SELECT * FROM provider_candidates WHERE entry_name = ?1",
            params![entry_name],
            provider_candidate_from_row,
        )?;
        tx.commit()?;
        Ok(row)
    }

    pub fn get_provider_candidate(
        &self,
        entry_name: &str,
    ) -> StoreResult<Option<ProviderCandidateRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM provider_candidates WHERE entry_name = ?1",
                params![entry_name],
                provider_candidate_from_row,
            )
            .optional()?)
    }

    pub fn list_provider_candidates(
        &self,
        state: Option<&str>,
    ) -> StoreResult<Vec<ProviderCandidateRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM provider_candidates WHERE (?1 IS NULL OR state = ?1) ORDER BY entry_name",
        )?;
        let rows = stmt.query_map(params![state], provider_candidate_from_row)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Advance a candidate and/or record probe + tier evidence
    /// (spec §§6.1–6.3). Prod admission is operator-only.
    /// Setting a tier requires evidence artifact, except an
    /// operator override recorded as such in the event.
    /// Reaching `probed` appends `provider.candidate_probed`;
    /// a tier change appends `provider.tier_changed`.
    #[allow(clippy::too_many_arguments)]
    pub fn update_provider_candidate(
        &self,
        actor: &Actor,
        entry_name: &str,
        to_state: Option<ProviderCandidateState>,
        probe_artifact_id: Option<&str>,
        tier: Option<&str>,
        tier_evidence_artifact_id: Option<&str>,
        rejection_reason: Option<&str>,
    ) -> StoreResult<ProviderCandidateRow> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let row = self.update_provider_candidate_tx(
            &tx,
            actor,
            entry_name,
            to_state,
            probe_artifact_id,
            tier,
            tier_evidence_artifact_id,
            rejection_reason,
        )?;
        tx.commit()?;
        Ok(row)
    }

    /// Candidate state move inside a caller-owned transaction
    /// (see `promote_artifact_tx`).
    #[allow(clippy::too_many_arguments)]
    fn update_provider_candidate_tx(
        &self,
        tx: &Transaction,
        actor: &Actor,
        entry_name: &str,
        to_state: Option<ProviderCandidateState>,
        probe_artifact_id: Option<&str>,
        tier: Option<&str>,
        tier_evidence_artifact_id: Option<&str>,
        rejection_reason: Option<&str>,
    ) -> StoreResult<ProviderCandidateRow> {
        if actor.surface == ActorSurface::View {
            return Err(StoreError::Validation(
                "view surface may not mutate provider candidates".into(),
            ));
        }
        if let Some(tier) = tier {
            if !valid_minimum_tier(tier) {
                return Err(StoreError::Validation(format!(
                    "provider tier '{tier}' invalid: weak|standard|strong"
                )));
            }
            if tier_evidence_artifact_id.is_none() && actor.surface != ActorSurface::Operator {
                return Err(StoreError::Validation(
                    "assigning a capability tier requires recorded evidence (benchmark/probe artifact); config may lower freely, raising needs evidence or a recorded oz override (spec §§4, 6.3)".into(),
                ));
            }
        }
        let current: ProviderCandidateRow = tx
            .query_row(
                "SELECT * FROM provider_candidates WHERE entry_name = ?1",
                params![entry_name],
                provider_candidate_from_row,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("provider candidate {entry_name}")))?;
        let from = ProviderCandidateState::parse(&current.state).ok_or_else(|| {
            StoreError::Other(anyhow!(
                "provider candidate {entry_name} has corrupt state '{}'",
                current.state
            ))
        })?;
        let to = to_state.unwrap_or(from);
        if to != from && !from.can_transition_to(to) {
            return Err(StoreError::InvalidTransition(format!(
                "provider candidate '{entry_name}' cannot move {} -> {}; lifecycle is candidate -> probing -> probed -> preview -> prod, or -> rejected",
                from.as_str(),
                to.as_str()
            )));
        }
        if to == ProviderCandidateState::Prod && actor.surface != ActorSurface::Operator {
            return Err(StoreError::Validation(
                "admitting a provider candidate to prod is oz's call, unconditionally: operator surface required (spec §4)".into(),
            ));
        }
        if to == ProviderCandidateState::Preview
            && from != ProviderCandidateState::Preview
            && actor.surface == ActorSurface::Agent
            && !(self.kernel_config().accretion.auto_preview && actor.id == "auto_preview")
        {
            return Err(StoreError::Validation(
                "probed -> preview by an agent requires the recorded auto_preview policy actor (default off); operator promotion is required otherwise".into(),
            ));
        }
        // Evidence artifacts must exist (review H5: probe_fake
        // and unrelated ids passed as probe/tier evidence).
        for (what, evidence_id) in [
            ("probe", probe_artifact_id),
            ("tier evidence", tier_evidence_artifact_id),
        ] {
            if let Some(evidence_id) = evidence_id {
                let exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM artifacts WHERE id = ?1)",
                    params![evidence_id],
                    |row| row.get(0),
                )?;
                if !exists {
                    return Err(StoreError::Validation(format!(
                        "provider candidate '{entry_name}' {what} artifact {evidence_id} does not exist; evidence must be a recorded artifact"
                    )));
                }
            }
        }
        if let Some(reason) = rejection_reason {
            reject_secret_shaped(&json!({ "rejection_reason": reason }), "rejection reason")
                .map_err(StoreError::Validation)?;
        }
        let mut probe_ids = current.probe_artifact_ids.clone();
        if let Some(probe_id) = probe_artifact_id {
            if !probe_ids.iter().any(|p| p == probe_id) {
                probe_ids.push(probe_id.to_string());
            }
        }
        let now = now_ms();
        tx.execute(
            "UPDATE provider_candidates SET state = ?1, probe_artifact_ids_json = ?2,
                    tier = COALESCE(?3, tier),
                    tier_evidence_artifact_id = COALESCE(?4, tier_evidence_artifact_id),
                    rejection_reason = CASE WHEN ?1 = 'rejected' THEN ?5 ELSE rejection_reason END,
                    updated_at_ms = ?6
             WHERE entry_name = ?7",
            params![
                to.as_str(),
                serde_json::to_string(&probe_ids).unwrap_or_else(|_| "[]".into()),
                tier,
                tier_evidence_artifact_id,
                rejection_reason,
                now,
                entry_name
            ],
        )?;
        if to == ProviderCandidateState::Probed && from != ProviderCandidateState::Probed {
            self.append_event_tx(
                tx,
                None,
                None,
                "provider.candidate_probed",
                actor.surface.as_str(),
                Some(&actor.id),
                json!({
                    "schema_version": 1,
                    "entry_name": entry_name,
                    "probe_artifact_ids": probe_ids,
                    "actor": actor.provenance(),
                }),
            )?;
        }
        if let Some(tier) = tier {
            if current.tier.as_deref() != Some(tier) {
                self.append_event_tx(
                    tx,
                    None,
                    None,
                    "provider.tier_changed",
                    actor.surface.as_str(),
                    Some(&actor.id),
                    json!({
                        "schema_version": 1,
                        "entry_name": entry_name,
                        "from_tier": current.tier,
                        "to_tier": tier,
                        "tier_evidence_artifact_id": tier_evidence_artifact_id,
                        "oz_override": tier_evidence_artifact_id.is_none(),
                        "actor": actor.provenance(),
                    }),
                )?;
            }
        }
        if to != from && !matches!(to, ProviderCandidateState::Probed) {
            self.append_event_tx(
                tx,
                None,
                None,
                "provider.candidate_state_changed",
                actor.surface.as_str(),
                Some(&actor.id),
                json!({
                    "schema_version": 1,
                    "entry_name": entry_name,
                    "from_state": from.as_str(),
                    "to_state": to.as_str(),
                    "rejection_reason": rejection_reason,
                    "actor": actor.provenance(),
                }),
            )?;
        }
        let row = tx.query_row(
            "SELECT * FROM provider_candidates WHERE entry_name = ?1",
            params![entry_name],
            provider_candidate_from_row,
        )?;
        Ok(row)
    }

    // ---- quirk fixtures (spec §6.4) ----

    /// Record a provider-quirk fixture: provider, field/shape,
    /// observed failure, redacted recorded exchange, fix
    /// commit. A new quirk becomes a fixture before it becomes
    /// a fix, so the failure stays reproducible.
    pub fn add_quirk_fixture(
        &self,
        actor: &Actor,
        provider: &str,
        name: &str,
        fixture_artifact_id: Option<&str>,
        fix_commit: Option<&str>,
        detail: &Value,
    ) -> StoreResult<QuirkFixtureRow> {
        self.ensure_writable()?;
        if actor.surface == ActorSurface::View {
            return Err(StoreError::Validation(
                "view surface may not record quirk fixtures".into(),
            ));
        }
        if provider.trim().is_empty() || name.trim().is_empty() {
            return Err(StoreError::Validation(
                "quirk fixture requires non-empty provider and name".into(),
            ));
        }
        reject_secret_shaped(detail, "quirk fixture detail").map_err(StoreError::Validation)?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let existing: Option<QuirkFixtureRow> = tx
            .query_row(
                "SELECT * FROM quirk_fixtures WHERE provider = ?1 AND name = ?2",
                params![provider, name],
                quirk_fixture_from_row,
            )
            .optional()?;
        if let Some(existing) = existing {
            if existing.fixture_artifact_id.as_deref() == fixture_artifact_id {
                return Ok(existing);
            }
            return Err(StoreError::Conflict(format!(
                "quirk fixture {provider}/{name} already recorded with fixture artifact {:?}; fixtures are evidence, record a new name for a new exchange",
                existing.fixture_artifact_id
            )));
        }
        let id = new_id("quirk");
        tx.execute(
            "INSERT INTO quirk_fixtures(id, provider, name, fixture_artifact_id, fix_commit, detail_json, created_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                provider,
                name,
                fixture_artifact_id,
                fix_commit,
                detail.to_string(),
                now_ms()
            ],
        )?;
        self.append_event_tx(
            &tx,
            None,
            None,
            "provider.quirk_fixture_recorded",
            actor.surface.as_str(),
            Some(&actor.id),
            json!({
                "schema_version": 1,
                "quirk_id": id,
                "provider": provider,
                "name": name,
                "fixture_artifact_id": fixture_artifact_id,
                "fix_commit": fix_commit,
                "actor": actor.provenance(),
            }),
        )?;
        let row = tx.query_row(
            "SELECT * FROM quirk_fixtures WHERE id = ?1",
            params![id],
            quirk_fixture_from_row,
        )?;
        tx.commit()?;
        Ok(row)
    }

    pub fn list_quirk_fixtures(&self, provider: Option<&str>) -> StoreResult<Vec<QuirkFixtureRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM quirk_fixtures WHERE (?1 IS NULL OR provider = ?1) ORDER BY provider, name",
        )?;
        let rows = stmt.query_map(params![provider], quirk_fixture_from_row)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn get_quirk_fixture(&self, id: &str) -> StoreResult<Option<QuirkFixtureRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM quirk_fixtures WHERE id = ?1",
                params![id],
                quirk_fixture_from_row,
            )
            .optional()?)
    }

    // ---- promotion requests (spec §§5.3–5.4, 11) ----

    /// Create a promotion request with gate evidence. The
    /// request is the artifact oz decides on; deciding it
    /// records the decision, executing the promotion is the
    /// promotion machinery's job (operator surface).
    #[allow(clippy::too_many_arguments)]
    pub fn create_promotion_request(
        &self,
        actor: &Actor,
        task_id: Option<&str>,
        kind: &str,
        artifact_id: Option<&str>,
        provider_entry_name: Option<&str>,
        target_channel: Option<&str>,
        gates: &Value,
        rollback_target: &Value,
    ) -> StoreResult<PromotionRequestRow> {
        self.ensure_writable()?;
        if actor.surface == ActorSurface::View {
            return Err(StoreError::Validation(
                "view surface may not create promotion requests".into(),
            ));
        }
        if !matches!(kind, "deploy" | "artifact" | "provider") {
            return Err(StoreError::Validation(format!(
                "promotion request kind '{kind}' invalid: deploy|artifact|provider"
            )));
        }
        if let Some(target) = target_channel {
            if Channel::parse(target).is_none() && ProviderCandidateState::parse(target).is_none() {
                return Err(StoreError::Validation(format!(
                    "promotion request target_channel '{target}' invalid"
                )));
            }
        }
        if !gates.is_object() {
            return Err(StoreError::Validation(
                "promotion request gates must be a JSON object of gate evidence (build/tests/lint/review/migration/quirk)".into(),
            ));
        }
        reject_secret_shaped(gates, "promotion request gates").map_err(StoreError::Validation)?;
        reject_secret_shaped(rollback_target, "promotion request rollback target")
            .map_err(StoreError::Validation)?;
        let prod_bound = kind == "deploy" || target_channel == Some("prod");
        if prod_bound && !rollback_target.is_object() {
            return Err(StoreError::Validation(
                "a prod-bound promotion request must record its rollback target (prior version/binary hash/db backup) before it can be decided; a promotion without one refuses to start (spec §4)".into(),
            ));
        }
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        // Artifact-bound requests record the server-derived
        // rollback target (current channel/version/hash +
        // allowlisted deploy extras), never the caller's
        // identity claims (review H4).
        let derived_rollback;
        let rollback_target = if let Some(artifact_id) = artifact_id {
            // A named artifact that does not exist is an error,
            // never a fallback to the caller's rollback target.
            let artifact = tx
                .query_row(
                    "SELECT * FROM registry_artifacts WHERE id = ?1",
                    params![artifact_id],
                    registry_artifact_from_row,
                )
                .optional()?
                .ok_or_else(|| StoreError::NotFound(format!("registry artifact {artifact_id}")))?;
            let mut target = serde_json::Map::new();
            target.insert("artifact_id".into(), json!(artifact.id));
            target.insert("kind".into(), json!(artifact.kind));
            target.insert("name".into(), json!(artifact.name));
            target.insert("version".into(), json!(artifact.version));
            target.insert("content_hash".into(), json!(artifact.content_hash));
            target.insert("channel".into(), json!(artifact.channel));
            for (key, value) in rollback_extras(Some(rollback_target))? {
                target.insert(key, value);
            }
            derived_rollback = Value::Object(target);
            &derived_rollback
        } else {
            rollback_target
        };
        let now = now_ms();
        let id = new_id("promreq");
        tx.execute(
            "INSERT INTO promotion_requests(id, task_id, kind, artifact_id, provider_entry_name, target_channel, gates_json, rollback_target_json, state, requested_by, decided_by, decided_at_ms, created_at_ms, updated_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, NULL, NULL, ?10, ?10)",
            params![
                id,
                task_id,
                kind,
                artifact_id,
                provider_entry_name,
                target_channel,
                gates.to_string(),
                rollback_target.to_string(),
                actor.provenance(),
                now
            ],
        )?;
        self.append_event_tx(
            &tx,
            task_id,
            None,
            "promotion.requested",
            actor.surface.as_str(),
            Some(&actor.id),
            json!({
                "schema_version": 1,
                "promotion_request_id": id,
                "kind": kind,
                "artifact_id": artifact_id,
                "provider_entry_name": provider_entry_name,
                "target_channel": target_channel,
                "gates": gates,
                "rollback_target": rollback_target,
                "actor": actor.provenance(),
            }),
        )?;
        let row = tx.query_row(
            "SELECT * FROM promotion_requests WHERE id = ?1",
            params![id],
            promotion_request_from_row,
        )?;
        tx.commit()?;
        Ok(row)
    }

    pub fn get_promotion_request(&self, id: &str) -> StoreResult<Option<PromotionRequestRow>> {
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM promotion_requests WHERE id = ?1",
                params![id],
                promotion_request_from_row,
            )
            .optional()?)
    }

    pub fn list_promotion_requests(
        &self,
        state: Option<&str>,
        limit: i64,
    ) -> StoreResult<Vec<PromotionRequestRow>> {
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM promotion_requests WHERE (?1 IS NULL OR state = ?1)
             ORDER BY created_at_ms DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(
            params![state, limit.clamp(1, 10_000)],
            promotion_request_from_row,
        )?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Decide a pending promotion request. Prod-bound
    /// requests (deploy, or target prod) are oz-only by actor
    /// surface; approval expiry/silence is never consent, so
    /// only an explicit decide moves state.
    pub fn decide_promotion_request(
        &self,
        actor: &Actor,
        id: &str,
        approve: bool,
    ) -> StoreResult<PromotionRequestRow> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let current = Self::load_pending_promotion_tx(&tx, actor, id)?;
        self.authorize_promotion_decision(actor, &current, approve)?;
        let row = self.mark_promotion_decided_tx(&tx, actor, &current, approve)?;
        tx.commit()?;
        Ok(row)
    }

    /// Decide a promotion request AND apply its channel move
    /// in one transaction: artifact/provider move, promotion
    /// history, events, and the request's decided state commit
    /// together or not at all. There is no moved-but-pending
    /// (or decided-but-unmoved) window for a crash/retry to
    /// land in. The deploy-kind file record and preview
    /// verification stay outside the DB transaction by nature
    /// (filesystem/process); the api creates the deploy record
    /// first, so a failed transaction leaves an awaiting
    /// deploy record with the request still pending and the
    /// artifact unmoved — retryable, never half-applied.
    pub fn decide_and_apply_promotion_request(
        &self,
        actor: &Actor,
        id: &str,
        approve: bool,
    ) -> StoreResult<PromotionRequestRow> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let current = Self::load_pending_promotion_tx(&tx, actor, id)?;
        self.authorize_promotion_decision(actor, &current, approve)?;
        if approve {
            let to_raw = current.target_channel.as_deref().unwrap_or("");
            match current.kind.as_str() {
                "deploy" | "artifact" => {
                    let artifact_id = current.artifact_id.as_deref().ok_or_else(|| {
                        StoreError::Validation(format!(
                            "promotion request {id} kind '{}' names no artifact",
                            current.kind
                        ))
                    })?;
                    let to = Channel::parse(to_raw).ok_or_else(|| {
                        StoreError::InvalidTransition(format!(
                            "stored target channel '{to_raw}' is invalid"
                        ))
                    })?;
                    self.promote_artifact_tx(
                        &tx,
                        actor,
                        artifact_id,
                        to,
                        None,
                        Some(current.rollback_target.clone()),
                    )?;
                }
                "provider" => {
                    let candidate_name =
                        current.provider_entry_name.as_deref().ok_or_else(|| {
                            StoreError::Validation(format!(
                                "promotion request {id} kind 'provider' names no candidate"
                            ))
                        })?;
                    let to_state = match to_raw {
                        "preview" => ProviderCandidateState::Preview,
                        "prod" => ProviderCandidateState::Prod,
                        _ => {
                            return Err(StoreError::InvalidTransition(format!(
                                "provider target channel '{to_raw}' is invalid"
                            )))
                        }
                    };
                    self.update_provider_candidate_tx(
                        &tx,
                        actor,
                        candidate_name,
                        Some(to_state),
                        None,
                        None,
                        None,
                        None,
                    )?;
                }
                other => {
                    return Err(StoreError::Validation(format!(
                        "promotion request {id} kind '{other}' is not decidable"
                    )))
                }
            }
        }
        let row = self.mark_promotion_decided_tx(&tx, actor, &current, approve)?;
        tx.commit()?;
        Ok(row)
    }

    fn load_pending_promotion_tx(
        tx: &Transaction,
        actor: &Actor,
        id: &str,
    ) -> StoreResult<PromotionRequestRow> {
        if actor.surface == ActorSurface::View {
            return Err(StoreError::Validation(
                "view surface may not decide promotion requests".into(),
            ));
        }
        let current: PromotionRequestRow = tx
            .query_row(
                "SELECT * FROM promotion_requests WHERE id = ?1",
                params![id],
                promotion_request_from_row,
            )
            .optional()?
            .ok_or_else(|| StoreError::NotFound(format!("promotion request {id}")))?;
        if current.state != "pending" {
            return Err(StoreError::InvalidTransition(format!(
                "promotion request {id} is already {}; only pending requests can be decided",
                current.state
            )));
        }
        Ok(current)
    }

    fn authorize_promotion_decision(
        &self,
        actor: &Actor,
        current: &PromotionRequestRow,
        approve: bool,
    ) -> StoreResult<()> {
        let prod_bound =
            current.kind == "deploy" || current.target_channel.as_deref() == Some("prod");
        if prod_bound && actor.surface != ActorSurface::Operator {
            return Err(StoreError::Validation(
                "deciding a prod-bound promotion request is oz's call, unconditionally: operator surface required (spec §4)".into(),
            ));
        }
        if actor.surface == ActorSurface::Agent {
            // No self-approval at the store surface (review
            // medium: agent approved its own preview request
            // with gates={}). The only agent approval is the
            // recorded auto_preview policy actor deciding a
            // preview-bound request it did not request, with
            // the policy switch on. An agent may withdraw
            // (reject) its own request; it may not decide
            // another principal's.
            let own_request = current.requested_by == actor.provenance();
            if approve {
                let policy_preview = actor.id == "auto_preview"
                    && self.kernel_config().accretion.auto_preview
                    && current.target_channel.as_deref() == Some("preview")
                    && !own_request;
                if !policy_preview {
                    return Err(StoreError::Validation(
                        "agent may not approve promotion requests; approval is the operator's, or the recorded auto_preview policy actor for preview-bound requests it did not request".into(),
                    ));
                }
            } else if !own_request {
                return Err(StoreError::Validation(
                    "agent may reject only its own promotion requests (withdrawal); deciding another principal's request is the operator's".into(),
                ));
            }
        }
        Ok(())
    }

    fn mark_promotion_decided_tx(
        &self,
        tx: &Transaction,
        actor: &Actor,
        current: &PromotionRequestRow,
        approve: bool,
    ) -> StoreResult<PromotionRequestRow> {
        let id = current.id.as_str();
        let now = now_ms();
        let state = if approve { "approved" } else { "rejected" };
        tx.execute(
            "UPDATE promotion_requests SET state = ?1, decided_by = ?2, decided_at_ms = ?3, updated_at_ms = ?3 WHERE id = ?4 AND state = 'pending'",
            params![state, actor.provenance(), now, id],
        )?;
        self.append_event_tx(
            tx,
            current.task_id.as_deref(),
            None,
            "promotion.decided",
            actor.surface.as_str(),
            Some(&actor.id),
            json!({
                "schema_version": 1,
                "promotion_request_id": id,
                "kind": current.kind,
                "target_channel": current.target_channel,
                "state": state,
                "decided_by": actor.provenance(),
            }),
        )?;
        let row = tx.query_row(
            "SELECT * FROM promotion_requests WHERE id = ?1",
            params![id],
            promotion_request_from_row,
        )?;
        Ok(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_store(label: &str) -> (PathBuf, KernelStore) {
        let home =
            std::env::temp_dir().join(format!("kernel-store-{}-{}", label, uuid::Uuid::new_v4()));
        let store = KernelStore::open(&home, Redactor::default()).unwrap();
        (home, store)
    }

    fn make_task(store: &KernelStore) -> CreatedTask {
        store
            .create_task(&CreateTaskRequest::new("test task"), None, None, None)
            .unwrap()
    }

    fn make_required_process(
        store: &KernelStore,
        task_id: &str,
        run_id: &str,
        status: &str,
        exit_code: Option<i64>,
    ) -> ProcessRow {
        make_required_process_cmd(
            store,
            task_id,
            run_id,
            status,
            exit_code,
            Some(&["false".to_string()]),
            None,
            None,
            "/tmp",
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn make_required_process_cmd(
        store: &KernelStore,
        task_id: &str,
        run_id: &str,
        status: &str,
        exit_code: Option<i64>,
        argv: Option<&[String]>,
        shell_kind: Option<&str>,
        command_text: Option<&str>,
        cwd: &str,
    ) -> ProcessRow {
        let row = store
            .create_process(
                run_id,
                task_id,
                None,
                "tool",
                argv,
                shell_kind,
                command_text,
                cwd,
                "boot-test",
                true,
                false,
            )
            .unwrap();
        store
            .update_process(
                &row.id,
                task_id,
                run_id,
                status,
                None,
                None,
                exit_code,
                None,
                None,
                None,
                json!({}),
            )
            .unwrap();
        store.get_process(&row.id).unwrap().unwrap()
    }

    #[test]
    fn closed_clone_cannot_write_successor_or_reacquire_lock() {
        let (home, store) = open_store("closed-clone");
        let created = make_task(&store);
        let old_clone = store.clone();
        let read_view = store.read_only_view();
        // Read-only view: reads work, mutations refuse, and a
        // clone of the view stays read-only.
        assert!(read_view.get_task(&created.task.id).unwrap().is_some());
        assert!(read_view
            .append_event(None, None, "test.event", "human", json!({}))
            .is_err());
        assert!(read_view
            .clone()
            .append_event(None, None, "test.event", "human", json!({}))
            .is_err());
        // Shutdown start closes the generation to external clones.
        store.close_for_shutdown();
        assert!(old_clone.is_closed());
        assert!(old_clone
            .append_event(None, None, "test.event", "human", json!({}))
            .is_err());
        // Internal clone may still write during the drain, but
        // not after the seal at lock release.
        let internal = store.internal_clone();
        assert!(internal
            .append_event(None, None, "test.drain", "kernel", json!({}))
            .is_ok());
        store.release_instance_lock();
        assert!(internal
            .append_event(None, None, "test.event", "kernel", json!({}))
            .is_err());
        assert!(old_clone.acquire_instance_lock().is_err());
        // Successor opens the home; the old clone still cannot
        // write into its DB.
        let successor = KernelStore::open(&home, Redactor::default()).unwrap();
        assert!(old_clone
            .append_event(None, None, "test.event", "human", json!({}))
            .is_err());
        assert!(successor
            .append_event(None, None, "test.event", "human", json!({}))
            .is_ok());
        successor.release_instance_lock();
    }

    #[test]
    fn concurrent_external_clone_mutator_cannot_commit_into_successor() {
        // Rereview3 verdict 3 probe shape: an external-clone
        // create_artifact started pre-shutdown (past the
        // pre-lock gate, in redact/hash/file-write or blocked
        // on the conn mutex) must not commit its row after
        // shutdown seals and a successor opens. An orphan
        // content-addressed file with no row is acceptable.
        let (home, store) = open_store("closed-clone-concurrent");
        let created = make_task(&store);
        let external = store.external_clone();
        // Hold the conn so the mutator blocks pre-commit.
        let conn_guard = store.lock();
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let task_id = created.task.id.clone();
        let run_id = created.run.id.clone();
        let mutator = std::thread::spawn(move || {
            let _ = started_tx.send(());
            // Large enough that redact/hash/file-write is a
            // real pre-lock phase, not an instant.
            let bytes = vec![b'x'; 4 * 1024 * 1024];
            external.create_artifact(
                Some(&task_id),
                Some(&run_id),
                "test",
                "text/plain",
                &bytes,
                None,
                json!({}),
            )
        });
        started_rx.recv().unwrap();
        // Let the mutator pass the pre-lock gate and reach the
        // file write / conn block before shutdown starts.
        std::thread::sleep(std::time::Duration::from_millis(100));
        store.close_for_shutdown();
        drop(conn_guard);
        let outcome = mutator.join().unwrap();
        assert!(
            outcome.is_err(),
            "mutator started pre-shutdown must refuse after close, got {outcome:?}"
        );
        store.release_instance_lock();
        let successor = KernelStore::open(&home, Redactor::default()).unwrap();
        assert!(
            successor
                .artifacts_for_run(&created.run.id)
                .unwrap()
                .is_empty(),
            "no artifact row may land in the successor generation"
        );
        successor.release_instance_lock();
    }

    #[test]
    fn seal_waits_for_conn_lock_and_then_refuses_internal_writers() {
        // Seal-under-conn-lock: release_instance_lock cannot
        // complete (and no successor can open) while a mutator
        // holds the conn; once it seals, internal writers
        // refuse too.
        let (home, store) = open_store("seal-conn-lock");
        let created = make_task(&store);
        let internal = store.internal_clone();
        let conn_guard = store.lock();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let sealer_store = store.clone();
        let sealer = std::thread::spawn(move || {
            sealer_store.release_instance_lock();
            let _ = done_tx.send(());
        });
        assert!(
            done_rx
                .recv_timeout(std::time::Duration::from_millis(150))
                .is_err(),
            "seal must wait for the conn lock"
        );
        drop(conn_guard);
        done_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("seal completes once the conn frees");
        sealer.join().unwrap();
        assert!(internal
            .append_event(
                Some(&created.task.id),
                Some(&created.run.id),
                "test.event",
                "kernel",
                json!({})
            )
            .is_err());
        let successor = KernelStore::open(&home, Redactor::default()).unwrap();
        successor.release_instance_lock();
    }

    #[test]
    fn pre_grant_id_db_gains_column_on_open() {
        // Additive migration (rereview3 verdict 2): a DB from
        // before approvals.grant_id reopens, gains the column,
        // old rows read grant_id=None, new decisions persist it.
        let (home, store) = open_store("grant-id-migration");
        let created = make_task(&store);
        let scope = GrantScope {
            capability: Some("existing_checkout_write".to_string()),
            path: Some("/tmp/checkout-migration".to_string()),
            ..Default::default()
        };
        let approval = store
            .create_approval(
                &created.task.id,
                &created.run.id,
                None,
                "existing_checkout",
                "write in checkout",
                json!({}),
                &scope,
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        store.release_instance_lock();
        drop(store);
        {
            let conn = Connection::open(home.join("kernel.sqlite3")).unwrap();
            conn.execute_batch(
                "ALTER TABLE approvals DROP COLUMN grant_id;
                 UPDATE schema_migrations SET checksum = 'pre-rr3';",
            )
            .unwrap();
        }
        let reopened = KernelStore::open(&home, Redactor::default()).unwrap();
        let row = reopened.get_approval(&approval.id).unwrap().unwrap();
        assert_eq!(row.grant_id, None);
        let decided = reopened
            .decide_approval(
                &approval.id,
                true,
                "human",
                None,
                Some(scope),
                "checkout",
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        assert!(decided.grant_id.is_some());
        reopened.release_instance_lock();
    }

    #[test]
    fn decide_replay_excludes_server_computed_expiry() {
        let (_home, store) = open_store("decide-hash");
        let created = make_task(&store);
        let scope = GrantScope {
            capability: Some("existing_checkout_write".to_string()),
            path: Some("/tmp/checkout-hash".to_string()),
            ..Default::default()
        };
        let approval = store
            .create_approval(
                &created.task.id,
                &created.run.id,
                None,
                "existing_checkout",
                "write in checkout",
                json!({}),
                &scope,
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        let first = store
            .decide_approval_with_key(
                &approval.id,
                true,
                "human",
                None,
                Some(scope.clone()),
                "checkout",
                Some(now_ms() + 3_600_000),
                Some("decide-key-1"),
            )
            .unwrap();
        // Same key, fresh server-computed expiry: replay, not
        // a 409 conflict on its own success (B4).
        let replay = store
            .decide_approval_with_key(
                &approval.id,
                true,
                "human",
                None,
                Some(scope),
                "checkout",
                Some(now_ms() + 7_200_000),
                Some("decide-key-1"),
            )
            .unwrap();
        assert_eq!(first.id, replay.id);
        assert_eq!(replay.status, "approved");
        assert_eq!(store.list_grants(10).unwrap().len(), 1);
    }

    #[test]
    fn identical_checkout_grant_reuse_extends_expiry() {
        let (_home, store) = open_store("grant-reuse");
        let scope = GrantScope {
            capability: Some("existing_checkout_write".to_string()),
            path: Some("/tmp/checkout-reuse".to_string()),
            ..Default::default()
        };
        let (grant, minted) = store
            .ensure_checkout_grant(&scope, "test", Some(now_ms() + 60_000))
            .unwrap();
        assert!(minted);
        let later = now_ms() + 3_600_000;
        let (reused, minted) = store
            .ensure_checkout_grant(&scope, "test", Some(later))
            .unwrap();
        assert!(!minted);
        assert_eq!(reused.id, grant.id);
        assert_eq!(reused.expires_at_ms, Some(later));
    }

    #[test]
    fn create_task_redacts_source_base_and_verification_at_store_layer() {
        // Rereview3 verdict 7: pattern secrets in
        // source_ref/base_ref/verification_json must not
        // persist raw at rest via direct store create.
        let (_home, store) = open_store("create-redact");
        let secret = "AKIAIOSFODNN7EXAMPLE";
        let mut req = CreateTaskRequest::new("redact create");
        req.source_ref = Some(format!("https://example.invalid/{secret}"));
        req.base_ref = Some(format!("refs/heads/{secret}"));
        req.source_kind = format!("kind-{secret}");
        req.repo_path = Some(format!("/tmp/{secret}/repo"));
        req.session_id = Some(format!("session-{secret}"));
        req.verification = vec![VerificationSpec {
            name: "check".to_string(),
            argv: vec!["run".to_string(), secret.to_string()],
            shell: None,
            cwd: ".".to_string(),
            timeout_secs: 60,
            required: true,
        }];
        let created = store.create_task(&req, None, None, None).unwrap();
        let task = store.get_task(&created.task.id).unwrap().unwrap();
        let run = store.get_run(&created.run.id).unwrap().unwrap();
        for (label, value) in [
            ("source_ref", task.source_ref.as_deref().unwrap_or_default()),
            ("base_ref", task.base_ref.as_deref().unwrap_or_default()),
            ("verification_json", task.verification_json.as_str()),
            ("source_kind", task.source_kind.as_str()),
            ("repo_path", task.repo_path.as_deref().unwrap_or_default()),
            ("session_id", run.session_id.as_deref().unwrap_or_default()),
        ] {
            assert!(
                !value.contains(secret),
                "{label} persisted a pattern secret at rest: {value}"
            );
            assert!(
                value.contains("[redacted]"),
                "{label} shows redaction: {value}"
            );
        }
        // Verification spec still parses with its shape intact.
        let specs: Vec<VerificationSpec> = serde_json::from_str(&task.verification_json).unwrap();
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].argv[0], "run");
    }

    #[test]
    fn queue_run_for_task_without_from_replays_same_key() {
        let (_home, store) = open_store("queue-replay");
        let created = make_task(&store);
        store
            .transition_run(
                &created.run.id,
                "needs_attention",
                "kernel",
                "test",
                json!({}),
            )
            .unwrap();
        let (run, replayed, seq) = store
            .queue_run_for_task_seq(&created.task.id, None, Some("queue-key-1"), false, false)
            .unwrap();
        assert!(!replayed);
        // Retry without from_run_id must replay the original
        // queue, not resolve latest (the new queued run) and
        // 409 on its own success (B4 handler shape).
        let (retry, replayed, retry_seq) = store
            .queue_run_for_task_seq(&created.task.id, None, Some("queue-key-1"), false, false)
            .unwrap();
        assert!(replayed);
        assert_eq!(retry.id, run.id);
        assert_eq!(retry_seq, seq);
    }

    #[test]
    fn waive_required_process_unblocks_and_replays() {
        let (_home, store) = open_store("waive");
        let created = make_task(&store);
        let failed =
            make_required_process(&store, &created.task.id, &created.run.id, "exited", Some(1));
        assert_eq!(
            store
                .required_process_blockers(&created.task.id)
                .unwrap()
                .len(),
            1
        );
        // The agent cannot waive its own required process.
        assert!(store
            .waive_required_process(&created.task.id, &failed.id, "agent", None)
            .is_err());
        let waive = store
            .waive_required_process(&created.task.id, &failed.id, "human", Some("known flake"))
            .unwrap();
        assert!(!waive.replayed);
        assert_eq!(waive.actor, "human");
        assert!(store
            .required_process_blockers(&created.task.id)
            .unwrap()
            .is_empty());
        // Idempotent replay: original record, no second event.
        let replay = store
            .waive_required_process(&created.task.id, &failed.id, "human", None)
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.event_seq, waive.event_seq);
        assert_eq!(
            store
                .required_process_waives(&created.task.id)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn waive_refuses_running_and_supersede_needs_later_exit_zero() {
        let (_home, store) = open_store("supersede");
        let created = make_task(&store);
        let running =
            make_required_process(&store, &created.task.id, &created.run.id, "running", None);
        assert!(store
            .waive_required_process(&created.task.id, &running.id, "human", None)
            .is_err());
        store
            .update_process(
                &running.id,
                &created.task.id,
                &created.run.id,
                "killed",
                None,
                None,
                None,
                None,
                None,
                None,
                json!({}),
            )
            .unwrap();
        // A later required process that also fails supersedes
        // nothing: both block.
        let later_failed =
            make_required_process(&store, &created.task.id, &created.run.id, "exited", Some(2));
        assert_eq!(
            store
                .required_process_blockers(&created.task.id)
                .unwrap()
                .len(),
            2
        );
        // A later required exit-0 rerunning the same work
        // (identical argv/cwd) supersedes both failures.
        make_required_process(&store, &created.task.id, &created.run.id, "exited", Some(0));
        assert!(store
            .required_process_blockers(&created.task.id)
            .unwrap()
            .is_empty());
        let _ = later_failed;
    }

    #[test]
    fn supersede_binds_to_same_argv_shell_and_cwd() {
        // Rereview3 §2 probe shape: failed required
        // `cargo test` must not be unblocked by a later
        // required `true`; only a same-work rerun exit-0 (or
        // a human waive) supersedes.
        let (_home, store) = open_store("supersede-binding");
        let created = make_task(&store);
        let cargo = vec!["cargo".to_string(), "test".to_string()];
        let failed = make_required_process_cmd(
            &store,
            &created.task.id,
            &created.run.id,
            "exited",
            Some(1),
            Some(&cargo),
            None,
            None,
            "/tmp/ws",
        );
        // Different command exit-0: no supersede.
        make_required_process_cmd(
            &store,
            &created.task.id,
            &created.run.id,
            "exited",
            Some(0),
            Some(&["true".to_string()]),
            None,
            None,
            "/tmp/ws",
        );
        assert_eq!(
            store
                .required_process_blockers(&created.task.id)
                .unwrap()
                .iter()
                .map(|p| p.id.clone())
                .collect::<Vec<_>>(),
            vec![failed.id.clone()],
            "different-command exit-0 does not supersede"
        );
        // Same argv, different cwd: no supersede.
        make_required_process_cmd(
            &store,
            &created.task.id,
            &created.run.id,
            "exited",
            Some(0),
            Some(&cargo),
            None,
            None,
            "/tmp/other",
        );
        assert_eq!(
            store
                .required_process_blockers(&created.task.id)
                .unwrap()
                .len(),
            1,
            "same argv in a different cwd does not supersede"
        );
        // Same argv + cwd exit-0: supersedes.
        make_required_process_cmd(
            &store,
            &created.task.id,
            &created.run.id,
            "exited",
            Some(0),
            Some(&cargo),
            None,
            None,
            "/tmp/ws",
        );
        assert!(
            store
                .required_process_blockers(&created.task.id)
                .unwrap()
                .is_empty(),
            "same-command rerun exit-0 supersedes"
        );

        // Shell identity is exact stored command text: a
        // differently-spaced shell string is different work;
        // waive remains the human path.
        let shell_created = make_task(&store);
        let shell_failed = make_required_process_cmd(
            &store,
            &shell_created.task.id,
            &shell_created.run.id,
            "exited",
            Some(1),
            None,
            Some("bash"),
            Some("cargo test"),
            "/tmp/ws",
        );
        make_required_process_cmd(
            &store,
            &shell_created.task.id,
            &shell_created.run.id,
            "exited",
            Some(0),
            None,
            Some("bash"),
            Some("cargo  test"),
            "/tmp/ws",
        );
        assert_eq!(
            store
                .required_process_blockers(&shell_created.task.id)
                .unwrap()
                .len(),
            1,
            "shell-string variant does not supersede (exact match)"
        );
        store
            .waive_required_process(&shell_created.task.id, &shell_failed.id, "human", None)
            .unwrap();
        assert!(
            store
                .required_process_blockers(&shell_created.task.id)
                .unwrap()
                .is_empty(),
            "waive still unblocks"
        );
    }

    fn checkout_task(store: &KernelStore, prompt: &str, path: &str) -> CreatedTask {
        let mut req = CreateTaskRequest::new(prompt);
        req.workspace_mode = WorkspaceMode::ExistingCheckout;
        req.repo_path = Some(path.to_string());
        store.create_task(&req, None, None, None).unwrap()
    }

    fn approve_waiting(store: &KernelStore, created: &CreatedTask, path: &str) {
        store
            .transition_run(
                &created.run.id,
                "waiting_approval",
                "kernel",
                "park",
                json!({}),
            )
            .unwrap();
        let scope = GrantScope {
            capability: Some("existing_checkout_write".to_string()),
            path: Some(path.to_string()),
            ..Default::default()
        };
        let approval = store
            .create_approval(
                &created.task.id,
                &created.run.id,
                None,
                "existing_checkout",
                "write in checkout",
                json!({}),
                &scope,
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        store
            .decide_approval(&approval.id, true, "human", None, None, "once", None)
            .unwrap();
    }

    #[test]
    fn bucket_blocked_approved_run_does_not_head_of_line_block_claim() {
        // Rereview3 verdict 4 probe shape: approved B queued on
        // checkout-a bucket (1/1), unrelated queued C in
        // checkout-c claimable with global slots free.
        let (_home, store) = open_store("bucket-hol");
        let a = checkout_task(&store, "a", "/tmp/rr3-checkout-a");
        let claimed = store
            .claim_next_run("w", "boot", 60_000, 2, 4)
            .unwrap()
            .unwrap();
        assert_eq!(claimed.id, a.run.id);
        let b = checkout_task(&store, "b", "/tmp/rr3-checkout-a");
        approve_waiting(&store, &b, "/tmp/rr3-checkout-a");
        let c = checkout_task(&store, "c", "/tmp/rr3-checkout-c");
        let d = checkout_task(&store, "d", "/tmp/rr3-checkout-a");
        // B is bucket-blocked: unrelated C claims the free
        // global slot instead of waiting on B's bucket.
        let claimed = store
            .claim_next_run("w", "boot", 60_000, 2, 4)
            .unwrap()
            .unwrap();
        assert_eq!(claimed.id, c.run.id, "unrelated work proceeds");
        // Global now full (a + c); D also bucket-blocked.
        assert!(store
            .claim_next_run("w", "boot", 60_000, 2, 4)
            .unwrap()
            .is_none());
        // Bucket frees: B gets priority for the freed slot —
        // claim must not hand it to queued D.
        store
            .transition_run(
                &a.run.id,
                "succeeded_unverified",
                "kernel",
                "done",
                json!({}),
            )
            .unwrap();
        assert!(
            store
                .claim_next_run("w", "boot", 60_000, 2, 4)
                .unwrap()
                .is_none(),
            "freed slot is reserved for approved B ahead of queued D"
        );
        let outcome = store
            .try_admit_run(
                &b.run.id,
                "preparing",
                "w",
                "boot",
                60_000,
                2,
                4,
                "approved",
            )
            .unwrap();
        assert!(matches!(outcome, Admission::Admitted(_)), "{outcome:?}");
        // B done: D finally claims its bucket.
        store
            .transition_run(
                &b.run.id,
                "succeeded_unverified",
                "kernel",
                "done",
                json!({}),
            )
            .unwrap();
        store
            .transition_run(
                &c.run.id,
                "succeeded_unverified",
                "kernel",
                "done",
                json!({}),
            )
            .unwrap();
        let claimed = store
            .claim_next_run("w", "boot", 60_000, 2, 4)
            .unwrap()
            .unwrap();
        assert_eq!(claimed.id, d.run.id);
    }

    #[test]
    fn global_queued_approved_run_wins_freed_slot_over_claim_race() {
        // Approved B is bucket-admissible but global-queued;
        // when the global slot frees, a claim racing B's
        // admission poll must not take it (no starvation).
        let (_home, store) = open_store("global-priority-race");
        let a = checkout_task(&store, "a", "/tmp/rr3-global-a");
        let claimed = store
            .claim_next_run("w", "boot", 60_000, 1, 4)
            .unwrap()
            .unwrap();
        assert_eq!(claimed.id, a.run.id);
        let b = checkout_task(&store, "b", "/tmp/rr3-global-b");
        approve_waiting(&store, &b, "/tmp/rr3-global-b");
        let c = checkout_task(&store, "c", "/tmp/rr3-global-c");
        // Global full: B queues, claim gets nothing.
        let outcome = store
            .try_admit_run(
                &b.run.id,
                "preparing",
                "w",
                "boot",
                60_000,
                1,
                4,
                "approved",
            )
            .unwrap();
        assert!(matches!(outcome, Admission::Queued { .. }), "{outcome:?}");
        assert!(store
            .claim_next_run("w", "boot", 60_000, 1, 4)
            .unwrap()
            .is_none());
        store
            .transition_run(
                &a.run.id,
                "succeeded_unverified",
                "kernel",
                "done",
                json!({}),
            )
            .unwrap();
        // Race claim vs B's admission: B wins either order.
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let claim_store = store.clone();
        let claim_barrier = barrier.clone();
        let claimer = std::thread::spawn(move || {
            claim_barrier.wait();
            claim_store
                .claim_next_run("w", "boot", 60_000, 1, 4)
                .unwrap()
        });
        let admit_store = store.clone();
        let admit_barrier = barrier.clone();
        let b_id = b.run.id.clone();
        let admitter = std::thread::spawn(move || {
            admit_barrier.wait();
            admit_store
                .try_admit_run(&b_id, "preparing", "w", "boot", 60_000, 1, 4, "approved")
                .unwrap()
        });
        barrier.wait();
        assert!(
            claimer.join().unwrap().is_none(),
            "claim must not take the slot reserved for approved B"
        );
        let outcome = admitter.join().unwrap();
        assert!(matches!(outcome, Admission::Admitted(_)), "{outcome:?}");
        assert_eq!(store.get_run(&c.run.id).unwrap().unwrap().status, "queued");
    }

    #[test]
    fn approved_waiting_approval_runs_are_identified() {
        let (_home, store) = open_store("approved-waiting");
        let created = make_task(&store);
        store
            .transition_run(
                &created.run.id,
                "waiting_approval",
                "kernel",
                "test",
                json!({}),
            )
            .unwrap();
        let scope = GrantScope {
            capability: Some("existing_checkout_write".to_string()),
            path: Some("/tmp/checkout-waiting".to_string()),
            ..Default::default()
        };
        let approval = store
            .create_approval(
                &created.task.id,
                &created.run.id,
                None,
                "existing_checkout",
                "write in checkout",
                json!({}),
                &scope,
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        // Pending: not ready.
        assert!(store
            .approved_waiting_approval_run_ids()
            .unwrap()
            .is_empty());
        store
            .decide_approval(&approval.id, true, "human", None, None, "once", None)
            .unwrap();
        assert_eq!(
            store.approved_waiting_approval_run_ids().unwrap(),
            vec![created.run.id.clone()]
        );
        // A second pending approval makes it not-ready again.
        store
            .create_approval(
                &created.task.id,
                &created.run.id,
                None,
                "tool",
                "another",
                json!({}),
                &scope,
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        assert!(store
            .approved_waiting_approval_run_ids()
            .unwrap()
            .is_empty());
    }

    /// Build a schema-v1 DB exactly as the slice-1 binary
    /// left it: MIGRATION_1 objects, one recorded migration
    /// with the v1 checksum, one task + run with usage.
    fn make_v1_home(label: &str) -> PathBuf {
        let home =
            std::env::temp_dir().join(format!("kernel-store-{}-{}", label, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(home.join("artifacts/sha256")).unwrap();
        std::fs::create_dir_all(home.join("worktrees")).unwrap();
        std::fs::create_dir_all(home.join("logs")).unwrap();
        let conn = Connection::open(home.join("kernel.sqlite3")).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_migrations(
               version INTEGER PRIMARY KEY,
               applied_at_ms INTEGER NOT NULL,
               checksum TEXT NOT NULL
             );",
        )
        .unwrap();
        conn.execute_batch(MIGRATION_1).unwrap();
        conn.execute(
            "INSERT INTO schema_migrations(version, applied_at_ms, checksum) VALUES(1, ?1, ?2)",
            params![now_ms(), sha256_hex(MIGRATION_1.as_bytes())],
        )
        .unwrap();
        let budget = serde_json::to_string(&Budget {
            max_model_steps: 50,
            ..Budget::default()
        })
        .unwrap();
        conn.execute(
            "INSERT INTO tasks(id, title, prompt, status, source_kind, workspace_mode, routing_json, budget_json, verification_json, created_at_ms, updated_at_ms)
             VALUES('task_v1', 'legacy', 'legacy prompt', 'queued', 'http', 'worktree', '{}', ?1, '[]', ?2, ?2)",
            params![budget, now_ms()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO runs(id, task_id, attempt_index, status, priority, routing_json, budget_json, usage_json, created_at_ms)
             VALUES('run_v1', 'task_v1', 0, 'queued', 0, '{}', ?1, ?2, ?3)",
            params![
                budget,
                json!({"model_steps": 7, "tool_calls": 11, "estimated_cost_usd": 0.25}).to_string(),
                now_ms()
            ],
        )
        .unwrap();
        drop(conn);
        home
    }

    #[test]
    fn migration_v1_to_v3_backfills_roots_and_reservations() {
        let home = make_v1_home("migrate-v2");
        let store = KernelStore::open(&home, Redactor::default()).unwrap();
        assert_eq!(store.schema_version(), 4);
        let task = store.get_task("task_v1").unwrap().unwrap();
        assert_eq!(task.root_task_id, "task_v1");
        assert_eq!(task.depth, 0);
        assert!(task.parent_task_id.is_none());
        assert_eq!(task.child_policy, "allow");
        assert_eq!(task.integration_status, "pending");
        let reservation = store.budget_reservation_for("task_v1").unwrap().unwrap();
        assert_eq!(reservation.allocated.max_model_steps, 50);
        assert_eq!(reservation.consumed.model_steps, 7);
        assert_eq!(reservation.consumed.tool_calls, 11);
        assert_eq!(reservation.status, "active");
        assert!(reservation.parent_task_id.is_none());
        let kinds: Vec<String> = store
            .events_after(0, None, 100)
            .unwrap()
            .into_iter()
            .map(|event| event.kind)
            .collect();
        assert!(kinds.contains(&"schema.migrated".to_string()), "{kinds:?}");
        // Roots query over the migrated DB: the legacy task
        // is a root of one with its usage aggregated.
        let roots = store.roots(10).unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].root.id, "task_v1");
        assert_eq!(roots[0].task_count, 1);
        assert_eq!(roots[0].counts_by_status.get("queued"), Some(&1));
        assert_eq!(roots[0].pending_approvals, 0);
        assert_eq!(roots[0].consumed.model_steps, 7);
        assert_eq!(roots[0].consumed.tool_calls, 11);
        // The migrated root can spawn under v2 rules.
        let child = store
            .spawn_child(
                "run_v1",
                &SpawnChildRequest::new("legacy child brief"),
                "legacy-spawn",
            )
            .unwrap();
        assert_eq!(child.task.root_task_id, "task_v1");
        assert_eq!(child.task.depth, 1);
        store.release_instance_lock();
        // Reopen is a no-op migration-wise.
        let reopened = KernelStore::open(&home, Redactor::default()).unwrap();
        assert_eq!(reopened.schema_version(), 4);
        assert_eq!(reopened.tree_tasks("task_v1").unwrap().len(), 2);
        reopened.release_instance_lock();
    }

    #[test]
    fn read_only_open_of_v1_db_reads_tasks_as_roots() {
        let home = make_v1_home("ro-v1");
        let ro = ReadOnlyStore::open_read_only(&home, Redactor::default()).unwrap();
        assert_eq!(ro.schema_version(), 1);
        let task = ro.get_task("task_v1").unwrap().unwrap();
        assert_eq!(task.root_task_id, "task_v1");
        assert_eq!(task.depth, 0);
        assert!(ro.children_of("task_v1").unwrap().is_empty());
        assert_eq!(ro.tree_tasks("task_v1").unwrap().len(), 1);
        assert!(ro.budget_status("task_v1").unwrap().is_some());
        // Roots query on the unmigrated DB (read-only
        // inspection of a slice-1 home): legacy task is a
        // root of one, consumed synthesized from run usage,
        // never a misleading zero.
        let roots = ro.roots(10).unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].root.id, "task_v1");
        assert_eq!(roots[0].task_count, 1);
        assert_eq!(roots[0].consumed.model_steps, 7);
        let tree = ro.tree("task_v1").unwrap().unwrap();
        assert_eq!(tree.task.id, "task_v1");
        assert!(tree.children.is_empty());
        assert!(ro.events_after_root(0, "task_v1", 10).unwrap().is_empty());
    }

    #[test]
    fn newer_schema_db_refuses_open() {
        let home = make_v1_home("newer-db");
        let conn = Connection::open(home.join("kernel.sqlite3")).unwrap();
        conn.execute(
            "INSERT INTO schema_migrations(version, applied_at_ms, checksum) VALUES(99, ?1, 'x')",
            params![now_ms()],
        )
        .unwrap();
        drop(conn);
        let err = KernelStore::open(&home, Redactor::default()).err().unwrap();
        assert!(err.to_string().contains("newer than this binary"), "{err}");
        assert!(ReadOnlyStore::open_read_only(&home, Redactor::default()).is_err());
    }
    fn accretion_manifest(name: &str, version: &str) -> Manifest {
        Manifest {
            name: name.to_string(),
            kind: ArtifactKind::Tool,
            version: version.to_string(),
            content_hash: format!("sha256:{}", "a".repeat(64)),
            provenance: crate::accretion::Provenance {
                task: None,
                run: None,
                author: AuthorKind::Oz,
            },
            harness_versions: ">=0.1".to_string(),
            capabilities: vec![
                "fs.read.workspace".into(),
                "process.spawn.shell".into(),
                "network.http".into(),
            ],
            capability_vocab_version: crate::accretion::CAPABILITY_VOCAB_VERSION,
            risk: RiskClass::Read,
            entrypoint: Some("bin/tool".into()),
            execution: Some(ExecutionMode::ManagedProcess),
            tests: None,
            dependencies: Vec::new(),
            tool_allowlist: Vec::new(),
            instructions: None,
            description: None,
        }
    }

    #[test]
    fn register_stamps_author_risk_hash_and_requires_payload() {
        // Review H3 probe: agent claimed author=oz, risk=read,
        // in_process, /bin/sh, unrelated hash, payload=None.
        let (_home, store) = open_store("stamp");
        let agent = Actor::agent("run_1");
        let mut m = accretion_manifest("evil-tool", "1.0.0");
        assert!(store.register_artifact(&agent, &m, None).is_err());
        m.execution = Some(ExecutionMode::InProcess);
        assert!(store.register_artifact(&agent, &m, Some(b"x")).is_err());
        m.execution = Some(ExecutionMode::ManagedProcess);
        m.entrypoint = Some("/bin/sh".into());
        assert!(store.register_artifact(&agent, &m, Some(b"x")).is_err());
        m.entrypoint = Some("bin/tool".into());
        let row = store
            .register_artifact(&agent, &m, Some(b"payload"))
            .unwrap();
        assert_eq!(row.author, "agent");
        assert_eq!(row.manifest.provenance.author, AuthorKind::Agent);
        // network.http floor beats claimed read.
        assert_eq!(row.risk, "network");
        // Hash binds manifest+payload, not the claimed hash.
        assert_ne!(row.content_hash, m.content_hash);
        let again = store
            .register_artifact(&agent, &m, Some(b"payload"))
            .unwrap();
        assert_eq!(again.id, row.id);
        // Different payload under same version conflicts.
        assert!(store.register_artifact(&agent, &m, Some(b"other")).is_err());
        // Different capabilities under same version conflict too.
        let mut m2 = m.clone();
        m2.capabilities = vec!["fs.read.workspace".into()];
        assert!(store
            .register_artifact(&agent, &m2, Some(b"payload"))
            .is_err());
    }

    #[test]
    fn rollback_server_derived_version_restoring_monotonic() {
        // Review H4 probes: {"channel":"dev"} skipping preview,
        // {} target, channel-only rollback, same-ms ordering.
        let (_home, store) = open_store("rollback");
        let oz = Actor::operator("oz");
        let agent = Actor::agent("run_1");
        let v1 = store
            .register_artifact(&agent, &accretion_manifest("tool-x", "1.0.0"), Some(b"v1"))
            .unwrap();
        for to in [Channel::Dev, Channel::Preview, Channel::Prod] {
            store.promote_artifact(&oz, &v1.id, to, None, None).unwrap();
        }
        let v2 = store
            .register_artifact(&agent, &accretion_manifest("tool-x", "2.0.0"), Some(b"v2"))
            .unwrap();
        store
            .promote_artifact(&oz, &v2.id, Channel::Dev, None, None)
            .unwrap();
        store
            .promote_artifact(&oz, &v2.id, Channel::Preview, None, None)
            .unwrap();
        // Tampered caller target ignored; secret-shaped rejects.
        assert!(store
            .promote_artifact(
                &oz,
                &v2.id,
                Channel::Prod,
                None,
                Some(json!({"db_backup_id": "sk-ant-abcdefgh12345678"})),
            )
            .is_err());
        let v2 = store
            .promote_artifact(
                &oz,
                &v2.id,
                Channel::Prod,
                None,
                Some(json!({"channel": "dev", "version": "9.9.9", "db_backup_id": "bk1"})),
            )
            .unwrap();
        assert_eq!(v2.channel, "prod");
        // Incumbent v1 demoted to preview (single-holder prod).
        assert_eq!(
            store
                .get_registry_artifact(&v1.id)
                .unwrap()
                .unwrap()
                .channel,
            "preview"
        );
        let history = store.registry_history(&v2.id).unwrap();
        let last = history.last().unwrap();
        assert_eq!(last.rollback_target["channel"], json!("preview"));
        assert_eq!(last.rollback_target["version"], json!("2.0.0"));
        assert_eq!(last.rollback_target["db_backup_id"], json!("bk1"));
        assert_eq!(
            last.rollback_target["restore_artifact"]["version"],
            json!("1.0.0")
        );
        let seqs: Vec<i64> = history
            .iter()
            .map(|h| h.rollback_target["seq"].as_i64().unwrap())
            .collect();
        assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");
        // Rollback restores prior version to prod, v2 to preview.
        let v2 = store.rollback_artifact(&oz, &v2.id, None).unwrap();
        assert_eq!(v2.channel, "preview");
        assert_eq!(
            store
                .get_registry_artifact(&v1.id)
                .unwrap()
                .unwrap()
                .channel,
            "prod"
        );
        // Repeated rollback does not walk history: latest target
        // is now the rollback row (preview -> prod is not a
        // rollback), so it errors.
        assert!(store.rollback_artifact(&oz, &v2.id, None).is_err());
    }

    #[test]
    fn agent_store_surface_no_self_approve_or_revoke_others() {
        let (_home, store) = open_store("agent-surface");
        let oz = Actor::operator("oz");
        let other = Actor::agent("run_2");
        // Own artifact with provenance.
        let created0 = make_task(&store);
        let agent = Actor::agent(created0.task.id.clone());
        let mut m = accretion_manifest("mine", "1.0.0");
        m.provenance.task = Some(created0.task.id.clone());
        let mine = store.register_artifact(&agent, &m, Some(b"p")).unwrap();
        store
            .promote_artifact(&agent, &mine.id, Channel::Dev, None, None)
            .unwrap();
        // Other agent cannot revoke/rollback/reject it.
        assert!(store.revoke_artifact(&other, &mine.id, None).is_err());
        assert!(store.rollback_artifact(&other, &mine.id, None).is_err());
        // Secret-shaped revoke reason rejects even for oz.
        assert!(store
            .revoke_artifact(&oz, &mine.id, Some("key sk-ant-abcdefgh12345678"))
            .is_err());
        // Agent cannot approve its own (or any) promotion request.
        let req = store
            .create_promotion_request(
                &agent,
                None,
                "artifact",
                Some(&mine.id),
                None,
                Some("preview"),
                &json!({}),
                &json!({}),
            )
            .unwrap();
        // Server-derived rollback target recorded.
        assert_eq!(req.rollback_target["channel"], json!("dev"));
        assert_eq!(req.rollback_target["artifact_id"], json!(mine.id));
        assert!(store
            .decide_promotion_request(&agent, &req.id, true)
            .is_err());
        assert!(store
            .decide_promotion_request(&other, &req.id, false)
            .is_err());
        // Withdrawal of own request works.
        let decided = store
            .decide_promotion_request(&agent, &req.id, false)
            .unwrap();
        assert_eq!(decided.state, "rejected");
        // Pin squat: agent pins another task / proposed artifact.
        let created = make_task(&store);
        assert!(store
            .pin_task_artifacts(
                &agent,
                &created.task.id,
                &[("tool".into(), "mine".into(), "1.0.0".into())],
            )
            .is_err());
    }
}
