//! Kernel domain types. Statuses are stored as the exact strings in
//! spec §7.4 so event payloads, sqlite rows, and api responses agree.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

pub fn rfc3339(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_default()
}

pub fn new_id(prefix: &str) -> String {
    format!("{}_{}", prefix, uuid::Uuid::new_v4())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceMode {
    #[default]
    Worktree,
    ReadOnlyShared,
    ExistingCheckout,
}

impl WorkspaceMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            WorkspaceMode::Worktree => "worktree",
            WorkspaceMode::ReadOnlyShared => "read_only_shared",
            WorkspaceMode::ExistingCheckout => "existing_checkout",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "worktree" => Some(Self::Worktree),
            "read_only_shared" => Some(Self::ReadOnlyShared),
            "existing_checkout" => Some(Self::ExistingCheckout),
            _ => None,
        }
    }
    pub fn is_writing(&self) -> bool {
        !matches!(self, WorkspaceMode::ReadOnlyShared)
    }
}

pub const RUN_TERMINAL: &[&str] = &[
    "succeeded_verified",
    "succeeded_unverified",
    "failed",
    "failed_verification",
    "cancelled",
];

pub fn run_is_terminal(status: &str) -> bool {
    RUN_TERMINAL.contains(&status)
}

/// Run statuses that occupy a scheduler slot. `waiting_approval`
/// parks without consuming a permit (spec §7.4/§7.5).
pub const RUN_ACTIVE: &[&str] = &["preparing", "running", "verifying"];

/// Run statuses with an executor attached or queued to attach.
/// Resuming from (or alongside) one of these would put two
/// executors in one worktree (B4), and a session may have at
/// most one run in these statuses (H11).
pub const RUN_LIVE: &[&str] = &[
    "queued",
    "preparing",
    "running",
    "waiting_approval",
    "verifying",
];

pub fn run_is_live(status: &str) -> bool {
    RUN_LIVE.contains(&status)
}

/// Run statuses resumable without an explicit force flag.
/// `succeeded_verified` / `failed_verification` need force:
/// re-running a verified success or a verification failure is a
/// deliberate act, not a retry.
pub const RUN_RESUMABLE: &[&str] = &[
    "interrupted",
    "needs_attention",
    "cancelled",
    "succeeded_unverified",
    "failed",
];

pub const RUN_FORCE_RESUMABLE: &[&str] = &["succeeded_verified", "failed_verification"];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    #[serde(default = "default_max_model_steps")]
    pub max_model_steps: u64,
    #[serde(default = "default_max_tool_calls")]
    pub max_tool_calls: u64,
    #[serde(default = "default_max_wall_secs")]
    pub max_wall_secs: u64,
    #[serde(default)]
    pub max_estimated_cost_usd: Option<f64>,
    #[serde(default)]
    pub max_input_tokens: Option<u64>,
    #[serde(default)]
    pub max_output_tokens: Option<u64>,
}

fn default_max_model_steps() -> u64 {
    100
}
fn default_max_tool_calls() -> u64 {
    300
}
fn default_max_wall_secs() -> u64 {
    7200
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            max_model_steps: default_max_model_steps(),
            max_tool_calls: default_max_tool_calls(),
            max_wall_secs: default_max_wall_secs(),
            max_estimated_cost_usd: Some(5.0),
            max_input_tokens: None,
            max_output_tokens: None,
        }
    }
}

/// Unknown fields are rejected (B5/M9): a misspelled key like
/// `command` must fail at create, not silently drop and surface
/// later as a verification infrastructure failure.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationSpec {
    pub name: String,
    #[serde(default)]
    pub argv: Vec<String>,
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default = "default_cwd")]
    pub cwd: String,
    #[serde(default = "default_verify_timeout")]
    pub timeout_secs: u64,
    #[serde(default = "default_true")]
    pub required: bool,
}

fn default_cwd() -> String {
    ".".to_string()
}
fn default_verify_timeout() -> u64 {
    1200
}
fn default_true() -> bool {
    true
}

pub use tools::definition::GrantScope;

/// Unknown fields are rejected (B5/M9) so a misspelled key fails
/// at create instead of silently changing task semantics.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTaskRequest {
    #[serde(default)]
    pub title: Option<String>,
    pub prompt: String,
    #[serde(default = "default_source_kind")]
    pub source_kind: String,
    #[serde(default)]
    pub source_ref: Option<String>,
    #[serde(default)]
    pub repo_path: Option<String>,
    #[serde(default)]
    pub workspace_mode: WorkspaceMode,
    #[serde(default)]
    pub base_ref: Option<String>,
    /// Free-form routing hints. The typed routing fields below are
    /// merged into this object when the task is stored, so the
    /// executor reads one routing_json; typed fields win on
    /// conflict.
    #[serde(default)]
    pub routing: Value,
    #[serde(default)]
    pub budget: Budget,
    #[serde(default)]
    pub verification: Vec<VerificationSpec>,
    #[serde(default)]
    pub priority: i64,
    /// Explicit grants created with the task (cli flag). Task
    /// grants require `grant_expires_at_ms` (H2): no grant minted
    /// through the store lives forever.
    #[serde(default)]
    pub grants: Vec<GrantScope>,
    /// Expiry applied to every grant in `grants`. Required when
    /// `grants` is non-empty; must be in the future at create.
    #[serde(default)]
    pub grant_expires_at_ms: Option<i64>,
    /// Session checkpoint to seed the first run with (web compat /
    /// session import). Stored in run_checkpoints, not the task row.
    #[serde(default, skip_serializing)]
    pub seed_session_json: Option<String>,
    #[serde(default)]
    pub session_id: Option<String>,
    // ---- typed routing constraints (M9) ----
    /// Minimum capability tier: "weak" | "standard" | "strong".
    /// Validated at create; anything else is a 400, never a
    /// silent downgrade to no minimum.
    #[serde(default)]
    pub minimum_tier: Option<String>,
    #[serde(default)]
    pub allowed_entries: Vec<String>,
    #[serde(default)]
    pub denied_entries: Vec<String>,
    #[serde(default)]
    pub requires_vision: bool,
    #[serde(default)]
    pub minimum_context_tokens: Option<u64>,
    #[serde(default)]
    pub max_attempts: Option<u64>,
    #[serde(default)]
    pub requested_model: Option<String>,
}

fn default_source_kind() -> String {
    "http".to_string()
}

impl Default for CreateTaskRequest {
    fn default() -> Self {
        Self {
            title: None,
            prompt: String::new(),
            source_kind: default_source_kind(),
            source_ref: None,
            repo_path: None,
            workspace_mode: WorkspaceMode::default(),
            base_ref: None,
            routing: Value::Object(Default::default()),
            budget: Budget::default(),
            verification: Vec::new(),
            priority: 0,
            grants: Vec::new(),
            grant_expires_at_ms: None,
            seed_session_json: None,
            session_id: None,
            minimum_tier: None,
            allowed_entries: Vec::new(),
            denied_entries: Vec::new(),
            requires_vision: false,
            minimum_context_tokens: None,
            max_attempts: None,
            requested_model: None,
        }
    }
}

impl CreateTaskRequest {
    pub fn new(prompt: impl Into<String>) -> Self {
        Self {
            prompt: prompt.into(),
            ..Self::default()
        }
    }

    /// Routing object as stored on the task/run rows: the
    /// free-form `routing` value with typed constraint fields
    /// merged over it. Non-object routing values are returned
    /// untouched here and rejected by store validation.
    pub fn merged_routing(&self) -> Value {
        let mut routing = match &self.routing {
            Value::Object(map) => Value::Object(map.clone()),
            Value::Null => Value::Object(Default::default()),
            other => return other.clone(),
        };
        let obj = routing.as_object_mut().expect("object");
        if let Some(tier) = &self.minimum_tier {
            obj.insert("minimum_tier".into(), Value::String(tier.clone()));
        }
        if !self.allowed_entries.is_empty() {
            obj.insert(
                "allowed_entries".into(),
                Value::Array(
                    self.allowed_entries
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            );
        }
        if !self.denied_entries.is_empty() {
            obj.insert(
                "denied_entries".into(),
                Value::Array(
                    self.denied_entries
                        .iter()
                        .cloned()
                        .map(Value::String)
                        .collect(),
                ),
            );
        }
        if self.requires_vision {
            obj.insert("requires_vision".into(), Value::Bool(true));
        }
        if let Some(tokens) = self.minimum_context_tokens {
            obj.insert("minimum_context_tokens".into(), Value::from(tokens));
        }
        if let Some(attempts) = self.max_attempts {
            obj.insert("max_attempts".into(), Value::from(attempts));
        }
        if let Some(model) = &self.requested_model {
            obj.insert("requested_model".into(), Value::String(model.clone()));
        }
        routing
    }
}

/// Valid `minimum_tier` values, matching the router's
/// CapabilityTier spellings.
pub const MINIMUM_TIERS: &[&str] = &["weak", "standard", "strong"];

pub fn valid_minimum_tier(tier: &str) -> bool {
    MINIMUM_TIERS.contains(&tier)
}

/// Parse stored task JSON strictly (M9): corrupt budget /
/// verification / routing JSON is an error the executor turns
/// into needs_attention, never a silent default. Returns a
/// human-readable message; the store wraps it in a typed error.
pub fn parse_budget_json(text: &str) -> Result<Budget, String> {
    serde_json::from_str(text).map_err(|e| format!("corrupt budget_json: {e}"))
}

pub fn parse_verification_json(text: &str) -> Result<Vec<VerificationSpec>, String> {
    serde_json::from_str(text).map_err(|e| format!("corrupt verification_json: {e}"))
}

/// Nested `routing` keys the executor actually reads (M9).
/// Anything else is an unknown field: a typo must 400 by name,
/// never silently drop a constraint the caller asked for.
pub const ROUTING_KEYS: &[&str] = &[
    "minimum_tier",
    "allowed_entries",
    "denied_entries",
    "requires_vision",
    "minimum_context_tokens",
    "max_attempts",
    "requested_model",
    "pinned_entry",
    "provider",
    "pinned_model",
    "model",
    "local_first",
    "allow_unknown_cost",
    "max_estimated_cost_usd",
];

/// Validate a routing object: allowlisted keys only, every
/// value the type the executor expects (wrong type is an
/// error naming `routing.<key>`, never a silent default).
/// `null` means unset for every key.
pub fn validate_routing_value(value: &Value) -> Result<(), String> {
    let Some(obj) = value.as_object() else {
        return Err("routing must be a JSON object".to_string());
    };
    for key in obj.keys() {
        if !ROUTING_KEYS.contains(&key.as_str()) {
            return Err(format!(
                "unknown routing field '{key}' (known: {})",
                ROUTING_KEYS.join(", ")
            ));
        }
    }
    let present = |key: &str| obj.get(key).filter(|v| !v.is_null());
    if let Some(tier) = present("minimum_tier") {
        match tier.as_str() {
            Some(t) if valid_minimum_tier(t) => {}
            _ => {
                return Err(format!(
                    "routing.minimum_tier must be one of {MINIMUM_TIERS:?}; got {tier}"
                ))
            }
        }
    }
    for key in ["allowed_entries", "denied_entries"] {
        if let Some(v) = present(key) {
            let ok = v
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .all(|item| item.as_str().map(|s| !s.trim().is_empty()).unwrap_or(false))
                })
                .unwrap_or(false);
            if !ok {
                return Err(format!(
                    "routing.{key} must be an array of non-empty strings"
                ));
            }
        }
    }
    for key in ["requires_vision", "local_first", "allow_unknown_cost"] {
        if let Some(v) = present(key) {
            if !v.is_boolean() {
                return Err(format!("routing.{key} must be a boolean; got {v}"));
            }
        }
    }
    for key in ["minimum_context_tokens", "max_attempts"] {
        if let Some(v) = present(key) {
            match v.as_u64() {
                Some(n) if n > 0 => {}
                _ => return Err(format!("routing.{key} must be a positive integer; got {v}")),
            }
        }
    }
    for key in [
        "requested_model",
        "pinned_entry",
        "provider",
        "pinned_model",
        "model",
    ] {
        if let Some(v) = present(key) {
            match v.as_str() {
                Some(text) if !text.trim().is_empty() => {}
                _ => return Err(format!("routing.{key} must be a non-empty string; got {v}")),
            }
        }
    }
    if let Some(v) = present("max_estimated_cost_usd") {
        match v.as_f64() {
            Some(cost) if cost.is_finite() && cost >= 0.0 => {}
            _ => {
                return Err(format!(
                    "routing.max_estimated_cost_usd must be a finite number >= 0; got {v}"
                ))
            }
        }
    }
    Ok(())
}

pub fn parse_routing_json(text: &str) -> Result<Value, String> {
    let value: Value =
        serde_json::from_str(text).map_err(|e| format!("corrupt routing_json: {e}"))?;
    validate_routing_value(&value).map_err(|e| format!("corrupt routing_json: {e}"))?;
    Ok(value)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRow {
    pub id: String,
    pub idempotency_key: Option<String>,
    pub title: Option<String>,
    pub prompt: String,
    pub status: String,
    pub source_kind: String,
    pub source_ref: Option<String>,
    pub repo_path: Option<String>,
    pub repo_key: Option<String>,
    pub workspace_mode: String,
    pub base_ref: Option<String>,
    pub base_commit: Option<String>,
    pub routing_json: String,
    pub budget_json: String,
    pub verification_json: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub completed_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunRow {
    pub id: String,
    pub task_id: String,
    pub parent_run_id: Option<String>,
    pub resumed_from_run_id: Option<String>,
    pub attempt_index: i64,
    pub status: String,
    pub priority: i64,
    pub worker_id: Option<String>,
    pub boot_id: Option<String>,
    pub lease_expires_at_ms: Option<i64>,
    pub heartbeat_at_ms: Option<i64>,
    pub session_id: Option<String>,
    pub worktree_path: Option<String>,
    pub workspace_path: Option<String>,
    pub branch_name: Option<String>,
    pub base_commit: Option<String>,
    pub head_commit: Option<String>,
    pub routing_json: String,
    pub budget_json: String,
    pub usage_json: String,
    pub result_summary: Option<String>,
    pub failure_kind: Option<String>,
    pub failure_detail: Option<String>,
    pub cancel_requested: bool,
    pub created_at_ms: i64,
    pub started_at_ms: Option<i64>,
    pub finished_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRow {
    pub seq: i64,
    pub id: String,
    pub task_id: Option<String>,
    pub run_id: Option<String>,
    pub kind: String,
    pub schema_version: i64,
    pub actor_kind: String,
    pub actor_id: Option<String>,
    pub payload: Value,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallRow {
    pub id: String,
    pub run_id: String,
    pub provider_tool_call_id: Option<String>,
    pub tool_name: String,
    pub arguments_json: String,
    pub risk_class: String,
    pub status: String,
    pub approval_id: Option<String>,
    pub result_json: Option<String>,
    pub started_at_ms: Option<i64>,
    pub finished_at_ms: Option<i64>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRow {
    pub id: String,
    pub task_id: Option<String>,
    pub run_id: Option<String>,
    pub tool_call_id: Option<String>,
    pub kind: String,
    pub summary: String,
    pub detail_json: String,
    pub requested_scope_json: String,
    pub status: String,
    pub decided_by: Option<String>,
    pub decided_scope_json: Option<String>,
    pub decision_note: Option<String>,
    pub expires_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub decided_at_ms: Option<i64>,
    /// Grant minted *or reused* by this decision (rereview3
    /// verdict 2): the exact live authority a grant decision
    /// created, persisted in the decision transaction. `None`
    /// means the decision minted/reused no grant (approve-once
    /// or deny) — never inferred from an empty approval-linked
    /// grant set, which reuse made indistinguishable from once.
    #[serde(default)]
    pub grant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GrantRow {
    pub id: String,
    pub task_id: Option<String>,
    pub run_id: Option<String>,
    pub scope: GrantScope,
    pub source: String,
    pub approval_id: Option<String>,
    pub expires_at_ms: Option<i64>,
    pub revoked_at_ms: Option<i64>,
    pub created_at_ms: i64,
}

/// Hard ceiling on grant lifetime (seam 6): no grant minted or
/// honored lives longer than 30 days from creation. The default
/// checkout/always lifetime is 24h; 30d is the outer bound.
pub const MAX_GRANT_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;
pub const DEFAULT_GRANT_TTL_MS: i64 = 24 * 60 * 60 * 1000;

impl GrantRow {
    pub fn is_active(&self, at_ms: i64) -> bool {
        self.revoked_at_ms.is_none() && self.expires_at_ms.map(|exp| exp > at_ms).unwrap_or(true)
    }

    /// Active *and* enforcement-grade (seam 6): well-formed
    /// scope, an expiry present (pre-fix expiry-less rows never
    /// cover a call), expiry in the future, and total lifetime
    /// at most 30 days (a 100-year probe row covers nothing).
    pub fn is_enforceable(&self, at_ms: i64) -> bool {
        if self.revoked_at_ms.is_some() || !self.scope.is_well_formed() {
            return false;
        }
        match self.expires_at_ms {
            Some(exp) => {
                exp > at_ms
                    && exp.saturating_sub(self.created_at_ms) <= MAX_GRANT_TTL_MS
                    && exp.saturating_sub(at_ms) <= MAX_GRANT_TTL_MS
            }
            None => false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactRow {
    pub id: String,
    pub task_id: Option<String>,
    pub run_id: Option<String>,
    pub kind: String,
    pub media_type: String,
    pub sha256: String,
    pub byte_len: i64,
    pub storage_path: String,
    pub summary: Option<String>,
    pub metadata_json: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessRow {
    pub id: String,
    pub run_id: String,
    pub tool_call_id: Option<String>,
    pub purpose: String,
    pub argv_json: Option<String>,
    pub shell_kind: Option<String>,
    pub command_text: Option<String>,
    pub cwd: String,
    pub pid: Option<i64>,
    pub process_start_fingerprint: Option<String>,
    pub boot_id: Option<String>,
    pub status: String,
    pub exit_code: Option<i64>,
    pub stdout_artifact_id: Option<String>,
    pub stderr_artifact_id: Option<String>,
    pub required_for_completion: bool,
    pub keep_alive_after_run: bool,
    pub started_at_ms: Option<i64>,
    pub finished_at_ms: Option<i64>,
    pub created_at_ms: i64,
}

/// Durable human waive of a failed required process (verdict
/// 8): recorded as a `process.required_waived` event, never by
/// the agent. A waived process no longer blocks `succeeded_*`;
/// a later required rerun of the same argv/shell/cwd exiting
/// 0 supersedes without a waive. Replay of the same waive returns the original record
/// with `replayed: true` and appends no second event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequiredProcessWaive {
    pub task_id: String,
    pub process_id: String,
    pub run_id: String,
    pub actor: String,
    pub reason: Option<String>,
    pub waived_at_ms: i64,
    pub event_seq: i64,
    pub replayed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationRow {
    pub id: String,
    pub task_id: String,
    pub run_id: String,
    pub name: String,
    pub required: bool,
    pub status: String,
    pub process_id: Option<String>,
    pub artifact_id: Option<String>,
    pub summary: Option<String>,
    pub created_at_ms: i64,
    pub finished_at_ms: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct KernelConfig {
    pub max_concurrent_runs: usize,
    pub max_concurrent_writing_runs_per_repo: usize,
    pub lease_secs: u64,
    pub heartbeat_secs: u64,
    pub approval_timeout_secs: u64,
    pub artifact_cap_bytes: usize,
    pub model_output_cap_bytes: usize,
    pub verification_repair_loops: usize,
}

impl Default for KernelConfig {
    fn default() -> Self {
        Self {
            max_concurrent_runs: 4,
            max_concurrent_writing_runs_per_repo: 4,
            lease_secs: 30,
            heartbeat_secs: 5,
            approval_timeout_secs: 86_400,
            artifact_cap_bytes: 8 * 1024 * 1024,
            model_output_cap_bytes: 32 * 1024,
            verification_repair_loops: 1,
        }
    }
}

impl KernelConfig {
    /// Validate a fully-built config. Called by
    /// `KernelBuilder::build` so a programmatically invalid
    /// config fails startup with a named error instead of
    /// deadlocking the claim queue (writing cap 0) or expiring
    /// live executors (lease <= heartbeat) while health stays ok.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_concurrent_runs == 0 {
            return Err(
                "kernel config invalid: max_concurrent_runs must be >= 1 (got 0)".to_string(),
            );
        }
        if self.max_concurrent_writing_runs_per_repo == 0 {
            return Err(
                "kernel config invalid: max_concurrent_writing_runs_per_repo must be >= 1 (got 0)"
                    .to_string(),
            );
        }
        if self.heartbeat_secs == 0 {
            return Err("kernel config invalid: heartbeat_secs must be >= 1 (got 0)".to_string());
        }
        if self.lease_secs <= self.heartbeat_secs {
            return Err(format!(
                "kernel config invalid: lease_secs ({}) must be > heartbeat_secs ({})",
                self.lease_secs, self.heartbeat_secs
            ));
        }
        if self.approval_timeout_secs == 0 {
            return Err(
                "kernel config invalid: approval_timeout_secs must be >= 1 (got 0)".to_string(),
            );
        }
        if self.artifact_cap_bytes == 0 {
            return Err(
                "kernel config invalid: artifact_cap_bytes must be >= 1 (got 0)".to_string(),
            );
        }
        if self.model_output_cap_bytes == 0 {
            return Err(
                "kernel config invalid: model_output_cap_bytes must be >= 1 (got 0)".to_string(),
            );
        }
        Ok(())
    }

    /// Parse the `[kernel]` table from providers.toml-shaped
    /// config text. Missing table/keys keep documented defaults;
    /// anything present but wrong — unparseable toml, `[kernel]`
    /// not a table, unknown keys, non-integer or non-positive
    /// values, lease <= heartbeat — is a named error, never a
    /// silent default (a typo'd cap must not become a deadlock
    /// or an unbounded scheduler).
    pub fn from_toml_str(text: &str) -> Result<Self, String> {
        const KNOWN_KEYS: &[&str] = &[
            "max_concurrent_runs",
            "max_concurrent_writing_runs_per_repo",
            "lease_secs",
            "heartbeat_secs",
            "approval_timeout_secs",
            "verification_repair_loops",
        ];
        let value: toml::Value = text
            .parse()
            .map_err(|e| format!("kernel config invalid: toml parse failed: {e}"))?;
        let mut cfg = Self::default();
        let Some(kernel_value) = value.get("kernel") else {
            return Ok(cfg);
        };
        let table = kernel_value
            .as_table()
            .ok_or_else(|| "kernel config invalid: [kernel] must be a table".to_string())?;
        for key in table.keys() {
            if !KNOWN_KEYS.contains(&key.as_str()) {
                return Err(format!(
                    "kernel config invalid: unknown [kernel] key '{key}' (known: {})",
                    KNOWN_KEYS.join(", ")
                ));
            }
        }
        let get_positive = |key: &str| -> Result<Option<i64>, String> {
            match table.get(key) {
                None => Ok(None),
                Some(v) => {
                    let n = v.as_integer().ok_or_else(|| {
                        format!(
                            "kernel config invalid: [kernel] {key} must be a positive integer (got {})",
                            v.type_str()
                        )
                    })?;
                    if n <= 0 {
                        return Err(format!(
                            "kernel config invalid: [kernel] {key} must be >= 1 (got {n})"
                        ));
                    }
                    Ok(Some(n))
                }
            }
        };
        if let Some(v) = get_positive("max_concurrent_runs")? {
            cfg.max_concurrent_runs = v as usize;
        }
        if let Some(v) = get_positive("max_concurrent_writing_runs_per_repo")? {
            cfg.max_concurrent_writing_runs_per_repo = v as usize;
        }
        if let Some(v) = get_positive("lease_secs")? {
            cfg.lease_secs = v as u64;
        }
        if let Some(v) = get_positive("heartbeat_secs")? {
            cfg.heartbeat_secs = v as u64;
        }
        if let Some(v) = get_positive("approval_timeout_secs")? {
            cfg.approval_timeout_secs = v as u64;
        }
        // Repair-loop count is global kernel config (M10), not
        // task policy; 0 is meaningful (no repair attempts).
        if let Some(v) = table.get("verification_repair_loops") {
            let n = v.as_integer().ok_or_else(|| {
                format!(
                    "kernel config invalid: [kernel] verification_repair_loops must be a non-negative integer (got {})",
                    v.type_str()
                )
            })?;
            if n < 0 {
                return Err(format!(
                    "kernel config invalid: [kernel] verification_repair_loops must be >= 0 (got {n})"
                ));
            }
            cfg.verification_repair_loops = n as usize;
        }
        cfg.validate()?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod kernel_config_tests {
    use super::*;

    #[test]
    fn config_defaults_and_valid_table_preserved() {
        let cfg = KernelConfig::from_toml_str("").unwrap();
        assert_eq!(cfg.max_concurrent_runs, 4);
        assert_eq!(cfg.max_concurrent_writing_runs_per_repo, 4);
        assert_eq!(cfg.lease_secs, 30);
        assert_eq!(cfg.heartbeat_secs, 5);
        assert_eq!(cfg.approval_timeout_secs, 86_400);
        assert_eq!(cfg.verification_repair_loops, 1);
        // M10: repair loops are global toml config; 0 disables.
        let cfg = KernelConfig::from_toml_str("[kernel]\nverification_repair_loops = 0\n").unwrap();
        assert_eq!(cfg.verification_repair_loops, 0);
        let err = KernelConfig::from_toml_str("[kernel]\nverification_repair_loops = -1\n")
            .err()
            .unwrap();
        assert!(err.contains("verification_repair_loops"), "{err}");
        // No [kernel] table: other tables are not our business.
        let cfg = KernelConfig::from_toml_str("[routing]\nfoo = 1\n").unwrap();
        assert_eq!(cfg.max_concurrent_runs, 4);
        let cfg = KernelConfig::from_toml_str(
            "[kernel]\nmax_concurrent_runs = 2\nlease_secs = 60\nheartbeat_secs = 10\n",
        )
        .unwrap();
        assert_eq!(cfg.max_concurrent_runs, 2);
        assert_eq!(cfg.lease_secs, 60);
        assert_eq!(cfg.heartbeat_secs, 10);
        // Untouched keys keep defaults.
        assert_eq!(cfg.max_concurrent_writing_runs_per_repo, 4);
        assert_eq!(cfg.approval_timeout_secs, 86_400);
    }

    #[test]
    fn config_unknown_key_and_bad_types_named() {
        let err = KernelConfig::from_toml_str("[kernel]\nmax_concurent_runs = 2\n")
            .err()
            .unwrap();
        assert!(err.contains("max_concurent_runs"), "{err}");
        let err = KernelConfig::from_toml_str("[kernel]\nmax_concurrent_runs = \"four\"\n")
            .err()
            .unwrap();
        assert!(err.contains("max_concurrent_runs"), "{err}");
        let err = KernelConfig::from_toml_str("[kernel]\nlease_secs = 1.5\n")
            .err()
            .unwrap();
        assert!(err.contains("lease_secs"), "{err}");
        let err = KernelConfig::from_toml_str("kernel = 3\n").err().unwrap();
        assert!(err.contains("[kernel]"), "{err}");
        let err = KernelConfig::from_toml_str("[kernel\n").err().unwrap();
        assert!(err.contains("toml"), "{err}");
    }

    #[test]
    fn config_non_positive_caps_and_lease_order_named() {
        for (text, key) in [
            ("[kernel]\nmax_concurrent_runs = 0\n", "max_concurrent_runs"),
            (
                "[kernel]\nmax_concurrent_writing_runs_per_repo = 0\n",
                "max_concurrent_writing_runs_per_repo",
            ),
            ("[kernel]\nheartbeat_secs = 0\n", "heartbeat_secs"),
            (
                "[kernel]\napproval_timeout_secs = -5\n",
                "approval_timeout_secs",
            ),
        ] {
            let err = KernelConfig::from_toml_str(text).err().unwrap();
            assert!(err.contains(key), "{text} -> {err}");
        }
        // lease == heartbeat and lease < heartbeat both refuse,
        // including against the default heartbeat.
        let err = KernelConfig::from_toml_str("[kernel]\nlease_secs = 5\nheartbeat_secs = 5\n")
            .err()
            .unwrap();
        assert!(err.contains("lease_secs"), "{err}");
        let err = KernelConfig::from_toml_str("[kernel]\nlease_secs = 3\n")
            .err()
            .unwrap();
        assert!(err.contains("lease_secs"), "{err}");
        // Programmatic validation catches the same shapes.
        let cfg = KernelConfig {
            max_concurrent_writing_runs_per_repo: 0,
            ..KernelConfig::default()
        };
        assert!(cfg
            .validate()
            .err()
            .unwrap()
            .contains("max_concurrent_writing_runs_per_repo"));
        assert!(KernelConfig::default().validate().is_ok());
    }
}
