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
    // Slice 2: parent parked on children. Live (no resume
    // alongside it) but holds no scheduler slot, like
    // waiting_approval; not in RUN_ACTIVE.
    "waiting_children",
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

impl Budget {
    /// Named validation for a budget that will bound a task or
    /// child allocation. Zero step/tool/wall caps are allowed
    /// here (legacy root shape); spawn rejects them by name.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(cap) = self.max_estimated_cost_usd {
            if !cap.is_finite() || cap < 0.0 {
                return Err("budget.max_estimated_cost_usd must be finite and non-negative".into());
            }
        }
        Ok(())
    }

    /// Attenuation check (slice 2 §8): is `self` within `cap`
    /// in every dimension? An uncapped (`None`) dimension in
    /// `self` under a capped dimension in `cap` widens and is
    /// never within; a capped dimension under an uncapped cap
    /// narrows and is within.
    pub fn is_within(&self, cap: &Budget) -> bool {
        self.max_model_steps <= cap.max_model_steps
            && self.max_tool_calls <= cap.max_tool_calls
            && self.max_wall_secs <= cap.max_wall_secs
            && opt_within_f64(self.max_estimated_cost_usd, cap.max_estimated_cost_usd)
            && opt_within_u64(self.max_input_tokens, cap.max_input_tokens)
            && opt_within_u64(self.max_output_tokens, cap.max_output_tokens)
    }

    /// Dimension-wise sum (topup). `None + Some` stays `None`
    /// only when the base was uncapped; topping up a capped
    /// budget by an uncapped amount is rejected by callers
    /// before this is used.
    pub fn saturating_add(&self, other: &Budget) -> Budget {
        Budget {
            max_model_steps: self.max_model_steps.saturating_add(other.max_model_steps),
            max_tool_calls: self.max_tool_calls.saturating_add(other.max_tool_calls),
            max_wall_secs: self.max_wall_secs.saturating_add(other.max_wall_secs),
            max_estimated_cost_usd: match (
                self.max_estimated_cost_usd,
                other.max_estimated_cost_usd,
            ) {
                (Some(a), Some(b)) => Some(a + b),
                (a, _) => a,
            },
            max_input_tokens: match (self.max_input_tokens, other.max_input_tokens) {
                (Some(a), Some(b)) => Some(a.saturating_add(b)),
                (a, _) => a,
            },
            max_output_tokens: match (self.max_output_tokens, other.max_output_tokens) {
                (Some(a), Some(b)) => Some(a.saturating_add(b)),
                (a, _) => a,
            },
        }
    }

    /// A proportional share of this budget (default child
    /// allocation / parent reserve). Integer dimensions floor,
    /// but a positive dimension never shares down to zero when
    /// the fraction is positive: a default allocation of 0
    /// steps would be a child that cannot run.
    pub fn share(&self, numerator: u64, denominator: u64) -> Budget {
        let part = |value: u64| -> u64 {
            if value == 0 || numerator == 0 {
                0
            } else {
                ((value as u128 * numerator as u128) / denominator.max(1) as u128).max(1) as u64
            }
        };
        Budget {
            max_model_steps: part(self.max_model_steps),
            max_tool_calls: part(self.max_tool_calls),
            max_wall_secs: part(self.max_wall_secs),
            max_estimated_cost_usd: self
                .max_estimated_cost_usd
                .map(|cap| cap * numerator as f64 / denominator.max(1) as f64),
            max_input_tokens: self.max_input_tokens.map(part),
            max_output_tokens: self.max_output_tokens.map(part),
        }
    }

    /// Remainder after consumption, clamped at zero per
    /// dimension. Uncapped dimensions stay uncapped.
    pub fn remaining_after(&self, consumed: &BudgetConsumption) -> Budget {
        Budget {
            max_model_steps: self.max_model_steps.saturating_sub(consumed.model_steps),
            max_tool_calls: self.max_tool_calls.saturating_sub(consumed.tool_calls),
            max_wall_secs: self.max_wall_secs.saturating_sub(consumed.wall_secs),
            max_estimated_cost_usd: self
                .max_estimated_cost_usd
                .map(|cap| (cap - consumed.estimated_cost_usd).max(0.0)),
            max_input_tokens: self
                .max_input_tokens
                .map(|cap| cap.saturating_sub(consumed.input_tokens)),
            max_output_tokens: self
                .max_output_tokens
                .map(|cap| cap.saturating_sub(consumed.output_tokens)),
        }
    }
}

fn opt_within_u64(value: Option<u64>, cap: Option<u64>) -> bool {
    match (value, cap) {
        (_, None) => true,
        (Some(v), Some(c)) => v <= c,
        (None, Some(_)) => false,
    }
}

fn opt_within_f64(value: Option<f64>, cap: Option<f64>) -> bool {
    match (value, cap) {
        (_, None) => true,
        (Some(v), Some(c)) => v.is_finite() && v <= c,
        (None, Some(_)) => false,
    }
}

/// Cumulative budget consumption for one task (slice 2 §8.2),
/// the `consumed_json` shape on `budget_reservations` and the
/// parsed form of a run's task-cumulative `usage_json`.
/// Consumption is monotonic per task across runs (kernel
/// default 4); the store merges with per-dimension max so a
/// stale checkpoint can never un-spend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct BudgetConsumption {
    #[serde(default)]
    pub model_steps: u64,
    #[serde(default)]
    pub tool_calls: u64,
    #[serde(default)]
    pub wall_secs: u64,
    #[serde(default)]
    pub estimated_cost_usd: f64,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
}

impl BudgetConsumption {
    pub fn from_usage_json(text: &str) -> Option<Self> {
        let value: Value = serde_json::from_str(text).ok()?;
        if !value.is_object() {
            return None;
        }
        Some(Self {
            model_steps: value
                .get("model_steps")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            tool_calls: value.get("tool_calls").and_then(Value::as_u64).unwrap_or(0),
            wall_secs: value.get("wall_secs").and_then(Value::as_u64).unwrap_or(0),
            estimated_cost_usd: value
                .get("estimated_cost_usd")
                .and_then(Value::as_f64)
                .filter(|cost| cost.is_finite() && *cost >= 0.0)
                .unwrap_or(0.0),
            input_tokens: value
                .get("input_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            output_tokens: value
                .get("output_tokens")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        })
    }

    pub fn merged_max(&self, other: &BudgetConsumption) -> BudgetConsumption {
        BudgetConsumption {
            model_steps: self.model_steps.max(other.model_steps),
            tool_calls: self.tool_calls.max(other.tool_calls),
            wall_secs: self.wall_secs.max(other.wall_secs),
            estimated_cost_usd: self.estimated_cost_usd.max(other.estimated_cost_usd),
            input_tokens: self.input_tokens.max(other.input_tokens),
            output_tokens: self.output_tokens.max(other.output_tokens),
        }
    }

    pub fn saturating_add(&self, other: &BudgetConsumption) -> BudgetConsumption {
        BudgetConsumption {
            model_steps: self.model_steps.saturating_add(other.model_steps),
            tool_calls: self.tool_calls.saturating_add(other.tool_calls),
            wall_secs: self.wall_secs.saturating_add(other.wall_secs),
            estimated_cost_usd: self.estimated_cost_usd + other.estimated_cost_usd,
            input_tokens: self.input_tokens.saturating_add(other.input_tokens),
            output_tokens: self.output_tokens.saturating_add(other.output_tokens),
        }
    }

    /// Has consumption reached the allocation in any capped
    /// dimension? Steps/tool/wall are always capped; cost and
    /// tokens only when the allocation caps them.
    pub fn exhausts(&self, allocation: &Budget) -> bool {
        self.model_steps >= allocation.max_model_steps
            || self.tool_calls >= allocation.max_tool_calls
            || self.wall_secs >= allocation.max_wall_secs
            || allocation
                .max_estimated_cost_usd
                .map(|cap| self.estimated_cost_usd >= cap)
                .unwrap_or(false)
            || allocation
                .max_input_tokens
                .map(|cap| self.input_tokens >= cap)
                .unwrap_or(false)
            || allocation
                .max_output_tokens
                .map(|cap| self.output_tokens >= cap)
                .unwrap_or(false)
    }

    /// Unused allocation as a consumption-shaped amount (the
    /// `budget.released` payload shape). Uncapped dimensions
    /// release 0: there was nothing reserved to return.
    pub fn released_from(allocation: &Budget, consumed: &BudgetConsumption) -> BudgetConsumption {
        let remaining = allocation.remaining_after(consumed);
        BudgetConsumption {
            model_steps: remaining.max_model_steps,
            tool_calls: remaining.max_tool_calls,
            wall_secs: remaining.max_wall_secs,
            estimated_cost_usd: remaining.max_estimated_cost_usd.unwrap_or(0.0),
            input_tokens: remaining.max_input_tokens.unwrap_or(0),
            output_tokens: remaining.max_output_tokens.unwrap_or(0),
        }
    }
}

/// Whether a task may spawn children (slice 2 §6.4).
/// Inheritance is stricter-only: a child's effective policy is
/// the stricter of its parent's and its own requested policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ChildPolicy {
    #[default]
    Allow,
    ApproveEach,
    Deny,
}

impl ChildPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChildPolicy::Allow => "allow",
            ChildPolicy::ApproveEach => "approve_each",
            ChildPolicy::Deny => "deny",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "allow" => Some(Self::Allow),
            "approve_each" => Some(Self::ApproveEach),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
    fn rank(&self) -> u8 {
        match self {
            ChildPolicy::Allow => 0,
            ChildPolicy::ApproveEach => 1,
            ChildPolicy::Deny => 2,
        }
    }
    pub fn stricter(self, other: ChildPolicy) -> ChildPolicy {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }
}

/// Parent/operator integration verdict for a child diff
/// (slice 2 §11.1). A query/marking state only; setting it
/// never moves code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationStatus {
    #[default]
    Pending,
    Integrated,
    Rejected,
    Superseded,
}

impl IntegrationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            IntegrationStatus::Pending => "pending",
            IntegrationStatus::Integrated => "integrated",
            IntegrationStatus::Rejected => "rejected",
            IntegrationStatus::Superseded => "superseded",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending" => Some(Self::Pending),
            "integrated" => Some(Self::Integrated),
            "rejected" => Some(Self::Rejected),
            "superseded" => Some(Self::Superseded),
            _ => None,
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
    /// Slice 2 §6.4 spawn policy for this task's subtree.
    /// Operator-created roots default `allow`; surfaces that
    /// cannot render a tree (web turns) set `deny` explicitly.
    #[serde(default)]
    pub child_policy: ChildPolicy,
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
            child_policy: ChildPolicy::Allow,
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

pub fn tier_rank(tier: &str) -> Option<u8> {
    match tier {
        "weak" => Some(0),
        "standard" => Some(1),
        "strong" => Some(2),
        _ => None,
    }
}

/// Honest degradation label (slice 4 spec §9): a run completed
/// under degradation records this in its handoff/run record.
/// `succeeded_verified` under a lowered floor says so; there is
/// no silent quality cliff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegradedInfo {
    pub tier_used: String,
    pub floor: Option<String>,
    pub reshaped: bool,
}

impl DegradedInfo {
    /// `Some` when the run actually degraded: it was reshaped
    /// for weak supply, or the tier used sits below the floor
    /// the task originally asked for (oz lowered it, recorded).
    /// Running at/above the floor unreshaped is not degraded.
    pub fn assess(tier_used: &str, floor: Option<&str>, reshaped: bool) -> Option<Self> {
        let below_floor = match (tier_rank(tier_used), floor.and_then(tier_rank)) {
            (Some(used), Some(floor_rank)) => used < floor_rank,
            _ => false,
        };
        if reshaped || below_floor {
            Some(Self {
                tier_used: tier_used.to_string(),
                floor: floor.map(|f| f.to_string()),
                reshaped,
            })
        } else {
            None
        }
    }

    /// Read the label off a stored routing object: the router /
    /// reshaping path records `degraded_tier_used` + `reshaped`
    /// alongside `minimum_tier` (the floor). Absent tier-used
    /// means no degradation was recorded — never fabricated.
    pub fn from_routing(routing: &Value) -> Option<Self> {
        let tier_used = routing.get("degraded_tier_used")?.as_str()?;
        if !valid_minimum_tier(tier_used) {
            return None;
        }
        let floor = routing
            .get("minimum_tier")
            .and_then(|v| v.as_str())
            .filter(|t| valid_minimum_tier(t));
        let reshaped = routing
            .get("reshaped")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Self::assess(tier_used, floor, reshaped)
    }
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
    // Slice 2 §10.1: soft ranking penalty for entries already
    // running siblings; best-effort, never a hard constraint.
    "prefer_distinct_entry",
    // Slice 4 §9 degradation label inputs, recorded by the
    // router/reshaping path, read into the handoff.
    "degraded_tier_used",
    "reshaped",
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
    for key in [
        "requires_vision",
        "local_first",
        "allow_unknown_cost",
        "prefer_distinct_entry",
        "reshaped",
    ] {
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
    if let Some(tier) = present("degraded_tier_used") {
        match tier.as_str() {
            Some(t) if valid_minimum_tier(t) => {}
            _ => {
                return Err(format!(
                    "routing.degraded_tier_used must be one of {MINIMUM_TIERS:?}; got {tier}"
                ))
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
    // ---- slice 2 tree columns (schema v2) ----
    /// Spawning task/run; null for roots. Immutable after create.
    #[serde(default)]
    pub parent_task_id: Option<String>,
    #[serde(default)]
    pub parent_run_id: Option<String>,
    /// Tree identity: own id for roots, inherited at spawn.
    #[serde(default)]
    pub root_task_id: String,
    #[serde(default)]
    pub depth: i64,
    /// Per-parent monotonic spawn sequence (1-based); null for roots.
    #[serde(default)]
    pub spawn_seq: Option<i64>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub brief_artifact_id: Option<String>,
    /// Allocated sub-budget JSON; null for roots (whose budget
    /// is `budget_json`).
    #[serde(default)]
    pub budget_allocation_json: Option<String>,
    #[serde(default = "default_child_policy_str")]
    pub child_policy: String,
    #[serde(default = "default_integration_status_str")]
    pub integration_status: String,
}

fn default_child_policy_str() -> String {
    "allow".to_string()
}
fn default_integration_status_str() -> String {
    "pending".to_string()
}

impl TaskRow {
    pub fn is_root(&self) -> bool {
        self.parent_task_id.is_none()
    }
    pub fn child_policy_enum(&self) -> ChildPolicy {
        ChildPolicy::parse(&self.child_policy).unwrap_or(ChildPolicy::Deny)
    }
    pub fn integration_status_enum(&self) -> IntegrationStatus {
        IntegrationStatus::parse(&self.integration_status).unwrap_or(IntegrationStatus::Pending)
    }
    /// The budget this task may spend: allocation for children,
    /// task budget for roots. Corrupt JSON is an error, never a
    /// silent default (M9 shape).
    pub fn effective_budget(&self) -> Result<Budget, String> {
        match &self.budget_allocation_json {
            Some(json) => parse_budget_json(json),
            None => parse_budget_json(&self.budget_json),
        }
    }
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
    /// Slice 2 §9.1: set when this grant was inherited at
    /// spawn from a live parent grant. The inherited grant is
    /// void when the source is revoked or expires; the store
    /// rechecks the source on every `grants_for` read and
    /// cascades revocation with `grant.inheritance_void`.
    #[serde(default)]
    pub inherited_from_grant_id: Option<String>,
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

/// Canonical form of a path for protected-registry compares:
/// symlinks resolved for every existing ancestor, `.`/`..`
/// folded lexically for the nonexistent tail. A protected root
/// spelled through a symlink and a write spelled through the
/// real path must compare equal (slice-4 review B3: lexical
/// roots let the symlink spelling slip to a card, and relative
/// roots silently never matched). Relative input is returned
/// lexically folded; callers that register roots reject it.
pub fn canonicalize_path(path: &std::path::Path) -> std::path::PathBuf {
    use std::path::Component;
    // Resolve the longest existing ancestor (following symlinks),
    // then fold the remaining tail lexically.
    let mut existing = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = std::fs::canonicalize(&existing) {
            let mut out = canon;
            for part in tail.iter().rev() {
                if part == ".." {
                    out.pop();
                } else if part != "." {
                    out.push(part);
                }
            }
            return out;
        }
        match existing.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                if !existing.pop() {
                    break;
                }
            }
            None => break,
        }
    }
    let mut out = std::path::PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// True when a mutating http surface is a promotion/prod
/// surface that must never be reachable on loopback trust
/// alone (slice-4 review B1): any kernel-task shell on the box
/// is loopback, so tokenless loopback == operator made the
/// prod flip reachable from every task. The api layer must
/// require a valid operator token for these routes whether or
/// not a token is configured (no token configured = these
/// surfaces are unavailable, not open). Reads and ordinary
/// task surfaces keep their existing loopback behavior.
pub fn promotion_surface_requires_token(method: &str, path: &str) -> bool {
    if method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") {
        return false;
    }
    let path = path.trim_end_matches('/');
    // Registry mutations: registration (author is stamped from
    // the actor, so a loopback shell registering as operator
    // would forge oz authorship) and lifecycle moves.
    if path == "/api/registry" {
        return true;
    }
    if path.starts_with("/api/registry/")
        && (path.ends_with("/promote") || path.ends_with("/revoke") || path.ends_with("/rollback"))
    {
        return true;
    }
    // Promotion request creation + decision (decide executes
    // the channel move; create can auto-preview).
    if path == "/api/promotions" || path.starts_with("/api/promotions/") {
        return true;
    }
    // Deploy promotion/rollback.
    if path.starts_with("/api/deploy") {
        return true;
    }
    // Provider candidate probe/state moves spend quota and can
    // admit to preview/prod.
    if path.starts_with("/api/providers/candidates") {
        return true;
    }
    false
}

/// Slice 4 `[accretion]` config (spec §11): preview channel,
/// auto-preview policy switch (default off), benchmark pack
/// ref, the protected-path registry, and the harness repo
/// identity. Closed key set, same discipline as `[kernel]`:
/// unknown keys are named startup errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccretionConfig {
    pub preview_port: Option<u16>,
    pub preview_home: Option<String>,
    /// Recorded policy switch: agent dev -> preview promotion
    /// allowed only when true. Default off (spec §14.2). Prod
    /// is never policy-promoted, switch or no switch.
    pub auto_preview: bool,
    /// Registry ref of the tier benchmark pack, e.g. `pack/bench@1.0.0`.
    pub benchmark_pack: Option<String>,
    /// Extra protected paths beyond the live_* set.
    pub protected_paths: Vec<String>,
    /// Canonical remote url of the harness repo (identity).
    pub harness_repo_remote: Option<String>,
    /// Registered repo key of the harness repo (identity).
    pub harness_repo_key: Option<String>,
    pub live_binary_path: Option<String>,
    pub live_checkout_path: Option<String>,
    pub live_unit_path: Option<String>,
    pub live_providers_path: Option<String>,
    pub live_env_path: Option<String>,
    pub live_home_path: Option<String>,
    pub live_ledger_path: Option<String>,
    pub live_kernel_db_path: Option<String>,
}

impl Default for AccretionConfig {
    fn default() -> Self {
        Self {
            preview_port: None,
            preview_home: None,
            auto_preview: false,
            benchmark_pack: None,
            protected_paths: Vec::new(),
            harness_repo_remote: None,
            harness_repo_key: None,
            live_binary_path: None,
            live_checkout_path: None,
            live_unit_path: None,
            live_providers_path: None,
            live_env_path: None,
            live_home_path: None,
            live_ledger_path: None,
            live_kernel_db_path: None,
        }
    }
}

impl AccretionConfig {
    /// The full protected-path registry (spec §5.2): explicit
    /// `protected_paths` plus every configured live_* path,
    /// canonicalized (symlink spellings collapse to the real
    /// root) and deduplicated. Relative entries never register:
    /// `validate` rejects them in config, and a programmatically
    /// built relative root is dropped here rather than silently
    /// never matching (review B3).
    pub fn protected_path_list(&self) -> Vec<std::path::PathBuf> {
        let mut paths: Vec<std::path::PathBuf> = Vec::new();
        let mut push = |raw: &str| {
            let path = std::path::PathBuf::from(raw);
            if !path.is_absolute() {
                return;
            }
            let canon = canonicalize_path(&path);
            if !paths.contains(&canon) {
                paths.push(canon);
            }
        };
        for path in &self.protected_paths {
            push(path);
        }
        for live in [
            &self.live_binary_path,
            &self.live_checkout_path,
            &self.live_unit_path,
            &self.live_providers_path,
            &self.live_env_path,
            &self.live_home_path,
            &self.live_ledger_path,
            &self.live_kernel_db_path,
        ] {
            if let Some(path) = live {
                push(path);
            }
        }
        paths
    }

    /// Seed live_* defaults from resolved runtime paths
    /// (review B3: the registry defaulted empty and unseeded,
    /// so protected classification was a no-op unconfigured).
    /// Only unset fields fill; explicit config always wins.
    /// Non-absolute seeds are ignored (a relative seed would
    /// register a root that never matches).
    pub fn seed_defaults(
        &mut self,
        state_home: Option<&std::path::Path>,
        config_path: Option<&std::path::Path>,
        current_exe: Option<&std::path::Path>,
        ledger_path: Option<&std::path::Path>,
    ) {
        fn fill(slot: &mut Option<String>, path: Option<&std::path::Path>) {
            if slot.is_none() {
                if let Some(path) = path {
                    if path.is_absolute() {
                        *slot = Some(path.display().to_string());
                    }
                }
            }
        }
        fill(&mut self.live_home_path, state_home);
        if let Some(home) = state_home {
            let db = home.join("kernel.sqlite3");
            fill(&mut self.live_kernel_db_path, Some(&db));
        }
        fill(&mut self.live_providers_path, config_path);
        fill(&mut self.live_binary_path, current_exe);
        fill(&mut self.live_ledger_path, ledger_path);
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.preview_port == Some(0) {
            return Err(
                "accretion config invalid: preview_port must be in 1..=65535 (got 0)".to_string(),
            );
        }
        for (key, value) in [
            ("preview_home", &self.preview_home),
            ("benchmark_pack", &self.benchmark_pack),
            ("harness_repo_remote", &self.harness_repo_remote),
            ("harness_repo_key", &self.harness_repo_key),
        ] {
            if let Some(v) = value {
                if v.trim().is_empty() {
                    return Err(format!(
                        "accretion config invalid: [accretion] {key} must be a non-empty string"
                    ));
                }
            }
        }
        for path in &self.protected_paths {
            if path.trim().is_empty() {
                return Err(
                    "accretion config invalid: [accretion] protected_paths entries must be non-empty strings"
                        .to_string(),
                );
            }
            if !std::path::Path::new(path).is_absolute() {
                return Err(format!(
                    "accretion config invalid: [accretion] protected_paths entry '{path}' must be an absolute path; a relative protected root silently never matches"
                ));
            }
        }
        // Every path-valued key must be absolute for the same
        // reason: relative roots are unprotection that looks
        // like protection (review B3).
        for (key, value) in [
            ("preview_home", &self.preview_home),
            ("live_binary_path", &self.live_binary_path),
            ("live_checkout_path", &self.live_checkout_path),
            ("live_unit_path", &self.live_unit_path),
            ("live_providers_path", &self.live_providers_path),
            ("live_env_path", &self.live_env_path),
            ("live_home_path", &self.live_home_path),
            ("live_ledger_path", &self.live_ledger_path),
            ("live_kernel_db_path", &self.live_kernel_db_path),
        ] {
            if let Some(v) = value {
                if v.trim().is_empty() {
                    return Err(format!(
                        "accretion config invalid: [accretion] {key} must be a non-empty string"
                    ));
                }
                if !std::path::Path::new(v).is_absolute() {
                    return Err(format!(
                        "accretion config invalid: [accretion] {key} '{v}' must be an absolute path; relative protected roots silently never match"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Parse the `[accretion]` table out of providers.toml-shaped
    /// text. Missing table keeps defaults (auto_preview off, no
    /// protected paths registered, no harness identity — self
    /// detection simply never fires). Present-but-wrong is a
    /// named error.
    pub fn from_toml_value(value: &toml::Value) -> Result<Self, String> {
        const KNOWN_KEYS: &[&str] = &[
            "preview_port",
            "preview_home",
            "auto_preview",
            "benchmark_pack",
            "protected_paths",
            "harness_repo_remote",
            "harness_repo_key",
            "live_binary_path",
            "live_checkout_path",
            "live_unit_path",
            "live_providers_path",
            "live_env_path",
            "live_home_path",
            "live_ledger_path",
            "live_kernel_db_path",
        ];
        let mut cfg = Self::default();
        let Some(accretion_value) = value.get("accretion") else {
            return Ok(cfg);
        };
        let table = accretion_value
            .as_table()
            .ok_or_else(|| "accretion config invalid: [accretion] must be a table".to_string())?;
        for key in table.keys() {
            if !KNOWN_KEYS.contains(&key.as_str()) {
                return Err(format!(
                    "accretion config invalid: unknown [accretion] key '{key}' (known: {})",
                    KNOWN_KEYS.join(", ")
                ));
            }
        }
        if let Some(v) = table.get("preview_port") {
            let n = v.as_integer().ok_or_else(|| {
                format!(
                    "accretion config invalid: [accretion] preview_port must be an integer in 1..=65535 (got {})",
                    v.type_str()
                )
            })?;
            if !(1..=65535).contains(&n) {
                return Err(format!(
                    "accretion config invalid: [accretion] preview_port must be in 1..=65535 (got {n})"
                ));
            }
            cfg.preview_port = Some(n as u16);
        }
        if let Some(v) = table.get("auto_preview") {
            cfg.auto_preview = v.as_bool().ok_or_else(|| {
                format!(
                    "accretion config invalid: [accretion] auto_preview must be a boolean (got {})",
                    v.type_str()
                )
            })?;
        }
        let get_string = |key: &str| -> Result<Option<String>, String> {
            match table.get(key) {
                None => Ok(None),
                Some(v) => {
                    let s = v.as_str().ok_or_else(|| {
                        format!(
                            "accretion config invalid: [accretion] {key} must be a string (got {})",
                            v.type_str()
                        )
                    })?;
                    if s.trim().is_empty() {
                        return Err(format!(
                            "accretion config invalid: [accretion] {key} must be a non-empty string"
                        ));
                    }
                    Ok(Some(s.to_string()))
                }
            }
        };
        cfg.preview_home = get_string("preview_home")?;
        cfg.benchmark_pack = get_string("benchmark_pack")?;
        cfg.harness_repo_remote = get_string("harness_repo_remote")?;
        cfg.harness_repo_key = get_string("harness_repo_key")?;
        cfg.live_binary_path = get_string("live_binary_path")?;
        cfg.live_checkout_path = get_string("live_checkout_path")?;
        cfg.live_unit_path = get_string("live_unit_path")?;
        cfg.live_providers_path = get_string("live_providers_path")?;
        cfg.live_env_path = get_string("live_env_path")?;
        cfg.live_home_path = get_string("live_home_path")?;
        cfg.live_ledger_path = get_string("live_ledger_path")?;
        cfg.live_kernel_db_path = get_string("live_kernel_db_path")?;
        if let Some(v) = table.get("protected_paths") {
            let items = v.as_array().ok_or_else(|| {
                format!(
                    "accretion config invalid: [accretion] protected_paths must be an array of strings (got {})",
                    v.type_str()
                )
            })?;
            for item in items {
                let s = item.as_str().ok_or_else(|| {
                    "accretion config invalid: [accretion] protected_paths entries must be strings"
                        .to_string()
                })?;
                if s.trim().is_empty() {
                    return Err(
                        "accretion config invalid: [accretion] protected_paths entries must be non-empty strings"
                            .to_string(),
                    );
                }
                cfg.protected_paths.push(s.to_string());
            }
        }
        cfg.validate()?;
        Ok(cfg)
    }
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
    // ---- slice 2 child caps (§5.2, §9.3) ----
    /// Root is depth 0; children may nest this deep. 0 disables
    /// spawning entirely.
    pub max_child_depth: usize,
    /// Concurrent non-terminal children per parent run.
    pub max_fanout_per_run: usize,
    /// Total children spawned per parent task across runs.
    pub max_children_per_task: usize,
    /// Total tasks in one tree, root included.
    pub max_tree_tasks: usize,
    /// Per-tree concurrent-run share; `None` means the global
    /// cap (no extra limit), per spec §9.3 default.
    pub max_concurrent_runs_per_tree: Option<usize>,
    // ---- slice 4 accretion (§§5.2, 11) ----
    pub accretion: AccretionConfig,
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
            max_child_depth: 3,
            max_fanout_per_run: 8,
            max_children_per_task: 32,
            max_tree_tasks: 64,
            max_concurrent_runs_per_tree: None,
            accretion: AccretionConfig::default(),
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
        // Slice 2 caps: max_child_depth 0 is meaningful (no
        // spawning); the rest must admit at least one child or
        // the spawn path deadlocks against its own caps.
        if self.max_fanout_per_run == 0 {
            return Err(
                "kernel config invalid: max_fanout_per_run must be >= 1 (got 0)".to_string(),
            );
        }
        if self.max_children_per_task == 0 {
            return Err(
                "kernel config invalid: max_children_per_task must be >= 1 (got 0)".to_string(),
            );
        }
        if self.max_tree_tasks == 0 {
            return Err("kernel config invalid: max_tree_tasks must be >= 1 (got 0)".to_string());
        }
        if self.max_child_depth > 1024 {
            return Err(format!(
                "kernel config invalid: max_child_depth must be <= 1024 (got {})",
                self.max_child_depth
            ));
        }
        for (key, value) in [
            ("max_fanout_per_run", self.max_fanout_per_run),
            ("max_children_per_task", self.max_children_per_task),
            ("max_tree_tasks", self.max_tree_tasks),
            (
                "max_concurrent_runs_per_tree",
                self.max_concurrent_runs_per_tree.unwrap_or(0),
            ),
        ] {
            if value > 1_000_000 {
                return Err(format!(
                    "kernel config invalid: {key} must be <= 1000000 (got {value})"
                ));
            }
        }
        if self.max_concurrent_runs_per_tree == Some(0) {
            return Err(
                "kernel config invalid: max_concurrent_runs_per_tree must be >= 1 (got 0)"
                    .to_string(),
            );
        }
        self.accretion.validate()?;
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
            "max_child_depth",
            "max_fanout_per_run",
            "max_children_per_task",
            "max_tree_tasks",
            "max_concurrent_runs_per_tree",
        ];
        let value: toml::Value = text
            .parse()
            .map_err(|e| format!("kernel config invalid: toml parse failed: {e}"))?;
        let mut cfg = Self::default();
        cfg.accretion = AccretionConfig::from_toml_value(&value)?;
        let Some(kernel_value) = value.get("kernel") else {
            cfg.validate()?;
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
        // Slice 2 child caps (§14): same named-error discipline.
        // max_child_depth = 0 disables spawning, so it is the
        // one non-negative (not positive) cap.
        if let Some(v) = table.get("max_child_depth") {
            let n = v.as_integer().ok_or_else(|| {
                format!(
                    "kernel config invalid: [kernel] max_child_depth must be a non-negative integer (got {})",
                    v.type_str()
                )
            })?;
            if n < 0 {
                return Err(format!(
                    "kernel config invalid: [kernel] max_child_depth must be >= 0 (got {n})"
                ));
            }
            cfg.max_child_depth = n as usize;
        }
        if let Some(v) = get_positive("max_fanout_per_run")? {
            cfg.max_fanout_per_run = v as usize;
        }
        if let Some(v) = get_positive("max_children_per_task")? {
            cfg.max_children_per_task = v as usize;
        }
        if let Some(v) = get_positive("max_tree_tasks")? {
            cfg.max_tree_tasks = v as usize;
        }
        if let Some(v) = get_positive("max_concurrent_runs_per_tree")? {
            cfg.max_concurrent_runs_per_tree = Some(v as usize);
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

// ---- slice 2 child-agent store types (§5–§12) ----

/// One grant scope a parent asks to pass to a child at spawn
/// (§9.1). The scope must be a subset of a live parent grant;
/// `source_grant_id` pins which one, otherwise the store finds
/// a live parent grant the scope is a subset of. Expiry
/// defaults to the source grant's and may only be earlier.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InheritedGrantRequest {
    pub scope: GrantScope,
    #[serde(default)]
    pub source_grant_id: Option<String>,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
}

/// Store-level spawn request. The executor's `spawn_child`
/// tool (lane B) builds this from tool arguments after
/// resolving `base_ref` to a pinned `base_commit` and
/// snapshotting any context attachments as artifacts; the
/// store enforces caps, budget, attenuation, ancestry, and
/// the recursive-brief tripwire inside the spawn transaction.
/// Repo/workspace facts default to the parent's: a child
/// never widens its workspace beyond the parent's repo.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnChildRequest {
    #[serde(default)]
    pub title: Option<String>,
    /// Stand-alone brief (§7.1): the child's whole instruction
    /// set, stored redacted as the brief artifact and used as
    /// the child task prompt.
    pub brief: String,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub workspace_mode: WorkspaceMode,
    /// Defaults to the parent's repo; a different repo is
    /// rejected (workspace attenuation).
    #[serde(default)]
    pub repo_path: Option<String>,
    #[serde(default)]
    pub repo_key: Option<String>,
    #[serde(default)]
    pub base_ref: Option<String>,
    /// Pinned base sha resolved by the caller; defaults to the
    /// parent's pinned base commit.
    #[serde(default)]
    pub base_commit: Option<String>,
    /// Requested sub-budget; `None` takes the kernel-computed
    /// share (a quarter of the parent's available remainder).
    #[serde(default)]
    pub budget: Option<Budget>,
    /// Spend into the parent's 25% reserve (§8.1), recorded.
    #[serde(default)]
    pub use_reserve: bool,
    #[serde(default)]
    pub routing: Value,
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
    /// Explicit parent approval of a below-parent tier when a
    /// role default allows it (§10.1), recorded in the spawn
    /// event. Without it the child tier never drops.
    #[serde(default)]
    pub allow_lower_tier: bool,
    #[serde(default)]
    pub prefer_distinct_entry: bool,
    #[serde(default)]
    pub verification: Vec<VerificationSpec>,
    /// Requested child policy; effective policy is the
    /// stricter of parent and requested. `None` defaults
    /// read-only children to `deny`, writing children to
    /// `allow` (still bounded by the parent's policy).
    #[serde(default)]
    pub child_policy: Option<ChildPolicy>,
    #[serde(default)]
    pub grants: Vec<InheritedGrantRequest>,
    /// Artifact ids from the same tree attached as explicit
    /// context (§7.2); recorded in the spawn event.
    #[serde(default)]
    pub context_artifact_ids: Vec<String>,
    /// Bounded parent-written summary (§7.2), recorded in the
    /// brief artifact metadata. Never transcript inheritance.
    #[serde(default)]
    pub parent_summary: Option<String>,
    /// Tripwire override for a brief byte-identical to an
    /// ancestor's (§13), recorded.
    #[serde(default)]
    pub allow_recursive_brief: bool,
    /// Set by the executor only after the user approved this
    /// spawn under an `approve_each` parent policy (§6.4).
    #[serde(default)]
    pub spawn_approved: bool,
    /// Set by the executor only after the user approved an
    /// `existing`-mode child whose parent is not itself
    /// existing-mode (§7.3).
    #[serde(default)]
    pub workspace_approved: bool,
    /// Requested priority; defaults to the parent run's and is
    /// clamped to at most the root's (§9.3).
    #[serde(default)]
    pub priority: Option<i64>,
}

impl Default for SpawnChildRequest {
    fn default() -> Self {
        Self {
            title: None,
            brief: String::new(),
            role: None,
            workspace_mode: WorkspaceMode::default(),
            repo_path: None,
            repo_key: None,
            base_ref: None,
            base_commit: None,
            budget: None,
            use_reserve: false,
            routing: Value::Object(Default::default()),
            minimum_tier: None,
            allowed_entries: Vec::new(),
            denied_entries: Vec::new(),
            requires_vision: false,
            minimum_context_tokens: None,
            max_attempts: None,
            requested_model: None,
            allow_lower_tier: false,
            prefer_distinct_entry: false,
            verification: Vec::new(),
            child_policy: None,
            grants: Vec::new(),
            context_artifact_ids: Vec::new(),
            parent_summary: None,
            allow_recursive_brief: false,
            spawn_approved: false,
            workspace_approved: false,
            priority: None,
        }
    }
}

impl SpawnChildRequest {
    pub fn new(brief: impl Into<String>) -> Self {
        Self {
            brief: brief.into(),
            ..Self::default()
        }
    }

    /// Same typed-over-free-form routing merge as
    /// `CreateTaskRequest::merged_routing`.
    pub fn merged_routing(&self) -> Value {
        let probe = CreateTaskRequest {
            routing: self.routing.clone(),
            minimum_tier: self.minimum_tier.clone(),
            allowed_entries: self.allowed_entries.clone(),
            denied_entries: self.denied_entries.clone(),
            requires_vision: self.requires_vision,
            minimum_context_tokens: self.minimum_context_tokens,
            max_attempts: self.max_attempts,
            requested_model: self.requested_model.clone(),
            ..CreateTaskRequest::default()
        };
        let mut routing = probe.merged_routing();
        if self.prefer_distinct_entry {
            if let Some(obj) = routing.as_object_mut() {
                obj.insert("prefer_distinct_entry".into(), Value::Bool(true));
            }
        }
        routing
    }
}

/// Result of a spawn (or its idempotent replay).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpawnedChild {
    pub task: TaskRow,
    pub run: RunRow,
    pub brief_artifact_id: String,
    pub allocated_budget: Budget,
    pub depth: i64,
    pub spawn_seq: i64,
    pub inherited_grant_ids: Vec<String>,
    /// Seq of the `child.spawned` event.
    pub event_seq: i64,
    pub replayed: bool,
}

/// One `budget_reservations` row (§8.2). Every task has one:
/// roots reserve their whole task budget (`parent_task_id`
/// null), children reserve their allocation against the
/// parent. `status` is `active` or `released`; released rows
/// keep their consumed amount charged to the parent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetReservationRow {
    pub id: String,
    pub root_task_id: String,
    pub task_id: String,
    pub parent_task_id: Option<String>,
    pub allocated: Budget,
    pub consumed: BudgetConsumption,
    pub status: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Budget state for one task after a consumption/release/topup.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetStatus {
    pub task_id: String,
    pub allocated: Budget,
    pub consumed: BudgetConsumption,
    pub remaining: Budget,
    pub exhausted: bool,
    pub reservation_status: String,
}

/// Outcome of `release_budget`; `replayed` when the
/// reservation was already released (no second event).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetRelease {
    pub task_id: String,
    pub released: BudgetConsumption,
    pub consumed: BudgetConsumption,
    pub event_seq: Option<i64>,
    pub replayed: bool,
}

/// One node of the tree query (§12.3/§12.4): the task row,
/// its latest run, budget reservation, pending-approval
/// count, handoff artifact (when lane B has written one),
/// and children in spawn order.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskTreeNode {
    pub task: TaskRow,
    pub latest_run: Option<RunRow>,
    pub budget: Option<BudgetReservationRow>,
    pub pending_approvals: i64,
    pub handoff_artifact_id: Option<String>,
    pub children: Vec<TaskTreeNode>,
}

/// Root list entry with tree aggregates (§12.3 `GET /api/roots`
/// substrate).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootSummary {
    pub root: TaskRow,
    pub task_count: i64,
    pub counts_by_status: std::collections::BTreeMap<String, i64>,
    pub pending_approvals: i64,
    /// Sum of every reservation's consumed amount in the tree.
    pub consumed: BudgetConsumption,
}

/// Outcome of a cancel cascade (§9.4), deepest tasks first.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CancelCascadeResult {
    pub root_task_id: String,
    pub target_task_id: String,
    /// Tasks whose live run was cancel-requested by this call.
    pub cancelled_task_ids: Vec<String>,
    pub cancelled_run_ids: Vec<String>,
    /// Tasks already terminal / without a live run, untouched.
    pub skipped_task_ids: Vec<String>,
    pub event_seq: Option<i64>,
    pub replayed: bool,
}

/// Outcome of an integration marking (§11.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegrationMark {
    pub child_task_id: String,
    pub previous_status: String,
    pub status: String,
    pub event_seq: Option<i64>,
    pub replayed: bool,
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
        // Slice 2 child-cap defaults (§5.2/§9.3).
        let cfg = KernelConfig::default();
        assert_eq!(cfg.max_child_depth, 3);
        assert_eq!(cfg.max_fanout_per_run, 8);
        assert_eq!(cfg.max_children_per_task, 32);
        assert_eq!(cfg.max_tree_tasks, 64);
        assert_eq!(cfg.max_concurrent_runs_per_tree, None);
        let cfg = KernelConfig::from_toml_str(
            "[kernel]\nmax_child_depth = 0\nmax_fanout_per_run = 2\nmax_children_per_task = 5\nmax_tree_tasks = 9\nmax_concurrent_runs_per_tree = 3\n",
        )
        .unwrap();
        assert_eq!(cfg.max_child_depth, 0);
        assert_eq!(cfg.max_fanout_per_run, 2);
        assert_eq!(cfg.max_children_per_task, 5);
        assert_eq!(cfg.max_tree_tasks, 9);
        assert_eq!(cfg.max_concurrent_runs_per_tree, Some(3));
        for (text, key) in [
            ("[kernel]\nmax_child_depth = -1\n", "max_child_depth"),
            ("[kernel]\nmax_fanout_per_run = 0\n", "max_fanout_per_run"),
            (
                "[kernel]\nmax_children_per_task = 0\n",
                "max_children_per_task",
            ),
            ("[kernel]\nmax_tree_tasks = 0\n", "max_tree_tasks"),
            (
                "[kernel]\nmax_concurrent_runs_per_tree = 0\n",
                "max_concurrent_runs_per_tree",
            ),
            ("[kernel]\nmax_child_depth = \"deep\"\n", "max_child_depth"),
        ] {
            let err = KernelConfig::from_toml_str(text).err().unwrap();
            assert!(err.contains(key), "{text} -> {err}");
        }
        // Programmatic validation names the same caps.
        let cfg = KernelConfig {
            max_tree_tasks: 0,
            ..KernelConfig::default()
        };
        assert!(cfg.validate().err().unwrap().contains("max_tree_tasks"));
        let cfg = KernelConfig {
            max_concurrent_runs_per_tree: Some(0),
            ..KernelConfig::default()
        };
        assert!(cfg
            .validate()
            .err()
            .unwrap()
            .contains("max_concurrent_runs_per_tree"));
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

    #[test]
    fn accretion_relative_protected_roots_reject_and_seeding_fills_live_paths() {
        // Review B3: relative roots silently never matched.
        for text in [
            "[accretion]\nprotected_paths = [\"relative/live\"]\n",
            "[accretion]\nlive_home_path = \"relative/home\"\n",
            "[accretion]\npreview_home = \"relative/preview\"\n",
        ] {
            let err = KernelConfig::from_toml_str(text).err().unwrap();
            assert!(err.contains("absolute"), "{text} -> {err}");
        }
        // Seeding fills only unset live_* fields from resolved
        // runtime paths; explicit config wins.
        let mut cfg = AccretionConfig::default();
        cfg.live_binary_path = Some("/opt/live/harness".into());
        let home = std::path::PathBuf::from("/srv/harness-home");
        cfg.seed_defaults(
            Some(&home),
            Some(std::path::Path::new("/srv/harness/providers.toml")),
            Some(std::path::Path::new("/usr/local/bin/harness")),
            Some(std::path::Path::new("/srv/harness/ledger.sqlite3")),
        );
        assert_eq!(cfg.live_home_path.as_deref(), Some("/srv/harness-home"));
        assert_eq!(
            cfg.live_kernel_db_path.as_deref(),
            Some("/srv/harness-home/kernel.sqlite3")
        );
        assert_eq!(
            cfg.live_providers_path.as_deref(),
            Some("/srv/harness/providers.toml")
        );
        assert_eq!(cfg.live_binary_path.as_deref(), Some("/opt/live/harness"));
        assert_eq!(
            cfg.live_ledger_path.as_deref(),
            Some("/srv/harness/ledger.sqlite3")
        );
        let protected = cfg.protected_path_list();
        assert!(protected.contains(&std::path::PathBuf::from("/srv/harness-home")));
        assert!(protected.contains(&std::path::PathBuf::from(
            "/srv/harness-home/kernel.sqlite3"
        )));
    }

    #[test]
    fn promotion_surfaces_require_token_not_loopback() {
        // Review B1: loopback alone must never authorize these.
        for (method, path) in [
            ("POST", "/api/registry"),
            ("POST", "/api/registry/reg_1/promote"),
            ("POST", "/api/registry/reg_1/revoke"),
            ("POST", "/api/registry/reg_1/rollback"),
            ("POST", "/api/promotions"),
            ("POST", "/api/promotions/promreq_1/decide"),
            ("POST", "/api/deploy/rollback"),
            ("POST", "/api/providers/candidates/x/probe"),
        ] {
            assert!(
                promotion_surface_requires_token(method, path),
                "{method} {path}"
            );
        }
        for (method, path) in [
            ("GET", "/api/registry"),
            ("GET", "/api/promotions"),
            ("POST", "/api/tasks"),
            ("POST", "/api/agent/turn"),
        ] {
            assert!(
                !promotion_surface_requires_token(method, path),
                "{method} {path}"
            );
        }
    }
}
