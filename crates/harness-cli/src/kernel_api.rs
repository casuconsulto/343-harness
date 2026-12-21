//! Kernel http api (spec §8.1) and web-ui compatibility adapters
//! (§8.3). Agent turns create kernel tasks/runs; turn_id is the
//! run_id. No second in-memory turn state: events, approvals, and
//! cancellation all read/write kernel state.
//!
//! Trust boundary (slice-1 review H1/H2): the http surface never
//! accepts client-supplied grants, seed sessions, session binding,
//! or provenance. `source_kind` is derived from the surface that
//! authenticated the request ("http" here, "web" for the compat
//! turn), never from the request body. Web turns create an
//! existing-checkout task with NO silent grants: the first
//! benign write/shell in the real checkout parks on one
//! checkout approval card; "once" covers benign calls for
//! that run, "always for this checkout (24h)" mints a
//! task/run-NULL checkout grant covering benign calls in
//! that checkout across turns. Destructive/outside/secret
//! calls always prompt per action; protected-path writes are
//! denied outright. The only
//! grant-at-create path is the explicit
//! `grant_existing_checkout_write: true` flag (cli flag),
//! which mints/reuses that same expiring checkout grant and
//! records it; `harness ui --yes` is the same explicit mode
//! for web turns.

use crate::server::{check_auth, check_auth_with_query, AppState};
use agy_session::storage::save_session_redacted;
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{
        sse::{Event as SseEvent, KeepAlive, Sse},
        IntoResponse, Response,
    },
    Json,
};
use kernel::model::*;
use kernel::store::StoreError;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::VecDeque;
use std::convert::Infallible;
use std::path::Path as FsPath;
use std::time::Duration;

/// Default lifetime for grants minted by an "always" approval
/// decision when the caller does not name an expiry (compat path).
/// The strict decision endpoint requires an explicit expiry.
pub(crate) const DEFAULT_GRANT_TTL_MS: i64 = 24 * 60 * 60 * 1000;
const MAX_GRANT_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;
const MAX_ERROR_CHARS: usize = 500;

// ---- error shape -------------------------------------------------
// Every kernel-api error is {"error": {"code", "message", ...}} with
// the message redacted (known secrets + patterns) and capped. Raw
// store/sqlite detail never reaches the wire.

pub(crate) fn cap_text(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max_chars).collect();
        out.push_str("…[truncated]");
        out
    }
}

fn redact(state: &AppState, text: &str) -> String {
    cap_text(
        &state.kernel.owner_store().redactor().redact(text),
        MAX_ERROR_CHARS,
    )
}

pub(crate) fn api_error(
    state: &AppState,
    status: StatusCode,
    code: &str,
    message: impl Into<String>,
    extra: Value,
) -> Response {
    let mut error = Map::new();
    error.insert("code".to_string(), json!(code));
    error.insert("type".to_string(), json!(code));
    error.insert("message".to_string(), json!(redact(state, &message.into())));
    if let Value::Object(extra) = extra {
        for (k, v) in extra {
            error.insert(k, v);
        }
    }
    (status, Json(json!({ "error": Value::Object(error) }))).into_response()
}

fn bad_request(state: &AppState, code: &str, message: impl Into<String>) -> Response {
    api_error(state, StatusCode::BAD_REQUEST, code, message, json!({}))
}

/// Transitions a human may request from a run in `status`, for 409
/// bodies. Store enforcement is authoritative; this is the api's
/// honest mirror of the resume/message/cancel rules.
pub(crate) fn allowed_transitions(status: &str) -> Vec<&'static str> {
    match status {
        "queued" | "preparing" | "running" | "verifying" => vec!["cancel", "message"],
        "waiting_approval" => vec!["cancel", "message", "decide_approval"],
        "needs_attention" | "interrupted" => vec!["resume", "cancel"],
        "failed" | "cancelled" | "succeeded_unverified" => vec!["resume"],
        "succeeded_verified" | "failed_verification" => vec!["resume_with_force"],
        _ => vec![],
    }
}

const RESUME_BLOCKED: &[&str] = &[
    "queued",
    "preparing",
    "running",
    "waiting_approval",
    "verifying",
];
const RESUME_FORCE_ONLY: &[&str] = &["succeeded_verified", "failed_verification"];

fn store_error_response(state: &AppState, e: StoreError) -> Response {
    store_error_response_for_run(state, e, None)
}

fn store_error_response_for_run(state: &AppState, e: StoreError, run_id: Option<&str>) -> Response {
    match &e {
        StoreError::InvalidTransition(msg) => {
            let mut extra = json!({});
            if let Some(run_id) = run_id {
                if let Ok(Some(run)) = state.kernel.owner_store().get_run(run_id) {
                    extra = json!({
                        "run_id": run.id,
                        "current_status": run.status,
                        "allowed_transitions": allowed_transitions(&run.status),
                    });
                }
            }
            api_error(
                state,
                StatusCode::CONFLICT,
                "invalid_transition",
                msg.clone(),
                extra,
            )
        }
        StoreError::Conflict(msg) => api_error(
            state,
            StatusCode::CONFLICT,
            "conflict",
            msg.clone(),
            json!({}),
        ),
        StoreError::Validation(msg) => api_error(
            state,
            StatusCode::BAD_REQUEST,
            "validation",
            msg.clone(),
            json!({}),
        ),
        StoreError::SessionConflict {
            active_run_id,
            active_status,
            ..
        } => api_error(
            state,
            StatusCode::CONFLICT,
            "session_turn_active",
            "a turn is already active for this session",
            json!({
                "active_run_id": active_run_id,
                "current_status": active_status,
                "allowed_transitions": allowed_transitions(active_status),
            }),
        ),
        StoreError::CheckpointCorrupt { run_id, .. } => api_error(
            state,
            StatusCode::CONFLICT,
            "checkpoint_corrupt",
            format!("run {run_id} checkpoint failed integrity verification"),
            json!({ "run_id": run_id }),
        ),
        StoreError::NotFound(msg) => api_error(
            state,
            StatusCode::NOT_FOUND,
            "not_found",
            msg.clone(),
            json!({}),
        ),
        StoreError::Other(_) => api_error(
            state,
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "internal kernel error",
            json!({}),
        ),
    }
}

fn with_timestamps(mut value: Value) -> Value {
    if let Some(obj) = value.as_object_mut() {
        for (ms_key, at_key) in [
            ("created_at_ms", "created_at"),
            ("updated_at_ms", "updated_at"),
            ("started_at_ms", "started_at"),
            ("finished_at_ms", "finished_at"),
            ("decided_at_ms", "decided_at"),
            ("expires_at_ms", "expires_at"),
        ] {
            if let Some(ms) = obj.get(ms_key).and_then(|v| v.as_i64()) {
                obj.insert(at_key.to_string(), json!(kernel::model::rfc3339(ms)));
            }
        }
    }
    value
}

/// Serialize a row, add rfc3339 timestamps, and run the whole value
/// through the redactor so title/source_ref/verification/detail
/// fields cannot replay a secret that reached storage (lows).
fn row_json(state: &AppState, value: Value) -> Value {
    state
        .kernel
        .owner_store()
        .redactor()
        .redact_value(&with_timestamps(value))
}

fn task_json(state: &AppState, task: &TaskRow) -> Value {
    row_json(state, serde_json::to_value(task).unwrap_or(json!({})))
}
fn run_json(state: &AppState, run: &RunRow) -> Value {
    row_json(state, serde_json::to_value(run).unwrap_or(json!({})))
}
fn event_json(state: &AppState, event: &EventRow) -> Value {
    row_json(state, serde_json::to_value(event).unwrap_or(json!({})))
}

/// One normalization for every idempotency key source (header
/// or body): trimmed, capped at 200 chars, empty-after-trim is
/// no key at all. An empty body key used to bypass the
/// web-turn active guard while recording nothing replayable
/// (B4 residual); now empty means unkeyed everywhere.
pub(crate) fn normalize_idempotency_key(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(200).collect())
}

fn idempotency_key(headers: &HeaderMap) -> Option<String> {
    normalize_idempotency_key(
        headers
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string()),
    )
}

/// Closed field set for a decided `grant_scope` (M9 residual):
/// a typo'd key must be a named 400, never a silently narrower
/// grant. Mirrors `GrantScope`'s fields; enforced here at the
/// http boundary so it holds regardless of serde attributes
/// on the kernel/tools type.
pub(crate) const GRANT_SCOPE_FIELDS: &[&str] = &[
    "tool_name",
    "risk_class",
    "path",
    "network_destination",
    "max_estimated_cost_usd",
    "capability",
    "command_hash",
];

fn reject_unknown_grant_scope_keys(state: &AppState, body: &Value) -> Option<Response> {
    let scope = body.get("grant_scope")?;
    if scope.is_null() {
        return None;
    }
    let Some(obj) = scope.as_object() else {
        return Some(bad_request(
            state,
            "invalid_grant_scope",
            "grant_scope must be an object",
        ));
    };
    let unknown = unknown_keys(obj, GRANT_SCOPE_FIELDS);
    if unknown.is_empty() {
        None
    } else {
        Some(api_error(
            state,
            StatusCode::BAD_REQUEST,
            "unknown_field",
            format!(
                "unknown grant_scope field(s): {} (allowed: {})",
                unknown.join(", "),
                GRANT_SCOPE_FIELDS.join(", ")
            ),
            json!({ "fields": unknown }),
        ))
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct ListQuery {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub after_seq: Option<i64>,
    /// Events only: inclusive upper seq bound (replay range
    /// `after_seq < seq <= until_seq`). On `/api/events` the
    /// whole range is returned, batching past the page limit.
    #[serde(default)]
    pub until_seq: Option<i64>,
    /// Accepted in the shape only so it can be rejected explicitly
    /// where unsupported instead of silently ignored (lows).
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    /// Tree query shape (slice 2 §12.3): `flat=true` returns
    /// preorder nodes paginated by `after_seq` (node seq),
    /// instead of the nested tree. Parsed by hand so a bad
    /// value is a named 400, not an axum rejection shape.
    #[serde(default)]
    pub flat: Option<String>,
    /// Sse/events tree filter (slice 2 §12.3): only events
    /// whose task belongs to this tree. Any node id resolves
    /// to its root; an unknown id is a named 404 before the
    /// stream opens, never a silently empty stream.
    #[serde(default)]
    pub root_task_id: Option<String>,
}

fn limit(q: &ListQuery) -> i64 {
    q.limit.unwrap_or(100).clamp(1, 1000)
}

fn reject_cursor(state: &AppState, q: &ListQuery) -> Option<Response> {
    q.cursor.as_ref().map(|_| {
        bad_request(
            state,
            "unsupported_cursor",
            "cursor pagination is not supported on this list; use limit/status filters (events use after_seq)",
        )
    })
}

// ---- strict http create shape (H2, M9, B5) -----------------------

const PRIVILEGED_CREATE_FIELDS: &[&str] = &[
    "grants",
    "grant_expires_at_ms",
    "seed_session_json",
    "source_kind",
    "session_id",
];
const CREATE_FIELDS: &[&str] = &[
    "title",
    "prompt",
    "source_ref",
    "repo_path",
    "workspace_mode",
    "base_ref",
    "routing",
    "budget",
    "verification",
    "priority",
    // Typed routing constraints (M9 plumbing).
    "minimum_tier",
    "allowed_entries",
    "denied_entries",
    "requires_vision",
    "minimum_context_tokens",
    "max_attempts",
    "requested_model",
    // Explicit recorded checkout-grant-at-create flag (cli
    // --grant-existing-checkout-write): mints/reuses the
    // expiring checkout grant, never a silent grant.
    "grant_existing_checkout_write",
    // Slice 2 spawn policy for the root's subtree (§6.4).
    "child_policy",
];
const VERIFICATION_FIELDS: &[&str] = &["name", "argv", "shell", "cwd", "timeout_secs", "required"];
const BUDGET_FIELDS: &[&str] = &[
    "max_model_steps",
    "max_tool_calls",
    "max_wall_secs",
    "max_estimated_cost_usd",
    "max_input_tokens",
    "max_output_tokens",
];
pub(crate) const VALID_TIERS: &[&str] = &["weak", "standard", "strong"];

fn unknown_keys(obj: &Map<String, Value>, allowed: &[&str]) -> Vec<String> {
    obj.keys()
        .filter(|k| !allowed.contains(&k.as_str()))
        .cloned()
        .collect()
}

/// Parse and validate the http create-task body. Returns the kernel
/// request with honest provenance and redacted free-text fields, or
/// an error response. Unknown and privileged fields are rejected,
/// never silently dropped (B5/H2/M9).
fn parse_http_create_task(state: &AppState, body: &Value) -> Result<CreateTaskRequest, Response> {
    let Some(obj) = body.as_object() else {
        return Err(bad_request(
            state,
            "invalid_request",
            "request body must be a JSON object",
        ));
    };
    let privileged: Vec<&str> = PRIVILEGED_CREATE_FIELDS
        .iter()
        .filter(|f| obj.contains_key(**f))
        .copied()
        .collect();
    if !privileged.is_empty() {
        return Err(api_error(
            state,
            StatusCode::BAD_REQUEST,
            "privileged_field_rejected",
            format!(
                "field(s) {} are not accepted over http; grants come from approval decisions, session seeding is cli-only, provenance is derived from the authenticated surface",
                privileged.join(", ")
            ),
            json!({ "fields": privileged }),
        ));
    }
    let unknown = unknown_keys(obj, CREATE_FIELDS);
    if !unknown.is_empty() {
        return Err(api_error(
            state,
            StatusCode::BAD_REQUEST,
            "unknown_field",
            format!("unknown field(s): {}", unknown.join(", ")),
            json!({ "fields": unknown }),
        ));
    }

    // Routing: object, minimum_tier validated (M9 — no silent None).
    let routing = obj.get("routing").cloned().unwrap_or(json!({}));
    if !routing.is_object() && !routing.is_null() {
        return Err(bad_request(
            state,
            "invalid_routing",
            "routing must be an object",
        ));
    }
    let routing = if routing.is_null() {
        json!({})
    } else {
        routing
    };
    // Nested routing keys allowlisted + typed (M9): unknown
    // nested field / wrong-typed value is a named 400.
    if let Err(message) = validate_routing_value(&routing) {
        let code = if message.starts_with("unknown routing field") {
            "unknown_field"
        } else if message.contains("minimum_tier") {
            "invalid_minimum_tier"
        } else {
            "invalid_routing"
        };
        return Err(bad_request(state, code, message));
    }

    // Budget: unknown keys rejected; an omitted cost cap defaults
    // (explicit null is the only way to ask for no cap).
    let mut budget_value = obj.get("budget").cloned().unwrap_or(json!({}));
    if budget_value.is_null() {
        budget_value = json!({});
    }
    let Some(budget_obj) = budget_value.as_object_mut() else {
        return Err(bad_request(
            state,
            "invalid_budget",
            "budget must be an object",
        ));
    };
    let unknown = unknown_keys(budget_obj, BUDGET_FIELDS);
    if !unknown.is_empty() {
        return Err(api_error(
            state,
            StatusCode::BAD_REQUEST,
            "unknown_field",
            format!("unknown budget field(s): {}", unknown.join(", ")),
            json!({ "fields": unknown }),
        ));
    }
    if !budget_obj.contains_key("max_estimated_cost_usd") {
        budget_obj.insert(
            "max_estimated_cost_usd".to_string(),
            json!(Budget::default().max_estimated_cost_usd),
        );
    }
    if let Some(cost) = budget_obj.get("max_estimated_cost_usd") {
        if !cost.is_null() {
            match cost.as_f64() {
                Some(c) if c.is_finite() && c >= 0.0 => {}
                _ => {
                    return Err(bad_request(
                        state,
                        "invalid_budget",
                        "max_estimated_cost_usd must be a finite number >= 0, or null for no cap",
                    ))
                }
            }
        }
    }
    let budget: Budget = serde_json::from_value(budget_value).map_err(|e| {
        bad_request(
            state,
            "invalid_budget",
            format!("invalid budget: {}", cap_text(&e.to_string(), 200)),
        )
    })?;

    // Verification: unknown keys rejected (the B5 `command` shape
    // fails loudly here), exactly one of argv/shell, redacted.
    let redactor = state.kernel.owner_store().redactor().clone();
    let mut verification = Vec::new();
    if let Some(items) = obj.get("verification") {
        let Some(items) = items.as_array() else {
            return Err(bad_request(
                state,
                "invalid_verification",
                "verification must be an array",
            ));
        };
        for item in items {
            let Some(vobj) = item.as_object() else {
                return Err(bad_request(
                    state,
                    "invalid_verification",
                    "verification entries must be objects",
                ));
            };
            let unknown = unknown_keys(vobj, VERIFICATION_FIELDS);
            if !unknown.is_empty() {
                return Err(api_error(
                    state,
                    StatusCode::BAD_REQUEST,
                    "unknown_field",
                    format!(
                        "unknown verification field(s): {} (use shell or argv)",
                        unknown.join(", ")
                    ),
                    json!({ "fields": unknown }),
                ));
            }
            let spec: VerificationSpec = serde_json::from_value(item.clone()).map_err(|e| {
                bad_request(
                    state,
                    "invalid_verification",
                    format!(
                        "invalid verification entry: {}",
                        cap_text(&e.to_string(), 200)
                    ),
                )
            })?;
            let has_argv = !spec.argv.is_empty();
            let has_shell = spec
                .shell
                .as_deref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if has_argv == has_shell {
                return Err(bad_request(
                    state,
                    "invalid_verification",
                    "each verification entry needs exactly one of argv (non-empty) or shell",
                ));
            }
            if spec.name.trim().is_empty() {
                return Err(bad_request(
                    state,
                    "invalid_verification",
                    "verification name must be non-empty",
                ));
            }
            verification.push(VerificationSpec {
                name: redactor.redact(&spec.name),
                argv: spec.argv.iter().map(|a| redactor.redact(a)).collect(),
                shell: spec.shell.as_deref().map(|s| redactor.redact(s)),
                cwd: redactor.redact(&spec.cwd),
                timeout_secs: spec.timeout_secs,
                required: spec.required,
            });
        }
    }

    let prompt = obj
        .get("prompt")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            bad_request(
                state,
                "invalid_request",
                "prompt is required and must be non-empty",
            )
        })?
        .to_string();
    let workspace_mode = match obj.get("workspace_mode") {
        None | Some(Value::Null) => WorkspaceMode::default(),
        Some(Value::String(s)) => WorkspaceMode::parse(s).ok_or_else(|| {
            bad_request(
                state,
                "invalid_workspace_mode",
                "workspace_mode must be worktree|read_only_shared|existing_checkout",
            )
        })?,
        Some(_) => {
            return Err(bad_request(
                state,
                "invalid_workspace_mode",
                "workspace_mode must be a string",
            ));
        }
    };
    let opt_string = |key: &str| -> Result<Option<String>, Response> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(bad_request(
                state,
                "invalid_request",
                format!("{key} must be a string"),
            )),
        }
    };

    // Typed routing constraints: validated, never silently dropped.
    let minimum_tier = match opt_string("minimum_tier")? {
        Some(tier) if VALID_TIERS.contains(&tier.as_str()) => Some(tier),
        Some(other) => {
            return Err(bad_request(
                state,
                "invalid_minimum_tier",
                format!(
                    "minimum_tier must be one of {}; got {}",
                    VALID_TIERS.join("|"),
                    cap_text(&other, 80)
                ),
            ));
        }
        None => None,
    };
    let string_list = |key: &str| -> Result<Vec<String>, Response> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(items)) => {
                let mut out = Vec::new();
                for item in items {
                    match item.as_str() {
                        Some(v) if !v.trim().is_empty() => out.push(v.to_string()),
                        _ => {
                            return Err(bad_request(
                                state,
                                "invalid_routing",
                                format!("{key} must be an array of non-empty strings"),
                            ));
                        }
                    }
                }
                Ok(out)
            }
            Some(_) => Err(bad_request(
                state,
                "invalid_routing",
                format!("{key} must be an array of strings"),
            )),
        }
    };
    let opt_u64 = |key: &str| -> Result<Option<u64>, Response> {
        match obj.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(v) => v.as_u64().map(Some).ok_or_else(|| {
                bad_request(
                    state,
                    "invalid_routing",
                    format!("{key} must be a non-negative integer"),
                )
            }),
        }
    };

    // Wrong-typed priority/requires_vision are named 400s,
    // never silent defaults (M9).
    let priority = match obj.get("priority") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| bad_request(state, "invalid_request", "priority must be an integer"))?,
    };
    let requires_vision = match obj.get("requires_vision") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(bad_request(
                state,
                "invalid_routing",
                "requires_vision must be a boolean",
            ))
        }
    };
    let grant_checkout = match obj.get("grant_existing_checkout_write") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(bad_request(
                state,
                "invalid_request",
                "grant_existing_checkout_write must be a boolean",
            ))
        }
    };
    let repo_path = opt_string("repo_path")?;
    let (grants, grant_expires_at_ms) = if grant_checkout {
        if workspace_mode != WorkspaceMode::ExistingCheckout {
            return Err(bad_request(
                state,
                "invalid_grant",
                "grant_existing_checkout_write requires workspace_mode existing_checkout",
            ));
        }
        let repo = repo_path.as_deref().ok_or_else(|| {
            bad_request(
                state,
                "invalid_grant",
                "grant_existing_checkout_write requires repo_path",
            )
        })?;
        let canonical = FsPath::new(repo).canonicalize().map_err(|_| {
            bad_request(
                state,
                "invalid_grant",
                format!("repo_path {repo} is not an existing directory"),
            )
        })?;
        (
            vec![GrantScope {
                capability: Some("existing_checkout_write".to_string()),
                path: Some(canonical.display().to_string()),
                ..Default::default()
            }],
            Some(now_ms() + DEFAULT_GRANT_TTL_MS),
        )
    } else {
        (Vec::new(), None)
    };
    Ok(CreateTaskRequest {
        title: opt_string("title")?.map(|t| redactor.redact(&t)),
        prompt,
        // Honest provenance: this surface is http, whatever the
        // client claims to be (H2).
        source_kind: "http".to_string(),
        source_ref: opt_string("source_ref")?.map(|t| redactor.redact(&t)),
        repo_path,
        workspace_mode,
        base_ref: opt_string("base_ref")?,
        routing,
        budget,
        verification,
        priority,
        grants,
        grant_expires_at_ms,
        seed_session_json: None,
        session_id: None,
        minimum_tier,
        allowed_entries: string_list("allowed_entries")?,
        denied_entries: string_list("denied_entries")?,
        requires_vision,
        minimum_context_tokens: opt_u64("minimum_context_tokens")?,
        max_attempts: opt_u64("max_attempts")?,
        requested_model: opt_string("requested_model")?,
        child_policy: match opt_string("child_policy")? {
            None => kernel::ChildPolicy::Allow,
            Some(s) => kernel::ChildPolicy::parse(&s).ok_or_else(|| {
                bad_request(
                    state,
                    "invalid_child_policy",
                    "child_policy must be allow|approve_each|deny",
                )
            })?,
        },
    })
}

pub async fn handle_create_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let mut req = match parse_http_create_task(&state, &body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    // Slice 3: a command-capable view session creating a task
    // records view provenance; operator http is unchanged. The
    // principal header is middleware-stamped (client copies are
    // stripped), never client-asserted.
    req.source_kind = crate::views_api::provenance_or(&headers, "http");
    let key = idempotency_key(&headers);
    match state.kernel.create_task(&req, key.as_deref()) {
        Ok(created) => (
            if created.replayed {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            },
            Json(json!({
                "task": task_json(&state, &created.task),
                "run": run_json(&state, &created.run),
                "event_seq": created.event_seq,
                "replayed": created.replayed,
                "idempotency_key": key,
            })),
        )
            .into_response(),
        Err(e) => store_error_response(&state, e),
    }
}

pub async fn handle_list_tasks(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    if let Some(resp) = reject_cursor(&state, &q) {
        return resp;
    }
    match state
        .kernel
        .owner_store()
        .list_tasks(q.status.as_deref(), limit(&q))
    {
        Ok(tasks) => Json(json!({
            "tasks": tasks.iter().map(|t| task_json(&state, t)).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(e) => store_error_response(&state, e),
    }
}

pub async fn handle_get_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(task_id): Path<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    match state.kernel.owner_store().get_task(&task_id) {
        Ok(Some(task)) => {
            let runs = state
                .kernel
                .owner_store()
                .runs_for_task(&task_id)
                .unwrap_or_default();
            Json(json!({
                "task": task_json(&state, &task),
                "runs": runs.iter().map(|r| run_json(&state, r)).collect::<Vec<_>>(),
            }))
            .into_response()
        }
        Ok(None) => store_error_response(&state, StoreError::NotFound(format!("task {task_id}"))),
        Err(e) => store_error_response(&state, e),
    }
}

// ---- slice 2 tree queries + integration (§12.3) ------------------
//
// Auth shapes are the existing ones: bearer token on every
// handler here; the query token stays sse-only. There is no
// http shape that creates a child — children exist only via
// the agent's spawn_child tool — and no agent-surface decide
// path for descendant approvals.

/// One tree node as the api presents it: task + latest run
/// (both timestamped/redacted like every row), budget
/// reservation, pending-approval count, handoff artifact id,
/// and children in spawn order. Integration status rides on
/// the task row.
fn tree_node_json(state: &AppState, node: &TaskTreeNode) -> Value {
    json!({
        "task": task_json(state, &node.task),
        "latest_run": node.latest_run.as_ref().map(|run| run_json(state, run)),
        "budget": node.budget.as_ref().map(|budget| {
            row_json(state, serde_json::to_value(budget).unwrap_or(json!({})))
        }),
        "pending_approvals": node.pending_approvals,
        "handoff_artifact_id": node.handoff_artifact_id,
        "children": node
            .children
            .iter()
            .map(|child| tree_node_json(state, child))
            .collect::<Vec<_>>(),
    })
}

/// Preorder flattening for `?flat=true`: parent before
/// children, siblings in spawn order. Each node carries a
/// 1-based `seq` (its preorder index) so `after_seq`
/// paginates stably within one snapshot shape; children are
/// named by id instead of nested.
fn flatten_tree(state: &AppState, node: &TaskTreeNode, out: &mut Vec<Value>) {
    let mut value = tree_node_json(state, node);
    if let Some(obj) = value.as_object_mut() {
        obj.insert("seq".to_string(), json!(out.len() + 1));
        obj.insert(
            "child_task_ids".to_string(),
            json!(node
                .children
                .iter()
                .map(|child| child.task.id.clone())
                .collect::<Vec<_>>()),
        );
        obj.remove("children");
    }
    out.push(value);
    for child in &node.children {
        flatten_tree(state, child, out);
    }
}

fn parse_flat(state: &AppState, q: &ListQuery) -> Result<bool, Response> {
    match q.flat.as_deref() {
        None | Some("false") | Some("0") => Ok(false),
        Some("true") | Some("1") => Ok(true),
        Some(other) => Err(bad_request(
            state,
            "invalid_flat",
            format!("flat must be true|false (got '{other}')"),
        )),
    }
}

/// Resolve a tree query target: the task must exist (named
/// 404, never an empty tree for a typo'd id) and any node
/// resolves to its whole tree.
fn resolve_tree(state: &AppState, task_id: &str) -> Result<(TaskRow, TaskTreeNode), Response> {
    let store = state.kernel.owner_store();
    let task = match store.get_task(task_id) {
        Ok(Some(task)) => task,
        Ok(None) => {
            return Err(store_error_response(
                state,
                StoreError::NotFound(format!("task {task_id}")),
            ));
        }
        Err(e) => return Err(store_error_response(state, e)),
    };
    match store.tree(task_id) {
        Ok(Some(tree)) => Ok((task, tree)),
        Ok(None) => Err(store_error_response(
            state,
            StoreError::NotFound(format!("task {task_id}")),
        )),
        Err(e) => Err(store_error_response(state, e)),
    }
}

/// GET /api/tasks/{id}/tree — nested tree snapshot, or
/// `?flat=true&after_seq=&limit=` preorder pages. The
/// snapshot names the event seq it is consistent with
/// (§12.4): every event at or below `snapshot_seq` is
/// reflected or superseded by the rows returned, and a view
/// can resume the sse stream from there.
pub async fn handle_get_task_tree(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(task_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    if let Some(resp) = reject_cursor(&state, &q) {
        return resp;
    }
    let flat = match parse_flat(&state, &q) {
        Ok(flat) => flat,
        Err(resp) => return resp,
    };
    let (task, tree) = match resolve_tree(&state, &task_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    let snapshot_seq = state.kernel.owner_store().latest_event_seq().unwrap_or(0);
    if flat {
        let mut nodes = Vec::new();
        flatten_tree(&state, &tree, &mut nodes);
        let total = nodes.len() as i64;
        let after = q.after_seq.unwrap_or(0).max(0);
        let page: Vec<Value> = nodes
            .into_iter()
            .filter(|node| node["seq"].as_i64().unwrap_or(0) > after)
            .take(limit(&q) as usize)
            .collect();
        let next_after_seq = page.last().and_then(|node| node["seq"].as_i64());
        Json(json!({
            "root_task_id": task.root_task_id,
            "task_id": task_id,
            "snapshot_seq": snapshot_seq,
            "flat": true,
            "nodes": page,
            "total": total,
            "next_after_seq": next_after_seq,
            "has_more": next_after_seq.map(|seq| seq < total).unwrap_or(false),
        }))
        .into_response()
    } else {
        Json(json!({
            "root_task_id": task.root_task_id,
            "task_id": task_id,
            "snapshot_seq": snapshot_seq,
            "flat": false,
            "tree": tree_node_json(&state, &tree),
        }))
        .into_response()
    }
}

/// GET /api/tasks/{id}/children — direct children in spawn
/// order (each a full tree node, grandchildren nested),
/// paginated by spawn_seq via `after_seq` + `limit`. Also
/// names the review queue: terminal children with an
/// unintegrated diff (§11.1).
pub async fn handle_list_task_children(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(task_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    if let Some(resp) = reject_cursor(&state, &q) {
        return resp;
    }
    let (task, tree) = match resolve_tree(&state, &task_id) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };
    // The requested node may be below the root; its direct
    // children are the node matching task_id in the tree.
    fn find<'a>(node: &'a TaskTreeNode, task_id: &str) -> Option<&'a TaskTreeNode> {
        if node.task.id == task_id {
            return Some(node);
        }
        node.children.iter().find_map(|child| find(child, task_id))
    }
    let Some(node) = find(&tree, &task_id) else {
        return store_error_response(&state, StoreError::NotFound(format!("task {task_id}")));
    };
    let after = q.after_seq.unwrap_or(0);
    let total = node.children.len() as i64;
    let page: Vec<&TaskTreeNode> = node
        .children
        .iter()
        .filter(|child| child.task.spawn_seq.unwrap_or(0) > after)
        .take(limit(&q) as usize)
        .collect();
    let next_after_seq = page.last().and_then(|child| child.task.spawn_seq);
    let review_queue = state
        .kernel
        .owner_store()
        .review_queue(&task_id)
        .unwrap_or_default()
        .iter()
        .map(|child| child.id.clone())
        .collect::<Vec<_>>();
    Json(json!({
        "root_task_id": task.root_task_id,
        "task_id": task_id,
        "children": page
            .iter()
            .map(|child| tree_node_json(&state, child))
            .collect::<Vec<_>>(),
        "total": total,
        "next_after_seq": next_after_seq,
        "has_more": next_after_seq
            .map(|seq| {
                node.children
                    .iter()
                    .any(|child| child.task.spawn_seq.unwrap_or(0) > seq)
            })
            .unwrap_or(false),
        "review_queue": review_queue,
    }))
    .into_response()
}

/// GET /api/roots — root tasks (newest first) with tree
/// aggregates: node count, counts by status, pending
/// approvals across the tree, and budget allocated (the
/// root reservation) vs consumed (summed reservations).
/// Pre-v2 tasks read as roots of one (§14 migration shape).
pub async fn handle_list_roots(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    if let Some(resp) = reject_cursor(&state, &q) {
        return resp;
    }
    let store = state.kernel.owner_store();
    match store.roots(limit(&q)) {
        Ok(roots) => Json(json!({
            "roots": roots
                .iter()
                .map(|summary| {
                    let allocated = store
                        .budget_reservation_for(&summary.root.id)
                        .ok()
                        .flatten()
                        .map(|reservation| json!(reservation.allocated))
                        .unwrap_or_else(|| {
                            json!(summary.root.effective_budget().unwrap_or_default())
                        });
                    json!({
                        "root": task_json(&state, &summary.root),
                        "task_count": summary.task_count,
                        "counts_by_status": summary.counts_by_status,
                        "pending_approvals": summary.pending_approvals,
                        "budget": {
                            "allocated": allocated,
                            "consumed": summary.consumed,
                        },
                        "consumed": summary.consumed,
                    })
                })
                .collect::<Vec<_>>()
        }))
        .into_response(),
        Err(e) => store_error_response(&state, e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrationRequest {
    /// pending | integrated | rejected | superseded
    pub status: String,
    #[serde(default)]
    pub note: Option<String>,
    /// Required (with a note) to integrate a child that did
    /// not succeed verified (§11.2); recorded on the event.
    #[serde(default)]
    pub accept_unverified: bool,
}

/// POST /api/tasks/{id}/integration — operator integration
/// marking for a child diff (§11.1). A status + event only;
/// it never moves code, merges, or commits. Actor is
/// derived from this authenticated surface ("http"), never
/// client-asserted. Re-marking the same status replays
/// (`replayed: true`, no second event).
pub async fn handle_mark_integration(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(task_id): Path<String>,
    body: Option<Json<Value>>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let req: IntegrationRequest = match body {
        Some(Json(value)) if !value.is_null() => match serde_json::from_value(value) {
            Ok(req) => req,
            Err(e) => {
                return bad_request(
                    &state,
                    "invalid_request",
                    format!("invalid body: {}", cap_text(&e.to_string(), 200)),
                );
            }
        },
        _ => {
            return bad_request(
                &state,
                "invalid_request",
                "body must name status (pending|integrated|rejected|superseded)",
            );
        }
    };
    let Some(status) = IntegrationStatus::parse(&req.status) else {
        return bad_request(
            &state,
            "invalid_integration_status",
            format!(
                "status '{}' is not pending|integrated|rejected|superseded",
                req.status
            ),
        );
    };
    let note = req
        .note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| redact(&state, s));
    match state.kernel.mark_integration(
        &task_id,
        status,
        "http",
        note.as_deref(),
        req.accept_unverified,
    ) {
        Ok(mark) => Json(json!({
            "ok": true,
            "child_task_id": mark.child_task_id,
            "previous_status": mark.previous_status,
            "status": mark.status,
            "event_seq": mark.event_seq,
            "replayed": mark.replayed,
        }))
        .into_response(),
        Err(e) => store_error_response(&state, e),
    }
}

/// Resolve an sse/events `root_task_id` filter to the tree
/// root it names. Unknown/empty is a named error before any
/// stream opens.
fn resolve_root_filter(state: &AppState, q: &ListQuery) -> Result<Option<String>, Response> {
    let Some(raw) = q.root_task_id.as_deref() else {
        return Ok(None);
    };
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(bad_request(
            state,
            "invalid_root_task_id",
            "root_task_id must be a non-empty task id",
        ));
    }
    match state.kernel.owner_store().get_task(raw) {
        Ok(Some(task)) => Ok(Some(if task.root_task_id.is_empty() {
            task.id
        } else {
            task.root_task_id
        })),
        Ok(None) => Err(store_error_response(
            state,
            StoreError::NotFound(format!("task {raw}")),
        )),
        Err(e) => Err(store_error_response(state, e)),
    }
}

// ---- resume / queue (B4) -----------------------------------------

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct QueueRunRequest {
    #[serde(default)]
    pub from_run_id: Option<String>,
    #[serde(default)]
    pub fresh_worktree: bool,
    /// Explicit opt-in to resuming a succeeded_verified /
    /// failed_verification run (parent default: terminal resume of
    /// those states is never implicit).
    #[serde(default)]
    pub force: bool,
}

fn parse_queue_body(
    state: &AppState,
    body: Option<Json<Value>>,
) -> Result<QueueRunRequest, Response> {
    match body {
        None => Ok(QueueRunRequest::default()),
        Some(Json(value)) if value.is_null() => Ok(QueueRunRequest::default()),
        Some(Json(value)) => serde_json::from_value(value).map_err(|e| {
            bad_request(
                state,
                "invalid_request",
                format!("invalid body: {}", cap_text(&e.to_string(), 200)),
            )
        }),
    }
}

/// Api-layer resume guard (B4). The store enforces the same rule
/// transactionally; this layer maps it to a 409 naming the current
/// status and allowed transitions, and enforces --force semantics
/// for verified/failed-verification terminal runs.
fn resume_guard(state: &AppState, run: &RunRow, force: bool) -> Option<Response> {
    if RESUME_BLOCKED.contains(&run.status.as_str()) {
        return Some(api_error(
            state,
            StatusCode::CONFLICT,
            "invalid_transition",
            format!(
                "run {} is {}; it already has a live executor path and cannot be resumed",
                run.id, run.status
            ),
            json!({
                "run_id": run.id,
                "current_status": run.status,
                "allowed_transitions": allowed_transitions(&run.status),
            }),
        ));
    }
    if RESUME_FORCE_ONLY.contains(&run.status.as_str()) && !force {
        return Some(api_error(
            state,
            StatusCode::CONFLICT,
            "invalid_transition",
            format!(
                "run {} is {}; resuming it requires explicit force=true",
                run.id, run.status
            ),
            json!({
                "run_id": run.id,
                "current_status": run.status,
                "allowed_transitions": allowed_transitions(&run.status),
            }),
        ));
    }
    // One live run per task: a sibling non-terminal run blocks resume.
    if let Ok(runs) = state.kernel.owner_store().runs_for_task(&run.task_id) {
        if let Some(active) = runs
            .iter()
            .find(|r| r.id != run.id && RESUME_BLOCKED.contains(&r.status.as_str()))
        {
            return Some(api_error(
                state,
                StatusCode::CONFLICT,
                "invalid_transition",
                format!(
                    "task {} already has active run {} ({})",
                    run.task_id, active.id, active.status
                ),
                json!({
                    "run_id": run.id,
                    "current_status": run.status,
                    "active_run_id": active.id,
                    "allowed_transitions": allowed_transitions(&run.status),
                }),
            ));
        }
    }
    None
}

async fn resume_run_response(
    state: &AppState,
    from_run_id: &str,
    req: &QueueRunRequest,
    key: Option<String>,
) -> Response {
    // Serialize resume/queue/turn creation in-process so the guard
    // check and the create cannot interleave here; the store guard
    // is the cross-process authority (single-instance lock + store
    // transaction, B3/B4/H11).
    let _guard = state.command_lock.lock().await;
    // Idempotent replay before guards (B4/M11): with a key,
    // go straight to the store, whose replay lookup runs
    // before its guard — a retry of a successful resume
    // replays instead of 409ing on the now-live sibling run
    // (and instead of 404ing here if the source row moved).
    // Without a key the api guard maps the refusal to a 409
    // naming status/transitions; with a key the store guard
    // still refuses non-replay resumes.
    if key.is_none() {
        let from = match state.kernel.owner_store().get_run(from_run_id) {
            Ok(Some(run)) => run,
            Ok(None) => {
                return store_error_response(
                    state,
                    StoreError::NotFound(format!("run {from_run_id}")),
                );
            }
            Err(e) => return store_error_response(state, e),
        };
        if let Some(resp) = resume_guard(state, &from, req.force) {
            return resp;
        }
    }
    match state.kernel.resume_run_with_options_seq(
        from_run_id,
        key.as_deref(),
        req.fresh_worktree,
        req.force,
    ) {
        Ok((run, replayed, seq)) => Json(json!({
            "run": run_json(state, &run),
            "replayed": replayed,
            "event_seq": seq,
            "idempotency_key": key,
        }))
        .into_response(),
        Err(e) => store_error_response_for_run(state, e, Some(from_run_id)),
    }
}

pub async fn handle_queue_task_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(task_id): Path<String>,
    body: Option<Json<Value>>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let req = match parse_queue_body(&state, body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    let key = idempotency_key(&headers);
    // B4 (verdict 5): queue routes through the store's
    // queue_run_for_task_seq, whose replay lookup runs before
    // source resolution and guards. The handler must not
    // resolve `runs.last()` itself: after a successful queue
    // the last run is the new live run, so a same-key retry
    // resolved a different source and 409'd on its own
    // success. Unkeyed from_run_id mismatch keeps its named
    // 400 here; keyed requests go straight to the store
    // (replay first, then its own mismatch validation).
    let _guard = state.command_lock.lock().await;
    if key.is_none() {
        // Unkeyed only: resolve the source for the named
        // mismatch 400 and the guard's 409 shape. The store
        // call below still receives the original request
        // (from_run_id as sent) and resolves authoritatively.
        let source = match &req.from_run_id {
            Some(id) => match state.kernel.owner_store().get_run(id) {
                Ok(Some(run)) if run.task_id == task_id => Some(run),
                Ok(Some(_)) => {
                    return api_error(
                        &state,
                        StatusCode::BAD_REQUEST,
                        "from_run_task_mismatch",
                        format!("from_run_id {id} does not belong to task {task_id}"),
                        json!({ "task_id": task_id, "from_run_id": id }),
                    );
                }
                Ok(None) => {
                    return store_error_response(&state, StoreError::NotFound(format!("run {id}")));
                }
                Err(e) => return store_error_response(&state, e),
            },
            None => match state.kernel.owner_store().runs_for_task(&task_id) {
                Ok(runs) => runs.into_iter().last(),
                Err(e) => return store_error_response(&state, e),
            },
        };
        if let Some(source) = source {
            if let Some(resp) = resume_guard(&state, &source, req.force) {
                return resp;
            }
        }
    }
    match state.kernel.queue_run_for_task_seq(
        &task_id,
        req.from_run_id.as_deref(),
        key.as_deref(),
        req.fresh_worktree,
        req.force,
    ) {
        Ok((run, replayed, seq)) => Json(json!({
            "run": run_json(&state, &run),
            "replayed": replayed,
            "event_seq": seq,
            "idempotency_key": key,
        }))
        .into_response(),
        Err(e) => store_error_response_for_run(&state, e, req.from_run_id.as_deref()),
    }
}

pub async fn handle_resume_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
    body: Option<Json<Value>>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let req = match parse_queue_body(&state, body) {
        Ok(req) => req,
        Err(resp) => return resp,
    };
    if let Some(from) = &req.from_run_id {
        if from != &run_id {
            return bad_request(
                &state,
                "from_run_task_mismatch",
                "from_run_id in body does not match the run id in the path",
            );
        }
    }
    let key = idempotency_key(&headers);
    resume_run_response(&state, &run_id, &req, key).await
}

pub async fn handle_list_runs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    if let Some(resp) = reject_cursor(&state, &q) {
        return resp;
    }
    match state
        .kernel
        .owner_store()
        .list_runs(q.status.as_deref(), q.task_id.as_deref(), limit(&q))
    {
        Ok(runs) => Json(json!({
            "runs": runs.iter().map(|r| run_json(&state, r)).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(e) => store_error_response(&state, e),
    }
}

pub async fn handle_get_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let store = state.kernel.owner_store();
    match store.get_run(&run_id) {
        Ok(Some(run)) => {
            let value = json!({
                "run": run_json(&state, &run),
                "task": store.get_task(&run.task_id).ok().flatten().map(|t| task_json(&state, &t)),
                "tool_calls": store.tool_calls_for_run(&run_id).unwrap_or_default(),
                "artifacts": store.artifacts_for_run(&run_id).unwrap_or_default(),
                "processes": store.processes_for_run(&run_id).unwrap_or_default(),
                "verifications": store.verifications_for_run(&run_id).unwrap_or_default(),
                "pending_approval": store.pending_approval_for_run(&run_id).ok().flatten(),
                "grants": store.grants_for(&run.task_id, &run_id).unwrap_or_default(),
            });
            Json(state.kernel.owner_store().redactor().redact_value(&value)).into_response()
        }
        Ok(None) => store_error_response(&state, StoreError::NotFound(format!("run {run_id}"))),
        Err(e) => store_error_response(&state, e),
    }
}

pub async fn handle_run_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    match state.kernel.owner_store().events_after(
        q.after_seq.unwrap_or(0),
        Some(&run_id),
        limit(&q),
    ) {
        Ok(events) => Json(json!({
            "events": events.iter().map(|e| event_json(&state, e)).collect::<Vec<_>>(),
            "latest_seq": events.last().map(|e| e.seq),
        }))
        .into_response(),
        Err(e) => store_error_response(&state, e),
    }
}

pub async fn handle_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    // Tree filter (slice 2 §12.3): resolved (and named-404'd)
    // before either shape below, so an unknown root_task_id
    // never reads as a silently empty list or replay range.
    let root = match resolve_root_filter(&state, &q) {
        Ok(root) => root,
        Err(resp) => return resp,
    };
    let store = state.kernel.owner_store();
    // Replay range (slice 3): `?after_seq=N&until_seq=M`
    // returns every event in (N, M], batching past the page
    // limit — the shell's fold-to-seq depends on the range
    // being whole, never silently truncated at one page. The
    // root filter composes: a rooted range replays only that
    // tree's events in (N, M]. Without until_seq this is the
    // plain paged list it always was.
    if let Some(until_seq) = q.until_seq {
        let mut cursor = q.after_seq.unwrap_or(0);
        let mut events = Vec::new();
        while cursor < until_seq {
            let batch = match &root {
                Some(root_task_id) => store.events_after_root(cursor, root_task_id, 1000),
                None => store.events_after(cursor, None, 1000),
            };
            match batch {
                Ok(batch) => {
                    if batch.is_empty() {
                        break;
                    }
                    let mut advanced = false;
                    for event in batch {
                        if event.seq > until_seq {
                            break;
                        }
                        cursor = event.seq;
                        events.push(event);
                        advanced = true;
                    }
                    if !advanced {
                        break;
                    }
                }
                Err(e) => return store_error_response(&state, e),
            }
        }
        return Json(json!({
            "events": events.iter().map(|e| event_json(&state, e)).collect::<Vec<_>>(),
            "latest_seq": events.last().map(|e| e.seq),
            "until_seq": until_seq,
            "root_task_id": root,
        }))
        .into_response();
    }
    let result = match &root {
        Some(root_task_id) => {
            store.events_after_root(q.after_seq.unwrap_or(0), root_task_id, limit(&q))
        }
        None => store.events_after(q.after_seq.unwrap_or(0), None, limit(&q)),
    };
    match result {
        Ok(events) => Json(json!({
            "events": events.iter().map(|e| event_json(&state, e)).collect::<Vec<_>>(),
            "latest_seq": events.last().map(|e| e.seq),
            "root_task_id": root,
        }))
        .into_response(),
        Err(e) => store_error_response(&state, e),
    }
}

/// SSE event stream with replay from after_seq. Polls the durable
/// log in batches (one query per 100 events, not per event);
/// consecutive db errors are bounded and end the stream with an
/// error event the client can resume from (after_seq), and the
/// stream has a hard lifetime cap so slow consumers cannot pin it
/// forever (lows). A shutdown signal closes it immediately
/// (stream_closed, reason "server shutting down") so it cannot
/// hold the http drain open (rereview3 verdict 1).
pub async fn handle_events_stream(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(resp) = check_auth_with_query(&headers, q.token.as_deref(), &state.api_token) {
        return resp;
    }
    // Tree filter (§12.3): resolved (and 404'd) before the
    // stream opens; reconnect with after_seq unchanged.
    let root_task_id = match resolve_root_filter(&state, &q) {
        Ok(root) => root,
        Err(resp) => return resp,
    };
    struct StreamState {
        state: AppState,
        root_task_id: Option<String>,
        seq: i64,
        buffer: VecDeque<EventRow>,
        consecutive_errors: u32,
        deadline: tokio::time::Instant,
        done: bool,
    }
    let stream = futures_util::stream::unfold(
        StreamState {
            state,
            root_task_id,
            seq: q.after_seq.unwrap_or(0),
            buffer: VecDeque::new(),
            consecutive_errors: 0,
            deadline: tokio::time::Instant::now() + Duration::from_secs(3600),
            done: false,
        },
        |mut st| async move {
            if st.done {
                return None;
            }
            loop {
                // Shutdown closes the stream first, ahead of
                // buffered events and the lifetime cap.
                if st.state.stream_shutdown.is_closed() {
                    st.done = true;
                    let data = json!({
                        "type": "stream_closed",
                        "reason": "server shutting down; reconnect with after_seq",
                        "after_seq": st.seq,
                    });
                    return Some((
                        Ok::<SseEvent, Infallible>(
                            SseEvent::default()
                                .event("stream_closed")
                                .data(data.to_string()),
                        ),
                        st,
                    ));
                }
                if let Some(event) = st.buffer.pop_front() {
                    st.seq = event.seq;
                    let data = event_json(&st.state, &event).to_string();
                    return Some((
                        Ok::<SseEvent, Infallible>(
                            SseEvent::default().id(st.seq.to_string()).data(data),
                        ),
                        st,
                    ));
                }
                if tokio::time::Instant::now() >= st.deadline {
                    st.done = true;
                    let data = json!({
                        "type": "stream_closed",
                        "reason": "lifetime cap; reconnect with after_seq",
                        "after_seq": st.seq,
                    });
                    return Some((
                        Ok::<SseEvent, Infallible>(
                            SseEvent::default()
                                .event("stream_closed")
                                .data(data.to_string()),
                        ),
                        st,
                    ));
                }
                let store = st.state.kernel.owner_store();
                let batch = match &st.root_task_id {
                    Some(root_task_id) => store.events_after_root(st.seq, root_task_id, 100),
                    None => store.events_after(st.seq, None, 100),
                };
                match batch {
                    Ok(events) => {
                        st.consecutive_errors = 0;
                        if events.is_empty() {
                            let shutdown = st.state.stream_shutdown.clone();
                            tokio::select! {
                                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                                _ = shutdown.wait_closed() => {}
                            }
                        } else {
                            st.buffer.extend(events);
                        }
                    }
                    Err(_) => {
                        st.consecutive_errors += 1;
                        if st.consecutive_errors >= 5 {
                            st.done = true;
                            let data = json!({
                                "type": "stream_error",
                                "reason": "event log read failed repeatedly; reconnect with after_seq",
                                "after_seq": st.seq,
                            });
                            return Some((
                                Ok::<SseEvent, Infallible>(
                                    SseEvent::default()
                                        .event("stream_error")
                                        .data(data.to_string()),
                                ),
                                st,
                            ));
                        }
                        let shutdown = st.state.stream_shutdown.clone();
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_millis(
                                200 * u64::from(st.consecutive_errors),
                            )) => {}
                            _ = shutdown.wait_closed() => {}
                        }
                    }
                }
            }
        },
    );
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

pub async fn handle_cancel_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let key = idempotency_key(&headers);
    match state
        .kernel
        .cancel_run_with_key_seq(&run_id, key.as_deref())
    {
        Ok((run, seq)) => Json(json!({
            "run": run_json(&state, &run),
            "event_seq": seq,
            "idempotency_key": key,
        }))
        .into_response(),
        Err(e) => store_error_response_for_run(&state, e, Some(&run_id)),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageRequest {
    pub message: String,
}

pub async fn handle_message_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let req: MessageRequest = match serde_json::from_value(body) {
        Ok(req) => req,
        Err(e) => {
            return bad_request(
                &state,
                "invalid_request",
                format!("invalid body: {}", cap_text(&e.to_string(), 200)),
            );
        }
    };
    if req.message.trim().is_empty() {
        return bad_request(&state, "invalid_request", "message must be non-empty");
    }
    let key = idempotency_key(&headers);
    match state
        .kernel
        .message_run_with_key(&run_id, &req.message, key.as_deref())
    {
        Ok(seq) => {
            Json(json!({"ok": true, "event_seq": seq, "idempotency_key": key})).into_response()
        }
        Err(e) => store_error_response_for_run(&state, e, Some(&run_id)),
    }
}

// ---- approvals & grants (H2) --------------------------------------

pub async fn handle_list_approvals(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    if let Some(resp) = reject_cursor(&state, &q) {
        return resp;
    }
    match state
        .kernel
        .owner_store()
        .list_approvals(q.status.as_deref(), limit(&q))
    {
        Ok(approvals) => Json(json!({
            "approvals": approvals
                .iter()
                .map(|a| row_json(&state, serde_json::to_value(a).unwrap_or(json!({}))))
                .collect::<Vec<_>>()
        }))
        .into_response(),
        Err(e) => store_error_response(&state, e),
    }
}

/// Is `decided` a subset (narrower-or-equal) of `requested`?
/// Fail-closed mirror of grant matching: every dimension the
/// request pins must stay pinned to the same or a narrower value in
/// the decision; the decision may add path/cost pins, but may not
/// invent a different capability/tool/risk/destination.
pub(crate) fn grant_scope_is_subset(decided: &GrantScope, requested: &GrantScope) -> bool {
    decided.is_subset_of(requested)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionRequest {
    pub decision: String, // approve | deny
    #[serde(default)]
    pub scope: Option<String>, // once | run | task | checkout
    #[serde(default)]
    pub note: Option<String>,
    /// Ignored: decided_by is derived from the authenticated
    /// surface, not client assertion (lows). Accepted in the shape
    /// so older clients do not break; never recorded.
    #[serde(default)]
    #[allow(dead_code)]
    pub decided_by: Option<String>,
    #[serde(default)]
    pub grant_scope: Option<GrantScope>,
    #[serde(default)]
    pub grant_expires_at_ms: Option<i64>,
    /// Relative grant lifetime; the server computes the
    /// absolute expiry. Preferred over grant_expires_at_ms:
    /// a client-computed absolute expiry changes on every
    /// retry, which must never defeat idempotent replay
    /// (B4 verdict 5). Sending both is a named 400.
    #[serde(default)]
    pub grant_ttl_ms: Option<i64>,
}

/// Actual expiry of the grant minted/reused for an approval,
/// read back from the grant row so a replayed decision
/// reports the original expiry, not a freshly computed one.
fn grant_expiry_for_approval(state: &AppState, approval_id: &str) -> Option<i64> {
    // exact provenance: the approval row persists the minted OR
    // reused grant_id, so reused grants (whose approval_id points
    // at an earlier decision) still read back their expiry.
    let store = state.kernel.owner_store();
    let grant_id = store.get_approval(approval_id).ok()??.grant_id?;
    store.get_grant(&grant_id).ok()??.expires_at_ms
}

pub async fn handle_decide_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(approval_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    // M9: unknown grant_scope keys are a named 400, never a
    // silently narrower grant.
    if let Some(resp) = reject_unknown_grant_scope_keys(&state, &body) {
        return resp;
    }
    let req: DecisionRequest = match serde_json::from_value(body) {
        Ok(req) => req,
        Err(e) => {
            return bad_request(
                &state,
                "invalid_request",
                format!("invalid body: {}", cap_text(&e.to_string(), 200)),
            );
        }
    };
    let key = idempotency_key(&headers);
    let approve = match req.decision.to_lowercase().as_str() {
        "approve" | "approved" | "yes" => true,
        "deny" | "denied" | "no" => false,
        other => {
            return bad_request(
                &state,
                "invalid_decision",
                format!("unknown decision '{}' (approve|deny)", cap_text(other, 40)),
            );
        }
    };
    let scope = req.scope.as_deref().unwrap_or("once");
    if !matches!(scope, "once" | "run" | "task" | "checkout") {
        return bad_request(
            &state,
            "invalid_scope",
            "scope must be once|run|task|checkout",
        );
    }
    // Resolve the grant expiry server-side from grant_ttl_ms
    // when given (cli sends ttl; a client-computed absolute
    // expiry changes per retry and must not defeat replay).
    if req.grant_ttl_ms.is_some() && req.grant_expires_at_ms.is_some() {
        return bad_request(
            &state,
            "invalid_grant_expiry",
            "send grant_ttl_ms or grant_expires_at_ms, not both",
        );
    }
    if let Some(ttl) = req.grant_ttl_ms {
        if ttl <= 0 || ttl > MAX_GRANT_TTL_MS {
            return bad_request(
                &state,
                "invalid_grant_expiry",
                "grant_ttl_ms must be positive and at most 30 days",
            );
        }
    }
    let grant_expires_at_ms = req
        .grant_ttl_ms
        .map(|ttl| now_ms() + ttl)
        .or(req.grant_expires_at_ms);
    // Run/task/checkout grants require an explicit, bounded
    // expiry (H2: no expiry-less grants from any surface).
    // Keyed requests skip the time-window pre-check: replay
    // lookup in the store runs first, so a retry after the
    // named expiry has passed replays its own success instead
    // of 400ing; the store still validates expiry on a fresh
    // decision.
    if approve && scope != "once" && key.is_none() {
        match grant_expires_at_ms {
            None => {
                return bad_request(
                    &state,
                    "grant_expiry_required",
                    "scope run|task|checkout requires grant_ttl_ms or grant_expires_at_ms (expiry-less grants are not minted)",
                );
            }
            Some(exp) => {
                let now = now_ms();
                if exp <= now || exp > now + MAX_GRANT_TTL_MS {
                    return bad_request(
                        &state,
                        "invalid_grant_expiry",
                        "grant_expires_at_ms must be in the future and at most 30 days out",
                    );
                }
            }
        }
    }
    // Decided scope must be a subset of the requested scope (H2).
    if let Some(decided) = &req.grant_scope {
        match state.kernel.owner_store().get_approval(&approval_id) {
            Ok(Some(approval)) => {
                let requested: GrantScope =
                    serde_json::from_str(&approval.requested_scope_json).unwrap_or_default();
                if !grant_scope_is_subset(decided, &requested) {
                    return api_error(
                        &state,
                        StatusCode::BAD_REQUEST,
                        "grant_scope_wider_than_requested",
                        "grant_scope must be narrower than or equal to the requested scope",
                        json!({ "approval_id": approval_id }),
                    );
                }
            }
            Ok(None) => {
                return store_error_response(
                    &state,
                    StoreError::NotFound(format!("approval {approval_id}")),
                );
            }
            Err(e) => return store_error_response(&state, e),
        }
    }
    match state.kernel.decide_approval_with_key_seq(
        &approval_id,
        approve,
        &crate::views_api::provenance_or(&headers, "http"),
        req.note.as_deref(),
        req.grant_scope,
        scope,
        grant_expires_at_ms,
        key.as_deref(),
    ) {
        Ok((approval, seq)) => {
            // Honesty: the store returns the row for
            // already-decided/expired approvals; claiming this
            // decision landed when the row says otherwise is a
            // lie the executor recheck would contradict.
            let wanted = if approve { "approved" } else { "denied" };
            if approval.status != wanted {
                return api_error(
                    &state,
                    StatusCode::CONFLICT,
                    "approval_not_pending",
                    format!(
                        "approval is {}, not {}; this decision did not land",
                        approval.status, wanted
                    ),
                    json!({
                        "approval_id": approval_id,
                        "status": approval.status,
                        "event_seq": seq,
                    }),
                );
            }
            Json(json!({
                "approval": row_json(&state, serde_json::to_value(&approval).unwrap_or(json!({}))),
                "scope": scope,
                // Actual minted/reused grant expiry (original
                // on replay), falling back to the requested one.
                "grant_expires_at_ms": grant_expiry_for_approval(&state, &approval_id)
                    .or(grant_expires_at_ms),
                "event_seq": seq,
                "idempotency_key": key,
            }))
            .into_response()
        }
        Err(e) => store_error_response(&state, e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantsQuery {
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
}

pub async fn handle_list_grants(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<GrantsQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    // M9 residual: exactly one of task_id/run_id used to fall
    // through to list-all. Single-param is a named 400; both
    // filters to that run's grants, neither lists all (incl.
    // checkout grants, task/run NULL, so they stay
    // listable/revocable).
    let task_id = q
        .task_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let run_id = q.run_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let grants = match (task_id, run_id) {
        (Some(task_id), Some(run_id)) => state.kernel.owner_store().grants_for(task_id, run_id),
        (None, None) => state.kernel.owner_store().list_grants(1000),
        _ => {
            return bad_request(
                &state,
                "grants_query_requires_task_and_run",
                "grants query takes task_id and run_id together, or neither (list all); a single param does not list all grants",
            );
        }
    };
    match grants {
        Ok(grants) => Json(json!({
            "grants": grants
                .iter()
                .map(|g| row_json(&state, serde_json::to_value(g).unwrap_or(json!({}))))
                .collect::<Vec<_>>()
        }))
        .into_response(),
        Err(e) => store_error_response(&state, e),
    }
}

pub async fn handle_revoke_grant(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(grant_id): Path<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    match state.kernel.revoke_grant_seq(&grant_id) {
        Ok((revoked, event_seq)) => Json(json!({
            "ok": true,
            "grant_id": grant_id,
            "revoked": revoked,
            "event_seq": event_seq,
        }))
        .into_response(),
        Err(e) => store_error_response(&state, e),
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct WaiveProcessRequest {
    /// Optional human reason, recorded on the
    /// `process.required_waived` event. Actor is never
    /// client-asserted: it is derived from this authenticated
    /// surface ("http"), and there is no agent tool surface
    /// for waive at all (verdict 8).
    #[serde(default)]
    pub reason: Option<String>,
}

/// POST /api/tasks/{task_id}/processes/{process_id}/waive —
/// explicit user waive of a failed required process so it no
/// longer bricks the task. Auth-gated like every kernel
/// mutation; replay returns the original record
/// (`replayed: true`, no second event).
pub async fn handle_waive_required_process(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((task_id, process_id)): Path<(String, String)>,
    body: Option<Json<Value>>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let req: WaiveProcessRequest = match body {
        None => WaiveProcessRequest::default(),
        Some(Json(value)) if value.is_null() => WaiveProcessRequest::default(),
        Some(Json(value)) => match serde_json::from_value(value) {
            Ok(req) => req,
            Err(e) => {
                return bad_request(
                    &state,
                    "invalid_request",
                    format!("invalid body: {}", cap_text(&e.to_string(), 200)),
                );
            }
        },
    };
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| redact(&state, s));
    match state.kernel.waive_required_process(
        &task_id,
        &process_id,
        &crate::views_api::provenance_or(&headers, "http"),
        reason.as_deref(),
    ) {
        Ok(waive) => Json(json!({
            "ok": true,
            "waive": row_json(&state, serde_json::to_value(&waive).unwrap_or(json!({}))),
            "event_seq": waive.event_seq,
            "replayed": waive.replayed,
        }))
        .into_response(),
        Err(e) => store_error_response(&state, e),
    }
}

// ---- artifacts / processes / cleanup / session export -------------

pub async fn handle_get_artifact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(artifact_id): Path<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    match state.kernel.owner_store().get_artifact(&artifact_id) {
        Ok(Some(artifact)) => Json(json!({
            "artifact": row_json(&state, serde_json::to_value(&artifact).unwrap_or(json!({})))
        }))
        .into_response(),
        Ok(None) => store_error_response(
            &state,
            StoreError::NotFound(format!("artifact {artifact_id}")),
        ),
        Err(e) => store_error_response(&state, e),
    }
}

pub async fn handle_artifact_content(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(artifact_id): Path<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    match state.kernel.owner_store().read_artifact_bytes(&artifact_id) {
        Ok(Some((artifact, bytes))) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, artifact.media_type.clone()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{}\"", artifact.id),
                ),
            ],
            bytes,
        )
            .into_response(),
        Ok(None) => store_error_response(
            &state,
            StoreError::NotFound(format!("artifact {artifact_id}")),
        ),
        Err(e) => store_error_response(&state, e),
    }
}

pub async fn handle_get_process(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(process_id): Path<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    match state.kernel.process_poll(&process_id) {
        Ok(value) => {
            Json(state.kernel.owner_store().redactor().redact_value(&value)).into_response()
        }
        Err(_) => api_error(
            &state,
            StatusCode::NOT_FOUND,
            "not_found",
            format!("process {process_id} not found"),
            json!({}),
        ),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessInputRequest {
    pub data: String,
}

pub async fn handle_process_input(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(process_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let req: ProcessInputRequest = match serde_json::from_value(body) {
        Ok(req) => req,
        Err(e) => {
            return bad_request(
                &state,
                "invalid_request",
                format!("invalid body: {}", cap_text(&e.to_string(), 200)),
            );
        }
    };
    let key = idempotency_key(&headers);
    match state
        .kernel
        .process_input_with_key(&process_id, &req.data, key.as_deref())
        .await
    {
        Ok(mut value) => {
            if let Some(obj) = value.as_object_mut() {
                obj.insert("idempotency_key".to_string(), json!(key));
            }
            Json(state.kernel.owner_store().redactor().redact_value(&value)).into_response()
        }
        Err(e) => api_error(
            &state,
            StatusCode::CONFLICT,
            "process_input_failed",
            // No pre-cap: api_error redacts before capping, and
            // truncating first could split a secret pattern so
            // the redactor misses the partial value (verdict 7).
            format!("{e:#}"),
            json!({}),
        ),
    }
}

pub async fn handle_process_kill(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(process_id): Path<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let key = idempotency_key(&headers);
    match state
        .kernel
        .process_kill_with_key(&process_id, key.as_deref())
        .await
    {
        Ok(mut value) => {
            if let Some(obj) = value.as_object_mut() {
                obj.insert("idempotency_key".to_string(), json!(key));
            }
            Json(state.kernel.owner_store().redactor().redact_value(&value)).into_response()
        }
        Err(e) => api_error(
            &state,
            StatusCode::CONFLICT,
            "process_kill_failed",
            // No pre-cap: api_error redacts before capping, and
            // truncating first could split a secret pattern so
            // the redactor misses the partial value (verdict 7).
            format!("{e:#}"),
            json!({}),
        ),
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct CleanupRequest {
    #[serde(default)]
    pub delete_branch: bool,
}

/// Explicit human cleanup of a finished run's worktree. Refuses
/// while the run is live (lows: cleanup unreachable + no guard).
pub async fn handle_cleanup_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
    body: Option<Json<Value>>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let req: CleanupRequest = match body {
        None => CleanupRequest::default(),
        Some(Json(value)) if value.is_null() => CleanupRequest::default(),
        Some(Json(value)) => match serde_json::from_value(value) {
            Ok(req) => req,
            Err(e) => {
                return bad_request(
                    &state,
                    "invalid_request",
                    format!("invalid body: {}", cap_text(&e.to_string(), 200)),
                );
            }
        },
    };
    match state.kernel.owner_store().get_run(&run_id) {
        Ok(Some(run)) => {
            if RESUME_BLOCKED.contains(&run.status.as_str()) {
                return api_error(
                    &state,
                    StatusCode::CONFLICT,
                    "invalid_transition",
                    format!(
                        "run {run_id} is {}; cleanup requires a non-active run",
                        run.status
                    ),
                    json!({
                        "run_id": run_id,
                        "current_status": run.status,
                        "allowed_transitions": allowed_transitions(&run.status),
                    }),
                );
            }
        }
        Ok(None) => {
            return store_error_response(&state, StoreError::NotFound(format!("run {run_id}")));
        }
        Err(e) => return store_error_response(&state, e),
    }
    match state
        .kernel
        .cleanup_run_worktree(&run_id, req.delete_branch)
    {
        Ok(value) => Json(value).into_response(),
        Err(e) => store_error_response_for_run(&state, e, Some(&run_id)),
    }
}

/// Session export (M13): the run's checkpoint session json, as
/// stored (already redacted at checkpoint time). Import is cli-only
/// by design and deferred until a local-only command channel
/// exists; http never accepts seed sessions (H2).
pub async fn handle_export_run_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    match state.kernel.owner_store().get_run(&run_id) {
        Ok(Some(_)) => {}
        Ok(None) => {
            return store_error_response(&state, StoreError::NotFound(format!("run {run_id}")));
        }
        Err(e) => return store_error_response(&state, e),
    }
    match state.kernel.owner_store().load_checkpoint(&run_id) {
        Ok(Some(checkpoint)) => {
            let session: Value = serde_json::from_str(&checkpoint).unwrap_or(json!({}));
            Json(json!({
                "run_id": run_id,
                "session": state.kernel.owner_store().redactor().redact_value(&session),
            }))
            .into_response()
        }
        Ok(None) => api_error(
            &state,
            StatusCode::NOT_FOUND,
            "no_checkpoint",
            format!("run {run_id} has no checkpoint session to export"),
            json!({}),
        ),
        Err(e) => store_error_response(&state, e),
    }
}

pub async fn handle_kernel_health(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    Json(
        state
            .kernel
            .owner_store()
            .redactor()
            .redact_value(&state.kernel.health()),
    )
    .into_response()
}

/// Honest recover --dry-run over the daemon (lows: this used to
/// return health and call it recovery).
pub async fn handle_kernel_recover_dry_run(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let mut value = state.kernel.recover_dry_run();
    if let Some(obj) = value.as_object_mut() {
        obj.insert("dry_run".to_string(), json!(true));
    }
    Json(state.kernel.owner_store().redactor().redact_value(&value)).into_response()
}

// ---- web ui compatibility ------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentTurnCompatRequest {
    pub session_id: String,
    pub prompt: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

/// POST /api/agent/turn as kernel task/run creation. One active
/// run per session: a concurrent second turn is a 409 naming the
/// active run (H11; store transaction is the authority, the
/// in-process command lock keeps check+create atomic here).
///
/// H1: the turn creates an existing-checkout task with NO grants.
/// Write/shell in the real checkout parks on an approval card; the
/// compat approve endpoint maps approve/always-run/always-task/
/// deny, with "always" minting an expiring scoped grant. There is
/// no silent self-grant and no expiry-less grant on this path.
/// M12: sync the in-memory session cache from the latest
/// kernel checkpoint for this session (restart mid-turn: the
/// file cache is stale, the checkpoint is truth).
pub(crate) async fn sync_session_from_checkpoint(
    state: &AppState,
    session_id: &str,
) -> Option<agy_session::models::CanonicalSession> {
    let run = state
        .kernel
        .owner_store()
        .latest_run_for_session(session_id)
        .ok()??;
    let checkpoint = state.kernel.owner_store().load_checkpoint(&run.id).ok()??;
    let session: agy_session::models::CanonicalSession = serde_json::from_str(&checkpoint).ok()?;
    if session.session_id != session_id {
        return None;
    }
    state
        .sessions
        .lock()
        .await
        .insert(session_id.to_string(), session.clone());
    let _ = save_session_redacted(&session, &|text| {
        state.kernel.owner_store().redactor().redact(text)
    });
    Some(session)
}

/// Web-turn success response (fresh or replayed): spawns the
/// session-cache sync watcher and states the approval mode
/// plus revoke stickiness plainly — revoke wins; only an
/// explicit later `--yes` turn / approval re-grants.
fn web_turn_response(
    state: &AppState,
    created: kernel::store::CreatedTask,
    approval_mode: &str,
    turn_grants: Vec<Value>,
    key: Option<String>,
    session_id: &str,
) -> Response {
    let kernel = state.kernel.clone();
    let sessions = state.sessions.clone();
    let run_id = created.run.id.clone();
    let session_id_owned = session_id.to_string();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let run = kernel.owner_store().get_run(&run_id).ok().flatten();
            match run {
                Some(run)
                    if run_is_terminal(&run.status)
                        || run.status == "needs_attention"
                        || run.status == "interrupted" =>
                {
                    if let Ok(Some(checkpoint)) = kernel.owner_store().load_checkpoint(&run_id) {
                        if let Ok(session) = serde_json::from_str::<
                            agy_session::models::CanonicalSession,
                        >(&checkpoint)
                        {
                            let _ = save_session_redacted(&session, &|text| {
                                kernel.owner_store().redactor().redact(text)
                            });
                            sessions
                                .lock()
                                .await
                                .insert(session_id_owned.clone(), session);
                        }
                    }
                    break;
                }
                Some(_) => continue,
                None => break,
            }
        }
    });
    let grant_note = match (approval_mode, state.default_policy) {
        ("checkout_grant_24h", tools::gate::PermissionPolicy::Auto) => Some(
            "ui --yes is an explicit per-invocation re-grant: revoking this checkout grant wins until the next --yes turn re-grants it",
        ),
        ("checkout_grant_24h", _) => Some(
            "revoking this checkout grant wins; it is not re-granted without an explicit approval or ui --yes turn",
        ),
        _ => None,
    };
    Json(json!({
        "turn_id": created.run.id,
        "run_id": created.run.id,
        "task_id": created.task.id,
        "event_seq": created.event_seq,
        // Surfaced so the ui can say what will happen:
        // existing-checkout writes/shell ask first.
        "approval_mode": approval_mode,
        "grant_note": grant_note,
        "grants": turn_grants,
        "replayed": created.replayed,
        "idempotency_key": key,
    }))
    .into_response()
}

pub async fn handle_agent_turn_compat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let req: AgentTurnCompatRequest = match serde_json::from_value(body) {
        Ok(req) => req,
        Err(e) => {
            return bad_request(
                &state,
                "invalid_request",
                format!("invalid body: {}", cap_text(&e.to_string(), 200)),
            );
        }
    };
    if req.prompt.trim().is_empty() {
        return bad_request(&state, "invalid_request", "prompt must be non-empty");
    }
    let session = state.sessions.lock().await.get(&req.session_id).cloned();
    let Some(session) = session else {
        return api_error(
            &state,
            StatusCode::NOT_FOUND,
            "session_not_loaded",
            format!("Session '{}' not loaded", req.session_id),
            json!({}),
        );
    };
    // Body key normalized exactly like the header key:
    // trimmed, capped, empty = unkeyed (an empty string used
    // to bypass the active guard below, B4 residual).
    let key = idempotency_key(&headers)
        .or_else(|| normalize_idempotency_key(req.idempotency_key.clone()));
    let _guard = state.command_lock.lock().await;
    let workspace = session.workspace_root.clone();
    // Seed from checkpoint-synced state (M12): restart
    // mid-turn must not seed the stale file cache.
    let session = sync_session_from_checkpoint(&state, &req.session_id)
        .await
        .unwrap_or(session);
    let seed = serde_json::to_string(&session).ok();
    let canonical_workspace = workspace
        .canonicalize()
        .unwrap_or_else(|_| workspace.clone());
    let checkout_scope = GrantScope {
        capability: Some("existing_checkout_write".to_string()),
        path: Some(canonical_workspace.display().to_string()),
        ..Default::default()
    };
    let create = CreateTaskRequest {
        title: Some(format!("web turn {}", req.session_id)),
        prompt: req.prompt.clone(),
        source_kind: crate::views_api::provenance_or(&headers, "web"),
        source_ref: Some(req.session_id.clone()),
        repo_path: Some(workspace.display().to_string()),
        workspace_mode: WorkspaceMode::ExistingCheckout,
        base_ref: None,
        routing: json!({"pinned_entry": req.provider}),
        budget: Budget::default(),
        verification: Vec::new(),
        priority: 10,
        // H1/seam5: no silent grants on the task. A checkout
        // grant exists only via the explicit --yes mode below
        // or an earlier approval card, recorded as such.
        grants: Vec::new(),
        grant_expires_at_ms: None,
        seed_session_json: seed,
        session_id: Some(req.session_id.clone()),
        // Web turns cannot render a tree yet: deny spawning
        // until the ui can (slice 2 §6.4).
        child_policy: kernel::ChildPolicy::Deny,
        ..Default::default()
    };
    // Replay before every pre-guard and before any grant mint
    // (B4 verdict 5): a same-key retry returns its own
    // original turn — never 409 on its active run, never 403
    // from a since-changed policy, and never a freshly minted
    // --yes grant. Approval mode on replay is derived from
    // the currently active checkout grant, without minting.
    if let Some(key_str) = key.as_deref() {
        if !state.kernel.is_closed() {
            match state
                .kernel
                .owner_store()
                .create_task_replay(&create, key_str)
            {
                Ok(Some(created)) => {
                    let (approval_mode, turn_grants) = match state
                        .kernel
                        .owner_store()
                        .active_checkout_grant("existing_checkout_write", &canonical_workspace)
                    {
                        Ok(Some(grant)) => (
                            "checkout_grant_24h",
                            vec![row_json(
                                &state,
                                serde_json::to_value(&grant).unwrap_or(json!({})),
                            )],
                        ),
                        _ => ("per_action", Vec::new()),
                    };
                    return web_turn_response(
                        &state,
                        created,
                        approval_mode,
                        turn_grants,
                        key.clone(),
                        &req.session_id,
                    );
                }
                Ok(None) => {}
                Err(e) => return store_error_response(&state, e),
            }
        }
    }
    // Active-turn guard for unkeyed turns (keyed fresh turns
    // hit the store's SessionConflict transactionally).
    if key.is_none() {
        if let Ok(Some(active)) = state
            .kernel
            .owner_store()
            .active_run_for_session(&req.session_id)
        {
            return api_error(
                &state,
                StatusCode::CONFLICT,
                "session_turn_active",
                "a turn is already active for this session",
                json!({
                    "active_run_id": active.id,
                    "current_status": active.status,
                    "allowed_transitions": allowed_transitions(&active.status),
                }),
            );
        }
    }
    // Approval mode (seam5): --yes (Auto) explicitly mints/
    // reuses the recorded 24h checkout grant; Ask surfaces an
    // already-active checkout grant honestly; otherwise
    // per-action cards. Deny refuses the turn. --yes is an
    // explicit per-invocation re-grant: revoking the checkout
    // grant wins until the next --yes turn mints/reuses it
    // again, and the response says so (grant_note).
    let (approval_mode, turn_grants): (&str, Vec<Value>) = match state.default_policy {
        tools::gate::PermissionPolicy::Auto => {
            match state.kernel.ensure_checkout_grant(
                &checkout_scope,
                "web_ui_yes",
                Some(now_ms() + DEFAULT_GRANT_TTL_MS),
            ) {
                Ok((grant, _minted)) => (
                    "checkout_grant_24h",
                    vec![row_json(
                        &state,
                        serde_json::to_value(&grant).unwrap_or(json!({})),
                    )],
                ),
                Err(e) => return store_error_response(&state, e),
            }
        }
        tools::gate::PermissionPolicy::Deny => {
            return api_error(
                &state,
                StatusCode::FORBIDDEN,
                "approval_mode_deny",
                "web turns are refused: default policy is deny",
                json!({}),
            );
        }
        tools::gate::PermissionPolicy::Ask => {
            match state
                .kernel
                .owner_store()
                .active_checkout_grant("existing_checkout_write", &canonical_workspace)
            {
                Ok(Some(grant)) => (
                    "checkout_grant_24h",
                    vec![row_json(
                        &state,
                        serde_json::to_value(&grant).unwrap_or(json!({})),
                    )],
                ),
                _ => ("per_action", Vec::new()),
            }
        }
    };
    match state.kernel.create_task(&create, key.as_deref()) {
        Ok(created) => web_turn_response(
            &state,
            created,
            approval_mode,
            turn_grants,
            key.clone(),
            &req.session_id,
        ),
        Err(e) => {
            // Store-level same-session conflict (H11): typed
            // SessionConflict maps to 409 with the active run id.
            if matches!(e, StoreError::SessionConflict { .. }) {
                return store_error_response(&state, e);
            }
            if let Ok(Some(active)) = state
                .kernel
                .owner_store()
                .active_run_for_session(&req.session_id)
            {
                if matches!(
                    e,
                    StoreError::Conflict(_) | StoreError::InvalidTransition(_)
                ) {
                    return api_error(
                        &state,
                        StatusCode::CONFLICT,
                        "session_turn_active",
                        "a turn is already active for this session",
                        json!({
                            "active_run_id": active.id,
                            "current_status": active.status,
                        }),
                    );
                }
            }
            store_error_response(&state, e)
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct AgentEventsCompatQuery {
    pub turn_id: String,
    #[serde(default)]
    pub token: Option<String>,
}

/// Translate kernel events to the web ui's AgentEvent vocabulary.
fn translate_event(state: &AppState, event: &EventRow) -> Option<Value> {
    let payload = &event.payload;
    match event.kind.as_str() {
        "inference.started" => Some(json!({
            "type": "thinking",
            "provider_hint": "auto-pool",
            "iteration": payload.get("step").cloned().unwrap_or(json!(1)),
        })),
        "message.assistant" => {
            let content = payload
                .get("content")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if content.is_empty() {
                None
            } else {
                Some(json!({
                    "type": "assistant_message",
                    "provider": payload.get("provider_entry").cloned().unwrap_or(json!("")),
                    "content": content,
                }))
            }
        }
        "tool.proposed" => Some(json!({
            "type": "tool_proposed",
            "call_id": payload.get("tool_call_id").cloned().unwrap_or(json!("")),
            "name": payload.get("tool_name").cloned().unwrap_or(json!("")),
            "summary": payload.get("tool_name").cloned().unwrap_or(json!("")),
            "diff_preview": Value::Null,
            "needs_approval": false,
        })),
        "tool.approval_requested" => {
            let approval_id = payload
                .get("approval_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let approval = state
                .kernel
                .owner_store()
                .get_approval(approval_id)
                .ok()
                .flatten();
            let (name, diff_preview, approval_kind, requested_scope) = match &approval {
                Some(a) => {
                    let detail: Value = serde_json::from_str(&a.detail_json).unwrap_or(json!({}));
                    let scope: Value =
                        serde_json::from_str(&a.requested_scope_json).unwrap_or(json!({}));
                    (
                        detail
                            .get("tool_name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&a.kind)
                            .to_string(),
                        detail.get("diff_preview").cloned().unwrap_or(Value::Null),
                        a.kind.clone(),
                        scope,
                    )
                }
                None => (String::new(), Value::Null, String::new(), json!({})),
            };
            let is_checkout_card = requested_scope.get("tool_name").is_none()
                && matches!(
                    requested_scope.get("capability").and_then(|v| v.as_str()),
                    Some("existing_checkout_write") | Some("shared_workspace_write")
                );
            Some(json!({
                "type": "tool_proposed",
                "call_id": payload.get("tool_call_id").cloned().unwrap_or(json!("")),
                "name": name,
                "summary": payload.get("summary").cloned().unwrap_or(json!("")),
                "diff_preview": diff_preview,
                "needs_approval": true,
                "approval_id": approval_id,
                "approval_kind": approval_kind,
                "requested_scope": requested_scope,
                "is_checkout_card": is_checkout_card,
            }))
        }
        "tool.finished" => Some(json!({
            "type": "tool_completed",
            "call_id": payload.get("tool_call_id").cloned().unwrap_or(json!("")),
            "name": payload.get("tool_name").cloned().unwrap_or(json!("")),
            "success": payload.get("success").cloned().unwrap_or(json!(false)),
            "output_preview": payload.get("summary").cloned().unwrap_or(json!("")),
            "diff_preview": Value::Null,
        })),
        "tool.denied" => Some(json!({
            "type": "tool_completed",
            "call_id": payload.get("tool_call_id").cloned().unwrap_or(json!("")),
            "name": payload.get("tool_name").cloned().unwrap_or(json!("")),
            "success": false,
            "output_preview": payload.get("reason").cloned().unwrap_or(json!("denied")),
            "diff_preview": Value::Null,
        })),
        "inference.failed" => Some(json!({
            "type": "error",
            "message": payload.get("message").cloned().unwrap_or(json!("inference failed")),
        })),
        "run.finished" => Some(json!({
            "type": "turn_finished",
            "cancelled": payload.get("new_status").and_then(|v| v.as_str()) == Some("cancelled"),
        })),
        "run.cancelled" => Some(json!({"type": "turn_finished", "cancelled": true})),
        "run.status_changed" => {
            if payload.get("new_status").and_then(|v| v.as_str()) == Some("needs_attention") {
                Some(json!({
                    "type": "error",
                    "message": payload.get("reason").cloned().unwrap_or(json!("needs attention")),
                }))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Web-ui EventSource stream for one turn. Like
/// `/api/events/stream`, a shutdown signal closes it
/// immediately (turn_finished, reason "server shutting
/// down") so an attached browser cannot hold the http
/// drain open (rereview3 verdict 1).
pub async fn handle_agent_events_compat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AgentEventsCompatQuery>,
) -> Response {
    if let Err(resp) = check_auth_with_query(&headers, q.token.as_deref(), &state.api_token) {
        return resp;
    }
    let run_id = q.turn_id.clone();
    if state
        .kernel
        .owner_store()
        .get_run(&run_id)
        .ok()
        .flatten()
        .is_none()
    {
        return api_error(
            &state,
            StatusCode::NOT_FOUND,
            "not_found",
            "Turn not found",
            json!({}),
        );
    }
    struct StreamState {
        state: AppState,
        run_id: String,
        seq: i64,
        // Translated events buffered from a batch read, so a final
        // assistant message behind many untranslated events is not
        // dropped (lows).
        buffer: VecDeque<Value>,
        consecutive_errors: u32,
        deadline: tokio::time::Instant,
        done: bool,
    }
    let stream = futures_util::stream::unfold(
        StreamState {
            state,
            run_id,
            seq: 0,
            buffer: VecDeque::new(),
            consecutive_errors: 0,
            deadline: tokio::time::Instant::now() + Duration::from_secs(3600),
            done: false,
        },
        |mut st| async move {
            if st.done {
                return None;
            }
            loop {
                // Shutdown closes the stream first, ahead of
                // buffered events and the lifetime cap.
                if st.state.stream_shutdown.is_closed() {
                    st.done = true;
                    let data = json!({
                        "type": "turn_finished",
                        "cancelled": true,
                        "reason": "server shutting down",
                    });
                    return Some((
                        Ok::<SseEvent, Infallible>(SseEvent::default().data(data.to_string())),
                        st,
                    ));
                }
                if let Some(translated) = st.buffer.pop_front() {
                    if translated.get("type").and_then(|v| v.as_str()) == Some("turn_finished") {
                        st.done = true;
                    }
                    return Some((
                        Ok::<SseEvent, Infallible>(
                            SseEvent::default().data(translated.to_string()),
                        ),
                        st,
                    ));
                }
                if tokio::time::Instant::now() >= st.deadline {
                    st.done = true;
                    let data = json!({"type": "turn_finished", "cancelled": false, "reason": "stream lifetime cap"});
                    return Some((
                        Ok::<SseEvent, Infallible>(SseEvent::default().data(data.to_string())),
                        st,
                    ));
                }
                match st
                    .state
                    .kernel
                    .owner_store()
                    .events_after(st.seq, Some(&st.run_id), 500)
                {
                    Ok(events) => {
                        st.consecutive_errors = 0;
                        for event in events {
                            st.seq = event.seq;
                            if let Some(translated) = translate_event(&st.state, &event) {
                                st.buffer.push_back(translated);
                            }
                        }
                        if !st.buffer.is_empty() {
                            continue;
                        }
                    }
                    Err(_) => {
                        st.consecutive_errors += 1;
                        if st.consecutive_errors >= 5 {
                            st.done = true;
                            let data = json!({"type": "error", "message": "event log read failed repeatedly"});
                            return Some((
                                Ok::<SseEvent, Infallible>(
                                    SseEvent::default().data(data.to_string()),
                                ),
                                st,
                            ));
                        }
                    }
                }
                let run = st
                    .state
                    .kernel
                    .owner_store()
                    .get_run(&st.run_id)
                    .ok()
                    .flatten();
                match run {
                    Some(run)
                        if run_is_terminal(&run.status)
                            || run.status == "needs_attention"
                            || run.status == "interrupted" =>
                    {
                        st.done = true;
                        let data = json!({
                            "type": "turn_finished",
                            "cancelled": run.status == "cancelled",
                        });
                        return Some((
                            Ok::<SseEvent, Infallible>(SseEvent::default().data(data.to_string())),
                            st,
                        ));
                    }
                    Some(_) => {
                        let shutdown = st.state.stream_shutdown.clone();
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_millis(150)) => {}
                            _ = shutdown.wait_closed() => {}
                        }
                    }
                    None => return None,
                }
            }
        },
    );
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentApproveCompatRequest {
    pub turn_id: String,
    pub decision: String,
    /// Seam7: exact approval card being decided. Required;
    /// absent/stale/mismatched errors, never latest-pending.
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

pub async fn handle_agent_approve_compat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let req: AgentApproveCompatRequest = match serde_json::from_value(body) {
        Ok(req) => req,
        Err(e) => {
            return bad_request(
                &state,
                "invalid_request",
                format!("invalid body: {}", cap_text(&e.to_string(), 200)),
            );
        }
    };
    let approval_id = match req.approval_id.as_deref() {
        Some(a) if !a.trim().is_empty() => a.to_string(),
        _ => {
            return bad_request(
                &state,
                "approval_id_required",
                "approval_id is required: decisions bind the exact approval card",
            )
        }
    };
    // Exact scopes, named in the ui labels: approve = once
    // (checkout card: benign calls this run), always_run =
    // this run, always_task = this task/turn (next web turn
    // asks again), always_checkout / legacy always = this
    // checkout for 24h across turns. Unknown decisions are
    // rejected, never treated as deny.
    let (approve, scope) = match req.decision.to_lowercase().as_str() {
        "approve" | "yes" => (true, "once"),
        "always" | "always_checkout" => (true, "checkout"),
        "always_task" => (true, "task"),
        "always_run" => (true, "run"),
        "deny" | "no" => (false, "once"),
        other => {
            return bad_request(
                &state,
                "invalid_decision",
                format!(
                    "unknown decision '{}' (approve|always_run|always_task|always_checkout|deny)",
                    cap_text(other, 40)
                ),
            );
        }
    };
    let approval = match state.kernel.owner_store().get_approval(&approval_id) {
        Ok(Some(a)) => a,
        Ok(None) => {
            return api_error(
                &state,
                StatusCode::NOT_FOUND,
                "approval_not_found",
                format!("approval {approval_id} not found"),
                json!({"approval_id": approval_id}),
            )
        }
        Err(e) => return store_error_response(&state, e),
    };
    if approval.run_id.as_deref() != Some(req.turn_id.as_str()) {
        return api_error(
            &state,
            StatusCode::CONFLICT,
            "approval_turn_mismatch",
            "approval does not belong to this turn; refusing to decide a different approval",
            json!({"approval_id": approval_id}),
        );
    }
    let key = idempotency_key(&headers)
        .or_else(|| normalize_idempotency_key(req.idempotency_key.clone()));
    // Pending/expiry pre-checks run after replay (B4): keyed
    // retries go to the store, whose replay lookup precedes
    // its pending check, so a double-clicked approve replays
    // its own success instead of 409ing. Immutable checks
    // above (exact card, turn binding, checkout shape) stay:
    // they cannot differ on an honest retry. Unkeyed
    // re-decide keeps the named 409.
    if key.is_none() && approval.status != "pending" {
        return api_error(
            &state,
            StatusCode::CONFLICT,
            "approval_not_pending",
            format!("approval is {}, not pending", approval.status),
            json!({"approval_id": approval_id, "status": approval.status}),
        );
    }
    if scope == "checkout" {
        let requested: GrantScope =
            serde_json::from_str(&approval.requested_scope_json).unwrap_or_default();
        if !requested.is_checkout_scope() {
            return bad_request(
                &state,
                "invalid_scope",
                "always_checkout is only available on the checkout approval card",
            );
        }
    }
    // Server-computed expiry; excluded from the store's
    // idempotency hash, so a keyed retry with a fresh
    // timestamp still replays (B4 verdict 5).
    let expires = if approve && scope != "once" {
        Some(now_ms() + DEFAULT_GRANT_TTL_MS)
    } else {
        None
    };
    match state.kernel.decide_approval_with_key_seq(
        &approval_id,
        approve,
        &crate::views_api::provenance_or(&headers, "web"),
        None,
        None,
        scope,
        expires,
        key.as_deref(),
    ) {
        Ok((decided, seq)) => {
            // Honesty race (seam 7 residual): never ok:true
            // when the row says the decision did not land
            // (already decided the other way, or expired).
            let wanted = if approve { "approved" } else { "denied" };
            if decided.status != wanted {
                return api_error(
                    &state,
                    StatusCode::CONFLICT,
                    "approval_not_pending",
                    format!(
                        "approval is {}, not {}; this decision did not land",
                        decided.status, wanted
                    ),
                    json!({
                        "approval_id": approval_id,
                        "status": decided.status,
                        "event_seq": seq,
                    }),
                );
            }
            Json(json!({
                "ok": true,
                "approval_id": approval_id,
                "decision": req.decision,
                "scope": scope,
                // Actual grant expiry (original on replay).
                "grant_expires_at_ms": grant_expiry_for_approval(&state, &approval_id)
                    .or(expires),
                "status": decided.status,
                // seq None = the approval was already in this
                // state; say so instead of claiming the decide.
                "already_decided": seq.is_none(),
                "event_seq": seq,
                "idempotency_key": key,
            }))
            .into_response()
        }
        Err(e) => store_error_response(&state, e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentCancelCompatRequest {
    pub turn_id: String,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

pub async fn handle_agent_cancel_compat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let req: AgentCancelCompatRequest = match serde_json::from_value(body) {
        Ok(req) => req,
        Err(e) => {
            return bad_request(
                &state,
                "invalid_request",
                format!("invalid body: {}", cap_text(&e.to_string(), 200)),
            );
        }
    };
    let key = idempotency_key(&headers)
        .or_else(|| normalize_idempotency_key(req.idempotency_key.clone()));
    match state
        .kernel
        .cancel_run_with_key_seq(&req.turn_id, key.as_deref())
    {
        Ok((_, seq)) => Json(json!({
            "ok": true,
            "event_seq": seq,
            "idempotency_key": key,
        }))
        .into_response(),
        Err(e) => store_error_response_for_run(&state, e, Some(&req.turn_id)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_session::models::{CanonicalSession, PlanState, SessionSource};
    use axum::extract::State as AxumState;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    fn test_state(api_token: Option<String>) -> AppState {
        let mut entry = router::config::generate_sample_config()
            .pool
            .into_iter()
            .next()
            .unwrap();
        entry.name = "entry-a".to_string();
        entry.protocol = "openai".to_string();
        entry.base_url = "http://localhost".to_string();
        entry.api_key = None;
        entry.api_keys = vec!["key-a-value".to_string()];
        entry.api_key_env = None;
        entry.api_key_envs = Vec::new();
        entry.key_aliases = [("key-a-value".to_string(), "key-a".to_string())]
            .into_iter()
            .collect();
        entry.model = String::new();
        let config = router::RouterConfig {
            routing: router::RoutingConfig::default(),
            pool: vec![entry],
            local_classifier: None,
            quotas: HashMap::new(),
            quotas_from_file: HashSet::new(),
        };
        let service = router::service::RouterService::builder(config)
            .ledger(router::ledger::Ledger::open(Some(std::path::Path::new(":memory:"))).unwrap())
            .state_json_path(None)
            .build()
            .unwrap();
        let home = std::env::temp_dir().join(format!(
            "harness-kernel-api-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let kernel = kernel::Kernel::builder(service.clone())
            .home(home)
            .build()
            .unwrap();
        AppState {
            router: service,
            kernel,
            api_token,
            default_workspace: PathBuf::from("."),
            default_policy: tools::gate::PermissionPolicy::Ask,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            command_lock: Arc::new(Mutex::new(())),
            stream_shutdown: crate::server::StreamShutdown::new(),
            views_config: crate::views_api::ViewsConfig::default(),
        }
    }

    use std::collections::HashSet;

    fn temp_workspace() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "harness-kernel-api-ws-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn body_json(resp: Response) -> (StatusCode, Value) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, value)
    }

    fn bearer(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Bearer {token}").parse().unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn cli_shaped_verify_payload_creates_task_with_verification_intact() {
        // B5: the exact body the cli builds must land with the
        // shell verification intact, not silently dropped.
        let state = test_state(None);
        let ws = temp_workspace();
        let body = crate::cli_kernel::create_task_body(
            &ws,
            "do the thing",
            None,
            &["cargo test".to_string()],
            &["[\"cargo\",\"check\"]".to_string()],
            Some("standard"),
            None,
            "read-only",
            None,
            json!({}),
            None,
            json!({}),
        )
        .unwrap();
        let resp = handle_create_task(AxumState(state.clone()), HeaderMap::new(), Json(body)).await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let verification_json = value["task"]["verification_json"].as_str().unwrap();
        let verification: Value = serde_json::from_str(verification_json).unwrap();
        assert_eq!(verification[0]["shell"], "cargo test");
        assert_eq!(verification[1]["argv"], json!(["cargo", "check"]));
        assert_eq!(value["task"]["source_kind"], "http");
    }

    #[tokio::test]
    async fn http_create_accepts_child_policy_and_rejects_bad_value() {
        // Slice 2 §6.4 over http: found live at deploy demo —
        // child_policy was missing from CREATE_FIELDS, so every
        // explicit-policy root 400'd as unknown_field.
        let state = test_state(None);
        let ws = temp_workspace();
        let resp = handle_create_task(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({
                "prompt": "x",
                "repo_path": ws.display().to_string(),
                "workspace_mode": "read_only_shared",
                "child_policy": "approve_each",
            })),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert_eq!(value["task"]["child_policy"], "approve_each");
        let resp = handle_create_task(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({
                "prompt": "x",
                "repo_path": ws.display().to_string(),
                "workspace_mode": "read_only_shared",
                "child_policy": "sometimes",
            })),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        assert_eq!(value["error"]["code"], "invalid_child_policy");
    }

    #[tokio::test]
    async fn unknown_and_privileged_create_fields_rejected() {
        let state = test_state(None);
        let ws = temp_workspace();
        // B5 shape: verification "command" is unknown, not dropped.
        let resp = handle_create_task(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({
                "prompt": "x",
                "repo_path": ws.display().to_string(),
                "workspace_mode": "read_only_shared",
                "verification": [{"name": "t", "command": "cargo test"}],
            })),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], "unknown_field");

        // H2: grants / seed / provenance / session binding rejected.
        for field in ["grants", "seed_session_json", "source_kind", "session_id"] {
            let mut body = json!({
                "prompt": "x",
                "repo_path": ws.display().to_string(),
                "workspace_mode": "read_only_shared",
            });
            body[field] = json!([]);
            let resp =
                handle_create_task(AxumState(state.clone()), HeaderMap::new(), Json(body)).await;
            let (status, value) = body_json(resp).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {value}");
            assert_eq!(
                value["error"]["code"], "privileged_field_rejected",
                "{field}"
            );
        }

        // M9: invalid minimum_tier is a 400, never silent None.
        let resp = handle_create_task(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({
                "prompt": "x",
                "repo_path": ws.display().to_string(),
                "workspace_mode": "read_only_shared",
                "routing": {"minimum_tier": "Strong"},
            })),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], "invalid_minimum_tier");
    }

    #[tokio::test]
    async fn auth_shapes_unauthenticated_401_query_token_sse_only() {
        let state = test_state(Some("test-token".to_string()));
        let ws = temp_workspace();
        let body = json!({
            "prompt": "x",
            "repo_path": ws.display().to_string(),
            "workspace_mode": "read_only_shared",
        });
        // Unauthenticated create: 401 with the consistent shape.
        let resp = handle_create_task(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(body.clone()),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(value["error"]["code"], "authentication_error");

        // Bearer works.
        let resp =
            handle_create_task(AxumState(state.clone()), bearer("test-token"), Json(body)).await;
        let (status, _) = body_json(resp).await;
        assert_eq!(status, StatusCode::CREATED);

        // Query token: sse stream accepts it, plain endpoints do not
        // (check_auth never sees the query).
        let resp = handle_events_stream(
            AxumState(state.clone()),
            HeaderMap::new(),
            Query(ListQuery {
                status: None,
                task_id: None,
                limit: None,
                after_seq: None,
                until_seq: None,
                cursor: None,
                token: Some("test-token".to_string()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = handle_events_stream(
            AxumState(state.clone()),
            HeaderMap::new(),
            Query(ListQuery {
                status: None,
                task_id: None,
                limit: None,
                after_seq: None,
                until_seq: None,
                cursor: None,
                token: Some("wrong".to_string()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(check_auth(&HeaderMap::new(), &state.api_token).is_err());
    }

    #[tokio::test]
    async fn sse_streams_close_on_shutdown_signal() {
        // Rereview3 verdict 1: both SSE surfaces end promptly
        // when the shutdown flag closes, instead of pinning
        // the http drain for their 3600s lifetime cap.
        let state = test_state(None);

        // /api/events/stream
        let resp = handle_events_stream(
            AxumState(state.clone()),
            HeaderMap::new(),
            Query(ListQuery {
                status: None,
                task_id: None,
                limit: None,
                after_seq: None,
                until_seq: None,
                cursor: None,
                token: None,
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let closer = {
            let shutdown = state.stream_shutdown.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                shutdown.close();
            })
        };
        let bytes = tokio::time::timeout(
            Duration::from_secs(5),
            axum::body::to_bytes(resp.into_body(), usize::MAX),
        )
        .await
        .expect("events stream ends on shutdown, not at lifetime cap")
        .unwrap();
        closer.await.unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("stream_closed"), "{text}");
        assert!(text.contains("server shutting down"), "{text}");

        // /api/agent/events (ui EventSource): fresh state so
        // its shutdown flag starts open; a queued (kernel not
        // started) run keeps the stream live until shutdown.
        let state = test_state(None);
        let ws = temp_workspace();
        let resp = handle_create_task(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({
                "prompt": "x",
                "repo_path": ws.display().to_string(),
                "workspace_mode": "read_only_shared",
            })),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let run_id = value["run"]["id"].as_str().unwrap().to_string();
        let resp = handle_agent_events_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Query(AgentEventsCompatQuery {
                turn_id: run_id,
                token: None,
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let closer = {
            let shutdown = state.stream_shutdown.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(50)).await;
                shutdown.close();
            })
        };
        let bytes = tokio::time::timeout(
            Duration::from_secs(5),
            axum::body::to_bytes(resp.into_body(), usize::MAX),
        )
        .await
        .expect("agent events stream ends on shutdown, not at lifetime cap")
        .unwrap();
        closer.await.unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("turn_finished"), "{text}");
        assert!(text.contains("server shutting down"), "{text}");
    }

    async fn seed_session(state: &AppState, session_id: &str, workspace: PathBuf) {
        state.sessions.lock().await.insert(
            session_id.to_string(),
            CanonicalSession {
                session_id: session_id.to_string(),
                source: SessionSource::Native,
                workspace_root: workspace,
                created_at: "2026-12-20T00:00:00Z".to_string(),
                updated_at: "2026-12-20T00:00:00Z".to_string(),
                system_prompt: String::new(),
                active_skills: Vec::new(),
                plan_state: PlanState::default(),
                messages: Vec::new(),
                provider_events: Vec::new(),
            },
        );
    }

    #[tokio::test]
    async fn web_turn_creates_no_silent_grants() {
        // H1: existing-checkout web turn, zero grants minted.
        let state = test_state(None);
        let ws = temp_workspace();
        seed_session(&state, "sess-1", ws).await;
        let resp = handle_agent_turn_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"session_id": "sess-1", "prompt": "hello"})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["approval_mode"], "per_action");
        assert_eq!(value["grants"], json!([]));
        let task_id = value["task_id"].as_str().unwrap();
        let run_id = value["run_id"].as_str().unwrap();
        let grants = state
            .kernel
            .owner_store()
            .grants_for(task_id, run_id)
            .unwrap();
        assert!(
            grants.is_empty(),
            "web turn must not self-grant: {grants:?}"
        );
        let task = state
            .kernel
            .owner_store()
            .get_task(task_id)
            .unwrap()
            .unwrap();
        assert_eq!(task.source_kind, "web");
        assert_eq!(task.workspace_mode, "existing_checkout");
    }

    #[tokio::test]
    async fn concurrent_same_session_turns_one_409_with_active_run_id() {
        // H11: two concurrent turns, exactly one wins.
        let state = test_state(None);
        let ws = temp_workspace();
        seed_session(&state, "sess-race", ws).await;
        let turn = |state: AppState| async move {
            handle_agent_turn_compat(
                AxumState(state),
                HeaderMap::new(),
                Json(json!({"session_id": "sess-race", "prompt": "hello"})),
            )
            .await
        };
        let (a, b) = tokio::join!(turn(state.clone()), turn(state.clone()));
        let (status_a, value_a) = body_json(a).await;
        let (status_b, value_b) = body_json(b).await;
        let mut statuses = vec![status_a, status_b];
        statuses.sort();
        assert_eq!(statuses, vec![StatusCode::OK, StatusCode::CONFLICT]);
        let conflict = if status_a == StatusCode::CONFLICT {
            value_a
        } else {
            value_b
        };
        assert_eq!(conflict["error"]["code"], "session_turn_active");
        assert!(
            conflict["error"]["active_run_id"].as_str().is_some(),
            "{conflict}"
        );
    }

    #[tokio::test]
    async fn resume_active_run_409_with_status_and_transitions() {
        // B4 api mapping.
        let state = test_state(None);
        let ws = temp_workspace();
        let resp = handle_create_task(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({
                "prompt": "x",
                "repo_path": ws.display().to_string(),
                "workspace_mode": "read_only_shared",
            })),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::CREATED);
        let run_id = value["run"]["id"].as_str().unwrap().to_string();
        // Run is queued (kernel not started): resume must 409.
        let resp = handle_resume_run(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(run_id.clone()),
            Some(Json(json!({}))),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"]["code"], "invalid_transition");
        assert_eq!(value["error"]["current_status"], "queued");
        assert!(value["error"]["allowed_transitions"].is_array());
    }

    #[tokio::test]
    async fn queue_run_from_other_task_rejected() {
        let state = test_state(None);
        let ws = temp_workspace();
        let mk = |state: AppState, ws: PathBuf| async move {
            let resp = handle_create_task(
                AxumState(state),
                HeaderMap::new(),
                Json(json!({
                    "prompt": "x",
                    "repo_path": ws.display().to_string(),
                    "workspace_mode": "read_only_shared",
                })),
            )
            .await;
            body_json(resp).await.1
        };
        let a = mk(state.clone(), ws.clone()).await;
        let b = mk(state.clone(), ws).await;
        let resp = handle_queue_task_run(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(a["task"]["id"].as_str().unwrap().to_string()),
            Some(Json(json!({"from_run_id": b["run"]["id"]}))),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], "from_run_task_mismatch");
    }

    #[tokio::test]
    async fn approval_decision_scope_subset_expiry_and_revoke() {
        // Approval seeded by the executor prep card (store()
        // is a read-only view since verdict 3).
        let state = fake_provider_state();
        let ws = temp_workspace();
        let resp = handle_create_task(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({
                "prompt": "x",
                "repo_path": ws.display().to_string(),
                "workspace_mode": "existing_checkout",
            })),
        )
        .await;
        let (_, value) = body_json(resp).await;
        let run_id = value["run"]["id"].as_str().unwrap().to_string();
        state.kernel.start().unwrap();
        let approval = wait_pending_approval(&state, &run_id).await;

        // Wider decided scope (different tool) rejected.
        let resp = handle_decide_approval(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(approval.id.clone()),
            Json(json!({
                "decision": "approve",
                "scope": "run",
                "grant_expires_at_ms": now_ms() + 60_000,
                "grant_scope": {"tool_name": "run_shell", "risk_class": "write", "path": ws.display().to_string()},
            })),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        assert_eq!(value["error"]["code"], "grant_scope_wider_than_requested");

        // Run scope without expiry rejected (no expiry-less grants).
        let resp = handle_decide_approval(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(approval.id.clone()),
            Json(json!({"decision": "approve", "scope": "run"})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], "grant_expiry_required");

        // Garbage scope rejected, not treated as once.
        let resp = handle_decide_approval(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(approval.id.clone()),
            Json(json!({"decision": "approve", "scope": "forever"})),
        )
        .await;
        let (status, _) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Valid checkout-scoped expiring grant; decided_by
        // from surface, never the client's assertion.
        let resp = handle_decide_approval(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(approval.id.clone()),
            Json(json!({
                "decision": "approve",
                "scope": "checkout",
                "decided_by": "mallory",
                "grant_expires_at_ms": now_ms() + 60_000,
            })),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["approval"]["decided_by"], "http");
        let grants = state.kernel.owner_store().list_grants(10).unwrap();
        assert_eq!(grants.len(), 1);
        assert!(grants[0].expires_at_ms.is_some());
        assert!(grants[0].task_id.is_none() && grants[0].run_id.is_none());

        // Revoke route works and is idempotent-shaped.
        let resp = handle_revoke_grant(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(grants[0].id.clone()),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["revoked"], true);
        assert!(value["event_seq"].as_i64().is_some());
        state.kernel.shutdown().await.unwrap();
    }

    #[test]
    fn grant_subset_rules() {
        let requested = GrantScope {
            tool_name: Some("write_file".into()),
            risk_class: Some("write".into()),
            path: Some("/repo".into()),
            max_estimated_cost_usd: Some(1.0),
            ..Default::default()
        };
        assert!(grant_scope_is_subset(&requested, &requested));
        let narrower_path = GrantScope {
            path: Some("/repo/src".into()),
            ..requested.clone()
        };
        assert!(grant_scope_is_subset(&narrower_path, &requested));
        let wider_path = GrantScope {
            path: Some("/".into()),
            ..requested.clone()
        };
        assert!(!grant_scope_is_subset(&wider_path, &requested));
        let dropped_pin = GrantScope {
            tool_name: None,
            ..requested.clone()
        };
        assert!(!grant_scope_is_subset(&dropped_pin, &requested));
        let invented_capability = GrantScope {
            capability: Some("existing_checkout_write".into()),
            ..requested.clone()
        };
        assert!(!grant_scope_is_subset(&invented_capability, &requested));
    }
    fn keyed(key: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("idempotency-key", key.parse().unwrap());
        headers
    }

    #[tokio::test]
    async fn m9_nested_routing_and_wrong_types_named_400() {
        let state = test_state(None);
        let ws = temp_workspace();
        for (body, code) in [
            (
                json!({"prompt":"x","repo_path":ws.display().to_string(),"workspace_mode":"read_only_shared","routing":{"bogus_key":1}}),
                "unknown_field",
            ),
            (
                json!({"prompt":"x","repo_path":ws.display().to_string(),"workspace_mode":"read_only_shared","routing":{"requires_vision":"yes"}}),
                "invalid_routing",
            ),
            (
                json!({"prompt":"x","repo_path":ws.display().to_string(),"workspace_mode":"read_only_shared","priority":"high"}),
                "invalid_request",
            ),
            (
                json!({"prompt":"x","repo_path":ws.display().to_string(),"workspace_mode":"read_only_shared","requires_vision":"yes"}),
                "invalid_routing",
            ),
        ] {
            let resp =
                handle_create_task(AxumState(state.clone()), HeaderMap::new(), Json(body)).await;
            let (status, value) = body_json(resp).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
            assert_eq!(value["error"]["code"], code, "{value}");
        }
    }

    #[tokio::test]
    async fn grant_at_create_flag_mints_checkout_grant_and_replays() {
        let state = test_state(None);
        let ws = temp_workspace();
        // Wrong mode refuses named.
        let resp = handle_create_task(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"prompt":"x","repo_path":ws.display().to_string(),"workspace_mode":"read_only_shared","grant_existing_checkout_write":true})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        assert_eq!(value["error"]["code"], "invalid_grant");
        let body = json!({"prompt":"x","repo_path":ws.display().to_string(),"workspace_mode":"existing_checkout","grant_existing_checkout_write":true});
        let resp = handle_create_task(
            AxumState(state.clone()),
            keyed("grant-create-1"),
            Json(body.clone()),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let grants = state.kernel.owner_store().list_grants(10).unwrap();
        assert_eq!(grants.len(), 1);
        assert!(grants[0].task_id.is_none() && grants[0].run_id.is_none());
        assert!(grants[0].expires_at_ms.is_some());
        // Same-key retry replays (expiry excluded from hash).
        let resp = handle_create_task(
            AxumState(state.clone()),
            keyed("grant-create-1"),
            Json(body),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert!(status.is_success(), "{value}");
        assert_eq!(state.kernel.owner_store().list_grants(10).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn seam7_compat_approve_binds_approval_id() {
        let state = fake_provider_state();
        let ws = temp_workspace();
        seed_session(&state, "sess-approve", ws.clone()).await;
        state.kernel.start().unwrap();
        let resp = handle_agent_turn_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"session_id":"sess-approve","prompt":"hello"})),
        )
        .await;
        let (_, value) = body_json(resp).await;
        let turn_id = value["turn_id"].as_str().unwrap().to_string();
        let approval = wait_pending_approval(&state, &turn_id).await;
        // Missing id: named 400, nothing decided.
        let resp = handle_agent_approve_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"turn_id":turn_id,"decision":"always_checkout"})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        assert_eq!(value["error"]["code"], "approval_id_required");
        // Stale/unknown id: 404, never latest.
        let resp = handle_agent_approve_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"turn_id":turn_id,"approval_id":"nope","decision":"always_checkout"})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
        // Mismatched turn: 409.
        let resp = handle_agent_approve_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"turn_id":"other-run","approval_id":approval.id,"decision":"always_checkout"})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"]["code"], "approval_turn_mismatch");
        // Exact id + always_checkout mints checkout grant.
        let resp = handle_agent_approve_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"turn_id":turn_id,"approval_id":approval.id,"decision":"always_checkout"})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["scope"], "checkout");
        assert!(value["event_seq"].as_i64().is_some());
        let grants = state.kernel.owner_store().list_grants(10).unwrap();
        assert_eq!(grants.len(), 1);
        assert!(grants[0].task_id.is_none());
        // Deciding again: not pending, error not latest.
        let resp = handle_agent_approve_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"turn_id":turn_id,"approval_id":approval.id,"decision":"approve"})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"]["code"], "approval_not_pending");
        state.kernel.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn b4_web_turn_and_resume_replay_before_guards() {
        let state = test_state(None);
        let ws = temp_workspace();
        seed_session(&state, "sess-replay", ws).await;
        let body = json!({"session_id":"sess-replay","prompt":"hello","idempotency_key":"turn-1"});
        let resp = handle_agent_turn_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(body.clone()),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let turn_id = value["turn_id"].as_str().unwrap().to_string();
        // Retry while run active: replay, not 409.
        let resp =
            handle_agent_turn_compat(AxumState(state.clone()), HeaderMap::new(), Json(body)).await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["turn_id"], turn_id);
        assert_eq!(value["replayed"], true);
        // Resume replay.
        state.kernel.cancel_run(&turn_id).unwrap();
        let resp = handle_resume_run(
            AxumState(state.clone()),
            keyed("resume-1"),
            Path(turn_id.clone()),
            Some(Json(json!({}))),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert!(status.is_success(), "{value}");
        let resp = handle_resume_run(
            AxumState(state.clone()),
            keyed("resume-1"),
            Path(turn_id),
            Some(Json(json!({}))),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert!(status.is_success(), "{value}");
        assert_eq!(value["replayed"], true);
    }

    #[tokio::test]
    async fn ui_yes_mints_recorded_checkout_grant() {
        let mut state = test_state(None);
        state.default_policy = tools::gate::PermissionPolicy::Auto;
        let ws = temp_workspace();
        seed_session(&state, "sess-yes", ws).await;
        let resp = handle_agent_turn_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"session_id":"sess-yes","prompt":"hello"})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["approval_mode"], "checkout_grant_24h");
        assert_eq!(value["grants"].as_array().unwrap().len(), 1);
        let grants = state.kernel.owner_store().list_grants(10).unwrap();
        assert_eq!(grants.len(), 1);
        assert_eq!(grants[0].source, "web_ui_yes");
        assert!(grants[0].task_id.is_none() && grants[0].expires_at_ms.is_some());
    }

    #[tokio::test]
    async fn seam6_http_decide_probes() {
        // Prep checkout card from the real executor (store()
        // read-only); probes below must all 400 without
        // deciding it.
        let state = fake_provider_state();
        let ws = temp_workspace();
        let resp = handle_create_task(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"prompt":"x","repo_path":ws.display().to_string(),"workspace_mode":"existing_checkout"})),
        )
        .await;
        let (_, value) = body_json(resp).await;
        let run_id = value["run"]["id"].as_str().unwrap().to_string();
        state.kernel.start().unwrap();
        let approval = wait_pending_approval(&state, &run_id).await;
        // Changed hash subset rejects.
        let resp = handle_decide_approval(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(approval.id.clone()),
            Json(json!({"decision":"approve","scope":"run","grant_expires_at_ms":now_ms()+60_000,"grant_scope":{"tool_name":"run_shell","risk_class":"destructive","path":ws.display().to_string(),"command_hash":"hash-b"}})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        // 100y expiry rejects.
        let resp = handle_decide_approval(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(approval.id.clone()),
            Json(json!({"decision":"approve","scope":"run","grant_expires_at_ms":now_ms()+100*365*86_400_000i64})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        // Root-path capability-only scope rejects.
        let resp = handle_decide_approval(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(approval.id.clone()),
            Json(json!({"decision":"approve","scope":"checkout","grant_expires_at_ms":now_ms()+60_000,"grant_scope":{"capability":"existing_checkout_write","path":"/"}})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        state.kernel.shutdown().await.unwrap();
    }
    #[tokio::test]
    async fn b4_queue_without_from_run_id_replays_own_success() {
        // Verdict 5: handler used to resolve runs.last()
        // itself, so the retry resolved the new live run and
        // 409'd. Store queue_run_for_task_seq replays first.
        let state = test_state(None);
        let ws = temp_workspace();
        let resp = handle_create_task(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"prompt":"x","repo_path":ws.display().to_string(),"workspace_mode":"read_only_shared"})),
        )
        .await;
        let (_, value) = body_json(resp).await;
        let task_id = value["task"]["id"].as_str().unwrap().to_string();
        let run_id = value["run"]["id"].as_str().unwrap().to_string();
        state.kernel.cancel_run(&run_id).unwrap();
        let resp = handle_queue_task_run(
            AxumState(state.clone()),
            keyed("queue-1"),
            Path(task_id.clone()),
            Some(Json(json!({}))),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert!(status.is_success(), "{value}");
        assert_eq!(value["replayed"], false);
        let queued_id = value["run"]["id"].as_str().unwrap().to_string();
        assert_ne!(queued_id, run_id);
        // Same-key retry, still no from_run_id: replay, not 409.
        let resp = handle_queue_task_run(
            AxumState(state.clone()),
            keyed("queue-1"),
            Path(task_id),
            Some(Json(json!({}))),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert!(status.is_success(), "{value}");
        assert_eq!(value["replayed"], true);
        assert_eq!(value["run"]["id"], queued_id);
    }

    #[tokio::test]
    async fn b4_decide_ttl_keyed_replay_and_unknown_grant_scope_key() {
        // Approval seeded by the real executor prep card
        // (store() is a read-only view; no store mutation
        // seeding from this crate).
        let state = fake_provider_state();
        let ws = temp_workspace();
        let resp = handle_create_task(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"prompt":"x","repo_path":ws.display().to_string(),"workspace_mode":"existing_checkout"})),
        )
        .await;
        let (_, value) = body_json(resp).await;
        let run_id = value["run"]["id"].as_str().unwrap().to_string();
        state.kernel.start().unwrap();
        let approval = wait_pending_approval(&state, &run_id).await;
        // Typo'd grant_scope key: named 400, nothing decided.
        let resp = handle_decide_approval(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(approval.id.clone()),
            Json(json!({"decision":"approve","scope":"checkout","grant_ttl_ms":60_000,"grant_scope":{"capability":"existing_checkout_write","path":ws.display().to_string(),"paths":"/tmp"}})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        assert_eq!(value["error"]["code"], "unknown_field");
        // Both ttl and absolute: named 400.
        let resp = handle_decide_approval(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(approval.id.clone()),
            Json(json!({"decision":"approve","scope":"checkout","grant_ttl_ms":60_000,"grant_expires_at_ms":now_ms()+60_000})),
        )
        .await;
        let (status, _) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // Keyed ttl decide, then identical retry: server
        // recomputes the absolute expiry per call, replay
        // must still hit and report the original expiry.
        let body = json!({"decision":"approve","scope":"checkout","grant_ttl_ms":3_600_000});
        let resp = handle_decide_approval(
            AxumState(state.clone()),
            keyed("decide-1"),
            Path(approval.id.clone()),
            Json(body.clone()),
        )
        .await;
        let (status, first) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        let resp = handle_decide_approval(
            AxumState(state.clone()),
            keyed("decide-1"),
            Path(approval.id.clone()),
            Json(body),
        )
        .await;
        let (status, second) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{second}");
        assert_eq!(second["event_seq"], first["event_seq"]);
        assert_eq!(second["grant_expires_at_ms"], first["grant_expires_at_ms"]);
        assert_eq!(
            state.kernel.owner_store().list_grants(10).unwrap().len(),
            1,
            "retry must not mint a second grant"
        );
        state.kernel.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn b4_compat_approve_keyed_double_click_replays_honestly() {
        let state = fake_provider_state();
        let ws = temp_workspace();
        seed_session(&state, "sess-approve-key", ws.clone()).await;
        state.kernel.start().unwrap();
        let resp = handle_agent_turn_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"session_id":"sess-approve-key","prompt":"hello"})),
        )
        .await;
        let (_, value) = body_json(resp).await;
        let turn_id = value["turn_id"].as_str().unwrap().to_string();
        let approval = wait_pending_approval(&state, &turn_id).await;
        let body =
            json!({"turn_id":turn_id,"approval_id":approval.id,"decision":"always_checkout"});
        let resp = handle_agent_approve_compat(
            AxumState(state.clone()),
            keyed("approve-1"),
            Json(body.clone()),
        )
        .await;
        let (status, first) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        assert_eq!(first["ok"], true);
        // Double-click / retry with the same key: replay of
        // own success (server expiry recomputed), never 409.
        let resp =
            handle_agent_approve_compat(AxumState(state.clone()), keyed("approve-1"), Json(body))
                .await;
        let (status, second) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{second}");
        assert_eq!(second["event_seq"], first["event_seq"]);
        assert_eq!(second["grant_expires_at_ms"], first["grant_expires_at_ms"]);
        assert_eq!(state.kernel.owner_store().list_grants(10).unwrap().len(), 1);
        // Honesty: a keyed deny after the approve landed does
        // not claim ok:true.
        let resp = handle_agent_approve_compat(
            AxumState(state.clone()),
            keyed("approve-2"),
            Json(json!({"turn_id":turn_id,"approval_id":approval.id,"decision":"deny"})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"]["code"], "approval_not_pending");
        state.kernel.shutdown().await.unwrap();
    }

    #[test]
    fn idempotency_key_normalization_consistent() {
        assert_eq!(
            normalize_idempotency_key(Some("  abc  ".into())),
            Some("abc".into())
        );
        assert_eq!(normalize_idempotency_key(Some("   ".into())), None);
        assert_eq!(normalize_idempotency_key(Some(String::new())), None);
        assert_eq!(normalize_idempotency_key(None), None);
        let capped = normalize_idempotency_key(Some("x".repeat(500))).unwrap();
        assert!(capped.chars().count() == 200, "capped: {}", capped.len());
    }

    #[tokio::test]
    async fn b4_web_turn_empty_key_no_bypass_and_yes_replay_no_mint() {
        // Empty body key is unkeyed: second turn while active 409s.
        let state = test_state(None);
        let ws = temp_workspace();
        seed_session(&state, "sess-empty-key", ws.clone()).await;
        let resp = handle_agent_turn_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"session_id":"sess-empty-key","prompt":"hello","idempotency_key":"  "})),
        )
        .await;
        assert_eq!(body_json(resp).await.0, StatusCode::OK);
        let resp = handle_agent_turn_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"session_id":"sess-empty-key","prompt":"again","idempotency_key":""})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"]["code"], "session_turn_active");

        // --yes replay must not mint: mint, revoke, retry the
        // same keyed turn — replay returns, grant count stays,
        // mode derives from current (revoked) state.
        let mut state = test_state(None);
        state.default_policy = tools::gate::PermissionPolicy::Auto;
        seed_session(&state, "sess-yes-replay", ws).await;
        let body =
            json!({"session_id":"sess-yes-replay","prompt":"hello","idempotency_key":"yes-turn-1"});
        let resp = handle_agent_turn_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(body.clone()),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["approval_mode"], "checkout_grant_24h");
        assert!(value["grant_note"]
            .as_str()
            .unwrap()
            .contains("per-invocation re-grant"));
        let turn_id = value["turn_id"].as_str().unwrap().to_string();
        let grants = state.kernel.owner_store().list_grants(10).unwrap();
        assert_eq!(grants.len(), 1);
        let resp = handle_revoke_grant(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(grants[0].id.clone()),
        )
        .await;
        assert_eq!(body_json(resp).await.0, StatusCode::OK);
        let resp =
            handle_agent_turn_compat(AxumState(state.clone()), HeaderMap::new(), Json(body)).await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["replayed"], true);
        assert_eq!(value["turn_id"], turn_id);
        assert_eq!(
            value["approval_mode"], "per_action",
            "revoke wins on replay"
        );
        assert_eq!(
            state.kernel.owner_store().list_grants(10).unwrap().len(),
            1,
            "replay must not mint a fresh --yes grant"
        );
        // A fresh explicit --yes turn re-grants (stated
        // stickiness): revoke wins until explicit re-grant.
        state.kernel.cancel_run(&turn_id).unwrap();
        let resp = handle_agent_turn_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"session_id":"sess-yes-replay","prompt":"next","idempotency_key":"yes-turn-2"})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["approval_mode"], "checkout_grant_24h");
        assert_eq!(state.kernel.owner_store().list_grants(10).unwrap().len(), 2);
    }

    #[tokio::test]
    async fn grants_query_single_param_is_named_400() {
        let state = test_state(None);
        for q in [
            GrantsQuery {
                task_id: Some("task_x".into()),
                run_id: None,
            },
            GrantsQuery {
                task_id: None,
                run_id: Some("run_x".into()),
            },
            GrantsQuery {
                task_id: Some("  ".into()),
                run_id: Some("run_x".into()),
            },
        ] {
            let resp =
                handle_list_grants(AxumState(state.clone()), HeaderMap::new(), Query(q)).await;
            let (status, value) = body_json(resp).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
            assert_eq!(value["error"]["code"], "grants_query_requires_task_and_run");
        }
        for q in [
            GrantsQuery {
                task_id: None,
                run_id: None,
            },
            GrantsQuery {
                task_id: Some("task_x".into()),
                run_id: Some("run_x".into()),
            },
        ] {
            let resp =
                handle_list_grants(AxumState(state.clone()), HeaderMap::new(), Query(q)).await;
            assert_eq!(body_json(resp).await.0, StatusCode::OK);
        }
    }

    #[tokio::test]
    async fn waive_required_process_route_auth_replay_and_actor() {
        // Failed required process seeded by the real
        // executor under a --yes checkout grant.
        let mut state =
            fake_provider_state_with_adapter(std::sync::Arc::new(RequiredProcessAdapter {
                calls: std::sync::atomic::AtomicUsize::new(0),
            }));
        state.api_token = Some("test-token".to_string());
        state.default_policy = tools::gate::PermissionPolicy::Auto;
        let ws = temp_workspace();
        seed_session(&state, "sess-waive", ws).await;
        state.kernel.start().unwrap();
        let resp = handle_agent_turn_compat(
            AxumState(state.clone()),
            bearer("test-token"),
            Json(json!({"session_id":"sess-waive","prompt":"run it"})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let task_id = value["task_id"].as_str().unwrap().to_string();
        // Wait for the required process to fail and settle.
        let mut process = None;
        for _ in 0..300 {
            let processes = state
                .kernel
                .owner_store()
                .processes_for_task(&task_id)
                .unwrap();
            if let Some(p) = processes
                .into_iter()
                .find(|p| p.required_for_completion && p.status == "exited")
            {
                process = Some(p);
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let process = process.expect("required process should have exited");
        assert_eq!(process.exit_code, Some(1));
        // Unauthenticated: 401, nothing waived.
        let resp = handle_waive_required_process(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path((task_id.clone(), process.id.clone())),
            Some(Json(json!({"reason":"known flake"}))),
        )
        .await;
        assert_eq!(body_json(resp).await.0, StatusCode::UNAUTHORIZED);
        // Client-asserted actor is an unknown field, never recorded.
        let resp = handle_waive_required_process(
            AxumState(state.clone()),
            bearer("test-token"),
            Path((task_id.clone(), process.id.clone())),
            Some(Json(json!({"actor":"agent"}))),
        )
        .await;
        assert_eq!(body_json(resp).await.0, StatusCode::BAD_REQUEST);
        // Authenticated waive: recorded, actor derived "http".
        let resp = handle_waive_required_process(
            AxumState(state.clone()),
            bearer("test-token"),
            Path((task_id.clone(), process.id.clone())),
            Some(Json(json!({"reason":"known flake"}))),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["ok"], true);
        assert_eq!(value["replayed"], false);
        assert_eq!(value["waive"]["actor"], "http");
        assert_eq!(value["waive"]["reason"], "known flake");
        assert_eq!(value["waive"]["process_id"], process.id);
        let seq = value["event_seq"].as_i64().unwrap();
        // Replay: original record, no second event.
        let resp = handle_waive_required_process(
            AxumState(state.clone()),
            bearer("test-token"),
            Path((task_id, process.id)),
            Some(Json(json!({"reason":"different reason"}))),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["replayed"], true);
        assert_eq!(value["event_seq"], seq);
        assert_eq!(value["waive"]["reason"], "known flake");
        state.kernel.shutdown().await.unwrap();
    }

    struct FakeAdapter;

    #[router::async_trait]
    impl router::adapters::ProviderAdapter for FakeAdapter {
        fn protocol(&self) -> &str {
            "fake"
        }

        async fn complete(
            &self,
            _client: &router::adapters::HttpClient,
            entry: &router::config::PoolEntry,
            _api_key: Option<&str>,
            _request: &router::adapters::ProviderRequest<'_>,
        ) -> Result<router::adapters::CompletionResponse, router::ProviderError> {
            Ok(router::adapters::CompletionResponse {
                content: format!("done via {}", entry.name),
                tool_calls: Vec::new(),
                input_tokens: Some(10),
                output_tokens: Some(5),
                served_model: Some("entry-a-model".to_string()),
                rate_limit: None,
            })
        }
    }

    struct FakeFetcher;

    #[router::async_trait]
    impl router::negotiator::ModelFetcher for FakeFetcher {
        async fn fetch_models(
            &self,
            _client: &router::adapters::HttpClient,
            entry: &router::config::PoolEntry,
        ) -> Vec<router::negotiator::NegotiatedModel> {
            vec![router::negotiator::NegotiatedModel {
                id: format!("{}-model", entry.name),
                provider: entry.name.clone(),
                protocol: entry.protocol.clone(),
                input_cost_per_m: Some(1.0),
                output_cost_per_m: Some(2.0),
                context_length: Some(128_000),
                supports_tools: true,
                supports_vision: true,
                pricing_source: "advertised".to_string(),
            }]
        }

        async fn check_ollama_liveness(
            &self,
            base_url: &str,
        ) -> router::negotiator::OllamaLiveness {
            router::negotiator::OllamaLiveness {
                up: false,
                base_url: base_url.to_string(),
                models: Vec::new(),
                checked_at_unix: 0,
            }
        }
    }

    fn fake_provider_state() -> AppState {
        fake_provider_state_with_adapter(std::sync::Arc::new(FakeAdapter))
    }

    fn fake_provider_state_with_adapter(
        adapter: std::sync::Arc<dyn router::adapters::ProviderAdapter>,
    ) -> AppState {
        let mut entry = router::config::generate_sample_config()
            .pool
            .into_iter()
            .next()
            .unwrap();
        entry.name = "entry-a".to_string();
        entry.protocol = "fake".to_string();
        entry.base_url = "http://localhost".to_string();
        entry.api_key = None;
        entry.api_keys = vec!["key-a-value".to_string()];
        entry.api_key_env = None;
        entry.api_key_envs = Vec::new();
        entry.key_aliases = [("key-a-value".to_string(), "key-a".to_string())]
            .into_iter()
            .collect();
        entry.model = String::new();
        let mut config = router::RouterConfig {
            routing: router::RoutingConfig::default(),
            pool: vec![entry],
            local_classifier: None,
            quotas: HashMap::new(),
            quotas_from_file: HashSet::new(),
        };
        config.routing.ollama_first = false;
        let service = router::service::RouterService::builder(config)
            .ledger(router::ledger::Ledger::open(Some(std::path::Path::new(":memory:"))).unwrap())
            .negotiator(router::ModelNegotiator::with_fetcher(std::sync::Arc::new(
                FakeFetcher,
            )))
            .adapters(router::AdapterRegistry::new().with_adapter(adapter))
            .state_json_path(None)
            .build()
            .unwrap();
        let home = std::env::temp_dir().join(format!(
            "harness-kernel-api-b5-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let kernel = kernel::Kernel::builder(service.clone())
            .home(home)
            .build()
            .unwrap();
        AppState {
            router: service,
            kernel,
            api_token: None,
            default_workspace: PathBuf::from("."),
            default_policy: tools::gate::PermissionPolicy::Ask,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            command_lock: Arc::new(Mutex::new(())),
            stream_shutdown: crate::server::StreamShutdown::new(),
            views_config: crate::views_api::ViewsConfig::default(),
        }
    }

    /// Poll for the executor's pending approval card (prep
    /// checkout card) — approval seeding through the real
    /// command surface, since store() is read-only now.
    async fn wait_pending_approval(state: &AppState, run_id: &str) -> ApprovalRow {
        for _ in 0..200 {
            if let Ok(Some(approval)) = state.kernel.owner_store().pending_approval_for_run(run_id)
            {
                return approval;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no pending approval for run {run_id}");
    }

    /// First completion proposes a required process that
    /// fails (`false`); later completions finish. Seeds a
    /// failed required process through the real executor.
    struct RequiredProcessAdapter {
        calls: std::sync::atomic::AtomicUsize,
    }

    #[router::async_trait]
    impl router::adapters::ProviderAdapter for RequiredProcessAdapter {
        fn protocol(&self) -> &str {
            "fake"
        }

        async fn complete(
            &self,
            _client: &router::adapters::HttpClient,
            _entry: &router::config::PoolEntry,
            _api_key: Option<&str>,
            _request: &router::adapters::ProviderRequest<'_>,
        ) -> Result<router::adapters::CompletionResponse, router::ProviderError> {
            let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let tool_calls = if call == 0 {
                vec![agy_session::models::ToolCall {
                    id: "call-1".to_string(),
                    name: "run_process".to_string(),
                    arguments_json: json!({
                        "argv": ["false"],
                        "required_for_completion": true,
                    }),
                    thought_signature: None,
                }]
            } else {
                Vec::new()
            };
            Ok(router::adapters::CompletionResponse {
                content: "done".to_string(),
                tool_calls,
                input_tokens: Some(10),
                output_tokens: Some(5),
                served_model: Some("entry-a-model".to_string()),
                rate_limit: None,
            })
        }
    }

    #[tokio::test]
    async fn b5_cli_verify_last_mile_succeeded_verified() {
        // B5 last mile: the exact cli-shaped --verify body,
        // executed by a started kernel against a fake
        // provider, reaches succeeded_verified — not just
        // stored intact.
        let state = fake_provider_state();
        let repo = temp_workspace();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&repo)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "test@example.invalid"]);
        git(&["config", "user.name", "test"]);
        std::fs::write(repo.join("README.md"), "hi\n").unwrap();
        git(&["add", "."]);
        git(&["commit", "-qm", "initial"]);

        let body = crate::cli_kernel::create_task_body(
            &repo,
            "do the thing",
            None,
            &["true".to_string()],
            &[],
            None,
            Some("entry-a"),
            "worktree",
            None,
            json!({}),
            None,
            json!({}),
        )
        .unwrap();
        state.kernel.start().unwrap();
        let resp = handle_create_task(AxumState(state.clone()), HeaderMap::new(), Json(body)).await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let run_id = value["run"]["id"].as_str().unwrap().to_string();

        let mut final_status = String::new();
        for _ in 0..300 {
            let run = state
                .kernel
                .owner_store()
                .get_run(&run_id)
                .unwrap()
                .unwrap();
            final_status = run.status.clone();
            if kernel::model::run_is_terminal(&run.status)
                || matches!(
                    run.status.as_str(),
                    "needs_attention" | "interrupted" | "waiting_approval"
                )
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let events = state
            .kernel
            .owner_store()
            .events_after(0, Some(&run_id), 200)
            .unwrap();
        assert_eq!(
            final_status,
            "succeeded_verified",
            "events: {:?}",
            events.iter().map(|e| &e.kind).collect::<Vec<_>>()
        );
        let verifications = state
            .kernel
            .owner_store()
            .verifications_for_run(&run_id)
            .unwrap();
        assert_eq!(verifications.len(), 1);
        assert!(verifications[0].required);
        state.kernel.shutdown().await.unwrap();
    }
    /// Seed root + two children + one grandchild directly in
    /// the store (children exist only via spawn; the api has
    /// no child-create shape to seed through).
    fn seed_tree(state: &AppState) -> (String, String, String, String) {
        let store = state.kernel.owner_store();
        let mut req = kernel::CreateTaskRequest::new("root prompt");
        req.repo_path = Some("/tmp/repo".to_string());
        req.title = Some("root".to_string());
        let root = store.create_task(&req, None, None, None).unwrap();
        let mut child_req = kernel::SpawnChildRequest::new("child a brief");
        child_req.title = Some("child-a".to_string());
        child_req.role = Some("implement".to_string());
        let child_a = store
            .spawn_child(&root.run.id, &child_req, "api-tree-a")
            .unwrap();
        let child_b = store
            .spawn_child(
                &root.run.id,
                &kernel::SpawnChildRequest::new("child b brief"),
                "api-tree-b",
            )
            .unwrap();
        let grandchild = store
            .spawn_child(
                &child_a.run.id,
                &kernel::SpawnChildRequest::new("grandchild brief"),
                "api-tree-g",
            )
            .unwrap();
        (
            root.task.id,
            child_a.task.id,
            child_b.task.id,
            grandchild.task.id,
        )
    }

    #[tokio::test]
    async fn tree_children_roots_shapes_and_snapshot_vs_events() {
        let state = test_state(None);
        let (root_id, child_a, child_b, grandchild) = seed_tree(&state);

        // Nested tree, addressed by a non-root node.
        let resp = handle_get_task_tree(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(grandchild.clone()),
            Query(ListQuery::default()),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["root_task_id"], json!(root_id));
        assert_eq!(value["flat"], false);
        let tree = &value["tree"];
        assert_eq!(tree["task"]["id"], json!(root_id));
        assert_eq!(tree["task"]["depth"], 0);
        assert_eq!(tree["children"].as_array().unwrap().len(), 2);
        assert_eq!(tree["children"][0]["task"]["id"], json!(child_a));
        assert_eq!(tree["children"][0]["task"]["role"], "implement");
        assert_eq!(tree["children"][0]["task"]["integration_status"], "pending");
        assert_eq!(tree["children"][0]["pending_approvals"], 0);
        assert!(tree["children"][0]["budget"]["allocated"].is_object());
        assert_eq!(
            tree["children"][0]["children"][0]["task"]["id"],
            json!(grandchild)
        );
        assert_eq!(tree["children"][1]["task"]["id"], json!(child_b));

        // Snapshot vs events: the flat node set is exactly
        // root + every child.spawned in the tree's event log,
        // and snapshot_seq covers those events.
        let snapshot_seq = value["snapshot_seq"].as_i64().unwrap();
        let spawned: Vec<String> = state
            .kernel
            .owner_store()
            .events_after_root(0, &root_id, 1000)
            .unwrap()
            .into_iter()
            .filter(|e| e.kind == "child.spawned")
            .map(|e| {
                assert!(e.seq <= snapshot_seq, "spawn event past snapshot");
                e.payload["child_task_id"].as_str().unwrap().to_string()
            })
            .collect();
        assert_eq!(spawned.len(), 3);

        // Flat pagination: pages union to the whole preorder.
        let mut seen: Vec<String> = Vec::new();
        let mut after = 0i64;
        loop {
            let resp = handle_get_task_tree(
                AxumState(state.clone()),
                HeaderMap::new(),
                Path(root_id.clone()),
                Query(ListQuery {
                    flat: Some("true".to_string()),
                    after_seq: Some(after),
                    limit: Some(2),
                    ..Default::default()
                }),
            )
            .await;
            let (status, page) = body_json(resp).await;
            assert_eq!(status, StatusCode::OK, "{page}");
            assert_eq!(page["total"], 4);
            for node in page["nodes"].as_array().unwrap() {
                seen.push(node["task"]["id"].as_str().unwrap().to_string());
                assert!(node.get("children").is_none(), "flat nodes do not nest");
            }
            if page["has_more"] == json!(false) {
                break;
            }
            after = page["next_after_seq"].as_i64().unwrap();
        }
        assert_eq!(
            seen,
            vec![
                root_id.clone(),
                child_a.clone(),
                grandchild.clone(),
                child_b.clone()
            ],
            "preorder: parent before children, spawn order"
        );
        for id in &spawned {
            assert!(seen.contains(id), "spawned {id} missing from snapshot");
        }

        // Bad flat value and unknown task are named errors.
        let resp = handle_get_task_tree(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(root_id.clone()),
            Query(ListQuery {
                flat: Some("yes".to_string()),
                ..Default::default()
            }),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], "invalid_flat");
        let resp = handle_get_task_tree(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path("task_nope".to_string()),
            Query(ListQuery::default()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // Children: direct only, spawn_seq pagination.
        let resp = handle_list_task_children(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(root_id.clone()),
            Query(ListQuery {
                limit: Some(1),
                ..Default::default()
            }),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["total"], 2);
        assert_eq!(value["children"].as_array().unwrap().len(), 1);
        assert_eq!(value["children"][0]["task"]["id"], json!(child_a));
        assert_eq!(value["has_more"], true);
        assert_eq!(value["review_queue"], json!([]));
        let next = value["next_after_seq"].as_i64().unwrap();
        let resp = handle_list_task_children(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(root_id.clone()),
            Query(ListQuery {
                after_seq: Some(next),
                ..Default::default()
            }),
        )
        .await;
        let (_, value) = body_json(resp).await;
        assert_eq!(value["children"][0]["task"]["id"], json!(child_b));
        assert_eq!(value["has_more"], false);

        // Roots aggregates.
        let resp = handle_list_roots(
            AxumState(state.clone()),
            HeaderMap::new(),
            Query(ListQuery::default()),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let roots = value["roots"].as_array().unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0]["root"]["id"], json!(root_id));
        assert_eq!(roots[0]["task_count"], 4);
        assert_eq!(roots[0]["counts_by_status"]["queued"], 4);
        assert_eq!(roots[0]["pending_approvals"], 0);
        assert!(roots[0]["budget"]["allocated"].is_object());
        assert!(roots[0]["budget"]["consumed"].is_object());
    }

    #[tokio::test]
    async fn integration_marking_shape_replay_and_guards() {
        let state = test_state(None);
        let (root_id, child_a, _child_b, _grandchild) = seed_tree(&state);

        // Integrating a non-verified child without
        // accept_unverified is refused by name.
        let resp = handle_mark_integration(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(child_a.clone()),
            Some(Json(json!({"status": "integrated"}))),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        assert!(
            value["error"]["message"]
                .as_str()
                .unwrap()
                .contains("accept_unverified_required"),
            "{value}"
        );

        // With accept + note it lands as an event; re-mark
        // replays with no second event.
        let resp = handle_mark_integration(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(child_a.clone()),
            Some(Json(json!({
                "status": "integrated",
                "accept_unverified": true,
                "note": "reviewed by hand",
            }))),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["status"], "integrated");
        assert_eq!(value["previous_status"], "pending");
        assert_eq!(value["replayed"], false);
        let event_seq = value["event_seq"].as_i64().unwrap();
        let resp = handle_mark_integration(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(child_a.clone()),
            Some(Json(json!({
                "status": "integrated",
                "accept_unverified": true,
                "note": "reviewed by hand",
            }))),
        )
        .await;
        let (_, value) = body_json(resp).await;
        assert_eq!(value["replayed"], true);
        assert_eq!(value["event_seq"], Value::Null);

        // The mark is in the tree snapshot at/after its seq,
        // with http actor provenance on the event.
        let resp = handle_get_task_tree(
            AxumState(state.clone()),
            HeaderMap::new(),
            Path(root_id.clone()),
            Query(ListQuery::default()),
        )
        .await;
        let (_, value) = body_json(resp).await;
        assert!(value["snapshot_seq"].as_i64().unwrap() >= event_seq);
        assert_eq!(
            value["tree"]["children"][0]["task"]["integration_status"],
            "integrated"
        );
        let marked = state
            .kernel
            .owner_store()
            .events_after_root(0, &root_id, 1000)
            .unwrap()
            .into_iter()
            .find(|e| e.kind == "child.integration_marked")
            .unwrap();
        assert_eq!(marked.seq, event_seq);
        assert_eq!(marked.actor_kind, "http");

        // Invalid status, unknown field, root target, and
        // unknown task are named errors, never silent.
        for (path, body, want) in [
            (
                child_a.clone(),
                json!({"status": "merged"}),
                StatusCode::BAD_REQUEST,
            ),
            (
                child_a.clone(),
                json!({"status": "rejected", "force": true}),
                StatusCode::BAD_REQUEST,
            ),
            (
                root_id.clone(),
                json!({"status": "rejected"}),
                StatusCode::BAD_REQUEST,
            ),
            (
                "task_nope".to_string(),
                json!({"status": "rejected"}),
                StatusCode::NOT_FOUND,
            ),
        ] {
            let resp = handle_mark_integration(
                AxumState(state.clone()),
                HeaderMap::new(),
                Path(path),
                Some(Json(body)),
            )
            .await;
            assert_eq!(resp.status(), want);
        }
    }

    #[tokio::test]
    async fn tree_auth_shapes_and_sse_root_filter() {
        let state = test_state(Some("test-token".to_string()));
        let (root_id, child_a, _child_b, _grandchild) = seed_tree(&state);
        // A second, unrelated root whose events must not leak
        // into the first tree's stream.
        let store = state.kernel.owner_store();
        let mut req = kernel::CreateTaskRequest::new("other root prompt");
        req.repo_path = Some("/tmp/repo".to_string());
        let other = store.create_task(&req, None, None, None).unwrap();

        // Unauthenticated: 401 with the existing shape on
        // every tree surface; query token does not auth them.
        for resp in [
            handle_get_task_tree(
                AxumState(state.clone()),
                HeaderMap::new(),
                Path(root_id.clone()),
                Query(ListQuery {
                    token: Some("test-token".to_string()),
                    ..Default::default()
                }),
            )
            .await,
            handle_list_task_children(
                AxumState(state.clone()),
                HeaderMap::new(),
                Path(root_id.clone()),
                Query(ListQuery::default()),
            )
            .await,
            handle_list_roots(
                AxumState(state.clone()),
                HeaderMap::new(),
                Query(ListQuery::default()),
            )
            .await,
            handle_mark_integration(
                AxumState(state.clone()),
                HeaderMap::new(),
                Path(child_a.clone()),
                Some(Json(json!({"status": "rejected"}))),
            )
            .await,
        ] {
            let (status, value) = body_json(resp).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(value["error"]["code"], "authentication_error");
        }
        // Bearer works.
        let resp = handle_list_roots(
            AxumState(state.clone()),
            bearer("test-token"),
            Query(ListQuery::default()),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);

        // Unknown root filter: 404 before the stream opens.
        let resp = handle_events_stream(
            AxumState(state.clone()),
            HeaderMap::new(),
            Query(ListQuery {
                token: Some("test-token".to_string()),
                root_task_id: Some("task_nope".to_string()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // Filtered stream (addressed by child id, resolves to
        // root): tree events in, other root's events out.
        let resp = handle_events_stream(
            AxumState(state.clone()),
            HeaderMap::new(),
            Query(ListQuery {
                token: Some("test-token".to_string()),
                root_task_id: Some(child_a.clone()),
                ..Default::default()
            }),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let closer = {
            let shutdown = state.stream_shutdown.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                shutdown.close();
            })
        };
        let bytes = tokio::time::timeout(
            Duration::from_secs(5),
            axum::body::to_bytes(resp.into_body(), usize::MAX),
        )
        .await
        .expect("filtered stream ends on shutdown")
        .unwrap();
        closer.await.unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("child.spawned"), "{text}");
        assert!(text.contains(&root_id), "{text}");
        assert!(
            !text.contains(&other.task.id),
            "other tree leaked into filtered stream: {text}"
        );

        // Same filter on the plain events list.
        let resp = handle_events(
            AxumState(state.clone()),
            bearer("test-token"),
            Query(ListQuery {
                root_task_id: Some(root_id.clone()),
                limit: Some(1000),
                ..Default::default()
            }),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["root_task_id"], json!(root_id));
        assert!(value["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["task_id"] != json!(other.task.id)));
    }

    #[tokio::test]
    async fn web_ui_ignores_unknown_tree_events_and_turns_deny_spawning() {
        // Unknown/tree event kinds translate to nothing the
        // ui must handle (its switch also default-ignores).
        let state = test_state(None);
        for kind in [
            "child.spawned",
            "child.handoff",
            "budget.allocated",
            "grant.inherited",
            "child.wait_started",
        ] {
            let event = EventRow {
                seq: 1,
                id: "event_1".to_string(),
                task_id: Some("task_1".to_string()),
                run_id: Some("run_1".to_string()),
                kind: kind.to_string(),
                schema_version: 1,
                actor_kind: "kernel".to_string(),
                actor_id: None,
                payload: json!({}),
                created_at_ms: 0,
            };
            assert!(
                translate_event(&state, &event).is_none(),
                "{kind} must be ignored by the web ui"
            );
        }
        // Web turns stay roots that cannot spawn until the ui
        // renders trees (§6.4).
        let ws = temp_workspace();
        seed_session(&state, "sess-tree", ws).await;
        let resp = handle_agent_turn_compat(
            AxumState(state.clone()),
            HeaderMap::new(),
            Json(json!({"session_id": "sess-tree", "prompt": "hello"})),
        )
        .await;
        let (status, value) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let task = state
            .kernel
            .owner_store()
            .get_task(value["task_id"].as_str().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(task.child_policy, "deny");
        assert!(task.parent_task_id.is_none());
    }
}
