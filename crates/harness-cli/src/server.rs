use crate::accretion_api;
use crate::infra_report;
use crate::kernel_api;
use crate::views_api;
use agy_session::discovery::list_agy_sessions;
use agy_session::importer::import_agy_session;
use agy_session::models::{
    CanonicalMessage, CanonicalSession, ContentPart, PlanState, Role, SessionSource, ToolCall,
};
use agy_session::rules::load_system_rules;
use agy_session::storage::{load_session, save_session_redacted};
use axum::{
    extract::{Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use router::adapters::ToolDefinition;
use router::archive::{default_archive_path, WindowArchive};
use router::capability::{EmbedRequest, EmbedRole, RerankRequest};
use router::ledger::UsagePeriod;
use router::service::RouterService;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, Mutex, Notify};
use tools::gate::PermissionPolicy;
use tracing::{info, warn};

const INDEX_HTML: &str = include_str!("../ui/index.html");

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) router: RouterService,
    pub(crate) kernel: kernel::Kernel,
    pub(crate) api_token: Option<String>,
    pub(crate) default_workspace: PathBuf,
    pub(crate) default_policy: PermissionPolicy,
    pub(crate) sessions: Arc<Mutex<HashMap<String, CanonicalSession>>>,
    /// Serializes turn/resume creation in-process so guard checks
    /// and creates cannot interleave (B4/H11 defense in depth; the
    /// store transaction + single-instance lock are authoritative).
    pub(crate) command_lock: Arc<Mutex<()>>,
    /// Closed the moment a shutdown signal lands, before the
    /// http drain: both SSE surfaces (`/api/events/stream`,
    /// `/api/agent/events`) end their streams on it instead of
    /// holding axum's graceful drain open for their 3600s
    /// lifetime cap (rereview3 verdict 1).
    pub(crate) stream_shutdown: Arc<StreamShutdown>,
    /// Slice 3 [views] config (representation layer): enabled,
    /// bundle size cap, skin auto-apply, view token ttl.
    pub(crate) views_config: views_api::ViewsConfig,
}

/// Sticky shutdown flag for long-lived streams: `close` wakes
/// every current waiter and every future `wait_closed` returns
/// immediately, so a stream opened during the drain also ends
/// at once instead of re-pinning it.
#[derive(Default)]
pub(crate) struct StreamShutdown {
    closed: AtomicBool,
    notify: Notify,
}

impl StreamShutdown {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub(crate) async fn wait_closed(&self) {
        loop {
            // Register the waiter before checking the flag so a
            // close racing the check cannot be missed.
            let notified = self.notify.notified();
            tokio::pin!(notified);
            if notified.as_mut().enable() || self.is_closed() {
                return;
            }
            notified.await;
        }
    }
}

/// Consistent error body: {"error": {"code", "message"}} (lows).
/// Message is capped; callers redact before passing provider text.
pub(crate) fn error_body(code: &str, message: impl Into<String>) -> Value {
    let message: String = message.into().chars().take(500).collect();
    json!({ "error": { "code": code, "type": code, "message": message } })
}

/// A whitespace-only token is unset (M7): one normalization used by
/// bind refusal, auth checks, and state construction.
pub(crate) fn normalize_api_token(token: Option<String>) -> Option<String> {
    token
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

#[derive(Debug, Deserialize)]
struct ChatCompletionRequest {
    #[serde(default)]
    model: Option<String>,
    messages: Vec<OpenAiMessage>,
    #[serde(default)]
    tools: Option<Vec<Value>>,
    #[serde(default)]
    stream: Option<bool>,
    /// OpenAI `user` body field: fallback identity when the
    /// `x-harness-user` header is absent (see `resolve_caller_identity`).
    #[serde(default)]
    user: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OpenAiMessage {
    role: String,
    #[serde(default)]
    content: Value,
    #[serde(default)]
    tool_call_id: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<Value>>,
}

#[derive(Debug, Deserialize)]
struct UsageQuery {
    #[serde(default)]
    period: Option<String>,
    #[serde(default)]
    provider: Option<String>,
}

#[derive(Debug, Deserialize)]
struct QuotaActionRequest {
    provider: String,
    action: String, // "pause" | "resume" | "reset" | "set_quota"
    #[serde(default)]
    quota_type: Option<String>,
    #[serde(default)]
    limit: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct WorkspaceQuery {
    #[serde(default)]
    workspace: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LoadSessionRequest {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    workspace: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ProviderPinRequest {
    #[serde(default)]
    provider: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AgentTurnRequest {
    session_id: String,
    prompt: String,
    /// Per-turn provider pin. Absent = auto-pool; never stored globally.
    #[serde(default)]
    provider: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    turn_id: String,
    #[serde(default)]
    token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ApproveRequest {
    turn_id: String,
    decision: String, // "approve" | "always" | "deny"
}

#[derive(Debug, Deserialize)]
struct CancelRequest {
    turn_id: String,
}

pub(crate) fn check_auth_with_query(
    headers: &HeaderMap,
    query_token: Option<&str>,
    expected: &Option<String>,
) -> Result<(), Response> {
    let Some(token) = normalize_api_token(expected.clone()) else {
        return Ok(());
    };
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let header_tok = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .unwrap_or("");
    let provided = if !header_tok.is_empty() {
        header_tok
    } else {
        query_token.unwrap_or("")
    };

    if provided == token {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(error_body(
                "authentication_error",
                "Invalid or missing Bearer token",
            )),
        )
            .into_response())
    }
}

pub(crate) fn check_auth(headers: &HeaderMap, expected: &Option<String>) -> Result<(), Response> {
    check_auth_with_query(headers, None, expected)
}

fn extract_content_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|p| {
                if p.get("type").and_then(|t| t.as_str()) == Some("text") {
                    p.get("text")
                        .and_then(|t| t.as_str())
                        .map(|s| s.to_string())
                } else {
                    p.as_str().map(|s| s.to_string())
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Split an OpenAI-style message `content` value into canonical content
/// parts, in order. Text parts pass through verbatim; `image_url` parts
/// keep their url exactly as sent (usually a data: url — the bytes go
/// through untouched). Any other part type (input_audio, file, ...) has no
/// canonical form yet and is dropped, same as before: previously every
/// non-text part was dropped.
fn extract_content_parts(val: &Value) -> Vec<ContentPart> {
    match val {
        Value::String(s) => {
            if s.is_empty() {
                Vec::new()
            } else {
                vec![ContentPart::Text { text: s.clone() }]
            }
        }
        Value::Array(parts) => parts
            .iter()
            .filter_map(|p| match p.get("type").and_then(|t| t.as_str()) {
                Some("text") => p
                    .get("text")
                    .and_then(|t| t.as_str())
                    .map(|s| ContentPart::Text {
                        text: s.to_string(),
                    }),
                Some("image_url") => p
                    .get("image_url")
                    .and_then(|u| u.get("url"))
                    .and_then(|u| u.as_str())
                    .filter(|u| !u.is_empty())
                    .map(|u| ContentPart::ImageUrl { url: u.to_string() }),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

const MAX_IDENTITY_CHARS: usize = 128;

/// Trim, truncate to 128 chars, empty-after-trim falls back to `default`.
/// A too-long identity must never fail an inference call.
fn normalize_identity(raw: Option<&str>, default: &str) -> String {
    let trimmed = raw.unwrap_or("").trim();
    if trimmed.is_empty() {
        return default.to_string();
    }
    trimmed.chars().take(MAX_IDENTITY_CHARS).collect()
}

/// Local-first override, resolved in exactly one place
/// (`handle_chat_completions`). Contract: `x-harness-routing:
/// local-first|cloud-first` header overrides per-caller config and
/// global `ollama_first` for this request. Harness autopick is the
/// mechanism; caller classes (decision/chat/tool) are parked
/// (oz, dec 16 2026) — casu-deck auto-picks cloud or lets harness
/// autopick. Accounting identity stays `x-harness-client`/
/// `x-harness-user`; local-model ledger rows are zero-cost with
/// that caller label.
fn resolve_routing_override(headers: &HeaderMap) -> Option<bool> {
    headers
        .get("x-harness-routing")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| match v.trim().to_ascii_lowercase().as_str() {
            "local-first" | "local_first" | "local" => Some(true),
            "cloud-first" | "cloud_first" | "cloud" => Some(false),
            _ => None,
        })
}

/// Caller identity, resolved in exactly one place (`handle_chat_completions`).
/// Precedence: `x-harness-user` header > body `user` > `"anonymous"`;
/// `x-harness-client` header > `"http"`. Identity is attribution, not
/// authentication — anyone who can reach the harness can claim any value;
/// per-caller quotas would need auth first and are explicitly out of scope.
/// Lane override: `x-harness-lane: child|routine|root`.
fn resolve_lane(headers: &HeaderMap) -> Option<String> {
    headers.get("x-harness-lane").and_then(|v| v.to_str().ok())
        .and_then(|v| match v.trim().to_ascii_lowercase().as_str() {
            "child" | "routine" => Some("child".to_string()),
            "root" => Some("root".to_string()),
            _ => None,
        })
}

fn resolve_caller_identity(headers: &HeaderMap, body_user: Option<&str>) -> (String, String) {
    let client = normalize_identity(
        headers
            .get("x-harness-client")
            .and_then(|v| v.to_str().ok()),
        "http",
    );
    let header_user = headers
        .get("x-harness-user")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let user = match header_user {
        Some(h) => normalize_identity(Some(h), "anonymous"),
        None => normalize_identity(body_user, "anonymous"),
    };
    (client, user)
}

fn convert_tools(raw_tools: Option<Vec<Value>>) -> Vec<ToolDefinition> {
    let Some(arr) = raw_tools else {
        return Vec::new();
    };
    arr.into_iter()
        .filter_map(|t| {
            let func = t.get("function").unwrap_or(&t);
            let name = func.get("name")?.as_str()?.to_string();
            let description = func
                .get("description")
                .and_then(|d| d.as_str())
                .unwrap_or("")
                .to_string();
            let parameters = func
                .get("parameters")
                .cloned()
                .unwrap_or_else(|| json!({"type": "object", "properties": {}}));
            Some(ToolDefinition {
                name,
                description,
                parameters,
            })
        })
        .collect()
}

async fn handle_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

/// Unauthenticated liveness (rereview2 verdict 6): status only.
/// No kernel internals (boot_id, counts, heartbeats, recovery),
/// no router entries, no provider/ollama detail — that lives on
/// the authenticated detail surfaces (`/api/health`,
/// `/api/kernel/health`). A closed kernel is 503, never a
/// 200 that naive probes read as healthy.
async fn handle_health(State(state): State<AppState>) -> Response {
    if state.kernel.is_closed() {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "ok": false, "status": "closed" })),
        )
            .into_response()
    } else {
        Json(json!({ "ok": true, "status": "ok" })).into_response()
    }
}

/// Authenticated health detail (the body `/health` used to leak
/// unauthenticated): router providers/ollama/quotas + kernel
/// health. Same auth as every other `/api/*` surface; closed
/// kernel still reports 503 with the detail attached.
async fn handle_health_detail(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let r = &state.router;
    let ollama = r.ollama_liveness().await;
    let readiness = r.provider_readiness();
    let reported = r.reported_quotas();
    let quotas = r
        .ledger()
        .quota_statuses_with_reported(&readiness, &reported);

    let providers: Vec<Value> = r
        .config()
        .pool
        .iter()
        .map(|entry| {
            let q = quotas.iter().find(|qs| qs.provider == entry.name);
            json!({
                "name": entry.name,
                "protocol": entry.protocol,
                "priority": entry.priority,
                "configured": entry.is_configured(),
                "model_pin": if entry.model.is_empty() { Value::Null } else { json!(entry.model) },
                "in_rotation": q.map(|x| x.in_rotation).unwrap_or(false),
                "paused": q.map(|x| x.paused).unwrap_or(false),
                "cooling_down": q.map(|x| x.cooling_down).unwrap_or(false),
            })
        })
        .collect();

    let kernel_closed = state.kernel.is_closed();
    (
        if kernel_closed {
            StatusCode::SERVICE_UNAVAILABLE
        } else {
            StatusCode::OK
        },
        Json(json!({
            "ok": !kernel_closed,
            "status": if kernel_closed { "closed" } else { "ok" },
            "kernel": state.kernel.owner_store().redactor().redact_value(&state.kernel.health()),
            "service": "343-harness",
            "ollama_first": r.config().routing.ollama_first,
            "active_inferences": r.active_inferences(),
            "ollama": ollama,
            "providers": providers,
        })),
    )
        .into_response()
}

async fn handle_models(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }

    let models = state.router.list_models().await;
    let now = Utc::now().timestamp();

    let data: Vec<Value> = models
        .into_iter()
        .map(|m| {
            json!({
                "id": m.id,
                "object": "model",
                "created": now,
                "owned_by": m.provider,
                "protocol": m.protocol,
                "context_length": m.context_length,
                "supports_tools": m.supports_tools,
                "supports_vision": m.supports_vision,
                "pricing": {
                    "input_per_1m_usd": m.input_cost_per_m,
                    "output_per_1m_usd": m.output_cost_per_m,
                    "source": m.pricing_source,
                }
            })
        })
        .collect();

    Json(json!({
        "object": "list",
        "data": data,
    }))
    .into_response()
}

/// `GET /api/models/grouped`: chat models in provider-family
/// sections for the selector (oz 2026-12-22). Authenticated like
/// every `/api/*`; view sessions reach it with the read capability
/// (views_api::classify) through the shell, which passes sections
/// to the chat view — the view never fetches or holds a token.
async fn handle_models_grouped(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    Json(state.router.grouped_models().await).into_response()
}

async fn handle_usage(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<UsageQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }

    let r = &state.router;
    let period = match UsagePeriod::parse(q.period.as_deref()) {
        Ok(p) => p,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": { "code": "invalid_period", "type": "invalid_period", "message": msg },
                    "accepted_values": ["daily", "monthly", "all-time"],
                })),
            )
                .into_response();
        }
    };
    let daily = r.ledger().daily_summary(q.provider.as_deref());
    let monthly = r.ledger().monthly_summary();
    let stats = r.ledger().compute_stats_for_period(period);

    Json(json!({
        "period": period.as_str(),
        "totals": {
            "total_calls": stats.total_calls,
            "calls_today": stats.calls_today,
            "total_tokens": stats.total_tokens,
            "tokens_today": stats.tokens_today,
            "total_estimated_cost_usd": stats.total_estimated_cost_usd,
            "cost_today_usd": stats.cost_today,
        },
        "by_provider": stats.by_provider,
        "by_model": stats.by_model,
        "by_caller": stats.by_caller,
        "daily": daily,
        "monthly": monthly,
        "notes": "error rows carry 0 tokens; daily covers today only; by_* views are scoped by ?period= (daily, monthly, all-time; default all-time).",
    }))
    .into_response()
}

async fn handle_quota(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }

    let r = &state.router;
    let readiness = r.provider_readiness();
    // The partial build collected rate-limit snapshots in
    // `last_rate_limits` but /quota called `quota_statuses()` (empty map),
    // so nothing provider-reported ever surfaced. Wire the real map through,
    // plus the OpenRouter key-endpoint counter (60s cache, best-effort).
    let mut reported = r.reported_quotas();
    if let Some(or_quota) = r.refresh_openrouter_key_quota().await {
        reported.insert("openrouter".to_string(), or_quota);
    }
    let statuses = r
        .ledger()
        .quota_statuses_with_reported(&readiness, &reported);

    Json(json!({
        "quotas": statuses,
    }))
    .into_response()
}

async fn handle_quota_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<QuotaActionRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }

    let r = &state.router;
    match req.action.as_str() {
        "pause" => {
            r.ledger().pause(&req.provider);
            Json(json!({ "ok": true, "provider": req.provider, "action": "paused" }))
                .into_response()
        }
        "resume" => {
            r.ledger().resume(&req.provider);
            Json(json!({ "ok": true, "provider": req.provider, "action": "resumed" }))
                .into_response()
        }
        "reset" => {
            r.ledger().reset_cooldown(&req.provider);
            Json(json!({ "ok": true, "provider": req.provider, "action": "cooldown_reset" }))
                .into_response()
        }
        "set_quota" => {
            let qt = req.quota_type.as_deref().unwrap_or("daily_tokens");
            let lim = req.limit.unwrap_or(0);
            let ok = r.ledger().set_quota(&req.provider, qt, lim);
            Json(json!({ "ok": ok, "provider": req.provider, "quota_type": qt, "limit": lim }))
                .into_response()
        }
        other => (
            StatusCode::BAD_REQUEST,
            Json(error_body(
                "invalid_quota_action",
                format!("Unknown quota action '{}'", other),
            )),
        )
            .into_response(),
    }
}

async fn handle_list_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<WorkspaceQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }

    let ws = q
        .workspace
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| state.default_workspace.clone());

    let sessions = list_agy_sessions(Some(&ws));
    Json(json!({
        "workspace": ws.display().to_string(),
        "sessions": sessions,
    }))
    .into_response()
}

async fn handle_load_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<LoadSessionRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }

    let ws = req
        .workspace
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| state.default_workspace.clone());

    let session = match req.session_id.filter(|s| !s.trim().is_empty()) {
        Some(sid) => {
            // M12: checkpoint sync first (restart mid-turn:
            // cache/file are stale), then cache, storage, import.
            if let Some(synced) = kernel_api::sync_session_from_checkpoint(&state, &sid).await {
                synced
            } else if let Some(s) = state.sessions.lock().await.get(&sid).cloned() {
                s
            } else {
                match load_session(&ws, &sid).or_else(|_| import_agy_session(&sid, &ws)) {
                    Ok(loaded) => {
                        let ledger = state.router.ledger();
                        let _ = save_session_redacted(&loaded, &|text| ledger.redact_text(text));
                        loaded
                    }
                    Err(e) => {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(error_body(
                                "session_load_failed",
                                crate::kernel_api::cap_text(&e.to_string(), 500),
                            )),
                        )
                            .into_response();
                    }
                }
            }
        }
        None => {
            let (system_prompt, active_skills) = load_system_rules(&ws);
            CanonicalSession {
                session_id: format!("sess_{}", uuid::Uuid::new_v4()),
                source: SessionSource::Native,
                workspace_root: ws.clone(),
                created_at: Utc::now().to_rfc3339(),
                updated_at: Utc::now().to_rfc3339(),
                system_prompt,
                active_skills,
                plan_state: PlanState::default(),
                messages: Vec::new(),
                provider_events: Vec::new(),
            }
        }
    };

    state
        .sessions
        .lock()
        .await
        .insert(session.session_id.clone(), session.clone());

    Json(session).into_response()
}

async fn handle_list_files(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<WorkspaceQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }

    let ws = q
        .workspace
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| state.default_workspace.clone());

    let mut files = Vec::new();
    collect_workspace_files(&ws, &ws, 0, 4, 250, &mut files);
    Json(json!({ "files": files })).into_response()
}

fn collect_workspace_files(
    root: &Path,
    dir: &Path,
    depth: usize,
    max_depth: usize,
    limit: usize,
    out: &mut Vec<String>,
) {
    if depth > max_depth || out.len() >= limit {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= limit {
            break;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".git" || name == "target" || name == "node_modules" || name == ".harness" {
            continue;
        }
        if path.is_dir() {
            // Secret-like dirs are not descended: autocomplete must
            // not name secret files (rereview2 @file residual).
            if tools::path_safety::resolved_path_is_secret_like(
                root,
                &name,
                &path.canonicalize().unwrap_or_else(|_| path.clone()),
            ) {
                continue;
            }
            collect_workspace_files(root, &path, depth + 1, max_depth, limit, out);
        } else if path.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                let rel = rel.to_string_lossy().replace('\\', "/");
                if tools::path_safety::resolved_path_is_secret_like(
                    root,
                    &rel,
                    &path.canonicalize().unwrap_or_else(|_| path.clone()),
                ) || tools::path_safety::is_hardlink_to_secret(root, &path)
                {
                    continue;
                }
                out.push(rel);
            }
        }
    }
}

async fn handle_pin_provider(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ProviderPinRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let pin = req
        .provider
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    // Validate against pool entry names and provider families
    // (case-insensitive, matching infer's pin check): an unknown
    // pin used to return ok:true and then 502 every stateless chat
    // until unpinned. A family pin ("gemini") round-robins across
    // the family's entries (oz 2026-12-22).
    let pin = match pin {
        Some(name) => {
            let config = state.router.config();
            let known: Vec<String> = config
                .pool
                .iter()
                .map(|entry| entry.name.clone())
                .collect();
            let families = config.provider_families();
            if let Some(entry) = known.iter().find(|entry| entry.eq_ignore_ascii_case(&name)) {
                // An exact entry that is also its family name
                // ("gemini" among gemini-2…) pins the family: the
                // selector presents one section, accounts rotate.
                if families
                    .iter()
                    .any(|family| family.eq_ignore_ascii_case(&name))
                    && config.family_entries(&name).len() > 1
                {
                    Some(name.to_ascii_lowercase())
                } else {
                    Some(entry.clone())
                }
            } else if let Some(family) = families
                .iter()
                .find(|family| family.eq_ignore_ascii_case(&name))
            {
                Some(family.clone())
            } else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "ok": false,
                        "error": {
                            "code": "unknown_provider",
                            "type": "unknown_provider",
                            "message": format!("unknown provider '{}'", name),
                        },
                        "known_providers": known,
                        "known_families": families,
                        "scope": "stateless_chat",
                    })),
                )
                    .into_response();
            }
        }
        None => None,
    };
    state.router.set_stateless_pin(pin.clone());
    Json(json!({
        "ok": true,
        "pinned": pin,
        "scope": "stateless_chat",
        "message": "pin applies only to stateless /v1/chat/completions requests; agent turns take a per-turn provider and are unaffected"
    }))
    .into_response()
}

async fn handle_chat_completions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ChatCompletionRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }

    // Caller identity, resolved in exactly one place (see
    // `resolve_caller_identity`): header > body `user` > "anonymous".
    let (client_name, user_name) = resolve_caller_identity(&headers, req.user.as_deref());
    let local_first_override = resolve_routing_override(&headers);
    let lane = resolve_lane(&headers);

    let mut system_parts = Vec::new();
    let mut canonical_msgs = Vec::new();
    let now_rfc = Utc::now().to_rfc3339();

    for (idx, m) in req.messages.into_iter().enumerate() {
        let text = extract_content_string(&m.content);
        let parts = extract_content_parts(&m.content);
        match m.role.as_str() {
            "system" => {
                if !text.is_empty() {
                    system_parts.push(text);
                }
            }
            "user" => canonical_msgs.push(CanonicalMessage {
                id: format!("req_{}", idx),
                role: Role::User,
                content: text,
                parts: parts.clone(),
                tool_calls: Vec::new(),
                tool_call_id: None,
                timestamp: now_rfc.clone(),
                provider_entry: None,
            }),
            "assistant" => {
                let tcs: Vec<ToolCall> = m
                    .tool_calls
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|tc| {
                        let id = tc.get("id")?.as_str()?.to_string();
                        let func = tc.get("function")?;
                        let name = func.get("name")?.as_str()?.to_string();
                        let args_val = match func.get("arguments") {
                            Some(Value::String(s)) => {
                                serde_json::from_str(s).unwrap_or(Value::Null)
                            }
                            Some(other) => other.clone(),
                            None => Value::Null,
                        };
                        Some(ToolCall {
                            id,
                            name,
                            arguments_json: args_val,
                            thought_signature: None,
                        })
                    })
                    .collect();
                canonical_msgs.push(CanonicalMessage {
                    id: format!("req_{}", idx),
                    role: Role::Assistant,
                    content: text,
                    parts: parts.clone(),
                    tool_calls: tcs,
                    tool_call_id: None,
                    timestamp: now_rfc.clone(),
                    provider_entry: None,
                });
            }
            "tool" => canonical_msgs.push(CanonicalMessage {
                id: format!("req_{}", idx),
                role: Role::Tool,
                content: text,
                parts: parts.clone(),
                tool_calls: Vec::new(),
                tool_call_id: m.tool_call_id,
                timestamp: now_rfc.clone(),
                provider_entry: None,
            }),
            _ => {}
        }
    }

    let system_prompt = system_parts.join("\n\n");
    let tools = convert_tools(req.tools);

    let result = state
        .router
        .complete_stateless_chat_lane(
            req.model.as_deref(),
            &system_prompt,
            canonical_msgs,
            tools,
            &client_name,
            &user_name,
            local_first_override,
            lane,
        )
        .await;

    match result {
        Ok(routed) => {
            // Behaviour change (brief §7 step 3): the response `model`
            // echoes the *served* model, not the requested one — that is
            // what an OpenAI-compatible client expects `model` to mean,
            // and it is how a caller sees a substitution without reading
            // /usage. Falls back to the requested id when the provider
            // did not echo one.
            let response_model = routed
                .served_model
                .clone()
                .unwrap_or_else(|| routed.model.clone());
            let completion_id = format!("chatcmpl-{}", uuid::Uuid::new_v4());
            let created = Utc::now().timestamp();
            let total_tokens = routed.prompt_tokens + routed.completion_tokens;

            let tool_calls_json: Option<Vec<Value>> = if routed.response.tool_calls.is_empty() {
                None
            } else {
                Some(
                    routed
                        .response
                        .tool_calls
                        .iter()
                        .map(|tc| {
                            json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": tc.arguments_json.to_string(),
                                }
                            })
                        })
                        .collect(),
                )
            };

            let finish_reason = if tool_calls_json.is_some() {
                "tool_calls"
            } else {
                "stop"
            };

            if req.stream.unwrap_or(false) {
                let mut delta = json!({
                    "role": "assistant",
                    "content": routed.response.content,
                });
                if let Some(tcs) = tool_calls_json {
                    delta["tool_calls"] = json!(tcs);
                }

                let chunk1 = json!({
                    "id": completion_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": response_model,
                    "choices": [{
                        "index": 0,
                        "delta": delta,
                        "finish_reason": Value::Null
                    }]
                });
                let chunk2 = json!({
                    "id": completion_id,
                    "object": "chat.completion.chunk",
                    "created": created,
                    "model": response_model,
                    "choices": [{
                        "index": 0,
                        "delta": {},
                        "finish_reason": finish_reason
                    }],
                    "usage": {
                        "prompt_tokens": routed.prompt_tokens,
                        "completion_tokens": routed.completion_tokens,
                        "total_tokens": total_tokens
                    }
                });

                let sse_body = format!("data: {}\n\ndata: {}\n\ndata: [DONE]\n\n", chunk1, chunk2);
                let mut resp = (StatusCode::OK, sse_body).into_response();
                resp.headers_mut().insert(
                    "content-type",
                    HeaderValue::from_static("text/event-stream"),
                );
                attach_harness_headers(
                    &mut resp,
                    &routed.provider_entry,
                    &response_model,
                    &routed.key_alias,
                );
                return resp;
            }

            let mut msg_obj = json!({
                "role": "assistant",
                "content": routed.response.content,
            });
            if let Some(tcs) = tool_calls_json {
                msg_obj["tool_calls"] = json!(tcs);
            }

            let body = json!({
                "id": completion_id,
                "object": "chat.completion",
                "created": created,
                "model": response_model,
                "choices": [{
                    "index": 0,
                    "message": msg_obj,
                    "finish_reason": finish_reason
                }],
                "usage": {
                    "prompt_tokens": routed.prompt_tokens,
                    "completion_tokens": routed.completion_tokens,
                    "total_tokens": total_tokens
                }
            });

            let mut resp = Json(body).into_response();
            attach_harness_headers(
                &mut resp,
                &routed.provider_entry,
                &response_model,
                &routed.key_alias,
            );
            resp
        }
        Err(e) => {
            // M3: redact + cap provider error text before it is
            // logged or returned; an auth error echoing the
            // presented key must not persist or replay.
            let detail = state.router.ledger().redact_error_text(&e.to_string());
            warn!("[serve] Inference failed: {}", detail);
            (
                StatusCode::BAD_GATEWAY,
                Json(error_body("upstream_error", detail)),
            )
                .into_response()
        }
    }
}


#[derive(Debug, Deserialize)]
struct EmbeddingsRequest {
    input: Value,
    #[serde(default)] model: Option<String>,
    #[serde(default)] provider: Option<String>,
    #[serde(default)] role: Option<String>,
    #[serde(default)] dimensions: Option<usize>,
    #[serde(default)] user: Option<String>,
}

async fn handle_embeddings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EmbeddingsRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) { return resp; }
    let (client_name, user_name) = resolve_caller_identity(&headers, req.user.as_deref());
    let texts: Vec<String> = match &req.input {
        Value::String(s) => vec![s.clone()],
        Value::Array(arr) => arr.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect(),
        _ => Vec::new(),
    };
    if texts.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({
            "error": {"message": "input must be a string or array of strings", "type": "invalid_request"}
        }))).into_response();
    }
    let embed_req = EmbedRequest {
        texts,
        role: EmbedRole::parse(req.role.as_deref()),
        dimensions: req.dimensions,
        model: req.model.clone(),
    };
    match state.router.embed(&embed_req, req.provider.as_deref(), &client_name, &user_name).await {
        Ok(routed) => {
            let data: Vec<Value> = routed.response.vectors.iter().enumerate().map(|(i, v)| json!({
                "object": "embedding", "index": i, "embedding": v,
            })).collect();
            let tokens = routed.response.input_tokens.unwrap_or(0);
            let body = json!({
                "object": "list", "data": data,
                "model": routed.response.model,
                "dimensions": routed.response.dimensions,
                "usage": {"prompt_tokens": tokens, "total_tokens": tokens},
            });
            let mut resp = Json(body).into_response();
            attach_harness_headers(&mut resp, &routed.provider_entry, &routed.response.model, &routed.key_alias);
            resp
        }
        Err(e) => {
            warn!("[serve] embed failed: {}", e);
            (StatusCode::BAD_GATEWAY, Json(json!({
                "error": {"message": e.to_string(), "type": "upstream_error"}
            }))).into_response()
        }
    }
}

#[derive(Debug, Deserialize)]
struct RerankHttpRequest {
    query: String,
    documents: Vec<String>,
    #[serde(default)] model: Option<String>,
    #[serde(default)] provider: Option<String>,
    #[serde(default)] top_n: Option<usize>,
    #[serde(default)] user: Option<String>,
}

async fn handle_rerank(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RerankHttpRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) { return resp; }
    let (client_name, user_name) = resolve_caller_identity(&headers, req.user.as_deref());
    if req.documents.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({
            "error": {"message": "documents must be non-empty", "type": "invalid_request"}
        }))).into_response();
    }
    let rerank_req = RerankRequest {
        query: req.query.clone(),
        documents: req.documents.clone(),
        top_n: req.top_n,
        model: req.model.clone(),
    };
    match state.router.rerank(&rerank_req, req.provider.as_deref(), &client_name, &user_name).await {
        Ok(routed) => {
            let body = json!({
                "results": routed.response.results,
                "model": routed.response.model,
            });
            let mut resp = Json(body).into_response();
            attach_harness_headers(&mut resp, &routed.provider_entry, &routed.response.model, &routed.key_alias);
            resp
        }
        Err(e) => {
            warn!("[serve] rerank failed: {}", e);
            (StatusCode::BAD_GATEWAY, Json(json!({
                "error": {"message": e.to_string(), "type": "upstream_error"}
            }))).into_response()
        }
    }
}

fn attach_harness_headers(resp: &mut Response, provider: &str, model: &str, key_alias: &str) {
    if let Ok(v) = HeaderValue::from_str(provider) {
        resp.headers_mut().insert("x-harness-provider", v);
    }
    if let Ok(v) = HeaderValue::from_str(model) {
        resp.headers_mut().insert("x-harness-model", v);
    }
    if let Ok(v) = HeaderValue::from_str(key_alias) {
        resp.headers_mut().insert("x-harness-key", v);
    }
}

/// Request logging: one line at start, one at end (method, path,
/// status, duration). The start line is the point — a request that
/// never finishes (the dec 19 wedge) is visible as a start with no
/// matching end. No headers, no bodies.
async fn log_requests(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    info!("[http] -> {} {}", method, path);
    let started = std::time::Instant::now();
    let resp = next.run(req).await;
    let dur_ms = started.elapsed().as_millis();
    if resp.status().is_server_error() || resp.status().is_client_error() {
        warn!(
            "[http] <- {} {} {} dur_ms={}",
            method,
            path,
            resp.status().as_u16(),
            dur_ms
        );
    } else {
        info!(
            "[http] <- {} {} {} dur_ms={}",
            method,
            path,
            resp.status().as_u16(),
            dur_ms
        );
    }
    resp
}

/// Resolve a bind host spelling to a socket address (M7):
/// `localhost` and `::1` work, `127.x` must actually parse as a
/// loopback ip (no `127.evil.example` prefix trick), other names
/// resolve through DNS. Failures name the host clearly.
pub(crate) fn resolve_bind_addr(host: &str, port: u16) -> anyhow::Result<SocketAddr> {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| anyhow::anyhow!("cannot resolve bind host '{}': {}", host, e))?;
    addrs
        .next()
        .ok_or_else(|| anyhow::anyhow!("cannot resolve bind host '{}': no addresses", host))
}

/// Bind refusal (M7): a whitespace-only token is unset, so a
/// non-loopback bind with one refuses exactly like no token.
pub(crate) fn validate_bind(
    host: &str,
    port: u16,
    api_token: Option<&str>,
    allow_insecure: bool,
) -> anyhow::Result<SocketAddr> {
    let addr = resolve_bind_addr(host, port)?;
    let token_set = normalize_api_token(api_token.map(|t| t.to_string())).is_some();
    if !addr.ip().is_loopback() && !token_set && !allow_insecure {
        anyhow::bail!(
            "refusing to bind non-loopback host {} ({}) without an api token; set --token or pass --allow-insecure-local-network explicitly",
            host,
            addr
        );
    }
    Ok(addr)
}

/// Which OS signal asked the daemon to stop (rereview2
/// verdict 1). systemd stop sends SIGTERM, a terminal sends
/// SIGINT (ctrl-c); both must reach the same awaited kernel
/// shutdown. Listening only for ctrl-c made graceful shutdown
/// unreachable in the actual deploy shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShutdownSignal {
    Interrupt,
    Terminate,
}

impl ShutdownSignal {
    pub(crate) fn name(self) -> &'static str {
        match self {
            ShutdownSignal::Interrupt => "SIGINT",
            ShutdownSignal::Terminate => "SIGTERM",
        }
    }

    /// Exit code for the second-signal force exit: the shell
    /// convention 128 + signal number, so a forced stop is
    /// distinguishable from a graceful rc=0 in the journal.
    pub(crate) fn force_exit_code(self) -> i32 {
        match self {
            ShutdownSignal::Interrupt => 130,
            ShutdownSignal::Terminate => 143,
        }
    }
}

/// Bounded http drain after the first shutdown signal
/// (rereview3 verdict 1): SSE streams are closed first, so
/// this only bounds genuinely stuck non-SSE requests, whose
/// connections are dropped when it expires.
pub(crate) const HTTP_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Outer guard around the awaited kernel shutdown, whose own
/// budget is `kernel::kernel::SHUTDOWN_TIMEOUT` (15s). The
/// guard exists so total stop stays bounded even if kernel
/// shutdown wedges past its budget (e.g. lock contention):
/// worst case drain 5s + guard 20s = 25s, inside the
/// documented systemd `TimeoutStopSec=30` and well under the
/// 90s systemd default.
pub(crate) const KERNEL_SHUTDOWN_GUARD: Duration = Duration::from_secs(20);

/// First of the two signal futures to resolve wins. Factored
/// generic over the futures so the selection is testable
/// deterministically without raising real signals in-process.
#[cfg(test)]
pub(crate) async fn first_shutdown_signal<I, T>(interrupt: I, terminate: T) -> ShutdownSignal
where
    I: std::future::Future<Output = ()>,
    T: std::future::Future<Output = ()>,
{
    tokio::select! {
        _ = interrupt => ShutdownSignal::Interrupt,
        _ = terminate => ShutdownSignal::Terminate,
    }
}

/// Registered SIGINT/SIGTERM streams. Registration happens
/// before the kernel is built/started (main serve/ui arms),
/// so a signal in the startup window is queued by the tokio
/// signal driver and acted on by `run_server` instead of
/// default-killing the process mid-startup (rereview3
/// verdict 1). `next` is callable repeatedly: first call is
/// the graceful stop, second is the force exit. A stream
/// that fails to register degrades with a loud log, never a
/// silent hang or a panic; with no unix streams at all it
/// falls back to ctrl-c.
pub(crate) struct ShutdownSignals {
    #[cfg(unix)]
    interrupt: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    terminate: Option<tokio::signal::unix::Signal>,
}

impl ShutdownSignals {
    pub(crate) fn register() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let interrupt = match signal(SignalKind::interrupt()) {
                Ok(s) => Some(s),
                Err(e) => {
                    warn!("could not register SIGINT handler ({e})");
                    None
                }
            };
            let terminate = match signal(SignalKind::terminate()) {
                Ok(s) => Some(s),
                Err(e) => {
                    warn!("could not register SIGTERM handler ({e}); ctrl-c only");
                    None
                }
            };
            Self {
                interrupt,
                terminate,
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    pub(crate) async fn next(&mut self) -> ShutdownSignal {
        #[cfg(unix)]
        {
            match (&mut self.interrupt, &mut self.terminate) {
                (Some(interrupt), Some(terminate)) => {
                    return tokio::select! {
                        _ = interrupt.recv() => ShutdownSignal::Interrupt,
                        _ = terminate.recv() => ShutdownSignal::Terminate,
                    };
                }
                (Some(interrupt), None) => {
                    let _ = interrupt.recv().await;
                    return ShutdownSignal::Interrupt;
                }
                (None, Some(terminate)) => {
                    let _ = terminate.recv().await;
                    return ShutdownSignal::Terminate;
                }
                (None, None) => {}
            }
        }
        let _ = tokio::signal::ctrl_c().await;
        ShutdownSignal::Interrupt
    }
}

/// Run `shutdown` once `signal` resolves, handing it which
/// signal fired. Test seam proving signal→kernel-shutdown
/// invocation with injected futures instead of by killing a
/// test process (production sequence: `shutdown_signal_task`).
#[cfg(test)]
pub(crate) async fn shutdown_after_signal<S, F, Fut, R>(signal: S, shutdown: F) -> R
where
    S: std::future::Future<Output = ShutdownSignal>,
    F: FnOnce(ShutdownSignal) -> Fut,
    Fut: std::future::Future<Output = R>,
{
    let fired = signal.await;
    shutdown(fired).await
}

/// The shutdown sequence on signals, factored over a channel
/// so it is unit-testable without raising real signals: the
/// first signal records itself, closes the SSE streams
/// first, then triggers axum's graceful http stop; a second
/// signal force-exits immediately (the operator/systemd
/// escape hatch when graceful shutdown wedges — previously
/// swallowed by the unbounded drain, rereview3 verdict 1).
/// Production feeds the channel from pre-registered
/// `ShutdownSignals` and passes `std::process::exit` as
/// `force_exit`.
pub(crate) async fn shutdown_signal_task<E>(
    mut signals: mpsc::Receiver<ShutdownSignal>,
    stream_shutdown: Arc<StreamShutdown>,
    fired: Arc<std::sync::Mutex<Option<ShutdownSignal>>>,
    http_stop: oneshot::Sender<()>,
    force_exit: E,
) where
    E: FnOnce(ShutdownSignal),
{
    let Some(sig) = signals.recv().await else {
        return;
    };
    *fired.lock().unwrap_or_else(|e| e.into_inner()) = Some(sig);
    info!(
        "received {}; closing sse streams, stopping http server, then awaited kernel shutdown (second signal force-exits)",
        sig.name()
    );
    // SSE first: ending both stream surfaces is what lets
    // the graceful http drain finish at all.
    stream_shutdown.close();
    let _ = http_stop.send(());
    if let Some(second) = signals.recv().await {
        warn!(
            "received second {}; force-exiting now (graceful shutdown abandoned)",
            second.name()
        );
        force_exit(second);
    }
}

/// How the bounded http drain ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServeOutcome {
    /// Server stopped on its own / drained within the bound.
    Stopped,
    /// Drain bound expired after the shutdown signal; the
    /// serve future was dropped (connections cut) so kernel
    /// shutdown can still run inside the stop budget.
    DrainTimedOut,
}

/// Run the axum serve future, bounding only the drain that
/// follows the shutdown signal (`stream_shutdown` closing):
/// before any signal the server runs unbounded, after it the
/// drain gets `drain_timeout` and no more.
pub(crate) async fn serve_with_bounded_drain<F>(
    serve: F,
    stream_shutdown: Arc<StreamShutdown>,
    drain_timeout: Duration,
) -> std::io::Result<ServeOutcome>
where
    F: std::future::Future<Output = std::io::Result<()>>,
{
    tokio::pin!(serve);
    let drain_deadline = async {
        stream_shutdown.wait_closed().await;
        tokio::time::sleep(drain_timeout).await;
    };
    tokio::pin!(drain_deadline);
    tokio::select! {
        result = &mut serve => result.map(|()| ServeOutcome::Stopped),
        _ = &mut drain_deadline => Ok(ServeOutcome::DrainTimedOut),
    }
}

#[derive(Debug, Deserialize)]
struct ArchiveSessionQuery { #[serde(default)] session_id: Option<String> }
#[derive(Debug, Deserialize)]
struct ArchiveWindowQuery { #[serde(default)] window_id: Option<String> }
#[derive(Debug, Deserialize)]
struct ArchiveSearchQuery {
    #[serde(default)] value: Option<String>,
    #[serde(default)] kind: Option<String>,
}
#[derive(Debug, Deserialize)]
struct ArchiveForgetRequest { needle: String }

fn archive_envelope(state: &str, data: Value) -> Value {
    json!({
        "state": state,
        "source": "343-harness window archive (sqlite, hot tier)",
        "fetched_at": Utc::now().to_rfc3339(),
        "data": data,
    })
}

async fn open_archive(state: &AppState) -> Result<WindowArchive, Response> {
    let (enabled, path) = {
        let config = state.router.config();
        (config.routing.archive_enabled, config.routing.archive_path.clone())
    };
    if !enabled {
        return Err((StatusCode::SERVICE_UNAVAILABLE, Json(archive_envelope(
            "unavailable", json!({ "error": "window archive disabled in routing config" })))).into_response());
    }
    let path = if path.is_empty() { default_archive_path() } else { PathBuf::from(path) };
    WindowArchive::open(&path).map_err(|e| {
        (StatusCode::SERVICE_UNAVAILABLE, Json(archive_envelope(
            "unavailable", json!({ "error": format!("window archive open failed: {e:#}") })))).into_response()
    })
}

fn archive_err(e: anyhow::Error) -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, Json(archive_envelope(
        "unavailable", json!({ "error": format!("{e:#}") })))).into_response()
}

async fn handle_archive_windows(State(state): State<AppState>, headers: HeaderMap,
    Query(q): Query<ArchiveSessionQuery>) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) { return resp; }
    let Some(session_id) = q.session_id.filter(|s| !s.trim().is_empty()) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "session_id required" }))).into_response();
    };
    let archive = match open_archive(&state).await { Ok(a) => a, Err(r) => return r };
    match archive.list_windows(&session_id) {
        // metadata only: verbatim messages_json stays behind
        // read_window drill-down; partial is named, not hidden.
        Ok(windows) => {
            let state_name = if windows.is_empty() { "empty" } else { "partial" };
            let data: Vec<Value> = windows.iter().map(|w| json!({
                "window_id": w.window_id, "session_id": w.session_id,
                "rotated_at": w.rotated_at, "tier": w.tier, "summary": w.summary,
                "turn_start": w.turn_start, "turn_end": w.turn_end,
                "message_count": w.message_count, "byte_len": w.byte_len,
                "chunk_count": w.chunk_count,
                "drill_down": format!("archive://window/{}", w.window_id),
            })).collect();
            Json(archive_envelope(state_name, json!({
                "windows": data,
                "partial_reason": "metadata only; verbatim via /api/archive/window",
            }))).into_response()
        }
        Err(e) => archive_err(e),
    }
}

async fn handle_archive_window(State(state): State<AppState>, headers: HeaderMap,
    Query(q): Query<ArchiveWindowQuery>) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) { return resp; }
    let Some(window_id) = q.window_id.filter(|s| !s.trim().is_empty()) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "window_id required" }))).into_response();
    };
    let archive = match open_archive(&state).await { Ok(a) => a, Err(r) => return r };
    match archive.read_window(&window_id) {
        Ok(Some(w)) => Json(archive_envelope("ok", serde_json::to_value(w).unwrap_or(Value::Null))).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(archive_envelope(
            "empty", json!({ "error": format!("no archived window '{window_id}'") })))).into_response(),
        Err(e) => archive_err(e),
    }
}

async fn handle_archive_search(State(state): State<AppState>, headers: HeaderMap,
    Query(q): Query<ArchiveSearchQuery>) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) { return resp; }
    let Some(value) = q.value.filter(|s| !s.trim().is_empty()) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "value required" }))).into_response();
    };
    let archive = match open_archive(&state).await { Ok(a) => a, Err(r) => return r };
    match archive.search_tag(q.kind.as_deref(), &value) {
        Ok(hits) => {
            let state_name = if hits.is_empty() { "empty" } else { "ok" };
            Json(archive_envelope(state_name, json!({ "hits": hits, "layer": "tag-exact" }))).into_response()
        }
        Err(e) => archive_err(e),
    }
}

async fn handle_archive_reconcile(State(state): State<AppState>, headers: HeaderMap,
    Query(q): Query<ArchiveSessionQuery>) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) { return resp; }
    let Some(session_id) = q.session_id.filter(|s| !s.trim().is_empty()) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "session_id required" }))).into_response();
    };
    let archive = match open_archive(&state).await { Ok(a) => a, Err(r) => return r };
    match archive.reconcile(&session_id) {
        Ok((windows, messages, bytes)) => Json(archive_envelope(
            if windows == 0 { "empty" } else { "ok" },
            json!({ "session_id": session_id, "windows": windows,
                    "messages": messages, "bytes": bytes }))).into_response(),
        Err(e) => archive_err(e),
    }
}

async fn handle_archive_forget(State(state): State<AppState>, headers: HeaderMap,
    Json(req): Json<ArchiveForgetRequest>) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) { return resp; }
    if req.needle.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "needle required" }))).into_response();
    }
    let mut archive = match open_archive(&state).await { Ok(a) => a, Err(r) => return r };
    match archive.forget(&req.needle) {
        Ok((windows, chunks, tags)) => Json(archive_envelope("ok", json!({
            "removed": { "windows": windows, "chunks": chunks, "tags": tags },
            "note": "local archive only; api-sent text cannot be unsent",
        }))).into_response(),
        Err(e) => archive_err(e),
    }
}

pub async fn run_server(
    router: RouterService,
    kernel: kernel::Kernel,
    host: &str,
    port: u16,
    api_token: Option<String>,
    default_workspace: PathBuf,
    default_policy: PermissionPolicy,
    allow_insecure: bool,
    mut signals: ShutdownSignals,
    views_config: views_api::ViewsConfig,
) -> anyhow::Result<()> {
    let api_token = normalize_api_token(api_token);
    let addr = validate_bind(host, port, api_token.as_deref(), allow_insecure)?;
    // Signal pump + shutdown task arm before kernel start:
    // handlers were registered in main before the kernel was
    // even built, so a startup-window signal is queued, and
    // the first thing it does here is close SSE streams and
    // stop http — never default-kill (rereview3 verdict 1).
    let stream_shutdown = StreamShutdown::new();
    let fired = Arc::new(std::sync::Mutex::new(None::<ShutdownSignal>));
    let (signal_tx, signal_rx) = mpsc::channel::<ShutdownSignal>(4);
    let signal_pump = tokio::spawn(async move {
        loop {
            let sig = signals.next().await;
            if signal_tx.send(sig).await.is_err() {
                break;
            }
        }
    });
    let (http_stop_tx, http_stop_rx) = oneshot::channel::<()>();
    let shutdown_task = tokio::spawn(shutdown_signal_task(
        signal_rx,
        stream_shutdown.clone(),
        fired.clone(),
        http_stop_tx,
        |sig| std::process::exit(sig.force_exit_code()),
    ));
    // Lane B: start failure must not serve.
    if let Err(e) = kernel.start() {
        signal_pump.abort();
        shutdown_task.abort();
        return Err(anyhow::anyhow!("kernel start failed: {e}"));
    }
    let kernel_for_shutdown = kernel.clone();
    let state = AppState {
        router,
        kernel,
        api_token,
        default_workspace,
        default_policy,
        sessions: Arc::new(Mutex::new(HashMap::new())),
        command_lock: Arc::new(Mutex::new(())),
        stream_shutdown: stream_shutdown.clone(),
        views_config,
    };
    // Slice 3: register the shipped base chat (only built-in)
    // idempotently before serving; operator pins survive. A
    // registration failure is a named startup failure, never a
    // silently empty registry.
    if let Err(e) = views_api::ensure_builtin_chat(&state) {
        signal_pump.abort();
        shutdown_task.abort();
        return Err(anyhow::anyhow!("views startup failed: {e}"));
    }

    let app = Router::new()
        .route("/", get(handle_index))
        .route("/health", get(handle_health))
        .route("/api/health", get(handle_health_detail))
        .route("/v1/models", get(handle_models))
        .route("/v1/chat/completions", post(handle_chat_completions))
        .route("/v1/embeddings", post(handle_embeddings))
        .route("/v1/rerank", post(handle_rerank))
        .route("/usage", get(handle_usage))
        .route("/quota", get(handle_quota))
        .route("/quota/action", post(handle_quota_action))
        .route("/api/sessions", get(handle_list_sessions))
        .route("/api/sessions/load", post(handle_load_session))
        .route("/api/files", get(handle_list_files))
        .route("/api/provider", post(handle_pin_provider))
        .route("/api/models/grouped", get(handle_models_grouped))
        .route("/probe", get(crate::probe_api::handle_probe_page))
        .route("/api/probe/status", get(crate::probe_api::handle_probe_status))
        .route("/api/probe/report", get(crate::probe_api::handle_probe_report))
        .route("/api/probe/answer", get(crate::probe_api::handle_probe_answer))
        .route("/api/infra/report", get(infra_report::handle_infra_report))
        .route("/api/infra/ledger", get(infra_report::handle_infra_ledger))
        .route(
            "/api/agent/turn",
            post(kernel_api::handle_agent_turn_compat),
        )
        .route(
            "/api/agent/events",
            get(kernel_api::handle_agent_events_compat),
        )
        .route(
            "/api/agent/approve",
            post(kernel_api::handle_agent_approve_compat),
        )
        .route(
            "/api/agent/cancel",
            post(kernel_api::handle_agent_cancel_compat),
        )
        .route(
            "/api/tasks",
            post(kernel_api::handle_create_task).get(kernel_api::handle_list_tasks),
        )
        .route("/api/tasks/{task_id}", get(kernel_api::handle_get_task))
        .route(
            "/api/tasks/{task_id}/tree",
            get(kernel_api::handle_get_task_tree),
        )
        .route(
            "/api/tasks/{task_id}/children",
            get(kernel_api::handle_list_task_children),
        )
        .route(
            "/api/tasks/{task_id}/integration",
            post(kernel_api::handle_mark_integration),
        )
        .route("/api/roots", get(kernel_api::handle_list_roots))
        .route(
            "/api/tasks/{task_id}/processes/{process_id}/waive",
            post(kernel_api::handle_waive_required_process),
        )
        .route(
            "/api/tasks/{task_id}/runs",
            post(kernel_api::handle_queue_task_run),
        )
        .route("/api/runs", get(kernel_api::handle_list_runs))
        .route("/api/runs/{run_id}", get(kernel_api::handle_get_run))
        .route(
            "/api/runs/{run_id}/events",
            get(kernel_api::handle_run_events),
        )
        .route(
            "/api/runs/{run_id}/cancel",
            post(kernel_api::handle_cancel_run),
        )
        .route(
            "/api/runs/{run_id}/resume",
            post(kernel_api::handle_resume_run),
        )
        .route(
            "/api/runs/{run_id}/message",
            post(kernel_api::handle_message_run),
        )
        .route("/api/events", get(kernel_api::handle_events))
        .route("/api/events/stream", get(kernel_api::handle_events_stream))
        .route("/api/approvals", get(kernel_api::handle_list_approvals))
        .route(
            "/api/approvals/{approval_id}/decision",
            post(kernel_api::handle_decide_approval),
        )
        .route(
            "/api/artifacts/{artifact_id}",
            get(kernel_api::handle_get_artifact),
        )
        .route(
            "/api/artifacts/{artifact_id}/content",
            get(kernel_api::handle_artifact_content),
        )
        .route(
            "/api/processes/{process_id}",
            get(kernel_api::handle_get_process),
        )
        .route(
            "/api/processes/{process_id}/input",
            post(kernel_api::handle_process_input),
        )
        .route(
            "/api/processes/{process_id}/kill",
            post(kernel_api::handle_process_kill),
        )
        .route(
            "/api/runs/{run_id}/cleanup",
            post(kernel_api::handle_cleanup_run),
        )
        .route(
            "/api/runs/{run_id}/session",
            get(kernel_api::handle_export_run_session),
        )
        .route("/api/grants", get(kernel_api::handle_list_grants))
        .route(
            "/api/grants/{grant_id}/revoke",
            post(kernel_api::handle_revoke_grant),
        )
        .route("/api/kernel/health", get(kernel_api::handle_kernel_health))
        .route(
            "/api/kernel/recover/dry-run",
            get(kernel_api::handle_kernel_recover_dry_run),
        )
        // Slice 3 representation layer: shell + bundle serving,
        // registry/patch contract, snapshot, sessions, export.
        .route("/views", get(views_api::handle_views_index))
        // Shipped shell/shared/chat assets (embedded, strict
        // CSP). Static segments win over {view_id}; bundle and
        // versioned paths under a reserved name delegate to the
        // registry handlers inside views_api.
        .route("/views/shell", get(views_api::handle_views_index))
        .route("/views/shell/{*path}", get(views_api::handle_shell_asset))
        .route("/views/shared/{*path}", get(views_api::handle_shared_asset))
        .route("/views/chat/{*path}", get(views_api::handle_chat_asset))
        .route("/views/{view_id}", get(views_api::handle_view_shell))
        .route(
            "/views/{view_id}/bundle",
            get(views_api::handle_view_bundle),
        )
        .route(
            "/views/{view_id}/v/{version}/{*path}",
            get(views_api::handle_view_asset),
        )
        .route(
            "/api/views",
            get(views_api::handle_list_views).post(views_api::handle_register_view),
        )
        .route("/api/views/snapshot", get(views_api::handle_views_snapshot))
        .route("/api/views/{view_id}", get(views_api::handle_get_view))
        .route(
            "/api/views/{view_id}/session",
            post(views_api::handle_mint_view_session),
        )
        .route(
            "/api/views/{view_id}/session/revoke",
            post(views_api::handle_revoke_view_session),
        )
        .route(
            "/api/views/{view_id}/patch/describe",
            post(views_api::handle_patch_describe),
        )
        .route(
            "/api/views/{view_id}/patch/propose",
            post(views_api::handle_patch_propose),
        )
        .route(
            "/api/views/{view_id}/patches/{patch_id}/apply",
            post(views_api::handle_patch_apply),
        )
        .route(
            "/api/views/{view_id}/rollback",
            post(views_api::handle_view_rollback),
        )
        .route("/api/views/{view_id}/pin", post(views_api::handle_view_pin))
        .route(
            "/api/views/{view_id}/retire",
            post(views_api::handle_view_retire),
        )
        .route(
            "/api/views/{view_id}/export",
            get(views_api::handle_view_export),
        )
        // Slice 4 accretion: registry / candidates / promotions
        // (spec §11). Reads are Read capability for view
        // sessions; promote/revoke/probe/decide/deploy are
        // OperatorOnly (views_api::classify).
        .route("/api/registry", get(accretion_api::handle_list_registry))
        .route(
            "/api/registry/{kind}/{name}",
            get(accretion_api::handle_get_registry_artifact),
        )
        .route(
            "/api/registry/{id}/promote",
            post(accretion_api::handle_promote_registry),
        )
        .route(
            "/api/registry/{id}/revoke",
            post(accretion_api::handle_revoke_registry),
        )
        .route(
            "/api/registry/{id}/rollback",
            post(accretion_api::handle_rollback_registry),
        )
        .route(
            "/api/providers/candidates",
            get(accretion_api::handle_list_candidates).post(accretion_api::handle_add_candidate),
        )
        .route(
            "/api/providers/candidates/{name}/probe",
            post(accretion_api::handle_probe_candidate),
        )
        .route(
            "/api/promotions",
            get(accretion_api::handle_list_promotions).post(accretion_api::handle_create_promotion),
        )
        .route(
            "/api/promotions/{id}/decide",
            post(accretion_api::handle_decide_promotion),
        )
        .route(
            "/api/deploy/rollback",
            post(accretion_api::handle_deploy_rollback),
        )
        .route("/api/archive/windows", get(handle_archive_windows))
        .route("/api/archive/window", get(handle_archive_window))
        .route("/api/archive/search", get(handle_archive_search))
        .route("/api/archive/reconcile", get(handle_archive_reconcile))
        .route("/api/archive/forget", post(handle_archive_forget))
        // View-session capability gate on every route (existing
        // kernel routes included); operator/anonymous pass
        // through to the handlers' own auth.
        .layer(middleware::from_fn_with_state(
            state.clone(),
            views_api::view_capability_middleware,
        ))
        .layer(middleware::from_fn(log_requests))
        .with_state(state);

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(e) => {
            signal_pump.abort();
            shutdown_task.abort();
            return Err(e.into());
        }
    };
    println!("343-harness listening on http://{}", addr);
    println!("  GET  /                     (Embedded Web UI)");
    println!("  POST /v1/chat/completions  (OpenAI-compatible, model optional)");
    println!("  GET  /v1/models            (live negotiated models + pricing)");
    println!("  GET  /usage                (SQLite daily/monthly usage)");
    println!("  GET  /quota                (provider rotation & quota status)");
    println!("  GET  /health               (liveness status only; detail: GET /api/health, authenticated)");
    info!("Listening on http://{}", addr);

    // SIGINT and SIGTERM both close the SSE streams first,
    // stop the http server inside a bounded drain, then run
    // the awaited kernel shutdown before exit (systemd stop
    // is SIGTERM; rereview3 verdict 1). Worst-case stop:
    // drain 5s + kernel guard 20s = 25s, inside the
    // documented TimeoutStopSec=30. A second signal at any
    // point in that sequence force-exits (shutdown task).
    let serve = axum::serve(listener, app).with_graceful_shutdown(async move {
        let _ = http_stop_rx.await;
    });
    let serve_result = serve_with_bounded_drain(
        async move { serve.await },
        stream_shutdown.clone(),
        HTTP_DRAIN_TIMEOUT,
    )
    .await;
    let sig = fired
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .map(|s| s.name())
        .unwrap_or("server exit");
    match &serve_result {
        Ok(ServeOutcome::Stopped) => {
            info!("http server stopped ({sig}); running awaited kernel shutdown");
        }
        Ok(ServeOutcome::DrainTimedOut) => {
            warn!(
                "http drain exceeded {:?} after {sig}; connections dropped, running awaited kernel shutdown",
                HTTP_DRAIN_TIMEOUT
            );
        }
        Err(e) => {
            warn!("http server error ({sig}): {e}; running awaited kernel shutdown");
        }
    }
    // Kernel shutdown runs even if http failed/timed out, and
    // is itself outer-bounded so total stop cannot wedge.
    let kernel_result = tokio::time::timeout(KERNEL_SHUTDOWN_GUARD, kernel_for_shutdown.shutdown())
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "kernel shutdown exceeded outer guard {:?}; exiting with lock unreleased by us (os releases on exit)",
                KERNEL_SHUTDOWN_GUARD
            )
        })
        .and_then(|r| r.map_err(|e| anyhow::anyhow!("kernel shutdown failed: {e}")));
    signal_pump.abort();
    shutdown_task.abort();
    kernel_result?;
    if let Err(e) = serve_result {
        return Err(e.into());
    }
    info!("kernel shutdown complete; exiting");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::{HeaderMap, HeaderName, HeaderValue};

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            let name = HeaderName::from_bytes(k.as_bytes()).unwrap();
            map.insert(name, HeaderValue::from_str(v).unwrap());
        }
        map
    }

    #[test]
    fn test_normalize_identity_hygiene() {
        assert_eq!(normalize_identity(None, "anonymous"), "anonymous");
        assert_eq!(normalize_identity(Some(""), "anonymous"), "anonymous");
        assert_eq!(normalize_identity(Some("   "), "anonymous"), "anonymous");
        assert_eq!(normalize_identity(Some("  alice  "), "anonymous"), "alice");
        // 200 chars truncate to 128, and the call still succeeds (no error).
        let long = "x".repeat(200);
        assert_eq!(normalize_identity(Some(&long), "anonymous").len(), 128);
        // Multi-byte chars truncate by char, not by byte (no panic, no split).
        let wide = "é".repeat(200);
        assert_eq!(
            normalize_identity(Some(&wide), "anonymous").chars().count(),
            128
        );
    }

    #[test]
    fn test_resolve_caller_identity_precedence() {
        // Header wins over body.
        let (client, user) = resolve_caller_identity(
            &headers(&[
                ("x-harness-client", "gigglebitch-builder"),
                ("x-harness-user", "discord:123"),
            ]),
            Some("body-user"),
        );
        assert_eq!(client, "gigglebitch-builder");
        assert_eq!(user, "discord:123");

        // Body-only records the body user.
        let (client, user) = resolve_caller_identity(&headers(&[]), Some("body-user"));
        assert_eq!(client, "http");
        assert_eq!(user, "body-user");

        // Neither records anonymous.
        let (_, user) = resolve_caller_identity(&headers(&[]), None);
        assert_eq!(user, "anonymous");

        // A whitespace-only header falls through to the body, not to a
        // blank user.
        let (_, user) =
            resolve_caller_identity(&headers(&[("x-harness-user", "   ")]), Some("body-user"));
        assert_eq!(user, "body-user");

        // Client hygiene: trimmed, truncated, defaulted.
        let (client, _) =
            resolve_caller_identity(&headers(&[("x-harness-client", "  cli  ")]), None);
        assert_eq!(client, "cli");
    }

    #[test]
    fn test_usage_period_parse() {
        assert_eq!(UsagePeriod::parse(None).unwrap(), UsagePeriod::AllTime);
        assert_eq!(UsagePeriod::parse(Some("")).unwrap(), UsagePeriod::AllTime);
        assert_eq!(
            UsagePeriod::parse(Some("daily")).unwrap(),
            UsagePeriod::Daily
        );
        assert_eq!(
            UsagePeriod::parse(Some("Monthly")).unwrap(),
            UsagePeriod::Monthly
        );
        assert_eq!(
            UsagePeriod::parse(Some("ALL-TIME")).unwrap(),
            UsagePeriod::AllTime
        );
        let err = UsagePeriod::parse(Some("bogus")).unwrap_err();
        assert!(err.contains("bogus"), "error names the bad value: {err}");
        assert!(err.contains("daily"), "error lists accepted values: {err}");
    }

    #[test]
    fn test_extract_content_parts_vision() {
        let val: Value = serde_json::json!([
            { "type": "text", "text": "what is this?" },
            { "type": "image_url", "image_url": { "url": "data:image/png;base64,abcd" } },
        ]);
        let parts = extract_content_parts(&val);
        assert_eq!(parts.len(), 2);
        assert_eq!(
            parts[0],
            ContentPart::Text {
                text: "what is this?".to_string()
            }
        );
        assert_eq!(
            parts[1],
            ContentPart::ImageUrl {
                url: "data:image/png;base64,abcd".to_string()
            }
        );
        // The text view used by every other consumer stays text-only.
        assert_eq!(extract_content_string(&val), "what is this?");
    }

    #[test]
    fn test_extract_content_parts_plain_string() {
        let val: Value = serde_json::json!("hello");
        assert_eq!(
            extract_content_parts(&val),
            vec![ContentPart::Text {
                text: "hello".to_string()
            }]
        );
        assert_eq!(extract_content_parts(&Value::Null), Vec::new());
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
            request: &router::adapters::ProviderRequest<'_>,
        ) -> Result<router::adapters::CompletionResponse, router::ProviderError> {
            Ok(router::adapters::CompletionResponse {
                content: format!("hello from {}", entry.name),
                tool_calls: Vec::new(),
                input_tokens: Some(10),
                output_tokens: Some(5),
                served_model: Some(request.model.to_string()),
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
                up: true,
                base_url: base_url.to_string(),
                models: vec!["llama3.1:8b".to_string()],
                checked_at_unix: 0,
            }
        }
    }

    fn fake_state() -> AppState {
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
            quotas: std::collections::HashMap::new(),
            quotas_from_file: std::collections::HashSet::new(),
        };
        config.routing.ollama_first = false;
        let service = RouterService::builder(config)
            .ledger(router::ledger::Ledger::open(Some(std::path::Path::new(":memory:"))).unwrap())
            .negotiator(router::ModelNegotiator::with_fetcher(std::sync::Arc::new(
                FakeFetcher,
            )))
            .adapters(router::AdapterRegistry::new().with_adapter(std::sync::Arc::new(FakeAdapter)))
            .state_json_path(None)
            .build()
            .unwrap();
        let kernel = kernel::Kernel::builder(service.clone())
            .home(std::env::temp_dir().join(format!(
                "harness-server-test-{}-{}",
                std::process::id(),
                uuid::Uuid::new_v4()
            )))
            .build()
            .unwrap();
        AppState {
            router: service,
            kernel,
            api_token: None,
            default_workspace: PathBuf::from("."),
            default_policy: PermissionPolicy::Ask,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            command_lock: Arc::new(Mutex::new(())),
            stream_shutdown: crate::server::StreamShutdown::new(),
            views_config: crate::views_api::ViewsConfig::default(),
        }
    }

    async fn response_json(resp: Response) -> (StatusCode, HeaderMap, Value) {
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, value)
    }

    #[tokio::test]
    async fn s0_15_compatibility_shapes() {
        let state = fake_state();

        // Chat completion shape + served model + harness headers.
        let resp = handle_chat_completions(
            State(state.clone()),
            HeaderMap::new(),
            Json(ChatCompletionRequest {
                model: Some("entry-a-model".to_string()),
                messages: vec![OpenAiMessage {
                    role: "user".to_string(),
                    content: json!("hi"),
                    tool_call_id: None,
                    tool_calls: None,
                }],
                tools: None,
                stream: None,
                user: None,
            }),
        )
        .await;
        let (status, headers, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["object"], "chat.completion");
        assert_eq!(body["model"], "entry-a-model");
        assert_eq!(
            body["choices"][0]["message"]["content"],
            "hello from entry-a"
        );
        assert_eq!(body["usage"]["total_tokens"], 15);
        assert_eq!(headers["x-harness-provider"], "entry-a");
        assert_eq!(headers["x-harness-model"], "entry-a-model");
        assert_eq!(headers["x-harness-key"], "key-a");

        // Models shape.
        let resp = handle_models(State(state.clone()), HeaderMap::new()).await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["object"], "list");
        assert_eq!(body["data"][0]["id"], "entry-a-model");
        assert_eq!(body["data"][0]["owned_by"], "entry-a");

        // Usage shape.
        let resp = handle_usage(
            State(state.clone()),
            HeaderMap::new(),
            Query(UsageQuery {
                period: None,
                provider: None,
            }),
        )
        .await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body["totals"]["total_calls"].as_u64().unwrap() >= 1);
        assert!(body["daily"].is_object() || body["daily"].is_array());
        assert!(body["by_provider"].is_array() || body["by_provider"].is_object());

        // Quota + quota action shapes.
        let resp = handle_quota(State(state.clone()), HeaderMap::new()).await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["quotas"][0]["provider"], "entry-a");

        let resp = handle_quota_action(
            State(state.clone()),
            HeaderMap::new(),
            Json(QuotaActionRequest {
                provider: "entry-a".to_string(),
                action: "pause".to_string(),
                quota_type: None,
                limit: None,
            }),
        )
        .await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["action"], "paused");

        let resp = handle_quota_action(
            State(state.clone()),
            HeaderMap::new(),
            Json(QuotaActionRequest {
                provider: "entry-a".to_string(),
                action: "resume".to_string(),
                quota_type: None,
                limit: None,
            }),
        )
        .await;
        let (_, _, body) = response_json(resp).await;
        assert_eq!(body["action"], "resumed");

        // Health shape: /health is status-only; detail moved
        // to the authenticated /api/health (verdict 6).
        let resp = handle_health(State(state.clone())).await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"ok": true, "status": "ok"}));
        let resp = handle_health_detail(State(state.clone()), HeaderMap::new()).await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], "343-harness");
        assert_eq!(body["providers"][0]["name"], "entry-a");

        // /api/provider is stateless-chat scope only and says so.
        let resp = handle_pin_provider(
            State(state.clone()),
            HeaderMap::new(),
            Json(ProviderPinRequest {
                provider: Some("entry-a".to_string()),
            }),
        )
        .await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert_eq!(body["pinned"], "entry-a");
        assert_eq!(body["scope"], "stateless_chat");
        assert!(body["message"].as_str().unwrap().contains("stateless"));
    }

    #[tokio::test]
    async fn pin_provider_rejects_unknown_and_unpin_works() {
        let state = fake_state();

        // Unknown provider: 400 naming the known providers, pin unset.
        let resp = handle_pin_provider(
            State(state.clone()),
            HeaderMap::new(),
            Json(ProviderPinRequest {
                provider: Some("nope".to_string()),
            }),
        )
        .await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["ok"], false);
        assert_eq!(body["known_providers"][0], "entry-a");
        assert_eq!(state.router.stateless_pin(), None);

        // Case-insensitive known provider pins the canonical name.
        let resp = handle_pin_provider(
            State(state.clone()),
            HeaderMap::new(),
            Json(ProviderPinRequest {
                provider: Some("ENTRY-A".to_string()),
            }),
        )
        .await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["pinned"], "entry-a");
        assert_eq!(state.router.stateless_pin().as_deref(), Some("entry-a"));

        // Unpin still works.
        let resp = handle_pin_provider(
            State(state.clone()),
            HeaderMap::new(),
            Json(ProviderPinRequest { provider: None }),
        )
        .await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["ok"], true);
        assert!(body["pinned"].is_null());
        assert_eq!(state.router.stateless_pin(), None);
    }

    #[tokio::test]
    async fn grouped_models_and_infra_endpoints_shape_and_auth() {
        let mut state = fake_state();
        state.router.ledger().record_full(
            "web",
            "oz",
            "entry-a",
            "entry-a-model",
            Some("entry-a-model"),
            Some("entry-a-model"),
            "key-a",
            10,
            5,
            Some(0.01),
            "advertised",
            "success",
            "agent_step",
            Some(42),
            None,
        );

        // Grouped: one family section ("entry" for entry-a).
        let resp = handle_models_grouped(State(state.clone()), HeaderMap::new()).await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["v"], 1);
        assert_eq!(body["sections"][0]["family"], "entry");
        assert_eq!(body["sections"][0]["entry_count"], 1);
        assert_eq!(body["sections"][0]["models"][0]["id"], "entry-a-model");
        assert_eq!(body["sections"][0]["state"], "ok");

        // Infra report: families, usage, quotas, health; no secrets.
        let resp =
            infra_report::handle_infra_report(State(state.clone()), HeaderMap::new()).await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["v"], 1);
        assert_eq!(body["service"], "343-harness");
        assert_eq!(body["providers"][0]["family"], "entry");
        assert_eq!(body["providers"][0]["entries"][0]["name"], "entry-a");
        assert_eq!(body["providers"][0]["entries"][0]["configured"], true);
        assert!(body["usage"]["totals"]["total_calls"].as_u64().unwrap() >= 1);
        assert!(body["usage"]["by_family"]["entry"]["total_calls"]
            .as_u64()
            .unwrap()
            >= 1);
        assert!(body["quotas"].is_array());
        assert!(body["health"]["active_inferences"].is_number());
        assert!(
            !body.to_string().contains("key-a-value"),
            "key material must never ride the report"
        );

        // Infra ledger: family filter resolves to entries.
        let params = infra_report::LedgerParams {
            limit: None,
            offset: None,
            provider: None,
            family: Some("entry".to_string()),
            model: None,
            status: None,
            turn_type: None,
            client: None,
            since: None,
            until: None,
            q: None,
        };
        let resp = infra_report::handle_infra_ledger(
            State(state.clone()),
            HeaderMap::new(),
            Query(params),
        )
        .await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["v"], 1);
        assert!(body["total"].as_u64().unwrap() >= 1);
        assert_eq!(body["rows"][0]["provider_entry"], "entry-a");
        assert_eq!(body["rows"][0]["family"], "entry");
        assert_eq!(body["rows"][0]["key_alias"], "key-a");
        assert_eq!(body["limit"], 100);

        // Family pin accepted by /api/provider; unknown names the
        // known entries and families.
        let resp = handle_pin_provider(
            State(state.clone()),
            HeaderMap::new(),
            Json(ProviderPinRequest {
                provider: Some("entry".to_string()),
            }),
        )
        .await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["pinned"], "entry");
        let resp = handle_pin_provider(
            State(state.clone()),
            HeaderMap::new(),
            Json(ProviderPinRequest {
                provider: Some("nope".to_string()),
            }),
        )
        .await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["known_providers"][0], "entry-a");
        assert_eq!(body["known_families"][0], "entry");

        // Auth: with a token set, all three endpoints 401 bare and
        // answer with the bearer token.
        state.api_token = Some("sekrit".to_string());
        for resp in [
            handle_models_grouped(State(state.clone()), HeaderMap::new()).await,
            infra_report::handle_infra_report(State(state.clone()), HeaderMap::new()).await,
        ] {
            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        }
        let bearer = headers(&[("authorization", "Bearer sekrit")]);
        let resp = handle_models_grouped(State(state.clone()), bearer.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = infra_report::handle_infra_report(State(state.clone()), bearer).await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[test]
    fn web_ui_sends_per_turn_provider() {
        // The pin must be real for agent turns, not only stateless
        // chat: ui state holds the selection and the turn body sends it.
        assert!(INDEX_HTML.contains("selectedProvider: null"));
        assert!(INDEX_HTML.contains("state.selectedProvider = name || null"));
        assert!(INDEX_HTML.contains("provider: state.selectedProvider"));
        assert!(INDEX_HTML.contains("for agent turns and stateless chat"));
    }

    #[test]
    fn bind_refusal_whitespace_token_non_loopback() {
        // M7: whitespace token = unset, so non-loopback refuses.
        assert!(validate_bind("0.0.0.0", 8085, Some(" "), false).is_err());
        assert!(validate_bind("0.0.0.0", 8085, Some(""), false).is_err());
        assert!(validate_bind("0.0.0.0", 8085, None, false).is_err());
        assert!(validate_bind("0.0.0.0", 8085, Some(" real-token "), false).is_ok());
        assert!(validate_bind("0.0.0.0", 8085, None, true).is_ok());
        // Loopback spellings work without a token.
        assert_eq!(
            validate_bind("localhost", 8085, None, false)
                .unwrap()
                .ip()
                .to_string(),
            "127.0.0.1"
        );
        assert!(validate_bind("::1", 8085, None, false)
            .unwrap()
            .ip()
            .is_loopback());
        assert!(validate_bind("[::1]", 8085, None, false)
            .unwrap()
            .ip()
            .is_loopback());
        assert!(validate_bind("127.0.0.2", 8085, None, false)
            .unwrap()
            .ip()
            .is_loopback());
        // The 127. prefix trick does not make a name loopback: it
        // either fails to resolve or resolves non-loopback and is
        // refused without a token.
        assert!(validate_bind("127.evil.example.invalid", 8085, None, false).is_err());
    }

    #[test]
    fn auth_whitespace_token_is_unset_and_query_token_scoped() {
        let expected = Some(" ".to_string());
        assert!(check_auth(&HeaderMap::new(), &expected).is_ok());
        let expected = Some("sekrit".to_string());
        // No header, no query: 401.
        assert!(check_auth(&HeaderMap::new(), &expected).is_err());
        // Query token only works through the query-aware check
        // (sse endpoints); the plain check ignores it.
        assert!(check_auth_with_query(&HeaderMap::new(), Some("sekrit"), &expected).is_ok());
        assert!(check_auth_with_query(&HeaderMap::new(), Some("wrong"), &expected).is_err());
        let bearer = headers(&[("authorization", "Bearer sekrit")]);
        assert!(check_auth(&bearer, &expected).is_ok());
    }

    #[tokio::test]
    async fn shutdown_signal_selection_and_invocation() {
        // Verdict 1: SIGTERM branch wins when it fires first,
        // SIGINT branch likewise — deterministic injected
        // futures, no real signals raised in-process.
        let fired = first_shutdown_signal(std::future::pending(), std::future::ready(())).await;
        assert_eq!(fired, ShutdownSignal::Terminate);
        assert_eq!(fired.name(), "SIGTERM");
        let fired = first_shutdown_signal(std::future::ready(()), std::future::pending()).await;
        assert_eq!(fired, ShutdownSignal::Interrupt);

        // The shutdown future is actually invoked with the
        // fired signal, and composing it with the real kernel
        // shutdown closes the kernel (the systemd-stop path).
        let state = fake_state();
        let kernel = state.kernel.clone();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let seen_in = seen.clone();
        shutdown_after_signal(std::future::ready(ShutdownSignal::Terminate), move |sig| {
            *seen_in.lock().unwrap() = Some(sig);
            async move {
                kernel.shutdown().await.unwrap();
            }
        })
        .await;
        assert_eq!(*seen.lock().unwrap(), Some(ShutdownSignal::Terminate));
        assert!(state.kernel.is_closed());
    }

    #[tokio::test]
    async fn health_minimal_unauthenticated_detail_authenticated_closed_503() {
        // Verdict 6: even with a token set, /health answers
        // status only (no boot_id/counts/router entries), and
        // detail requires auth.
        let mut state = fake_state();
        state.api_token = Some("sekrit".to_string());
        let resp = handle_health(State(state.clone())).await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, json!({"ok": true, "status": "ok"}));
        let text = body.to_string();
        for leaked in ["boot_id", "kernel", "providers", "ollama", "counts"] {
            assert!(!text.contains(leaked), "/health leaked {leaked}: {text}");
        }
        // Detail: unauthenticated 401, bearer gets the detail.
        let resp = handle_health_detail(State(state.clone()), HeaderMap::new()).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let resp = handle_health_detail(
            State(state.clone()),
            headers(&[("authorization", "Bearer sekrit")]),
        )
        .await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["providers"][0]["name"], "entry-a");
        assert!(body["kernel"].is_object());

        // Closed kernel: 503 on both, minimal body on /health.
        state.kernel.shutdown().await.unwrap();
        let resp = handle_health(State(state.clone())).await;
        let (status, _, body) = response_json(resp).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body, json!({"ok": false, "status": "closed"}));
        let resp = handle_health_detail(
            State(state.clone()),
            headers(&[("authorization", "Bearer sekrit")]),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn web_ui_telemetry_uses_authenticated_health_detail() {
        assert!(INDEX_HTML.contains("api('/api/health')"));
        assert!(!INDEX_HTML.contains("fetch('/health')"));
    }

    #[test]
    fn checkout_card_says_protected_writes_denied() {
        // Rereview3 verdict 9: protected-path writes are
        // denied outright (policy.rs), not carded.
        assert!(
            INDEX_HTML.contains("Protected-path writes are denied outright"),
            "checkout card must name protected writes as denied"
        );
        assert!(
            !INDEX_HTML.contains("secret/protected actions always ask separately"),
            "checkout card must not claim protected actions ask separately"
        );
    }

    #[tokio::test]
    async fn stream_shutdown_close_wakes_waiters_and_is_sticky() {
        let shutdown = StreamShutdown::new();
        assert!(!shutdown.is_closed());
        let waiter = {
            let shutdown = shutdown.clone();
            tokio::spawn(async move { shutdown.wait_closed().await })
        };
        // Give the waiter a chance to register, then close:
        // it must wake, and later waiters return immediately
        // (a stream opened during the drain ends at once).
        tokio::time::sleep(Duration::from_millis(20)).await;
        shutdown.close();
        tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("waiter wakes on close")
            .unwrap();
        assert!(shutdown.is_closed());
        tokio::time::timeout(Duration::from_secs(2), shutdown.wait_closed())
            .await
            .expect("sticky: wait after close returns immediately");
    }

    #[tokio::test]
    async fn shutdown_signal_task_first_closes_sse_second_force_exits() {
        // Rereview3 verdict 1: first signal closes SSE
        // streams and stops http; second signal force-exits
        // instead of being swallowed by the drain.
        let (signal_tx, signal_rx) = mpsc::channel::<ShutdownSignal>(4);
        let stream_shutdown = StreamShutdown::new();
        let fired = Arc::new(std::sync::Mutex::new(None::<ShutdownSignal>));
        let (http_stop_tx, http_stop_rx) = oneshot::channel::<()>();
        let forced = Arc::new(std::sync::Mutex::new(None::<ShutdownSignal>));
        let forced_in = forced.clone();
        let task = tokio::spawn(shutdown_signal_task(
            signal_rx,
            stream_shutdown.clone(),
            fired.clone(),
            http_stop_tx,
            move |sig| {
                *forced_in.lock().unwrap() = Some(sig);
            },
        ));

        signal_tx.send(ShutdownSignal::Terminate).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), http_stop_rx)
            .await
            .expect("first signal stops http")
            .unwrap();
        assert!(stream_shutdown.is_closed(), "first signal closes SSE");
        assert_eq!(*fired.lock().unwrap(), Some(ShutdownSignal::Terminate));
        assert_eq!(*forced.lock().unwrap(), None, "no force exit yet");

        signal_tx.send(ShutdownSignal::Interrupt).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("second signal completes the task")
            .unwrap();
        assert_eq!(
            *forced.lock().unwrap(),
            Some(ShutdownSignal::Interrupt),
            "second signal force-exits with its own signal"
        );
        assert_eq!(ShutdownSignal::Terminate.force_exit_code(), 143);
        assert_eq!(ShutdownSignal::Interrupt.force_exit_code(), 130);
    }

    #[tokio::test]
    async fn bounded_drain_caps_stuck_serve_after_signal_only() {
        // Serve future that never finishes (the old SSE-pinned
        // drain shape): after the signal closes streams, the
        // drain bound expires and control returns so kernel
        // shutdown can run.
        let stream_shutdown = StreamShutdown::new();
        let closer = {
            let stream_shutdown = stream_shutdown.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                stream_shutdown.close();
            })
        };
        let started = std::time::Instant::now();
        let outcome = serve_with_bounded_drain(
            std::future::pending::<std::io::Result<()>>(),
            stream_shutdown.clone(),
            Duration::from_millis(100),
        )
        .await
        .unwrap();
        closer.await.unwrap();
        assert_eq!(outcome, ServeOutcome::DrainTimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "drain returned promptly after bound: {:?}",
            started.elapsed()
        );

        // A serve future that stops on its own is Stopped,
        // signal or not; one that finishes inside the drain
        // bound after the signal is also Stopped.
        let outcome = serve_with_bounded_drain(
            std::future::ready(Ok(())),
            StreamShutdown::new(),
            Duration::from_millis(100),
        )
        .await
        .unwrap();
        assert_eq!(outcome, ServeOutcome::Stopped);

        let stream_shutdown = StreamShutdown::new();
        stream_shutdown.close();
        let outcome = serve_with_bounded_drain(
            async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(())
            },
            stream_shutdown,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(outcome, ServeOutcome::Stopped);
    }

    /// Rereview3 verdict 1 regression, end to end: spawn the
    /// real binary (serve and ui), attach an SSE stream, send
    /// SIGTERM, and require a bounded graceful exit with the
    /// instance lock released (proven by the next spawn on
    /// the same home starting). A double SIGTERM must also
    /// exit bounded — rc 0 if graceful won the race, 143 if
    /// the second signal force-exited (the deterministic
    /// second-signal logic is unit-tested above). No runs
    /// are started, so there are no child processes to reap
    /// in this scenario; reaping is kernel shutdown's
    /// awaited path, which this proves is reached.
    #[cfg(unix)]
    #[test]
    fn binary_sigterm_with_sse_attached_exits_bounded_and_releases_lock() {
        use std::io::{Read, Write};
        use std::process::{Child, Command, Stdio};

        struct ChildGuard(Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        fn free_port() -> u16 {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        }

        fn log_tail(path: &Path) -> String {
            let text = std::fs::read_to_string(path).unwrap_or_default();
            text.chars()
                .rev()
                .take(2000)
                .collect::<String>()
                .chars()
                .rev()
                .collect()
        }

        fn wait_health(port: u16, child: &mut ChildGuard, log: &Path) {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    panic!("harness exited early ({status}); log:\n{}", log_tail(log));
                }
                if let Ok(mut sock) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = sock.write_all(b"GET /health HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
                    let mut buf = String::new();
                    if sock.read_to_string(&mut buf).is_ok() && buf.contains(" 200 ") {
                        return;
                    }
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "harness did not become healthy; log:\n{}",
                    log_tail(log)
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        }

        fn attach_sse(port: u16) -> std::net::TcpStream {
            let mut sock = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            sock.write_all(
                b"GET /api/events/stream HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n",
            )
            .unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = sock.read(&mut chunk).expect("sse headers arrive");
                assert!(n > 0, "sse stream closed before headers");
                buf.extend_from_slice(&chunk[..n]);
            }
            let head = String::from_utf8_lossy(&buf);
            assert!(head.contains(" 200 "), "sse status: {head}");
            assert!(head.contains("text/event-stream"), "sse headers: {head}");
            sock
        }

        fn send_term(pid: u32) {
            let status = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .status()
                .unwrap();
            assert!(status.success(), "kill -TERM {pid} failed");
        }

        fn wait_exit(
            child: &mut ChildGuard,
            bound: Duration,
            log: &Path,
        ) -> (std::process::ExitStatus, Duration) {
            let started = std::time::Instant::now();
            loop {
                if let Some(status) = child.0.try_wait().unwrap() {
                    return (status, started.elapsed());
                }
                assert!(
                    started.elapsed() < bound,
                    "harness still alive {:?} after SIGTERM (bound {:?}); log:\n{}",
                    started.elapsed(),
                    bound,
                    log_tail(log)
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }

        // Which binary to spawn: `cargo test` alone does not
        // refresh the profile dir's plain `harness` binary,
        // and a shared target dir can hold another checkout's
        // build — spawning a stale binary would test the
        // wrong code (observed: pre-fix binary dying by
        // default SIGTERM). So: HARNESS_TEST_BIN wins when
        // set (point it at a fresh `cargo build` output);
        // otherwise use the profile binary only if it is at
        // least as new as this test exe, else skip loudly.
        let exe = std::env::current_exe().unwrap();
        let bin = match std::env::var_os("HARNESS_TEST_BIN") {
            Some(path) => {
                let bin = PathBuf::from(path);
                assert!(
                    bin.is_file(),
                    "HARNESS_TEST_BIN={} is not a file",
                    bin.display()
                );
                bin
            }
            None => {
                let cand = exe
                    .ancestors()
                    .skip(1)
                    .map(|dir| dir.join("harness"))
                    .find(|cand| cand.is_file() && cand != &exe);
                let fresh = cand.as_ref().is_some_and(|cand| {
                    let bin_mtime = std::fs::metadata(cand).and_then(|m| m.modified());
                    let exe_mtime = std::fs::metadata(&exe).and_then(|m| m.modified());
                    matches!((bin_mtime, exe_mtime), (Ok(b), Ok(e)) if b >= e)
                });
                if !fresh {
                    eprintln!(
                        "skipping binary SIGTERM test: no fresh harness binary \
                         (run `cargo build -p harness-cli --bin harness` first, \
                         or set HARNESS_TEST_BIN)"
                    );
                    return;
                }
                cand.unwrap()
            }
        };

        let root = std::env::temp_dir().join(format!(
            "harness-sigterm-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let home = root.join("state");
        let work = root.join("work");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&work).unwrap();

        let spawn = |mode: &str, extra: &[&str]| -> (ChildGuard, u16, PathBuf) {
            let port = free_port();
            let log = root.join(format!("{mode}-{port}.log"));
            let log_file = std::fs::File::create(&log).unwrap();
            let log_err = log_file.try_clone().unwrap();
            let mut cmd = Command::new(&bin);
            cmd.arg("--config")
                .arg(root.join("nonexistent-providers.toml"))
                .arg(mode)
                .args(extra)
                .args(["--host", "127.0.0.1", "--port", &port.to_string()])
                .current_dir(&work)
                .env("HARNESS_HOME", &home)
                .env("HOME", &root)
                .env("XDG_CONFIG_HOME", root.join("xdg-config"))
                .env("XDG_DATA_HOME", root.join("xdg-data"))
                .env_remove("HARNESS_PORT")
                .env_remove("HARNESS_API_TOKEN")
                .stdout(Stdio::from(log_file))
                .stderr(Stdio::from(log_err));
            let child = cmd.spawn().expect("spawn harness binary");
            (ChildGuard(child), port, log)
        };

        // serve + ui, each with SSE attached: SIGTERM exits
        // rc=0 well inside the 25s worst-case stop budget,
        // and the SSE socket reaches EOF. Sequential spawns
        // on the same home prove the lock was released.
        for (mode, extra) in [("serve", &[][..]), ("ui", &["--no-open"][..])] {
            let (mut child, port, log) = spawn(mode, extra);
            wait_health(port, &mut child, &log);
            let mut sse = attach_sse(port);
            send_term(child.0.id());
            let (status, elapsed) = wait_exit(&mut child, Duration::from_secs(25), &log);
            assert!(
                status.success(),
                "{mode} SIGTERM exit not graceful: {status}; log:\n{}",
                log_tail(&log)
            );
            assert!(
                elapsed < Duration::from_secs(10),
                "{mode} stop took {elapsed:?} with SSE attached"
            );
            sse.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut chunk = [0u8; 1024];
            loop {
                match sse.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(e) => panic!("{mode} sse socket did not EOF after exit: {e}"),
                }
            }
        }

        // Double SIGTERM: bounded exit either way (graceful
        // rc=0 or force-exit 143).
        let (mut child, port, log) = spawn("serve", &[]);
        wait_health(port, &mut child, &log);
        let _sse = attach_sse(port);
        send_term(child.0.id());
        send_term(child.0.id());
        let (status, elapsed) = wait_exit(&mut child, Duration::from_secs(25), &log);
        assert!(
            status.success() || status.code() == Some(143),
            "double SIGTERM exit: {status}; log:\n{}",
            log_tail(&log)
        );
        assert!(
            elapsed < Duration::from_secs(10),
            "double SIGTERM stop took {elapsed:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn stop_budget_fits_documented_timeout_stop_sec() {
        // docs/kernel.md deploy section: TimeoutStopSec=30.
        // Worst case = http drain + kernel outer guard; the
        // nominal kernel budget must also fit with headroom.
        assert_eq!(HTTP_DRAIN_TIMEOUT, Duration::from_secs(5));
        assert_eq!(kernel::kernel::SHUTDOWN_TIMEOUT, Duration::from_secs(15));
        assert_eq!(KERNEL_SHUTDOWN_GUARD, Duration::from_secs(20));
        assert!(HTTP_DRAIN_TIMEOUT + KERNEL_SHUTDOWN_GUARD < Duration::from_secs(30));
        assert!(HTTP_DRAIN_TIMEOUT + kernel::kernel::SHUTDOWN_TIMEOUT < Duration::from_secs(30));
    }
}
