use crate::engine::{run_turn, AgentEvent, ApprovalDecision};
use agy_session::discovery::list_agy_sessions;
use agy_session::importer::import_agy_session;
use agy_session::models::{CanonicalMessage, CanonicalSession, ContentPart, PlanState, Role, SessionSource, ToolCall};
use agy_session::rules::load_system_rules;
use agy_session::storage::{load_session, save_session};
use axum::{
    extract::{Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event as SseEvent, KeepAlive, Sse},
        Html, IntoResponse, Response,
    },
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use router::adapters::ToolDefinition;
use router::archive::{default_archive_path, WindowArchive};
use router::capability::{EmbedRequest, EmbedRole, RerankRequest};
use router::ledger::UsagePeriod;
use router::pool::PoolRouter;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, Mutex, Notify};
use tools::gate::PermissionPolicy;
use tools::registry::ToolRegistry;
use tracing::{info, warn};

const INDEX_HTML: &str = include_str!("../ui/index.html");

struct TurnControl {
    events: Mutex<Vec<AgentEvent>>,
    notify: Notify,
    finished: AtomicBool,
    cancel_flag: Arc<AtomicBool>,
    pending_approval: Mutex<Option<oneshot::Sender<ApprovalDecision>>>,
}

impl TurnControl {
    fn new(cancel_flag: Arc<AtomicBool>) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            notify: Notify::new(),
            finished: AtomicBool::new(false),
            cancel_flag,
            pending_approval: Mutex::new(None),
        }
    }
}

#[derive(Clone)]
struct AppState {
    router: Arc<Mutex<PoolRouter>>,
    api_token: Option<String>,
    default_workspace: PathBuf,
    default_policy: PermissionPolicy,
    sessions: Arc<Mutex<HashMap<String, CanonicalSession>>>,
    turns: Arc<Mutex<HashMap<String, Arc<TurnControl>>>>,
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

fn check_auth_with_query(
    headers: &HeaderMap,
    query_token: Option<&str>,
    expected: &Option<String>,
) -> Result<(), Response> {
    let Some(token) = expected else {
        return Ok(());
    };
    if token.is_empty() {
        return Ok(());
    }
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
            Json(json!({
                "error": {
                    "message": "Invalid or missing Bearer token",
                    "type": "authentication_error"
                }
            })),
        )
            .into_response())
    }
}

fn check_auth(headers: &HeaderMap, expected: &Option<String>) -> Result<(), Response> {
    check_auth_with_query(headers, None, expected)
}

fn extract_content_string(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|p| {
                if p.get("type").and_then(|t| t.as_str()) == Some("text") {
                    p.get("text").and_then(|t| t.as_str()).map(|s| s.to_string())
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
                    .map(|s| ContentPart::Text { text: s.to_string() }),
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

async fn handle_health(State(state): State<AppState>) -> Response {
    let mut r = state.router.lock().await;
    let ollama = r.ollama_liveness().await;
    let readiness = r.provider_readiness();
    let reported = r.reported_quotas();
    let quotas = r
        .ledger
        .quota_statuses_with_reported(&readiness, &reported);

    let providers: Vec<Value> = r
        .config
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

    Json(json!({
        "status": "ok",
        "service": "343-harness",
        "ollama_first": r.config.routing.ollama_first,
        "ollama": ollama,
        "providers": providers,
    }))
    .into_response()
}

async fn handle_models(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }

    let mut r = state.router.lock().await;
    let models = r.list_models().await;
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

async fn handle_usage(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<UsageQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }

    let r = state.router.lock().await;
    let period = match UsagePeriod::parse(q.period.as_deref()) {
        Ok(p) => p,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "error": msg,
                    "accepted_values": ["daily", "monthly", "all-time"],
                })),
            )
                .into_response();
        }
    };
    let daily = r.ledger.daily_summary(q.provider.as_deref());
    let monthly = r.ledger.monthly_summary();
    let stats = r.ledger.compute_stats_for_period(period);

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

    let mut r = state.router.lock().await;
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
        .ledger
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

    let r = state.router.lock().await;
    match req.action.as_str() {
        "pause" => {
            r.ledger.pause(&req.provider);
            Json(json!({ "ok": true, "provider": req.provider, "action": "paused" })).into_response()
        }
        "resume" => {
            r.ledger.resume(&req.provider);
            Json(json!({ "ok": true, "provider": req.provider, "action": "resumed" })).into_response()
        }
        "reset" => {
            r.ledger.reset_cooldown(&req.provider);
            Json(json!({ "ok": true, "provider": req.provider, "action": "cooldown_reset" }))
                .into_response()
        }
        "set_quota" => {
            let qt = req.quota_type.as_deref().unwrap_or("daily_tokens");
            let lim = req.limit.unwrap_or(0);
            let ok = r.ledger.set_quota(&req.provider, qt, lim);
            Json(json!({ "ok": ok, "provider": req.provider, "quota_type": qt, "limit": lim }))
                .into_response()
        }
        other => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("Unknown quota action '{}'", other) })),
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
            // Check in-memory first, then local storage, then Agy import
            let existing = state.sessions.lock().await.get(&sid).cloned();
            if let Some(s) = existing {
                s
            } else {
                match load_session(&ws, &sid).or_else(|_| import_agy_session(&sid, &ws)) {
                    Ok(loaded) => {
                        let _ = save_session(&loaded);
                        loaded
                    }
                    Err(e) => {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({ "error": e.to_string() })),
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
            collect_workspace_files(root, &path, depth + 1, max_depth, limit, out);
        } else if path.is_file() {
            if let Ok(rel) = path.strip_prefix(root) {
                out.push(rel.to_string_lossy().replace('\\', "/"));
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
    let mut r = state.router.lock().await;
    r.pinned_entry = req.provider.filter(|s| !s.trim().is_empty());
    Json(json!({ "ok": true, "pinned": r.pinned_entry })).into_response()
}

async fn handle_agent_turn(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AgentTurnRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }

    let session_opt = state.sessions.lock().await.get(&req.session_id).cloned();
    let Some(mut session) = session_opt else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Session '{}' not loaded", req.session_id) })),
        )
            .into_response();
    };

    let turn_id = format!("turn_{}", uuid::Uuid::new_v4());
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let ctrl = Arc::new(TurnControl::new(cancel_flag.clone()));
    state.turns.lock().await.insert(turn_id.clone(), ctrl.clone());

    let state_clone = state.clone();
    let prompt = req.prompt;
    let sid = req.session_id;

    tokio::spawn(async move {
        let mut registry = ToolRegistry::new(state_clone.default_policy);
        registry.load_mcp_servers(&session.workspace_root).await;

        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<AgentEvent>();
        let ctrl_ev = ctrl.clone();
        let forwarder = tokio::spawn(async move {
            while let Some(ev) = ev_rx.recv().await {
                ctrl_ev.events.lock().await.push(ev);
                ctrl_ev.notify.notify_waiters();
            }
        });

        let mut router_guard = state_clone.router.lock().await;
        let ctrl_app = ctrl.clone();

        run_turn(
            &mut session,
            &mut router_guard,
            &registry,
            prompt,
            ev_tx,
            cancel_flag,
            move |_tool_name, _summary, _diff| {
                let ctrl_app = ctrl_app.clone();
                async move {
                    let (tx, rx) = oneshot::channel();
                    *ctrl_app.pending_approval.lock().await = Some(tx);
                    rx.await.unwrap_or(ApprovalDecision::Deny)
                }
            },
        )
        .await;

        drop(router_guard);
        let _ = forwarder.await;
        state_clone.sessions.lock().await.insert(sid, session);
        ctrl.finished.store(true, Ordering::Release);
        ctrl.notify.notify_waiters();
    });

    Json(json!({ "turn_id": turn_id })).into_response()
}

async fn handle_agent_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> Response {
    if let Err(resp) = check_auth_with_query(&headers, q.token.as_deref(), &state.api_token) {
        return resp;
    }

    let ctrl_opt = state.turns.lock().await.get(&q.turn_id).cloned();
    let Some(ctrl) = ctrl_opt else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Turn not found" })),
        )
            .into_response();
    };

    let stream = async_stream_events(ctrl);
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

fn async_stream_events(
    ctrl: Arc<TurnControl>,
) -> impl futures_util::Stream<Item = Result<SseEvent, Infallible>> {
    struct EventStream {
        ctrl: Arc<TurnControl>,
        cursor: usize,
        done_sent: bool,
    }

    let state = EventStream {
        ctrl,
        cursor: 0,
        done_sent: false,
    };

    futures_util::stream::unfold(state, |mut st| async move {
        if st.done_sent {
            return None;
        }
        loop {
            let next_ev = {
                let guard = st.ctrl.events.lock().await;
                if st.cursor < guard.len() {
                    let ev = guard[st.cursor].clone();
                    st.cursor += 1;
                    Some(ev)
                } else {
                    None
                }
            };

            if let Some(ev) = next_ev {
                if matches!(ev, AgentEvent::TurnFinished { .. }) {
                    st.done_sent = true;
                }
                let data = serde_json::to_string(&ev).unwrap_or_default();
                return Some((Ok(SseEvent::default().data(data)), st));
            }

            if st.ctrl.finished.load(Ordering::Acquire) {
                st.done_sent = true;
                return None;
            }

            st.ctrl.notify.notified().await;
        }
    })
}

async fn handle_agent_approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ApproveRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }

    let ctrl_opt = state.turns.lock().await.get(&req.turn_id).cloned();
    let Some(ctrl) = ctrl_opt else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "Turn not found" }))).into_response();
    };

    let decision = match req.decision.to_lowercase().as_str() {
        "approve" | "yes" => ApprovalDecision::Approve,
        "always" => ApprovalDecision::ApproveAlwaysSession,
        _ => ApprovalDecision::Deny,
    };

    let pending_tx = ctrl.pending_approval.lock().await.take();
    if let Some(tx) = pending_tx {
        let _ = tx.send(decision);
        Json(json!({ "ok": true })).into_response()
    } else {
        Json(json!({ "ok": false, "message": "No pending approval" })).into_response()
    }
}

async fn handle_agent_cancel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CancelRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }

    if let Some(ctrl) = state.turns.lock().await.get(&req.turn_id).cloned() {
        ctrl.cancel_flag.store(true, Ordering::Relaxed);
        if let Some(tx) = ctrl.pending_approval.lock().await.take() {
            let _ = tx.send(ApprovalDecision::Deny);
        }
        Json(json!({ "ok": true })).into_response()
    } else {
        (StatusCode::NOT_FOUND, Json(json!({ "error": "Turn not found" }))).into_response()
    }
}


// ---- window archive (slice 1 surface over http, for the js sdk) ----
// envelope: state ok|empty|unavailable named, source + fetched_at
// on every answer, so empty never masquerades as unavailable.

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
        let r = state.router.lock().await;
        (r.config.routing.archive_enabled, r.config.routing.archive_path.clone())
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
                            Some(Value::String(s)) => serde_json::from_str(s).unwrap_or(Value::Null),
                            Some(other) => other.clone(),
                            None => Value::Null,
                        };
                        Some(ToolCall {
                            id,
                            name,
                            arguments_json: args_val,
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

    let result = {
        let mut r = state.router.lock().await;
        r.chat_completion(
            canonical_msgs,
            system_prompt,
            req.model.as_deref(),
            &tools,
            &client_name,
            &user_name,
            local_first_override,
        )
        .await
    };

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
                resp.headers_mut()
                    .insert("content-type", HeaderValue::from_static("text/event-stream"));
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
            warn!("[serve] Inference failed: {}", e);
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "error": {
                        "message": e.to_string(),
                        "type": "upstream_error"
                    }
                })),
            )
                .into_response()
        }
    }
}


#[derive(Debug, Deserialize)]
struct EmbeddingsRequest {
    input: Value, // string | [string]
    #[serde(default)]
    model: Option<String>,
    /// Harness extension: force pool entry (exact or group prefix).
    #[serde(default)]
    provider: Option<String>,
    /// Harness extension: "document" (default) | "query".
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    dimensions: Option<usize>,
    #[serde(default)]
    user: Option<String>,
}

async fn handle_embeddings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EmbeddingsRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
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
    let result = {
        let mut r = state.router.lock().await;
        r.embed(&embed_req, req.provider.as_deref(), &client_name, &user_name).await
    };
    match result {
        Ok(routed) => {
            let data: Vec<Value> = routed.response.vectors.iter().enumerate().map(|(i, v)| json!({
                "object": "embedding", "index": i, "embedding": v,
            })).collect();
            let tokens = routed.response.input_tokens.unwrap_or(0);
            let body = json!({
                "object": "list",
                "data": data,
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
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    top_n: Option<usize>,
    #[serde(default)]
    user: Option<String>,
}

async fn handle_rerank(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RerankHttpRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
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
    let result = {
        let mut r = state.router.lock().await;
        r.rerank(&rerank_req, req.provider.as_deref(), &client_name, &user_name).await
    };
    match result {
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

pub async fn run_server(
    router: PoolRouter,
    host: &str,
    port: u16,
    api_token: Option<String>,
    default_workspace: PathBuf,
    default_policy: PermissionPolicy,
) -> anyhow::Result<()> {
    let state = AppState {
        router: Arc::new(Mutex::new(router)),
        api_token: api_token.filter(|t| !t.trim().is_empty()),
        default_workspace,
        default_policy,
        sessions: Arc::new(Mutex::new(HashMap::new())),
        turns: Arc::new(Mutex::new(HashMap::new())),
    };

    let app = Router::new()
        .route("/", get(handle_index))
        .route("/health", get(handle_health))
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
        .route("/api/agent/turn", post(handle_agent_turn))
        .route("/api/agent/events", get(handle_agent_events))
        .route("/api/agent/approve", post(handle_agent_approve))
        .route("/api/agent/cancel", post(handle_agent_cancel))
        .route("/api/archive/windows", get(handle_archive_windows))
        .route("/api/archive/window", get(handle_archive_window))
        .route("/api/archive/search", get(handle_archive_search))
        .route("/api/archive/reconcile", get(handle_archive_reconcile))
        .route("/api/archive/forget", post(handle_archive_forget))
        .layer(middleware::from_fn(log_requests))
        .with_state(state);

    let addr: SocketAddr = format!("{}:{}", host, port).parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("343-harness listening on http://{}", addr);
    println!("  GET  /                     (Embedded Web UI)");
    println!("  POST /v1/chat/completions  (OpenAI-compatible, model optional)");
    println!("  POST /v1/embeddings        (embed capability, role extension)");
    println!("  POST /v1/rerank            (rerank capability)");
    println!("  GET  /v1/models            (live negotiated models + pricing)");
    println!("  GET  /usage                (SQLite daily/monthly usage)");
    println!("  GET  /quota                (provider rotation & quota status)");
    println!("  GET  /health               (harness + Ollama liveness)");
    info!("Listening on http://{}", addr);

    axum::serve(listener, app).await?;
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
            ContentPart::Text { text: "what is this?".to_string() }
        );
        assert_eq!(
            parts[1],
            ContentPart::ImageUrl { url: "data:image/png;base64,abcd".to_string() }
        );
        // The text view used by every other consumer stays text-only.
        assert_eq!(extract_content_string(&val), "what is this?");
    }

    #[test]
    fn test_extract_content_parts_plain_string() {
        let val: Value = serde_json::json!("hello");
        assert_eq!(
            extract_content_parts(&val),
            vec![ContentPart::Text { text: "hello".to_string() }]
        );
        assert_eq!(extract_content_parts(&Value::Null), Vec::new());
    }
}
