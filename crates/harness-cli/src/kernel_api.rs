//! Kernel http api (spec §8.1) and web-ui compatibility adapters
//! (§8.3). Agent turns create kernel tasks/runs; turn_id is the
//! run_id. No second in-memory turn state: events, approvals, and
//! cancellation all read/write kernel state.

use crate::server::{check_auth, check_auth_with_query, AppState};
use agy_session::storage::save_session;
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
use serde_json::{json, Value};
use std::convert::Infallible;
use std::time::Duration;

fn store_error_response(e: StoreError) -> Response {
    let status = match &e {
        StoreError::Conflict(_) | StoreError::InvalidTransition(_) => StatusCode::CONFLICT,
        StoreError::NotFound(_) => StatusCode::NOT_FOUND,
        StoreError::Other(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (
        status,
        Json(json!({"error": {"message": e.to_string(), "type": "kernel_error"}})),
    )
        .into_response()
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

fn task_json(task: &TaskRow) -> Value {
    with_timestamps(serde_json::to_value(task).unwrap_or(json!({})))
}
fn run_json(run: &RunRow) -> Value {
    with_timestamps(serde_json::to_value(run).unwrap_or(json!({})))
}
fn event_json(event: &EventRow) -> Value {
    with_timestamps(serde_json::to_value(event).unwrap_or(json!({})))
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub after_seq: Option<i64>,
    #[serde(default)]
    pub token: Option<String>,
}

fn limit(q: &ListQuery) -> i64 {
    q.limit.unwrap_or(100).clamp(1, 1000)
}

pub async fn handle_create_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateTaskRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    match state.kernel.create_task(&req, idempotency_key.as_deref()) {
        Ok(created) => (
            if created.replayed {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            },
            Json(json!({
                "task": task_json(&created.task),
                "run": run_json(&created.run),
                "event_seq": created.event_seq,
                "replayed": created.replayed,
            })),
        )
            .into_response(),
        Err(e) => store_error_response(e),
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
    match state
        .kernel
        .store()
        .list_tasks(q.status.as_deref(), limit(&q))
    {
        Ok(tasks) => Json(json!({
            "tasks": tasks.iter().map(task_json).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(e) => store_error_response(e),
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
    match state.kernel.store().get_task(&task_id) {
        Ok(Some(task)) => {
            let runs = state
                .kernel
                .store()
                .runs_for_task(&task_id)
                .unwrap_or_default();
            Json(json!({
                "task": task_json(&task),
                "runs": runs.iter().map(run_json).collect::<Vec<_>>(),
            }))
            .into_response()
        }
        Ok(None) => store_error_response(StoreError::NotFound(format!("task {task_id}"))),
        Err(e) => store_error_response(e),
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct QueueRunRequest {
    #[serde(default)]
    pub from_run_id: Option<String>,
    #[serde(default)]
    pub fresh_worktree: bool,
}

pub async fn handle_queue_task_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(task_id): Path<String>,
    Json(req): Json<QueueRunRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let from_run_id = match req.from_run_id {
        Some(id) => id,
        None => match state.kernel.store().runs_for_task(&task_id) {
            Ok(runs) => match runs.last() {
                Some(run) => run.id.clone(),
                None => {
                    return store_error_response(StoreError::NotFound(format!(
                        "task {task_id} has no runs"
                    )))
                }
            },
            Err(e) => return store_error_response(e),
        },
    };
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    match state
        .kernel
        .resume_run(&from_run_id, idempotency_key.as_deref(), req.fresh_worktree)
    {
        Ok((run, replayed)) => {
            Json(json!({"run": run_json(&run), "replayed": replayed})).into_response()
        }
        Err(e) => store_error_response(e),
    }
}

pub async fn handle_list_runs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    match state
        .kernel
        .store()
        .list_runs(q.status.as_deref(), q.task_id.as_deref(), limit(&q))
    {
        Ok(runs) => Json(json!({
            "runs": runs.iter().map(run_json).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(e) => store_error_response(e),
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
    let store = state.kernel.store();
    match store.get_run(&run_id) {
        Ok(Some(run)) => Json(json!({
            "run": run_json(&run),
            "task": store.get_task(&run.task_id).ok().flatten().map(|t| task_json(&t)),
            "tool_calls": store.tool_calls_for_run(&run_id).unwrap_or_default(),
            "artifacts": store.artifacts_for_run(&run_id).unwrap_or_default(),
            "processes": store.processes_for_run(&run_id).unwrap_or_default(),
            "verifications": store.verifications_for_run(&run_id).unwrap_or_default(),
            "pending_approval": store.pending_approval_for_run(&run_id).ok().flatten(),
        }))
        .into_response(),
        Ok(None) => store_error_response(StoreError::NotFound(format!("run {run_id}"))),
        Err(e) => store_error_response(e),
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
    match state
        .kernel
        .store()
        .events_after(q.after_seq.unwrap_or(0), Some(&run_id), limit(&q))
    {
        Ok(events) => Json(json!({
            "events": events.iter().map(event_json).collect::<Vec<_>>(),
            "latest_seq": events.last().map(|e| e.seq),
        }))
        .into_response(),
        Err(e) => store_error_response(e),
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
    match state
        .kernel
        .store()
        .events_after(q.after_seq.unwrap_or(0), None, limit(&q))
    {
        Ok(events) => Json(json!({
            "events": events.iter().map(event_json).collect::<Vec<_>>(),
            "latest_seq": events.last().map(|e| e.seq),
        }))
        .into_response(),
        Err(e) => store_error_response(e),
    }
}

/// SSE event stream with replay from after_seq. Polls the durable
/// log; slow consumers simply resume from their last seq.
pub async fn handle_events_stream(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(resp) = check_auth_with_query(&headers, q.token.as_deref(), &state.api_token) {
        return resp;
    }
    let kernel = state.kernel.clone();
    let start_seq = q.after_seq.unwrap_or(0);
    let stream = futures_util::stream::unfold(start_seq, move |mut seq| {
        let kernel = kernel.clone();
        async move {
            loop {
                match kernel.store().events_after(seq, None, 100) {
                    Ok(events) if !events.is_empty() => {
                        // Emit one event per unfold step; batch
                        // remainder is re-read next step via seq.
                        let event = events.into_iter().next().unwrap();
                        seq = event.seq;
                        let data = event_json(&event).to_string();
                        return Some((
                            Ok::<SseEvent, Infallible>(
                                SseEvent::default().id(seq.to_string()).data(data),
                            ),
                            seq,
                        ));
                    }
                    _ => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        }
    });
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
    match state.kernel.cancel_run(&run_id) {
        Ok(run) => Json(json!({"run": run_json(&run)})).into_response(),
        Err(e) => store_error_response(e),
    }
}

pub async fn handle_resume_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
    body: Option<Json<QueueRunRequest>>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let fresh = body.map(|Json(req)| req.fresh_worktree).unwrap_or(false);
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    match state
        .kernel
        .resume_run(&run_id, idempotency_key.as_deref(), fresh)
    {
        Ok((run, replayed)) => {
            Json(json!({"run": run_json(&run), "replayed": replayed})).into_response()
        }
        Err(e) => store_error_response(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct MessageRequest {
    pub message: String,
}

pub async fn handle_message_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(run_id): Path<String>,
    Json(req): Json<MessageRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    match state.kernel.message_run(&run_id, &req.message) {
        Ok(seq) => Json(json!({"ok": true, "event_seq": seq})).into_response(),
        Err(e) => store_error_response(e),
    }
}

pub async fn handle_list_approvals(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    match state
        .kernel
        .store()
        .list_approvals(q.status.as_deref(), limit(&q))
    {
        Ok(approvals) => Json(json!({
            "approvals": approvals.iter().map(|a| with_timestamps(serde_json::to_value(a).unwrap_or(json!({})))).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(e) => store_error_response(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct DecisionRequest {
    pub decision: String, // approve | deny
    #[serde(default)]
    pub scope: Option<String>, // once | run | task
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub decided_by: Option<String>,
    #[serde(default)]
    pub grant_scope: Option<GrantScope>,
    #[serde(default)]
    pub grant_expires_at_ms: Option<i64>,
}

pub async fn handle_decide_approval(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(approval_id): Path<String>,
    Json(req): Json<DecisionRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let approve = match req.decision.to_lowercase().as_str() {
        "approve" | "approved" | "yes" => true,
        "deny" | "denied" | "no" => false,
        other => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("unknown decision '{}'", other)})),
            )
                .into_response()
        }
    };
    match state.kernel.decide_approval(
        &approval_id,
        approve,
        req.decided_by.as_deref().unwrap_or("human"),
        req.note.as_deref(),
        req.grant_scope,
        req.scope.as_deref().unwrap_or("once"),
        req.grant_expires_at_ms,
    ) {
        Ok(approval) => Json(json!({
            "approval": with_timestamps(serde_json::to_value(&approval).unwrap_or(json!({})))
        }))
        .into_response(),
        Err(e) => store_error_response(e),
    }
}

pub async fn handle_get_artifact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(artifact_id): Path<String>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    match state.kernel.store().get_artifact(&artifact_id) {
        Ok(Some(artifact)) => Json(json!({"artifact": artifact})).into_response(),
        Ok(None) => store_error_response(StoreError::NotFound(format!("artifact {artifact_id}"))),
        Err(e) => store_error_response(e),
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
    match state.kernel.store().read_artifact_bytes(&artifact_id) {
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
        Ok(None) => store_error_response(StoreError::NotFound(format!("artifact {artifact_id}"))),
        Err(e) => store_error_response(e),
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
        Ok(value) => Json(value).into_response(),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("{e:#}")})),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub struct ProcessInputRequest {
    pub data: String,
}

pub async fn handle_process_input(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(process_id): Path<String>,
    Json(req): Json<ProcessInputRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    match state.kernel.process_input(&process_id, &req.data).await {
        Ok(()) => Json(json!({"ok": true})).into_response(),
        Err(e) => (
            StatusCode::CONFLICT,
            Json(json!({"error": format!("{e:#}")})),
        )
            .into_response(),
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
    match state.kernel.process_kill(&process_id).await {
        Ok(value) => Json(value).into_response(),
        Err(e) => (
            StatusCode::CONFLICT,
            Json(json!({"error": format!("{e:#}")})),
        )
            .into_response(),
    }
}

pub async fn handle_kernel_health(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    Json(state.kernel.health()).into_response()
}

// ---- web ui compatibility ----

#[derive(Debug, Deserialize)]
pub struct AgentTurnCompatRequest {
    pub session_id: String,
    pub prompt: String,
    #[serde(default)]
    pub provider: Option<String>,
}

/// POST /api/agent/turn as kernel task/run creation. One active
/// run per session: a concurrent second turn is a 409, never a
/// lost-update race (medium 11).
pub async fn handle_agent_turn_compat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AgentTurnCompatRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let session = state.sessions.lock().await.get(&req.session_id).cloned();
    let Some(session) = session else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("Session '{}' not loaded", req.session_id)})),
        )
            .into_response();
    };
    if let Ok(Some(active)) = state.kernel.store().active_run_for_session(&req.session_id) {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "a turn is already active for this session",
                "active_run_id": active.id,
                "status": active.status,
            })),
        )
            .into_response();
    }
    let workspace = session.workspace_root.clone();
    let seed = serde_json::to_string(&session).ok();
    let create = CreateTaskRequest {
        title: Some(format!("web turn {}", req.session_id)),
        prompt: req.prompt.clone(),
        source_kind: "web".to_string(),
        source_ref: Some(req.session_id.clone()),
        repo_path: Some(workspace.display().to_string()),
        workspace_mode: WorkspaceMode::ExistingCheckout,
        base_ref: None,
        routing: json!({"pinned_entry": req.provider}),
        budget: Budget::default(),
        verification: Vec::new(),
        priority: 10,
        grants: vec![
            GrantScope {
                capability: Some("existing_checkout_write".to_string()),
                path: Some(
                    workspace
                        .canonicalize()
                        .unwrap_or_else(|_| workspace.clone())
                        .display()
                        .to_string(),
                ),
                ..Default::default()
            },
            GrantScope {
                capability: Some("shared_workspace_write".to_string()),
                path: Some(workspace.display().to_string()),
                ..Default::default()
            },
        ],
        seed_session_json: seed,
        session_id: Some(req.session_id.clone()),
    };
    match state.kernel.create_task(&create, None) {
        Ok(created) => {
            // Sync the session cache from the checkpoint when the
            // run finishes, so session load/list stay coherent.
            let kernel = state.kernel.clone();
            let sessions = state.sessions.clone();
            let run_id = created.run.id.clone();
            let session_id = req.session_id.clone();
            tokio::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    let run = kernel.store().get_run(&run_id).ok().flatten();
                    match run {
                        Some(run)
                            if run_is_terminal(&run.status)
                                || run.status == "needs_attention"
                                || run.status == "interrupted" =>
                        {
                            if let Ok(Some(checkpoint)) = kernel.store().load_checkpoint(&run_id) {
                                if let Ok(session) = serde_json::from_str::<
                                    agy_session::models::CanonicalSession,
                                >(&checkpoint)
                                {
                                    let _ = save_session(&session);
                                    sessions.lock().await.insert(session_id.clone(), session);
                                }
                            }
                            break;
                        }
                        Some(_) => continue,
                        None => break,
                    }
                }
            });
            Json(json!({
                "turn_id": created.run.id,
                "run_id": created.run.id,
                "task_id": created.task.id,
            }))
            .into_response()
        }
        Err(e) => store_error_response(e),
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
                .store()
                .get_approval(approval_id)
                .ok()
                .flatten();
            let (name, diff_preview) = match &approval {
                Some(a) => {
                    let detail: Value = serde_json::from_str(&a.detail_json).unwrap_or(json!({}));
                    (
                        detail
                            .get("tool_name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&a.kind)
                            .to_string(),
                        detail.get("diff_preview").cloned().unwrap_or(Value::Null),
                    )
                }
                None => (String::new(), Value::Null),
            };
            Some(json!({
                "type": "tool_proposed",
                "call_id": payload.get("tool_call_id").cloned().unwrap_or(json!("")),
                "name": name,
                "summary": payload.get("summary").cloned().unwrap_or(json!("")),
                "diff_preview": diff_preview,
                "needs_approval": true,
                "approval_id": approval_id,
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
        .store()
        .get_run(&run_id)
        .ok()
        .flatten()
        .is_none()
    {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "Turn not found"})),
        )
            .into_response();
    }
    struct StreamState {
        state: AppState,
        run_id: String,
        seq: i64,
        done: bool,
    }
    let stream = futures_util::stream::unfold(
        StreamState {
            state,
            run_id,
            seq: 0,
            done: false,
        },
        |mut st| async move {
            if st.done {
                return None;
            }
            loop {
                let events = st
                    .state
                    .kernel
                    .store()
                    .events_after(st.seq, Some(&st.run_id), 50)
                    .unwrap_or_default();
                for event in events {
                    st.seq = event.seq;
                    if let Some(translated) = translate_event(&st.state, &event) {
                        if translated.get("type").and_then(|v| v.as_str()) == Some("turn_finished")
                        {
                            st.done = true;
                        }
                        return Some((
                            Ok::<SseEvent, Infallible>(
                                SseEvent::default().data(translated.to_string()),
                            ),
                            st,
                        ));
                    }
                }
                let run = st.state.kernel.store().get_run(&st.run_id).ok().flatten();
                match run {
                    Some(run)
                        if run_is_terminal(&run.status) || run.status == "needs_attention" =>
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
                        tokio::time::sleep(Duration::from_millis(150)).await;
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
pub struct AgentApproveCompatRequest {
    pub turn_id: String,
    pub decision: String,
}

pub async fn handle_agent_approve_compat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AgentApproveCompatRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let pending = state
        .kernel
        .store()
        .pending_approval_for_run(&req.turn_id)
        .ok()
        .flatten();
    let Some(approval) = pending else {
        return Json(json!({"ok": false, "message": "No pending approval"})).into_response();
    };
    let (approve, scope) = match req.decision.to_lowercase().as_str() {
        "approve" | "yes" => (true, "once"),
        // "always" is now a task-scoped grant, not session-wide.
        "always" => (true, "task"),
        _ => (false, "once"),
    };
    match state
        .kernel
        .decide_approval(&approval.id, approve, "web", None, None, scope, None)
    {
        Ok(_) => Json(json!({"ok": true})).into_response(),
        Err(e) => store_error_response(e),
    }
}

#[derive(Debug, Deserialize)]
pub struct AgentCancelCompatRequest {
    pub turn_id: String,
}

pub async fn handle_agent_cancel_compat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AgentCancelCompatRequest>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    match state.kernel.cancel_run(&req.turn_id) {
        Ok(_) => Json(json!({"ok": true})).into_response(),
        Err(e) => store_error_response(e),
    }
}
