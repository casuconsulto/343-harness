//! Slice 4 §11 api: registry / provider candidates / promotions.
//!
//! Trust rules (slice-1 http discipline, spec §11):
//! - mutating calls take idempotency keys; replay is checked
//!   before state guards, so a retried promotion returns the
//!   original record instead of 409ing on the moved channel.
//! - privileged fields (actor/decided_by/state/tier/secret
//!   values/…) are rejected by name; unknown fields too.
//! - promote/revoke/probe/decide/deploy are operator-only:
//!   view sessions are classified OperatorOnly in views_api and
//!   refused again here by name; prod decide is oz-only
//!   unconditionally, hotfix included (also enforced in the
//!   kernel store by actor surface).
//! - registry/candidate/promotion reads are Read capability for
//!   view sessions.
//!
//! Persistence is the kernel store tables (§11); every
//! transition appends its kernel event inside the store
//! transaction. Deploy checklist records are file-backed in
//! the state home (accretion::DeployState) until a kernel
//! deploys table exists.

use crate::accretion::{
    deploy_rollback, evaluate_gates, execute_deploy_promotion, load_accretion_config, sha256_file,
    spawn_preview, verify_preview, Actor, ActorKind, Channel as CliChannel, GateInput,
    PreviewProvider, PreviewSpec, PreviewVerifyOptions,
};
use crate::kernel_api::{api_error, normalize_idempotency_key};
use crate::server::{check_auth, normalize_api_token, AppState};
use crate::views_api::{principal_from_headers, Principal};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use kernel::store::StoreError;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::sync::Arc;

const PRIVILEGED_FIELDS: &[&str] = &[
    "actor",
    "decided_by",
    "requested_by",
    "source_kind",
    "state",
    "channel",
    "tier",
    "tier_evidence",
    "grants",
    "seed_session_json",
    "api_key",
    "key",
    "secret",
    "token",
    "password",
    "authorization",
];

fn home(state: &AppState) -> PathBuf {
    state.kernel.owner_store().home().to_path_buf()
}

fn auto_preview(state: &AppState) -> bool {
    state
        .kernel
        .owner_store()
        .kernel_config()
        .accretion
        .auto_preview
}

fn actor_from_principal(principal: &Principal) -> Actor {
    match principal {
        Principal::Operator { identity } => Actor {
            kind: ActorKind::Operator,
            identity: identity.clone(),
        },
        Principal::View {
            view_id, version, ..
        } => Actor {
            kind: ActorKind::View,
            identity: format!("{view_id}@{version}"),
        },
        Principal::Anonymous => Actor {
            kind: ActorKind::Agent,
            identity: "anonymous".to_string(),
        },
    }
}

fn kernel_actor(actor: &Actor) -> kernel::Actor {
    match actor.kind {
        ActorKind::Oz | ActorKind::Operator => kernel::Actor::operator(actor.identity.clone()),
        ActorKind::Agent | ActorKind::Policy => kernel::Actor::agent(actor.identity.clone()),
        ActorKind::View => kernel::Actor::view(actor.identity.clone()),
    }
}

/// Operator-surface gate for mutating accretion routes. View
/// sessions get a named 403 here even though the middleware
/// already classified these routes OperatorOnly (defense in
/// depth; direct handler calls in tests hit this).
fn require_operator(
    state: &AppState,
    headers: &HeaderMap,
    action: &str,
) -> Result<Actor, Response> {
    if let Err(resp) = check_auth(headers, &state.api_token) {
        return Err(resp);
    }
    let actor = actor_from_principal(&principal_from_headers(state, headers));
    if actor.oz_surface() {
        Ok(actor)
    } else {
        Err(api_error(
            state,
            StatusCode::FORBIDDEN,
            "operator_only",
            format!(
                "{} may not {action}: operator-only route (agent/view surfaces get 403 by name)",
                actor.provenance()
            ),
            json!({ "principal": actor.provenance(), "action": action }),
        ))
    }
}

/// Promotion/prod surfaces require a configured operator token
/// specifically: tokenless loopback is reachable by any same-uid
/// task shell, so it is not an operator credential for channel
/// moves, probe key use, or deploy rollback. Other routes keep
/// their existing tokenless-loopback semantics.
fn require_token_configured(state: &AppState, action: &str) -> Result<(), Response> {
    if normalize_api_token(state.api_token.clone()).is_some() {
        Ok(())
    } else {
        Err(api_error(
            state,
            StatusCode::FORBIDDEN,
            "operator_token_required",
            format!(
                "{action} requires a configured operator token; tokenless loopback does not authorize promotion/prod surfaces"
            ),
            json!({ "action": action }),
        ))
    }
}

/// Live pool (name, env names) pairs for candidate collision /
/// env-reuse checks and preview key isolation.
fn live_pool_envs(state: &AppState) -> Vec<(String, Vec<String>)> {
    state
        .router
        .config()
        .pool
        .iter()
        .map(|entry| {
            let mut envs: Vec<String> = Vec::new();
            if let Some(env) = &entry.api_key_env {
                envs.push(env.clone());
            }
            envs.extend(entry.api_key_envs.iter().cloned());
            if let Some(env) = &entry.account_id_env {
                envs.push(env.clone());
            }
            (entry.name.clone(), envs)
        })
        .collect()
}

fn require_read(state: &AppState, headers: &HeaderMap) -> Result<Actor, Response> {
    if let Err(resp) = check_auth(headers, &state.api_token) {
        return Err(resp);
    }
    Ok(actor_from_principal(&principal_from_headers(
        state, headers,
    )))
}

/// Closed body shape: privileged fields rejected by name first,
/// then unknown fields. Never silently dropped.
fn validate_body(
    state: &AppState,
    body: &Value,
    allowed: &[&str],
) -> Result<Map<String, Value>, Response> {
    let Some(obj) = body.as_object() else {
        return Err(api_error(
            state,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "request body must be a JSON object",
            json!({}),
        ));
    };
    let privileged: Vec<&str> = PRIVILEGED_FIELDS
        .iter()
        .filter(|f| obj.contains_key(**f) && !allowed.contains(f))
        .copied()
        .collect();
    if !privileged.is_empty() {
        return Err(api_error(
            state,
            StatusCode::BAD_REQUEST,
            "privileged_field_rejected",
            format!(
                "field(s) {} are not accepted over http; provenance is derived from the authenticated surface and secrets arrive by env-var name only",
                privileged.join(", ")
            ),
            json!({ "fields": privileged }),
        ));
    }
    let unknown: Vec<String> = obj
        .keys()
        .filter(|k| !allowed.contains(&k.as_str()))
        .cloned()
        .collect();
    if !unknown.is_empty() {
        return Err(api_error(
            state,
            StatusCode::BAD_REQUEST,
            "unknown_field",
            format!("unknown field(s): {}", unknown.join(", ")),
            json!({ "fields": unknown }),
        ));
    }
    Ok(obj.clone())
}

fn idempotency_key(headers: &HeaderMap) -> Option<String> {
    normalize_idempotency_key(
        headers
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string()),
    )
}

/// Idempotent mutation under the in-process command_lock (H9):
/// replay lookup, execution, and record are serialized so
/// concurrent same-key calls cannot both execute. A record
/// failure after mutation is surfaced as a named 500, never
/// swallowed.
async fn idempotent(
    state: &AppState,
    headers: &HeaderMap,
    kind: &str,
    target: Option<&str>,
    body: &Value,
    f: impl FnOnce() -> Result<Value, Response>,
) -> Response {
    let _guard = state.command_lock.lock().await;
    idempotent_locked(state, headers, kind, target, body, f)
}

/// `idempotent` for callers already holding command_lock across
/// async work (probe/decide/create with preview verification).
fn idempotent_locked(
    state: &AppState,
    headers: &HeaderMap,
    kind: &str,
    target: Option<&str>,
    body: &Value,
    f: impl FnOnce() -> Result<Value, Response>,
) -> Response {
    let key = idempotency_key(headers);
    let request_hash =
        kernel::OwnerStore::command_request_hash(&[kind, target.unwrap_or(""), &body.to_string()]);
    if let Some(key) = &key {
        match state
            .kernel
            .owner_store()
            .command_replay(key, &request_hash)
        {
            Ok(Some(mut stored)) => {
                if let Some(obj) = stored.as_object_mut() {
                    obj.insert("replayed".to_string(), json!(true));
                    obj.insert("idempotency_key".to_string(), json!(key));
                }
                return Json(stored).into_response();
            }
            Ok(None) => {}
            Err(e) => {
                return api_error(
                    state,
                    StatusCode::CONFLICT,
                    "idempotency_conflict",
                    e.to_string(),
                    json!({}),
                );
            }
        }
    }
    match f() {
        Ok(mut value) => {
            if let Some(key) = &key {
                if let Err(e) = state.kernel.owner_store().command_record(
                    key,
                    kind,
                    target,
                    &request_hash,
                    value.clone(),
                ) {
                    return api_error(
                        state,
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "idempotency_record_failed",
                        format!(
                            "mutation executed but recording its idempotent result failed ({e}); do not retry blindly — read current state first"
                        ),
                        json!({ "result": value }),
                    );
                }
                if let Some(obj) = value.as_object_mut() {
                    obj.insert("replayed".to_string(), json!(false));
                    obj.insert("idempotency_key".to_string(), json!(key));
                }
            }
            Json(value).into_response()
        }
        Err(resp) => resp,
    }
}

/// Replay check for handlers that hold command_lock across
/// async work. Returns Some(response) on replay/conflict.
fn replay_check(
    state: &AppState,
    headers: &HeaderMap,
    kind: &str,
    target: Option<&str>,
    body: &Value,
) -> Option<Response> {
    let key = idempotency_key(headers)?;
    let request_hash =
        kernel::OwnerStore::command_request_hash(&[kind, target.unwrap_or(""), &body.to_string()]);
    match state
        .kernel
        .owner_store()
        .command_replay(&key, &request_hash)
    {
        Ok(Some(mut stored)) => {
            if let Some(obj) = stored.as_object_mut() {
                obj.insert("replayed".to_string(), json!(true));
                obj.insert("idempotency_key".to_string(), json!(key));
            }
            Some(Json(stored).into_response())
        }
        Ok(None) => None,
        Err(e) => Some(api_error(
            state,
            StatusCode::CONFLICT,
            "idempotency_conflict",
            e.to_string(),
            json!({}),
        )),
    }
}

/// Record a completed locked mutation; failure is surfaced.
fn record_result(
    state: &AppState,
    headers: &HeaderMap,
    kind: &str,
    target: Option<&str>,
    body: &Value,
    mut value: Value,
) -> Response {
    if let Some(key) = idempotency_key(headers) {
        let request_hash = kernel::OwnerStore::command_request_hash(&[
            kind,
            target.unwrap_or(""),
            &body.to_string(),
        ]);
        if let Err(e) = state.kernel.owner_store().command_record(
            &key,
            kind,
            target,
            &request_hash,
            value.clone(),
        ) {
            return api_error(
                state,
                StatusCode::INTERNAL_SERVER_ERROR,
                "idempotency_record_failed",
                format!(
                    "mutation executed but recording its idempotent result failed ({e}); do not retry blindly — read current state first"
                ),
                json!({ "result": value }),
            );
        }
        if let Some(obj) = value.as_object_mut() {
            obj.insert("replayed".to_string(), json!(false));
            obj.insert("idempotency_key".to_string(), json!(key));
        }
    }
    Json(value).into_response()
}

fn store_error(state: &AppState, e: StoreError) -> Response {
    let (status, code, message) = match &e {
        StoreError::NotFound(msg) => (StatusCode::NOT_FOUND, "not_found", msg.clone()),
        StoreError::Conflict(msg) => (StatusCode::CONFLICT, "conflict", msg.clone()),
        StoreError::InvalidTransition(msg) => {
            (StatusCode::CONFLICT, "invalid_transition", msg.clone())
        }
        StoreError::Validation(msg)
            if msg.contains("oz's call")
                || msg.contains("operator surface")
                || msg.contains("view surface") =>
        {
            (StatusCode::FORBIDDEN, "operator_only", msg.clone())
        }
        StoreError::Validation(msg) => (StatusCode::BAD_REQUEST, "validation", msg.clone()),
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "internal kernel error".to_string(),
        ),
    };
    api_error(state, status, code, message, json!({}))
}

fn named_error(state: &AppState, message: String) -> Response {
    let status = if message.contains("not found") {
        StatusCode::NOT_FOUND
    } else if message.contains("_only") {
        StatusCode::FORBIDDEN
    } else if message.contains("rollback_target")
        || message.contains("confirmation_required")
        || message.contains("channel_skip")
        || message.contains("noop")
        || message.contains("terminal")
        || message.contains("auto_preview_disabled")
        || message.contains("already_decided")
    {
        StatusCode::CONFLICT
    } else {
        StatusCode::BAD_REQUEST
    };
    let code = message
        .split(':')
        .next()
        .unwrap_or("accretion_error")
        .trim()
        .to_string();
    api_error(state, status, &code, message, json!({}))
}

fn redacted(state: &AppState, value: Value) -> Value {
    state.kernel.owner_store().redactor().redact_value(&value)
}

fn append_event(state: &AppState, kind: &str, actor: &Actor, payload: Value) {
    let actor_kind = match actor.kind {
        ActorKind::Oz | ActorKind::Operator => "operator",
        ActorKind::Agent => "agent",
        ActorKind::View => "view",
        ActorKind::Policy => "policy",
    };
    let mut payload = payload;
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("schema_version".to_string(), json!(1));
        obj.insert("actor".to_string(), json!(actor.provenance()));
    }
    let _ = state
        .kernel
        .owner_store()
        .append_event(None, None, kind, actor_kind, payload);
}

// ---- registry reads ------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct RegistryQuery {
    pub kind: Option<String>,
    pub channel: Option<String>,
}

pub async fn handle_list_registry(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<RegistryQuery>,
) -> Response {
    if let Err(resp) = require_read(&state, &headers) {
        return resp;
    }
    match state.kernel.owner_store().list_registry_artifacts(
        query.kind.as_deref(),
        query.channel.as_deref(),
        1000,
    ) {
        Ok(artifacts) => Json(redacted(
            &state,
            json!({ "artifacts": artifacts, "count": artifacts.len() }),
        ))
        .into_response(),
        Err(e) => store_error(&state, e),
    }
}

pub async fn handle_get_registry_artifact(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((kind, name)): Path<(String, String)>,
) -> Response {
    if let Err(resp) = require_read(&state, &headers) {
        return resp;
    }
    let store = state.kernel.owner_store();
    match store.list_registry_artifacts(Some(&kind), None, 10_000) {
        Ok(rows) => {
            let versions: Vec<_> = rows.into_iter().filter(|r| r.name == name).collect();
            if versions.is_empty() {
                return api_error(
                    &state,
                    StatusCode::NOT_FOUND,
                    "not_found",
                    format!("registry artifact {kind}/{name} not found"),
                    json!({}),
                );
            }
            let mut history = Vec::new();
            for version in &versions {
                if let Ok(rows) = store.registry_history(&version.id) {
                    history.extend(rows);
                }
            }
            Json(redacted(
                &state,
                json!({
                    "kind": kind,
                    "name": name,
                    "versions": versions,
                    "promotions": history,
                }),
            ))
            .into_response()
        }
        Err(e) => store_error(&state, e),
    }
}

// ---- registry mutations (operator-only) ----------------------------

pub async fn handle_promote_registry(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let actor = match require_operator(&state, &headers, "promote registry artifacts") {
        Ok(actor) => actor,
        Err(resp) => return resp,
    };
    let obj = match validate_body(
        &state,
        &body,
        &[
            "to_channel",
            "hotfix",
            "promotion_request_id",
            "preview_binary",
            "scratch_repo",
            "confirm",
        ],
    ) {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    let to_raw = obj
        .get("to_channel")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let Some(to) = kernel::Channel::parse(&to_raw) else {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "invalid_channel",
            "to_channel must be one of proposed|dev|preview|prod|rejected|revoked",
            json!({}),
        );
    };
    // Direct preview/prod promotion is not a shortcut around
    // gates + preview verification (B2): it requires a
    // configured operator token, an approved promotion request
    // bound to this artifact/channel with passed server-derived
    // gates, preview verification for preview, and confirm
    // naming the artifact for prod. proposed->dev stays direct.
    if let Err(resp) = require_token_configured(&state, "registry promotion") {
        return resp;
    }
    let _guard = state.command_lock.lock().await;
    if let Some(resp) = replay_check(&state, &headers, "registry.promote", Some(&id), &body) {
        return resp;
    }
    let hotfix = obj.get("hotfix").and_then(|v| v.as_bool()).unwrap_or(false);
    if matches!(to, kernel::Channel::Preview | kernel::Channel::Prod) {
        let Some(request_id) = obj.get("promotion_request_id").and_then(|v| v.as_str()) else {
            return api_error(
                &state,
                StatusCode::CONFLICT,
                "promotion_request_required",
                "direct preview/prod promotion requires promotion_request_id of an approved request with passed gates; create and decide a promotion request instead",
                json!({}),
            );
        };
        let store = state.kernel.owner_store();
        let request = match store.get_promotion_request(request_id) {
            Ok(Some(r)) => r,
            Ok(None) => {
                return api_error(
                    &state,
                    StatusCode::NOT_FOUND,
                    "not_found",
                    format!("promotion request {request_id} not found"),
                    json!({}),
                )
            }
            Err(e) => return store_error(&state, e),
        };
        if let Err(resp) = validate_request_binding(&state, &request) {
            return resp;
        }
        if request.state != "approved"
            || request.artifact_id.as_deref() != Some(id.as_str())
            || request.target_channel.as_deref() != Some(to.as_str())
        {
            return api_error(
                &state,
                StatusCode::CONFLICT,
                "promotion_request_mismatch",
                "promotion request is not an approved request for this artifact and channel",
                json!({}),
            );
        }
        if request.gates.get("passed").and_then(|v| v.as_bool()) != Some(true) {
            return api_error(
                &state,
                StatusCode::CONFLICT,
                "promotion_gates_not_passed",
                "approved request gates do not record a pass",
                json!({}),
            );
        }
        if to == kernel::Channel::Prod
            && obj.get("confirm").and_then(|v| v.as_str()) != Some(id.as_str())
        {
            return api_error(
                &state,
                StatusCode::CONFLICT,
                "deploy_confirmation_required",
                format!("confirm must name the artifact being promoted ({id})"),
                json!({}),
            );
        }
        if to == kernel::Channel::Preview {
            let (Some(binary), Some(scratch)) = (
                obj.get("preview_binary").and_then(|v| v.as_str()),
                obj.get("scratch_repo").and_then(|v| v.as_str()),
            ) else {
                return api_error(
                    &state,
                    StatusCode::CONFLICT,
                    "preview_verification_required",
                    "preview promotion requires preview_binary and scratch_repo for shadow verification",
                    json!({}),
                );
            };
            let expected_hash = gate_binary_hash(&request.gates).unwrap_or_default();
            if let Err(resp) =
                run_preview_verification(&state, binary, Some(scratch), &expected_hash).await
            {
                return resp;
            }
        }
    }
    let store = state.kernel.owner_store();
    // Rollback target is server-derived from current state.
    let rollback_target = store.get_registry_artifact(&id).ok().flatten().map(|a| {
        json!({
            "artifact_id": a.id, "kind": a.kind, "name": a.name,
            "version": a.version, "content_hash": a.content_hash,
            "channel": a.channel,
        })
    });
    match store.promote_artifact(
        &kernel_actor(&actor),
        &id,
        to,
        None,
        rollback_target,
    ) {
        Ok(artifact) => record_result(
            &state,
            &headers,
            "registry.promote",
            Some(&id),
            &body,
            redacted(
                &state,
                json!({
                    "artifact": artifact,
                    "to_channel": to.as_str(),
                    "basis": if hotfix && to == kernel::Channel::Prod {
                        "oz_decision_hotfix"
                    } else {
                        "oz_decision"
                    },
                }),
            ),
        ),
        Err(e) => store_error(&state, e),
    }
}

pub async fn handle_revoke_registry(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let actor = match require_operator(&state, &headers, "revoke registry artifacts") {
        Ok(actor) => actor,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_token_configured(&state, "registry revoke") {
        return resp;
    }
    let obj = match validate_body(&state, &body, &["reason"]) {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    idempotent(
        &state,
        &headers,
        "registry.revoke",
        Some(&id),
        &body,
        || {
            let reason = obj.get("reason").and_then(|v| v.as_str());
            match state
                .kernel
                .owner_store()
                .revoke_artifact(&kernel_actor(&actor), &id, reason)
            {
                Ok(artifact) => Ok(redacted(&state, json!({ "artifact": artifact }))),
                Err(e) => Err(store_error(&state, e)),
            }
        },
    )
    .await
}

pub async fn handle_rollback_registry(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let actor = match require_operator(&state, &headers, "roll back registry artifacts") {
        Ok(actor) => actor,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_token_configured(&state, "registry rollback") {
        return resp;
    }
    let obj = match validate_body(&state, &body, &["reason", "evidence_artifact_id"]) {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    idempotent(
        &state,
        &headers,
        "registry.rollback",
        Some(&id),
        &body,
        || {
            let evidence_artifact_id = obj
                .get("evidence_artifact_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            match state.kernel.owner_store().rollback_artifact(
                &kernel_actor(&actor),
                &id,
                evidence_artifact_id.as_deref(),
            ) {
                Ok(artifact) => Ok(redacted(&state, json!({ "artifact": artifact }))),
                Err(e) => Err(store_error(&state, e)),
            }
        },
    )
    .await
}

// ---- provider candidates (§6.1) ------------------------------------

pub async fn handle_list_candidates(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_read(&state, &headers) {
        return resp;
    }
    match state.kernel.owner_store().list_provider_candidates(None) {
        Ok(candidates) => Json(redacted(
            &state,
            json!({ "candidates": candidates, "count": candidates.len() }),
        ))
        .into_response(),
        Err(e) => store_error(&state, e),
    }
}

const CANDIDATE_FIELDS: &[&str] = &[
    "name",
    "protocol",
    "base_url",
    "api_key_env",
    "api_key_envs",
    "key_env",
    "account_id_env",
    "model",
    "context_window",
    "claims_tools",
    "claims_vision",
    "claims_streaming",
    "priority",
    // configured_tier deliberately absent: tier is evidence,
    // never a definition assertion (H6).
];

pub async fn handle_add_candidate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let actor = match require_operator(&state, &headers, "add provider candidates") {
        Ok(actor) => actor,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_token_configured(&state, "provider candidate add") {
        return resp;
    }
    let obj = match validate_body(&state, &body, CANDIDATE_FIELDS) {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    let mut definition = obj.clone();
    if !definition.contains_key("api_key_env") {
        if let Some(key_env) = definition.remove("key_env") {
            definition.insert("api_key_env".to_string(), key_env);
        }
    } else {
        definition.remove("key_env");
    }
    let definition = Value::Object(definition);
    let parsed = match router::accretion::parse_candidate_definition_json(&definition.to_string()) {
        Ok(parsed) => parsed,
        Err(e) => {
            return api_error(
                &state,
                StatusCode::BAD_REQUEST,
                "invalid_candidate_definition",
                e.to_string(),
                json!({}),
            )
        }
    };
    // Name collision / env reuse against the live pool (H5).
    if let Err(e) =
        router::accretion::validate_candidate_against_pool(&parsed, &live_pool_envs(&state))
    {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "candidate_collision",
            e.to_string(),
            json!({}),
        );
    }
    let name = parsed.name.clone();
    let stored = serde_json::to_value(&parsed).unwrap_or(definition);
    idempotent(
        &state,
        &headers,
        "provider.candidate_add",
        Some(&name),
        &body,
        || match state.kernel.owner_store().upsert_provider_candidate(
            &kernel_actor(&actor),
            &name,
            &stored,
        ) {
            Ok(candidate) => Ok(redacted(
                &state,
                json!({ "candidate": candidate, "in_rotation": false }),
            )),
            Err(e) => Err(store_error(&state, e)),
        },
    )
    .await
}

/// Resolve a stored evidence artifact and check kind + binding
/// metadata. Evidence ids that do not resolve, or resolve to
/// the wrong kind/candidate, are refused by name (H5).
fn resolve_evidence_artifact(
    state: &AppState,
    artifact_id: &str,
    expected_kind: &str,
    entry_name: &str,
) -> Result<(kernel::model::ArtifactRow, Value), Response> {
    let store = state.kernel.owner_store();
    let row = match store.get_artifact(artifact_id) {
        Ok(Some(row)) => row,
        Ok(None) => {
            return Err(api_error(
                state,
                StatusCode::CONFLICT,
                "evidence_artifact_missing",
                format!("evidence artifact {artifact_id} does not exist"),
                json!({}),
            ))
        }
        Err(e) => return Err(store_error(state, e)),
    };
    if row.kind != expected_kind {
        return Err(api_error(
            state,
            StatusCode::CONFLICT,
            "evidence_kind_mismatch",
            format!(
                "evidence artifact {artifact_id} is kind '{}', not '{expected_kind}'",
                row.kind
            ),
            json!({}),
        ));
    }
    let metadata: Value = serde_json::from_str(&row.metadata_json).unwrap_or(json!({}));
    if metadata.get("entry_name").and_then(|v| v.as_str()) != Some(entry_name) {
        return Err(api_error(
            state,
            StatusCode::CONFLICT,
            "evidence_binding_mismatch",
            format!("evidence artifact {artifact_id} is not bound to candidate '{entry_name}'"),
            json!({}),
        ));
    }
    let bytes = match store.read_artifact_bytes(artifact_id) {
        Ok(Some((_, bytes))) => bytes,
        _ => {
            return Err(api_error(
                state,
                StatusCode::CONFLICT,
                "evidence_artifact_unreadable",
                format!("evidence artifact {artifact_id} bytes unreadable"),
                json!({}),
            ))
        }
    };
    if kernel::sha256::sha256_hex(&bytes) != row.sha256 {
        return Err(api_error(
            state,
            StatusCode::CONFLICT,
            "evidence_hash_mismatch",
            format!("evidence artifact {artifact_id} bytes do not match its recorded hash"),
            json!({}),
        ));
    }
    let payload: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
    Ok((row, payload))
}

/// Validate candidate probe (+tier for prod) evidence from
/// stored artifacts before a preview/prod move rests on it.
fn validate_candidate_evidence(
    state: &AppState,
    candidate: &kernel::ProviderCandidateRow,
    definition: &router::accretion::ProviderCandidateDefinition,
    require_tier: bool,
) -> Result<Value, Response> {
    let Some(probe_id) = candidate.probe_artifact_ids.last() else {
        return Err(api_error(
            state,
            StatusCode::CONFLICT,
            "probe_evidence_missing",
            format!(
                "candidate '{}' has no probe evidence artifact",
                candidate.entry_name
            ),
            json!({}),
        ));
    };
    let (_, payload) =
        resolve_evidence_artifact(state, probe_id, "provider_probe", &candidate.entry_name)?;
    let report: router::accretion::ProbeReport = serde_json::from_value(payload).map_err(|e| {
        api_error(
            state,
            StatusCode::CONFLICT,
            "probe_evidence_invalid",
            format!("probe evidence does not parse: {e}"),
            json!({}),
        )
    })?;
    report
        .validate_binding(&candidate.entry_name, &definition.protocol)
        .map_err(|e| {
            api_error(
                state,
                StatusCode::CONFLICT,
                "probe_evidence_invalid",
                e,
                json!({}),
            )
        })?;
    if !report.passed {
        return Err(api_error(
            state,
            StatusCode::CONFLICT,
            "probe_not_passed",
            format!(
                "candidate '{}' latest probe did not pass",
                candidate.entry_name
            ),
            json!({}),
        ));
    }
    let mut summary = json!({
        "probe_artifact_id": probe_id,
        "probe_passed": true,
        "model": report.model,
        "tier": candidate.tier,
    });
    if require_tier {
        let (Some(tier), Some(tier_id)) = (&candidate.tier, &candidate.tier_evidence_artifact_id)
        else {
            return Err(api_error(
                state,
                StatusCode::CONFLICT,
                "tier_evidence_missing",
                format!(
                    "candidate '{}' has no evidence-backed tier; prod requires probe+benchmark tier assignment",
                    candidate.entry_name
                ),
                json!({}),
            ));
        };
        let (_, payload) =
            resolve_evidence_artifact(state, tier_id, "provider_benchmark", &candidate.entry_name)?;
        let benchmark: router::accretion::BenchmarkReport = serde_json::from_value(payload)
            .map_err(|e| {
                api_error(
                    state,
                    StatusCode::CONFLICT,
                    "tier_evidence_invalid",
                    format!("benchmark evidence does not parse: {e}"),
                    json!({}),
                )
            })?;
        if benchmark.candidate_name != candidate.entry_name
            || Some(benchmark.model.as_str()) != report.model.as_deref()
        {
            return Err(api_error(
                state,
                StatusCode::CONFLICT,
                "tier_evidence_binding_mismatch",
                "benchmark evidence is not bound to this candidate and probed model",
                json!({}),
            ));
        }
        // Recompute the tier from evidence; stored tier may not
        // exceed what evidence supports (H6).
        let evidence = router::accretion::TierEvidence {
            benchmark: Some(benchmark),
            probe: Some(report),
            context_window: None,
        };
        // Context comes from probe-discovered models inside the
        // report; recompute with it before comparing.
        let context = evidence.probe.as_ref().and_then(|p| p.discovered_context());
        let evidence = router::accretion::TierEvidence {
            context_window: context,
            ..evidence
        };
        let assignment =
            router::accretion::assign_tier_from_evidence(&evidence, chrono::Utc::now().timestamp());
        let stored_tier = match tier.as_str() {
            "weak" => router::config::CapabilityTier::Weak,
            "standard" => router::config::CapabilityTier::Standard,
            "strong" => router::config::CapabilityTier::Strong,
            _ => {
                return Err(api_error(
                    state,
                    StatusCode::CONFLICT,
                    "tier_evidence_invalid",
                    format!("stored tier '{tier}' is not a capability tier"),
                    json!({}),
                ))
            }
        };
        if stored_tier > assignment.evidence_tier {
            return Err(api_error(
                state,
                StatusCode::CONFLICT,
                "tier_exceeds_evidence",
                format!(
                    "stored tier {} exceeds evidence tier {}",
                    stored_tier.as_str(),
                    assignment.evidence_tier.as_str()
                ),
                json!({}),
            ));
        }
        summary["tier_evidence_artifact_id"] = json!(tier_id);
        summary["evidence_tier"] = json!(assignment.evidence_tier.as_str());
    }
    Ok(summary)
}

/// Probe one candidate (operator token required: the probe
/// sends the candidate-scoped key to the candidate host), then
/// run the benchmark pack and assign an evidence tier. Probe
/// and benchmark reports are server-generated artifacts bound
/// to the candidate; state moves only on stored evidence.
pub async fn handle_probe_candidate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let actor = match require_operator(&state, &headers, "probe provider candidates") {
        Ok(actor) => actor,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_token_configured(&state, "candidate probe") {
        return resp;
    }
    let obj = match validate_body(&state, &body, &["model"]) {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    let _guard = state.command_lock.lock().await;
    if let Some(resp) = replay_check(
        &state,
        &headers,
        "provider.candidate_probe",
        Some(&name),
        &body,
    ) {
        return resp;
    }
    let store = state.kernel.owner_store();
    let candidate = match store.get_provider_candidate(&name) {
        Ok(Some(candidate)) => candidate,
        Ok(None) => {
            return api_error(
                &state,
                StatusCode::NOT_FOUND,
                "not_found",
                format!("provider candidate {name} not found"),
                json!({}),
            )
        }
        Err(e) => return store_error(&state, e),
    };
    let definition =
        match router::accretion::parse_candidate_definition_json(&candidate.definition.to_string())
        {
            Ok(definition) => definition,
            Err(e) => {
                return api_error(
                    &state,
                    StatusCode::BAD_REQUEST,
                    "invalid_candidate_definition",
                    e.to_string(),
                    json!({}),
                )
            }
        };
    // Re-validate against the live pool at probe time: a
    // definition stored before these checks, or a pool that
    // changed since, must not send a prod/system key out.
    if let Err(e) =
        router::accretion::validate_candidate_against_pool(&definition, &live_pool_envs(&state))
    {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "candidate_collision",
            e.to_string(),
            json!({}),
        );
    }
    let Some(adapter) = router::AdapterRegistry::production().get(&definition.protocol) else {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "unknown_protocol",
            format!(
                "no adapter for protocol '{}'; candidate cannot be probed",
                definition.protocol
            ),
            json!({}),
        );
    };
    if let Err(e) = store.update_provider_candidate(
        &kernel_actor(&actor),
        &name,
        Some(kernel::ProviderCandidateState::Probing),
        None,
        None,
        None,
        None,
    ) {
        return store_error(&state, e);
    }
    let backend = router::accretion::AdapterProbeBackend::new(adapter);
    let mut options = router::accretion::ProbeOptions::new(chrono::Utc::now().timestamp());
    options.model = obj
        .get("model")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    // Only the validated candidate-scoped env name is resolved.
    let api_key = definition
        .api_key_env
        .as_deref()
        .and_then(|env| std::env::var(env).ok())
        .filter(|v| !v.trim().is_empty());
    let report =
        router::accretion::run_probe_suite(&backend, &definition, api_key.as_deref(), &options)
            .await;
    let report_json = serde_json::to_value(&report).unwrap_or(json!({}));
    let artifact = match store.create_artifact(
        None,
        None,
        "provider_probe",
        "application/json",
        report_json.to_string().as_bytes(),
        Some(&format!("probe {} passed={}", name, report.passed)),
        json!({
            "entry_name": name,
            "passed": report.passed,
            "model": report.model,
            "protocol": definition.protocol,
            "generated_by": "server_probe_suite",
        }),
    ) {
        Ok(artifact) => artifact,
        Err(e) => {
            // Evidence could not be stored: back to candidate,
            // error surfaced — never probed on unstored evidence.
            let _ = store.update_provider_candidate(
                &kernel_actor(&actor),
                &name,
                Some(kernel::ProviderCandidateState::Candidate),
                None,
                None,
                None,
                None,
            );
            return store_error(&state, e);
        }
    };
    let probe_artifact_id = artifact.id.clone();
    if !report.passed {
        return match store.update_provider_candidate(
            &kernel_actor(&actor),
            &name,
            Some(kernel::ProviderCandidateState::Candidate),
            Some(&probe_artifact_id),
            None,
            None,
            None,
        ) {
            Ok(candidate) => record_result(
                &state,
                &headers,
                "provider.candidate_probe",
                Some(&name),
                &body,
                redacted(
                    &state,
                    json!({
                        "candidate": candidate,
                        "probe": report_json,
                        "probe_artifact_id": probe_artifact_id,
                        "in_rotation": false,
                    }),
                ),
            ),
            Err(e) => store_error(&state, e),
        };
    }
    // Benchmark + tier from evidence (H6 wiring).
    let model = report.model.clone().unwrap_or_default();
    let pack = router::accretion::benchmark_pack_v0();
    let benchmark = router::accretion::run_benchmark_pack(
        &backend,
        &definition,
        &model,
        &pack,
        api_key.as_deref(),
        chrono::Utc::now().timestamp(),
    )
    .await;
    let benchmark_json = serde_json::to_value(&benchmark).unwrap_or(json!({}));
    let benchmark_artifact = match store.create_artifact(
        None,
        None,
        "provider_benchmark",
        "application/json",
        benchmark_json.to_string().as_bytes(),
        Some(&format!(
            "benchmark {} score={:.2}",
            name,
            benchmark.recomputed_ratio()
        )),
        json!({
            "entry_name": name,
            "model": model,
            "pack_version": benchmark.pack_version,
            "generated_by": "server_benchmark_pack",
        }),
    ) {
        Ok(artifact) => artifact,
        Err(e) => return store_error(&state, e),
    };
    let evidence = router::accretion::TierEvidence {
        benchmark: Some(benchmark),
        probe: Some(report),
        context_window: None,
    };
    let context = evidence.probe.as_ref().and_then(|p| p.discovered_context());
    let evidence = router::accretion::TierEvidence {
        context_window: context,
        ..evidence
    };
    let assignment =
        router::accretion::assign_tier_from_evidence(&evidence, chrono::Utc::now().timestamp());
    // Config may only lower; definition tier assertions are
    // rejected at validation, so no raise path exists here.
    let assignment = match router::accretion::apply_config_tier(assignment, None, None) {
        Ok(a) => a,
        Err(e) => {
            return api_error(
                &state,
                StatusCode::CONFLICT,
                "tier_assignment_failed",
                e.to_string(),
                json!({}),
            )
        }
    };
    match store.update_provider_candidate(
        &kernel_actor(&actor),
        &name,
        Some(kernel::ProviderCandidateState::Probed),
        Some(&probe_artifact_id),
        Some(assignment.tier.as_str()),
        Some(&benchmark_artifact.id),
        None,
    ) {
        Ok(candidate) => {
            append_event(
                &state,
                "provider.candidate_probed",
                &actor,
                json!({
                    "entry_name": name,
                    "passed": true,
                    "probe_artifact_id": probe_artifact_id,
                    "benchmark_artifact_id": benchmark_artifact.id,
                    "tier": assignment.tier.as_str(),
                }),
            );
            record_result(
                &state,
                &headers,
                "provider.candidate_probe",
                Some(&name),
                &body,
                redacted(
                    &state,
                    json!({
                        "candidate": candidate,
                        "probe": report_json,
                        "probe_artifact_id": probe_artifact_id,
                        "benchmark": benchmark_json,
                        "benchmark_artifact_id": benchmark_artifact.id,
                        "tier_assignment": assignment,
                        "in_rotation": false,
                    }),
                ),
            )
        }
        Err(e) => store_error(&state, e),
    }
}

// ---- promotion requests (§5.3) -------------------------------------

#[derive(Debug, Deserialize)]
pub struct PromotionsQuery {
    pub state: Option<String>,
}

pub async fn handle_list_promotions(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<PromotionsQuery>,
) -> Response {
    if let Err(resp) = require_read(&state, &headers) {
        return resp;
    }
    match state
        .kernel
        .owner_store()
        .list_promotion_requests(query.state.as_deref(), 1000)
    {
        Ok(requests) => Json(redacted(
            &state,
            json!({ "promotions": requests, "count": requests.len() }),
        ))
        .into_response(),
        Err(e) => store_error(&state, e),
    }
}

const PROMOTION_REQUEST_FIELDS: &[&str] = &[
    "kind",
    "task_id",
    "artifact_id",
    "candidate_name",
    "manifest",
    "payload",
    "payload_b64",
    "to_channel",
    "gates",
    "hotfix",
    // Operator-only recorded oz review decision for
    // policy-surface diffs; stamped server-side, ignored from
    // non-operator actors.
    "oz_review",
    // rollback_target deliberately absent: server-derived.
];

/// Kind/target exactness for a stored promotion request (B2):
/// exactly one target, matching kind. A bundled request created
/// before this check (or by another surface) cannot decide.
fn validate_request_binding(
    state: &AppState,
    request: &kernel::PromotionRequestRow,
) -> Result<(), Response> {
    let ok = match request.kind.as_str() {
        "deploy" | "artifact" => {
            request.artifact_id.is_some() && request.provider_entry_name.is_none()
        }
        "provider" => request.provider_entry_name.is_some() && request.artifact_id.is_none(),
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(api_error(
            state,
            StatusCode::CONFLICT,
            "promotion_kind_target_mismatch",
            format!(
                "promotion request {} kind '{}' does not match its targets (artifact_id={:?}, candidate={:?}); exactly one target matching kind is required",
                request.id, request.kind, request.artifact_id, request.provider_entry_name
            ),
            json!({}),
        ))
    }
}

fn gate_binary_hash(gates: &Value) -> Option<String> {
    gates
        .get("gates")
        .and_then(|g| g.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|g| g.get("name").and_then(|n| n.as_str()) == Some("build"))
        })
        .and_then(|g| g.pointer("/evidence/binary_hash"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

fn decode_payload_b64(text: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Result<u32, String> {
        match c {
            b'A'..=b'Z' => Ok((c - b'A') as u32),
            b'a'..=b'z' => Ok((c - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((c - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 payload".to_string()),
        }
    }
    let clean: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return Err("payload_b64 must be non-empty base64".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for chunk in clean.chunks(4) {
        let pad = chunk.iter().filter(|b| **b == b'=').count();
        if pad > 2 {
            return Err("invalid base64 payload".to_string());
        }
        let mut n: u32 = 0;
        for (i, b) in chunk.iter().enumerate() {
            let v = if *b == b'=' { 0 } else { val(*b)? };
            n |= v << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if pad < 2 {
            out.push((n >> 8) as u8);
        }
        if pad < 1 {
            out.push(n as u8);
        }
    }
    if out.is_empty() {
        return Err("payload_b64 decoded to empty payload".to_string());
    }
    Ok(out)
}

fn run_gate_command(worktree: &std::path::Path, args: &[&str]) -> (bool, String) {
    // Resolve cargo even when the daemon PATH lacks ~/.cargo/bin.
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| {
        let home_cargo = std::env::var("HOME")
            .map(|h| PathBuf::from(h).join(".cargo/bin/cargo"))
            .unwrap_or_default();
        if home_cargo.exists() {
            home_cargo.to_string_lossy().into_owned()
        } else {
            "cargo".to_string()
        }
    });
    let mut command = std::process::Command::new(cargo);
    command
        .args(args)
        .current_dir(worktree)
        .env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".to_string()),
        )
        .env("CARGO_TERM_COLOR", "never");
    for var in ["HOME", "CARGO_HOME", "RUSTUP_HOME", "TMPDIR"] {
        if let Ok(v) = std::env::var(var) {
            command.env(var, v);
        }
    }
    match command.output() {
        Ok(out) => {
            let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&out.stderr));
            // Bound stored logs; keep the tail where results live.
            if text.len() > 2_000_000 {
                text = text[text.len() - 2_000_000..].to_string();
            }
            (out.status.success(), text)
        }
        Err(e) => (false, format!("cannot run cargo {}: {e}", args.join(" "))),
    }
}

fn git_output(worktree: &std::path::Path, args: &[&str]) -> Result<String, String> {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(worktree)
        .env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".to_string()),
        )
        .output()
        .map_err(|e| format!("cannot run git {}: {e}", args.join(" ")))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Server-derived gate evidence (B2): changed_files/diff from
/// the task worktree git state, test/fmt/clippy/build rerun by
/// the server in that worktree, test log stored as a hashed
/// artifact, review/quirk resolved from stored artifacts.
/// Caller gate JSON contributes only declarations that are
/// checked against this evidence (removed-test justifications,
/// migration naming, dependency source/license).
fn derive_server_gates(
    state: &AppState,
    task_id: &str,
    caller: GateInput,
    oz_review_stamp: Option<String>,
) -> Result<crate::accretion::GateReport, Response> {
    let store = state.kernel.owner_store();
    let task = match store.get_task(task_id) {
        Ok(Some(task)) => task,
        Ok(None) => {
            return Err(api_error(
                state,
                StatusCode::NOT_FOUND,
                "not_found",
                format!("task {task_id} not found; gates derive from a task worktree"),
                json!({}),
            ))
        }
        Err(e) => return Err(store_error(state, e)),
    };
    let runs = store.runs_for_task(task_id).unwrap_or_default();
    let run = runs
        .iter()
        .rev()
        .find(|r| r.worktree_path.as_deref().is_some_and(|p| !p.is_empty()));
    let Some(worktree_raw) = run.and_then(|r| r.worktree_path.clone()) else {
        return Err(api_error(
            state,
            StatusCode::CONFLICT,
            "gate_worktree_missing",
            format!(
                "task {task_id} has no recorded worktree; promotion gates cannot be server-derived"
            ),
            json!({}),
        ));
    };
    let worktree = PathBuf::from(&worktree_raw);
    if !worktree.is_dir() {
        return Err(api_error(
            state,
            StatusCode::CONFLICT,
            "gate_worktree_missing",
            format!("task worktree {worktree_raw} no longer exists"),
            json!({}),
        ));
    }
    let head = git_output(&worktree, &["rev-parse", "HEAD"])
        .map_err(|e| api_error(state, StatusCode::CONFLICT, "gate_git_failed", e, json!({})))?;
    let head = head.trim().to_string();
    let base = task
        .base_commit
        .clone()
        .or_else(|| run.and_then(|r| r.base_commit.clone()))
        .filter(|b| !b.trim().is_empty());
    let Some(base) = base else {
        return Err(api_error(
            state,
            StatusCode::CONFLICT,
            "gate_base_commit_missing",
            format!("task {task_id} has no recorded base commit; diff cannot be server-derived"),
            json!({}),
        ));
    };
    let status = git_output(&worktree, &["status", "--porcelain"]).unwrap_or_default();
    if !status.trim().is_empty() {
        return Err(api_error(
            state,
            StatusCode::CONFLICT,
            "gate_worktree_dirty",
            "task worktree has uncommitted changes; gate evidence must match a commit — commit first",
            json!({ "dirty": status.lines().take(50).collect::<Vec<_>>() }),
        ));
    }
    let diff_text = git_output(&worktree, &["diff", &format!("{base}..{head}")])
        .map_err(|e| api_error(state, StatusCode::CONFLICT, "gate_git_failed", e, json!({})))?;
    let changed_files: Vec<String> = git_output(
        &worktree,
        &["diff", "--name-only", &format!("{base}..{head}")],
    )
    .unwrap_or_default()
    .lines()
    .map(|l| l.trim().to_string())
    .filter(|l| !l.is_empty())
    .collect();

    // Server reruns in the worktree (secrets stripped from env).
    let (fmt_ok, _fmt_log) = run_gate_command(&worktree, &["fmt", "--all", "--", "--check"]);
    let (clippy_ok, clippy_log) =
        run_gate_command(&worktree, &["clippy", "--workspace", "--all-targets"]);
    let clippy_warnings: Vec<String> = clippy_log
        .lines()
        .filter(|l| l.trim_start().starts_with("warning"))
        .take(50)
        .map(|l| l.trim().to_string())
        .collect();
    let (_test_ok, test_log) = run_gate_command(&worktree, &["test", "--workspace"]);
    let (build_ok, _build_log) = run_gate_command(&worktree, &["build", "--release"]);
    let binary_path = worktree.join("target/release/harness");
    let binary_hash = if build_ok && binary_path.exists() {
        sha256_file(&binary_path).ok()
    } else {
        None
    };

    // Test log as a stored, hashed artifact bound to task/run/head.
    let test_log_sha256 = kernel::sha256::sha256_hex(test_log.as_bytes());
    let test_artifact = store
        .create_artifact(
            Some(task_id),
            run.map(|r| r.id.as_str()),
            "promotion_test_log",
            "text/plain",
            test_log.as_bytes(),
            Some(&format!("server test rerun {task_id}@{head}")),
            json!({
                "entry_name": task_id,
                "head_commit": head,
                "base_commit": base,
                "generated_by": "server_gate_rerun",
            }),
        )
        .map_err(|e| store_error(state, e))?;

    // Baseline: server-recorded max test count per repo, never
    // caller-supplied. First server run establishes it.
    let repo_key = task
        .repo_key
        .clone()
        .or_else(|| task.repo_path.clone())
        .unwrap_or_else(|| task_id.to_string());
    let baseline_path = home(state).join("gate-baselines.json");
    let mut baselines: Value = std::fs::read_to_string(&baseline_path)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(json!({}));
    let (passed_count, _, _) = crate::accretion::parse_test_log(&test_log);
    let baseline = baselines
        .get(&repo_key)
        .and_then(|v| v.get("count"))
        .and_then(|v| v.as_u64())
        .unwrap_or(passed_count);

    // Review evidence resolved from a stored artifact.
    let review = caller.review.as_ref().and_then(|claimed| {
        let artifact_id = claimed.artifact_id.as_deref()?;
        let row = store.get_artifact(artifact_id).ok().flatten()?;
        if !matches!(
            row.kind.as_str(),
            "review" | "diff_review" | "promotion_review"
        ) {
            return Some(crate::accretion::ReviewEvidence {
                reviewer: String::new(),
                verdict: String::new(),
                artifact_id: Some(artifact_id.to_string()),
                findings: vec![format!(
                    "review artifact kind '{}' is not a review kind",
                    row.kind
                )],
            });
        }
        let metadata: Value = serde_json::from_str(&row.metadata_json).unwrap_or(json!({}));
        Some(crate::accretion::ReviewEvidence {
            reviewer: metadata
                .get("reviewer")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            verdict: metadata
                .get("verdict")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            artifact_id: Some(artifact_id.to_string()),
            findings: claimed.findings.clone(),
        })
    });

    // Quirk evidence resolved likewise when claimed.
    let quirk = caller.quirk.as_ref().map(|claimed| {
        let passed = claimed
            .artifact_id
            .as_deref()
            .and_then(|id| store.get_artifact(id).ok().flatten())
            .filter(|row| {
                matches!(
                    row.kind.as_str(),
                    "provider_quirk" | "quirk_fixture" | "quirk_replay"
                )
            })
            .and_then(|row| {
                let metadata: Value = serde_json::from_str(&row.metadata_json).unwrap_or(json!({}));
                metadata.get("passed").and_then(|v| v.as_bool())
            })
            .unwrap_or(false);
        crate::accretion::QuirkEvidence {
            passed,
            fixtures: claimed.fixtures.clone(),
            artifact_id: claimed.artifact_id.clone(),
        }
    });

    // Policy-surface separation derived, not asserted: separate
    // only when every changed file is policy surface.
    let policy_files: Vec<&String> = changed_files
        .iter()
        .filter(|f| crate::accretion::is_policy_surface_path(f))
        .collect();
    let separate_policy_request =
        !policy_files.is_empty() && policy_files.len() == changed_files.len();

    let input = GateInput {
        author: format!("task:{task_id}"),
        build: Some(crate::accretion::BuildEvidence {
            ok: build_ok && binary_hash.is_some(),
            binary_path: Some(binary_path.to_string_lossy().into_owned()),
            binary_hash,
            target: caller.build.as_ref().and_then(|b| b.target.clone()),
        }),
        test_log: Some(test_log),
        test_log_sha256: Some(test_log_sha256),
        test_log_artifact_id: Some(test_artifact.id),
        head_commit: Some(head.clone()),
        base_commit: Some(base),
        diff_sha256: Some(kernel::sha256::sha256_hex(diff_text.as_bytes())),
        server_derived: true,
        baseline_test_count: Some(baseline),
        removed_tests: caller.removed_tests.clone(),
        fmt_ok: Some(fmt_ok),
        fmt_warnings: Vec::new(),
        clippy_ok: Some(clippy_ok),
        clippy_warnings,
        review,
        changed_files,
        diff_text: Some(diff_text),
        test_change_justifications: caller.test_change_justifications.clone(),
        migration: caller.migration.clone(),
        quirk,
        separate_policy_request,
        oz_review: oz_review_stamp,
        new_dependencies: caller.new_dependencies.clone(),
    };
    let report = evaluate_gates(&input);
    if report.passed {
        if let Some(obj) = baselines.as_object_mut() {
            obj.insert(
                repo_key,
                json!({ "count": passed_count.max(baseline), "head_commit": head }),
            );
            let _ = std::fs::write(
                &baseline_path,
                serde_json::to_string_pretty(&baselines).unwrap_or_default(),
            );
        }
    }
    Ok(report)
}

/// Create a promotion request. Kind/target exact; gates are
/// server-derived (code kinds) or stored-evidence-bound
/// (provider); a request exists only when gates pass.
/// dev→preview / probed→preview under recorded auto_preview
/// policy is decided immediately only after preview
/// verification (code) / evidence binding (provider) — forged
/// evidence cannot move a channel.
pub async fn handle_create_promotion(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let principal = principal_from_headers(&state, &headers);
    if matches!(principal, Principal::View { .. }) {
        return api_error(
            &state,
            StatusCode::FORBIDDEN,
            "operator_only",
            "view sessions may not create promotion requests; views are clients",
            json!({}),
        );
    }
    let actor = actor_from_principal(&principal);
    let obj = match validate_body(&state, &body, PROMOTION_REQUEST_FIELDS) {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    let kind = obj
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if !matches!(kind.as_str(), "deploy" | "artifact" | "provider") {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "invalid_promotion_kind",
            "kind must be deploy|artifact|provider",
            json!({}),
        );
    }
    let to_raw = obj
        .get("to_channel")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let Some(to) = CliChannel::parse(&to_raw) else {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "invalid_channel",
            "to_channel must be dev|preview|prod",
            json!({}),
        );
    };
    if let Err(resp) = require_token_configured(&state, "promotion request") {
        return resp;
    }
    // Kind/target exactness before anything is created.
    let artifact_id_in = obj
        .get("artifact_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let candidate_name = obj
        .get("candidate_name")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let has_manifest = obj.contains_key("manifest");
    let exact = match kind.as_str() {
        "deploy" => {
            artifact_id_in.is_some()
                && candidate_name.is_none()
                && !has_manifest
                && matches!(to, CliChannel::Preview | CliChannel::Prod)
        }
        "artifact" => (artifact_id_in.is_some() ^ has_manifest) && candidate_name.is_none(),
        "provider" => {
            candidate_name.is_some()
                && artifact_id_in.is_none()
                && !has_manifest
                && matches!(to, CliChannel::Preview | CliChannel::Prod)
        }
        _ => false,
    };
    if !exact {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "promotion_kind_target_mismatch",
            format!(
                "kind '{kind}' to '{}' requires exactly its own target (deploy: artifact_id, artifact: artifact_id xor manifest, provider: candidate_name)",
                to.as_str()
            ),
            json!({}),
        );
    }
    let task_id = obj
        .get("task_id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    if kind != "provider" && task_id.is_none() {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "promotion_task_required",
            "deploy/artifact promotion gates derive from a task worktree; task_id is required",
            json!({}),
        );
    }

    let _guard = state.command_lock.lock().await;
    if let Some(resp) = replay_check(&state, &headers, "promotion.request", None, &body) {
        return resp;
    }
    let store = state.kernel.owner_store();

    // Gates: provider evidence binding, or server-derived code gates.
    let (report_json, provider_evidence) = if kind == "provider" {
        let name = candidate_name.clone().unwrap();
        let candidate = match store.get_provider_candidate(&name) {
            Ok(Some(c)) => c,
            Ok(None) => {
                return api_error(
                    &state,
                    StatusCode::NOT_FOUND,
                    "not_found",
                    format!("provider candidate {name} not found"),
                    json!({}),
                )
            }
            Err(e) => return store_error(&state, e),
        };
        let definition = match router::accretion::parse_candidate_definition_json(
            &candidate.definition.to_string(),
        ) {
            Ok(d) => d,
            Err(e) => {
                return api_error(
                    &state,
                    StatusCode::BAD_REQUEST,
                    "invalid_candidate_definition",
                    e.to_string(),
                    json!({}),
                )
            }
        };
        if let Err(e) =
            router::accretion::validate_candidate_against_pool(&definition, &live_pool_envs(&state))
        {
            return api_error(
                &state,
                StatusCode::BAD_REQUEST,
                "candidate_collision",
                e.to_string(),
                json!({}),
            );
        }
        let expected_state = if to == CliChannel::Preview {
            "probed"
        } else {
            "preview"
        };
        if candidate.state != expected_state {
            return api_error(
                &state,
                StatusCode::CONFLICT,
                "candidate_state_mismatch",
                format!(
                    "candidate '{name}' is in state '{}'; promotion to {} requires '{expected_state}'",
                    candidate.state,
                    to.as_str()
                ),
                json!({}),
            );
        }
        let evidence = match validate_candidate_evidence(
            &state,
            &candidate,
            &definition,
            to == CliChannel::Prod,
        ) {
            Ok(evidence) => evidence,
            Err(resp) => return resp,
        };
        (
            json!({
                "passed": true,
                "kind": "provider_evidence",
                "evidence": evidence,
                "gates": [],
            }),
            Some(evidence),
        )
    } else {
        let caller_gates: GateInput = match obj.get("gates") {
            Some(value) => match serde_json::from_value(value.clone()) {
                Ok(g) => g,
                Err(e) => {
                    return api_error(
                        &state,
                        StatusCode::BAD_REQUEST,
                        "invalid_gates",
                        format!("gates evidence shape invalid: {e}"),
                        json!({}),
                    )
                }
            },
            None => GateInput::default(),
        };
        // oz review stamp only from the operator surface.
        let oz_stamp =
            if actor.oz_surface() && obj.get("oz_review").and_then(|v| v.as_bool()) == Some(true) {
                Some(format!("operator:{}:approve", actor.identity))
            } else {
                None
            };
        let state_clone = state.clone();
        let task_id_clone = task_id.clone().unwrap();
        let report = match tokio::task::spawn_blocking(move || {
            derive_server_gates(&state_clone, &task_id_clone, caller_gates, oz_stamp)
        })
        .await
        {
            Ok(Ok(report)) => report,
            Ok(Err(resp)) => return resp,
            Err(e) => {
                return api_error(
                    &state,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "gate_derivation_failed",
                    format!("gate derivation task failed: {e}"),
                    json!({}),
                )
            }
        };
        if !report.passed {
            return api_error(
                &state,
                StatusCode::UNPROCESSABLE_ENTITY,
                "promotion_gates_failed",
                "promotion gates failed; no request was created (each failure is named in gates)",
                json!({ "gates": report }),
            );
        }
        (serde_json::to_value(&report).unwrap_or(json!({})), None)
    };
    let _ = provider_evidence;

    // Register manifest artifact (artifact kind only, checked above).
    let mut artifact_id = artifact_id_in;
    if kind == "artifact" {
        if let Some(manifest_value) = obj.get("manifest") {
            let manifest = match kernel::parse_manifest_json(manifest_value) {
                Ok(m) => m,
                Err(e) => {
                    return api_error(
                        &state,
                        StatusCode::BAD_REQUEST,
                        "manifest_invalid",
                        e,
                        json!({}),
                    )
                }
            };
            // Payload bytes are required (H3): content_hash is
            // computed server-side over manifest + payload.
            let payload: Vec<u8> = match (
                obj.get("payload").and_then(|v| v.as_str()),
                obj.get("payload_b64").and_then(|v| v.as_str()),
            ) {
                (Some(text), None) if !text.is_empty() => text.as_bytes().to_vec(),
                (None, Some(b64)) => match decode_payload_b64(b64) {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        return api_error(
                            &state,
                            StatusCode::BAD_REQUEST,
                            "payload_invalid",
                            e,
                            json!({}),
                        )
                    }
                },
                _ => {
                    return api_error(
                        &state,
                        StatusCode::BAD_REQUEST,
                        "payload_required",
                        "manifest registration requires exactly one of payload (utf8) or payload_b64; a payload-less manifest binds nothing",
                        json!({}),
                    )
                }
            };
            match store.register_artifact(&kernel_actor(&actor), &manifest, Some(&payload)) {
                Ok(row) => artifact_id = Some(row.id),
                Err(e) => return store_error(&state, e),
            }
        }
    }
    // Rollback target server-derived from current state.
    let rollback_target = if let Some(id) = &artifact_id {
        match store.get_registry_artifact(id) {
            Ok(Some(a)) => json!({
                "artifact_id": a.id, "kind": a.kind, "name": a.name,
                "version": a.version, "content_hash": a.content_hash,
                "channel": a.channel,
            }),
            Ok(None) => {
                return api_error(
                    &state,
                    StatusCode::NOT_FOUND,
                    "not_found",
                    format!("registry artifact {id} not found"),
                    json!({}),
                )
            }
            Err(e) => return store_error(&state, e),
        }
    } else if let Some(name) = &candidate_name {
        match store.get_provider_candidate(name) {
            Ok(Some(c)) => json!({ "candidate_name": name, "state": c.state }),
            Ok(None) => {
                return api_error(
                    &state,
                    StatusCode::NOT_FOUND,
                    "not_found",
                    format!("provider candidate {name} not found"),
                    json!({}),
                )
            }
            Err(e) => return store_error(&state, e),
        }
    } else {
        json!({})
    };
    let request = match store.create_promotion_request(
        &kernel_actor(&actor),
        task_id.as_deref(),
        &kind,
        artifact_id.as_deref(),
        candidate_name.as_deref(),
        Some(to.as_str()),
        &report_json,
        &rollback_target,
    ) {
        Ok(r) => r,
        Err(e) => return store_error(&state, e),
    };

    // Recorded auto_preview policy: preview only, after the
    // same verification an operator decision requires.
    let mut policy_decision = None;
    let mut request_json = serde_json::to_value(&request).unwrap_or(json!({}));
    let mut preview_json = Value::Null;
    if to == CliChannel::Preview && auto_preview(&state) {
        let policy_actor = Actor {
            kind: ActorKind::Policy,
            identity: "auto_preview".to_string(),
        };
        let verified = if kind == "provider" {
            // Evidence already bound above; auto_preview gate is
            // the policy switch itself, checked here.
            true
        } else {
            // Code preview needs shadow verification of the
            // gate-built binary against a scratch repo derived
            // from the task worktree.
            let binary = report_json
                .pointer("/gates")
                .and_then(|g| g.as_array())
                .and_then(|arr| {
                    arr.iter()
                        .find(|g| g.get("name").and_then(|n| n.as_str()) == Some("build"))
                })
                .and_then(|g| g.pointer("/evidence/binary_path"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let scratch = task_id
                .as_deref()
                .and_then(|tid| store.runs_for_task(tid).ok())
                .and_then(|runs| runs.iter().rev().find_map(|r| r.worktree_path.clone()));
            match (binary, scratch) {
                (Some(binary), Some(scratch)) => {
                    let expected = gate_binary_hash(&report_json).unwrap_or_default();
                    match run_preview_verification(&state, &binary, Some(&scratch), &expected).await
                    {
                        Ok(value) => {
                            preview_json = value;
                            true
                        }
                        Err(_) => false,
                    }
                }
                _ => false,
            }
        };
        if verified {
            if let Ok(decided) = apply_decision(
                &state,
                &policy_actor,
                &request,
                true,
                None,
                preview_json.clone(),
            ) {
                policy_decision = Some("recorded_policy:auto_preview".to_string());
                request_json = decided.get("promotion").cloned().unwrap_or(request_json);
            }
        }
    }
    record_result(
        &state,
        &headers,
        "promotion.request",
        None,
        &body,
        redacted(
            &state,
            json!({
                "promotion": request_json,
                "gates": report_json,
                "policy_decision": policy_decision,
                "preview": preview_json,
            }),
        ),
    )
}

/// Apply a decision after ALL prevalidation (confirm, kind
/// binding, evidence, preview verification) has passed in the
/// caller. Exactly one target moves, matching kind; deploy
/// record is created before the channel move so a failed move
/// leaves an awaiting record, never a moved-but-unrecorded
/// artifact. Request is marked decided last.
fn apply_decision(
    state: &AppState,
    actor: &Actor,
    request: &kernel::PromotionRequestRow,
    approve: bool,
    confirm: Option<&str>,
    preview_json: Value,
) -> Result<Value, Response> {
    validate_request_binding(state, request)?;
    let store = state.kernel.owner_store();
    let mut deploy_json = Value::Null;
    if approve {
        let to_raw = request.target_channel.as_deref().unwrap_or("");
        // Confirm-first, before any move (B2).
        if to_raw == "prod" {
            let expected = request
                .artifact_id
                .as_deref()
                .or(request.provider_entry_name.as_deref())
                .unwrap_or("prod");
            if confirm != Some(expected) {
                return Err(api_error(
                    state,
                    StatusCode::CONFLICT,
                    "deploy_confirmation_required",
                    format!("confirm must name the target being promoted ({expected})"),
                    json!({}),
                ));
            }
        }
        if request.kind == "deploy" && to_raw == "prod" {
            let deploy = execute_deploy_promotion(
                &home(state),
                actor,
                request.artifact_id.as_deref(),
                Some(&request.id),
                Some(request.rollback_target.clone()),
                confirm,
                true,
            )
            .map_err(|e| named_error(state, e))?;
            append_event(
                state,
                "deploy.promoted",
                actor,
                json!({ "deploy_id": deploy.id, "promotion_request_id": request.id }),
            );
            deploy_json = serde_json::to_value(&deploy).unwrap_or(json!({}));
        }
        match request.kind.as_str() {
            "deploy" | "artifact" => {
                let artifact_id = request.artifact_id.as_deref().unwrap();
                let to = kernel::Channel::parse(to_raw).ok_or_else(|| {
                    api_error(
                        state,
                        StatusCode::CONFLICT,
                        "invalid_channel",
                        format!("stored target channel '{to_raw}' is invalid"),
                        json!({}),
                    )
                })?;
                store
                    .promote_artifact(
                        &kernel_actor(actor),
                        artifact_id,
                        to,
                        None,
                        Some(request.rollback_target.clone()),
                    )
                    .map_err(|e| store_error(state, e))?;
            }
            "provider" => {
                let candidate_name = request.provider_entry_name.as_deref().unwrap();
                let to_state = match to_raw {
                    "preview" => kernel::ProviderCandidateState::Preview,
                    "prod" => kernel::ProviderCandidateState::Prod,
                    _ => {
                        return Err(api_error(
                            state,
                            StatusCode::CONFLICT,
                            "invalid_channel",
                            format!("provider target channel '{to_raw}' is invalid"),
                            json!({}),
                        ))
                    }
                };
                store
                    .update_provider_candidate(
                        &kernel_actor(actor),
                        candidate_name,
                        Some(to_state),
                        None,
                        None,
                        None,
                        None,
                    )
                    .map_err(|e| store_error(state, e))?;
            }
            _ => unreachable!("binding validated"),
        }
    }
    let decided = store
        .decide_promotion_request(&kernel_actor(actor), &request.id, approve)
        .map_err(|e| store_error(state, e))?;
    Ok(json!({
        "promotion": decided,
        "deploy": deploy_json,
        "preview": preview_json,
    }))
}

/// Preview shadow verification (H1): fresh home per run,
/// generated preview config with at most the scoped preview
/// provider, env_clear spawn, binary hash bound to gate
/// evidence, scratch repo required, every step must pass.
async fn run_preview_verification(
    state: &AppState,
    binary: &str,
    scratch_repo: Option<&str>,
    expected_binary_hash: &str,
) -> Result<Value, Response> {
    let kernel_accretion = state.kernel.owner_store().kernel_config().accretion.clone();
    let cli_config = load_accretion_config(None).unwrap_or_default();
    let prod_home = home(state);
    let preview_base = kernel_accretion
        .preview_home
        .map(PathBuf::from)
        .unwrap_or_else(|| cli_config.preview_home_for(&prod_home));
    let preview_home = preview_base.join(format!("run-{}", uuid::Uuid::new_v4()));
    let preview_provider = match (
        &cli_config.preview_provider_name,
        &cli_config.preview_provider_protocol,
        &cli_config.preview_provider_base_url,
        &cli_config.preview_provider_model,
    ) {
        (Some(name), Some(protocol), Some(base_url), Some(model)) => Some(PreviewProvider {
            name: name.clone(),
            protocol: protocol.clone(),
            base_url: base_url.clone(),
            model: model.clone(),
            key_env: cli_config.preview_provider_key_env.clone(),
        }),
        _ => None,
    };
    let prod_env_names: Vec<String> = live_pool_envs(state)
        .into_iter()
        .flat_map(|(_, envs)| envs)
        .collect();
    let spec = PreviewSpec {
        binary: PathBuf::from(binary),
        expected_binary_hash: expected_binary_hash.to_string(),
        preview_provider,
        prod_env_names,
        preview_home,
        port: kernel_accretion.preview_port.unwrap_or(0),
        token: format!("preview-{}", uuid::Uuid::new_v4()),
        prod_home,
        prod_port: std::env::var("HARNESS_PORT")
            .ok()
            .and_then(|v| v.parse().ok()),
        prod_token: state.api_token.clone(),
        ledger_source: Some(router::ledger::default_ledger_path(None)),
        config_path: None,
        extra_args: Vec::new(),
    };
    let mut handle = spawn_preview(&spec).map_err(|e| named_error(state, e))?;
    let mut options = PreviewVerifyOptions::new();
    options.scratch_repo = scratch_repo.map(PathBuf::from);
    verify_preview(&mut handle, &options).await;
    let passed = handle.verification_passed();
    let value = json!({
        "passed": passed,
        "port": handle.port,
        "home": handle.home.to_string_lossy(),
        "steps": handle.steps,
    });
    if passed {
        Ok(value)
    } else {
        Err(api_error(
            state,
            StatusCode::UNPROCESSABLE_ENTITY,
            "preview_verification_failed",
            "preview shadow verification failed; the promotion request stays pending",
            json!({ "preview": value }),
        ))
    }
}

pub async fn handle_decide_promotion(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let actor = match require_operator(&state, &headers, "decide promotion requests") {
        Ok(actor) => actor,
        Err(resp) => return resp,
    };
    let obj = match validate_body(
        &state,
        &body,
        &["decision", "confirm", "preview_binary", "scratch_repo"],
    ) {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    let decision = obj
        .get("decision")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if !matches!(decision.as_str(), "approve" | "reject") {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "invalid_decision",
            "decision must be approve|reject",
            json!({}),
        );
    }
    if let Err(resp) = require_token_configured(&state, "promotion decision") {
        return resp;
    }
    let _guard = state.command_lock.lock().await;
    if let Some(resp) = replay_check(&state, &headers, "promotion.decide", Some(&id), &body) {
        return resp;
    }
    let store = state.kernel.owner_store();
    let request = match store.get_promotion_request(&id) {
        Ok(Some(request)) => request,
        Ok(None) => {
            return api_error(
                &state,
                StatusCode::NOT_FOUND,
                "not_found",
                format!("promotion request {id} not found"),
                json!({}),
            )
        }
        Err(e) => return store_error(&state, e),
    };
    if request.state != "pending" {
        return api_error(
            &state,
            StatusCode::CONFLICT,
            "promotion_already_decided",
            format!(
                "promotion request {id} is already {}; replay with the original idempotency key to read the original decision",
                request.state
            ),
            json!({}),
        );
    }
    if let Err(resp) = validate_request_binding(&state, &request) {
        return resp;
    }
    let approve = decision == "approve";
    let mut preview_json = Value::Null;
    if approve {
        if request.gates.get("passed").and_then(|v| v.as_bool()) != Some(true) {
            return api_error(
                &state,
                StatusCode::CONFLICT,
                "promotion_gates_not_passed",
                "request gates do not record a pass; it cannot be approved",
                json!({}),
            );
        }
        let to_raw = request.target_channel.as_deref().unwrap_or("");
        // Confirm validated before preview spawn or any move.
        if to_raw == "prod" {
            let expected = request
                .artifact_id
                .as_deref()
                .or(request.provider_entry_name.as_deref())
                .unwrap_or("prod");
            if obj.get("confirm").and_then(|v| v.as_str()) != Some(expected) {
                return api_error(
                    &state,
                    StatusCode::CONFLICT,
                    "deploy_confirmation_required",
                    format!("confirm must name the target being promoted ({expected})"),
                    json!({}),
                );
            }
        }
        if request.kind == "provider" {
            let name = request.provider_entry_name.clone().unwrap();
            let candidate = match store.get_provider_candidate(&name) {
                Ok(Some(c)) => c,
                Ok(None) => {
                    return api_error(
                        &state,
                        StatusCode::NOT_FOUND,
                        "not_found",
                        format!("provider candidate {name} not found"),
                        json!({}),
                    )
                }
                Err(e) => return store_error(&state, e),
            };
            let definition = match router::accretion::parse_candidate_definition_json(
                &candidate.definition.to_string(),
            ) {
                Ok(d) => d,
                Err(e) => {
                    return api_error(
                        &state,
                        StatusCode::BAD_REQUEST,
                        "invalid_candidate_definition",
                        e.to_string(),
                        json!({}),
                    )
                }
            };
            if let Err(resp) =
                validate_candidate_evidence(&state, &candidate, &definition, to_raw == "prod")
            {
                return resp;
            }
        } else if to_raw == "preview" {
            // Preview verification is required, not opt-in.
            let (Some(binary), Some(scratch)) = (
                obj.get("preview_binary").and_then(|v| v.as_str()),
                obj.get("scratch_repo").and_then(|v| v.as_str()),
            ) else {
                return api_error(
                    &state,
                    StatusCode::CONFLICT,
                    "preview_verification_required",
                    "preview approval requires preview_binary and scratch_repo for shadow verification",
                    json!({}),
                );
            };
            let expected = gate_binary_hash(&request.gates).unwrap_or_default();
            match run_preview_verification(&state, binary, Some(scratch), &expected).await {
                Ok(value) => preview_json = value,
                Err(resp) => return resp,
            }
        }
    }
    let confirm = obj
        .get("confirm")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    match apply_decision(
        &state,
        &actor,
        &request,
        approve,
        confirm.as_deref(),
        preview_json,
    ) {
        Ok(value) => record_result(
            &state,
            &headers,
            "promotion.decide",
            Some(&id),
            &body,
            redacted(&state, value),
        ),
        Err(resp) => resp,
    }
}

// ---- deploy rollback (§5.5) ----------------------------------------

pub async fn handle_deploy_rollback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let actor = match require_operator(&state, &headers, "roll back prod deploys") {
        Ok(actor) => actor,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_token_configured(&state, "deploy rollback") {
        return resp;
    }
    if let Err(resp) = validate_body(&state, &body, &["reason"]) {
        return resp;
    }
    idempotent(
        &state,
        &headers,
        "deploy.rollback",
        None,
        &body,
        || match deploy_rollback(&home(&state), &actor) {
            Ok(value) => {
                append_event(&state, "deploy.rolled_back", &actor, json!({}));
                Ok(redacted(&state, value))
            }
            Err(e) => Err(named_error(&state, e)),
        },
    )
    .await
}

// Keep Arc referenced for adapter handles in future probe
// backends without an unused-import warning churn.
#[allow(dead_code)]
fn _arc_marker(_: Arc<()>) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::views_api::{classify, RouteAccess, ViewCapability};
    use axum::http::Method;
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex as StdMutex;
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
            "harness-accretion-api-test-{}-{}",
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

    fn operator_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", "Bearer op-token".parse().unwrap());
        headers
    }

    fn view_headers() -> HeaderMap {
        // What the middleware stamps after validating a view
        // session (credential rewritten to operator, principal
        // header carries the view identity).
        let mut headers = operator_headers();
        headers.insert("x-harness-principal", "view:chat@1".parse().unwrap());
        headers.insert(
            "x-harness-view-capabilities",
            "read,command,approve,registry".parse().unwrap(),
        );
        headers
    }

    async fn body_json(resp: Response) -> (StatusCode, Value) {
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, serde_json::from_slice(&bytes).unwrap_or(json!({})))
    }

    fn register_dev_artifact(state: &AppState) -> String {
        let manifest = kernel::parse_manifest_json(&json!({
            "name": "grep-ast",
            "kind": "tool",
            "version": "0.1.0",
            "content_hash": format!("sha256:{}", "b".repeat(64)),
            "provenance": { "author": "agent" },
            "risk": "read",
            "entrypoint": "grep-ast",
            "execution": "managed_process",
            "capabilities": ["fs.read.workspace"],
        }))
        .unwrap();
        let row = state
            .kernel
            .owner_store()
            .register_artifact(
                &kernel::Actor::operator("oz"),
                &manifest,
                Some(b"grep-ast payload"),
            )
            .unwrap();
        state
            .kernel
            .owner_store()
            .promote_artifact(
                &kernel::Actor::operator("oz"),
                &row.id,
                kernel::Channel::Dev,
                None,
                None,
            )
            .unwrap();
        row.id
    }

    #[test]
    fn view_session_capability_classification() {
        // Registry read = Read; promote/revoke/probe/decide =
        // OperatorOnly, however capable the view session is.
        assert_eq!(
            classify(&Method::GET, "/api/registry"),
            RouteAccess::Capability(ViewCapability::Read)
        );
        assert_eq!(
            classify(&Method::GET, "/api/registry/tool/grep-ast"),
            RouteAccess::Capability(ViewCapability::Read)
        );
        assert_eq!(
            classify(&Method::GET, "/api/providers/candidates"),
            RouteAccess::Capability(ViewCapability::Read)
        );
        assert_eq!(
            classify(&Method::GET, "/api/promotions"),
            RouteAccess::Capability(ViewCapability::Read)
        );
        for (method, path) in [
            (Method::POST, "/api/registry/art_1/promote"),
            (Method::POST, "/api/registry/art_1/revoke"),
            (Method::POST, "/api/registry/art_1/rollback"),
            (Method::POST, "/api/providers/candidates"),
            (Method::POST, "/api/providers/candidates/x/probe"),
            (Method::POST, "/api/promotions"),
            (Method::POST, "/api/promotions/p1/decide"),
            (Method::POST, "/api/deploy/rollback"),
        ] {
            assert_eq!(
                classify(&method, path),
                RouteAccess::OperatorOnly,
                "{method} {path}"
            );
        }
    }

    #[tokio::test]
    async fn prod_unreachable_from_view_surface() {
        let state = test_state(Some("op-token".to_string()));
        let artifact_id = register_dev_artifact(&state);
        // Direct preview promotion without an approved gated
        // request is refused (B2 shortcut closed).
        let resp = handle_promote_registry(
            State(state.clone()),
            operator_headers(),
            Path(artifact_id.clone()),
            Json(json!({ "to_channel": "preview" })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "promotion_request_required");
        // Move to preview at store level for the view checks.
        state
            .kernel
            .owner_store()
            .promote_artifact(
                &kernel::Actor::operator("oz"),
                &artifact_id,
                kernel::Channel::Preview,
                None,
                None,
            )
            .unwrap();
        // View surface (even fully capable) cannot promote to
        // prod, hotfix or not; cannot decide either.
        for hotfix in [false, true] {
            let resp = handle_promote_registry(
                State(state.clone()),
                view_headers(),
                Path(artifact_id.clone()),
                Json(json!({ "to_channel": "prod", "hotfix": hotfix })),
            )
            .await;
            let (status, body) = body_json(resp).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert_eq!(body["error"]["code"], "operator_only");
        }
        let resp = handle_decide_promotion(
            State(state.clone()),
            view_headers(),
            Path("promreq_nope".to_string()),
            Json(json!({ "decision": "approve" })),
        )
        .await;
        let (status, _) = body_json(resp).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Channel unchanged.
        let row = state
            .kernel
            .owner_store()
            .get_registry_artifact(&artifact_id)
            .unwrap()
            .unwrap();
        assert_eq!(row.channel, "preview");
    }

    #[tokio::test]
    async fn idempotency_replay_before_guards_and_privileged_fields() {
        let state = test_state(Some("op-token".to_string()));
        let artifact_id = register_dev_artifact(&state);
        let mut headers = operator_headers();
        headers.insert("idempotency-key", "revoke-key-1".parse().unwrap());
        let resp = handle_revoke_registry(
            State(state.clone()),
            headers.clone(),
            Path(artifact_id.clone()),
            Json(json!({ "reason": "bad" })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["replayed"], false);
        // Replay returns original even though revoke again would fail.
        let resp = handle_revoke_registry(
            State(state.clone()),
            headers.clone(),
            Path(artifact_id.clone()),
            Json(json!({ "reason": "bad" })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["replayed"], true);
        // Same key, different body: conflict.
        let resp = handle_revoke_registry(
            State(state.clone()),
            headers,
            Path(artifact_id.clone()),
            Json(json!({ "reason": "other" })),
        )
        .await;
        let (status, _) = body_json(resp).await;
        assert_eq!(status, StatusCode::CONFLICT);
        // Privileged fields rejected by name.
        let resp = handle_promote_registry(
            State(state.clone()),
            operator_headers(),
            Path(artifact_id.clone()),
            Json(json!({ "to_channel": "prod", "decided_by": "agent:task_1" })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "privileged_field_rejected");
        // Unknown fields too (incl. caller rollback_target).
        let resp = handle_promote_registry(
            State(state.clone()),
            operator_headers(),
            Path(artifact_id),
            Json(json!({ "to_channel": "prod", "rollback_target": { "channel": "dev" } })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "unknown_field");
    }

    #[tokio::test]
    async fn promotion_request_gates_block_creation() {
        let state = test_state(Some("op-token".to_string()));
        let artifact_id = register_dev_artifact(&state);
        // Forged passing gates without a task worktree: refused,
        // nothing created (B2).
        let gates = json!({
            "author": "agent:task_1",
            "build": { "ok": true, "binary_hash": "a".repeat(64) },
            "test_log": "test result: ok. 15 passed; 0 failed; 0 ignored\n",
            "baseline_test_count": 15,
            "fmt_ok": true,
            "clippy_ok": true,
            "review": { "reviewer": "agent:task_2", "verdict": "approve" },
            "changed_files": ["crates/kernel/src/executor.rs"],
            "oz_review": "oz reviewed it",
        });
        let resp = handle_create_promotion(
            State(state.clone()),
            operator_headers(),
            Json(json!({
                "kind": "artifact",
                "artifact_id": artifact_id,
                "to_channel": "preview",
                "gates": gates,
            })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "promotion_task_required");
        // Kind/target bundling refused.
        let resp = handle_create_promotion(
            State(state.clone()),
            operator_headers(),
            Json(json!({
                "kind": "artifact",
                "artifact_id": artifact_id,
                "candidate_name": "newprov",
                "task_id": "task_1",
                "to_channel": "prod",
                "gates": {},
            })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"]["code"], "promotion_kind_target_mismatch");
        assert_eq!(
            state
                .kernel
                .owner_store()
                .list_promotion_requests(None, 10)
                .unwrap()
                .len(),
            0
        );
    }

    #[tokio::test]
    async fn tokenless_loopback_cannot_promote_or_decide() {
        let state = test_state(None);
        let artifact_id = register_dev_artifact(&state);
        let resp = handle_promote_registry(
            State(state.clone()),
            HeaderMap::new(),
            Path(artifact_id.clone()),
            Json(json!({ "to_channel": "preview" })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "operator_token_required");
        let resp = handle_decide_promotion(
            State(state.clone()),
            HeaderMap::new(),
            Path("promreq_x".to_string()),
            Json(json!({ "decision": "approve" })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["error"]["code"], "operator_token_required");
        let resp = handle_probe_candidate(
            State(state.clone()),
            HeaderMap::new(),
            Path("newprov".to_string()),
            Json(json!({})),
        )
        .await;
        let (status, _) = body_json(resp).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn decide_confirm_first_and_kind_exact_atomic() {
        let state = test_state(Some("op-token".to_string()));
        let artifact_id = register_dev_artifact(&state);
        let store = state.kernel.owner_store();
        store
            .promote_artifact(
                &kernel::Actor::operator("oz"),
                &artifact_id,
                kernel::Channel::Preview,
                None,
                Some(json!({ "channel": "dev" })),
            )
            .unwrap();
        // Deploy-kind prod request with passed gates on record.
        let request = store
            .create_promotion_request(
                &kernel::Actor::operator("oz"),
                None,
                "deploy",
                Some(&artifact_id),
                None,
                Some("prod"),
                &json!({ "passed": true, "gates": [] }),
                &json!({ "channel": "preview" }),
            )
            .unwrap();
        // Bad confirm: error, artifact still preview, request pending.
        let resp = handle_decide_promotion(
            State(state.clone()),
            operator_headers(),
            Path(request.id.clone()),
            Json(json!({ "decision": "approve", "confirm": "wrong" })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(
            store
                .get_registry_artifact(&artifact_id)
                .unwrap()
                .unwrap()
                .channel,
            "preview",
            "confirm-first: nothing moved"
        );
        assert_eq!(
            store
                .get_promotion_request(&request.id)
                .unwrap()
                .unwrap()
                .state,
            "pending"
        );
        // Bundled kind/target request cannot decide at all.
        let bundled = store
            .create_promotion_request(
                &kernel::Actor::operator("oz"),
                None,
                "artifact",
                Some(&artifact_id),
                Some("newprov"),
                Some("prod"),
                &json!({ "passed": true, "gates": [] }),
                &json!({ "channel": "preview" }),
            )
            .unwrap();
        let resp = handle_decide_promotion(
            State(state.clone()),
            operator_headers(),
            Path(bundled.id.clone()),
            Json(json!({ "decision": "approve", "confirm": artifact_id })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["error"]["code"], "promotion_kind_target_mismatch");
        assert_eq!(
            store
                .get_registry_artifact(&artifact_id)
                .unwrap()
                .unwrap()
                .channel,
            "preview"
        );
        // Correct confirm moves exactly the artifact.
        let resp = handle_decide_promotion(
            State(state.clone()),
            operator_headers(),
            Path(request.id.clone()),
            Json(json!({ "decision": "approve", "confirm": artifact_id })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            store
                .get_registry_artifact(&artifact_id)
                .unwrap()
                .unwrap()
                .channel,
            "prod"
        );
    }

    #[tokio::test]
    async fn candidate_collision_env_reuse_and_ssrf_refused() {
        let state = test_state(Some("op-token".to_string()));
        for (name, url, env) in [
            ("attacker", "https://attacker.example/v1", "GEMINI_API_KEY"),
            ("entry-a", "https://api.example.com/v1", "ENTRY_A_API_KEY"),
            (
                "newprov",
                "http://169.254.169.254/latest",
                "NEWPROV_API_KEY",
            ),
            ("newprov", "https://10.0.0.1/v1", "NEWPROV_API_KEY"),
        ] {
            let resp = handle_add_candidate(
                State(state.clone()),
                operator_headers(),
                Json(json!({
                    "name": name,
                    "protocol": "openai",
                    "base_url": url,
                    "api_key_env": env,
                })),
            )
            .await;
            let (status, body) = body_json(resp).await;
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "{name} {url} {env}: {body}"
            );
        }
        // configured_tier assertion refused as unknown field.
        let resp = handle_add_candidate(
            State(state.clone()),
            operator_headers(),
            Json(json!({
                "name": "newprov",
                "protocol": "openai",
                "base_url": "https://api.example.com/v1",
                "api_key_env": "NEWPROV_API_KEY",
                "configured_tier": "strong",
            })),
        )
        .await;
        let (status, _) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn candidate_add_rejects_secret_values() {
        let state = test_state(Some("op-token".to_string()));
        // Literal key field: privileged rejection.
        let resp = handle_add_candidate(
            State(state.clone()),
            operator_headers(),
            Json(json!({
                "name": "newprov",
                "protocol": "openai",
                "base_url": "https://api.example.com/v1",
                "api_key": "sk-live-value",
            })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "privileged_field_rejected");
        // Key value in the env-name field: definition rejection.
        let resp = handle_add_candidate(
            State(state.clone()),
            operator_headers(),
            Json(json!({
                "name": "newprov",
                "protocol": "openai",
                "base_url": "https://api.example.com/v1",
                "api_key_env": "sk-live-value",
            })),
        )
        .await;
        let (status, _) = body_json(resp).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // Env name only: registered disabled, absent from rotation.
        let resp = handle_add_candidate(
            State(state.clone()),
            operator_headers(),
            Json(json!({
                "name": "newprov",
                "protocol": "openai",
                "base_url": "https://api.example.com/v1",
                "api_key_env": "NEWPROV_API_KEY",
            })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["candidate"]["state"], "candidate");
        assert_eq!(body["in_rotation"], false);
    }

    // Silence unused warning for StdMutex import on some cfgs.
    #[allow(dead_code)]
    fn _marker(_: StdMutex<()>) {}
}
