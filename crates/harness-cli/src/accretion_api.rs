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
    authorize_promotion, deploy_rollback, evaluate_gates, execute_deploy_promotion, spawn_preview,
    verify_preview, AccretionConfig, Actor, ActorKind, Channel as CliChannel, GateInput,
    PreviewSpec, PreviewVerifyOptions,
};
use crate::kernel_api::{api_error, normalize_idempotency_key};
use crate::server::{check_auth, AppState};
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

/// Idempotent mutation: replay lookup before any state guard in
/// `f`; on success the response is recorded under the key.
fn idempotent(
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
                let _ = state.kernel.owner_store().command_record(
                    key,
                    kind,
                    target,
                    &request_hash,
                    value.clone(),
                );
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
            "rollback_target",
            "evidence_artifact_id",
        ],
    ) {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    idempotent(
        &state,
        &headers,
        "registry.promote",
        Some(&id),
        &body,
        || {
            let to_raw = obj
                .get("to_channel")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let Some(to) = kernel::Channel::parse(&to_raw) else {
                return Err(api_error(
                    &state,
                    StatusCode::BAD_REQUEST,
                    "invalid_channel",
                    "to_channel must be one of proposed|dev|preview|prod|rejected|revoked",
                    json!({}),
                ));
            };
            // Named prod guard at this surface too (store enforces
            // by actor surface; hotfix changes nothing).
            let hotfix = obj.get("hotfix").and_then(|v| v.as_bool()).unwrap_or(false);
            if to == kernel::Channel::Prod && !actor.oz_surface() {
                return Err(api_error(
                    &state,
                    StatusCode::FORBIDDEN,
                    "prod_promotion_oz_only",
                    format!(
                        "{} may not promote to prod; prod promotion is oz's unconditionally{}",
                        actor.provenance(),
                        if hotfix { ", including hotfixes" } else { "" }
                    ),
                    json!({}),
                ));
            }
            let evidence_artifact_id = obj
                .get("evidence_artifact_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            let rollback_target = obj.get("rollback_target").cloned();
            match state.kernel.owner_store().promote_artifact(
                &kernel_actor(&actor),
                &id,
                to,
                evidence_artifact_id.as_deref(),
                rollback_target,
            ) {
                Ok(artifact) => Ok(redacted(
                    &state,
                    json!({
                        "artifact": artifact,
                        "to_channel": to.as_str(),
                        "basis": if to == kernel::Channel::Prod {
                            if hotfix { "oz_decision_hotfix" } else { "oz_decision" }
                        } else {
                            "oz_decision"
                        },
                    }),
                )),
                Err(e) => Err(store_error(&state, e)),
            }
        },
    )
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
    "configured_tier",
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
    let obj = match validate_body(&state, &body, CANDIDATE_FIELDS) {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    // Normalize key_env (kernel shape) to api_key_env (router
    // shape); stored definition is router-shaped so the probe
    // suite parses it directly.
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
    let name = parsed.name.clone();
    // Store the typed definition (defaults materialized).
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
}

/// Probe one candidate with the router probe suite (§6.2):
/// models, completion, tool roundtrip, vision/streaming/error
/// shapes, quota discovery — bounded, recorded as an artifact,
/// state candidate → probing → probed (or back to candidate on
/// failure, evidence recorded either way; a 401 does not
/// silently reject or admit). Tier is not assigned here: tier
/// comes from benchmark evidence or oz override (§6.3).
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
    let obj = match validate_body(&state, &body, &["model"]) {
        Ok(obj) => obj,
        Err(resp) => return resp,
    };
    // Replay before guards (and before any network probe).
    let key = idempotency_key(&headers);
    let request_hash = kernel::OwnerStore::command_request_hash(&[
        "provider.candidate_probe",
        &name,
        &body.to_string(),
    ]);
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
            Err(e) => return store_error(&state, e),
        }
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
    // candidate/probed -> probing (recorded transition).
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
    let api_key = definition
        .api_key_env
        .as_deref()
        .and_then(|env| std::env::var(env).ok())
        .filter(|v| !v.trim().is_empty());
    let report =
        router::accretion::run_probe_suite(&backend, &definition, api_key.as_deref(), &options)
            .await;
    let report_json = serde_json::to_value(&report).unwrap_or(json!({}));
    // Record the probe report as a kernel artifact; the
    // candidate row references it by id.
    let artifact = store.create_artifact(
        None,
        None,
        "provider_probe",
        "application/json",
        report_json.to_string().as_bytes(),
        Some(&format!("probe {} passed={}", name, report.passed)),
        json!({ "entry_name": name, "passed": report.passed }),
    );
    let probe_artifact_id = artifact.ok().map(|a| a.id);
    let to_state = if report.passed {
        kernel::ProviderCandidateState::Probed
    } else {
        kernel::ProviderCandidateState::Candidate
    };
    match store.update_provider_candidate(
        &kernel_actor(&actor),
        &name,
        Some(to_state),
        probe_artifact_id.as_deref(),
        None,
        None,
        None,
    ) {
        Ok(candidate) => {
            append_event(
                &state,
                "provider.candidate_probed",
                &actor,
                json!({
                    "entry_name": name,
                    "passed": report.passed,
                    "probe_artifact_id": probe_artifact_id,
                }),
            );
            let mut value = redacted(
                &state,
                json!({
                    "candidate": candidate,
                    "probe": report_json,
                    "probe_artifact_id": probe_artifact_id,
                    "in_rotation": false,
                }),
            );
            if let Some(key) = &key {
                let _ = store.command_record(
                    key,
                    "provider.candidate_probe",
                    Some(&name),
                    &request_hash,
                    value.clone(),
                );
                if let Some(obj) = value.as_object_mut() {
                    obj.insert("replayed".to_string(), json!(false));
                    obj.insert("idempotency_key".to_string(), json!(key));
                }
            }
            Json(value).into_response()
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
    "to_channel",
    "gates",
    "rollback_target",
    "hotfix",
];

/// Create a promotion request. Gates are evaluated first; a
/// request exists only when every gate passes (§5.3) — failing
/// gates return 422 with the full named report and create
/// nothing. Kind `artifact` with a manifest registers it
/// (proposed channel; agent-authored accretion entry point).
/// dev→preview under recorded auto_preview policy is decided
/// immediately by policy; everything else waits for oz.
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
    idempotent(&state, &headers, "promotion.request", None, &body, || {
        let kind = obj
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if !matches!(kind.as_str(), "deploy" | "artifact" | "provider") {
            return Err(api_error(
                &state,
                StatusCode::BAD_REQUEST,
                "invalid_promotion_kind",
                "kind must be deploy|artifact|provider",
                json!({}),
            ));
        }
        let to_raw = obj
            .get("to_channel")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let Some(to) = CliChannel::parse(&to_raw) else {
            return Err(api_error(
                &state,
                StatusCode::BAD_REQUEST,
                "invalid_channel",
                "to_channel must be dev|preview|prod",
                json!({}),
            ));
        };
        let gate_input: GateInput = match obj.get("gates") {
            Some(value) => serde_json::from_value(value.clone()).map_err(|e| {
                api_error(
                    &state,
                    StatusCode::BAD_REQUEST,
                    "invalid_gates",
                    format!("gates evidence shape invalid: {e}"),
                    json!({}),
                )
            })?,
            None => GateInput::default(),
        };
        let report = evaluate_gates(&gate_input);
        if !report.passed {
            return Err(api_error(
                &state,
                StatusCode::UNPROCESSABLE_ENTITY,
                "promotion_gates_failed",
                "promotion gates failed; no request was created (each failure is named in gates)",
                json!({ "gates": report }),
            ));
        }
        let store = state.kernel.owner_store();
        // Register the manifest artifact when supplied.
        let mut artifact_id = obj
            .get("artifact_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        if kind == "artifact" {
            if let Some(manifest_value) = obj.get("manifest") {
                let manifest = kernel::parse_manifest_json(manifest_value).map_err(|e| {
                    api_error(
                        &state,
                        StatusCode::BAD_REQUEST,
                        "manifest_invalid",
                        e,
                        json!({}),
                    )
                })?;
                let row = store
                    .register_artifact(&kernel_actor(&actor), &manifest, None)
                    .map_err(|e| store_error(&state, e))?;
                artifact_id = Some(row.id);
            }
        }
        // Rollback target: caller-supplied, else derived from
        // the artifact's current state. Prod-bound requests
        // refuse without one (store enforces too).
        let rollback_target = obj
            .get("rollback_target")
            .cloned()
            .filter(|v| v.is_object())
            .or_else(|| {
                artifact_id.as_ref().and_then(|id| {
                    store.get_registry_artifact(id).ok().flatten().map(|a| {
                        json!({
                            "artifact_id": a.id,
                            "kind": a.kind,
                            "name": a.name,
                            "version": a.version,
                            "content_hash": a.content_hash,
                            "channel": a.channel,
                        })
                    })
                })
            })
            .unwrap_or_else(|| json!({ "channel": "dev" }));
        let gates_json = serde_json::to_value(&report).unwrap_or(json!({}));
        let request = store
            .create_promotion_request(
                &kernel_actor(&actor),
                obj.get("task_id").and_then(|v| v.as_str()),
                &kind,
                artifact_id.as_deref(),
                obj.get("candidate_name").and_then(|v| v.as_str()),
                Some(to.as_str()),
                &gates_json,
                &rollback_target,
            )
            .map_err(|e| store_error(&state, e))?;
        // Recorded policy decides dev -> preview immediately
        // when auto_preview is on; prod never.
        let mut policy_decision = None;
        let mut request_json = serde_json::to_value(&request).unwrap_or(json!({}));
        if to == CliChannel::Preview && auto_preview(&state) {
            let policy_actor = Actor {
                kind: ActorKind::Policy,
                identity: "auto_preview".to_string(),
            };
            let from = artifact_id
                .as_ref()
                .and_then(|id| store.get_registry_artifact(id).ok().flatten())
                .and_then(|a| CliChannel::parse(&a.channel))
                .unwrap_or(CliChannel::Dev);
            if authorize_promotion(from, to, &policy_actor, true, false).is_ok() {
                if let Ok(decided) =
                    apply_decision(&state, &policy_actor, &request, true, None, Value::Null)
                {
                    policy_decision = Some("recorded_policy:auto_preview".to_string());
                    request_json = decided.get("promotion").cloned().unwrap_or(request_json);
                }
            }
        }
        Ok(redacted(
            &state,
            json!({
                "promotion": request_json,
                "gates": report,
                "policy_decision": policy_decision,
            }),
        ))
    })
}

/// Apply an approved/rejected decision: move the artifact or
/// candidate, record the deploy checklist for deploy-kind prod,
/// then mark the request decided in the store. The channel move
/// runs first so a failed move leaves the request pending and
/// decidable, never approved-but-unexecuted.
fn apply_decision(
    state: &AppState,
    actor: &Actor,
    request: &kernel::PromotionRequestRow,
    approve: bool,
    confirm: Option<&str>,
    preview_json: Value,
) -> Result<Value, Response> {
    let store = state.kernel.owner_store();
    let mut deploy_json = Value::Null;
    if approve {
        let to_raw = request.target_channel.as_deref().unwrap_or("");
        if let Some(artifact_id) = &request.artifact_id {
            if let Some(to) = kernel::Channel::parse(to_raw) {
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
        }
        if let Some(candidate_name) = &request.provider_entry_name {
            let to_state = match to_raw {
                "preview" => Some(kernel::ProviderCandidateState::Preview),
                "prod" => Some(kernel::ProviderCandidateState::Prod),
                _ => None,
            };
            if let Some(to_state) = to_state {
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

/// Preview shadow verification (§5.4) for a preview-bound
/// decision: spawn the candidate binary with its own
/// home/port/token/ledger copy (prod home/port/token refused
/// by the manager), run the recorded verification steps, and
/// refuse the decision when any step fails.
async fn run_preview_verification(
    state: &AppState,
    binary: &str,
    scratch_repo: Option<&str>,
) -> Result<Value, Response> {
    let kernel_accretion = state.kernel.owner_store().kernel_config().accretion.clone();
    let cli_config = AccretionConfig {
        preview_port: kernel_accretion.preview_port,
        preview_home: kernel_accretion.preview_home.map(PathBuf::from),
        auto_preview: kernel_accretion.auto_preview,
        benchmark_pack: kernel_accretion.benchmark_pack,
        ..Default::default()
    };
    let prod_home = home(state);
    let spec = PreviewSpec {
        binary: PathBuf::from(binary),
        preview_home: cli_config.preview_home_for(&prod_home),
        port: cli_config.preview_port.unwrap_or(0),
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
    // Replay before guards (and before any preview spawn).
    let key = idempotency_key(&headers);
    let request_hash =
        kernel::OwnerStore::command_request_hash(&["promotion.decide", &id, &body.to_string()]);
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
            Err(e) => return store_error(&state, e),
        }
    }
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
    // Prod approve is oz-only unconditionally; the operator
    // gate above plus the store's actor-surface check enforce
    // it, this names it at the decision point.
    let prod_bound = request.kind == "deploy" || request.target_channel.as_deref() == Some("prod");
    if decision == "approve" && prod_bound && !actor.oz_surface() {
        return api_error(
            &state,
            StatusCode::FORBIDDEN,
            "prod_promotion_oz_only",
            format!(
                "{} may not approve prod promotion; prod is oz's unconditionally, including hotfixes",
                actor.provenance()
            ),
            json!({}),
        );
    }
    // Preview shadow verification before the channel moves.
    let mut preview_json = Value::Null;
    if decision == "approve" && request.target_channel.as_deref() == Some("preview") {
        if let Some(binary) = obj.get("preview_binary").and_then(|v| v.as_str()) {
            match run_preview_verification(
                &state,
                binary,
                obj.get("scratch_repo").and_then(|v| v.as_str()),
            )
            .await
            {
                Ok(value) => preview_json = value,
                Err(resp) => return resp,
            }
        }
    }
    let confirm = obj
        .get("confirm")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    idempotent(
        &state,
        &headers,
        "promotion.decide",
        Some(&id),
        &body,
        || {
            let value = apply_decision(
                &state,
                &actor,
                &request,
                decision == "approve",
                confirm.as_deref(),
                preview_json,
            )?;
            Ok(redacted(&state, value))
        },
    )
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
            .register_artifact(&kernel::Actor::operator("oz"), &manifest, None)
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
        // Move to preview as operator.
        let resp = handle_promote_registry(
            State(state.clone()),
            operator_headers(),
            Path(artifact_id.clone()),
            Json(json!({ "to_channel": "preview" })),
        )
        .await;
        let (status, _) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK);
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
        headers.insert("idempotency-key", "promo-key-1".parse().unwrap());
        let resp = handle_promote_registry(
            State(state.clone()),
            headers.clone(),
            Path(artifact_id.clone()),
            Json(json!({ "to_channel": "preview" })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["replayed"], false);
        // Replay: same key+body returns the original record even
        // though preview -> preview would now fail the guard.
        let resp = handle_promote_registry(
            State(state.clone()),
            headers.clone(),
            Path(artifact_id.clone()),
            Json(json!({ "to_channel": "preview" })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["replayed"], true);
        // Same key, different body: conflict.
        let resp = handle_promote_registry(
            State(state.clone()),
            headers,
            Path(artifact_id.clone()),
            Json(json!({ "to_channel": "prod" })),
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
        assert!(body.to_string().contains("decided_by"));
        // Unknown fields too.
        let resp = handle_promote_registry(
            State(state.clone()),
            operator_headers(),
            Path(artifact_id),
            Json(json!({ "to_channel": "prod", "surprise": true })),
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
        // Failing gates: 422, named report, nothing created.
        let resp = handle_create_promotion(
            State(state.clone()),
            operator_headers(),
            Json(json!({
                "kind": "artifact",
                "artifact_id": artifact_id,
                "to_channel": "preview",
                "gates": { "author": "agent:task_1" },
            })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert_eq!(body["error"]["code"], "promotion_gates_failed");
        assert_eq!(
            state
                .kernel
                .owner_store()
                .list_promotion_requests(None, 10)
                .unwrap()
                .len(),
            0
        );
        // Passing gates: request created pending (auto_preview
        // off by default), oz decides, artifact moves.
        let gates = json!({
            "author": "agent:task_1",
            "build": { "ok": true, "binary_hash": "a".repeat(64) },
            "test_log": "test result: ok. 15 passed; 0 failed; 0 ignored\n",
            "baseline_test_count": 15,
            "fmt_ok": true,
            "clippy_ok": true,
            "review": { "reviewer": "agent:task_2", "verdict": "approve" },
            "changed_files": ["crates/kernel/src/executor.rs"],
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
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["promotion"]["state"], "pending");
        assert!(
            body["policy_decision"].is_null(),
            "auto_preview default off"
        );
        let request_id = body["promotion"]["id"].as_str().unwrap().to_string();
        let resp = handle_decide_promotion(
            State(state.clone()),
            operator_headers(),
            Path(request_id),
            Json(json!({ "decision": "approve" })),
        )
        .await;
        let (status, body) = body_json(resp).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["promotion"]["state"], "approved");
        let row = state
            .kernel
            .owner_store()
            .get_registry_artifact(&artifact_id)
            .unwrap()
            .unwrap();
        assert_eq!(row.channel, "preview");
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
