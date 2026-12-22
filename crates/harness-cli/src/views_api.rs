//! Slice 3 lane B: view serving + registry/patch http surface and
//! view-session capability enforcement (spec §4.4, §5, §6, §9.3,
//! §15). Views are clients: this module serves static bundles and
//! mints capability-scoped view session tokens; all registry state
//! lives in the kernel store (`kernel::views` types + store view
//! methods, lane A). The daemon never executes view code.
//!
//! Auth model:
//! - operator: bearer == configured api token, or tokenless
//!   loopback (bind validation already refuses non-loopback
//!   tokenless binds). Operator identity is `operator` (token) or
//!   `local` (tokenless loopback). Exception: accretion
//!   promotion/prod/probe/deploy surfaces require a configured
//!   token specifically (enforced in accretion_api), because
//!   tokenless loopback is reachable by same-uid task shells.
//! - view session: short-lived token minted by the shell route
//!   (`POST /api/views/{id}/session`, operator-only), scoped to
//!   view_id+version and the manifest capabilities. Presented as
//!   bearer (or `?token=` on the two sse routes only, same as the
//!   operator token). A presented token that is neither operator
//!   nor a live view session is 401 everywhere, including tokenless
//!   deployments: presenting a bogus/view token never silently
//!   upgrades to operator.
//! - enforcement is one middleware (`view_capability_middleware`)
//!   classifying every route read/command/approve/registry/
//!   operator-only. A view token on an operator-only route is 403
//!   naming the missing capability. On success the middleware
//!   rewrites the credential to the operator credential for the
//!   existing handlers and stamps `x-harness-principal:
//!   view:{id}@{version}` (client-supplied principal headers are
//!   always stripped) so decisions/waives/tasks record view
//!   provenance. The view token itself is held by the shell and
//!   injected per request through a postMessage bridge; view code
//!   never sees it as a string (§6.5).
//!
//! Kernel interface (lane A, `kernel::views`): manifest/bundle/
//! component/record types, `parse_generation_lines` (components),
//! `validate_bundle` (diff summary or named errors),
//! `prompt_from_vocabulary`, and store registry/patch/session/
//! snapshot methods. Capability strings in manifests/sessions are
//! typed here as `ViewCapability` for route enforcement.

use crate::kernel_api::{api_error, cap_text, normalize_idempotency_key};
use crate::server::{check_auth, normalize_api_token, AppState};
use axum::{
    extract::{Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::Next,
    response::{Html, IntoResponse, Response},
    Json,
};
use kernel::model::{CreateTaskRequest, WorkspaceMode};
use kernel::store::StoreError;
use kernel::views::{
    parse_generation_lines, prompt_from_vocabulary, validate_bundle, ViewBundle, ViewBundleFile,
    ViewComponent, ViewManifest, ViewRecord, ViewVersionRecord,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Path as FsPath, PathBuf};

/// Strict CSP for shell pages + shell/shared assets: no external
/// anything, ever. Shell code itself is same-origin files
/// (`script-src 'self'`); `'unsafe-inline'` is present only
/// because a blob bundle document inherits the shell's policy
/// container, and the shipped bundle is a single self-contained
/// html file with inline script/style. The shell injects the
/// bundle CSP meta (below) into every bundle document it loads,
/// which intersects with this policy and removes the network
/// (`connect-src 'none'`) inside the frame.
pub(crate) const SHELL_CSP: &str = "default-src 'none'; script-src 'self' 'unsafe-inline'; \
style-src 'self' 'unsafe-inline'; img-src data: blob:; connect-src 'self'; \
frame-src 'self' blob:; base-uri 'none'; form-action 'none'";
/// Strict CSP for bundle documents / exported files: view code
/// gets no network at all; contract access goes through the
/// shell postMessage bridge (or the embedded snapshot in a
/// static export). Inline only: bundles are self-contained.
pub(crate) const BUNDLE_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; \
style-src 'unsafe-inline'; img-src data: blob:; connect-src 'none'; \
base-uri 'none'; form-action 'none'";
/// Strict CSP for the shipped chat asset files when served
/// directly (`/views/chat/*`, demo/direct document load): same-
/// origin script/style only, no network from the frame.
pub(crate) const CHAT_ASSET_CSP: &str = "default-src 'none'; script-src 'self'; \
style-src 'self'; img-src data: blob:; connect-src 'none'; \
base-uri 'none'; form-action 'none'";

// Shipped shell + base chat assets (lane C), embedded in the
// binary. The shell page references these same-origin paths;
// the chat bundle inlines its copies into one index.html (see
// `builtin_chat_bundle`), so the sandboxed frame never loads
// an asset by url.
const SHELL_HTML: &str = include_str!("../ui/views/shell/shell.html");
const SHELL_JS: &str = include_str!("../ui/views/shell/shell.js");
const SHELL_CSS: &str = include_str!("../ui/views/shell/shell.css");
const SHARED_FOLD_JS: &str = include_str!("../ui/views/shared/fold.js");
const SHARED_VOCABULARY_JS: &str = include_str!("../ui/views/shared/vocabulary.js");
const CHAT_HTML: &str = include_str!("../ui/views/chat/chat.html");
const CHAT_JS: &str = include_str!("../ui/views/chat/chat.js");
const CHAT_CSS: &str = include_str!("../ui/views/chat/chat.css");
const CHAT_MANIFEST_JSON: &str = include_str!("../ui/views/chat/manifest.json");

pub(crate) const PRINCIPAL_HEADER: &str = "x-harness-principal";
pub(crate) const CAPABILITIES_HEADER: &str = "x-harness-view-capabilities";
pub(crate) const BUILTIN_CHAT_ID: &str = "chat";
const CONTRACT_VERSION: i64 = 1;
const PATCH_LAYERS: &[&str] = &["binding", "structure", "skin"];

// ---- [views] config (§15) ---------------------------------------
// harness-cli has no toml dependency (only src/** is lane B's to
// touch, not Cargo.toml), so this is a strict line parser for the
// [views] table only: known keys, typed values, unknown keys are
// named startup errors with the same discipline as [kernel].

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ViewsConfig {
    pub enabled: bool,
    pub max_bundle_bytes: usize,
    pub patch_auto_apply_skin: bool,
    pub view_token_ttl_secs: u64,
}

impl Default for ViewsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_bundle_bytes: 2 * 1024 * 1024,
            patch_auto_apply_skin: false,
            view_token_ttl_secs: 3600,
        }
    }
}

const VIEWS_KEYS: &[&str] = &[
    "enabled",
    "max_bundle_bytes",
    "patch_auto_apply_skin",
    "view_token_ttl_secs",
];

impl ViewsConfig {
    pub fn from_toml_str(text: &str) -> Result<Self, String> {
        let mut cfg = Self::default();
        let mut in_views = false;
        let mut seen: Vec<String> = Vec::new();
        for (lineno, raw) in text.lines().enumerate() {
            // Values in [views] are bool/int only, so a `#`
            // always starts a comment here.
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') {
                if !line.ends_with(']') {
                    return Err(format!(
                        "views config invalid: malformed table header at line {}: {line}",
                        lineno + 1
                    ));
                }
                in_views = line[1..line.len() - 1].trim() == "views";
                continue;
            }
            if !in_views {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(format!(
                    "views config invalid: [views] line {} is not key = value: {line}",
                    lineno + 1
                ));
            };
            let key = key.trim();
            let value = value.trim();
            if !VIEWS_KEYS.contains(&key) {
                return Err(format!(
                    "views config invalid: unknown [views] key '{key}' (known: {})",
                    VIEWS_KEYS.join(", ")
                ));
            }
            if seen.iter().any(|k| k == key) {
                return Err(format!(
                    "views config invalid: duplicate [views] key '{key}'"
                ));
            }
            seen.push(key.to_string());
            let parse_bool = |v: &str| -> Result<bool, String> {
                match v {
                    "true" => Ok(true),
                    "false" => Ok(false),
                    other => Err(format!(
                        "views config invalid: [views] {key} must be a boolean (got {other})"
                    )),
                }
            };
            let parse_int = |v: &str| -> Result<i64, String> {
                v.replace('_', "").parse::<i64>().map_err(|_| {
                    format!("views config invalid: [views] {key} must be an integer (got {v})")
                })
            };
            match key {
                "enabled" => cfg.enabled = parse_bool(value)?,
                "patch_auto_apply_skin" => cfg.patch_auto_apply_skin = parse_bool(value)?,
                "max_bundle_bytes" => {
                    let n = parse_int(value)?;
                    if n < 1024 {
                        return Err(format!(
                            "views config invalid: [views] max_bundle_bytes must be >= 1024 (got {n})"
                        ));
                    }
                    cfg.max_bundle_bytes = n as usize;
                }
                "view_token_ttl_secs" => {
                    let n = parse_int(value)?;
                    if !(60..=86_400).contains(&n) {
                        return Err(format!(
                            "views config invalid: [views] view_token_ttl_secs must be between 60 and 86400 (got {n})"
                        ));
                    }
                    cfg.view_token_ttl_secs = n as u64;
                }
                _ => unreachable!("known-key check above"),
            }
        }
        Ok(cfg)
    }
}

/// Load `[views]` from the same providers.toml candidates
/// `build_kernel` uses for `[kernel]`. First readable file wins;
/// no file = documented defaults. A present-but-wrong [views]
/// table is a named startup error, never a silent default.
pub(crate) fn load_views_config(config_path: Option<&FsPath>) -> anyhow::Result<ViewsConfig> {
    let candidates: Vec<PathBuf> = match config_path {
        Some(path) => vec![path.to_path_buf()],
        None => vec![
            PathBuf::from(".harness/providers.toml"),
            PathBuf::from("providers.toml"),
            router::config::default_config_path(),
        ],
    };
    for candidate in candidates {
        if let Ok(text) = std::fs::read_to_string(&candidate) {
            return ViewsConfig::from_toml_str(&text).map_err(|e| {
                anyhow::anyhow!("invalid views config in {}: {e}", candidate.display())
            });
        }
    }
    Ok(ViewsConfig::default())
}

// ---- principals + capability classification ---------------------

/// Capability vocabulary (§5.4). The kernel stores capability
/// strings in manifests/sessions; this enum is the http layer's
/// typed form for route classification and enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ViewCapability {
    Read,
    Command,
    Approve,
    Registry,
}

impl ViewCapability {
    pub fn as_str(&self) -> &'static str {
        match self {
            ViewCapability::Read => "read",
            ViewCapability::Command => "command",
            ViewCapability::Approve => "approve",
            ViewCapability::Registry => "registry",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "read" => Some(ViewCapability::Read),
            "command" => Some(ViewCapability::Command),
            "approve" => Some(ViewCapability::Approve),
            "registry" => Some(ViewCapability::Registry),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Principal {
    /// Operator bearer token, or tokenless loopback (`local`).
    Operator { identity: String },
    /// No credential presented while an operator token is
    /// configured. Secret-free shells may render (they prompt for
    /// the token, like the existing web ui); every data/command
    /// handler rejects this.
    Anonymous,
    View {
        view_id: String,
        version: i64,
        capabilities: Vec<ViewCapability>,
        operator: String,
    },
}

impl Principal {
    pub fn provenance(&self) -> String {
        match self {
            Principal::Operator { identity } => identity.clone(),
            Principal::Anonymous => "anonymous".to_string(),
            Principal::View {
                view_id, version, ..
            } => format!("view:{view_id}@{version}"),
        }
    }
    pub fn has(&self, cap: ViewCapability) -> bool {
        match self {
            Principal::Operator { .. } => true,
            Principal::Anonymous => false,
            Principal::View { capabilities, .. } => capabilities.contains(&cap),
        }
    }
}

/// What a route demands of a view session. `OperatorOnly` is
/// never satisfiable by a view token, however capable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RouteAccess {
    Capability(ViewCapability),
    OperatorOnly,
}

/// Classify a route for view-session enforcement. Fail closed:
/// anything unrecognized is operator-only, so a new route is
/// never accidentally reachable by a view token.
pub(crate) fn classify(method: &Method, path: &str) -> RouteAccess {
    use ViewCapability::*;
    let get = *method == Method::GET;
    let post = *method == Method::POST;
    let cap = |c: ViewCapability| RouteAccess::Capability(c);
    match (get, post, path) {
        // Registry / contract reads.
        (true, _, "/api/views") => cap(Read),
        (true, _, "/api/views/snapshot") => cap(Read),
        // Registry mutations.
        (_, true, "/api/views") => cap(Registry),
        // Existing kernel reads (§5.4 read).
        (true, _, "/api/tasks") => cap(Read),
        (true, _, "/api/runs") => cap(Read),
        (true, _, "/api/events") => cap(Read),
        (true, _, "/api/events/stream") => cap(Read),
        (true, _, "/api/approvals") => cap(Read),
        (true, _, "/api/grants") => cap(Read),
        // Model selector sections: the shell fetches grouped
        // models with the view session and passes them to the
        // chat view (the view itself never fetches).
        (true, _, "/api/models/grouped") => cap(Read),
        // Infra reporting is operator-only: the panel fetches
        // server-side with the operator token; a view session
        // never reads the ledger.
        (true, _, "/api/infra/report") => RouteAccess::OperatorOnly,
        (true, _, "/api/infra/ledger") => RouteAccess::OperatorOnly,
        // Slice 4 accretion reads: registry/candidates/promotions
        // are Read; every mutation below is OperatorOnly.
        (true, _, "/api/registry") => cap(Read),
        (true, _, "/api/providers/candidates") => cap(Read),
        (true, _, "/api/promotions") => cap(Read),
        // Existing kernel commands (§5.4 command).
        (_, true, "/api/tasks") => cap(Command),
        (_, true, "/api/agent/turn") => cap(Command),
        (_, true, "/api/agent/cancel") => cap(Command),
        (true, _, "/api/agent/events") => cap(Read),
        // Approval answering (§5.4 approve).
        (_, true, "/api/agent/approve") => cap(Approve),
        _ => {
            let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
            match parts.as_slice() {
                // /api/views/{id} detail + export: read.
                ["api", "views", _] if get => cap(Read),
                ["api", "views", _, "export"] if get => cap(Read),
                // Session mint/revoke: operator act, always.
                ["api", "views", _, "session"] => RouteAccess::OperatorOnly,
                ["api", "views", _, "session", "revoke"] => RouteAccess::OperatorOnly,
                // Patch loop + pin/rollback/retire: registry.
                ["api", "views", _, "patch", "describe"] if post => cap(Registry),
                ["api", "views", _, "patch", "propose"] if post => cap(Registry),
                ["api", "views", _, "patches", _, "apply"] if post => cap(Registry),
                ["api", "views", _, "rollback"] if post => cap(Registry),
                ["api", "views", _, "pin"] if post => cap(Registry),
                ["api", "views", _, "retire"] if post => cap(Registry),
                // Bundle + versioned assets: read (handler also
                // binds a view session to its own view_id).
                ["views", _, "bundle"] if get => cap(Read),
                ["views", _, "v", ..] if get => cap(Read),
                // Shipped static assets (shell/shared/chat
                // files): secret-free, but a view session has
                // no business fetching shell code; anonymous /
                // operator loads are the handler's exception.
                ["views", "shell", ..] if get => RouteAccess::OperatorOnly,
                ["views", "shared", ..] if get => RouteAccess::OperatorOnly,
                ["views", "chat", _] if get => RouteAccess::OperatorOnly,
                // Shell pages mint sessions: operator-only for
                // view tokens (anonymous shell render is the
                // handler's secret-free exception).
                ["views"] if get => RouteAccess::OperatorOnly,
                ["views", _] if get => RouteAccess::OperatorOnly,
                // Existing parameterized kernel routes.
                ["api", "tasks", _] if get => cap(Read),
                // Slice 2 tree reads: same read capability as
                // task detail; integration marking gates parent
                // completion, so it demands approve, not command.
                ["api", "tasks", _, "tree"] if get => cap(Read),
                ["api", "tasks", _, "children"] if get => cap(Read),
                ["api", "roots"] if get => cap(Read),
                ["api", "tasks", _, "integration"] if post => cap(Approve),
                ["api", "tasks", _, "runs"] if post => cap(Command),
                ["api", "tasks", _, "processes", _, "waive"] if post => cap(Approve),
                ["api", "runs", _] if get => cap(Read),
                ["api", "runs", _, "events"] if get => cap(Read),
                ["api", "runs", _, "session"] if get => cap(Read),
                ["api", "runs", _, "cancel"] if post => cap(Command),
                ["api", "runs", _, "resume"] if post => cap(Command),
                ["api", "runs", _, "message"] if post => cap(Command),
                ["api", "runs", _, "cleanup"] if post => cap(Command),
                ["api", "approvals", _, "decision"] if post => cap(Approve),
                ["api", "grants", _, "revoke"] if post => cap(Approve),
                ["api", "artifacts", _] if get => cap(Read),
                ["api", "artifacts", _, "content"] if get => cap(Read),
                ["api", "processes", _] if get => cap(Read),
                ["api", "processes", _, "input"] if post => cap(Command),
                ["api", "processes", _, "kill"] if post => cap(Command),
                // Slice 4 accretion: registry detail read;
                // promote/revoke/rollback/probe/decide/deploy
                // are operator-only, never view-satisfiable.
                ["api", "registry", _, _] if get => cap(Read),
                ["api", "registry", _, "promote"] => RouteAccess::OperatorOnly,
                ["api", "registry", _, "revoke"] => RouteAccess::OperatorOnly,
                ["api", "registry", _, "rollback"] => RouteAccess::OperatorOnly,
                ["api", "providers", "candidates"] if post => RouteAccess::OperatorOnly,
                ["api", "providers", "candidates", _, "probe"] => RouteAccess::OperatorOnly,
                ["api", "promotions"] if post => RouteAccess::OperatorOnly,
                ["api", "promotions", _, "decide"] => RouteAccess::OperatorOnly,
                ["api", "deploy", "rollback"] => RouteAccess::OperatorOnly,
                _ => RouteAccess::OperatorOnly,
            }
        }
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<String> {
    let auth = headers.get("authorization")?.to_str().ok()?;
    let tok = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))?
        .trim();
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_string())
    }
}

fn query_token(query: Option<&str>) -> Option<String> {
    query?.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == "token" && !v.is_empty() {
            Some(v.to_string())
        } else {
            None
        }
    })
}

fn is_sse_path(path: &str) -> bool {
    matches!(path, "/api/events/stream" | "/api/agent/events")
}

/// Resolve the principal for one request and enforce the route's
/// capability for view sessions. Pure enough to unit-test without
/// a socket; the middleware below is a thin wrapper that rewrites
/// credentials for the existing handlers on success.
pub(crate) fn authorize(
    state: &AppState,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Result<Principal, Response> {
    let presented = bearer_token(headers).or_else(|| {
        if is_sse_path(path) {
            query_token(query)
        } else {
            None
        }
    });
    // Promotion/prod surfaces require a valid operator token
    // specifically (kernel::promotion_surface_requires_token):
    // tokenless loopback is reachable by same-uid task shells,
    // and a view token never satisfies these routes.
    if kernel::Kernel::promotion_surface_requires_token(method.as_str(), path) {
        let operator_token = normalize_api_token(state.api_token.clone());
        let presented_ok = match (&operator_token, &presented) {
            (Some(expected), Some(got)) => expected == got,
            _ => false,
        };
        if !presented_ok {
            return Err(api_error(
                state,
                StatusCode::FORBIDDEN,
                "operator_token_required",
                format!(
                    "{method} {path} requires a valid operator token; loopback alone does not authorize promotion/prod surfaces"
                ),
                json!({}),
            ));
        }
        return Ok(Principal::Operator {
            identity: "operator".to_string(),
        });
    }
    let operator_token = normalize_api_token(state.api_token.clone());
    let Some(token) = presented else {
        return Ok(match operator_token {
            Some(_) => Principal::Anonymous,
            None => Principal::Operator {
                identity: "local".to_string(),
            },
        });
    };
    if operator_token.as_deref() == Some(token.as_str()) {
        return Ok(Principal::Operator {
            identity: "operator".to_string(),
        });
    }
    // Not the operator token: it must be a live view session or
    // it is nothing. This holds on tokenless loopback too.
    if !state.views_config.enabled {
        return Err(api_error(
            state,
            StatusCode::FORBIDDEN,
            "views_disabled",
            "views are disabled ([views] enabled = false); view session tokens are not accepted",
            json!({}),
        ));
    }
    let session = match state.kernel.owner_store().validate_view_session(&token) {
        Ok(Some(session)) => session,
        Ok(None) => {
            return Err(api_error(
                state,
                StatusCode::UNAUTHORIZED,
                "authentication_error",
                "Invalid or missing Bearer token",
                json!({}),
            ))
        }
        Err(e) => return Err(store_error(state, e)),
    };
    let principal = Principal::View {
        view_id: session.view_id.clone(),
        version: session.version,
        capabilities: session
            .capabilities
            .iter()
            .filter_map(|c| ViewCapability::parse(c))
            .collect(),
        operator: session.operator.clone(),
    };
    match classify(method, path) {
        RouteAccess::OperatorOnly => Err(api_error(
            state,
            StatusCode::FORBIDDEN,
            "operator_only",
            format!(
                "view session {} may not use {method} {path}: operator-only route",
                principal.provenance()
            ),
            json!({ "principal": principal.provenance() }),
        )),
        RouteAccess::Capability(cap) if !principal.has(cap) => Err(api_error(
            state,
            StatusCode::FORBIDDEN,
            "capability_required",
            format!(
                "view {} lacks the '{}' capability required for {method} {path}",
                principal.provenance(),
                cap.as_str()
            ),
            json!({
                "capability": cap.as_str(),
                "principal": principal.provenance(),
            }),
        )),
        RouteAccess::Capability(_) => Ok(principal),
    }
}

/// Principal as stamped by the middleware (view sessions), else
/// derived from the operator credential. Handlers call this after
/// `authorize` has run in middleware; direct handler calls in
/// tests stamp the same headers the middleware would.
pub(crate) fn principal_from_headers(state: &AppState, headers: &HeaderMap) -> Principal {
    if let Some(raw) = headers.get(PRINCIPAL_HEADER).and_then(|v| v.to_str().ok()) {
        if let Some(rest) = raw.strip_prefix("view:") {
            if let Some((view_id, version)) = rest.rsplit_once('@') {
                if let Ok(version) = version.parse::<i64>() {
                    let capabilities = headers
                        .get(CAPABILITIES_HEADER)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| {
                            s.split(',')
                                .filter_map(|c| ViewCapability::parse(c.trim()))
                                .collect()
                        })
                        .unwrap_or_default();
                    return Principal::View {
                        view_id: view_id.to_string(),
                        version,
                        capabilities,
                        operator: "operator".to_string(),
                    };
                }
            }
        }
    }
    match normalize_api_token(state.api_token.clone()) {
        None => Principal::Operator {
            identity: "local".to_string(),
        },
        Some(token) => {
            if bearer_token(headers).as_deref() == Some(token.as_str()) {
                Principal::Operator {
                    identity: "operator".to_string(),
                }
            } else {
                Principal::Anonymous
            }
        }
    }
}

/// Provenance string for existing handlers (decided_by / waive
/// actor / task source_kind): the view principal when the
/// middleware stamped one, else the surface default. The header
/// is trustworthy here only because the middleware strips any
/// client-supplied value before stamping its own.
pub(crate) fn provenance_or(headers: &HeaderMap, default: &str) -> String {
    headers
        .get(PRINCIPAL_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| s.starts_with("view:"))
        .map(|s| s.to_string())
        .unwrap_or_else(|| default.to_string())
}

/// Capability gate for every route. Operator and anonymous
/// requests pass through untouched (existing handlers keep their
/// own check_auth semantics; shells/health stay reachable).
/// View sessions are capability-checked, then the credential is
/// rewritten to the operator credential so existing handlers see
/// an authenticated request, with provenance stamped.
pub(crate) async fn view_capability_middleware(
    State(state): State<AppState>,
    mut req: Request,
    next: Next,
) -> Response {
    // Anti-spoof: principal/capability headers are ours to stamp.
    req.headers_mut().remove(PRINCIPAL_HEADER);
    req.headers_mut().remove(CAPABILITIES_HEADER);
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(|q| q.to_string());
    let principal = match authorize(&state, &method, &path, req.headers(), query.as_deref()) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if let Principal::View { capabilities, .. } = &principal {
        match normalize_api_token(state.api_token.clone()) {
            Some(operator_token) => {
                if let Ok(value) = HeaderValue::from_str(&format!("Bearer {operator_token}")) {
                    req.headers_mut().insert(header::AUTHORIZATION, value);
                }
                // sse query token: swap the view token for the
                // operator token the existing handler checks.
                if is_sse_path(&path) {
                    if let Some(q) = &query {
                        let rewritten: Vec<String> = q
                            .split('&')
                            .map(|pair| match pair.split_once('=') {
                                Some(("token", _)) => format!("token={operator_token}"),
                                _ => pair.to_string(),
                            })
                            .collect();
                        if let Ok(uri) = format!("{path}?{}", rewritten.join("&")).parse() {
                            *req.uri_mut() = uri;
                        }
                    }
                }
            }
            None => {
                req.headers_mut().remove(header::AUTHORIZATION);
            }
        }
        if let Ok(value) = HeaderValue::from_str(&principal.provenance()) {
            req.headers_mut().insert(PRINCIPAL_HEADER, value);
        }
        let caps = capabilities
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>()
            .join(",");
        if let Ok(value) = HeaderValue::from_str(&caps) {
            req.headers_mut().insert(CAPABILITIES_HEADER, value);
        }
    }
    next.run(req).await
}

// ---- handler helpers ---------------------------------------------

fn store_error(state: &AppState, e: StoreError) -> Response {
    let (status, code, message) = match &e {
        StoreError::NotFound(msg) => (StatusCode::NOT_FOUND, "not_found", msg.clone()),
        StoreError::Conflict(msg) => (StatusCode::CONFLICT, "conflict", msg.clone()),
        StoreError::InvalidTransition(msg) => {
            (StatusCode::CONFLICT, "invalid_transition", msg.clone())
        }
        // Capability widening without confirmation is a
        // conflict with the pinned manifest, not a malformed
        // request: 409 with its own named code.
        StoreError::Validation(msg) if msg.contains("capability widening") => (
            StatusCode::CONFLICT,
            "capability_widening_unconfirmed",
            msg.clone(),
        ),
        StoreError::Validation(msg) => (StatusCode::BAD_REQUEST, "validation", msg.clone()),
        StoreError::SessionConflict { .. } => (
            StatusCode::CONFLICT,
            "session_turn_active",
            "a turn is already active for this session".to_string(),
        ),
        StoreError::CheckpointCorrupt { run_id, .. } => (
            StatusCode::CONFLICT,
            "checkpoint_corrupt",
            format!("run {run_id} checkpoint failed integrity verification"),
        ),
        StoreError::Other(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "internal kernel error".to_string(),
        ),
    };
    api_error(state, status, code, message, json!({}))
}

fn redacted_json(state: &AppState, value: Value) -> Value {
    state.kernel.owner_store().redactor().redact_value(&value)
}

fn to_json<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap_or(json!({}))
}

/// Gate shared by every views handler: feature enabled, and the
/// principal (operator, or view session already capability-
/// checked by middleware) actually holds `cap`. Re-checked here
/// so direct handler calls cannot skip the middleware's job.
/// Anonymous gets the same 401 shape as check_auth.
fn require(
    state: &AppState,
    headers: &HeaderMap,
    cap: ViewCapability,
) -> Result<Principal, Response> {
    if !state.views_config.enabled {
        return Err(api_error(
            state,
            StatusCode::NOT_FOUND,
            "views_disabled",
            "views are disabled ([views] enabled = false)",
            json!({}),
        ));
    }
    let principal = principal_from_headers(state, headers);
    match &principal {
        Principal::Anonymous => {
            // Same response the existing handlers produce.
            Err(check_auth(headers, &state.api_token).unwrap_err())
        }
        Principal::View { .. } if !principal.has(cap) => Err(api_error(
            state,
            StatusCode::FORBIDDEN,
            "capability_required",
            format!(
                "view {} lacks the '{}' capability",
                principal.provenance(),
                cap.as_str()
            ),
            json!({ "capability": cap.as_str(), "principal": principal.provenance() }),
        )),
        _ => Ok(principal),
    }
}

fn require_operator(state: &AppState, headers: &HeaderMap) -> Result<Principal, Response> {
    if !state.views_config.enabled {
        return Err(api_error(
            state,
            StatusCode::NOT_FOUND,
            "views_disabled",
            "views are disabled ([views] enabled = false)",
            json!({}),
        ));
    }
    let principal = principal_from_headers(state, headers);
    match principal {
        Principal::Operator { .. } => Ok(principal),
        Principal::Anonymous => Err(check_auth(headers, &state.api_token).unwrap_err()),
        Principal::View { .. } => Err(api_error(
            state,
            StatusCode::FORBIDDEN,
            "operator_only",
            format!(
                "view session {} may not do this: operator-only",
                principal.provenance()
            ),
            json!({ "principal": principal.provenance() }),
        )),
    }
}

fn security_headers(resp: &mut Response, csp: &str, cache: &str) {
    let headers = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, v);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if let Ok(v) = HeaderValue::from_str(cache) {
        headers.insert(header::CACHE_CONTROL, v);
    }
}

fn bundle_bytes(bundle: &ViewBundle) -> usize {
    bundle.canonical_bytes().len()
}

/// Mechanical bundle gate before anything registers/renders
/// (§6.2 validate): size bound from [views] config, contract
/// version, then the kernel validator (manifest schema, external
/// urls, eval-shaped constructs, vocabulary, color-only hooks),
/// diffed against the previous manifest so capability widening
/// is flagged. Failures are named 400s, never a broken view.
fn validate_http_bundle(
    state: &AppState,
    bundle: &ViewBundle,
    previous: Option<&ViewManifest>,
) -> Result<Value, Response> {
    let size = bundle_bytes(bundle);
    if size > state.views_config.max_bundle_bytes {
        return Err(api_error(
            state,
            StatusCode::BAD_REQUEST,
            "bundle_too_large",
            format!(
                "bundle is {size} bytes, over [views] max_bundle_bytes {}",
                state.views_config.max_bundle_bytes
            ),
            json!({ "bundle_bytes": size, "max_bundle_bytes": state.views_config.max_bundle_bytes }),
        ));
    }
    validate_bundle(bundle, state.views_config.max_bundle_bytes, previous).map_err(|errors| {
        api_error(
            state,
            StatusCode::BAD_REQUEST,
            "bundle_invalid",
            cap_text(&errors.join("; "), 800),
            json!({ "errors": errors }),
        )
    })
}

/// Synthesized entry for component-only bundles (generation
/// lines with no files): renders the flat component list as
/// labeled panels against the live snapshot, so a
/// catalog-composed view is visible through the same shell.
/// Honest minimal renderer — component id/type/label plus
/// snapshot section counts, unknown stays unknown.
fn synthesized_entry(components: &[ViewComponent]) -> String {
    let components_json = serde_json::to_string(&to_json(&components))
        .unwrap_or_else(|_| "[]".to_string())
        .replace("</", "<\\/");
    format!(
        r##"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>view</title>
<style>body{{font-family:system-ui,sans-serif;margin:0;padding:.75rem}}
.card{{border:1px solid #888;border-radius:.5rem;padding:.5rem .75rem;margin:.5rem 0}}
.tag{{font-size:.8em;border:1px solid currentColor;border-radius:1em;padding:0 .4em}}</style>
</head><body><main id="root"><p>waiting for shell state…</p></main>
<script>
"use strict";
const COMPONENTS={components_json};
let snap=null;
const esc=(s)=>String(s==null?'':s).replace(/[&<>"']/g,(c)=>({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
const render=()=>{{
  let html='<p><span class="tag">seq '+esc(snap?snap.seq:'unknown')+'</span></p>';
  for(const c of COMPONENTS){{
    const label=(c.props&&c.props.label)||c.id;
    html+='<section class="card"><p><span class="tag">'+esc(c.type)+'</span> '+esc(label)+'</p>';
    if(snap){{
      html+='<p>tasks: '+esc((snap.tasks||[]).length)+' · runs: '+esc((snap.runs||[]).length)+
        ' · approvals: '+esc((snap.approvals||[]).length)+'</p>';
    }}
    html+='</section>';
  }}
  document.getElementById('root').innerHTML=html;
}};
const post=(m)=>{{ if(window.parent&&window.parent!==window) window.parent.postMessage(m,'*'); }};
window.addEventListener('message',(e)=>{{
  const d=e.data||{{}};
  if(d.type==='harness.state'){{ snap=d.snapshot||null; render(); }}
  else if(d.type==='harness.event'){{ post({{type:'harness.request_state',protocol:1}}); }}
}});
if(window.__HARNESS_STATIC__){{ snap=window.__HARNESS_STATIC__.snapshot||null; render(); }}
post({{type:'harness.ready',protocol:1}});
setInterval(()=>post({{type:'harness.heartbeat',protocol:1,
  seq:snap?snap.seq:null,
  approval_ids:snap?(snap.approvals||[]).map((a)=>a.approval_id):[]}}),2000);
render();
</script></body></html>"##
    )
}

/// Normalize a bundle json value: files may arrive as the kernel
/// shape `[{path, content}]` or as a `{path: content}` map;
/// components may sit on the bundle or (legacy) the manifest.
fn normalize_bundle_value(mut value: Value) -> Value {
    if let Some(obj) = value.as_object_mut() {
        if let Some(files) = obj.get("files").cloned() {
            if let Some(map) = files.as_object() {
                let list: Vec<Value> = map
                    .iter()
                    .map(|(path, content)| json!({ "path": path, "content": content }))
                    .collect();
                obj.insert("files".to_string(), Value::Array(list));
            }
        }
        if !obj.contains_key("components") {
            if let Some(components) = obj
                .get_mut("manifest")
                .and_then(|m| m.as_object_mut())
                .and_then(|m| m.remove("components"))
            {
                obj.insert("components".to_string(), components);
            }
        }
    }
    value
}

fn files_from_value(value: Option<&Value>) -> Vec<ViewBundleFile> {
    match value {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|f| serde_json::from_value::<ViewBundleFile>(f.clone()).ok())
            .collect(),
        Some(Value::Object(map)) => map
            .iter()
            .filter_map(|(path, content)| {
                content.as_str().map(|c| ViewBundleFile {
                    path: path.clone(),
                    content: c.to_string(),
                })
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// A bundle arrives either as `{manifest, components, skin,
/// files}` or as generation lines (the compact catalog format,
/// §6.9) parsed by the kernel into components. Generation lines
/// need a manifest: from the body, or inherited from the base
/// bundle being patched. Files default to a synthesized entry
/// rendering the components. Exactly one shape; both/neither is
/// a named 400.
fn bundle_from_body(
    state: &AppState,
    body: &Value,
    base: Option<&ViewBundle>,
) -> Result<ViewBundle, Response> {
    let has_bundle = body.get("bundle").map(|b| !b.is_null()).unwrap_or(false);
    let has_lines = body
        .get("generation_lines")
        .map(|b| !b.is_null())
        .unwrap_or(false);
    match (has_bundle, has_lines) {
        (true, true) => Err(api_error(
            state,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "send bundle or generation_lines, not both",
            json!({}),
        )),
        (false, false) => Err(api_error(
            state,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "body must carry bundle {manifest, components, skin, files} or generation_lines",
            json!({}),
        )),
        (true, false) => {
            serde_json::from_value::<ViewBundle>(normalize_bundle_value(body["bundle"].clone()))
                .map_err(|e| {
                    api_error(
                        state,
                        StatusCode::BAD_REQUEST,
                        "invalid_bundle",
                        format!("bundle does not parse: {}", cap_text(&e.to_string(), 300)),
                        json!({}),
                    )
                })
        }
        (false, true) => {
            let Some(lines) = body["generation_lines"].as_str() else {
                return Err(api_error(
                    state,
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "generation_lines must be a string",
                    json!({}),
                ));
            };
            let components = parse_generation_lines(lines).map_err(|errors| {
                api_error(
                    state,
                    StatusCode::BAD_REQUEST,
                    "generation_lines_invalid",
                    cap_text(&errors.join("; "), 800),
                    json!({ "errors": errors }),
                )
            })?;
            let manifest: ViewManifest = match body.get("manifest") {
                Some(m) if !m.is_null() => serde_json::from_value(m.clone()).map_err(|e| {
                    api_error(
                        state,
                        StatusCode::BAD_REQUEST,
                        "invalid_manifest",
                        format!("manifest does not parse: {}", cap_text(&e.to_string(), 300)),
                        json!({}),
                    )
                })?,
                _ => match base {
                    Some(base) => base.manifest.clone(),
                    None => {
                        return Err(api_error(
                            state,
                            StatusCode::BAD_REQUEST,
                            "manifest_required",
                            "generation_lines registration must carry a manifest",
                            json!({}),
                        ))
                    }
                },
            };
            let mut files = files_from_value(body.get("files"));
            if files.is_empty() {
                files.push(ViewBundleFile {
                    path: manifest.entry.clone(),
                    content: synthesized_entry(&components),
                });
            }
            let skin = body
                .get("skin")
                .cloned()
                .filter(|v| !v.is_null())
                .or_else(|| base.map(|b| b.skin.clone()))
                .unwrap_or_else(|| json!({}));
            Ok(ViewBundle {
                manifest,
                components,
                skin,
                files,
            })
        }
    }
}

/// Record + version + bundle for one view version (pinned when
/// `version` is None), assembled from the kernel store reads.
/// Retired views refuse bundle serving in the kernel; history
/// stays readable through the detail handler.
pub(crate) struct ViewDetail {
    pub record: ViewRecord,
    pub version: ViewVersionRecord,
    pub bundle: ViewBundle,
}

fn detail_or_404(
    state: &AppState,
    view_id: &str,
    version: Option<i64>,
) -> Result<ViewDetail, Response> {
    let store = state.kernel.owner_store();
    let record = match store.get_view(view_id) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return Err(api_error(
                state,
                StatusCode::NOT_FOUND,
                "view_not_found",
                format!("view {view_id} not found"),
                json!({ "view_id": view_id }),
            ))
        }
        Err(e) => return Err(store_error(state, e)),
    };
    let Some(version_no) = version.or(record.pinned_version) else {
        return Err(api_error(
            state,
            StatusCode::NOT_FOUND,
            "view_not_found",
            format!("view {view_id} has no pinned version"),
            json!({ "view_id": view_id }),
        ));
    };
    let version_record = match store.get_view_version(view_id, version_no) {
        Ok(Some(v)) => v,
        Ok(None) => {
            return Err(api_error(
                state,
                StatusCode::NOT_FOUND,
                "view_not_found",
                format!("view {view_id} version {version_no} not found"),
                json!({ "view_id": view_id, "version": version_no }),
            ))
        }
        Err(e) => return Err(store_error(state, e)),
    };
    let bundle = match store.get_view_bundle(view_id, Some(version_no)) {
        Ok(Some(bundle)) => bundle,
        Ok(None) => {
            return Err(api_error(
                state,
                StatusCode::NOT_FOUND,
                "view_not_found",
                format!("view {view_id} version {version_no} bundle not found"),
                json!({ "view_id": view_id, "version": version_no }),
            ))
        }
        Err(e) => return Err(store_error(state, e)),
    };
    Ok(ViewDetail {
        record,
        version: version_record,
        bundle,
    })
}

/// A view session may fetch only its own view's bundle/assets;
/// the operator may fetch any. Read capability alone does not
/// make one generated view able to read another's source.
fn require_own_view(
    state: &AppState,
    principal: &Principal,
    view_id: &str,
) -> Result<(), Response> {
    if let Principal::View {
        view_id: session_view,
        ..
    } = principal
    {
        if session_view != view_id {
            return Err(api_error(
                state,
                StatusCode::FORBIDDEN,
                "capability_required",
                format!(
                    "view session {} may not read view {view_id}'s bundle",
                    principal.provenance()
                ),
                json!({ "capability": "read", "principal": principal.provenance() }),
            ));
        }
    }
    Ok(())
}

// ---- registry / contract handlers --------------------------------

#[derive(Debug, Deserialize)]
pub(crate) struct ListViewsQuery {
    #[serde(default)]
    pub include_retired: Option<bool>,
}

pub(crate) async fn handle_list_views(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<ListViewsQuery>,
) -> Response {
    if let Err(resp) = require(&state, &headers, ViewCapability::Read) {
        return resp;
    }
    match state
        .kernel
        .owner_store()
        .list_views(q.include_retired.unwrap_or(false))
    {
        Ok(views) => {
            let mut resp = Json(redacted_json(
                &state,
                json!({ "views": to_json(&views), "contract_version": CONTRACT_VERSION }),
            ))
            .into_response();
            security_headers(&mut resp, BUNDLE_CSP, "no-store");
            resp
        }
        Err(e) => store_error(&state, e),
    }
}

pub(crate) async fn handle_get_view(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(view_id): Path<String>,
) -> Response {
    if let Err(resp) = require(&state, &headers, ViewCapability::Read) {
        return resp;
    }
    // Record + version/patch history, never bundle files: source
    // is served only through the own-view bundle routes.
    let store = state.kernel.owner_store();
    let record = match store.get_view(&view_id) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return api_error(
                &state,
                StatusCode::NOT_FOUND,
                "view_not_found",
                format!("view {view_id} not found"),
                json!({ "view_id": view_id }),
            )
        }
        Err(e) => return store_error(&state, e),
    };
    let versions = store.list_view_versions(&view_id).unwrap_or_default();
    let patches = store.list_view_patches(&view_id).unwrap_or_default();
    let mut resp = Json(redacted_json(
        &state,
        json!({
            "view": to_json(&record),
            "versions": to_json(&versions),
            "patches": to_json(&patches),
        }),
    ))
    .into_response();
    security_headers(&mut resp, BUNDLE_CSP, "no-store");
    resp
}

#[derive(Debug, Deserialize)]
pub(crate) struct SnapshotQuery {
    #[serde(default)]
    pub tree_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub all: Option<bool>,
    /// Replay (§12): fold the event log to exactly this seq.
    #[serde(default)]
    pub seq: Option<i64>,
}

/// Fold the durable log from empty to `target_seq` (inclusive)
/// with the kernel fold — the replay snapshot. Batches through
/// `events_after`; the returned `seq` is the last event actually
/// folded, so a target past the log head reports the head, not
/// the request. Pure http-layer composition of kernel pieces:
/// no second snapshot implementation in the store.
fn snapshot_at_seq(state: &AppState, target_seq: i64) -> Result<Value, Response> {
    let store = state.kernel.owner_store();
    let mut snapshot = kernel::views::empty_snapshot();
    let mut cursor = 0i64;
    while cursor < target_seq {
        let events = store
            .events_after(cursor, None, 1000)
            .map_err(|e| store_error(state, e))?;
        if events.is_empty() {
            break;
        }
        let mut advanced = false;
        for event in &events {
            if event.seq > target_seq {
                break;
            }
            kernel::views::fold_snapshot_event(&mut snapshot, event);
            cursor = event.seq;
            advanced = true;
        }
        if !advanced {
            break;
        }
    }
    Ok(snapshot)
}

/// §5.1 consistent snapshot at a seq. Shape/redaction/seq
/// semantics are the kernel's (`views_snapshot`); this layer
/// authenticates and passes filters through untouched. With
/// `?seq=N` it is the §12 replay snapshot: the log folded to
/// exactly N (filters do not combine with replay — the fold is
/// the whole log at N, and narrowing it would lie about seq).
pub(crate) async fn handle_views_snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SnapshotQuery>,
) -> Response {
    if let Err(resp) = require(&state, &headers, ViewCapability::Read) {
        return resp;
    }
    if let Some(seq) = q.seq {
        if seq < 0 {
            return api_error(
                &state,
                StatusCode::BAD_REQUEST,
                "invalid_seq",
                format!("snapshot seq must be >= 0 (got {seq})"),
                json!({ "seq": seq }),
            );
        }
        if q.tree_id.is_some() || q.status.is_some() {
            return api_error(
                &state,
                StatusCode::BAD_REQUEST,
                "snapshot_seq_filter_unsupported",
                "snapshot ?seq= replay does not combine with tree_id/status filters",
                json!({ "seq": seq }),
            );
        }
        return match snapshot_at_seq(&state, seq) {
            Ok(snapshot) => {
                let mut resp = Json(redacted_json(&state, snapshot)).into_response();
                security_headers(&mut resp, BUNDLE_CSP, "no-store");
                resp
            }
            Err(resp) => resp,
        };
    }
    match state.kernel.owner_store().views_snapshot(
        q.all.unwrap_or(false),
        q.tree_id.as_deref(),
        q.status.as_deref(),
    ) {
        Ok(snapshot) => {
            let mut resp = Json(redacted_json(&state, snapshot)).into_response();
            security_headers(&mut resp, BUNDLE_CSP, "no-store");
            resp
        }
        Err(e) => store_error(&state, e),
    }
}

/// Register a new view (or a new version of an existing view_id).
/// Author provenance is derived from the authenticated principal,
/// never asserted in the body; a manifest claiming `builtin`
/// provenance from the wire is refused — builtin is distribution,
/// not a claim a client gets to make.
pub(crate) async fn handle_register_view(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let principal = match require(&state, &headers, ViewCapability::Registry) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let bundle = match bundle_from_body(&state, &body, None) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    if bundle.manifest.author == "builtin" {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "builtin_provenance_forbidden",
            "builtin provenance is reserved for the shipped base chat; register as operator or agent:<task_id>",
            json!({}),
        );
    }
    // Previous pinned manifest (when re-registering an existing
    // view) so widening is flagged and gated by the kernel.
    let previous = state
        .kernel
        .owner_store()
        .get_view(&bundle.manifest.view_id)
        .ok()
        .flatten()
        .and_then(|record| record.pinned_version)
        .and_then(|v| {
            state
                .kernel
                .owner_store()
                .get_view_version(&bundle.manifest.view_id, v)
                .ok()
                .flatten()
        })
        .map(|v| v.manifest);
    if let Err(resp) = validate_http_bundle(&state, &bundle, previous.as_ref()) {
        return resp;
    }
    let pin = body.get("pin").and_then(|v| v.as_bool()).unwrap_or(true);
    let confirm = body
        .get("confirm_capability_widening")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    match state.kernel.owner_store().register_view(
        &bundle,
        &principal.provenance(),
        pin,
        confirm,
        state.views_config.max_bundle_bytes,
    ) {
        Ok(record) => {
            let mut resp = (
                StatusCode::CREATED,
                Json(redacted_json(
                    &state,
                    json!({ "view": to_json(&record), "pinned": pin }),
                )),
            )
                .into_response();
            security_headers(&mut resp, BUNDLE_CSP, "no-store");
            resp
        }
        Err(e) => store_error(&state, e),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionRequest {
    #[serde(default)]
    pub version: Option<i64>,
}

/// Mint a view session (§5.3). Operator-only: a view token must
/// never be able to mint itself a fresh or wider token. The
/// session carries exactly the manifest capabilities of the
/// pinned (or named) version, for [views] view_token_ttl_secs.
pub(crate) async fn handle_mint_view_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(view_id): Path<String>,
    body: Option<Json<Value>>,
) -> Response {
    let principal = match require_operator(&state, &headers) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let req: SessionRequest = match body {
        Some(Json(value)) => match serde_json::from_value(value) {
            Ok(req) => req,
            Err(e) => {
                return api_error(
                    &state,
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    format!("invalid body: {}", cap_text(&e.to_string(), 200)),
                    json!({}),
                )
            }
        },
        None => SessionRequest { version: None },
    };
    let detail = match detail_or_404(&state, &view_id, req.version) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    if detail.record.retired {
        return api_error(
            &state,
            StatusCode::CONFLICT,
            "view_retired",
            format!("view {view_id} is retired; no new sessions"),
            json!({ "view_id": view_id }),
        );
    }
    let operator = principal.provenance();
    match state.kernel.owner_store().mint_view_session(
        &view_id,
        Some(detail.version.version),
        &detail.version.manifest.capabilities,
        state.views_config.view_token_ttl_secs as i64,
        &operator,
    ) {
        Ok((token, session)) => {
            // The token is the one secret in this response; it
            // goes to the shell only and is never redacted away
            // or logged. Everything else is manifest metadata.
            let mut resp = Json(json!({
                "token": token,
                "session_id": session.session_id,
                "view_id": session.view_id,
                "version": session.version,
                "capabilities": session.capabilities,
                "operator": session.operator,
                "expires_at_ms": session.expires_at_ms,
                "contract_version": CONTRACT_VERSION,
            }))
            .into_response();
            security_headers(&mut resp, BUNDLE_CSP, "no-store");
            resp
        }
        Err(e) => store_error(&state, e),
    }
}

/// Revoke a view session by session_id (returned at mint; the
/// token itself is only ever hashed in the store). Operator-only.
pub(crate) async fn handle_revoke_view_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(view_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = require_operator(&state, &headers) {
        return resp;
    }
    let Some(session_id) = body.get("session_id").and_then(|v| v.as_str()) else {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "body must carry the session_id to revoke (returned by POST /api/views/{id}/session)",
            json!({}),
        );
    };
    match state.kernel.owner_store().revoke_view_session(session_id) {
        Ok(revoked) => {
            let mut resp = Json(json!({
                "view_id": view_id,
                "session_id": session_id,
                "revoked": revoked,
            }))
            .into_response();
            security_headers(&mut resp, BUNDLE_CSP, "no-store");
            resp
        }
        Err(e) => store_error(&state, e),
    }
}

// ---- shell + bundle serving (§4.4, §6.5) -------------------------
// The shipped shell (lane C) is secret-free static html/js/css
// embedded in the binary: the operator token lives in shell
// memory only, the shell mints a view session with it, owns the
// snapshot+SSE fold, fetches the bundle document with the
// session token, and loads it into a sandboxed blob frame.
// View code talks to the contract only through typed
// postMessage intents the shell executes; neither token is ever
// in the bundle, the url, or storage the frame can read.

/// The shipped shell document (lane C `shell.html`, embedded).
/// It references `/views/shell/shell.css`, `/views/shared/*.js`
/// and `/views/shell/shell.js` — same-origin embedded assets
/// served below under SHELL_CSP. Which view opens is shell.js's
/// call: `?view=` wins, else the `/views/{view_id}` path, else
/// the base chat. The document is secret-free; tokens live in
/// shell memory only (never storage, never the frame).
fn shell_page(_view_id: Option<&str>) -> &'static str {
    SHELL_HTML
}

/// One shipped static asset, or a named 404. Secret-free files:
/// anonymous and operator may load them (the shell must render
/// before it can prompt for the operator token); a view session
/// may not — shell code is operator territory, and the frame
/// never loads assets by url (its bundle is self-contained).
fn static_asset_response(
    state: &AppState,
    headers: &HeaderMap,
    area: &str,
    path: &str,
) -> Response {
    if !state.views_config.enabled {
        return api_error(
            state,
            StatusCode::NOT_FOUND,
            "views_disabled",
            "views are disabled ([views] enabled = false)",
            json!({}),
        );
    }
    if let Principal::View { .. } = principal_from_headers(state, headers) {
        return api_error(
            state,
            StatusCode::FORBIDDEN,
            "operator_only",
            "view sessions may not fetch shipped shell/chat assets",
            json!({}),
        );
    }
    let (content, csp): (&'static str, &'static str) = match (area, path) {
        ("shell", "shell.html") => (SHELL_HTML, SHELL_CSP),
        ("shell", "shell.js") => (SHELL_JS, SHELL_CSP),
        ("shell", "shell.css") => (SHELL_CSS, SHELL_CSP),
        ("shared", "fold.js") => (SHARED_FOLD_JS, SHELL_CSP),
        ("shared", "vocabulary.js") => (SHARED_VOCABULARY_JS, SHELL_CSP),
        ("chat", "chat.html") => (CHAT_HTML, CHAT_ASSET_CSP),
        ("chat", "chat.js") => (CHAT_JS, CHAT_ASSET_CSP),
        ("chat", "chat.css") => (CHAT_CSS, CHAT_ASSET_CSP),
        ("chat", "manifest.json") => (CHAT_MANIFEST_JSON, CHAT_ASSET_CSP),
        _ => {
            return api_error(
                state,
                StatusCode::NOT_FOUND,
                "view_asset_not_found",
                format!("no shipped asset /views/{area}/{path}"),
                json!({ "area": area, "path": path }),
            )
        }
    };
    let mut resp = content.into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type_for(path)),
    );
    security_headers(&mut resp, csp, "no-store");
    resp
}

/// `/views/shell/{*path}` — but `shell`/`shared`/`chat` are
/// also possible view_ids, and the static segment wins routing
/// over `/views/{view_id}/...`. A bundle or versioned-asset
/// path under a reserved name therefore delegates to the
/// registry handlers instead of 404ing as a missing asset, so
/// registering a view called `shell` still serves its bundle
/// (only its shell page is shadowed by the shipped shell).
async fn reserved_area_asset(
    state: AppState,
    headers: HeaderMap,
    area: &'static str,
    path: String,
    q: BundleQuery,
) -> Response {
    let path = path.trim_start_matches('/').to_string();
    if path == "bundle" {
        return handle_view_bundle(State(state), headers, Path(area.to_string()), Query(q)).await;
    }
    if let Some(rest) = path.strip_prefix("v/") {
        if let Some((version, asset)) = rest.split_once('/') {
            if let Ok(version) = version.parse::<i64>() {
                return handle_view_asset(
                    State(state),
                    headers,
                    Path((area.to_string(), version, asset.to_string())),
                )
                .await;
            }
        }
    }
    static_asset_response(&state, &headers, area, &path)
}

pub(crate) async fn handle_shell_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Query(q): Query<BundleQuery>,
) -> Response {
    reserved_area_asset(state, headers, "shell", path, q).await
}

pub(crate) async fn handle_shared_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Query(q): Query<BundleQuery>,
) -> Response {
    reserved_area_asset(state, headers, "shared", path, q).await
}

pub(crate) async fn handle_chat_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(path): Path<String>,
    Query(q): Query<BundleQuery>,
) -> Response {
    reserved_area_asset(state, headers, "chat", path, q).await
}

fn shell_response(state: &AppState, headers: &HeaderMap, view_id: Option<&str>) -> Response {
    if !state.views_config.enabled {
        return api_error(
            state,
            StatusCode::NOT_FOUND,
            "views_disabled",
            "views are disabled ([views] enabled = false)",
            json!({}),
        );
    }
    // A view token on the shell is operator-only territory (the
    // middleware already 403s it; re-check for direct calls).
    // Anonymous renders the secret-free shell, which prompts for
    // the operator token before any data loads.
    if let Principal::View { .. } = principal_from_headers(state, headers) {
        return api_error(
            state,
            StatusCode::FORBIDDEN,
            "operator_only",
            "view sessions may not open the shell; the shell mints sessions",
            json!({}),
        );
    }
    let mut resp = Html(shell_page(view_id)).into_response();
    security_headers(&mut resp, SHELL_CSP, "no-store");
    resp
}

pub(crate) async fn handle_views_index(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    shell_response(&state, &headers, None)
}

pub(crate) async fn handle_view_shell(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(view_id): Path<String>,
) -> Response {
    shell_response(&state, &headers, Some(&view_id))
}

#[derive(Debug, Deserialize)]
pub(crate) struct BundleQuery {
    #[serde(default)]
    pub version: Option<i64>,
    /// `html` serves the entry document itself (what the shell
    /// loads into the sandboxed frame); absent/`json` is the
    /// bundle json shape. Anything else is a named 400.
    #[serde(default)]
    pub format: Option<String>,
}

/// Pinned (or named-version) bundle: JSON by default, the
/// entry document with `?format=html` (the shell fetches it
/// with the session token and loads it as a sandboxed blob;
/// a frame navigation could not carry the credential).
/// Operator, or the view's own read session.
pub(crate) async fn handle_view_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(view_id): Path<String>,
    Query(q): Query<BundleQuery>,
) -> Response {
    let principal = match require(&state, &headers, ViewCapability::Read) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_own_view(&state, &principal, &view_id) {
        return resp;
    }
    let detail = match detail_or_404(&state, &view_id, q.version) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    match q.format.as_deref() {
        None | Some("json") => {}
        Some("html") => {
            let Some(entry) = detail
                .bundle
                .files
                .iter()
                .find(|f| f.path == detail.bundle.manifest.entry)
            else {
                return api_error(
                    &state,
                    StatusCode::NOT_FOUND,
                    "view_asset_not_found",
                    format!(
                        "view {view_id} entry '{}' is not in the bundle",
                        detail.bundle.manifest.entry
                    ),
                    json!({ "view_id": view_id }),
                );
            };
            let mut resp = Html(entry.content.clone()).into_response();
            security_headers(&mut resp, BUNDLE_CSP, "no-store");
            return resp;
        }
        Some(other) => {
            return api_error(
                &state,
                StatusCode::BAD_REQUEST,
                "invalid_format",
                format!("bundle format must be json or html (got {other})"),
                json!({ "format": other }),
            );
        }
    }
    let mut resp = Json(json!({
        "view_id": view_id,
        "version": detail.version.version,
        "manifest": to_json(&detail.bundle.manifest),
        "components": to_json(&detail.bundle.components),
        "skin": detail.bundle.skin,
        "files": to_json(&detail.bundle.files),
        "bundle_hash": detail.version.bundle_hash,
        "contract_version": CONTRACT_VERSION,
    }))
    .into_response();
    security_headers(&mut resp, BUNDLE_CSP, "no-store");
    resp
}

fn content_type_for(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "txt" | "md" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Explicit-version asset: immutable, cacheable by version, strict
/// CSP, no external anything. Empty path serves the entry.
pub(crate) async fn handle_view_asset(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((view_id, version, path)): Path<(String, i64, String)>,
) -> Response {
    let principal = match require(&state, &headers, ViewCapability::Read) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_own_view(&state, &principal, &view_id) {
        return resp;
    }
    let detail = match detail_or_404(&state, &view_id, Some(version)) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let path = path.trim_start_matches('/');
    let path = if path.is_empty() {
        detail.bundle.manifest.entry.as_str()
    } else {
        path
    };
    // Bundle paths are registry keys, never filesystem paths:
    // traversal shapes are simply not in the map.
    let Some(file) = detail.bundle.files.iter().find(|f| f.path == path) else {
        return api_error(
            &state,
            StatusCode::NOT_FOUND,
            "view_asset_not_found",
            format!("view {view_id} v{version} has no asset '{path}'"),
            json!({ "view_id": view_id, "version": version, "path": path }),
        );
    };
    let mut resp = file.content.clone().into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type_for(path)),
    );
    security_headers(&mut resp, BUNDLE_CSP, "public, max-age=31536000, immutable");
    resp
}

// ---- patch loop (§6.2) -------------------------------------------

/// Describe: record the description and spawn an ordinary kernel
/// task (role view-author, standard tier minimum) with a
/// stand-alone brief — current manifest, current bundle source,
/// contract summary, component vocabulary prompt, and the
/// description. The task's output comes back through
/// patch/propose (bundle or generation lines); nothing renders
/// until validate+preview+apply. Patching never pauses the work
/// being visualized: this is a normal task in the tree of record.
pub(crate) async fn handle_patch_describe(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(view_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let principal = match require(&state, &headers, ViewCapability::Registry) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let Some(description) = body
        .get("description")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "body must carry a non-empty description",
            json!({}),
        );
    };
    let layer = body
        .get("layer")
        .and_then(|v| v.as_str())
        .unwrap_or("structure");
    if !PATCH_LAYERS.contains(&layer) {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "invalid_layer",
            format!("layer must be one of {}", PATCH_LAYERS.join("|")),
            json!({ "layer": layer }),
        );
    }
    let detail = match detail_or_404(&state, &view_id, None) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let bundle_json =
        serde_json::to_string_pretty(&to_json(&detail.bundle)).unwrap_or_else(|_| "{}".to_string());
    let brief = format!(
        "You are the view-author for the 343-harness representation layer. \
Patch the running view `{view_id}` (pinned v{version}, layer: {layer}).\n\n\
Operator description: {description}\n\n\
Rules: a view is a static bundle (html/css/js) plus manifest, served under a strict CSP \
with no external urls, fonts, images, or fetches; the entry must be a single \
self-contained html file (inline css/js). View code never fetches and never holds a \
token: the shell postMessages `harness.state` (snapshot) and `harness.event`, the view \
replies `harness.ready`/`harness.heartbeat` and issues typed `harness.intent` messages \
(message.send, task.create, approval.decide, run.cancel/resume, grant.revoke, \
process.waive with task_id+process_id, view.describe_patch) which the shell executes \
against the /api/ contract with the view session. Capabilities are declared in the manifest \
(read|command|approve|registry); do not widen them. Presence must be honest: every visual \
state maps to snapshot/event fields, unknown renders as unknown, no color-only status \
(shape+label alongside), phone-width without horizontal scroll, keyboard reachable.\n\n\
{vocabulary}\n\n\
Current bundle (manifest + files) at v{version}:\n{bundle_json}\n\n\
Produce ONLY generation lines, exactly one component per line in id = Type(prop=value) \
syntax, e.g. root = Panel(label=\"chat\", children=[floor]) and on the next line \
floor = OfficeFloor(label=\"office\"). Every line must contain an equals sign; manifest-style \
lines (view/surface/layout/input ...) are invalid and will be rejected. Your workspace is read-only and you need no tools: do not run \
shell commands, do not write files, do not spawn children. Call the finish tool \
exactly once with its summary containing ONLY the generation lines \
and nothing else — that summary is the harvest the operator proposes through \
POST /api/views/{view_id}/patch/propose; a prose summary of what you would build \
is a failed patch. You do not apply it yourself.",
        version = detail.version.version,
        vocabulary = prompt_from_vocabulary(),
    );
    let mut req = CreateTaskRequest::new(brief);
    req.title = Some(format!(
        "view-author: patch {view_id} — {}",
        cap_text(description, 80)
    ));
    req.source_kind = match &principal {
        Principal::Operator { .. } => "http".to_string(),
        _ => principal.provenance(),
    };
    req.source_ref = Some(format!("view-patch:{view_id}@{}", detail.version.version));
    req.repo_path = Some(state.default_workspace.display().to_string());
    // Generation only: read-only workspace, no checkout card, no
    // approval storm for a task that must not write anything.
    // (Live 2026-12-20: existing-checkout author wandered the
    // harness repo and finished with prose, no bundle.)
    req.workspace_mode = WorkspaceMode::ReadOnlyShared;
    req.child_policy = kernel::ChildPolicy::Deny;
    req.minimum_tier = Some("standard".to_string());
    let key = normalize_idempotency_key(
        headers
            .get("idempotency-key")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string()),
    );
    match state.kernel.create_task(&req, key.as_deref()) {
        Ok(created) => {
            let mut resp = (
                StatusCode::CREATED,
                Json(redacted_json(
                    &state,
                    json!({
                        "view_id": view_id,
                        "base_version": detail.version.version,
                        "layer": layer,
                        "description": description,
                        "task_id": created.task.id,
                        "run_id": created.run.id,
                        "event_seq": created.event_seq,
                        "author": principal.provenance(),
                        "next": format!("POST /api/views/{view_id}/patch/propose with the generated bundle or generation_lines"),
                    }),
                )),
            )
                .into_response();
            security_headers(&mut resp, BUNDLE_CSP, "no-store");
            resp
        }
        Err(e) => store_error(&state, e),
    }
}

/// Propose: validate the generated bundle mechanically, record
/// the patch (diff computed by the kernel), and — only for
/// skin-layer patches when [views] patch_auto_apply_skin is on —
/// apply immediately. Default is preview-then-apply by hand.
pub(crate) async fn handle_patch_propose(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(view_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let principal = match require(&state, &headers, ViewCapability::Registry) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let description = body
        .get("description")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("patch");
    let layer = body
        .get("layer")
        .and_then(|v| v.as_str())
        .unwrap_or("structure");
    if !PATCH_LAYERS.contains(&layer) {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "invalid_layer",
            format!("layer must be one of {}", PATCH_LAYERS.join("|")),
            json!({ "layer": layer }),
        );
    }
    let detail = match detail_or_404(&state, &view_id, None) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let mut bundle = match bundle_from_body(&state, &body, Some(&detail.bundle)) {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    if bundle.manifest.view_id != view_id {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "view_id_mismatch",
            format!(
                "bundle manifest view_id '{}' does not match patch target '{view_id}'",
                bundle.manifest.view_id
            ),
            json!({ "view_id": view_id }),
        );
    }
    let author_task_id = body
        .get("author_task_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(task_id) = author_task_id {
        bundle.manifest.author = format!("agent:{task_id}");
    }
    if bundle.manifest.author == "builtin" && view_id != BUILTIN_CHAT_ID {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "builtin_provenance_forbidden",
            "only the shipped chat bundle carries builtin provenance",
            json!({}),
        );
    }
    let validation = match validate_http_bundle(&state, &bundle, Some(&detail.version.manifest)) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    // Capability widening is flagged loud at propose time and
    // gated again at apply/pin (§5.4): never silent.
    let widened: Vec<String> = validation
        .get("capabilities")
        .and_then(|c| c.get("widening"))
        .and_then(|w| w.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let base_version = body
        .get("base_version")
        .and_then(|v| v.as_i64())
        .unwrap_or(detail.version.version);
    let author = match author_task_id {
        Some(task_id) => format!("agent:{task_id}"),
        None => principal.provenance(),
    };
    let patch = match state.kernel.owner_store().propose_view_patch(
        &view_id,
        base_version,
        description,
        &author,
        author_task_id,
        &bundle,
        state.views_config.max_bundle_bytes,
    ) {
        Ok(p) => p,
        Err(e) => return store_error(&state, e),
    };
    // Skin auto-apply (§14 default off): only when config allows,
    // the described layer is skin, and nothing widened. The
    // kernel re-checks skin-only against the actual diff; a
    // refusal leaves the patch proposed for preview, named.
    if layer == "skin" && state.views_config.patch_auto_apply_skin && widened.is_empty() {
        match state.kernel.owner_store().apply_view_patch(
            &patch.patch_id,
            &principal.provenance(),
            true,
            false,
            false,
            state.views_config.max_bundle_bytes,
        ) {
            Ok(applied) => {
                let mut resp = Json(redacted_json(
                    &state,
                    json!({
                        "patch": to_json(&applied),
                        "auto_applied": true,
                        "capability_widening": widened,
                    }),
                ))
                .into_response();
                security_headers(&mut resp, BUNDLE_CSP, "no-store");
                return resp;
            }
            Err(e) => {
                let mut resp = (
                    StatusCode::CREATED,
                    Json(redacted_json(
                        &state,
                        json!({
                            "patch": to_json(&patch),
                            "auto_applied": false,
                            "auto_apply_refused": cap_text(&e.to_string(), 300),
                            "capability_widening": widened,
                        }),
                    )),
                )
                    .into_response();
                security_headers(&mut resp, BUNDLE_CSP, "no-store");
                return resp;
            }
        }
    }
    let mut resp = (
        StatusCode::CREATED,
        Json(redacted_json(
            &state,
            json!({
                "patch": to_json(&patch),
                "auto_applied": false,
                "capability_widening": widened,
                "validation": validation,
            }),
        )),
    )
        .into_response();
    security_headers(&mut resp, BUNDLE_CSP, "no-store");
    resp
}

pub(crate) async fn handle_patch_apply(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((view_id, patch_id)): Path<(String, String)>,
    body: Option<Json<Value>>,
) -> Response {
    let principal = match require(&state, &headers, ViewCapability::Registry) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    // The patch must belong to the named view; applying through
    // the wrong view id is a 404, never a cross-view apply.
    match state.kernel.owner_store().get_view_patch(&patch_id) {
        Ok(Some(patch)) if patch.view_id == view_id => {}
        Ok(_) => {
            return api_error(
                &state,
                StatusCode::NOT_FOUND,
                "patch_not_found",
                format!("patch {patch_id} not found on view {view_id}"),
                json!({ "view_id": view_id, "patch_id": patch_id }),
            )
        }
        Err(e) => return store_error(&state, e),
    }
    let confirm = body
        .as_ref()
        .and_then(|Json(b)| b.get("confirm_capability_widening"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let rebase = body
        .as_ref()
        .and_then(|Json(b)| b.get("rebase"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    // Capability widening past the pinned manifest is gated in
    // the kernel apply; unconfirmed widening is a named conflict.
    match state.kernel.owner_store().apply_view_patch(
        &patch_id,
        &principal.provenance(),
        false,
        confirm,
        rebase,
        state.views_config.max_bundle_bytes,
    ) {
        Ok(patch) => {
            let mut resp = Json(redacted_json(
                &state,
                json!({ "view_id": view_id, "patch": to_json(&patch) }),
            ))
            .into_response();
            security_headers(&mut resp, BUNDLE_CSP, "no-store");
            resp
        }
        Err(e) => store_error(&state, e),
    }
}

pub(crate) async fn handle_view_rollback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(view_id): Path<String>,
    body: Option<Json<Value>>,
) -> Response {
    let principal = match require(&state, &headers, ViewCapability::Registry) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let confirm = body
        .as_ref()
        .and_then(|Json(b)| b.get("confirm_capability_widening"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let to_version = match body
        .as_ref()
        .and_then(|Json(b)| b.get("to_version"))
        .and_then(|v| v.as_i64())
    {
        Some(v) => v,
        None => {
            // Default: the highest version below the current pin.
            let store = state.kernel.owner_store();
            let pinned = match store.get_view(&view_id) {
                Ok(Some(record)) => record.pinned_version,
                Ok(None) => {
                    return api_error(
                        &state,
                        StatusCode::NOT_FOUND,
                        "view_not_found",
                        format!("view {view_id} not found"),
                        json!({ "view_id": view_id }),
                    )
                }
                Err(e) => return store_error(&state, e),
            };
            let versions = store.list_view_versions(&view_id).unwrap_or_default();
            match pinned.and_then(|pin| {
                versions
                    .iter()
                    .map(|v| v.version)
                    .filter(|v| *v < pin)
                    .max()
            }) {
                Some(v) => v,
                None => {
                    return api_error(
                        &state,
                        StatusCode::CONFLICT,
                        "no_previous_version",
                        format!("view {view_id} has no version below its pin to roll back to"),
                        json!({ "view_id": view_id }),
                    )
                }
            }
        }
    };
    match state.kernel.owner_store().rollback_view(
        &view_id,
        to_version,
        &principal.provenance(),
        confirm,
    ) {
        Ok(record) => {
            let mut resp =
                Json(redacted_json(&state, json!({ "view": to_json(&record) }))).into_response();
            security_headers(&mut resp, BUNDLE_CSP, "no-store");
            resp
        }
        Err(e) => store_error(&state, e),
    }
}

pub(crate) async fn handle_view_pin(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(view_id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let principal = match require(&state, &headers, ViewCapability::Registry) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let Some(version) = body.get("version").and_then(|v| v.as_i64()) else {
        return api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "body must carry the version to pin",
            json!({}),
        );
    };
    let confirm = body
        .get("confirm_capability_widening")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    match state
        .kernel
        .owner_store()
        .pin_view(&view_id, version, &principal.provenance(), confirm)
    {
        Ok(record) => {
            let mut resp =
                Json(redacted_json(&state, json!({ "view": to_json(&record) }))).into_response();
            security_headers(&mut resp, BUNDLE_CSP, "no-store");
            resp
        }
        Err(e) => store_error(&state, e),
    }
}

pub(crate) async fn handle_view_retire(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(view_id): Path<String>,
) -> Response {
    let principal = match require(&state, &headers, ViewCapability::Registry) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    match state
        .kernel
        .owner_store()
        .retire_view(&view_id, &principal.provenance())
    {
        Ok(record) => {
            let mut resp =
                Json(redacted_json(&state, json!({ "view": to_json(&record) }))).into_response();
            security_headers(&mut resp, BUNDLE_CSP, "no-store");
            resp
        }
        Err(e) => store_error(&state, e),
    }
}

// ---- static export (§6.5) ----------------------------------------

/// Export one version + a snapshot as a single read-only html
/// file: same bundle, commands disabled and labeled, snapshot
/// embedded so it renders with no daemon. The bridge stub serves
/// the embedded snapshot for snapshot reads and refuses every
/// mutation by name.
pub(crate) fn render_static_export(
    detail: &ViewDetail,
    snapshot: &Value,
) -> Result<String, String> {
    let entry = &detail
        .bundle
        .files
        .iter()
        .find(|f| f.path == detail.bundle.manifest.entry)
        .ok_or_else(|| {
            format!(
                "entry '{}' missing from bundle",
                detail.bundle.manifest.entry
            )
        })?
        .content;
    let seq = snapshot.get("seq").and_then(|v| v.as_i64()).unwrap_or(0);
    let snapshot_json = serde_json::to_string(snapshot)
        .unwrap_or_else(|_| "{}".to_string())
        .replace("</", "<\\/");
    let banner = format!(
        "<div role=\"note\" style=\"font-family:system-ui;padding:.5rem .75rem;\
background:#222;color:#eee\">static export — {} v{} at seq {} — read-only, \
commands disabled</div>",
        detail.record.view_id, detail.version.version, seq
    );
    let static_json = serde_json::to_string(&json!({
        "view_id": detail.record.view_id,
        "version": detail.version.version,
        "seq": seq,
        "read_only": true,
        "snapshot": snapshot,
    }))
    .unwrap_or_else(|_| "{}".to_string())
    .replace("</", "<\\/");
    let stub = format!(
        "<script>window.__HARNESS_STATIC__={static_json};\
window.__HARNESS_SNAPSHOT__={snapshot_json};\
window.__HARNESS_VIEW__={{\"view_id\":{},\"version\":{},\"contract_version\":1,\"static_export\":true}};\
window.harnessFetch=function(path,opts){{opts=opts||{{}};\
if((opts.method||'GET')==='GET'&&path.indexOf('/api/views/snapshot')===0){{\
return Promise.resolve({{status:200,body:window.__HARNESS_SNAPSHOT__}});}}\
return Promise.resolve({{status:403,body:{{error:{{code:'static_export_read_only',\
message:'commands are disabled in a static export'}}}}}});}};</script>",
        serde_json::to_string(&detail.record.view_id).unwrap_or_else(|_| "\"\"".to_string()),
        detail.version.version
    );
    let csp = format!("<meta http-equiv=\"Content-Security-Policy\" content=\"{BUNDLE_CSP}\">");
    let with_head = if entry.to_lowercase().contains("<head") {
        // Insert after the opening <head...> tag.
        match entry.find('>') {
            Some(idx) => format!("{}{}{}{}", &entry[..=idx], csp, stub, &entry[idx + 1..]),
            None => format!("{csp}{stub}{banner}{entry}"),
        }
    } else {
        format!("{csp}{stub}{banner}{entry}")
    };
    let out = if with_head.to_lowercase().contains("<body") {
        match with_head.to_lowercase().find("<body") {
            Some(start) => match with_head[start..].find('>') {
                Some(off) => {
                    let idx = start + off + 1;
                    format!("{}{}{}", &with_head[..idx], banner, &with_head[idx..])
                }
                None => format!("{banner}{with_head}"),
            },
            None => format!("{banner}{with_head}"),
        }
    } else if with_head.contains(&banner) {
        with_head
    } else {
        format!("{banner}{with_head}")
    };
    Ok(out)
}

pub(crate) async fn handle_view_export(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(view_id): Path<String>,
    Query(q): Query<BundleQuery>,
) -> Response {
    let principal = match require(&state, &headers, ViewCapability::Read) {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_own_view(&state, &principal, &view_id) {
        return resp;
    }
    let detail = match detail_or_404(&state, &view_id, q.version) {
        Ok(d) => d,
        Err(resp) => return resp,
    };
    let snapshot = match state.kernel.owner_store().views_snapshot(false, None, None) {
        Ok(s) => redacted_json(&state, s),
        Err(e) => return store_error(&state, e),
    };
    match render_static_export(&detail, &snapshot) {
        Ok(html) => {
            let mut resp = Html(html).into_response();
            security_headers(&mut resp, BUNDLE_CSP, "no-store");
            if let Ok(v) = HeaderValue::from_str(&format!(
                "attachment; filename=\"{}-v{}-export.html\"",
                view_id, detail.version.version
            )) {
                resp.headers_mut().insert(header::CONTENT_DISPOSITION, v);
            }
            resp
        }
        Err(e) => api_error(
            &state,
            StatusCode::BAD_REQUEST,
            "export_failed",
            e,
            json!({ "view_id": view_id }),
        ),
    }
}

// ---- shipped base: chat only (§9.3) ------------------------------
// Exactly one built-in component ships: the base conversational
// interface, as an ordinary registry bundle with `builtin`
// provenance and no other privilege — same contract, same
// sandbox, same patch loop, same pin/rollback. Terminal and
// cubicles are generated proof instances, never shipped.
// Registration is idempotent on start; an operator pin to an
// older/patched chat version survives a binary upgrade (the
// kernel's ensure_builtin_view registers the new version without
// stealing the pin).

/// Inline the shipped chat into a single self-contained
/// index.html: chat.css in a <style>, shared fold/vocabulary
/// and chat.js in <script> blocks, every asset reference
/// stripped. The sandboxed bundle frame loads this document as
/// a blob under BUNDLE_CSP — it must not reference
/// /views/chat/* or /views/shared/* by url, or the frame
/// (opaque origin, connect-src 'none') could not load them.
fn builtin_chat_html() -> String {
    fn inline_js(js: &str) -> String {
        format!(
            "<script>\n{}\n</script>",
            js.replace("</script", "<\\/script")
        )
    }
    // Strip html comments: chat.html's comments name the asset
    // urls this inlining removes.
    let mut html = String::with_capacity(CHAT_HTML.len());
    let mut rest = CHAT_HTML;
    while let Some(start) = rest.find("<!--") {
        html.push_str(&rest[..start]);
        match rest[start..].find("-->") {
            Some(end) => rest = &rest[start + end + 3..],
            None => {
                rest = "";
                break;
            }
        }
    }
    html.push_str(rest);
    html = html.replace(
        "<link rel=\"stylesheet\" href=\"/views/chat/chat.css\">",
        &format!(
            "<style>\n{}\n</style>",
            CHAT_CSS.replace("</style", "<\\/style")
        ),
    );
    html = html.replace(
        "<script src=\"/views/shared/fold.js\"></script>",
        &inline_js(SHARED_FOLD_JS),
    );
    html = html.replace(
        "<script src=\"/views/shared/vocabulary.js\"></script>",
        &inline_js(SHARED_VOCABULARY_JS),
    );
    html = html.replace(
        "<script src=\"/views/chat/chat.js\"></script>",
        &inline_js(CHAT_JS),
    );
    html
}

pub(crate) fn builtin_chat_bundle() -> ViewBundle {
    // Manifest from the shipped chat/manifest.json (lane C),
    // narrowed to the kernel manifest shape: extra descriptive
    // fields (bundle_files, input/output layers, structure
    // lines, versions) are not kernel manifest fields, entry
    // becomes the inlined index.html, and binding sections are
    // filtered to contract-v1 snapshot sections (`surfaces` /
    // `messages` are fold sections, not snapshot sections).
    // Unparseable manifest json falls back to the same values
    // spelled out, never to a broken registration.
    let shipped: Value = serde_json::from_str(CHAT_MANIFEST_JSON).unwrap_or(json!({}));
    let text = |key: &str, fallback: &str| {
        shipped
            .get(key)
            .and_then(|v| v.as_str())
            .filter(|v| !v.trim().is_empty())
            .unwrap_or(fallback)
            .to_string()
    };
    let capabilities: Vec<String> = shipped
        .get("capabilities")
        .and_then(|v| v.as_array())
        .map(|caps| {
            caps.iter()
                .filter_map(|c| c.as_str().map(|c| c.to_string()))
                .collect()
        })
        .filter(|caps: &Vec<String>| caps.iter().any(|c| c == "read"))
        .unwrap_or_else(|| {
            vec![
                "read".to_string(),
                "command".to_string(),
                "approve".to_string(),
            ]
        });
    const SNAPSHOT_SECTIONS: &[&str] = &[
        "trees",
        "tasks",
        "runs",
        "approvals",
        "grants",
        "processes",
        "views",
    ];
    let binding = shipped.get("binding").cloned().unwrap_or(json!({}));
    let sections: Vec<String> = binding
        .get("sections")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str())
                .filter(|s| SNAPSHOT_SECTIONS.contains(s))
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default();
    let event_kinds: Vec<String> = binding
        .get("event_kinds")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    // Components from the shipped structure lines
    // (thread/compose under one root; no pinned providers surface), in kernel
    // vocabulary types. The structure block itself also rides
    // in the inlined html, where chat.js parses it at runtime
    // and a structure patch can replace it in place.
    let component =
        |id: &str, ty: &str, label: &str, sections: &[&str], children: &[&str]| ViewComponent {
            id: id.to_string(),
            component_type: ty.to_string(),
            layer: "structure".to_string(),
            props: json!({ "label": label }),
            binding: json!({ "sections": sections }),
            children: children.iter().map(|c| c.to_string()).collect(),
        };
    ViewBundle {
        manifest: ViewManifest {
            view_id: BUILTIN_CHAT_ID.to_string(),
            name: text("name", "base conversational interface"),
            description: text(
                "description",
                "base conversational interface (the only shipped component)",
            ),
            author: "builtin".to_string(),
            contract_version: CONTRACT_VERSION,
            capabilities,
            binding: json!({
                "sections": sections,
                "event_kinds": event_kinds,
            }),
            entry: "index.html".to_string(),
        },
        components: vec![
            component(
                "root",
                "panel",
                "base conversational interface",
                &[],
                &["thread", "compose"],
            ),
            component(
                "thread",
                "chat-thread",
                "conversation",
                &["tasks", "runs", "approvals"],
                &[],
            ),
            component("compose", "message-box", "compose", &["runs"], &[]),
        ],
        skin: json!({}),
        files: vec![ViewBundleFile {
            path: "index.html".to_string(),
            content: builtin_chat_html(),
        }],
    }
}

/// Register the shipped base chat on start, idempotently. Pin
/// survival across upgrades is the kernel ensure contract; this
/// layer only refuses to start serving views if registration
/// itself fails, naming the failure instead of serving a
/// registry with no base.
pub(crate) fn ensure_builtin_chat(state: &AppState) -> Result<(), String> {
    if !state.views_config.enabled {
        return Ok(());
    }
    let bundle = builtin_chat_bundle();
    validate_bundle(&bundle, state.views_config.max_bundle_bytes, None)
        .map_err(|errors| format!("builtin chat bundle invalid: {}", errors.join("; ")))?;
    state
        .kernel
        .owner_store()
        .ensure_builtin_view(&bundle, state.views_config.max_bundle_bytes)
        .map(|_| ())
        .map_err(|e| format!("builtin chat registration failed: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header::{HeaderName, HeaderValue};
    use std::collections::{HashMap, HashSet};
    use std::path::PathBuf;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    fn test_state(api_token: Option<String>) -> AppState {
        test_state_with(api_token, ViewsConfig::default())
    }

    fn test_state_with(api_token: Option<String>, views_config: ViewsConfig) -> AppState {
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
            "harness-views-api-test-{}-{}",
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
            views_config,
        }
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            map.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        map
    }

    fn bearer(token: &str) -> HeaderMap {
        headers(&[("authorization", &format!("Bearer {token}"))])
    }

    async fn body_json(resp: Response) -> (StatusCode, HeaderMap, Value) {
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, value)
    }

    async fn body_text(resp: Response) -> (StatusCode, HeaderMap, String) {
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, headers, String::from_utf8_lossy(&bytes).to_string())
    }

    fn sample_bundle(view_id: &str, caps: &[&str]) -> Value {
        json!({
            "bundle": {
                "manifest": {
                    "view_id": view_id,
                    "name": view_id,
                    "description": "test view",
                    "author": "operator",
                    "contract_version": 1,
                    "capabilities": caps,
                    "entry": "index.html",
                    "binding": {}
                },
                "components": [
                    { "id": "root", "type": "panel", "layer": "structure",
                      "props": { "label": "test" }, "binding": {}, "children": [] }
                ],
                "skin": {},
                "files": [
                    { "path": "index.html",
                      "content": "<!doctype html><html><head><title>t</title></head><body>hi<script>window.harnessFetch('/api/views/snapshot')</script></body></html>" }
                ]
            },
            "pin": true
        })
    }

    #[test]
    fn views_config_defaults_unknown_and_typed_errors_named() {
        let cfg = ViewsConfig::from_toml_str("").unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.max_bundle_bytes, 2 * 1024 * 1024);
        assert!(!cfg.patch_auto_apply_skin);
        assert_eq!(cfg.view_token_ttl_secs, 3600);
        let cfg = ViewsConfig::from_toml_str(
            "[kernel]\nmax_concurrent_runs = 2\n[views]\nenabled = false\nmax_bundle_bytes = 4096 # small\npatch_auto_apply_skin = true\nview_token_ttl_secs = 600\n[routing]\nfoo = 1\n",
        )
        .unwrap();
        assert!(!cfg.enabled);
        assert_eq!(cfg.max_bundle_bytes, 4096);
        assert!(cfg.patch_auto_apply_skin);
        assert_eq!(cfg.view_token_ttl_secs, 600);
        for (text, needle) in [
            ("[views]\nenabld = true\n", "enabld"),
            ("[views]\nenabled = yes\n", "enabled"),
            ("[views]\nmax_bundle_bytes = \"big\"\n", "max_bundle_bytes"),
            ("[views]\nmax_bundle_bytes = 10\n", "max_bundle_bytes"),
            ("[views]\nview_token_ttl_secs = 5\n", "view_token_ttl_secs"),
            ("[views]\nenabled = true\nenabled = false\n", "duplicate"),
        ] {
            let err = ViewsConfig::from_toml_str(text).unwrap_err();
            assert!(err.contains(needle), "{text} -> {err}");
            assert!(err.contains("[views]"), "{err}");
        }
    }

    #[test]
    fn route_classification_fails_closed() {
        use ViewCapability::*;
        assert_eq!(
            classify(&Method::GET, "/api/views/snapshot"),
            RouteAccess::Capability(Read)
        );
        assert_eq!(
            classify(&Method::POST, "/api/tasks"),
            RouteAccess::Capability(Command)
        );
        assert_eq!(
            classify(&Method::POST, "/api/approvals/a1/decision"),
            RouteAccess::Capability(Approve)
        );
        assert_eq!(
            classify(&Method::POST, "/api/views"),
            RouteAccess::Capability(Registry)
        );
        // Grouped models: shell fetches with the view session.
        assert_eq!(
            classify(&Method::GET, "/api/models/grouped"),
            RouteAccess::Capability(Read)
        );
        // Operator-only: session mint, shell, provider/quota/
        // sessions/files/kernel admin, and anything unknown.
        for (m, p) in [
            (Method::POST, "/api/views/chat/session"),
            (Method::GET, "/views/chat"),
            (Method::GET, "/api/provider"),
            (Method::POST, "/quota/action"),
            (Method::GET, "/api/kernel/health"),
            // Infra reporting: operator token only, never a view.
            (Method::GET, "/api/infra/report"),
            (Method::GET, "/api/infra/ledger"),
            (Method::GET, "/api/some/future/route"),
            (Method::DELETE, "/api/tasks/t1"),
        ] {
            assert_eq!(classify(&m, p), RouteAccess::OperatorOnly, "{m} {p}");
        }
    }

    #[tokio::test]
    async fn builtin_only_fresh_registry_and_ensure_idempotent() {
        let state = test_state(None);
        ensure_builtin_chat(&state).unwrap();
        ensure_builtin_chat(&state).unwrap();
        let (status, _, value) = body_json(
            handle_list_views(
                State(state.clone()),
                HeaderMap::new(),
                Query(ListViewsQuery {
                    include_retired: Some(true),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let views = value["views"].as_array().unwrap();
        assert_eq!(views.len(), 1, "fresh install is chat only: {value}");
        assert_eq!(views[0]["view_id"], "chat");
        assert_eq!(views[0]["author"], "builtin");
        assert_eq!(views[0]["latest_version"], 1, "ensure twice registers once");
        assert_eq!(views[0]["pinned_version"], 1);
    }

    #[tokio::test]
    async fn register_patch_apply_rollback_and_pin_survival() {
        let state = test_state(None);
        ensure_builtin_chat(&state).unwrap();
        // Register a generated view, patch it, apply, roll back.
        let (status, _, value) = body_json(
            handle_register_view(
                State(state.clone()),
                HeaderMap::new(),
                Json(sample_bundle("office", &["read"])),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let v1 = value["view"]["pinned_version"].as_i64().unwrap();

        let mut patched = sample_bundle("office", &["read"]);
        patched["bundle"]["files"][0]["content"] =
            json!("<!doctype html><html><head></head><body>patched</body></html>");
        patched["description"] = json!("reshape office");
        patched["layer"] = json!("structure");
        let (status, _, value) = body_json(
            handle_patch_propose(
                State(state.clone()),
                HeaderMap::new(),
                Path("office".to_string()),
                Json(patched),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert_eq!(value["auto_applied"], false);
        let patch_id = value["patch"]["patch_id"].as_str().unwrap().to_string();
        assert_eq!(value["patch"]["status"], "proposed");

        let (status, _, value) = body_json(
            handle_patch_apply(
                State(state.clone()),
                HeaderMap::new(),
                Path(("office".to_string(), patch_id)),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let v2 = value["patch"]["applied_version"].as_i64().unwrap();
        assert!(v2 > v1);

        let (status, _, value) = body_json(
            handle_get_view(
                State(state.clone()),
                HeaderMap::new(),
                Path("office".to_string()),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["view"]["pinned_version"], v2);

        // Rollback is a pin move back, hot and recorded.
        let (status, _, value) = body_json(
            handle_view_rollback(
                State(state.clone()),
                HeaderMap::new(),
                Path("office".to_string()),
                Some(Json(json!({ "to_version": v1 }))),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["view"]["pinned_version"], v1);

        // Pin survival: patch chat, apply, then re-ensure the
        // builtin (binary upgrade shape) — the operator pin to
        // the patched chat version must not be stolen.
        let mut chat_patch = sample_bundle("chat", &["read", "command", "approve"]);
        chat_patch["bundle"]["manifest"]["author"] = json!("operator");
        chat_patch["description"] = json!("rail + compact input");
        let (status, _, value) = body_json(
            handle_patch_propose(
                State(state.clone()),
                HeaderMap::new(),
                Path("chat".to_string()),
                Json(chat_patch),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let chat_patch_id = value["patch"]["patch_id"].as_str().unwrap().to_string();
        let (status, _, _) = body_json(
            handle_patch_apply(
                State(state.clone()),
                HeaderMap::new(),
                Path(("chat".to_string(), chat_patch_id)),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let chat_v2 = state
            .kernel
            .owner_store()
            .get_view("chat")
            .unwrap()
            .unwrap()
            .pinned_version
            .unwrap();
        assert!(chat_v2 > 1);
        ensure_builtin_chat(&state).unwrap();
        let record = state
            .kernel
            .owner_store()
            .get_view("chat")
            .unwrap()
            .unwrap();
        assert_eq!(
            record.pinned_version,
            Some(chat_v2),
            "builtin re-ensure must not steal the operator pin"
        );
    }

    #[tokio::test]
    async fn auth_capability_and_operator_only_enforcement() {
        let state = test_state(Some("op-secret".to_string()));
        ensure_builtin_chat(&state).unwrap();
        // Anonymous data access is 401; wrong token is 401.
        let (status, _, _) = body_json(
            handle_list_views(
                State(state.clone()),
                HeaderMap::new(),
                Query(ListViewsQuery {
                    include_retired: None,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(authorize(&state, &Method::GET, "/api/views", &bearer("nope"), None).is_err());

        // Register a read-only view as operator, mint its session.
        let (status, _, value) = body_json(
            handle_register_view(
                State(state.clone()),
                bearer("op-secret"),
                Json(sample_bundle("reader", &["read"])),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let (status, _, value) = body_json(
            handle_mint_view_session(
                State(state.clone()),
                bearer("op-secret"),
                Path("reader".to_string()),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let view_token = value["token"].as_str().unwrap().to_string();
        let session_id = value["session_id"].as_str().unwrap().to_string();
        assert_eq!(value["capabilities"], json!(["read"]));

        // Read routes pass; command/approve/registry name the
        // missing capability; operator-only routes refuse.
        let ok = authorize(
            &state,
            &Method::GET,
            "/api/views/snapshot",
            &bearer(&view_token),
            None,
        )
        .unwrap();
        assert_eq!(ok.provenance(), "view:reader@1");
        for (method, path, cap) in [
            (Method::POST, "/api/tasks", "command"),
            (Method::POST, "/api/approvals/a1/decision", "approve"),
            (Method::POST, "/api/views", "registry"),
        ] {
            let resp = authorize(&state, &method, path, &bearer(&view_token), None).unwrap_err();
            let (status, _, value) = body_json(resp).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path} {value}");
            assert_eq!(value["error"]["code"], "capability_required");
            assert_eq!(value["error"]["capability"], cap);
        }
        for (method, path) in [
            (Method::POST, "/api/views/reader/session"),
            (Method::GET, "/views/reader"),
            (Method::POST, "/quota/action"),
        ] {
            let resp = authorize(&state, &method, path, &bearer(&view_token), None).unwrap_err();
            let (status, _, value) = body_json(resp).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{path} {value}");
            assert_eq!(value["error"]["code"], "operator_only");
        }
        // sse query token: view token accepted there, and only
        // there (query token on a non-sse route is anonymous).
        assert!(authorize(
            &state,
            &Method::GET,
            "/api/events/stream",
            &HeaderMap::new(),
            Some(&format!("after_seq=0&token={view_token}")),
        )
        .is_ok());
        assert_eq!(
            authorize(
                &state,
                &Method::GET,
                "/api/views",
                &HeaderMap::new(),
                Some(&format!("token={view_token}")),
            )
            .unwrap(),
            Principal::Anonymous
        );
        // Revoked session stops working immediately.
        let (status, _, _) = body_json(
            handle_revoke_view_session(
                State(state.clone()),
                bearer("op-secret"),
                Path("reader".to_string()),
                Json(json!({ "session_id": session_id })),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(authorize(
            &state,
            &Method::GET,
            "/api/views/snapshot",
            &bearer(&view_token),
            None
        )
        .is_err());
    }

    #[tokio::test]
    async fn csp_headers_and_no_external_refs() {
        let state = test_state(None);
        ensure_builtin_chat(&state).unwrap();
        let (status, headers, html) = body_text(
            handle_view_shell(
                State(state.clone()),
                HeaderMap::new(),
                Path("chat".to_string()),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let csp = headers
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("default-src 'none'"), "{csp}");
        assert!(!csp.contains("http"), "no external origin in csp: {csp}");
        assert!(
            html.contains("sandbox=\"allow-scripts\""),
            "sandboxed frame"
        );
        assert!(
            !html.contains("http://") && !html.contains("https://"),
            "no external refs"
        );
        assert!(!html.contains("fonts.g"), "no google fonts");

        let detail = detail_or_404(&state, "chat", None).unwrap();
        let (status, headers, asset) = body_text(
            handle_view_asset(
                State(state.clone()),
                HeaderMap::new(),
                Path((
                    "chat".to_string(),
                    detail.version.version,
                    "index.html".to_string(),
                )),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let csp = headers
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("connect-src 'none'"), "{csp}");
        assert!(
            headers
                .get(header::CACHE_CONTROL)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("immutable"),
            "versioned assets are immutable"
        );
        assert!(!asset.contains("http://") && !asset.contains("https://"));
    }

    #[tokio::test]
    async fn snapshot_shape_and_export_static() {
        let state = test_state(None);
        ensure_builtin_chat(&state).unwrap();
        let (status, _, snap) = body_json(
            handle_views_snapshot(
                State(state.clone()),
                HeaderMap::new(),
                Query(SnapshotQuery {
                    tree_id: None,
                    status: None,
                    all: None,
                    seq: None,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{snap}");
        assert_eq!(snap["contract_version"], 1);
        assert!(snap["seq"].as_i64().unwrap() >= 1);
        for key in [
            "trees",
            "tasks",
            "runs",
            "approvals",
            "grants",
            "processes",
            "views",
        ] {
            assert!(snap[key].is_array(), "snapshot.{key} array: {snap}");
        }
        assert_eq!(snap["views"][0]["view_id"], "chat");

        let (status, headers, html) = body_text(
            handle_view_export(
                State(state.clone()),
                HeaderMap::new(),
                Path("chat".to_string()),
                Query(BundleQuery {
                    version: None,
                    format: None,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("static export"), "labeled read-only");
        assert!(html.contains("commands disabled"));
        assert!(html.contains("__HARNESS_SNAPSHOT__"));
        assert!(html.contains("static_export_read_only"));
        assert!(!html.contains("https://"), "export has no external refs");
        assert!(headers
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("attachment"));
    }

    #[tokio::test]
    async fn capability_widening_gated_at_apply() {
        let state = test_state(None);
        let (status, _, _) = body_json(
            handle_register_view(
                State(state.clone()),
                HeaderMap::new(),
                Json(sample_bundle("widen", &["read"])),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let mut widened = sample_bundle("widen", &["read", "approve"]);
        widened["description"] = json!("also approve");
        let (status, _, value) = body_json(
            handle_patch_propose(
                State(state.clone()),
                HeaderMap::new(),
                Path("widen".to_string()),
                Json(widened),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert_eq!(value["capability_widening"], json!(["approve"]));
        let patch_id = value["patch"]["patch_id"].as_str().unwrap().to_string();
        let (status, _, value) = body_json(
            handle_patch_apply(
                State(state.clone()),
                HeaderMap::new(),
                Path(("widen".to_string(), patch_id.clone())),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{value}");
        assert_eq!(value["error"]["code"], "capability_widening_unconfirmed");
        let (status, _, _) = body_json(
            handle_patch_apply(
                State(state.clone()),
                HeaderMap::new(),
                Path(("widen".to_string(), patch_id)),
                Some(Json(json!({ "confirm_capability_widening": true }))),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn describe_spawns_view_author_task_and_generation_lines_propose() {
        let state = test_state(None);
        ensure_builtin_chat(&state).unwrap();
        let (status, _, value) = body_json(
            handle_patch_describe(
                State(state.clone()),
                HeaderMap::new(),
                Path("chat".to_string()),
                Json(json!({
                    "description": "add a budget panel",
                    "layer": "structure"
                })),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        let task_id = value["task_id"].as_str().unwrap().to_string();
        let task = state
            .kernel
            .owner_store()
            .get_task(&task_id)
            .unwrap()
            .unwrap();
        assert!(
            task.prompt.contains("add a budget panel"),
            "brief carries description"
        );
        assert!(task.prompt.contains("view-author"), "brief names the role");
        assert!(
            task.prompt.contains("ApprovalQueue") || task.prompt.contains("approval-queue"),
            "brief carries the generated vocabulary"
        );
        assert_eq!(task.source_ref.as_deref(), Some("view-patch:chat@1"));
        assert_eq!(task.workspace_mode, "read_only_shared");
        assert_eq!(task.child_policy, "deny");
        assert!(
            task.prompt.contains("summary containing ONLY"),
            "brief names the harvest channel"
        );

        // Generation lines propose against the pinned manifest
        // and synthesize a servable entry.
        let (status, _, value) = body_json(
            handle_patch_propose(
                State(state.clone()),
                HeaderMap::new(),
                Path("chat".to_string()),
                Json(json!({
                    "description": "budget panel",
                    "layer": "structure",
                    "author_task_id": task_id,
                    "generation_lines": "root = Panel(label=\"chat\", children=[budget])\nbudget = BudgetMeter(label=\"budget\")"
                })),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{value}");
        assert_eq!(value["patch"]["author"], format!("agent:{task_id}"));
        let patch_id = value["patch"]["patch_id"].as_str().unwrap().to_string();
        let (status, _, value) = body_json(
            handle_patch_apply(
                State(state.clone()),
                HeaderMap::new(),
                Path(("chat".to_string(), patch_id)),
                None,
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let detail = detail_or_404(&state, "chat", None).unwrap();
        assert!(
            detail
                .bundle
                .components
                .iter()
                .any(|c| c.component_type == "budget-meter"),
            "generation lines became components"
        );
        assert!(
            detail
                .bundle
                .files
                .iter()
                .any(|f| f.path == "index.html" && f.content.contains("budget-meter")),
            "synthesized entry renders the components"
        );
    }

    #[tokio::test]
    async fn views_disabled_is_named_and_mints_nothing() {
        let cfg = ViewsConfig {
            enabled: false,
            ..ViewsConfig::default()
        };
        let state = test_state_with(None, cfg);
        ensure_builtin_chat(&state).unwrap();
        assert!(state
            .kernel
            .owner_store()
            .list_views(true)
            .unwrap()
            .is_empty());
        let (status, _, value) = body_json(
            handle_list_views(
                State(state.clone()),
                HeaderMap::new(),
                Query(ListViewsQuery {
                    include_retired: None,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(value["error"]["code"], "views_disabled");
    }

    #[test]
    fn builtin_bundle_is_shipped_chat_self_contained() {
        let bundle = builtin_chat_bundle();
        // Manifest narrowed from the shipped chat/manifest.json.
        assert_eq!(bundle.manifest.view_id, "chat");
        assert_eq!(bundle.manifest.name, "base conversational interface");
        assert_eq!(bundle.manifest.author, "builtin");
        assert_eq!(bundle.manifest.entry, "index.html");
        assert_eq!(
            bundle.manifest.capabilities,
            vec!["read", "command", "approve"]
        );
        let sections = bundle.manifest.binding["sections"].as_array().unwrap();
        assert!(sections.iter().all(|s| s != "surfaces" && s != "messages"));
        // Components from the shipped structure lines.
        let types: Vec<&str> = bundle
            .components
            .iter()
            .map(|c| c.component_type.as_str())
            .collect();
        assert_eq!(
            types,
            vec!["panel", "chat-thread", "message-box"]
        );
        // Single self-contained index.html with the shipped
        // chat markers and inlined shared code; no asset refs
        // the sandboxed frame could not load.
        assert_eq!(bundle.files.len(), 1);
        assert_eq!(bundle.files[0].path, "index.html");
        let html = &bundle.files[0].content;
        for marker in [
            "harness-structure",
            "base conversational interface",
            "chat-thread",
            "input-layer",
            "HarnessFold",
            "HarnessVocabulary",
            "harness.intent",
        ] {
            assert!(html.contains(marker), "builtin bundle missing {marker}");
        }
        for forbidden in [
            "chat-bar",
            "surface providers",
            "src=\"/views/",
            "href=\"/views/",
            "http://",
            "https://",
            "fonts.g",
        ] {
            assert!(!html.contains(forbidden), "builtin bundle has {forbidden}");
        }
        // The kernel validator accepts the shipped bundle.
        validate_bundle(&bundle, 2 * 1024 * 1024, None).unwrap();
    }

    #[tokio::test]
    async fn shell_assets_served_with_strict_csp() {
        let state = test_state(None);
        ensure_builtin_chat(&state).unwrap();
        // Shell page is the shipped shell document.
        let (status, headers, html) =
            body_text(handle_views_index(State(state.clone()), HeaderMap::new()).await).await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("/views/shell/shell.js"), "{html:.200}");
        assert!(html.contains("/views/shared/fold.js"));
        assert!(html.contains("sandbox=\"allow-scripts\""));
        // Minimal genesis surface: plumbing behind one expandable
        // affordance, no visible header chrome by default.
        assert!(html.contains("shell-panel"), "{html:.200}");
        assert!(html.contains("<details"), "{html:.200}");
        assert!(!html.contains("shell-bar"), "{html:.200}");
        assert!(!html.contains("<header"), "{html:.200}");
        let csp = headers
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("default-src 'none'"), "{csp}");
        assert!(csp.contains("script-src 'self'"), "{csp}");
        assert!(!csp.contains("http"), "{csp}");

        // Every shipped asset route serves its embedded file
        // under a strict CSP with a sane content type.
        let cases: Vec<(Response, &str, &str)> = vec![
            (
                handle_shell_asset(
                    State(state.clone()),
                    HeaderMap::new(),
                    Path("shell.js".to_string()),
                    Query(BundleQuery {
                        version: None,
                        format: None,
                    }),
                )
                .await,
                "text/javascript",
                "intentToRequest",
            ),
            (
                handle_shell_asset(
                    State(state.clone()),
                    HeaderMap::new(),
                    Path("shell.css".to_string()),
                    Query(BundleQuery {
                        version: None,
                        format: None,
                    }),
                )
                .await,
                "text/css",
                "shell-panel",
            ),
            (
                handle_shared_asset(
                    State(state.clone()),
                    HeaderMap::new(),
                    Path("fold.js".to_string()),
                    Query(BundleQuery {
                        version: None,
                        format: None,
                    }),
                )
                .await,
                "text/javascript",
                "HarnessFold",
            ),
            (
                handle_shared_asset(
                    State(state.clone()),
                    HeaderMap::new(),
                    Path("vocabulary.js".to_string()),
                    Query(BundleQuery {
                        version: None,
                        format: None,
                    }),
                )
                .await,
                "text/javascript",
                "HarnessVocabulary",
            ),
            (
                handle_chat_asset(
                    State(state.clone()),
                    HeaderMap::new(),
                    Path("chat.html".to_string()),
                    Query(BundleQuery {
                        version: None,
                        format: None,
                    }),
                )
                .await,
                "text/html",
                "harness-structure",
            ),
            (
                handle_chat_asset(
                    State(state.clone()),
                    HeaderMap::new(),
                    Path("chat.css".to_string()),
                    Query(BundleQuery {
                        version: None,
                        format: None,
                    }),
                )
                .await,
                "text/css",
                "input-layer",
            ),
            (
                handle_chat_asset(
                    State(state.clone()),
                    HeaderMap::new(),
                    Path("manifest.json".to_string()),
                    Query(BundleQuery {
                        version: None,
                        format: None,
                    }),
                )
                .await,
                "application/json",
                "base conversational interface",
            ),
        ];
        for (resp, content_type, marker) in cases {
            let (status, headers, body) = body_text(resp).await;
            assert_eq!(status, StatusCode::OK, "{marker}");
            assert!(
                headers
                    .get(header::CONTENT_TYPE)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .starts_with(content_type),
                "{marker} content type"
            );
            let csp = headers
                .get(header::CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(csp.contains("default-src 'none'"), "{marker}: {csp}");
            assert!(!csp.contains("http"), "{marker}: {csp}");
            assert!(body.contains(marker), "asset body missing {marker}");
        }
        // Unknown asset is a named 404; view sessions are
        // operator-only on shell assets (classification).
        let (status, _, value) = body_json(
            handle_shell_asset(
                State(state.clone()),
                HeaderMap::new(),
                Path("nope.js".to_string()),
                Query(BundleQuery {
                    version: None,
                    format: None,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(value["error"]["code"], "view_asset_not_found");
        for path in [
            "/views/shell/shell.js",
            "/views/shared/fold.js",
            "/views/chat/chat.js",
        ] {
            assert_eq!(
                classify(&Method::GET, path),
                RouteAccess::OperatorOnly,
                "{path}"
            );
        }
        // Reserved-name delegation: /views/chat/bundle is the
        // registry bundle, not a missing chat asset.
        let (status, _, html) = body_text(
            handle_chat_asset(
                State(state.clone()),
                HeaderMap::new(),
                Path("bundle".to_string()),
                Query(BundleQuery {
                    version: None,
                    format: Some("html".to_string()),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("harness-structure"));
    }

    #[tokio::test]
    async fn bundle_html_format_and_snapshot_seq_replay() {
        let state = test_state(None);
        ensure_builtin_chat(&state).unwrap();
        let head = state.kernel.owner_store().latest_event_seq().unwrap();
        assert!(head >= 1);

        // format=html serves the entry document under bundle CSP.
        let (status, headers, html) = body_text(
            handle_view_bundle(
                State(state.clone()),
                HeaderMap::new(),
                Path("chat".to_string()),
                Query(BundleQuery {
                    version: None,
                    format: Some("html".to_string()),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(html.contains("harness-structure"));
        assert!(!html.contains("src=\"/views/"));
        let csp = headers
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("connect-src 'none'"), "{csp}");
        // Unknown format is a named 400, never a silent json.
        let (status, _, value) = body_json(
            handle_view_bundle(
                State(state.clone()),
                HeaderMap::new(),
                Path("chat".to_string()),
                Query(BundleQuery {
                    version: None,
                    format: Some("yaml".to_string()),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(value["error"]["code"], "invalid_format");

        // Replay: seq 0 is empty, seq=head matches the live
        // snapshot's view set, past-head reports the head.
        let snap_at = |seq: i64| {
            let state = state.clone();
            async move {
                body_json(
                    handle_views_snapshot(
                        State(state),
                        HeaderMap::new(),
                        Query(SnapshotQuery {
                            tree_id: None,
                            status: None,
                            all: None,
                            seq: Some(seq),
                        }),
                    )
                    .await,
                )
                .await
            }
        };
        let (status, _, snap0) = snap_at(0).await;
        assert_eq!(status, StatusCode::OK, "{snap0}");
        assert_eq!(snap0["seq"], 0);
        assert_eq!(snap0["views"].as_array().unwrap().len(), 0);
        let (status, _, snap_head) = snap_at(head).await;
        assert_eq!(status, StatusCode::OK, "{snap_head}");
        assert_eq!(snap_head["seq"], head);
        assert_eq!(snap_head["views"][0]["view_id"], "chat");
        let (status, _, snap_past) = snap_at(head + 1000).await;
        assert_eq!(status, StatusCode::OK, "{snap_past}");
        assert_eq!(snap_past["seq"], head, "past-head reports the head");

        // Registering another view moves the head; replaying
        // the old head still shows only chat.
        let (status, _, _) = body_json(
            handle_register_view(
                State(state.clone()),
                HeaderMap::new(),
                Json(sample_bundle("office", &["read"])),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let (_, _, snap_old) = snap_at(head).await;
        let old_ids: Vec<&str> = snap_old["views"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["view_id"].as_str())
            .collect();
        assert_eq!(old_ids, vec!["chat"], "replay is pinned to its seq");

        // Events range: whole (after, until], in order.
        let (status, _, value) = body_json(
            crate::kernel_api::handle_events(
                State(state.clone()),
                HeaderMap::new(),
                Query(crate::kernel_api::ListQuery {
                    status: None,
                    task_id: None,
                    limit: None,
                    after_seq: Some(0),
                    until_seq: Some(head),
                    cursor: None,
                    flat: None,
                    root_task_id: None,
                    token: None,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let events = value["events"].as_array().unwrap();
        assert_eq!(events.len() as i64, head);
        assert_eq!(events.last().unwrap()["seq"], head);
        assert_eq!(value["until_seq"], head);
    }
}
