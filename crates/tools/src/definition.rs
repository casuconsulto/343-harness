use async_trait::async_trait;
use router::service::CancelToken;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolParamSchema {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

/// Structured tool result (spec §7.8). `output` is the bounded
/// model-visible text; full output lives in artifacts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolExecutionResult {
    pub success: bool,
    #[serde(default)]
    pub summary: String,
    pub output: String,
    pub error: Option<String>,
    #[serde(default)]
    pub error_kind: Option<String>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub changed_files: Vec<PathBuf>,
    #[serde(default)]
    pub artifacts: Vec<String>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub started_at_ms: i64,
    #[serde(default)]
    pub finished_at_ms: i64,
}

impl ToolExecutionResult {
    pub fn success(output: impl Into<String>) -> Self {
        let output = output.into();
        Self {
            success: true,
            summary: first_line(&output),
            output,
            error: None,
            error_kind: None,
            exit_code: None,
            changed_files: Vec::new(),
            artifacts: Vec::new(),
            truncated: false,
            started_at_ms: 0,
            finished_at_ms: 0,
        }
    }

    pub fn error(error: impl Into<String>) -> Self {
        let err = error.into();
        Self {
            success: false,
            summary: first_line(&err),
            output: format!("Error: {}", err),
            error: Some(err),
            error_kind: Some("tool_error".to_string()),
            exit_code: None,
            changed_files: Vec::new(),
            artifacts: Vec::new(),
            truncated: false,
            started_at_ms: 0,
            finished_at_ms: 0,
        }
    }
}

fn first_line(text: &str) -> String {
    text.lines()
        .next()
        .unwrap_or("")
        .chars()
        .take(200)
        .collect()
}

/// Structured approval/grant scope (spec §7.10, §9). Lives in the
/// tools crate so ToolContext can carry grants without a kernel
/// dependency; the kernel re-exports it.
///
/// Matching fails closed (slice-1 review H2): a dimension the grant
/// does not name never matches a request that names it, and a
/// dimension the grant names never matches a request that does not.
/// An empty scope matches nothing. A capability grant must pin
/// tool + risk + path + capability, except the checkout shape
/// (existing_checkout_write/shared_workspace_write capability +
/// checkout path) which covers benign in-checkout tool requests
/// only. A destructive/external grant must pin the exact
/// command hash it was approved for.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GrantScope {
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub risk_class: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub network_destination: Option<String>,
    #[serde(default)]
    pub max_estimated_cost_usd: Option<f64>,
    #[serde(default)]
    pub capability: Option<String>,
    /// Hash of the exact command (or canonical tool args) this
    /// grant was approved for. Required for destructive/external
    /// risk classes; approving `rm -rf /tmp/x` for a run must not
    /// cover `rm -rf /`.
    #[serde(default)]
    pub command_hash: Option<String>,
}

/// Capabilities that may be granted checkout-wide: one explicit
/// approval for a checkout + capability covers subsequent benign
/// write/shell/process calls inside that checkout path (parent
/// decision, seam 5). No other capability gets this shape —
/// secret/outside/destructive/external/unknown calls always
/// prompt per action and are never covered by a checkout grant.
pub const CHECKOUT_CAPABILITIES: &[&str] = &["existing_checkout_write", "shared_workspace_write"];

impl GrantScope {
    pub fn is_empty(&self) -> bool {
        self.tool_name.is_none()
            && self.risk_class.is_none()
            && self.path.is_none()
            && self.network_destination.is_none()
            && self.max_estimated_cost_usd.is_none()
            && self.capability.is_none()
            && self.command_hash.is_none()
    }

    fn has_empty_string(&self) -> bool {
        [
            &self.tool_name,
            &self.risk_class,
            &self.path,
            &self.network_destination,
            &self.capability,
            &self.command_hash,
        ]
        .iter()
        .any(|v| v.as_deref().map(|s| s.trim().is_empty()).unwrap_or(false))
    }

    /// Checkout-scoped grant shape: capability + absolute
    /// non-root path, nothing else pinned. Persisted with
    /// task_id/run_id NULL so it survives across web turns
    /// (each turn is a new task) for the same checkout, bounded
    /// by its expiry and revocable like any grant.
    pub fn is_checkout_scope(&self) -> bool {
        self.tool_name.is_none()
            && self.risk_class.is_none()
            && self.network_destination.is_none()
            && self.max_estimated_cost_usd.is_none()
            && self.command_hash.is_none()
            && self
                .capability
                .as_deref()
                .map(|cap| CHECKOUT_CAPABILITIES.contains(&cap))
                .unwrap_or(false)
            && self
                .path
                .as_deref()
                .map(|path| {
                    let p = Path::new(path);
                    p.is_absolute() && p.parent().is_some()
                })
                .unwrap_or(false)
    }

    /// Benign in-checkout tool/risk pairs a checkout grant may
    /// cover. Anything else (destructive, external,
    /// outside_workspace, secret_*, unknown, mcp_config_write,
    /// process_kill, keep-alive, verification) prompts per
    /// action even inside a granted checkout.
    fn is_benign_checkout_request(&self) -> bool {
        matches!(
            (self.tool_name.as_deref(), self.risk_class.as_deref()),
            (Some("write_file" | "patch_file"), Some("workspace_write"))
                | (Some("run_shell" | "run_process"), Some("process"))
        ) && self.network_destination.is_none()
            && self.max_estimated_cost_usd.is_none()
            && self.command_hash.is_none()
            && self
                .capability
                .as_deref()
                .map(|cap| CHECKOUT_CAPABILITIES.contains(&cap))
                .unwrap_or(false)
            && self
                .path
                .as_deref()
                .map(|path| Path::new(path).is_absolute())
                .unwrap_or(false)
    }

    /// Named reason this scope is not well-formed, if any.
    /// Structural validity for a grant or a requested scope,
    /// independent of matching. Store/API layers reject scopes
    /// that are not well-formed instead of persisting a
    /// wildcard-shaped or zero-call grant.
    pub fn well_formed_error(&self) -> Option<String> {
        if self.is_empty() {
            return Some("grant scope is empty; an empty scope would match everything".into());
        }
        if self.has_empty_string() {
            return Some("grant scope fields must not be empty strings".into());
        }
        if let Some(cost) = self.max_estimated_cost_usd {
            if !cost.is_finite() || cost < 0.0 {
                return Some(
                    "grant scope max_estimated_cost_usd must be finite and non-negative".into(),
                );
            }
        }
        if let Some(path) = &self.path {
            let p = Path::new(path);
            // Absolute, non-root: "" and "/" and "." are wildcards.
            if !p.is_absolute() || p.parent().is_none() {
                return Some(format!(
                    "grant scope path '{path}' must be an absolute non-root path"
                ));
            }
        }
        if self.is_checkout_scope() {
            return None;
        }
        // Capability-only (or capability+path for a non-checkout
        // capability) is a wildcard: pin tool + risk + path.
        if self.capability.is_some()
            && (self.tool_name.is_none() || self.risk_class.is_none() || self.path.is_none())
        {
            return Some(
                "capability grant scope must pin tool_name + risk_class + path \
                 (only existing_checkout_write/shared_workspace_write may use the \
                 checkout capability+path shape)"
                    .into(),
            );
        }
        if matches!(
            self.risk_class.as_deref(),
            Some("destructive") | Some("external")
        ) && self.command_hash.is_none()
        {
            return Some("destructive/external grant scope must pin command_hash".into());
        }
        if self.command_hash.is_some() && (self.tool_name.is_none() || self.risk_class.is_none()) {
            return Some("command_hash grant scope must pin tool_name + risk_class".into());
        }
        if self.network_destination.is_some()
            && (self.tool_name.is_none() || self.risk_class.is_none())
        {
            return Some("network_destination grant scope must pin tool_name + risk_class".into());
        }
        if self.max_estimated_cost_usd.is_some()
            && (self.tool_name.is_none() || self.risk_class.is_none())
        {
            return Some(
                "max_estimated_cost_usd grant scope must pin tool_name + risk_class".into(),
            );
        }
        // A scope naming no tool/risk and not in checkout shape
        // (path-only, network-only, cost-only) matches nothing
        // a classifier requests; minting it would be a grant
        // covering zero calls.
        if self.tool_name.is_none() || self.risk_class.is_none() {
            return Some(
                "grant scope must pin tool_name + risk_class, or use the checkout \
                 capability+path shape"
                    .into(),
            );
        }
        None
    }

    pub fn is_well_formed(&self) -> bool {
        self.well_formed_error().is_none()
    }

    /// Does this grant cover the requested scope? Fail-closed per
    /// dimension; see the type docs. A checkout grant covers
    /// benign in-checkout requests with the same capability and
    /// a path inside the granted checkout, and nothing else.
    pub fn matches(&self, other: &GrantScope) -> bool {
        if !self.is_well_formed() || !other.is_well_formed() {
            return false;
        }
        if self.is_checkout_scope() {
            if other.is_checkout_scope() {
                return self.capability == other.capability
                    && path_within(other.path.as_deref(), self.path.as_deref());
            }
            return other.is_benign_checkout_request()
                && self.capability == other.capability
                && path_within(other.path.as_deref(), self.path.as_deref());
        }
        if other.is_checkout_scope() {
            // A tool-pinned grant never covers the whole-checkout
            // prep request.
            return false;
        }
        // Every dimension named on either side must be named on
        // both; absence is never a wildcard.
        let presence = |s: &GrantScope| {
            (
                s.tool_name.is_some(),
                s.risk_class.is_some(),
                s.path.is_some(),
                s.network_destination.is_some(),
                s.max_estimated_cost_usd.is_some(),
                s.capability.is_some(),
                s.command_hash.is_some(),
            )
        };
        if presence(self) != presence(other) {
            return false;
        }
        if self.tool_name != other.tool_name
            || self.risk_class != other.risk_class
            || self.network_destination != other.network_destination
            || self.capability != other.capability
            || self.command_hash != other.command_hash
        {
            return false;
        }
        if self.path.is_some() && !path_within(other.path.as_deref(), self.path.as_deref()) {
            return false;
        }
        if let (Some(cap), Some(req)) = (self.max_estimated_cost_usd, other.max_estimated_cost_usd)
        {
            if req > cap {
                return false;
            }
        }
        true
    }

    /// Is this decided scope narrower-or-equal to `requested`
    /// (seam 6)? Every dimension the request named stays pinned
    /// to the same or a narrower value (path may narrow to a
    /// subpath, cost cap may only shrink, a checkout request may
    /// narrow to one benign tool). Dimensions the request never
    /// named may not be added: an added command_hash / network /
    /// cost / path pin would make the minted grant match zero
    /// future classifier requests, and a checkout-shaped
    /// decision on a tool-specific request would widen it to
    /// the whole checkout.
    pub fn is_subset_of(&self, requested: &GrantScope) -> bool {
        if !self.is_well_formed() || !requested.is_well_formed() {
            return false;
        }
        if self.is_checkout_scope() {
            // Only a checkout request can be decided checkout-wide.
            return requested.is_checkout_scope()
                && self.capability == requested.capability
                && path_within(self.path.as_deref(), requested.path.as_deref());
        }
        if requested.is_checkout_scope() {
            // Narrowing a checkout request to one benign tool.
            return self.is_benign_checkout_request()
                && self.capability == requested.capability
                && path_within(self.path.as_deref(), requested.path.as_deref());
        }
        if self.capability != requested.capability
            || self.tool_name != requested.tool_name
            || self.risk_class != requested.risk_class
            || self.network_destination != requested.network_destination
            || self.command_hash != requested.command_hash
        {
            return false;
        }
        match (&self.path, &requested.path) {
            (Some(_), Some(_)) => {
                if !path_within(self.path.as_deref(), requested.path.as_deref()) {
                    return false;
                }
            }
            (None, None) => {}
            // Dropping the path pin widens; adding one the
            // request never named matches zero future calls.
            _ => return false,
        }
        match (
            self.max_estimated_cost_usd,
            requested.max_estimated_cost_usd,
        ) {
            (Some(decided), Some(req)) => decided <= req,
            (None, None) => true,
            _ => false,
        }
    }
}

/// `path` equals or sits inside `bound`; both must be absolute
/// non-root (root is a wildcard, never a bound).
fn path_within(path: Option<&str>, bound: Option<&str>) -> bool {
    let (Some(path), Some(bound)) = (path, bound) else {
        return false;
    };
    let path = Path::new(path);
    let bound = Path::new(bound);
    path.is_absolute()
        && bound.is_absolute()
        && bound.parent().is_some()
        && (path == bound || path.starts_with(bound))
}

pub type ArtifactSink = Arc<dyn Fn(&str, &str, &[u8]) -> Result<String, String> + Send + Sync>;
pub type EventSink = Arc<dyn Fn(&str, Value) + Send + Sync>;

/// Kernel callback for child-agent tools (slice 2 §4/§6):
/// `(tool_name, arguments) -> result`. The kernel installs
/// this per run; it is the only path from a child tool to
/// kernel state, and it carries no store handle — ancestry,
/// caps, budget, and attenuation are checked kernel-side.
pub type ChildToolCallback = Arc<
    dyn Fn(
            String,
            Value,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = ToolExecutionResult> + Send>,
        > + Send
        + Sync,
>;

/// Explicit execution context (spec §7.8).
#[derive(Clone)]
pub struct ToolContext {
    pub task_id: String,
    pub run_id: String,
    pub workspace_root: PathBuf,
    pub workspace_mode: String,
    pub grants: Vec<GrantScope>,
    pub cancel: CancelToken,
    pub artifact_sink: Option<ArtifactSink>,
    pub event_sink: Option<EventSink>,
    /// Kernel-mediated child-tool execution (slice 2 §6);
    /// `None` outside kernel runs, where child tools fail by
    /// name.
    pub child_callback: Option<ChildToolCallback>,
}

impl ToolContext {
    pub fn legacy(workspace_root: &Path) -> Self {
        Self {
            task_id: String::new(),
            run_id: String::new(),
            workspace_root: workspace_root.to_path_buf(),
            workspace_mode: "existing_checkout".to_string(),
            grants: Vec::new(),
            cancel: CancelToken::new(),
            artifact_sink: None,
            event_sink: None,
            child_callback: None,
        }
    }
}

#[async_trait]
pub trait Tool: Send + Sync {
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn schema(&self) -> Value;
    /// Declared risk class; None = unknown, approval required.
    fn risk_class(&self) -> Option<&'static str> {
        None
    }

    async fn execute(&self, args: Value, workspace_root: &Path) -> ToolExecutionResult;

    async fn execute_ctx(&self, args: Value, ctx: &ToolContext) -> ToolExecutionResult {
        self.execute(args, &ctx.workspace_root).await
    }
}

#[cfg(test)]
mod grant_scope_tests {
    use super::*;

    fn scope(
        tool: Option<&str>,
        risk: Option<&str>,
        path: Option<&str>,
        capability: Option<&str>,
        command_hash: Option<&str>,
    ) -> GrantScope {
        GrantScope {
            tool_name: tool.map(str::to_string),
            risk_class: risk.map(str::to_string),
            path: path.map(str::to_string),
            capability: capability.map(str::to_string),
            command_hash: command_hash.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn unknown_grant_scope_field_rejected() {
        // Rereview2 M9: a typo'd field (`commnad_hash`) must be a
        // named deserialization error, never silently dropped —
        // dropping it narrows the decided scope without anyone
        // noticing.
        let typo = serde_json::json!({
            "tool_name": "run_shell",
            "risk_class": "destructive",
            "commnad_hash": "abc"
        });
        let err = serde_json::from_value::<GrantScope>(typo).unwrap_err();
        assert!(err.to_string().contains("commnad_hash"), "{err}");
        // Known fields still parse, including all-default.
        let ok: GrantScope = serde_json::from_value(serde_json::json!({
            "capability": "existing_checkout_write",
            "path": "/repo"
        }))
        .unwrap();
        assert!(ok.is_checkout_scope());
        let empty: GrantScope = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn empty_scope_matches_nothing() {
        let empty = GrantScope::default();
        assert!(!empty.matches(&empty));
        assert!(!empty.matches(&scope(
            Some("run_shell"),
            Some("destructive"),
            None,
            None,
            Some("abc")
        )));
        assert!(!empty.is_well_formed());
    }

    #[test]
    fn unnamed_dimension_is_not_a_wildcard() {
        // Grant pins tool+risk only; request also names a path.
        let grant = scope(
            Some("write_file"),
            Some("outside_workspace"),
            None,
            None,
            None,
        );
        let request = scope(
            Some("write_file"),
            Some("outside_workspace"),
            Some("/etc/passwd"),
            None,
            None,
        );
        assert!(!grant.matches(&request));
        // And the reverse: grant names a path the request lacks.
        let grant = scope(
            Some("write_file"),
            Some("outside_workspace"),
            Some("/tmp/allowed"),
            None,
            None,
        );
        let request = scope(
            Some("write_file"),
            Some("outside_workspace"),
            None,
            None,
            None,
        );
        assert!(!grant.matches(&request));
    }

    #[test]
    fn empty_and_root_paths_match_nothing() {
        for bad in ["", ".", "/", "relative/path"] {
            let grant = scope(
                Some("write_file"),
                Some("outside_workspace"),
                Some(bad),
                None,
                None,
            );
            let request = scope(
                Some("write_file"),
                Some("outside_workspace"),
                Some("/etc/passwd"),
                None,
                None,
            );
            assert!(!grant.matches(&request), "grant path {bad:?}");
            assert!(!grant.is_well_formed(), "grant path {bad:?}");
        }
    }

    #[test]
    fn checkout_capability_path_covers_benign_tools_only() {
        let request = scope(
            Some("write_file"),
            Some("workspace_write"),
            Some("/repo/file.txt"),
            Some("existing_checkout_write"),
            None,
        );
        // Seam 5 parent decision: capability+path is the
        // checkout grant shape. It covers benign write/patch/
        // shell/process requests inside the checkout...
        let checkout = scope(
            None,
            None,
            Some("/repo"),
            Some("existing_checkout_write"),
            None,
        );
        assert!(checkout.is_checkout_scope());
        assert!(checkout.is_well_formed());
        assert!(checkout.matches(&request));
        for (tool, risk) in [
            ("patch_file", "workspace_write"),
            ("run_shell", "process"),
            ("run_process", "process"),
        ] {
            let benign = scope(
                Some(tool),
                Some(risk),
                Some("/repo/sub"),
                Some("existing_checkout_write"),
                None,
            );
            assert!(checkout.matches(&benign), "{tool}/{risk}");
        }
        // ...and never destructive/external/outside/secret/
        // unknown/keep-alive/process-kill calls, nor paths
        // outside the checkout, nor a sibling-prefix path.
        for (tool, risk, path, cap, hash) in [
            ("run_shell", "destructive", "/repo", None, Some("h")),
            ("run_shell", "external", "/repo", None, Some("h")),
            ("write_file", "outside_workspace", "/etc/passwd", None, None),
            (
                "write_file",
                "workspace_write",
                "/repo/.env",
                Some("secret_write"),
                None,
            ),
            ("read_file", "read", "/repo/.env", Some("secret_read"), None),
            ("mystery", "unknown", "/repo", None, Some("h")),
            (
                "run_process",
                "process",
                "/repo",
                Some("keep_alive_after_run"),
                None,
            ),
            (
                "process_control",
                "process",
                "/repo",
                Some("process_kill"),
                Some("h"),
            ),
            (
                "write_file",
                "workspace_write",
                "/repo-other/file.txt",
                Some("existing_checkout_write"),
                None,
            ),
            (
                "write_file",
                "workspace_write",
                "/elsewhere/file.txt",
                Some("existing_checkout_write"),
                None,
            ),
        ] {
            let req = scope(Some(tool), Some(risk), Some(path), cap, hash);
            assert!(!checkout.matches(&req), "{tool}/{risk}/{path}");
        }
        // Non-checkout capability+path stays a wildcard: rejected.
        for cap in [
            "secret_write",
            "secret_read",
            "keep_alive_after_run",
            "verification_execute",
            "process_kill",
        ] {
            let wildcard = scope(None, None, Some("/repo"), Some(cap), None);
            assert!(!wildcard.is_well_formed(), "{cap}");
            assert!(!wildcard.matches(&request), "{cap}");
        }
        // Capability-only and root-path checkout probes fail.
        assert!(!scope(None, None, None, Some("existing_checkout_write"), None).is_well_formed());
        assert!(
            !scope(None, None, Some("/"), Some("existing_checkout_write"), None).is_well_formed()
        );
        // Fully pinned: matches inside the pinned path only.
        let pinned = scope(
            Some("write_file"),
            Some("workspace_write"),
            Some("/repo"),
            Some("existing_checkout_write"),
            None,
        );
        assert!(pinned.matches(&request));
        let other_tool = scope(
            Some("run_shell"),
            Some("process"),
            Some("/repo"),
            Some("existing_checkout_write"),
            None,
        );
        assert!(!pinned.matches(&other_tool));
        let outside = scope(
            Some("write_file"),
            Some("workspace_write"),
            Some("/elsewhere/file.txt"),
            Some("existing_checkout_write"),
            None,
        );
        assert!(!pinned.matches(&outside));
    }

    #[test]
    fn destructive_grant_binds_to_command_hash() {
        let grant = scope(
            Some("run_shell"),
            Some("destructive"),
            Some("/repo"),
            None,
            Some("hash-of-approved"),
        );
        let same = grant.clone();
        assert!(grant.matches(&same));
        let different_command = scope(
            Some("run_shell"),
            Some("destructive"),
            Some("/repo"),
            None,
            Some("hash-of-other"),
        );
        assert!(!grant.matches(&different_command));
        // No hash on either side: never matches.
        let unbound = scope(
            Some("run_shell"),
            Some("destructive"),
            Some("/repo"),
            None,
            None,
        );
        assert!(!unbound.matches(&unbound.clone()));
        assert!(!unbound.is_well_formed());
        assert!(!grant.matches(&unbound));
    }

    #[test]
    fn scoped_path_grant_still_matches_inside_only() {
        let grant = scope(
            Some("write_file"),
            Some("outside_workspace"),
            Some("/tmp/allowed"),
            None,
            None,
        );
        let inside = scope(
            Some("write_file"),
            Some("outside_workspace"),
            Some("/tmp/allowed/file.txt"),
            None,
            None,
        );
        let sibling = scope(
            Some("write_file"),
            Some("outside_workspace"),
            Some("/tmp/allowed-other/file.txt"),
            None,
            None,
        );
        assert!(grant.matches(&inside));
        assert!(!grant.matches(&sibling));
    }
    #[test]
    fn subset_rules_cover_every_dimension() {
        let requested = scope(
            Some("run_shell"),
            Some("destructive"),
            Some("/repo"),
            None,
            Some("hash-a"),
        );
        assert!(requested.is_subset_of(&requested));
        // Changed command hash is wider/different, never subset.
        let changed = scope(
            Some("run_shell"),
            Some("destructive"),
            Some("/repo"),
            None,
            Some("hash-b"),
        );
        assert!(!changed.is_subset_of(&requested));
        // Dropped hash / dropped path / wider path / invented
        // capability or network or cost pins all reject.
        assert!(!scope(
            Some("run_shell"),
            Some("destructive"),
            Some("/repo"),
            None,
            None
        )
        .is_subset_of(&requested));
        assert!(!scope(
            Some("run_shell"),
            Some("destructive"),
            None,
            None,
            Some("hash-a")
        )
        .is_subset_of(&requested));
        assert!(!scope(
            Some("run_shell"),
            Some("destructive"),
            Some("/"),
            None,
            Some("hash-a")
        )
        .is_subset_of(&requested));
        let mut invented = requested.clone();
        invented.capability = Some("existing_checkout_write".into());
        assert!(!invented.is_subset_of(&requested));
        let mut network = requested.clone();
        network.network_destination = Some("example.test".into());
        assert!(!network.is_subset_of(&requested));
        let mut cost = requested.clone();
        cost.max_estimated_cost_usd = Some(1.0);
        assert!(!cost.is_subset_of(&requested));
        // Narrower path is a subset; cost may only shrink.
        assert!(scope(
            Some("run_shell"),
            Some("destructive"),
            Some("/repo/sub"),
            None,
            Some("hash-a")
        )
        .is_subset_of(&requested));
        let mut priced = requested.clone();
        priced.max_estimated_cost_usd = Some(2.0);
        let mut cheaper = priced.clone();
        cheaper.max_estimated_cost_usd = Some(1.0);
        assert!(cheaper.is_subset_of(&priced));
        let mut pricier = priced.clone();
        pricier.max_estimated_cost_usd = Some(3.0);
        assert!(!pricier.is_subset_of(&priced));
        // Checkout decision only from a checkout request; a
        // checkout request may narrow to one benign tool.
        let checkout_req = scope(
            None,
            None,
            Some("/repo"),
            Some("existing_checkout_write"),
            None,
        );
        let tool_req = scope(
            Some("write_file"),
            Some("workspace_write"),
            Some("/repo/file.txt"),
            Some("existing_checkout_write"),
            None,
        );
        assert!(!checkout_req.is_subset_of(&tool_req));
        assert!(tool_req.is_subset_of(&checkout_req));
        assert!(checkout_req.is_subset_of(&checkout_req));
        let sub_checkout = scope(
            None,
            None,
            Some("/repo/sub"),
            Some("existing_checkout_write"),
            None,
        );
        assert!(sub_checkout.is_subset_of(&checkout_req));
        assert!(!checkout_req.is_subset_of(&sub_checkout));
    }
}
