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
/// tool + risk + path + capability. A destructive/external grant
/// must pin the exact command hash it was approved for.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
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

    /// Structural validity for a grant or a requested scope,
    /// independent of matching. Store/API layers should reject
    /// scopes that are not well-formed instead of persisting a
    /// wildcard-shaped grant.
    pub fn is_well_formed(&self) -> bool {
        if self.is_empty() || self.has_empty_string() {
            return false;
        }
        if let Some(cost) = self.max_estimated_cost_usd {
            if !cost.is_finite() || cost < 0.0 {
                return false;
            }
        }
        if let Some(path) = &self.path {
            let p = Path::new(path);
            // Absolute, non-root: "" and "/" and "." are wildcards.
            if !p.is_absolute() || p.parent().is_none() {
                return false;
            }
        }
        if self.capability.is_some()
            && (self.tool_name.is_none() || self.risk_class.is_none() || self.path.is_none())
        {
            return false;
        }
        if matches!(
            self.risk_class.as_deref(),
            Some("destructive") | Some("external")
        ) && self.command_hash.is_none()
        {
            return false;
        }
        if self.command_hash.is_some() && (self.tool_name.is_none() || self.risk_class.is_none()) {
            return false;
        }
        true
    }

    /// Does this grant cover the requested scope? Fail-closed per
    /// dimension; see the type docs.
    pub fn matches(&self, other: &GrantScope) -> bool {
        if self.is_empty() || other.is_empty() {
            return false;
        }
        if self.has_empty_string() || other.has_empty_string() {
            return false;
        }
        // Capability scopes must pin tool + risk + path on both
        // sides; a capability+path-only grant is a wildcard.
        if self.capability.is_some() || other.capability.is_some() {
            let pinned = |s: &GrantScope| {
                s.capability.is_some()
                    && s.tool_name.is_some()
                    && s.risk_class.is_some()
                    && s.path.is_some()
            };
            if !pinned(self) || !pinned(other) {
                return false;
            }
        }
        // Destructive/external requests must carry the command
        // hash, and the grant must pin the same one.
        if matches!(
            other.risk_class.as_deref(),
            Some("destructive") | Some("external")
        ) && other.command_hash.is_none()
        {
            return false;
        }
        if matches!(
            self.risk_class.as_deref(),
            Some("destructive") | Some("external")
        ) && self.command_hash.is_none()
        {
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
        if let (Some(grant_path), Some(req_path)) = (&self.path, &other.path) {
            let grant = Path::new(grant_path);
            let req = Path::new(req_path);
            // "" / "." / "/" grant paths are wildcards, not scopes.
            if !grant.is_absolute() || grant.parent().is_none() || !req.is_absolute() {
                return false;
            }
            if !(req == grant || req.starts_with(grant)) {
                return false;
            }
        }
        if let (Some(cap), Some(req)) = (self.max_estimated_cost_usd, other.max_estimated_cost_usd)
        {
            if !cap.is_finite() || !req.is_finite() || req > cap {
                return false;
            }
        }
        true
    }
}

pub type ArtifactSink = Arc<dyn Fn(&str, &str, &[u8]) -> Result<String, String> + Send + Sync>;
pub type EventSink = Arc<dyn Fn(&str, Value) + Send + Sync>;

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
    fn capability_grant_must_pin_tool_risk_path() {
        let request = scope(
            Some("write_file"),
            Some("workspace_write"),
            Some("/repo/file.txt"),
            Some("existing_checkout_write"),
            None,
        );
        // capability+path only (the old web-turn shape): no match.
        let wildcard = scope(
            None,
            None,
            Some("/repo"),
            Some("existing_checkout_write"),
            None,
        );
        assert!(!wildcard.matches(&request));
        assert!(!wildcard.is_well_formed());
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
}
