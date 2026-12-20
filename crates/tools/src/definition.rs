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
}

impl GrantScope {
    pub fn matches(&self, other: &GrantScope) -> bool {
        if let Some(cap) = &self.capability {
            if other.capability.as_deref() != Some(cap.as_str()) {
                return false;
            }
        }
        if let Some(tool) = &self.tool_name {
            if other.tool_name.as_deref() != Some(tool.as_str()) {
                return false;
            }
        }
        if let Some(risk) = &self.risk_class {
            if other.risk_class.as_deref() != Some(risk.as_str()) {
                return false;
            }
        }
        if let Some(path) = &self.path {
            match &other.path {
                Some(req) => {
                    let grant = Path::new(path);
                    let req = Path::new(req);
                    if !(req == grant || req.starts_with(grant)) {
                        return false;
                    }
                }
                None => return false,
            }
        }
        if let Some(dest) = &self.network_destination {
            if other.network_destination.as_deref() != Some(dest.as_str()) {
                return false;
            }
        }
        if let Some(cap) = self.max_estimated_cost_usd {
            match other.max_estimated_cost_usd {
                Some(req) if req <= cap => {}
                _ => return false,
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
