use crate::definition::{Tool, ToolExecutionResult};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::path::Path;

/// Antigravity-parity live checklist tool (`update_steps`).
/// The engine intercepts calls to update `session.plan_state.checklist` and emit `AgentEvent::PlanUpdated`.
pub struct UpdateStepsTool;

#[async_trait]
impl Tool for UpdateStepsTool {
    fn name(&self) -> &str {
        "update_steps"
    }

    fn risk_class(&self) -> Option<&'static str> {
        Some("read")
    }

    fn description(&self) -> &str {
        "Show and update a live checklist of ordered steps (pending, in_progress, done, skipped, failed) visible to the user."
    }

    fn schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "description": "Ordered list of checklist steps",
                    "items": {
                        "type": "object",
                        "properties": {
                            "title": { "type": "string" },
                            "status": {
                                "type": "string",
                                "enum": ["pending", "in_progress", "done", "skipped", "failed"]
                            }
                        },
                        "required": ["title", "status"]
                    }
                }
            },
            "required": ["steps"]
        })
    }

    async fn execute(&self, args: Value, _workspace_root: &Path) -> ToolExecutionResult {
        let count = args
            .get("steps")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        ToolExecutionResult::success(format!("Checklist updated ({} steps).", count))
    }
}

/// Antigravity-parity live status focus tool (`update_focus`).
pub struct UpdateFocusTool;

#[async_trait]
impl Tool for UpdateFocusTool {
    fn name(&self) -> &str {
        "update_focus"
    }

    fn risk_class(&self) -> Option<&'static str> {
        Some("read")
    }

    fn description(&self) -> &str {
        "Update the short live status line shown to the user describing your current high-level activity."
    }

    fn schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "focus": {
                    "type": "string",
                    "description": "Concise present-participle phrase (3-8 words)"
                }
            },
            "required": ["focus"]
        })
    }

    async fn execute(&self, args: Value, _workspace_root: &Path) -> ToolExecutionResult {
        let focus = args
            .get("focus")
            .and_then(|v| v.as_str())
            .unwrap_or("Working...");
        ToolExecutionResult::success(format!("Focus updated: {}", focus))
    }
}
