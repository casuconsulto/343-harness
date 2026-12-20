//! Child-agent tools (slice 2 §6): definitions only. Execution
//! is kernel-mediated through `ToolContext::child_callback`;
//! this crate holds no store handle and a child tool invoked
//! outside a kernel run fails by name instead of improvising.

use crate::definition::{Tool, ToolContext, ToolExecutionResult};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::path::Path;

/// Every kernel-mediated child tool name, in surface order.
pub const CHILD_TOOL_NAMES: &[&str] = &[
    "spawn_child",
    "wait_children",
    "message_child",
    "cancel_child",
    "list_children",
    "topup_child",
    "mark_integrated",
    "resume_child",
    "finish",
];

pub fn is_child_tool(name: &str) -> bool {
    CHILD_TOOL_NAMES.contains(&name)
}

/// Declared risk class for a child tool name.
pub fn child_tool_risk(name: &str) -> Option<&'static str> {
    match name {
        "spawn_child" => Some("spawn"),
        "wait_children" => Some("child_wait"),
        "message_child" | "cancel_child" | "topup_child" | "mark_integrated"
        | "resume_child" => Some("child_control"),
        "list_children" | "finish" => Some("read"),
        _ => None,
    }
}

macro_rules! child_tool {
    ($struct_name:ident, $name:literal, $description:expr, $schema:expr) => {
        pub struct $struct_name;

        #[async_trait]
        impl Tool for $struct_name {
            fn name(&self) -> &str {
                $name
            }
            fn risk_class(&self) -> Option<&'static str> {
                child_tool_risk($name)
            }
            fn description(&self) -> &str {
                $description
            }
            fn schema(&self) -> Value {
                $schema
            }
            async fn execute(&self, _args: Value, _workspace_root: &Path) -> ToolExecutionResult {
                ToolExecutionResult::error(format!(
                    "{} is kernel-mediated and requires a kernel run context; it cannot execute outside the durable kernel",
                    $name
                ))
            }
            async fn execute_ctx(
                &self,
                args: Value,
                ctx: &ToolContext,
            ) -> ToolExecutionResult {
                match &ctx.child_callback {
                    Some(callback) => callback($name.to_string(), args).await,
                    None => ToolExecutionResult::error(format!(
                        "{} is kernel-mediated and requires a kernel run context; no child callback is installed for this run",
                        $name
                    )),
                }
            }
        }
    };
}

fn budget_schema() -> Value {
    json!({
        "type": "object",
        "description": "Sub-budget. Dimensions omitted take kernel defaults for spawn_child and zero (no addition) for topup_child. Cost/token caps only narrow: an omitted (uncapped) dimension under a capped parent is rejected, so name max_estimated_cost_usd explicitly when the parent is cost-capped.",
        "properties": {
            "max_model_steps": {"type": "integer", "minimum": 0},
            "max_tool_calls": {"type": "integer", "minimum": 0},
            "max_wall_secs": {"type": "integer", "minimum": 0},
            "max_estimated_cost_usd": {"type": ["number", "null"], "minimum": 0},
            "max_input_tokens": {"type": ["integer", "null"], "minimum": 0},
            "max_output_tokens": {"type": ["integer", "null"], "minimum": 0}
        },
        "additionalProperties": false
    })
}

fn grant_scope_schema() -> Value {
    json!({
        "type": "object",
        "description": "Grant scope to inherit; must be a subset of a live grant the parent currently holds (attenuation is checked at spawn and rechecked at use).",
        "properties": {
            "tool_name": {"type": ["string", "null"]},
            "risk_class": {"type": ["string", "null"]},
            "path": {"type": ["string", "null"]},
            "network_destination": {"type": ["string", "null"]},
            "max_estimated_cost_usd": {"type": ["number", "null"]},
            "capability": {"type": ["string", "null"]},
            "command_hash": {"type": ["string", "null"]}
        },
        "additionalProperties": false
    })
}

child_tool!(
    SpawnChildTool,
    "spawn_child",
    "Spawn a child agent task with a stand-alone brief. The child runs concurrently in its own worktree (or read-only / existing checkout), under a sub-budget carved from your remainder, with grants/routing/workspace that can only attenuate yours. Returns the child task/run ids and allocated budget; use wait_children for its handoff. The brief must stand alone: goal, repo/worktree facts, file paths, constraints, expected output, what to do if blocked. No transcript is inherited.",
    json!({
        "type": "object",
        "properties": {
            "title": {"type": "string"},
            "brief": {"type": "string", "description": "Stand-alone instruction set for the child (required)."},
            "role": {"type": "string", "description": "Routing/budget label: implement, review, research, test, mechanical, or free-form."},
            "workspace_mode": {"type": "string", "enum": ["worktree", "read_only", "existing"], "description": "worktree (default, isolated writing), read_only (no writes/processes), existing (writes in your checkout; serialized and carded/granted)."},
            "base_ref": {"type": "string", "description": "Git ref to pin as the child's base; defaults to your pinned base commit. Must resolve in the repo."},
            "budget": budget_schema(),
            "use_reserve": {"type": "boolean", "description": "Spend into the 25% of your remainder normally held back as parent reserve (recorded)."},
            "routing": {
                "type": "object",
                "description": "Routing constraints, attenuation-bound: minimum_tier, allowed_entries, denied_entries, requires_vision, minimum_context_tokens, max_attempts, requested_model, allow_unknown_cost, prefer_distinct_entry.",
                "properties": {
                    "minimum_tier": {"type": "string", "enum": ["weak", "standard", "strong"]},
                    "allowed_entries": {"type": "array", "items": {"type": "string"}},
                    "denied_entries": {"type": "array", "items": {"type": "string"}},
                    "requires_vision": {"type": "boolean"},
                    "minimum_context_tokens": {"type": "integer", "minimum": 1},
                    "max_attempts": {"type": "integer", "minimum": 1},
                    "requested_model": {"type": "string"},
                    "allow_unknown_cost": {"type": "boolean"},
                    "prefer_distinct_entry": {"type": "boolean", "description": "Soft ranking penalty for provider entries already running siblings; best-effort, never starves the child."}
                },
                "additionalProperties": false
            },
            "allow_lower_tier": {"type": "boolean", "description": "Explicitly approve a below-your-tier child when the role default allows it (recorded)."},
            "verification": {
                "type": "array",
                "description": "Declared verification specs executed in the child's workspace.",
                "items": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "argv": {"type": "array", "items": {"type": "string"}},
                        "shell": {"type": "string"},
                        "cwd": {"type": "string"},
                        "timeout_secs": {"type": "integer", "minimum": 1},
                        "required": {"type": "boolean"}
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }
            },
            "context": {
                "type": "object",
                "description": "Explicit context attachments (recorded, total cap 256KiB). No silent transcript inheritance.",
                "properties": {
                    "artifact_ids": {"type": "array", "items": {"type": "string"}, "description": "Artifact ids from this tree (diffs, handoffs, logs)."},
                    "file_paths": {"type": "array", "items": {"type": "string"}, "description": "Paths inside your workspace, snapshotted at spawn. Secret-like paths require user approval."},
                    "parent_summary": {"type": "string", "description": "Bounded summary you write deliberately for the child."}
                },
                "additionalProperties": false
            },
            "grants": {
                "type": "array",
                "description": "Grant scopes to pass to the child; each must attenuate a live grant you hold. Failing attenuation fails the spawn by name.",
                "items": {
                    "type": "object",
                    "properties": {
                        "scope": grant_scope_schema(),
                        "source_grant_id": {"type": "string"},
                        "expires_at_ms": {"type": "integer"}
                    },
                    "required": ["scope"],
                    "additionalProperties": false
                }
            },
            "child_policy": {"type": "string", "enum": ["allow", "approve_each", "deny"], "description": "Spawn policy for the child's subtree; effective policy is the stricter of yours and this. Read-only children default deny."},
            "priority": {"type": "integer", "description": "Defaults to your priority; clamped to at most the root's."},
            "allow_recursive_brief": {"type": "boolean", "description": "Recorded override for a brief byte-identical to an ancestor's."}
        },
        "required": ["brief"],
        "additionalProperties": false
    })
);

child_tool!(
    WaitChildrenTool,
    "wait_children",
    "Park this run (releasing its scheduler slot) until the named children (default: all non-terminal children of this run) are terminal or need attention, or timeout_secs elapses. Returns handoff summaries for finished children and status for the rest; timeout is not an error and partial results are first-class. Parked time does not consume your wall budget.",
    json!({
        "type": "object",
        "properties": {
            "child_task_ids": {"type": "array", "items": {"type": "string"}},
            "timeout_secs": {"type": "integer", "minimum": 0}
        },
        "additionalProperties": false
    })
);

child_tool!(
    MessageChildTool,
    "message_child",
    "Queue a message to a descendant's live run, delivered at its next step boundary with parent provenance recorded. Messaging a terminal child is an error, not a resume.",
    json!({
        "type": "object",
        "properties": {
            "child_task_id": {"type": "string"},
            "message": {"type": "string"}
        },
        "required": ["child_task_id", "message"],
        "additionalProperties": false
    })
);

child_tool!(
    CancelChildTool,
    "cancel_child",
    "Cancel a descendant and cascade to its subtree (pending approvals voided, processes killed, worktrees/diffs preserved). Idempotent. Cancelling a failed child abandons it and releases its held budget allocation.",
    json!({
        "type": "object",
        "properties": {
            "child_task_id": {"type": "string"},
            "reason": {"type": "string"}
        },
        "required": ["child_task_id"],
        "additionalProperties": false
    })
);

child_tool!(
    ListChildrenTool,
    "list_children",
    "List your children with status, role, depth, budget allocated/consumed, workspace, integration status, and handoff presence, plus the review queue (terminal children with unintegrated diffs). Read-only.",
    json!({
        "type": "object",
        "properties": {},
        "additionalProperties": false
    })
);

child_tool!(
    TopupChildTool,
    "topup_child",
    "Add budget to a direct child from your remainder (same reserve/attenuation rules as spawn; recorded). Use after a child parks needs_attention with budget_exhausted, then resume_child. Omitted dimensions add zero.",
    json!({
        "type": "object",
        "properties": {
            "child_task_id": {"type": "string"},
            "budget": budget_schema(),
            "use_reserve": {"type": "boolean"}
        },
        "required": ["child_task_id", "budget"],
        "additionalProperties": false
    })
);

child_tool!(
    MarkIntegratedTool,
    "mark_integrated",
    "Record your integration verdict for a child's diff (integrated / rejected / superseded / pending). This moves no code: read the child diff artifact and apply changes in your own worktree yourself, then mark. Integrating a child that did not succeed verified requires accept_unverified with a note.",
    json!({
        "type": "object",
        "properties": {
            "child_task_id": {"type": "string"},
            "status": {"type": "string", "enum": ["integrated", "rejected", "superseded", "pending"]},
            "note": {"type": "string"},
            "accept_unverified": {"type": "boolean"}
        },
        "required": ["child_task_id", "status"],
        "additionalProperties": false
    })
);

child_tool!(
    ResumeChildTool,
    "resume_child",
    "Resume your own interrupted / needs_attention / failed child as a new run of the same child task (budget allocation and grants persist; no fresh budget is minted). Force-resuming a succeeded_verified or failed_verification child is operator-only. A budget-exhausted child must be topped up first.",
    json!({
        "type": "object",
        "properties": {
            "child_task_id": {"type": "string"}
        },
        "required": ["child_task_id"],
        "additionalProperties": false
    })
);

child_tool!(
    FinishTool,
    "finish",
    "Declare this run's work complete with an agent-written summary (bounded and redacted into the handoff artifact; kernel-computed fields win). Declared verification still runs after finish. You cannot finish succeeded with live descendants unless abandon_children is set, which cancels them with reason parent_completed_abandon (recorded).",
    json!({
        "type": "object",
        "properties": {
            "summary": {"type": "string"},
            "next_suggested": {"type": "string", "description": "Optional suggestion for the parent/operator; not instructions to the kernel."},
            "abandon_children": {"type": "boolean"},
            "abandon_reason": {"type": "string"}
        },
        "required": ["summary"],
        "additionalProperties": false
    })
);

/// All child tool objects, for registry registration.
pub fn child_tools() -> Vec<std::sync::Arc<dyn Tool>> {
    vec![
        std::sync::Arc::new(SpawnChildTool),
        std::sync::Arc::new(WaitChildrenTool),
        std::sync::Arc::new(MessageChildTool),
        std::sync::Arc::new(CancelChildTool),
        std::sync::Arc::new(ListChildrenTool),
        std::sync::Arc::new(TopupChildTool),
        std::sync::Arc::new(MarkIntegratedTool),
        std::sync::Arc::new(ResumeChildTool),
        std::sync::Arc::new(FinishTool),
    ]
}
