//! Scheduler and run executor (spec §7.5, §7.7, §7.11).
//! Waiting-approval runs park without consuming a scheduler slot;
//! every message/tool/approval/process/verification transition is
//! checkpointed and evented before the loop moves on.

use crate::kernel::KernelInner;
use crate::model::*;
use crate::policy::{self, PolicyDecision, ToolKnowledge};
use crate::process::SpawnSpec;
use crate::worktree;
use agy_session::models::{CanonicalMessage, CanonicalSession, PlanState, Role, SessionSource};
use agy_session::rules::load_system_rules;
use anyhow::{anyhow, Result};
use router::adapters::ToolDefinition;
use router::config::CapabilityTier;
use router::service::{
    CancelToken, InferencePriority, InferenceRequest, InferenceTurnKind, RoutingConstraints,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tools::definition::{ToolContext, ToolExecutionResult};

pub async fn scheduler_loop(inner: Arc<KernelInner>) {
    loop {
        // Reap finished executors.
        {
            let mut active = inner.active.lock().unwrap_or_else(|e| e.into_inner());
            active.retain(|_, handle| !handle.is_finished());
        }
        // Lease expiry under this boot with no live executor:
        // needs_attention, never a second executor for the same run.
        if let Ok(expired) = inner.store.expired_lease_runs(&inner.boot_id) {
            for run in expired {
                let is_active = inner
                    .active
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains_key(&run.id);
                if !is_active {
                    let _ = inner.store.transition_run(
                        &run.id,
                        "needs_attention",
                        "kernel",
                        "lease expired with no live executor",
                        json!({}),
                    );
                }
            }
        }
        // Attach executors to waiting-approval runs (restart path:
        // approval pending across boots, decision may already exist).
        if let Ok(waiting) = inner.store.waiting_approval_runs() {
            for run in waiting {
                spawn_executor(&inner, run);
            }
        }
        // Claim queued runs up to capacity. Waiting-approval runs
        // do not count against capacity.
        loop {
            let active_count = inner.store.active_run_count().unwrap_or(0);
            if active_count as usize >= inner.config.max_concurrent_runs {
                break;
            }
            match inner.store.claim_next_run(
                &format!("worker-{}", inner.boot_id),
                &inner.boot_id,
                (inner.config.lease_secs * 1000) as i64,
                inner.config.max_concurrent_writing_runs_per_repo,
            ) {
                Ok(Some(run)) => spawn_executor(&inner, run),
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!("kernel claim failed: {e}");
                    break;
                }
            }
        }
        tokio::select! {
            _ = inner.notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_millis(200)) => {}
        }
    }
}

fn spawn_executor(inner: &Arc<KernelInner>, run: RunRow) {
    let mut active = inner.active.lock().unwrap_or_else(|e| e.into_inner());
    if active.contains_key(&run.id) {
        return;
    }
    let inner_clone = inner.clone();
    let run_id = run.id.clone();
    let active_key = run_id.clone();
    let handle = tokio::spawn(async move {
        if let Err(e) = execute_run(inner_clone.clone(), run).await {
            tracing::warn!("run {run_id} executor error: {e:#}");
            let _ = inner_clone.store.transition_run(
                &run_id,
                "needs_attention",
                "kernel",
                &format!("executor error: {e:#}"),
                json!({}),
            );
        }
        inner_clone
            .cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&run_id);
    });
    active.insert(active_key, handle);
}

struct RunContext {
    inner: Arc<KernelInner>,
    task: TaskRow,
    run: RunRow,
    cancel: CancelToken,
    workspace: PathBuf,
    mode: WorkspaceMode,
    session: CanonicalSession,
    usage: Usage,
    started: Instant,
    last_message_seq: i64,
}

#[derive(Default, Clone)]
struct Usage {
    model_steps: u64,
    tool_calls: u64,
    input_tokens: u64,
    output_tokens: u64,
    estimated_cost_usd: f64,
}

impl Usage {
    fn to_json(&self) -> Value {
        json!({
            "model_steps": self.model_steps,
            "tool_calls": self.tool_calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "estimated_cost_usd": self.estimated_cost_usd,
        })
    }
}

async fn execute_run(inner: Arc<KernelInner>, run: RunRow) -> Result<()> {
    let store = inner.store.clone();
    let task = store
        .get_task(&run.task_id)?
        .ok_or_else(|| anyhow!("task {} not found", run.task_id))?;
    let cancel = CancelToken::new();
    inner
        .cancels
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(run.id.clone(), cancel.clone());
    if run.cancel_requested {
        cancel.cancel();
    }
    // Heartbeat for the life of the executor, including approval
    // parks and inference/process waits.
    let heartbeat = {
        let store = store.clone();
        let run_id = run.id.clone();
        let lease_ms = (inner.config.lease_secs * 1000) as i64;
        let interval = Duration::from_secs(inner.config.heartbeat_secs.max(1));
        tokio::spawn(async move {
            loop {
                let _ = store.heartbeat(&run_id, lease_ms);
                tokio::time::sleep(interval).await;
            }
        })
    };
    let result = execute_run_inner(inner.clone(), task, run, cancel).await;
    heartbeat.abort();
    result
}

async fn execute_run_inner(
    inner: Arc<KernelInner>,
    task: TaskRow,
    run: RunRow,
    cancel: CancelToken,
) -> Result<()> {
    let store = inner.store.clone();
    let mode = WorkspaceMode::parse(&task.workspace_mode).unwrap_or_default();
    let repo_path = task.repo_path.clone().unwrap_or_default();

    // ---- workspace preparation ----
    let grants = store.grants_for(&task.id, &run.id).unwrap_or_default();
    let has_capability = |cap: &str| {
        grants
            .iter()
            .any(|g| g.is_active(now_ms()) && g.scope.capability.as_deref() == Some(cap))
    };
    let prepared = match mode {
        WorkspaceMode::Worktree => {
            if worktree::is_git_work_tree(Path::new(&repo_path)) {
                match worktree::prepare_worktree(
                    store.home(),
                    Path::new(&repo_path),
                    &task.id,
                    &run.id,
                    task.base_ref.as_deref(),
                    run.worktree_path.as_deref(),
                    run.branch_name.as_deref(),
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        return finish_attention(
                            &inner,
                            &task,
                            &run,
                            "workspace_preparation",
                            &format!("{e:#}"),
                        );
                    }
                }
            } else if has_capability("shared_workspace_write") {
                worktree::PreparedWorkspace {
                    workspace_path: PathBuf::from(&repo_path),
                    worktree_path: None,
                    branch_name: None,
                    base_commit: None,
                    dirty_source: false,
                    has_submodules: false,
                    has_lfs: false,
                    reused: false,
                }
            } else {
                return finish_attention(
                    &inner,
                    &task,
                    &run,
                    "workspace_preparation",
                    "repo is not a git work tree and no shared_workspace_write grant exists",
                );
            }
        }
        WorkspaceMode::ReadOnlyShared => {
            let workspace = PathBuf::from(&repo_path)
                .canonicalize()
                .unwrap_or_else(|_| PathBuf::from(&repo_path));
            worktree::PreparedWorkspace {
                workspace_path: workspace,
                worktree_path: None,
                branch_name: None,
                base_commit: task.base_commit.clone(),
                dirty_source: worktree::source_is_dirty(Path::new(&repo_path)),
                has_submodules: Path::new(&repo_path).join(".gitmodules").exists(),
                has_lfs: false,
                reused: run.workspace_path.is_some(),
            }
        }
        WorkspaceMode::ExistingCheckout => {
            // Explicit approval or grant required before writing in
            // the user's checkout (spec §7.6).
            if !has_capability("existing_checkout_write")
                && !has_capability("shared_workspace_write")
            {
                let scope = GrantScope {
                    capability: Some("existing_checkout_write".to_string()),
                    path: Some(
                        PathBuf::from(&repo_path)
                            .canonicalize()
                            .unwrap_or_else(|_| PathBuf::from(&repo_path))
                            .display()
                            .to_string(),
                    ),
                    ..Default::default()
                };
                match request_approval_and_park(
                    &inner,
                    &task,
                    &run,
                    None,
                    "existing_checkout",
                    &format!("write in existing checkout {}", repo_path),
                    json!({"repo_path": repo_path}),
                    &scope,
                    &cancel,
                )
                .await?
                {
                    ApprovalOutcome::Approved => {}
                    ApprovalOutcome::Denied(reason) => {
                        return finish_attention(&inner, &task, &run, "approval_denied", &reason);
                    }
                    ApprovalOutcome::Cancelled => {
                        return finish_cancelled(&inner, &task, &run, None);
                    }
                }
            }
            let workspace = PathBuf::from(&repo_path)
                .canonicalize()
                .unwrap_or_else(|_| PathBuf::from(&repo_path));
            worktree::PreparedWorkspace {
                workspace_path: workspace,
                worktree_path: None,
                branch_name: None,
                base_commit: task.base_commit.clone(),
                dirty_source: worktree::source_is_dirty(Path::new(&repo_path)),
                has_submodules: Path::new(&repo_path).join(".gitmodules").exists(),
                has_lfs: false,
                reused: run.workspace_path.is_some(),
            }
        }
    };
    let workspace = prepared.workspace_path.clone();
    let _ = store.update_run_fields(
        &run.id,
        prepared
            .worktree_path
            .as_deref()
            .map(|p| p.to_str())
            .flatten(),
        Some(&workspace.display().to_string()),
        prepared.branch_name.as_deref(),
        prepared.base_commit.as_deref(),
        None,
        None,
        None,
        None,
    );
    let _ = store.append_event(
        Some(&task.id),
        Some(&run.id),
        "run.workspace_prepared",
        "kernel",
        json!({
            "workspace_path": workspace.display().to_string(),
            "worktree_path": prepared.worktree_path.as_ref().map(|p| p.display().to_string()),
            "branch_name": prepared.branch_name,
            "base_commit": prepared.base_commit,
            "dirty_source": prepared.dirty_source,
            "dirty_source_note": if prepared.dirty_source { Some("uncommitted source changes were not included") } else { None },
            "has_submodules": prepared.has_submodules,
            "has_lfs": prepared.has_lfs,
            "reused": prepared.reused,
            "workspace_mode": mode.as_str(),
        }),
    );
    if store
        .get_run(&run.id)?
        .map(|r| r.status != "waiting_approval")
        .unwrap_or(false)
    {
        let _ = store.transition_run(
            &run.id,
            "running",
            "kernel",
            "workspace prepared",
            json!({}),
        );
    }
    let _ = store.append_event(
        Some(&task.id),
        Some(&run.id),
        "run.started",
        "kernel",
        json!({"attempt_index": run.attempt_index}),
    );

    // ---- session checkpoint ----
    let checkpoint = store.load_checkpoint(&run.id)?;
    let (mut session, fresh) = match checkpoint {
        Some(json_text) => {
            let parsed: std::result::Result<CanonicalSession, _> = serde_json::from_str(&json_text);
            match parsed {
                Ok(mut session) => {
                    session.workspace_root = workspace.clone();
                    (session, false)
                }
                Err(_) => (new_session(&task, &run, &workspace), true),
            }
        }
        None => (new_session(&task, &run, &workspace), true),
    };
    let prompt_already_present = session
        .messages
        .iter()
        .rev()
        .find(|m| m.role == Role::User)
        .map(|m| m.content == task.prompt)
        .unwrap_or(false);
    if fresh || !prompt_already_present {
        if run.resumed_from_run_id.is_none() || fresh {
            session.messages.push(user_message(&task.prompt));
            let _ = store.append_event(
                Some(&task.id),
                Some(&run.id),
                "message.user",
                "human",
                json!({"content": truncate(&task.prompt, 8000), "queued": false}),
            );
        }
    }
    if let Some(from_run) = &run.resumed_from_run_id {
        // Surface unknown outcomes from the previous run; never
        // replay them automatically (spec §5.8, §7.12 recovery).
        let unknown: Vec<String> = store
            .tool_calls_for_run(from_run)
            .unwrap_or_default()
            .into_iter()
            .filter(|tc| tc.status == "interrupted_unknown")
            .map(|tc| format!("{} ({})", tc.tool_name, tc.id))
            .collect();
        let unknown_processes: Vec<String> = store
            .processes_for_run(from_run)
            .unwrap_or_default()
            .into_iter()
            .filter(|p| p.status == "interrupted_unknown")
            .map(|p| p.id)
            .collect();
        let mut note = format!(
            "Resumed from run {}. Inspect the workspace before redoing work; previous completed tool results are in the conversation.",
            from_run
        );
        if !unknown.is_empty() {
            note.push_str(&format!(
                " These tool calls were interrupted with unknown outcome and were NOT replayed: {}. Verify their effects in the workspace before repeating them.",
                unknown.join(", ")
            ));
        }
        if !unknown_processes.is_empty() {
            note.push_str(&format!(
                " These processes have unknown state after restart and were not killed: {}.",
                unknown_processes.join(", ")
            ));
        }
        session.messages.push(user_message(&note));
    }
    checkpoint_session(&inner, &task, &run, &session);

    let mut ctx = RunContext {
        inner: inner.clone(),
        task: task.clone(),
        run: run.clone(),
        cancel: cancel.clone(),
        workspace: workspace.clone(),
        mode,
        session,
        usage: Usage::default(),
        started: Instant::now(),
        last_message_seq: store.latest_event_seq().unwrap_or(0),
    };

    // Registry for this run (builtins + MCP discovery in workspace).
    let mut registry = (inner.registry_factory)(&workspace);
    registry.load_mcp_servers(&workspace).await;

    // Handle a tool call left awaiting approval across a restart.
    if let Some(outcome) = handle_pending_tool_call(&mut ctx, &registry).await? {
        match outcome {
            LoopOutcome::Cancelled => return finish_cancelled_ctx(&mut ctx),
            LoopOutcome::Attention(kind, detail) => {
                return finish_attention_ctx(&mut ctx, &kind, &detail)
            }
            LoopOutcome::Continue => {}
        }
    }

    run_agent_loop(&mut ctx, &registry).await
}

fn new_session(task: &TaskRow, run: &RunRow, workspace: &Path) -> CanonicalSession {
    let (rules_prompt, skills) = load_system_rules(workspace);
    let system_prompt = format!(
        "{}\n\nYou are executing a durable dev run. Workspace: {} (mode {}). \
         Use tools to inspect and modify the workspace, run_process for argv commands, \
         run_shell for shell commands, and process_control for background processes. \
         Finish with a summary of what changed and what evidence supports it.",
        rules_prompt,
        workspace.display(),
        task.workspace_mode
    );
    CanonicalSession {
        session_id: run
            .session_id
            .clone()
            .unwrap_or_else(|| format!("sess_{}", run.id)),
        source: SessionSource::Native,
        workspace_root: workspace.to_path_buf(),
        created_at: chrono::Utc::now().to_rfc3339(),
        updated_at: chrono::Utc::now().to_rfc3339(),
        system_prompt,
        active_skills: skills,
        plan_state: PlanState::default(),
        messages: Vec::new(),
        provider_events: Vec::new(),
    }
}

pub fn user_message(content: &str) -> CanonicalMessage {
    CanonicalMessage {
        id: format!("usr_{}", uuid::Uuid::new_v4()),
        role: Role::User,
        content: content.to_string(),
        parts: Vec::new(),
        tool_calls: Vec::new(),
        tool_call_id: None,
        timestamp: chrono::Utc::now().to_rfc3339(),
        provider_entry: None,
    }
}

fn checkpoint_session(
    inner: &Arc<KernelInner>,
    task: &TaskRow,
    run: &RunRow,
    session: &CanonicalSession,
) {
    if let Ok(json_text) = serde_json::to_string(session) {
        let _ = inner.store.save_checkpoint(&run.id, &task.id, &json_text);
    }
}

pub fn truncate(text: &str, cap: usize) -> String {
    if text.len() <= cap {
        return text.to_string();
    }
    let mut end = cap;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}... [truncated {} bytes]", &text[..end], text.len() - end)
}

enum ApprovalOutcome {
    Approved,
    Denied(String),
    Cancelled,
}

enum LoopOutcome {
    Continue,
    Cancelled,
    Attention(String, String),
}

/// Persist approval, park without holding locks, wait for decision.
#[allow(clippy::too_many_arguments)]
async fn request_approval_and_park(
    inner: &Arc<KernelInner>,
    task: &TaskRow,
    run: &RunRow,
    tool_call_id: Option<&str>,
    kind: &str,
    summary: &str,
    detail: Value,
    scope: &GrantScope,
    cancel: &CancelToken,
) -> Result<ApprovalOutcome> {
    let store = &inner.store;
    // Reuse an existing pending approval for this tool call (restart).
    let existing = tool_call_id.and_then(|tc| {
        store
            .get_tool_call(tc)
            .ok()
            .flatten()
            .and_then(|row| row.approval_id)
            .and_then(|aid| store.get_approval(&aid).ok().flatten())
    });
    let approval = match existing {
        Some(a) => a,
        None => {
            let expires = now_ms() + (inner.config.approval_timeout_secs * 1000) as i64;
            store.create_approval(
                &task.id,
                &run.id,
                tool_call_id,
                kind,
                summary,
                detail,
                scope,
                Some(expires),
            )?
        }
    };
    if let Some(tc) = tool_call_id {
        let _ = store.update_tool_call(
            tc,
            "awaiting_approval",
            Some(&approval.id),
            None,
            &task.id,
            &run.id,
            None,
            json!({}),
        );
    }
    let _ = store.transition_run(
        &run.id,
        "waiting_approval",
        "kernel",
        "approval required",
        json!({"approval_id": approval.id}),
    );
    park_for_approval(inner, &approval.id, cancel).await
}

async fn park_for_approval(
    inner: &Arc<KernelInner>,
    approval_id: &str,
    cancel: &CancelToken,
) -> Result<ApprovalOutcome> {
    loop {
        if cancel.is_cancelled() {
            return Ok(ApprovalOutcome::Cancelled);
        }
        let approval = inner
            .store
            .get_approval(approval_id)?
            .ok_or_else(|| anyhow!("approval {approval_id} disappeared"))?;
        match approval.status.as_str() {
            "approved" => return Ok(ApprovalOutcome::Approved),
            "denied" => {
                return Ok(ApprovalOutcome::Denied(
                    approval
                        .decision_note
                        .unwrap_or_else(|| "denied by human".to_string()),
                ))
            }
            "expired" => return Ok(ApprovalOutcome::Denied("approval expired".to_string())),
            "cancelled" => return Ok(ApprovalOutcome::Cancelled),
            _ => {}
        }
        if let Some(exp) = approval.expires_at_ms {
            if exp <= now_ms() {
                // Decide-path also expires; record expiry here so the
                // agent gets an approval-expired result (spec §7.10).
                let _ = inner.store.decide_approval(
                    approval_id,
                    false,
                    "kernel",
                    Some("expired"),
                    None,
                    "once",
                    None,
                );
                return Ok(ApprovalOutcome::Denied("approval expired".to_string()));
            }
        }
        tokio::select! {
            _ = inner.notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_millis(150)) => {}
            _ = cancel.cancelled() => return Ok(ApprovalOutcome::Cancelled),
        }
    }
}

async fn handle_pending_tool_call(
    ctx: &mut RunContext,
    registry: &tools::registry::ToolRegistry,
) -> Result<Option<LoopOutcome>> {
    let pending: Vec<ToolCallRow> = ctx
        .inner
        .store
        .tool_calls_for_run(&ctx.run.id)
        .unwrap_or_default()
        .into_iter()
        .filter(|tc| tc.status == "awaiting_approval")
        .collect();
    for tc in pending {
        let args: Value = serde_json::from_str(&tc.arguments_json).unwrap_or(json!({}));
        let scope: GrantScope = tc
            .approval_id
            .as_deref()
            .and_then(|aid| ctx.inner.store.get_approval(aid).ok().flatten())
            .and_then(|a| serde_json::from_str(&a.requested_scope_json).ok())
            .unwrap_or_default();
        let outcome = request_approval_and_park(
            &ctx.inner,
            &ctx.task,
            &ctx.run,
            Some(&tc.id),
            "tool",
            &format!("{} (resumed approval)", tc.tool_name),
            json!({"tool_name": tc.tool_name, "arguments": args}),
            &scope,
            &ctx.cancel,
        )
        .await?;
        let _ = ctx.inner.store.transition_run(
            &ctx.run.id,
            "running",
            "kernel",
            "approval decided",
            json!({}),
        );
        match outcome {
            ApprovalOutcome::Approved => {
                execute_tool_call(ctx, registry, &tc, &args).await?;
            }
            ApprovalOutcome::Denied(reason) => {
                deny_tool_call(ctx, &tc, &reason);
            }
            ApprovalOutcome::Cancelled => return Ok(Some(LoopOutcome::Cancelled)),
        }
    }
    Ok(None)
}

fn deny_tool_call(ctx: &mut RunContext, tc: &ToolCallRow, reason: &str) {
    let result = ToolExecutionResult::error(format!(
        "User denied execution of '{}': {}",
        tc.tool_name, reason
    ));
    let _ = ctx.inner.store.update_tool_call(
        &tc.id,
        "denied",
        None,
        Some(&serde_json::to_value(&result).unwrap_or(json!({}))),
        &ctx.task.id,
        &ctx.run.id,
        Some("tool.denied"),
        json!({"tool_call_id": tc.id, "tool_name": tc.tool_name, "reason": reason}),
    );
    ctx.session.messages.push(tool_message(
        tc.provider_tool_call_id.as_deref().unwrap_or(&tc.id),
        &result.output,
    ));
    checkpoint_session(&ctx.inner, &ctx.task, &ctx.run, &ctx.session);
}

fn tool_message(tool_call_id: &str, content: &str) -> CanonicalMessage {
    CanonicalMessage {
        id: format!("tool_{}", uuid::Uuid::new_v4()),
        role: Role::Tool,
        content: content.to_string(),
        parts: Vec::new(),
        tool_calls: Vec::new(),
        tool_call_id: Some(tool_call_id.to_string()),
        timestamp: chrono::Utc::now().to_rfc3339(),
        provider_entry: None,
    }
}

fn budget_for(task: &TaskRow) -> Budget {
    serde_json::from_str(&task.budget_json).unwrap_or_default()
}

fn routing_constraints(task: &TaskRow, budget: &Budget, usage: &Usage) -> RoutingConstraints {
    let routing: Value = serde_json::from_str(&task.routing_json).unwrap_or(json!({}));
    let mut constraints = RoutingConstraints {
        requires_tools: true,
        priority: InferencePriority::Dev,
        ..RoutingConstraints::default()
    };
    if let Some(tier) = routing.get("minimum_tier").and_then(|v| v.as_str()) {
        constraints.minimum_tier = match tier {
            "weak" => Some(CapabilityTier::Weak),
            "standard" => Some(CapabilityTier::Standard),
            "strong" => Some(CapabilityTier::Strong),
            _ => None,
        };
    }
    // Unknown pricing is rejected under a cost cap unless the
    // task explicitly allows it (spec §7.4); never default-allow.
    constraints.allow_unknown_cost = routing
        .get("allow_unknown_cost")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    constraints.pinned_entry = routing
        .get("pinned_entry")
        .or_else(|| routing.get("provider"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    constraints.pinned_model = routing
        .get("pinned_model")
        .or_else(|| routing.get("model"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    constraints.local_first = routing.get("local_first").and_then(|v| v.as_bool());
    let routing_cap = routing
        .get("max_estimated_cost_usd")
        .and_then(|v| v.as_f64());
    let budget_remaining = budget
        .max_estimated_cost_usd
        .map(|cap| (cap - usage.estimated_cost_usd).max(0.0));
    constraints.max_estimated_cost_usd = match (routing_cap, budget_remaining) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, b) => b,
    };
    constraints
}

fn tool_definitions(registry: &tools::registry::ToolRegistry) -> Vec<ToolDefinition> {
    let mut defs = registry.get_definitions();
    if !defs.iter().any(|d| d.name == "run_process") {
        defs.push(ToolDefinition {
            name: "run_process".to_string(),
            description: "Run a process by argv (no shell) inside the workspace. Background returns a process id.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "argv": {"type": "array", "items": {"type": "string"}},
                    "cwd": {"type": "string"},
                    "env": {"type": "object"},
                    "timeout_secs": {"type": "integer"},
                    "background": {"type": "boolean"},
                    "required_for_completion": {"type": "boolean"},
                    "stdin": {"type": "string"}
                },
                "required": ["argv"]
            }),
        });
    }
    if !defs.iter().any(|d| d.name == "process_control") {
        defs.push(ToolDefinition {
            name: "process_control".to_string(),
            description:
                "Poll, read output, send stdin, wait for, or kill a managed background process."
                    .to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "process_id": {"type": "string"},
                    "action": {"type": "string", "enum": ["poll", "read", "stdin", "wait", "kill"]},
                    "data": {"type": "string"},
                    "timeout_secs": {"type": "integer"}
                },
                "required": ["process_id", "action"]
            }),
        });
    }
    defs.sort_by(|a, b| a.name.cmp(&b.name));
    defs
}

async fn run_agent_loop(
    ctx: &mut RunContext,
    registry: &tools::registry::ToolRegistry,
) -> Result<()> {
    let budget = budget_for(&ctx.task);
    let verification_specs: Vec<VerificationSpec> =
        serde_json::from_str(&ctx.task.verification_json).unwrap_or_default();
    let mut repair_loops_used = 0usize;
    let mut final_summary = String::new();

    'outer: loop {
        // ---- model/tool loop until agent claims completion ----
        loop {
            if ctx.cancel.is_cancelled() || cancel_requested(ctx) {
                return finish_cancelled_ctx(ctx);
            }
            drain_queued_messages(ctx);
            if let Some(reason) = budget_exhausted(ctx, &budget) {
                return finish_attention_ctx(ctx, "budget_exhausted", &reason);
            }
            ctx.usage.model_steps += 1;
            let mut inference = InferenceRequest::new(
                ctx.task.source_kind.clone(),
                ctx.session.system_prompt.clone(),
                ctx.session.messages.clone(),
            );
            inference.turn_kind = InferenceTurnKind::AgentStep;
            inference.task_id = Some(ctx.task.id.clone());
            inference.run_id = Some(ctx.run.id.clone());
            inference.tools = tool_definitions(registry);
            inference.cancel = ctx.cancel.clone();
            inference.constraints = routing_constraints(&ctx.task, &budget, &ctx.usage);
            let request_id = inference.request_id.clone();
            let _ = ctx.inner.store.append_event(
                Some(&ctx.task.id),
                Some(&ctx.run.id),
                "inference.started",
                "kernel",
                json!({"request_id": request_id, "step": ctx.usage.model_steps}),
            );
            let routed = match ctx.inner.router.infer(inference).await {
                Ok(routed) => routed,
                Err(e) => {
                    for attempt in &e.attempts {
                        record_attempt(ctx, &request_id, attempt);
                    }
                    let _ = ctx.inner.store.append_event(
                        Some(&ctx.task.id),
                        Some(&ctx.run.id),
                        "inference.failed",
                        "router",
                        json!({"request_id": request_id, "message": truncate(&e.message, 1000), "cancelled": e.cancelled}),
                    );
                    if e.cancelled || ctx.cancel.is_cancelled() {
                        return finish_cancelled_ctx(ctx);
                    }
                    return finish_failed_ctx(ctx, "routing", &truncate(&e.message, 2000));
                }
            };
            for attempt in &routed.attempts {
                record_attempt(ctx, &request_id, attempt);
                if let Some(cost) = attempt.estimated_cost_usd {
                    if attempt.outcome == router::service::AttemptOutcome::Succeeded {
                        ctx.usage.estimated_cost_usd += cost;
                    }
                }
            }
            ctx.usage.input_tokens += routed.prompt_tokens;
            ctx.usage.output_tokens += routed.completion_tokens;
            if let Some(compaction) = &routed.compaction {
                let _ = ctx.inner.store.append_event(
                    Some(&ctx.task.id),
                    Some(&ctx.run.id),
                    "context.compacted",
                    "router",
                    json!({
                        "original_message_count": compaction.original_message_count,
                        "derived_message_count": compaction.derived_message_count,
                        "estimated_tokens_before": compaction.estimated_tokens_before,
                        "estimated_tokens_after": compaction.estimated_tokens_after,
                    }),
                );
            }
            let _ = ctx.inner.store.append_event(
                Some(&ctx.task.id),
                Some(&ctx.run.id),
                "inference.finished",
                "router",
                json!({
                    "request_id": request_id,
                    "provider_entry": routed.provider_entry,
                    "model": routed.model,
                    "key_alias": routed.key_alias,
                    "prompt_tokens": routed.prompt_tokens,
                    "completion_tokens": routed.completion_tokens,
                }),
            );
            let completion = routed.response.clone();
            ctx.session.messages.push(CanonicalMessage {
                id: format!("ast_{}", uuid::Uuid::new_v4()),
                role: Role::Assistant,
                content: completion.content.clone(),
                parts: Vec::new(),
                tool_calls: completion.tool_calls.clone(),
                tool_call_id: None,
                timestamp: chrono::Utc::now().to_rfc3339(),
                provider_entry: Some(routed.provider_entry.clone()),
            });
            let _ = ctx.inner.store.append_event(
                Some(&ctx.task.id),
                Some(&ctx.run.id),
                "message.assistant",
                "agent",
                json!({
                    "provider_entry": routed.provider_entry,
                    "model": routed.model,
                    "content": truncate(&completion.content, 8000),
                    "tool_calls": completion.tool_calls.iter().map(|tc| json!({"id": tc.id, "name": tc.name})).collect::<Vec<_>>(),
                }),
            );
            checkpoint_session(&ctx.inner, &ctx.task, &ctx.run, &ctx.session);

            if completion.tool_calls.is_empty() {
                final_summary = completion.content.clone();
                break;
            }
            for tc in &completion.tool_calls {
                if ctx.cancel.is_cancelled() || cancel_requested(ctx) {
                    return finish_cancelled_ctx(ctx);
                }
                if ctx.usage.tool_calls >= budget.max_tool_calls {
                    return finish_attention_ctx(
                        ctx,
                        "budget_exhausted",
                        &format!("tool call budget {} exhausted", budget.max_tool_calls),
                    );
                }
                ctx.usage.tool_calls += 1;
                match handle_tool_call(ctx, registry, tc).await? {
                    LoopOutcome::Continue => {}
                    LoopOutcome::Cancelled => return finish_cancelled_ctx(ctx),
                    LoopOutcome::Attention(kind, detail) => {
                        return finish_attention_ctx(ctx, &kind, &detail)
                    }
                }
            }
        }

        // ---- verification ----
        if verification_specs.is_empty() {
            let summary = if final_summary.is_empty() {
                "completed; verification was not declared".to_string()
            } else {
                format!("{}\n\n(verification was not declared)", final_summary)
            };
            return finish_terminal(ctx, "succeeded_unverified", &summary);
        }
        let _ = ctx.inner.store.transition_run(
            &ctx.run.id,
            "verifying",
            "kernel",
            "agent claimed completion",
            json!({}),
        );
        let mut required_failures: Vec<String> = Vec::new();
        let mut infra_failure: Option<String> = None;
        for spec in &verification_specs {
            match run_verification(ctx, spec).await {
                Ok((passed, summary)) => {
                    if !passed && spec.required {
                        required_failures.push(format!("{}: {}", spec.name, summary));
                    }
                }
                Err(e) => {
                    infra_failure = Some(format!("{}: {:#}", spec.name, e));
                }
            }
            if ctx.cancel.is_cancelled() || cancel_requested(ctx) {
                return finish_cancelled_ctx(ctx);
            }
        }
        if let Some(detail) = infra_failure {
            return finish_attention_ctx(ctx, "verification_infrastructure", &detail);
        }
        if required_failures.is_empty() {
            return finish_terminal(ctx, "succeeded_verified", &final_summary);
        }
        if repair_loops_used < ctx.inner.config.verification_repair_loops {
            repair_loops_used += 1;
            let _ = ctx.inner.store.transition_run(
                &ctx.run.id,
                "running",
                "kernel",
                "verification repair loop",
                json!({}),
            );
            ctx.session.messages.push(user_message(&format!(
                "Required verification failed. Fix the problem and finish again.\n{}",
                required_failures.join("\n")
            )));
            checkpoint_session(&ctx.inner, &ctx.task, &ctx.run, &ctx.session);
            continue 'outer;
        }
        return finish_terminal(
            ctx,
            "failed_verification",
            &format!(
                "{}\n\nRequired verification failed: {}",
                final_summary,
                required_failures.join("; ")
            ),
        );
    }
}

fn record_attempt(ctx: &RunContext, request_id: &str, attempt: &router::service::InferenceAttempt) {
    let _ = ctx.inner.store.append_event(
        Some(&ctx.task.id),
        Some(&ctx.run.id),
        "inference.attempt",
        "router",
        json!({
            "request_id": request_id,
            "attempt_index": attempt.attempt_index,
            "provider_entry": attempt.provider_entry,
            "model": attempt.model,
            "key_alias": attempt.key_alias,
            "outcome": format!("{:?}", attempt.outcome),
            "event_kind": attempt.event_kind,
            "detail": truncate(&attempt.detail, 500),
            "prompt_tokens": attempt.prompt_tokens,
            "completion_tokens": attempt.completion_tokens,
            "estimated_cost_usd": attempt.estimated_cost_usd,
        }),
    );
}

fn cancel_requested(ctx: &RunContext) -> bool {
    ctx.inner
        .store
        .get_run(&ctx.run.id)
        .ok()
        .flatten()
        .map(|r| r.cancel_requested)
        .unwrap_or(false)
}

fn drain_queued_messages(ctx: &mut RunContext) {
    if let Ok(events) = ctx
        .inner
        .store
        .events_after(ctx.last_message_seq, Some(&ctx.run.id), 200)
    {
        for event in events {
            ctx.last_message_seq = event.seq;
            if event.kind == "message.user"
                && event.payload.get("queued").and_then(|v| v.as_bool()) == Some(true)
            {
                if let Some(content) = event.payload.get("content").and_then(|v| v.as_str()) {
                    ctx.session.messages.push(user_message(content));
                }
            }
        }
    }
}

fn budget_exhausted(ctx: &RunContext, budget: &Budget) -> Option<String> {
    if ctx.usage.model_steps >= budget.max_model_steps {
        return Some(format!(
            "model step budget {} exhausted",
            budget.max_model_steps
        ));
    }
    if ctx.started.elapsed().as_secs() >= budget.max_wall_secs {
        return Some(format!("wall budget {}s exhausted", budget.max_wall_secs));
    }
    if let Some(cap) = budget.max_estimated_cost_usd {
        if ctx.usage.estimated_cost_usd > cap {
            return Some(format!(
                "estimated cost budget ${:.2} exceeded (${:.2} used)",
                cap, ctx.usage.estimated_cost_usd
            ));
        }
    }
    if let Some(cap) = budget.max_input_tokens {
        if ctx.usage.input_tokens > cap {
            return Some(format!("input token budget {} exceeded", cap));
        }
    }
    if let Some(cap) = budget.max_output_tokens {
        if ctx.usage.output_tokens > cap {
            return Some(format!("output token budget {} exceeded", cap));
        }
    }
    None
}

async fn handle_tool_call(
    ctx: &mut RunContext,
    registry: &tools::registry::ToolRegistry,
    tc: &agy_session::models::ToolCall,
) -> Result<LoopOutcome> {
    let knowledge = ToolKnowledge {
        known: registry.has_tool(&tc.name)
            || matches!(tc.name.as_str(), "run_process" | "process_control"),
        declared_risk: policy::builtin_risk(&tc.name),
    };
    let decision = policy::classify(
        &tc.name,
        &tc.arguments_json,
        &ctx.workspace,
        ctx.mode,
        &knowledge,
    );
    let risk_class = match &decision {
        PolicyDecision::NeedsApproval { risk_class, .. } => risk_class.clone(),
        _ => knowledge.declared_risk.unwrap_or("unknown").to_string(),
    };
    let row = ctx.inner.store.create_tool_call(
        &ctx.run.id,
        &ctx.task.id,
        Some(&tc.id),
        &tc.name,
        &tc.arguments_json,
        &risk_class,
    )?;
    checkpoint_session(&ctx.inner, &ctx.task, &ctx.run, &ctx.session);
    match decision {
        PolicyDecision::Allow => {
            execute_tool_call(ctx, registry, &row, &tc.arguments_json).await?;
            Ok(LoopOutcome::Continue)
        }
        PolicyDecision::Deny(reason) => {
            deny_tool_call(ctx, &row, &reason);
            Ok(LoopOutcome::Continue)
        }
        PolicyDecision::NeedsApproval {
            summary,
            risk_class,
            scope,
        } => {
            let grants = ctx
                .inner
                .store
                .grants_for(&ctx.task.id, &ctx.run.id)
                .unwrap_or_default();
            if policy::grant_covers(&grants, &scope, now_ms()) {
                execute_tool_call(ctx, registry, &row, &tc.arguments_json).await?;
                return Ok(LoopOutcome::Continue);
            }
            let detail = json!({
                "tool_name": tc.name,
                "arguments": tc.arguments_json,
                "risk_class": risk_class,
                "diff_preview": tools::diff::preview_tool_diff(&tc.name, &tc.arguments_json, &ctx.workspace),
            });
            let outcome = request_approval_and_park(
                &ctx.inner,
                &ctx.task,
                &ctx.run,
                Some(&row.id),
                "tool",
                &summary,
                detail,
                &scope,
                &ctx.cancel,
            )
            .await?;
            let _ = ctx.inner.store.transition_run(
                &ctx.run.id,
                "running",
                "kernel",
                "approval decided",
                json!({}),
            );
            match outcome {
                ApprovalOutcome::Approved => {
                    execute_tool_call(ctx, registry, &row, &tc.arguments_json).await?;
                    Ok(LoopOutcome::Continue)
                }
                ApprovalOutcome::Denied(reason) => {
                    deny_tool_call(ctx, &row, &reason);
                    Ok(LoopOutcome::Continue)
                }
                ApprovalOutcome::Cancelled => Ok(LoopOutcome::Cancelled),
            }
        }
    }
}

async fn execute_tool_call(
    ctx: &mut RunContext,
    registry: &tools::registry::ToolRegistry,
    row: &ToolCallRow,
    args: &Value,
) -> Result<()> {
    let started = now_ms();
    let _ = ctx.inner.store.update_tool_call(
        &row.id,
        "running",
        None,
        None,
        &ctx.task.id,
        &ctx.run.id,
        Some("tool.started"),
        json!({"tool_call_id": row.id, "tool_name": row.tool_name}),
    );
    let mut result = dispatch_tool(ctx, registry, row, args).await;
    result.started_at_ms = started;
    result.finished_at_ms = now_ms();
    // Bound model-visible output; full output to artifact.
    let cap = ctx.inner.config.model_output_cap_bytes;
    if result.output.len() > cap {
        if let Ok(artifact) = ctx.inner.store.create_artifact(
            Some(&ctx.task.id),
            Some(&ctx.run.id),
            "tool_output",
            "text/plain",
            result.output.as_bytes(),
            Some(&format!("full output of {}", row.tool_name)),
            json!({"tool_call_id": row.id}),
        ) {
            result.artifacts.push(artifact.id.clone());
            result.output = format!(
                "{}\n\n[output truncated at {} bytes; full output artifact {} ({} bytes)]",
                truncate(&result.output, cap),
                cap,
                artifact.id,
                artifact.byte_len
            );
            result.truncated = true;
        }
    }
    if matches!(row.tool_name.as_str(), "write_file" | "patch_file") && result.success {
        if let Some(path) = args.get("path").and_then(|v| v.as_str()) {
            let resolved = policy::resolve_tool_path(&ctx.workspace, path);
            result.changed_files.push(resolved.clone());
            if let Ok(rel) = resolved.strip_prefix(&ctx.workspace) {
                let pb = rel.to_path_buf();
                if !ctx.session.plan_state.touched_files.contains(&pb) {
                    ctx.session.plan_state.touched_files.push(pb);
                }
            }
        }
    }
    let status = if result.success {
        "succeeded"
    } else {
        "failed"
    };
    let _ = ctx.inner.store.update_tool_call(
        &row.id,
        status,
        None,
        Some(&serde_json::to_value(&result).unwrap_or(json!({}))),
        &ctx.task.id,
        &ctx.run.id,
        Some("tool.finished"),
        json!({
            "tool_call_id": row.id,
            "tool_name": row.tool_name,
            "success": result.success,
            "summary": truncate(&result.summary, 500),
            "exit_code": result.exit_code,
            "changed_files": result.changed_files.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            "artifacts": result.artifacts,
            "truncated": result.truncated,
        }),
    );
    ctx.session.messages.push(tool_message(
        row.provider_tool_call_id.as_deref().unwrap_or(&row.id),
        &result.output,
    ));
    checkpoint_session(&ctx.inner, &ctx.task, &ctx.run, &ctx.session);
    Ok(())
}

async fn dispatch_tool(
    ctx: &RunContext,
    registry: &tools::registry::ToolRegistry,
    row: &ToolCallRow,
    args: &Value,
) -> ToolExecutionResult {
    match row.tool_name.as_str() {
        "run_process" | "run_shell" => run_process_tool(ctx, row, args).await,
        "process_control" => process_control_tool(ctx, args).await,
        _ => {
            let grants = ctx
                .inner
                .store
                .grants_for(&ctx.task.id, &ctx.run.id)
                .unwrap_or_default()
                .into_iter()
                .filter(|g| g.is_active(now_ms()))
                .map(|g| g.scope)
                .collect();
            let store = ctx.inner.store.clone();
            let (tid, rid) = (ctx.task.id.clone(), ctx.run.id.clone());
            let artifact_sink: tools::definition::ArtifactSink =
                Arc::new(move |kind: &str, media: &str, bytes: &[u8]| {
                    store
                        .create_artifact(
                            Some(&tid),
                            Some(&rid),
                            kind,
                            media,
                            bytes,
                            None,
                            json!({}),
                        )
                        .map(|a| a.id)
                        .map_err(|e| e.to_string())
                });
            let tool_ctx = ToolContext {
                task_id: ctx.task.id.clone(),
                run_id: ctx.run.id.clone(),
                workspace_root: ctx.workspace.clone(),
                workspace_mode: ctx.mode.as_str().to_string(),
                grants,
                cancel: ctx.cancel.clone(),
                artifact_sink: Some(artifact_sink),
                event_sink: None,
            };
            registry
                .execute_ctx(&row.tool_name, args.clone(), &tool_ctx)
                .await
        }
    }
}

fn process_spec_from_args(
    ctx: &RunContext,
    tool_name: &str,
    args: &Value,
    purpose: &str,
    tool_call_id: Option<&str>,
) -> std::result::Result<SpawnSpec, String> {
    let cwd_raw = args.get("cwd").and_then(|v| v.as_str()).unwrap_or(".");
    let cwd = policy::resolve_tool_path(&ctx.workspace, cwd_raw);
    if !policy::path_inside(&ctx.workspace, &cwd) {
        return Err(format!("cwd {} is outside the run workspace", cwd_raw));
    }
    let env: HashMap<String, String> = args
        .get("env")
        .and_then(|v| v.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let background = args
        .get("background")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if tool_name == "run_process" {
        let argv: Vec<String> = args
            .get("argv")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        if argv.is_empty() {
            return Err("run_process requires a non-empty argv array".to_string());
        }
        Ok(SpawnSpec {
            argv: Some(argv),
            shell_command: None,
            shell_selection: "auto".to_string(),
            cwd,
            env,
            stdin_data: args
                .get("stdin")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            background,
            purpose: purpose.to_string(),
            required_for_completion: args
                .get("required_for_completion")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            keep_alive_after_run: args
                .get("keep_alive_after_run")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            tool_call_id: tool_call_id.map(|s| s.to_string()),
        })
    } else {
        let command = args
            .get("command")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "run_shell requires a command".to_string())?
            .to_string();
        Ok(SpawnSpec {
            argv: None,
            shell_command: Some(command),
            shell_selection: args
                .get("shell")
                .and_then(|v| v.as_str())
                .unwrap_or("auto")
                .to_string(),
            cwd,
            env,
            stdin_data: args
                .get("stdin")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            background,
            purpose: purpose.to_string(),
            required_for_completion: args
                .get("required_for_completion")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            keep_alive_after_run: args
                .get("keep_alive_after_run")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            tool_call_id: tool_call_id.map(|s| s.to_string()),
        })
    }
}

async fn run_process_tool(
    ctx: &RunContext,
    row: &ToolCallRow,
    args: &Value,
) -> ToolExecutionResult {
    let spec = match process_spec_from_args(ctx, &row.tool_name, args, "tool", Some(&row.id)) {
        Ok(spec) => spec,
        Err(e) => return ToolExecutionResult::error(e),
    };
    let background = spec.background;
    let process_id = match ctx
        .inner
        .processes
        .spawn(&ctx.task.id, &ctx.run.id, spec)
        .await
    {
        Ok(id) => id,
        Err(e) => return ToolExecutionResult::error(format!("{e:#}")),
    };
    checkpoint_session(&ctx.inner, &ctx.task, &ctx.run, &ctx.session);
    if background {
        let mut result = ToolExecutionResult::success(format!(
            "background process started: {}\nUse process_control with action poll/read/wait/kill.",
            process_id
        ));
        result.summary = format!("background process {}", process_id);
        return result;
    }
    let timeout_secs = args
        .get("timeout_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(600);
    match ctx
        .inner
        .processes
        .wait(
            &process_id,
            Some(Duration::from_secs(timeout_secs)),
            Some(ctx.cancel.clone()),
        )
        .await
    {
        Ok(outcome) => outcome_to_result(&outcome),
        Err(e) => ToolExecutionResult::error(format!("{e:#}")),
    }
}

fn outcome_to_result(outcome: &crate::process::ProcessOutcome) -> ToolExecutionResult {
    let mut parts = Vec::new();
    if !outcome.stdout.trim().is_empty() {
        parts.push(outcome.stdout.trim_end().to_string());
    }
    if !outcome.stderr.trim().is_empty() {
        parts.push(format!("[STDERR]\n{}", outcome.stderr.trim_end()));
    }
    if outcome.timed_out {
        parts.push("[process timed out and was killed]".to_string());
    }
    if outcome.cancelled {
        parts.push("[process cancelled and was killed]".to_string());
    }
    parts.push(format!(
        "[Process {} exited with code {}]",
        outcome.process_id,
        outcome
            .exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unknown".into())
    ));
    let success = outcome.exit_code == Some(0) && !outcome.timed_out && !outcome.cancelled;
    let mut result = if success {
        ToolExecutionResult::success(parts.join("\n\n"))
    } else {
        ToolExecutionResult::error(parts.join("\n\n"))
    };
    result.exit_code = outcome.exit_code;
    result.truncated = outcome.truncated;
    if let Some(id) = &outcome.stdout_artifact_id {
        result.artifacts.push(id.clone());
    }
    if let Some(id) = &outcome.stderr_artifact_id {
        result.artifacts.push(id.clone());
    }
    result
}

async fn process_control_tool(ctx: &RunContext, args: &Value) -> ToolExecutionResult {
    let process_id = match args.get("process_id").and_then(|v| v.as_str()) {
        Some(id) => id.to_string(),
        None => return ToolExecutionResult::error("process_control requires process_id"),
    };
    let action = args
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("poll");
    // A run may only control its own processes.
    match ctx.inner.store.get_process(&process_id) {
        Ok(Some(row)) if row.run_id == ctx.run.id => {}
        Ok(Some(_)) => {
            return ToolExecutionResult::error("process belongs to another run");
        }
        _ => return ToolExecutionResult::error(format!("process {} not found", process_id)),
    }
    match action {
        "poll" | "read" => match ctx.inner.processes.poll(&process_id) {
            Ok(value) => ToolExecutionResult::success(value.to_string()),
            Err(e) => ToolExecutionResult::error(format!("{e:#}")),
        },
        "stdin" => {
            let data = args.get("data").and_then(|v| v.as_str()).unwrap_or("");
            match ctx.inner.processes.write_stdin(&process_id, data).await {
                Ok(()) => ToolExecutionResult::success("stdin written"),
                Err(e) => ToolExecutionResult::error(format!("{e:#}")),
            }
        }
        "wait" => {
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(600);
            match ctx
                .inner
                .processes
                .wait(
                    &process_id,
                    Some(Duration::from_secs(timeout_secs)),
                    Some(ctx.cancel.clone()),
                )
                .await
            {
                Ok(outcome) => outcome_to_result(&outcome),
                Err(e) => ToolExecutionResult::error(format!("{e:#}")),
            }
        }
        "kill" => match ctx.inner.processes.kill(&process_id).await {
            Ok(value) => ToolExecutionResult::success(value.to_string()),
            Err(e) => ToolExecutionResult::error(format!("{e:#}")),
        },
        other => ToolExecutionResult::error(format!("unknown process_control action '{}'", other)),
    }
}

async fn run_verification(ctx: &mut RunContext, spec: &VerificationSpec) -> Result<(bool, String)> {
    let row = ctx.inner.store.create_verification(
        &ctx.task.id,
        &ctx.run.id,
        &spec.name,
        spec.required,
    )?;
    let args = if !spec.argv.is_empty() {
        json!({"argv": spec.argv, "cwd": spec.cwd, "timeout_secs": spec.timeout_secs})
    } else if let Some(shell) = &spec.shell {
        json!({"command": shell, "cwd": spec.cwd, "timeout_secs": spec.timeout_secs})
    } else {
        let summary = "verification spec has neither argv nor shell".to_string();
        let _ = ctx.inner.store.finish_verification(
            &row.id,
            &ctx.task.id,
            &ctx.run.id,
            "infrastructure_error",
            None,
            None,
            &summary,
        );
        return Err(anyhow!(summary));
    };
    let tool_name = if !spec.argv.is_empty() {
        "run_process"
    } else {
        "run_shell"
    };
    let spawn_spec = process_spec_from_args(ctx, tool_name, &args, "verification", None)
        .map_err(|e| anyhow!(e))?;
    let process_id = match ctx
        .inner
        .processes
        .spawn(&ctx.task.id, &ctx.run.id, spawn_spec)
        .await
    {
        Ok(id) => id,
        Err(e) => {
            let summary = format!("verification could not start: {e:#}");
            let _ = ctx.inner.store.finish_verification(
                &row.id,
                &ctx.task.id,
                &ctx.run.id,
                "infrastructure_error",
                None,
                None,
                &summary,
            );
            return Err(anyhow!(summary));
        }
    };
    let outcome = ctx
        .inner
        .processes
        .wait(
            &process_id,
            Some(Duration::from_secs(spec.timeout_secs)),
            Some(ctx.cancel.clone()),
        )
        .await?;
    let passed = outcome.exit_code == Some(0) && !outcome.timed_out;
    let summary = format!(
        "exit_code={} timed_out={} stdout_artifact={:?} stderr_artifact={:?}\n{}",
        outcome
            .exit_code
            .map(|c| c.to_string())
            .unwrap_or_else(|| "unknown".into()),
        outcome.timed_out,
        outcome.stdout_artifact_id,
        outcome.stderr_artifact_id,
        truncate(&format!("{}\n{}", outcome.stdout, outcome.stderr), 2000)
    );
    let _ = ctx.inner.store.finish_verification(
        &row.id,
        &ctx.task.id,
        &ctx.run.id,
        if passed { "passed" } else { "failed" },
        Some(&process_id),
        outcome.stdout_artifact_id.as_deref(),
        &summary,
    );
    checkpoint_session(&ctx.inner, &ctx.task, &ctx.run, &ctx.session);
    Ok((passed, summary))
}

// ---- finishing ----

fn capture_diff_artifact(ctx: &RunContext) {
    let base = ctx
        .inner
        .store
        .get_run(&ctx.run.id)
        .ok()
        .flatten()
        .and_then(|r| r.base_commit)
        .or_else(|| ctx.task.base_commit.clone());
    let capture = worktree::capture_diff(
        &ctx.workspace,
        base.as_deref(),
        ctx.inner.config.artifact_cap_bytes,
    );
    let summary_artifact = ctx.inner.store.create_artifact(
        Some(&ctx.task.id),
        Some(&ctx.run.id),
        "diff_summary",
        "application/json",
        capture.summary.to_string().as_bytes(),
        Some("diff summary"),
        json!({}),
    );
    let patch_artifact = if capture.patch.is_empty() {
        None
    } else {
        ctx.inner
            .store
            .create_artifact(
                Some(&ctx.task.id),
                Some(&ctx.run.id),
                "diff_patch",
                "text/x-diff",
                &capture.patch,
                Some("diff patch"),
                json!({}),
            )
            .ok()
    };
    let _ = ctx.inner.store.update_run_fields(
        &ctx.run.id,
        None,
        None,
        None,
        None,
        capture.head_commit.as_deref(),
        None,
        None,
        Some(&ctx.usage.to_json().to_string()),
    );
    let _ = ctx.inner.store.append_event(
        Some(&ctx.task.id),
        Some(&ctx.run.id),
        "diff.captured",
        "kernel",
        json!({
            "changed_files": capture.changed_files,
            "head_commit": capture.head_commit,
            "summary_artifact_id": summary_artifact.ok().map(|a| a.id),
            "patch_artifact_id": patch_artifact.map(|a| a.id),
        }),
    );
}

fn finish_terminal(ctx: &mut RunContext, status: &str, summary: &str) -> Result<()> {
    capture_diff_artifact(ctx);
    checkpoint_session(&ctx.inner, &ctx.task, &ctx.run, &ctx.session);
    let _ = ctx.inner.store.update_run_fields(
        &ctx.run.id,
        None,
        None,
        None,
        None,
        None,
        Some(&truncate(summary, 4000)),
        None,
        Some(&ctx.usage.to_json().to_string()),
    );
    let _ = ctx.inner.store.transition_run(
        &ctx.run.id,
        status,
        "kernel",
        "run finished",
        json!({"usage": ctx.usage.to_json()}),
    );
    ctx.inner.notify.notify_waiters();
    Ok(())
}

fn finish_failed_ctx(ctx: &mut RunContext, kind: &str, detail: &str) -> Result<()> {
    capture_diff_artifact(ctx);
    checkpoint_session(&ctx.inner, &ctx.task, &ctx.run, &ctx.session);
    let _ = ctx.inner.store.update_run_fields(
        &ctx.run.id,
        None,
        None,
        None,
        None,
        None,
        Some(&truncate(detail, 4000)),
        Some((kind, detail)),
        Some(&ctx.usage.to_json().to_string()),
    );
    let _ = ctx.inner.store.transition_run(
        &ctx.run.id,
        "failed",
        "kernel",
        detail,
        json!({"failure_kind": kind}),
    );
    ctx.inner.notify.notify_waiters();
    Ok(())
}

fn finish_attention_ctx(ctx: &mut RunContext, kind: &str, detail: &str) -> Result<()> {
    capture_diff_artifact(ctx);
    checkpoint_session(&ctx.inner, &ctx.task, &ctx.run, &ctx.session);
    let _ = ctx.inner.store.update_run_fields(
        &ctx.run.id,
        None,
        None,
        None,
        None,
        None,
        Some(&truncate(detail, 4000)),
        Some((kind, detail)),
        Some(&ctx.usage.to_json().to_string()),
    );
    let _ = ctx.inner.store.transition_run(
        &ctx.run.id,
        "needs_attention",
        "kernel",
        detail,
        json!({"failure_kind": kind, "resumable": true}),
    );
    ctx.inner.notify.notify_waiters();
    Ok(())
}

fn finish_attention(
    inner: &Arc<KernelInner>,
    task: &TaskRow,
    run: &RunRow,
    kind: &str,
    detail: &str,
) -> Result<()> {
    let _ = inner.store.update_run_fields(
        &run.id,
        None,
        None,
        None,
        None,
        None,
        Some(&truncate(detail, 4000)),
        Some((kind, detail)),
        None,
    );
    let _ = inner.store.transition_run(
        &run.id,
        "needs_attention",
        "kernel",
        detail,
        json!({"failure_kind": kind, "resumable": true}),
    );
    inner.notify.notify_waiters();
    let _ = task;
    Ok(())
}

fn finish_cancelled_ctx(ctx: &mut RunContext) -> Result<()> {
    let inner = ctx.inner.clone();
    let task = ctx.task.clone();
    let run = ctx.run.clone();
    finish_cancelled(&inner, &task, &run, Some(ctx))
}

fn finish_cancelled(
    inner: &Arc<KernelInner>,
    task: &TaskRow,
    run: &RunRow,
    ctx: Option<&mut RunContext>,
) -> Result<()> {
    // Synchronous wrapper: kill processes in background, transition
    // now. Process rows finalize via their monitors.
    let processes = inner.processes.clone();
    let run_id = run.id.clone();
    tokio::spawn(async move {
        processes.kill_run_processes(&run_id).await;
    });
    if let Some(ctx) = ctx {
        capture_diff_artifact(ctx);
        checkpoint_session(&ctx.inner, &ctx.task, &ctx.run, &ctx.session);
        let _ = ctx.inner.store.update_run_fields(
            &ctx.run.id,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&ctx.usage.to_json().to_string()),
        );
    }
    let _ = inner
        .store
        .transition_run(&run.id, "cancelled", "kernel", "cancelled", json!({}));
    inner.notify.notify_waiters();
    let _ = task;
    Ok(())
}
