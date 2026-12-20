//! Scheduler and run executor (spec §7.5, §7.7, §7.11).
//! Waiting-approval runs park without consuming a scheduler slot;
//! every message/tool/approval/process/verification transition is
//! checkpointed and evented before the loop moves on.
//!
//! Defaults recorded for the slice-1 review fix batch:
//! - Budgets are durable per task across runs: usage (steps,
//!   tools, tokens, cost, wall) is seeded from the task's prior
//!   runs on resume/retry and persisted at every checkpoint, so a
//!   crash/resume cycle cannot reset spend against the cap.
//! - The wall budget is enforced in flight: inference gets a
//!   deadline from remaining wall, and process/verification
//!   timeouts are capped at remaining wall.
//! - Approval park time does NOT count against the wall budget:
//!   the wall clock pauses while parked for a human decision.
//! - Verification in read-only mode requires approval or an
//!   explicit task-declared grant; write-risk verification is
//!   never a silent bypass in any mode.
//! - Agent-proposed verification is recorded as a proposal
//!   event/artifact and never replaces required verification.
//! - `keep_alive_after_run` requires approval/grant, else forced
//!   false. `process_control kill` of the run's own background
//!   process is allowed without human approval; killing another
//!   run's process stays gated (and denied at dispatch).
//! - Workspace MCP servers are never loaded/spawned by kernel
//!   runs by default, in any mode including read-only (B1). Only
//!   an explicit grant naming server+command+args may spawn one,
//!   and the registry has no filtered loader yet, so kernel runs
//!   currently spawn none; an agent-planted
//!   `.agents/mcp_config.json` in a worktree cannot execute on
//!   resume.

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
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tools::definition::{ToolContext, ToolExecutionResult};

fn lease_ms(inner: &KernelInner) -> i64 {
    // Config is validated at build/parse (caps >= 1,
    // lease > heartbeat); no silent clamping here.
    (inner.config.lease_secs * 1000) as i64
}

pub(crate) async fn scheduler_loop(inner: Arc<KernelInner>) {
    loop {
        if inner.is_closed() {
            return;
        }
        // Reap finished executors.
        {
            let mut active = inner.active.lock().unwrap_or_else(|e| e.into_inner());
            active.retain(|_, handle| !handle.is_finished());
        }
        // Lease expiry under this boot with no live executor:
        // needs_attention, never a second executor for the same run.
        if let Ok(expired) = inner.store.expired_lease_runs(&inner.boot_id) {
            for run in expired {
                let is_active = executor_attached(
                    &inner.active.lock().unwrap_or_else(|e| e.into_inner()),
                    &run.id,
                );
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
        // Boot adoption of waiting-approval runs (restart path:
        // approval pending across boots, decision may already
        // exist). Adoption is admission (verdict 3): the run
        // re-acquires global + writing slots and adopts this
        // boot's worker/lease in one store transaction, or it
        // stays queued in waiting_approval until a slot frees.
        // Runs with a live executor are already attached and
        // parked; re-admitting them would hold a slot through
        // the park, so they are skipped.
        //
        // Already-approved waiting runs adopt AHEAD of new
        // claim (rereview2 verdict 7): they are ready to run,
        // and counting attached parked executors against their
        // adoption budget starved them behind fresh queued work
        // until approval expiry. Priority is enforced inside
        // the store claim/admission transactions, not by
        // skipping claim here (rereview3 verdict 4): a
        // bucket-admissible approved run reserves the next
        // global/bucket slot, while a bucket-blocked one
        // reserves nothing and unrelated claimable work
        // proceeds instead of head-of-line blocking.
        if let Ok(waiting) = inner.store.waiting_approval_runs() {
            let approved_ids: std::collections::HashSet<String> = inner
                .store
                .approved_waiting_approval_run_ids()
                .unwrap_or_default()
                .into_iter()
                .collect();
            // Adoption excess queues for still-pending runs:
            // waiting runs already attached count against the
            // pending-adoption budget, so a restart with more
            // waiting runs than max_concurrent_runs attaches
            // only that many parked executors.
            let attached_waiting = {
                let active = inner.active.lock().unwrap_or_else(|e| e.into_inner());
                waiting
                    .iter()
                    .filter(|run| executor_attached(&active, &run.id))
                    .count()
            };
            let mut adoption_budget = inner
                .config
                .max_concurrent_runs
                .saturating_sub(attached_waiting);
            // Approved first, then pending, each in waiting order.
            let ordered: Vec<&RunRow> = waiting
                .iter()
                .filter(|run| approved_ids.contains(&run.id))
                .chain(waiting.iter().filter(|run| !approved_ids.contains(&run.id)))
                .collect();
            for run in ordered {
                if inner.is_closed() {
                    return;
                }
                let approved = approved_ids.contains(&run.id);
                let attached = executor_attached(
                    &inner.active.lock().unwrap_or_else(|e| e.into_inner()),
                    &run.id,
                );
                if attached {
                    // Attached executor is in its own admission
                    // wait; the store reservation (above) holds
                    // its priority over claim while it is
                    // bucket-admissible.
                    continue;
                }
                if !approved && adoption_budget == 0 {
                    continue;
                }
                match inner.store.try_admit_run(
                    &run.id,
                    "preparing",
                    &format!("worker-{}", inner.boot_id),
                    &inner.boot_id,
                    lease_ms(&inner),
                    inner.config.max_concurrent_runs,
                    inner.config.max_concurrent_writing_runs_per_repo,
                    "boot adoption: waiting-approval run re-acquired admission",
                ) {
                    Ok(crate::store::Admission::Admitted(admitted)) => {
                        if !approved {
                            adoption_budget = adoption_budget.saturating_sub(1);
                        }
                        spawn_executor(&inner, admitted)
                    }
                    Ok(crate::store::Admission::Queued { .. }) => {}
                    Ok(
                        crate::store::Admission::Cancelled | crate::store::Admission::Terminal(_),
                    ) => {}
                    Err(e) => {
                        tracing::warn!(
                            "kernel adoption admission failed for {}: {}",
                            run.id,
                            inner.store.redactor().redact(&e.to_string())
                        )
                    }
                }
            }
        }
        // Claim queued runs up to capacity; the global cap and
        // approved-waiting reservation are checked inside the
        // claim transaction so they cannot race approval
        // re-entry admission. Waiting-approval runs do not
        // count against capacity.
        loop {
            if inner.is_closed() {
                break;
            }
            match inner.store.claim_next_run(
                &format!("worker-{}", inner.boot_id),
                &inner.boot_id,
                lease_ms(&inner),
                inner.config.max_concurrent_runs,
                inner.config.max_concurrent_writing_runs_per_repo,
            ) {
                Ok(Some(run)) => spawn_executor(&inner, run),
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!(
                        "kernel claim failed: {}",
                        inner.store.redactor().redact(&e.to_string())
                    );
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

/// Minimal catch_unwind future adapter: each poll runs under
/// `panic::catch_unwind`, so a panic in the executor future
/// surfaces as Err instead of unwinding the task.
struct CatchUnwind<F>(F);

impl<F: Future> Future for CatchUnwind<F> {
    type Output = std::result::Result<F::Output, Box<dyn std::any::Any + Send>>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        // SAFETY: we never move the inner future out of the pin.
        let inner = unsafe { self.map_unchecked_mut(|s| &mut s.0) };
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| inner.poll(cx))) {
            Ok(poll) => poll.map(Ok),
            Err(payload) => std::task::Poll::Ready(Err(payload)),
        }
    }
}

/// Run a future inline (no child task) catching panics so the
/// caller can turn them into needs_attention instead of
/// unwinding past cleanup (H8). Inline matters for shutdown:
/// aborting a wrapper task that merely awaits a child
/// JoinHandle resolves the wrapper immediately while the child
/// stays blocked in sync work, detaching a live executor past
/// the instance lock (verdict 2). With the executor future
/// inline, the tracked handle only resolves when the executor
/// actually dies.
async fn guarded<F>(fut: F) -> std::result::Result<F::Output, String>
where
    F: Future,
{
    match CatchUnwind(fut).await {
        Ok(output) => Ok(output),
        Err(payload) => {
            let detail = payload
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_string());
            Err(format!("executor panicked: {detail}"))
        }
    }
}

/// Whether an executor (or its heartbeat/cancel helper) for
/// this run is tracked in `active`.
fn executor_attached(
    active: &std::collections::HashMap<String, tokio::task::JoinHandle<()>>,
    run_id: &str,
) -> bool {
    active
        .keys()
        .any(|key| key == run_id || key.starts_with(&format!("{run_id}:")))
}

fn spawn_executor(inner: &Arc<KernelInner>, run: RunRow) {
    // Closed check + insert under the same lock shutdown
    // drains (verdict 7): checking before the lock let a spawn
    // insert after the drain, leaving a live untracked
    // executor past flock release.
    let mut active = inner.active.lock().unwrap_or_else(|e| e.into_inner());
    if inner.is_closed() {
        return;
    }
    if executor_attached(&active, &run.id) {
        return;
    }
    let inner_clone = inner.clone();
    let run_id = run.id.clone();
    let active_key = run_id.clone();
    let handle = tokio::spawn(async move {
        let inner_for_run = inner_clone.clone();
        let outcome = guarded(async move { execute_run(inner_for_run, run).await }).await;
        let failure = match outcome {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(format!("executor error: {e:#}")),
            Err(panic) => Some(panic),
        };
        if let Some(detail) = failure {
            tracing::warn!(
                "run {run_id} {}",
                inner_clone.store.redactor().redact(&detail)
            );
            // Kill non-keep-alive, non-required processes before
            // needs_attention so nothing writes after it;
            // required processes survive for settle/resume.
            inner_clone
                .processes
                .kill_run_processes_preserving_required(&run_id)
                .await;
            let _ = inner_clone.store.transition_run(
                &run_id,
                "needs_attention",
                "kernel",
                &detail,
                json!({"failure_kind": "executor_error", "resumable": true}),
            );
            inner_clone.notify.notify_waiters();
        }
        inner_clone
            .cancels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&run_id);
    });
    active.insert(active_key, handle);
}

/// Wall-budget clock. Approval park time is excluded: `pause`
/// banks the elapsed segment, `resume` starts a new one.
#[derive(Clone)]
struct WallClock {
    accumulated: Duration,
    segment_start: Option<Instant>,
}

impl WallClock {
    fn new(seeded_secs: u64) -> Self {
        Self {
            accumulated: Duration::from_secs(seeded_secs),
            segment_start: Some(Instant::now()),
        }
    }
    fn used(&self) -> Duration {
        self.accumulated
            + self
                .segment_start
                .map(|t| t.elapsed())
                .unwrap_or(Duration::ZERO)
    }
    fn pause(&mut self) {
        if let Some(start) = self.segment_start.take() {
            self.accumulated += start.elapsed();
        }
    }
    fn resume(&mut self) {
        if self.segment_start.is_none() {
            self.segment_start = Some(Instant::now());
        }
    }
    fn remaining(&self, budget: &Budget) -> Duration {
        Duration::from_secs(budget.max_wall_secs).saturating_sub(self.used())
    }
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
    wall: WallClock,
    last_message_seq: i64,
    delivered_message_seqs: HashSet<i64>,
    checkpoint_error: Option<String>,
    /// Decided scope of the existing-checkout prep approval
    /// for this run (seam 5), with its approval provenance:
    /// "once" covers benign write/shell in this checkout for
    /// this run only while that approval is still approved and
    /// unexpired; when the decision minted a grant, that grant
    /// must still be enforceable (revoke/expiry cards again,
    /// rereview2 verdict 4). A narrower decided scope covers
    /// only what it names.
    checkout_authorization: Option<CheckoutAuthorization>,
}

#[derive(Default, Clone)]
struct Usage {
    model_steps: u64,
    tool_calls: u64,
    input_tokens: u64,
    output_tokens: u64,
    estimated_cost_usd: f64,
    wall_secs: u64,
}

impl Usage {
    fn to_json(&self) -> Value {
        json!({
            "model_steps": self.model_steps,
            "tool_calls": self.tool_calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "estimated_cost_usd": self.estimated_cost_usd,
            "wall_secs": self.wall_secs,
            "scope": "task_cumulative",
        })
    }

    fn from_json(text: &str) -> Option<Usage> {
        let v: Value = serde_json::from_str(text).ok()?;
        if !v.is_object() {
            return None;
        }
        Some(Usage {
            model_steps: v.get("model_steps").and_then(|x| x.as_u64()).unwrap_or(0),
            tool_calls: v.get("tool_calls").and_then(|x| x.as_u64()).unwrap_or(0),
            input_tokens: v.get("input_tokens").and_then(|x| x.as_u64()).unwrap_or(0),
            output_tokens: v.get("output_tokens").and_then(|x| x.as_u64()).unwrap_or(0),
            estimated_cost_usd: v
                .get("estimated_cost_usd")
                .and_then(|x| x.as_f64())
                .unwrap_or(0.0),
            wall_secs: v.get("wall_secs").and_then(|x| x.as_u64()).unwrap_or(0),
        })
    }

    fn is_zero(&self) -> bool {
        self.model_steps == 0
            && self.tool_calls == 0
            && self.input_tokens == 0
            && self.output_tokens == 0
            && self.wall_secs == 0
    }
}

/// Seed cumulative usage for a task from its prior runs (H14:
/// budgets are durable per task across runs; resume/retry never
/// resets spend). The latest prior run carrying usage wins, since
/// each run's stored usage is already task-cumulative.
fn seed_usage(inner: &KernelInner, task_id: &str, current_run_id: &str) -> Usage {
    let runs = inner.store.runs_for_task(task_id).unwrap_or_default();
    let mut best: Option<(i64, Usage)> = None;
    for run in runs {
        if run.id == current_run_id {
            continue;
        }
        if let Some(usage) = Usage::from_json(&run.usage_json) {
            if usage.is_zero() {
                continue;
            }
            if best
                .as_ref()
                .map(|(attempt, _)| run.attempt_index >= *attempt)
                .unwrap_or(true)
            {
                best = Some((run.attempt_index, usage));
            }
        }
    }
    // The current run's own stored usage (same-run restart after
    // a checkpoint) also counts.
    if let Ok(Some(current)) = inner.store.get_run(current_run_id) {
        if let Some(usage) = Usage::from_json(&current.usage_json) {
            if !usage.is_zero() {
                return usage;
            }
        }
    }
    best.map(|(_, usage)| usage).unwrap_or_default()
}

/// Aborts and untracks a run's heartbeat when the executor
/// frame exits for any reason (return, panic unwind, shutdown
/// abort). Shutdown may already have drained the handle from
/// `active`; then it aborts+awaits it itself.
struct HeartbeatGuard {
    inner: Arc<KernelInner>,
    key: String,
}

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        if let Some(handle) = self
            .inner
            .active
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.key)
        {
            handle.abort();
        }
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
    // parks and inference/process waits. Tracked in `active`
    // (shutdown aborts+awaits it) and conditioned on boot+status
    // in the store, so it can never detach and extend the lease
    // forever (H8).
    let _heartbeat_guard = {
        let store = store.clone();
        let run_id = run.id.clone();
        let boot_id = inner.boot_id.clone();
        let lease_ms = lease_ms(&inner);
        let interval = Duration::from_secs(inner.config.heartbeat_secs);
        let heartbeat_handle = tokio::spawn(async move {
            loop {
                // Store-conditioned heartbeat (boot + active
                // status, H8): adoption/admission adopts this
                // boot in the same transaction, so a parked run
                // heartbeats under its real owner and a zombie
                // executor from a previous boot cannot extend
                // the lease. No unconditional fallback.
                let _ = store.heartbeat_for(&run_id, &boot_id, lease_ms);
                tokio::time::sleep(interval).await;
            }
        });
        // Tracked in `active` so shutdown aborts AND awaits
        // the heartbeat with the executor; it cannot extend a
        // lease past the instance lock.
        let key = format!("{}:heartbeat", run.id);
        {
            // Insert-under-lock with closed check: a heartbeat
            // registered after shutdown's drain would extend
            // leases untracked past the lock.
            let mut active = inner.active.lock().unwrap_or_else(|e| e.into_inner());
            if inner.is_closed() {
                heartbeat_handle.abort();
            } else {
                active.insert(key.clone(), heartbeat_handle);
            }
        }
        HeartbeatGuard {
            inner: inner.clone(),
            key,
        }
    };
    execute_run_inner(inner.clone(), task, run, cancel).await
}

/// Enforceable capability grant covering `workspace` (seam
/// 6): well-formed scope, expiry present and within the
/// 30-day ceiling, path bound covering the workspace, and
/// either the checkout shape (checkout capabilities only) or
/// a fully pinned tool+risk+path scope. Capability-only /
/// root-path / no-expiry / 100-year rows authorize nothing.
fn has_capability_at(grants: &[GrantRow], cap: &str, workspace: &Path) -> bool {
    grants.iter().any(|g| {
        g.is_enforceable(now_ms())
            && g.scope.capability.as_deref() == Some(cap)
            && (g.scope.is_checkout_scope()
                || (g.scope.tool_name.is_some() && g.scope.risk_class.is_some()))
            && g.scope
                .path
                .as_deref()
                .map(|path| {
                    let grant_path = Path::new(path);
                    grant_path.parent().is_some()
                        && (workspace == grant_path || workspace.starts_with(grant_path))
                })
                .unwrap_or(false)
    })
}

/// Grant-row coverage with every dimension checked (seam 6):
/// enforceability (well-formed, expiry ceiling) plus
/// `GrantScope::matches` (tool/risk/path/network/cost/
/// capability/command_hash, checkout shape).
fn grant_row_covers(grant: &GrantRow, requested: &GrantScope) -> bool {
    grant.is_enforceable(now_ms()) && grant.scope.matches(requested)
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

    // Cancel that landed before this executor attached (incl.
    // while queued/parked on a previous boot): kill this run's
    // processes and transition, never start work (H9).
    let fresh_cancel = store
        .get_run(&run.id)
        .ok()
        .flatten()
        .map(|r| r.cancel_requested)
        .unwrap_or(run.cancel_requested);
    if fresh_cancel || cancel.is_cancelled() {
        return finish_cancelled(&inner, &task, &run, None).await;
    }

    // ---- workspace preparation ----
    let grants = store.grants_for(&task.id, &run.id).unwrap_or_default();
    let repo_canonical = PathBuf::from(&repo_path)
        .canonicalize()
        .unwrap_or_else(|_| PathBuf::from(&repo_path));
    let mut checkout_authorization: Option<CheckoutAuthorization> = None;
    let prepared = match mode {
        WorkspaceMode::Worktree => {
            if worktree::is_git_work_tree(Path::new(&repo_path)) {
                // Record intended path/branch before git runs so a
                // crash after `worktree add` is adoptable (H12).
                if run.worktree_path.is_none() {
                    if let Ok((intended_path, intended_branch)) = worktree::intended_worktree(
                        store.home(),
                        Path::new(&repo_path),
                        &task.id,
                        &run.id,
                    ) {
                        let _ = store.update_run_fields(
                            &run.id,
                            Some(&intended_path.display().to_string()),
                            Some(&intended_path.display().to_string()),
                            Some(&intended_branch),
                            None,
                            None,
                            None,
                            None,
                            None,
                        );
                    }
                }
                match worktree::prepare_worktree(
                    store.home(),
                    Path::new(&repo_path),
                    &task.id,
                    &run.id,
                    task.base_ref.as_deref(),
                    // Pinned at creation; never re-resolve base_ref.
                    run.base_commit.as_deref().or(task.base_commit.as_deref()),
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
                        )
                        .await;
                    }
                }
            } else if has_capability_at(&grants, "shared_workspace_write", &repo_canonical) {
                worktree::PreparedWorkspace {
                    workspace_path: PathBuf::from(&repo_path),
                    worktree_path: None,
                    branch_name: None,
                    base_commit: task.base_commit.clone(),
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
                    "repo is not a git work tree and no path-pinned shared_workspace_write grant exists",
                )
                .await;
            }
        }
        WorkspaceMode::ReadOnlyShared => {
            let workspace = repo_canonical.clone();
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
            // Explicit approval or path-pinned grant required
            // before writing in the user's checkout (spec §7.6).
            if !has_capability_at(&grants, "existing_checkout_write", &repo_canonical)
                && !has_capability_at(&grants, "shared_workspace_write", &repo_canonical)
            {
                let scope = GrantScope {
                    capability: Some("existing_checkout_write".to_string()),
                    path: Some(repo_canonical.display().to_string()),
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
                    None,
                    false,
                )
                .await?
                {
                    ApprovalOutcome::Approved {
                        approval_id,
                        scope: decided_scope,
                        grant_id,
                    } => {
                        checkout_authorization = Some(CheckoutAuthorization {
                            scope: decided_scope,
                            approval_id: approval_id.clone(),
                            grant_id,
                        });
                        // Prep park re-entry is admission
                        // (verdict 3): re-acquire global +
                        // exclusive-checkout slots atomically
                        // before touching the checkout. Queued
                        // re-entry waits in waiting_approval.
                        match wait_for_admission(
                            &inner,
                            &task,
                            &run,
                            "preparing",
                            &cancel,
                            "existing-checkout approval decided; re-acquired admission",
                        )
                        .await
                        {
                            AdmissionWait::Admitted => {}
                            AdmissionWait::Cancelled => {
                                return finish_cancelled(&inner, &task, &run, None).await;
                            }
                        }
                        // Seam 7: cancel/expiry during the
                        // admission wait voids the approval
                        // before the checkout is touched.
                        match recheck_approved(&inner, &run.id, &approval_id) {
                            Recheck::Ok => {}
                            Recheck::Cancelled => {
                                return finish_cancelled(&inner, &task, &run, None).await;
                            }
                            Recheck::Denied(reason) => {
                                return finish_attention(
                                    &inner,
                                    &task,
                                    &run,
                                    "approval_denied",
                                    &reason,
                                )
                                .await;
                            }
                        }
                    }
                    ApprovalOutcome::Denied(reason) => {
                        return finish_attention(&inner, &task, &run, "approval_denied", &reason)
                            .await;
                    }
                    ApprovalOutcome::Cancelled => {
                        return finish_cancelled(&inner, &task, &run, None).await;
                    }
                }
            }
            let workspace = repo_canonical.clone();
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
        prepared.worktree_path.as_deref().and_then(|p| p.to_str()),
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
    // H10/verdict 3: the run counts as active for its whole
    // execution. Claimed/adopted/prep-admitted runs already
    // hold a slot in `preparing` and transition straight to
    // running; a run somehow still waiting_approval must
    // re-acquire admission atomically first.
    let current_status = store
        .get_run(&run.id)
        .ok()
        .flatten()
        .map(|r| r.status)
        .unwrap_or_else(|| run.status.clone());
    if crate::model::run_is_terminal(&current_status) {
        return Ok(());
    }
    if cancel.is_cancelled() || cancel_requested_run(&inner, &run.id) {
        return finish_cancelled(&inner, &task, &run, None).await;
    }
    if current_status == "waiting_approval" {
        match wait_for_admission(
            &inner,
            &task,
            &run,
            "running",
            &cancel,
            "workspace prepared; re-acquired admission",
        )
        .await
        {
            AdmissionWait::Admitted => {}
            AdmissionWait::Cancelled => {
                return finish_cancelled(&inner, &task, &run, None).await;
            }
        }
    } else {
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

    // Durable per-task usage seed (H14).
    let usage = seed_usage(&inner, &task.id, &run.id);
    let wall = WallClock::new(usage.wall_secs);

    // ---- session checkpoint ----
    let checkpoint = match store.load_checkpoint(&run.id) {
        Ok(checkpoint) => checkpoint,
        Err(e) => {
            return finish_attention(
                &inner,
                &task,
                &run,
                "checkpoint_integrity",
                &format!("checkpoint failed integrity verification: {e}"),
            )
            .await;
        }
    };
    let (mut session, fresh) = match checkpoint {
        Some(json_text) => {
            // M16: integrity is the checkpoint row's sha256,
            // already verified by load_checkpoint. There is no
            // event-log sha cross-check: reading the first N
            // events compared against a stale checkpoint event
            // and false-corrupted runs with >5000 events. An
            // unparseable checkpoint is needs_attention by
            // name, never a silent fresh session.
            match serde_json::from_str::<CanonicalSession>(&json_text) {
                Ok(mut session) => {
                    session.workspace_root = workspace.clone();
                    (session, false)
                }
                Err(e) => {
                    return finish_attention(
                        &inner,
                        &task,
                        &run,
                        "checkpoint_integrity",
                        &format!("checkpoint is unparseable: {e}"),
                    )
                    .await;
                }
            }
        }
        None => (new_session(&task, &run, &workspace), true),
    };
    // M12: explicit prompt-appended marker (deterministic message
    // id), not content comparison — an identical prompt on a new
    // turn/run is appended again; a resume copy carrying the
    // source run's marker is not duplicated.
    let prompt_marker = format!("usr_prompt_{}", run.id);
    let has_this_prompt = session.messages.iter().any(|m| m.id == prompt_marker);
    let has_any_prompt_marker = session
        .messages
        .iter()
        .any(|m| m.id.starts_with("usr_prompt_"));
    let should_append_prompt = if has_this_prompt {
        false
    } else if run.resumed_from_run_id.is_some() && !fresh {
        // Resume: only append if no marker and content absent
        // (legacy checkpoints without markers).
        !has_any_prompt_marker
            && !session
                .messages
                .iter()
                .any(|m| m.role == Role::User && m.content == task.prompt)
    } else {
        true
    };
    if should_append_prompt {
        let mut message = user_message(&task.prompt);
        message.id = prompt_marker;
        session.messages.push(message);
        let _ = store.append_event(
            Some(&task.id),
            Some(&run.id),
            "message.user",
            "human",
            json!({"content": truncate(&task.prompt, 8000), "queued": false}),
        );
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

    // H7 task-wide: a required process from ANY run of this
    // task whose outcome is unknown (interrupted_unknown, or
    // starting/running but not managed by this boot) blocks
    // the model loop with needs_attention; resume cannot
    // bypass it into a succeeded_* finish. A required process
    // still running live under this boot is left for
    // task-wide settle at completion.
    // Waived/superseded required processes do not block resume
    // either (verdict 8): only current blockers gate.
    for process in store
        .required_process_blockers(&task.id)
        .unwrap_or_default()
    {
        if matches!(
            process.status.as_str(),
            "interrupted_unknown" | "starting" | "running"
        ) && !inner.processes.is_live(&process.id)
        {
            return finish_attention(
                &inner,
                &task,
                &run,
                "required_process_unknown",
                &format!(
                    "required process {} (run {}) has unknown outcome; inspect before resuming",
                    process.id, process.run_id
                ),
            )
            .await;
        }
    }
    // M10: verification rows never left running across resume.
    for prior in store.runs_for_task(&task.id).unwrap_or_default() {
        if prior.id == run.id {
            continue;
        }
        for verification in store.verifications_for_run(&prior.id).unwrap_or_default() {
            if verification.status == "running" {
                let _ = store.finish_verification(
                    &verification.id,
                    &task.id,
                    &prior.id,
                    "infrastructure_error",
                    verification.process_id.as_deref(),
                    None,
                    "verification interrupted by restart; finalized on resume",
                );
            }
        }
    }

    let mut ctx = RunContext {
        inner: inner.clone(),
        task: task.clone(),
        run: run.clone(),
        cancel: cancel.clone(),
        workspace: workspace.clone(),
        mode,
        session,
        usage,
        wall,
        // M6: drain from the beginning of the task's event log,
        // not from latest-at-creation, so messages queued while
        // queued/preparing/parked or posted to a prior run are
        // delivered (delivered seqs are tracked durably).
        last_message_seq: 0,
        delivered_message_seqs: load_delivered_message_seqs(&inner, &task.id),
        checkpoint_error: None,
        checkout_authorization: checkout_authorization.clone(),
    };
    checkpoint_ctx(&mut ctx)?;

    // Registry for this run: builtins only. Workspace MCP config
    // is never loaded/spawned by kernel runs (B1) — see module
    // docs. Note its presence for observability.
    let registry = (inner.registry_factory)(&workspace);
    for config_rel in [".agents/mcp_config.json", ".gemini/mcp_config.json"] {
        if workspace.join(config_rel).exists() {
            let _ = store.append_event(
                Some(&task.id),
                Some(&run.id),
                "run.mcp_config_not_loaded",
                "kernel",
                json!({
                    "path": config_rel,
                    "reason": "kernel runs load no MCP servers ever; workspace MCP config is not loaded and no grant enables it in kernel runs",
                }),
            );
        }
    }

    // Handle a tool call left awaiting approval across a restart.
    if let Some(outcome) = handle_pending_tool_call(&mut ctx, &registry).await? {
        match outcome {
            LoopOutcome::Cancelled => return finish_cancelled_ctx(&mut ctx).await,
            LoopOutcome::Continue => {}
        }
    }

    // H6: reconcile session tool_calls against durable rows
    // before the model loop; never send unmatched tool calls.
    let reconciled = reconcile_session_tool_results(&mut ctx);
    if reconciled > 0 {
        let _ = store.append_event(
            Some(&task.id),
            Some(&run.id),
            "tool.results_reconciled",
            "kernel",
            json!({"synthesized": reconciled}),
        );
        checkpoint_ctx(&mut ctx)?;
    }

    run_agent_loop(&mut ctx, &registry).await
}

fn cancel_requested_run(inner: &KernelInner, run_id: &str) -> bool {
    inner
        .store
        .get_run(run_id)
        .ok()
        .flatten()
        .map(|r| r.cancel_requested)
        .unwrap_or(false)
}

fn load_delivered_message_seqs(inner: &KernelInner, task_id: &str) -> HashSet<i64> {
    let mut delivered = HashSet::new();
    let mut after = 0i64;
    loop {
        let events = match inner.store.events_after(after, None, 1000) {
            Ok(events) if !events.is_empty() => events,
            _ => break,
        };
        for event in &events {
            after = event.seq;
            if event.task_id.as_deref() == Some(task_id) && event.kind == "message.delivered" {
                if let Some(seq) = event.payload.get("source_seq").and_then(|v| v.as_i64()) {
                    delivered.insert(seq);
                }
            }
        }
        if events.len() < 1000 {
            break;
        }
    }
    delivered
}

/// H6 reconciliation, pure over messages + durable row lookup so
/// the crash-after-tool-success shape is unit-testable. Returns
/// (messages, synthesized count). Synthesized results are
/// inserted immediately after their assistant message.
fn reconcile_messages(
    messages: Vec<CanonicalMessage>,
    lookup: &dyn Fn(&str) -> Option<(String, Option<String>)>,
) -> (Vec<CanonicalMessage>, usize) {
    let existing: HashSet<String> = messages
        .iter()
        .filter(|m| m.role == Role::Tool)
        .filter_map(|m| m.tool_call_id.clone())
        .collect();
    let mut out: Vec<CanonicalMessage> = Vec::with_capacity(messages.len());
    let mut seen_tool_results: HashSet<String> = HashSet::new();
    let mut synthesized = 0usize;
    for message in messages {
        if message.role == Role::Tool {
            if let Some(id) = &message.tool_call_id {
                if !seen_tool_results.insert(id.clone()) {
                    continue; // duplicate tool result: keep first
                }
            }
            out.push(message);
            continue;
        }
        let calls = message.tool_calls.clone();
        out.push(message);
        for call in calls {
            if existing.contains(&call.id) {
                continue;
            }
            let content = match lookup(&call.id) {
                Some((status, output))
                    if matches!(status.as_str(), "succeeded" | "failed" | "denied") =>
                {
                    output.unwrap_or_else(|| {
                        format!(
                            "[tool '{}' {} before the interruption; stored result was empty]",
                            call.name, status
                        )
                    })
                }
                Some((status, _)) => format!(
                    "[interrupted_unknown: tool '{}' was {} when the run was interrupted; its outcome is unknown and it was NOT replayed. Verify its effects in the workspace before repeating it.]",
                    call.name, status
                ),
                None => format!(
                    "[interrupted_unknown: tool '{}' has no durable record; it may not have executed and was NOT replayed. Verify its effects in the workspace before repeating it.]",
                    call.name
                ),
            };
            synthesized += 1;
            seen_tool_results.insert(call.id.clone());
            out.push(tool_message(&call.id, &content));
        }
    }
    (out, synthesized)
}

fn reconcile_session_tool_results(ctx: &mut RunContext) -> usize {
    // Durable rows for this run and every prior run of the task.
    let mut rows: HashMap<String, (String, Option<String>)> = HashMap::new();
    let mut run_ids = vec![ctx.run.id.clone()];
    if let Ok(runs) = ctx.inner.store.runs_for_task(&ctx.task.id) {
        for run in runs {
            if run.id != ctx.run.id {
                run_ids.push(run.id);
            }
        }
    }
    for run_id in run_ids {
        for row in ctx
            .inner
            .store
            .tool_calls_for_run(&run_id)
            .unwrap_or_default()
        {
            if row.status == "awaiting_approval" && run_id == ctx.run.id {
                // Handled by handle_pending_tool_call before this.
                continue;
            }
            let output = row.result_json.as_deref().and_then(|text| {
                let value: Value = serde_json::from_str(text).ok()?;
                value
                    .get("output")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            });
            if let Some(provider_id) = &row.provider_tool_call_id {
                rows.entry(provider_id.clone())
                    .or_insert_with(|| (row.status.clone(), output.clone()));
            }
            rows.entry(row.id.clone())
                .or_insert_with(|| (row.status.clone(), output));
        }
    }
    let messages = std::mem::take(&mut ctx.session.messages);
    let (messages, synthesized) = reconcile_messages(messages, &|id| rows.get(id).cloned());
    ctx.session.messages = messages;
    synthesized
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

/// Checkpoint + persist cumulative usage (H14: mid-run usage is
/// visible and survives crash). Save failures are returned, not
/// swallowed (M16).
fn checkpoint_session(
    inner: &Arc<KernelInner>,
    task: &TaskRow,
    run: &RunRow,
    session: &CanonicalSession,
    usage: Option<&Usage>,
) -> Result<()> {
    let json_text = serde_json::to_string(session)?;
    inner.store.save_checkpoint(&run.id, &task.id, &json_text)?;
    if let Some(usage) = usage {
        inner.store.update_run_fields(
            &run.id,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&usage.to_json().to_string()),
        )?;
    }
    Ok(())
}

fn checkpoint_ctx(ctx: &mut RunContext) -> Result<()> {
    ctx.usage.wall_secs = ctx.wall.used().as_secs();
    let usage = ctx.usage.clone();
    match checkpoint_session(&ctx.inner, &ctx.task, &ctx.run, &ctx.session, Some(&usage)) {
        Ok(()) => Ok(()),
        Err(e) => {
            ctx.checkpoint_error = Some(format!("{e:#}"));
            Err(e)
        }
    }
}

/// Best-effort checkpoint for sync paths; failure is recorded on
/// the context and surfaced by the loop as needs_attention.
fn checkpoint_ctx_best_effort(ctx: &mut RunContext) {
    if let Err(e) = checkpoint_ctx(ctx) {
        tracing::warn!(
            "run {} checkpoint failed: {}",
            ctx.run.id,
            ctx.inner.store.redactor().redact(&format!("{e:#}"))
        );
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
    /// Approved, carrying the decided scope (narrower scope is
    /// enforced on the live call, seam 6) and the approval id
    /// (cancel/expiry rechecked after admission, seam 7).
    Approved {
        approval_id: String,
        scope: GrantScope,
        /// Grant minted/reused by the decision, from the
        /// approval row (rereview3 verdict 2); None = once.
        grant_id: Option<String>,
    },
    Denied(String),
    Cancelled,
}

enum Recheck {
    Ok,
    Cancelled,
    Denied(String),
}

/// Seam 7 recheck before executing an approved call, including
/// after an admission/slot wait: run not cancelled/terminal,
/// approval still approved, and approval not expired. An
/// approval that expired while queued for a slot does not
/// execute.
fn recheck_approved(inner: &Arc<KernelInner>, run_id: &str, approval_id: &str) -> Recheck {
    if let Ok(Some(run)) = inner.store.get_run(run_id) {
        if run.cancel_requested || crate::model::run_is_terminal(&run.status) {
            return Recheck::Cancelled;
        }
    }
    match inner.store.get_approval(approval_id) {
        Ok(Some(approval)) => {
            if approval.status == "cancelled" {
                return Recheck::Cancelled;
            }
            if approval.status != "approved" {
                return Recheck::Denied(format!(
                    "approval {approval_id} is {}; not executing",
                    approval.status
                ));
            }
            if let Some(exp) = approval.expires_at_ms {
                if exp <= now_ms() {
                    return Recheck::Denied(
                        "approval expired before execution; not executing".to_string(),
                    );
                }
            }
            Recheck::Ok
        }
        _ => Recheck::Denied(format!("approval {approval_id} disappeared")),
    }
}

enum LoopOutcome {
    Continue,
    Cancelled,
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
    wall: Option<&mut WallClock>,
    force_fresh: bool,
) -> Result<ApprovalOutcome> {
    let store = &inner.store;
    // Reuse an existing approval for this logical step
    // (restart: pending stays answerable under its original
    // expiry, approved-before-crash is reused instead of
    // re-parking/re-spending the human's answer, denied/expired
    // surfaces as that outcome instead of being re-asked fresh
    // past its timeout). Tool approvals key on the tool call;
    // non-tool approvals (existing-checkout prep, verification;
    // tool_call_id=None) key on run + kind + exact scope +
    // exact detail. A recheck re-park forces a fresh approval
    // so the changed target is actually decided by a human (H4).
    let existing = if force_fresh {
        None
    } else if let Some(tc) = tool_call_id {
        store
            .get_tool_call(tc)
            .ok()
            .flatten()
            .and_then(|row| row.approval_id)
            .and_then(|aid| store.get_approval(&aid).ok().flatten())
    } else {
        let scope_json = serde_json::to_string(scope).unwrap_or_default();
        let detail_json = store.redactor().redact_value(&detail).to_string();
        store
            .reusable_non_tool_approval(&run.id, kind, &scope_json, &detail_json)
            .ok()
            .flatten()
    };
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
    // Approval park time does not count against the wall budget.
    let mut wall = wall;
    if let Some(wall) = wall.as_deref_mut() {
        wall.pause();
    }
    let outcome = park_for_approval(inner, &run.id, &approval.id, scope, cancel).await;
    if let Some(wall) = wall.as_deref_mut() {
        wall.resume();
    }
    outcome
}

enum AdmissionWait {
    Admitted,
    Cancelled,
}

/// Verdict 3: approval re-entry admission. A waiting_approval
/// run holds no slot; before it runs again it must atomically
/// re-acquire global `max_concurrent_runs` + its writing
/// bucket and adopt this boot's worker/lease, all in one store
/// transaction (`try_admit_run`). Queued re-entry waits in
/// `waiting_approval` — it never over-admits, and two approved
/// same-bucket runs cannot both transition. Cancel while
/// queued returns Cancelled without transitioning.
async fn wait_for_admission(
    inner: &Arc<KernelInner>,
    task: &TaskRow,
    run: &RunRow,
    target_status: &str,
    cancel: &CancelToken,
    reason: &str,
) -> AdmissionWait {
    let mut announced = false;
    loop {
        if cancel.is_cancelled() || cancel_requested_run(inner, &run.id) {
            return AdmissionWait::Cancelled;
        }
        match inner.store.try_admit_run(
            &run.id,
            target_status,
            &format!("worker-{}", inner.boot_id),
            &inner.boot_id,
            lease_ms(inner),
            inner.config.max_concurrent_runs,
            inner.config.max_concurrent_writing_runs_per_repo,
            reason,
        ) {
            Ok(crate::store::Admission::Admitted(_)) => return AdmissionWait::Admitted,
            Ok(crate::store::Admission::Queued {
                reason: queued_reason,
            }) => {
                if !announced {
                    announced = true;
                    let _ = inner.store.append_event(
                        Some(&task.id),
                        Some(&run.id),
                        "run.admission_wait",
                        "kernel",
                        json!({
                            "target_status": target_status,
                            "reason": queued_reason,
                            "max_concurrent_runs": inner.config.max_concurrent_runs,
                            "max_concurrent_writing_runs_per_repo": inner.config.max_concurrent_writing_runs_per_repo,
                        }),
                    );
                }
            }
            Ok(crate::store::Admission::Cancelled | crate::store::Admission::Terminal(_)) => {
                return AdmissionWait::Cancelled;
            }
            Err(e) => {
                tracing::warn!(
                    "admission check failed for run {}: {}",
                    run.id,
                    inner.store.redactor().redact(&e.to_string())
                );
            }
        }
        tokio::select! {
            _ = inner.notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_millis(150)) => {}
            _ = cancel.cancelled() => return AdmissionWait::Cancelled,
        }
    }
}

/// Admission wait for a run context, excluding the queued time
/// from the wall budget like approval park time.
async fn wait_for_admission_ctx(
    ctx: &mut RunContext,
    target_status: &str,
    reason: &str,
) -> AdmissionWait {
    ctx.wall.pause();
    let outcome = wait_for_admission(
        &ctx.inner.clone(),
        &ctx.task.clone(),
        &ctx.run.clone(),
        target_status,
        &ctx.cancel.clone(),
        reason,
    )
    .await;
    ctx.wall.resume();
    outcome
}

async fn park_for_approval(
    inner: &Arc<KernelInner>,
    run_id: &str,
    approval_id: &str,
    requested_scope: &GrantScope,
    cancel: &CancelToken,
) -> Result<ApprovalOutcome> {
    loop {
        if cancel.is_cancelled() {
            return Ok(ApprovalOutcome::Cancelled);
        }
        // H9: poll the durable cancel flag, not only the
        // in-memory token — a cancel that landed before this
        // executor inserted its token (or on another boot) must
        // still end the park.
        if let Ok(Some(run)) = inner.store.get_run(run_id) {
            if run.cancel_requested || crate::model::run_is_terminal(&run.status) {
                return Ok(ApprovalOutcome::Cancelled);
            }
        }
        let approval = inner
            .store
            .get_approval(approval_id)?
            .ok_or_else(|| anyhow!("approval {approval_id} disappeared"))?;
        match approval.status.as_str() {
            "approved" => {
                // Decided scope wins over requested (seam 6):
                // a narrower decision is what executes.
                let scope = approval
                    .decided_scope_json
                    .as_deref()
                    .and_then(|text| serde_json::from_str(text).ok())
                    .unwrap_or_else(|| requested_scope.clone());
                return Ok(ApprovalOutcome::Approved {
                    approval_id: approval_id.to_string(),
                    scope,
                    grant_id: approval.grant_id.clone(),
                });
            }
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
            &ctx.cancel.clone(),
            Some(&mut ctx.wall),
            false,
        )
        .await?;
        if matches!(outcome, ApprovalOutcome::Cancelled) {
            return Ok(Some(LoopOutcome::Cancelled));
        }
        // Re-entry admission (verdict 3): atomic global +
        // writing slot re-acquire before running again.
        match wait_for_admission_ctx(ctx, "running", "approval decided; re-acquired admission")
            .await
        {
            AdmissionWait::Admitted => {}
            AdmissionWait::Cancelled => return Ok(Some(LoopOutcome::Cancelled)),
        }
        match outcome {
            ApprovalOutcome::Approved {
                approval_id,
                scope: decided_scope,
                grant_id: _,
            } => {
                match recheck_approved(&ctx.inner, &ctx.run.id, &approval_id) {
                    Recheck::Ok => {}
                    Recheck::Cancelled => return Ok(Some(LoopOutcome::Cancelled)),
                    Recheck::Denied(reason) => {
                        deny_tool_call(ctx, &tc, &reason);
                        continue;
                    }
                }
                match execute_with_recheck(
                    ctx,
                    registry,
                    &tc,
                    &args,
                    Authorization::Approved(decided_scope),
                )
                .await?
                {
                    LoopOutcome::Continue => {}
                    other => return Ok(Some(other)),
                }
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
    checkpoint_ctx_best_effort(ctx);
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
    // Validated strictly at loop start (validate_task_config);
    // corrupt stored json never silently becomes defaults there.
    parse_budget_json(&task.budget_json).unwrap_or_default()
}

/// M9: corrupt stored budget/verification/routing json fails
/// preparation loudly instead of silently downgrading.
fn validate_task_config(task: &TaskRow) -> std::result::Result<(), String> {
    parse_budget_json(&task.budget_json)?;
    parse_verification_json(&task.verification_json)?;
    parse_routing_json(&task.routing_json)?;
    Ok(())
}

fn routing_constraints(task: &TaskRow, budget: &Budget, usage: &Usage) -> RoutingConstraints {
    let routing: Value = parse_routing_json(&task.routing_json).unwrap_or_else(|_| json!({}));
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
    let string_list = |key: &str| -> Vec<String> {
        routing
            .get(key)
            .and_then(|v| v.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default()
    };
    constraints.allowed_entries = string_list("allowed_entries");
    constraints.denied_entries = string_list("denied_entries");
    constraints.requires_vision = routing
        .get("requires_vision")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    constraints.minimum_context_tokens = routing
        .get("minimum_context_tokens")
        .and_then(|v| v.as_u64())
        .map(|v| v as usize);
    constraints.max_attempts = routing
        .get("max_attempts")
        .and_then(|v| v.as_u64())
        .map(|v| v as usize);
    constraints.requested_model = routing
        .get("requested_model")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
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
                    "keep_alive_after_run": {"type": "boolean"},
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
    if !defs.iter().any(|d| d.name == "propose_verification") {
        defs.push(ToolDefinition {
            name: "propose_verification".to_string(),
            description: "Record a proposed verification command as an event/artifact. It is NOT executed and never replaces task-required verification.".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "argv": {"type": "array", "items": {"type": "string"}},
                    "shell": {"type": "string"},
                    "rationale": {"type": "string"}
                },
                "required": ["name"]
            }),
        });
    }
    defs.sort_by(|a, b| a.name.cmp(&b.name));
    defs
}

/// Verification verdict (M10): optional failures/infra errors are
/// mentioned, never needs_attention for the whole run, and
/// succeeded_verified requires required verification to pass
/// (or, with no required specs, an optional pass and no optional
/// failure).
fn verification_verdict(
    any_required: bool,
    required_failures: usize,
    required_infra: bool,
    optional_failures: usize,
    optional_infra: usize,
    optional_passes: usize,
) -> &'static str {
    if required_infra {
        return "needs_attention";
    }
    if required_failures > 0 {
        return "failed_verification";
    }
    if any_required {
        return "succeeded_verified";
    }
    if optional_passes > 0 && optional_failures == 0 && optional_infra == 0 {
        return "succeeded_verified";
    }
    "succeeded_unverified"
}

async fn run_agent_loop(
    ctx: &mut RunContext,
    registry: &tools::registry::ToolRegistry,
) -> Result<()> {
    if let Err(error) = validate_task_config(&ctx.task) {
        return finish_attention_ctx(ctx, "corrupt_task_config", &error).await;
    }
    let budget = budget_for(&ctx.task);
    let verification_specs: Vec<VerificationSpec> =
        parse_verification_json(&ctx.task.verification_json).unwrap_or_default();
    let mut repair_loops_used = 0usize;
    let mut final_summary: String;

    'outer: loop {
        // ---- model/tool loop until agent claims completion ----
        loop {
            if ctx.cancel.is_cancelled() || cancel_requested(ctx) {
                return finish_cancelled_ctx(ctx).await;
            }
            if let Some(error) = ctx.checkpoint_error.take() {
                return finish_attention_ctx(ctx, "checkpoint_failed", &error).await;
            }
            drain_queued_messages(ctx);
            if let Some(reason) = budget_exhausted(ctx, &budget) {
                return finish_attention_ctx(ctx, "budget_exhausted", &reason).await;
            }
            ctx.usage.model_steps += 1;
            // Persist usage before the spend so a crash mid-step
            // still shows (and seeds) it.
            persist_usage(ctx);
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
            // H14: inference deadline from remaining wall budget.
            inference.deadline = Some(Instant::now() + ctx.wall.remaining(&budget));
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
                    if e.cancelled || ctx.cancel.is_cancelled() || cancel_requested(ctx) {
                        return finish_cancelled_ctx(ctx).await;
                    }
                    if ctx.wall.remaining(&budget).is_zero() {
                        return finish_attention_ctx(
                            ctx,
                            "budget_exhausted",
                            &format!(
                                "wall budget {}s exhausted during inference",
                                budget.max_wall_secs
                            ),
                        )
                        .await;
                    }
                    return finish_failed_ctx(ctx, "routing", &truncate(&e.message, 2000)).await;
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
            persist_usage(ctx);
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
                // M16: apply a derived form to the session so the
                // next step does not re-compact the full history.
                // The router does not return its derived messages
                // yet (integration need), so derive locally to
                // the same token target.
                let (derived, local_record) = router::compactor::compact_messages_to_target(
                    &ctx.session.system_prompt,
                    &ctx.session.messages,
                    compaction.estimated_tokens_before.max(1),
                    Some(compaction.estimated_tokens_after.max(1)),
                    &router::config::RoutingConfig::default(),
                    None,
                )
                .await;
                if local_record.is_some() && derived.len() < ctx.session.messages.len() {
                    ctx.session.messages = derived;
                    let _ = ctx.inner.store.append_event(
                        Some(&ctx.task.id),
                        Some(&ctx.run.id),
                        "context.compaction_applied",
                        "kernel",
                        json!({
                            "derived_message_count": ctx.session.messages.len(),
                            "estimated_tokens_after": compaction.estimated_tokens_after,
                        }),
                    );
                }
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
            checkpoint_ctx(ctx)?;

            if completion.tool_calls.is_empty() {
                final_summary = completion.content.clone();
                break;
            }
            for tc in &completion.tool_calls {
                if ctx.cancel.is_cancelled() || cancel_requested(ctx) {
                    return finish_cancelled_ctx(ctx).await;
                }
                if ctx.usage.tool_calls >= budget.max_tool_calls {
                    return finish_attention_ctx(
                        ctx,
                        "budget_exhausted",
                        &format!("tool call budget {} exhausted", budget.max_tool_calls),
                    )
                    .await;
                }
                ctx.usage.tool_calls += 1;
                persist_usage(ctx);
                match handle_tool_call(ctx, registry, tc).await? {
                    LoopOutcome::Continue => {}
                    LoopOutcome::Cancelled => return finish_cancelled_ctx(ctx).await,
                }
            }
        }

        // M6 final drain: messages queued during the final
        // inference get a next step instead of being lost.
        if drain_queued_messages(ctx) > 0 {
            if budget_exhausted(ctx, &budget).is_none() {
                checkpoint_ctx(ctx)?;
                continue 'outer;
            }
            final_summary.push_str(
                "\n\n(note: queued human messages arrived during the final step but the budget is exhausted; they remain in the event log)",
            );
        }

        // H7: required background processes gate completion.
        match settle_required_processes(ctx, &budget).await {
            RequiredOutcome::Ok => {}
            RequiredOutcome::Attention(kind, detail) => {
                return finish_attention_ctx(ctx, &kind, &detail).await;
            }
            RequiredOutcome::Cancelled => return finish_cancelled_ctx(ctx).await,
        }

        // ---- verification ----
        if verification_specs.is_empty() {
            let summary = if final_summary.is_empty() {
                "completed; verification was not declared".to_string()
            } else {
                format!("{}\n\n(verification was not declared)", final_summary)
            };
            return finish_terminal(ctx, "succeeded_unverified", &summary).await;
        }
        let _ = ctx.inner.store.transition_run(
            &ctx.run.id,
            "verifying",
            "kernel",
            "agent claimed completion",
            json!({}),
        );
        let mut required_failures: Vec<String> = Vec::new();
        let mut required_infra: Option<String> = None;
        let mut optional_notes: Vec<String> = Vec::new();
        let mut optional_failures = 0usize;
        let mut optional_infra = 0usize;
        let mut optional_passes = 0usize;
        for spec in &verification_specs {
            match run_verification(ctx, spec, &budget).await {
                Ok((passed, summary)) => {
                    if passed {
                        if !spec.required {
                            optional_passes += 1;
                        }
                    } else if spec.required {
                        required_failures.push(format!("{}: {}", spec.name, summary));
                    } else {
                        optional_failures += 1;
                        optional_notes
                            .push(format!("optional verification '{}' failed", spec.name));
                    }
                }
                Err(e) => {
                    if spec.required {
                        required_infra = Some(format!("{}: {:#}", spec.name, e));
                    } else {
                        optional_infra += 1;
                        optional_notes.push(format!(
                            "optional verification '{}' could not run: {:#}",
                            spec.name, e
                        ));
                    }
                }
            }
            if ctx.cancel.is_cancelled() || cancel_requested(ctx) {
                return finish_cancelled_ctx(ctx).await;
            }
        }
        // Messages queued during verification also get a step.
        if drain_queued_messages(ctx) > 0 && budget_exhausted(ctx, &budget).is_none() {
            let _ = ctx.inner.store.transition_run(
                &ctx.run.id,
                "running",
                "kernel",
                "queued message during verification",
                json!({}),
            );
            checkpoint_ctx(ctx)?;
            continue 'outer;
        }
        let verdict = verification_verdict(
            verification_specs.iter().any(|s| s.required),
            required_failures.len(),
            required_infra.is_some(),
            optional_failures,
            optional_infra,
            optional_passes,
        );
        let optional_suffix = if optional_notes.is_empty() {
            String::new()
        } else {
            format!("\n\n({})", optional_notes.join("; "))
        };
        match verdict {
            "needs_attention" => {
                return finish_attention_ctx(
                    ctx,
                    "verification_infrastructure",
                    &required_infra.unwrap_or_default(),
                )
                .await;
            }
            "failed_verification" => {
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
                    checkpoint_ctx(ctx)?;
                    continue 'outer;
                }
                return finish_terminal(
                    ctx,
                    "failed_verification",
                    &format!(
                        "{}\n\nRequired verification failed: {}{}",
                        final_summary,
                        required_failures.join("; "),
                        optional_suffix
                    ),
                )
                .await;
            }
            status => {
                return finish_terminal(
                    ctx,
                    status,
                    &format!("{}{}", final_summary, optional_suffix),
                )
                .await;
            }
        }
    }
}

enum RequiredOutcome {
    Ok,
    Attention(String, String),
    Cancelled,
}

/// H7 task-wide: required processes from ANY run of the task
/// still running at claimed completion are waited on, bounded
/// by remaining wall (cap 120s); still running, failed,
/// killed, or unknown required processes block success with
/// needs_attention — unless explicitly waived by a human or
/// superseded by a later required rerun of the same
/// argv/shell/cwd exiting 0 (verdict 8; gate lives in the
/// store). Checking only the current run
/// let resume bypass a prior run's running/failed required
/// process into succeeded_* (verdict 4).
async fn settle_required_processes(ctx: &mut RunContext, budget: &Budget) -> RequiredOutcome {
    // Wait on live required processes first (bounded by
    // remaining wall, cap 120s): a rerun still running may
    // exit 0 and supersede an earlier failure, so judging the
    // old failure before the rerun finishes would brick the
    // very path verdict 8 opens. Poll, do not wait(): wait
    // kills on timeout, and a required process must survive
    // into needs_attention for inspection/resume.
    let deadline = Instant::now() + ctx.wall.remaining(budget).min(Duration::from_secs(120));
    loop {
        if ctx.cancel.is_cancelled() || cancel_requested(ctx) {
            return RequiredOutcome::Cancelled;
        }
        let blockers = ctx
            .inner
            .store
            .required_process_blockers(&ctx.task.id)
            .unwrap_or_default();
        if blockers.is_empty() {
            return RequiredOutcome::Ok;
        }
        // Any live running blocker is waited on before judging
        // failures: it may exit 0 and supersede them.
        if let Some(process) = blockers.iter().find(|p| {
            matches!(p.status.as_str(), "starting" | "running")
                && ctx.inner.processes.is_live(&p.id)
        }) {
            if Instant::now() >= deadline {
                return RequiredOutcome::Attention(
                    "required_process_running".to_string(),
                    format!(
                        "required process {} still running after bounded wait",
                        process.id
                    ),
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
            continue;
        }
        let process = &blockers[0];
        if matches!(process.status.as_str(), "starting" | "running") {
            return RequiredOutcome::Attention(
                "required_process_unknown".to_string(),
                format!(
                    "required process {} is {} but not managed by this boot",
                    process.id, process.status
                ),
            );
        }
        // Failed and neither waived nor superseded by a later
        // required exit-0 (verdict 8 gate in store).
        return RequiredOutcome::Attention(
            "required_process_failed".to_string(),
            format!(
                "required process {} ended as {} (exit {:?}); waive it explicitly or rerun the same required command to exit 0",
                process.id, process.status, process.exit_code
            ),
        );
    }
}

fn persist_usage(ctx: &mut RunContext) {
    ctx.usage.wall_secs = ctx.wall.used().as_secs();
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

/// Drain queued human messages for the task (M6): posted while
/// queued/preparing/parked, posted to a prior run, or during the
/// final inference — all delivered exactly once, tracked by
/// durable `message.delivered` events carrying the source seq.
fn drain_queued_messages(ctx: &mut RunContext) -> usize {
    let mut delivered_now = 0usize;
    loop {
        let events = match ctx
            .inner
            .store
            .events_after(ctx.last_message_seq, None, 500)
        {
            Ok(events) if !events.is_empty() => events,
            _ => break,
        };
        let batch_len = events.len();
        for event in events {
            ctx.last_message_seq = event.seq;
            if event.task_id.as_deref() != Some(ctx.task.id.as_str()) {
                continue;
            }
            if event.kind == "message.delivered" {
                if let Some(seq) = event.payload.get("source_seq").and_then(|v| v.as_i64()) {
                    ctx.delivered_message_seqs.insert(seq);
                }
                continue;
            }
            if event.kind == "message.user"
                && event.payload.get("queued").and_then(|v| v.as_bool()) == Some(true)
                && !ctx.delivered_message_seqs.contains(&event.seq)
            {
                if let Some(content) = event.payload.get("content").and_then(|v| v.as_str()) {
                    ctx.session.messages.push(user_message(content));
                    ctx.delivered_message_seqs.insert(event.seq);
                    delivered_now += 1;
                    let _ = ctx.inner.store.append_event(
                        Some(&ctx.task.id),
                        Some(&ctx.run.id),
                        "message.delivered",
                        "kernel",
                        json!({"source_seq": event.seq}),
                    );
                }
            }
        }
        if batch_len < 500 {
            break;
        }
    }
    delivered_now
}

fn budget_exhausted(ctx: &RunContext, budget: &Budget) -> Option<String> {
    if ctx.usage.model_steps >= budget.max_model_steps {
        return Some(format!(
            "model step budget {} exhausted",
            budget.max_model_steps
        ));
    }
    if ctx.wall.used().as_secs() >= budget.max_wall_secs {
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

/// How a tool call was authorized, carried to execute-time
/// recheck (H4): an approved/grant-covered call may only execute
/// the target that was approved; a changed target re-parks.
#[derive(Clone)]
enum Authorization {
    Allow,
    Approved(GrantScope),
    GrantCovered(GrantScope),
}

impl Authorization {
    fn scope(&self) -> Option<&GrantScope> {
        match self {
            Authorization::Allow => None,
            Authorization::Approved(scope) | Authorization::GrantCovered(scope) => Some(scope),
        }
    }
}

/// Does an approved/decided scope cover a freshly classified
/// scope (seam 6)? Every dimension is checked via
/// `GrantScope::matches`: well-formedness, tool, risk, path
/// bounds, network destination, cost cap, capability rules,
/// command_hash, and the checkout shape (benign in-checkout
/// only). A narrower decided scope therefore enforces on the
/// live pending call: a call exceeding it re-parks/denies
/// instead of executing under the requested scope.
fn scope_covers(approved: &GrantScope, requested: &GrantScope) -> bool {
    approved.matches(requested)
}

/// Existing-checkout prep authorization with provenance
/// (rereview2 verdict 4). The in-memory scope alone never
/// authorizes: every covered call rechecks the durable
/// approval (still approved, unexpired) and, when the
/// decision minted a grant, that grant's enforceability — so
/// revoking/expiring the always-checkout grant, or the
/// approve-once approval expiring while the run parks
/// elsewhere, cards again instead of running on memory.
#[derive(Clone)]
struct CheckoutAuthorization {
    scope: GrantScope,
    approval_id: String,
    /// Exact grant minted/reused by the prep decision
    /// (rereview3 verdict 2), from the approval row. `None`
    /// is approve-once, bound to the approval expiry. A
    /// reused grant is indistinguishable from once by
    /// approval-linked lookup, so provenance is explicit.
    grant_id: Option<String>,
}

fn checkout_authorization_covers(ctx: &RunContext, requested: &GrantScope) -> bool {
    match &ctx.checkout_authorization {
        Some(auth) => checkout_authorization_valid(&ctx.inner.store, auth, requested, now_ms()),
        None => false,
    }
}

fn checkout_authorization_valid(
    store: &crate::store::OwnerStore,
    auth: &CheckoutAuthorization,
    requested: &GrantScope,
    at_ms: i64,
) -> bool {
    if !scope_covers(&auth.scope, requested) {
        return false;
    }
    // Approval must still be approved and unexpired at call
    // time (approve-once is bound to its approval expiry), and
    // its persisted grant provenance must match this
    // authorization exactly — a mismatch fails closed rather
    // than guessing once vs grant (rereview3 verdict 2).
    match store.get_approval(&auth.approval_id) {
        Ok(Some(approval)) => {
            if approval.status != "approved" {
                return false;
            }
            if let Some(exp) = approval.expires_at_ms {
                if exp <= at_ms {
                    return false;
                }
            }
            if approval.grant_id != auth.grant_id {
                return false;
            }
            // Unbackfillable provenance (spot re-review blocker
            // 3): an approved row with a decided scope but no
            // grant_id was a grant decision whose grant cannot
            // be identified (pre-fix DB, decision event missing).
            // Approve-once decisions persist no decided scope, so
            // the shapes are distinguishable: fail closed and
            // re-card instead of reading NULL as approve-once.
            if auth.grant_id.is_none() && approval.decided_scope_json.is_some() {
                return false;
            }
        }
        _ => return false,
    }
    // If the decision minted or reused a grant, that exact
    // grant is the live authority: revoked/expired means card
    // again, even though the approval row stays "approved".
    // Looked up by id, never via grants_for: reuse keeps the
    // grant's original approval_id, and a narrower-than-root
    // decided scope is filtered out of grants_for bound
    // checks — both made the old approval-linked set empty
    // and empty read as approve-once.
    match &auth.grant_id {
        Some(grant_id) => match store.get_grant(grant_id) {
            Ok(Some(grant)) => grant.is_enforceable(at_ms) && grant.scope.matches(requested),
            _ => false,
        },
        None => true,
    }
}

/// Executor-side classification layered over policy::classify:
/// secret-like writes, MCP config writes, keep-alive, own-process
/// kill, and propose_verification recording.
fn classify_tool(
    ctx: &RunContext,
    registry: &tools::registry::ToolRegistry,
    tool_name: &str,
    args: &Value,
) -> PolicyDecision {
    if tool_name == "propose_verification" {
        // Recording only; never executes (M10).
        return PolicyDecision::Allow;
    }
    if tool_name == "process_control" && args.get("action").and_then(|v| v.as_str()) == Some("kill")
    {
        // Killing the run's own background process is allowed
        // without human approval; another run's stays gated.
        let own = args
            .get("process_id")
            .and_then(|v| v.as_str())
            .and_then(|id| ctx.inner.store.get_process(id).ok().flatten())
            .map(|row| row.run_id == ctx.run.id)
            .unwrap_or(false);
        if own {
            return PolicyDecision::Allow;
        }
    }
    if matches!(tool_name, "write_file" | "patch_file") {
        if let Some(raw) = args.get("path").and_then(|v| v.as_str()) {
            let resolved = policy::resolve_tool_path(&ctx.workspace, raw);
            let rel = resolved
                .strip_prefix(&ctx.workspace)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| raw.to_string());
            let normalized = rel.replace('\\', "/");
            if normalized == ".agents/mcp_config.json" || normalized == ".gemini/mcp_config.json" {
                return PolicyDecision::NeedsApproval {
                    summary: format!("write MCP config {}", raw),
                    risk_class: "mcp_config_write".to_string(),
                    scope: GrantScope {
                        tool_name: Some(tool_name.to_string()),
                        risk_class: Some("mcp_config_write".to_string()),
                        path: Some(resolved.display().to_string()),
                        capability: Some("mcp_config_write".to_string()),
                        ..Default::default()
                    },
                };
            }
            if crate::redact::is_secret_like_path(raw)
                || crate::redact::is_secret_like_path(&resolved.to_string_lossy())
            {
                if ctx.mode == WorkspaceMode::ReadOnlyShared {
                    return PolicyDecision::Deny(
                        "write tools are denied in read_only_shared mode".to_string(),
                    );
                }
                return PolicyDecision::NeedsApproval {
                    summary: format!("{} secret-like path {}", tool_name, raw),
                    risk_class: "secret_write".to_string(),
                    scope: GrantScope {
                        tool_name: Some(tool_name.to_string()),
                        risk_class: Some("secret_write".to_string()),
                        path: Some(resolved.display().to_string()),
                        capability: Some("secret_write".to_string()),
                        ..Default::default()
                    },
                };
            }
        }
    }
    let knowledge = ToolKnowledge {
        known: registry.has_tool(tool_name)
            || matches!(
                tool_name,
                "run_process" | "process_control" | "propose_verification"
            ),
        // Declared risk from the tool object, never derived from
        // the name (B2): an MCP tool named like a builtin must
        // not inherit its trust. Kernel-reserved tools declare
        // via builtin_risk.
        declared_risk: if matches!(
            tool_name,
            "run_process" | "process_control" | "propose_verification"
        ) {
            policy::builtin_risk(tool_name)
        } else {
            registry.tool_risk_class(tool_name)
        },
    };
    let decision = policy::classify(tool_name, args, &ctx.workspace, ctx.mode, &knowledge);
    // keep-alive is a grant/approval decision, never a model
    // self-grant (H7). Layer it over an otherwise-allowed or
    // approval-bound process spawn.
    if matches!(tool_name, "run_process" | "run_shell")
        && args
            .get("keep_alive_after_run")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        && matches!(decision, PolicyDecision::Allow)
    {
        return PolicyDecision::NeedsApproval {
            summary: "keep process alive after run ends".to_string(),
            risk_class: "process".to_string(),
            scope: GrantScope {
                tool_name: Some(tool_name.to_string()),
                risk_class: Some("process".to_string()),
                path: Some(ctx.workspace.display().to_string()),
                capability: Some("keep_alive_after_run".to_string()),
                ..Default::default()
            },
        };
    }
    decision
}

async fn handle_tool_call(
    ctx: &mut RunContext,
    registry: &tools::registry::ToolRegistry,
    tc: &agy_session::models::ToolCall,
) -> Result<LoopOutcome> {
    let decision = classify_tool(ctx, registry, &tc.name, &tc.arguments_json);
    let risk_class = match &decision {
        PolicyDecision::NeedsApproval { risk_class, .. } => risk_class.clone(),
        _ => registry
            .tool_risk_class(&tc.name)
            .or_else(|| policy::builtin_risk(&tc.name))
            .unwrap_or("unknown")
            .to_string(),
    };
    let row = ctx.inner.store.create_tool_call(
        &ctx.run.id,
        &ctx.task.id,
        Some(&tc.id),
        &tc.name,
        &tc.arguments_json,
        &risk_class,
    )?;
    checkpoint_ctx(ctx)?;
    match decision {
        PolicyDecision::Allow => {
            execute_with_recheck(
                ctx,
                registry,
                &row,
                &tc.arguments_json,
                Authorization::Allow,
            )
            .await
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
            if grants.iter().any(|g| grant_row_covers(g, &scope))
                || checkout_authorization_covers(ctx, &scope)
            {
                return execute_with_recheck(
                    ctx,
                    registry,
                    &row,
                    &tc.arguments_json,
                    Authorization::GrantCovered(scope),
                )
                .await;
            }
            park_and_execute(
                ctx,
                registry,
                &row,
                &tc.arguments_json,
                &summary,
                &risk_class,
                scope,
                false,
            )
            .await
        }
    }
}

/// Park for approval, then execute with execute-time recheck.
/// A target that changed during the park re-parks once; a second
/// change is denied rather than executed silently (H4).
#[allow(clippy::too_many_arguments)]
async fn park_and_execute(
    ctx: &mut RunContext,
    registry: &tools::registry::ToolRegistry,
    row: &ToolCallRow,
    args: &Value,
    summary: &str,
    risk_class: &str,
    scope: GrantScope,
    force_fresh: bool,
) -> Result<LoopOutcome> {
    let mut summary = summary.to_string();
    let mut risk_class = risk_class.to_string();
    let mut scope = scope;
    for attempt in 0..2 {
        // Diff preview: map patch arg names the tool actually
        // takes (search/replace) and never read secret/outside
        // file content into the approval detail.
        let diff_preview = approval_diff_preview(ctx, &row.tool_name, args);
        let detail = json!({
            "tool_name": row.tool_name,
            "arguments": args,
            "risk_class": risk_class,
            "diff_preview": diff_preview,
            "recheck_attempt": attempt,
        });
        let cancel = ctx.cancel.clone();
        let outcome = request_approval_and_park(
            &ctx.inner,
            &ctx.task,
            &ctx.run,
            Some(&row.id),
            "tool",
            &summary,
            detail,
            &scope,
            &cancel,
            Some(&mut ctx.wall),
            force_fresh || attempt > 0,
        )
        .await?;
        if matches!(outcome, ApprovalOutcome::Cancelled) {
            return Ok(LoopOutcome::Cancelled);
        }
        // Re-entry admission (verdict 3): atomic global +
        // writing slot re-acquire before executing; queued
        // re-entry waits in waiting_approval.
        match wait_for_admission_ctx(ctx, "running", "approval decided; re-acquired admission")
            .await
        {
            AdmissionWait::Admitted => {}
            AdmissionWait::Cancelled => return Ok(LoopOutcome::Cancelled),
        }
        match outcome {
            ApprovalOutcome::Approved {
                approval_id,
                scope: decided_scope,
                grant_id: _,
            } => {
                match recheck_approved(&ctx.inner, &ctx.run.id, &approval_id) {
                    Recheck::Ok => {}
                    Recheck::Cancelled => return Ok(LoopOutcome::Cancelled),
                    Recheck::Denied(reason) => {
                        deny_tool_call(ctx, row, &reason);
                        return Ok(LoopOutcome::Continue);
                    }
                }
                match execute_tool_call(
                    ctx,
                    registry,
                    row,
                    args,
                    &Authorization::Approved(decided_scope),
                )
                .await?
                {
                    ExecuteOutcome::Done => return Ok(LoopOutcome::Continue),
                    ExecuteOutcome::TargetChanged {
                        summary: new_summary,
                        risk_class: new_risk,
                        scope: new_scope,
                    } => {
                        summary = format!("target changed since approval: {new_summary}");
                        risk_class = new_risk;
                        scope = new_scope;
                        continue;
                    }
                }
            }
            ApprovalOutcome::Denied(reason) => {
                deny_tool_call(ctx, row, &reason);
                return Ok(LoopOutcome::Continue);
            }
            ApprovalOutcome::Cancelled => return Ok(LoopOutcome::Cancelled),
        }
    }
    deny_tool_call(
        ctx,
        row,
        "tool target kept changing between approval and execution; refusing to execute",
    );
    Ok(LoopOutcome::Continue)
}

fn approval_diff_preview(ctx: &RunContext, tool_name: &str, args: &Value) -> Option<String> {
    let raw = args.get("path").and_then(|v| v.as_str())?;
    let resolved = policy::resolve_tool_path(&ctx.workspace, raw);
    if crate::redact::is_secret_like_path(raw)
        || crate::redact::is_secret_like_path(&resolved.to_string_lossy())
        || !policy::path_inside(&ctx.workspace, &resolved)
    {
        return Some("[preview withheld: secret-like or outside-workspace path]".to_string());
    }
    let mut normalized = args.clone();
    if tool_name == "patch_file" {
        if let Some(obj) = normalized.as_object_mut() {
            if let Some(search) = obj.get("search").cloned() {
                obj.entry("target".to_string()).or_insert(search);
            }
            if let Some(replace) = obj.get("replace").cloned() {
                obj.entry("replacement".to_string()).or_insert(replace);
            }
        }
    }
    tools::diff::preview_tool_diff(tool_name, &normalized, &ctx.workspace)
}

enum ExecuteOutcome {
    Done,
    TargetChanged {
        summary: String,
        risk_class: String,
        scope: GrantScope,
    },
}

/// Execute with recheck; an Allow/grant-covered call whose
/// target changed into approval territory parks instead of
/// executing (H4).
async fn execute_with_recheck(
    ctx: &mut RunContext,
    registry: &tools::registry::ToolRegistry,
    row: &ToolCallRow,
    args: &Value,
    authorization: Authorization,
) -> Result<LoopOutcome> {
    match execute_tool_call(ctx, registry, row, args, &authorization).await? {
        ExecuteOutcome::Done => Ok(LoopOutcome::Continue),
        ExecuteOutcome::TargetChanged {
            summary,
            risk_class,
            scope,
        } => park_and_execute(ctx, registry, row, args, &summary, &risk_class, scope, true).await,
    }
}

async fn execute_tool_call(
    ctx: &mut RunContext,
    registry: &tools::registry::ToolRegistry,
    row: &ToolCallRow,
    args: &Value,
    authorization: &Authorization,
) -> Result<ExecuteOutcome> {
    // H4: re-run classification at execute time. A symlink swap
    // or other target change during an approval park must
    // re-approve or deny, never execute the changed target
    // silently under the old approval.
    match classify_tool(ctx, registry, &row.tool_name, args) {
        PolicyDecision::Allow => {}
        PolicyDecision::Deny(reason) => {
            deny_tool_call(ctx, row, &reason);
            return Ok(ExecuteOutcome::Done);
        }
        PolicyDecision::NeedsApproval {
            summary,
            risk_class,
            scope,
        } => {
            let covered = match authorization {
                // Approved for this call: decided scope bounds it
                // (approval rechecked by the caller pre-execute).
                Authorization::Approved(approved) => scope_covers(approved, &scope),
                // Grant/checkout-covered: recheck durable state
                // at execute time, not the classification-time
                // snapshot — a grant revoked/expired between
                // classification and execution cards again
                // (verdict 4). The requested scope covering
                // itself proves nothing.
                Authorization::GrantCovered(approved) => {
                    scope_covers(approved, &scope)
                        && (ctx
                            .inner
                            .store
                            .grants_for(&ctx.task.id, &ctx.run.id)
                            .unwrap_or_default()
                            .iter()
                            .any(|g| grant_row_covers(g, &scope))
                            || checkout_authorization_covers(ctx, &scope))
                }
                Authorization::Allow => false,
            };
            if !covered {
                return Ok(ExecuteOutcome::TargetChanged {
                    summary,
                    risk_class,
                    scope,
                });
            }
        }
    }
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
    let mut result = dispatch_tool(ctx, registry, row, args, authorization).await;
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
    checkpoint_ctx_best_effort(ctx);
    Ok(ExecuteOutcome::Done)
}

async fn dispatch_tool(
    ctx: &RunContext,
    registry: &tools::registry::ToolRegistry,
    row: &ToolCallRow,
    args: &Value,
    authorization: &Authorization,
) -> ToolExecutionResult {
    match row.tool_name.as_str() {
        "run_process" | "run_shell" => run_process_tool(ctx, row, args, authorization).await,
        "process_control" => process_control_tool(ctx, args).await,
        "propose_verification" => propose_verification_tool(ctx, args),
        _ => {
            let grants = ctx
                .inner
                .store
                .grants_for(&ctx.task.id, &ctx.run.id)
                .unwrap_or_default()
                .into_iter()
                .filter(|g| g.is_enforceable(now_ms()))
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

/// M10: agent-proposed verification is recorded as a proposal
/// event + artifact. It is never executed by this tool and never
/// replaces task-required verification.
fn propose_verification_tool(ctx: &RunContext, args: &Value) -> ToolExecutionResult {
    let name = args
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("proposed");
    let proposal = json!({
        "name": name,
        "argv": args.get("argv"),
        "shell": args.get("shell"),
        "rationale": args.get("rationale"),
        "executed": false,
        "replaces_required": false,
    });
    let artifact = ctx.inner.store.create_artifact(
        Some(&ctx.task.id),
        Some(&ctx.run.id),
        "verification_proposal",
        "application/json",
        proposal.to_string().as_bytes(),
        Some(&format!("proposed verification {name}")),
        json!({"name": name}),
    );
    let _ = ctx.inner.store.append_event(
        Some(&ctx.task.id),
        Some(&ctx.run.id),
        "verification.proposed",
        "agent",
        json!({
            "name": name,
            "argv": args.get("argv"),
            "shell": args.get("shell"),
            "artifact_id": artifact.as_ref().ok().map(|a| a.id.clone()),
            "executed": false,
            "replaces_required": false,
        }),
    );
    let mut result = ToolExecutionResult::success(format!(
        "verification proposal '{}' recorded (not executed; it does not replace required verification)",
        name
    ));
    if let Ok(artifact) = artifact {
        result.artifacts.push(artifact.id);
    }
    result
}

/// Model timeout clamped to a sane range and capped at
/// remaining wall (H14 + review low).
fn clamped_timeout(ctx: &RunContext, requested_secs: u64, default_secs: u64) -> Duration {
    let budget = budget_for(&ctx.task);
    let requested = if requested_secs == 0 {
        default_secs
    } else {
        requested_secs
    }
    .clamp(1, 3600);
    Duration::from_secs(requested).min(ctx.wall.remaining(&budget).max(Duration::from_secs(1)))
}

fn process_spec_from_args(
    ctx: &RunContext,
    tool_name: &str,
    args: &Value,
    purpose: &str,
    tool_call_id: Option<&str>,
    authorization: &Authorization,
) -> std::result::Result<SpawnSpec, String> {
    let cwd_raw = args.get("cwd").and_then(|v| v.as_str()).unwrap_or(".");
    let cwd = policy::resolve_tool_path(&ctx.workspace, cwd_raw);
    if !policy::path_inside(&ctx.workspace, &cwd) {
        // Honor an approved/grant-covered outside cwd confined to
        // the approved path (review low: approval was a lie);
        // anything else stays denied at dispatch.
        let approved = authorization
            .scope()
            .and_then(|scope| scope.path.as_deref())
            .map(|path| {
                let approved_path = Path::new(path);
                cwd == approved_path || cwd.starts_with(approved_path)
            })
            .unwrap_or(false);
        if !approved {
            return Err(format!("cwd {} is outside the run workspace", cwd_raw));
        }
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
    for key in env.keys() {
        if crate::process::env_override_denied(key) {
            return Err(format!(
                "env override '{}' is denied (loader/PATH hijack keys cannot be set by tool args)",
                key
            ));
        }
    }
    let background = args
        .get("background")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    // keep-alive honored only under approval/grant naming the
    // capability; otherwise forced false (H7).
    let keep_alive_requested = args
        .get("keep_alive_after_run")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let keep_alive_authorized = authorization
        .scope()
        .map(|scope| scope.capability.as_deref() == Some("keep_alive_after_run"))
        .unwrap_or(false)
        || has_capability_at(
            &ctx.inner
                .store
                .grants_for(&ctx.task.id, &ctx.run.id)
                .unwrap_or_default(),
            "keep_alive_after_run",
            &ctx.workspace,
        );
    let keep_alive_after_run = keep_alive_requested && keep_alive_authorized;
    let required_for_completion = args
        .get("required_for_completion")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let stdin_data = args
        .get("stdin")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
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
            stdin_data,
            background,
            purpose: purpose.to_string(),
            required_for_completion,
            keep_alive_after_run,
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
            stdin_data,
            background,
            purpose: purpose.to_string(),
            required_for_completion,
            keep_alive_after_run,
            tool_call_id: tool_call_id.map(|s| s.to_string()),
        })
    }
}

async fn run_process_tool(
    ctx: &RunContext,
    row: &ToolCallRow,
    args: &Value,
    authorization: &Authorization,
) -> ToolExecutionResult {
    let spec = match process_spec_from_args(
        ctx,
        &row.tool_name,
        args,
        "tool",
        Some(&row.id),
        authorization,
    ) {
        Ok(spec) => spec,
        Err(e) => return ToolExecutionResult::error(e),
    };
    let background = spec.background;
    let required = spec.required_for_completion;
    let process_id = match ctx
        .inner
        .processes
        .spawn(&ctx.task.id, &ctx.run.id, spec)
        .await
    {
        Ok(id) => id,
        Err(e) => return ToolExecutionResult::error(format!("{e:#}")),
    };
    // Cancel that landed during spawn must not leak the process.
    if ctx.cancel.is_cancelled() || cancel_requested(ctx) {
        let _ = ctx.inner.processes.kill(&process_id).await;
        return ToolExecutionResult::error(format!(
            "process {} killed: run cancelled during spawn",
            process_id
        ));
    }
    if background {
        let mut result = ToolExecutionResult::success(format!(
            "background process started: {}{}\nUse process_control with action poll/read/wait/kill.",
            process_id,
            if required {
                " (required_for_completion: run cannot succeed until it exits 0)"
            } else {
                ""
            }
        ));
        result.summary = format!("background process {}", process_id);
        return result;
    }
    let timeout = clamped_timeout(
        ctx,
        args.get("timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        600,
    );
    match ctx
        .inner
        .processes
        .wait(&process_id, Some(timeout), Some(ctx.cancel.clone()))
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
    if outcome.truncated {
        parts.push(format!(
            "[output truncated to head+tail: stdout {} bytes total, stderr {} bytes total; full totals in artifact metadata]",
            outcome.stdout_total_bytes, outcome.stderr_total_bytes
        ));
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
        // Verdict 8: waiving a failed required process is an
        // explicit human act via the kernel command surface;
        // the agent tool surface cannot waive, ever.
        "waive" | "waive_required_process" => ToolExecutionResult::error(
            "required-process waive is a human decision; the agent cannot waive its own required process",
        ),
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
            let timeout = clamped_timeout(
                ctx,
                args.get("timeout_secs")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0),
                600,
            );
            match ctx
                .inner
                .processes
                .wait(&process_id, Some(timeout), Some(ctx.cancel.clone()))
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

/// M5: verification is classified like a process tool. In
/// read-only mode it requires approval or an explicit
/// task-declared `verification_execute` grant; destructive
/// verification requires approval/grant in any mode. Returns the
/// authorization to spawn under, or an error summary.
async fn authorize_verification(
    ctx: &mut RunContext,
    spec: &VerificationSpec,
    tool_name: &str,
    args: &Value,
) -> std::result::Result<Authorization, String> {
    let grants = ctx
        .inner
        .store
        .grants_for(&ctx.task.id, &ctx.run.id)
        .unwrap_or_default();
    let verification_grant = has_capability_at(&grants, "verification_execute", &ctx.workspace)
        || grants.iter().any(|g| {
            g.is_enforceable(now_ms())
                && g.scope.capability.as_deref() == Some("verification_execute")
                && g.scope.tool_name.as_deref() == Some("verification")
                && g.scope.risk_class.is_some()
                && g.scope
                    .path
                    .as_deref()
                    .map(|path| {
                        let bound = Path::new(path);
                        ctx.workspace == bound || ctx.workspace.starts_with(bound)
                    })
                    .unwrap_or(false)
        });
    let command_text = if tool_name == "run_shell" {
        args.get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        spec.argv.join(" ")
    };
    let write_risk = policy::destructive_command(&command_text);
    let needs_approval = ctx.mode == WorkspaceMode::ReadOnlyShared || write_risk;
    if !needs_approval {
        return Ok(Authorization::Allow);
    }
    if verification_grant {
        return Ok(Authorization::GrantCovered(GrantScope {
            tool_name: Some(tool_name.to_string()),
            risk_class: Some("process".to_string()),
            path: Some(ctx.workspace.display().to_string()),
            capability: Some("verification_execute".to_string()),
            ..Default::default()
        }));
    }
    let scope = GrantScope {
        tool_name: Some(tool_name.to_string()),
        risk_class: Some("process".to_string()),
        path: Some(ctx.workspace.display().to_string()),
        capability: Some("verification_execute".to_string()),
        ..Default::default()
    };
    let cancel = ctx.cancel.clone();
    let outcome = request_approval_and_park(
        &ctx.inner,
        &ctx.task,
        &ctx.run,
        None,
        "verification",
        &format!(
            "run verification '{}' in {} mode: {}",
            spec.name,
            ctx.mode.as_str(),
            command_text
        ),
        verification_approval_detail(spec, ctx.mode, &ctx.workspace, &command_text),
        &scope,
        &cancel,
        Some(&mut ctx.wall),
        false,
    )
    .await
    .map_err(|e| format!("{e:#}"))?;
    if matches!(outcome, ApprovalOutcome::Cancelled) {
        return Err("cancelled".to_string());
    }
    // Verification park re-entry is admission too (verdict 3):
    // atomic global + writing slot re-acquire into verifying.
    match wait_for_admission_ctx(
        ctx,
        "verifying",
        "verification approval decided; re-acquired admission",
    )
    .await
    {
        AdmissionWait::Admitted => {}
        AdmissionWait::Cancelled => return Err("cancelled".to_string()),
    }
    match outcome {
        ApprovalOutcome::Approved {
            approval_id,
            scope: decided_scope,
            grant_id: _,
        } => match recheck_approved(&ctx.inner, &ctx.run.id, &approval_id) {
            Recheck::Ok => Ok(Authorization::Approved(decided_scope)),
            Recheck::Cancelled => Err("cancelled".to_string()),
            Recheck::Denied(reason) => Err(reason),
        },
        ApprovalOutcome::Denied(reason) => Err(format!(
            "verification '{}' was not approved: {}",
            spec.name, reason
        )),
        ApprovalOutcome::Cancelled => Err("cancelled".to_string()),
    }
}

/// Verification approval detail = the full spec json (argv
/// array, shell, cwd, timeout, required) plus mode/workspace
/// (rereview2 §2): the old argv.join(" ") detail collided
/// (["a b","c"] vs ["a","b c"]) and ignored cwd, so a
/// different verification could reuse another's decision.
fn verification_approval_detail(
    spec: &VerificationSpec,
    mode: WorkspaceMode,
    workspace: &Path,
    command_text: &str,
) -> Value {
    json!({
        "verification_spec": spec,
        "command": command_text,
        "mode": mode.as_str(),
        "workspace": workspace.display().to_string(),
    })
}

async fn run_verification(
    ctx: &mut RunContext,
    spec: &VerificationSpec,
    budget: &Budget,
) -> Result<(bool, String)> {
    let row = ctx.inner.store.create_verification(
        &ctx.task.id,
        &ctx.run.id,
        &spec.name,
        spec.required,
    )?;
    // Every exit path finishes the verification row (M10: never
    // left running).
    let finish = |ctx: &RunContext,
                  status: &str,
                  process_id: Option<&str>,
                  artifact: Option<&str>,
                  summary: &str| {
        let _ = ctx.inner.store.finish_verification(
            &row.id,
            &ctx.task.id,
            &ctx.run.id,
            status,
            process_id,
            artifact,
            summary,
        );
    };
    let args = if !spec.argv.is_empty() {
        json!({"argv": spec.argv, "cwd": spec.cwd, "timeout_secs": spec.timeout_secs})
    } else if let Some(shell) = &spec.shell {
        json!({"command": shell, "cwd": spec.cwd, "timeout_secs": spec.timeout_secs})
    } else {
        let summary = "verification spec has neither argv nor shell".to_string();
        finish(ctx, "infrastructure_error", None, None, &summary);
        return Err(anyhow!(summary));
    };
    let tool_name = if !spec.argv.is_empty() {
        "run_process"
    } else {
        "run_shell"
    };
    let authorization = match authorize_verification(ctx, spec, tool_name, &args).await {
        Ok(auth) => auth,
        Err(summary) => {
            finish(ctx, "infrastructure_error", None, None, &summary);
            return Err(anyhow!(summary));
        }
    };
    let spawn_spec =
        match process_spec_from_args(ctx, tool_name, &args, "verification", None, &authorization) {
            Ok(spec) => spec,
            Err(e) => {
                let summary = format!("verification could not start: {e}");
                finish(ctx, "infrastructure_error", None, None, &summary);
                return Err(anyhow!(summary));
            }
        };
    let process_id = match ctx
        .inner
        .processes
        .spawn(&ctx.task.id, &ctx.run.id, spawn_spec)
        .await
    {
        Ok(id) => id,
        Err(e) => {
            let summary = format!("verification could not start: {e:#}");
            finish(ctx, "infrastructure_error", None, None, &summary);
            return Err(anyhow!(summary));
        }
    };
    // Verification timeout capped at remaining wall (H14).
    let timeout = Duration::from_secs(spec.timeout_secs.clamp(1, 3600))
        .min(ctx.wall.remaining(budget).max(Duration::from_secs(1)));
    let outcome = match ctx
        .inner
        .processes
        .wait(&process_id, Some(timeout), Some(ctx.cancel.clone()))
        .await
    {
        Ok(outcome) => outcome,
        Err(e) => {
            let summary = format!("verification wait failed: {e:#}");
            finish(
                ctx,
                "infrastructure_error",
                Some(&process_id),
                None,
                &summary,
            );
            return Err(anyhow!(summary));
        }
    };
    let passed = outcome.exit_code == Some(0) && !outcome.timed_out && !outcome.cancelled;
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
    finish(
        ctx,
        if passed { "passed" } else { "failed" },
        Some(&process_id),
        outcome.stdout_artifact_id.as_deref(),
        &summary,
    );
    checkpoint_ctx_best_effort(ctx);
    Ok((passed, summary))
}

// ---- finishing ----

fn capture_diff_artifact(ctx: &mut RunContext) {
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
    ctx.usage.wall_secs = ctx.wall.used().as_secs();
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

/// Terminal sequence (H7/H9): kill non-keep-alive processes in
/// parallel and await bounded finalization BEFORE diff capture
/// and the terminal transition, so no process writes into the
/// worktree after the diff or after a resume can start.
/// Exception: needs_attention for a still-running required
/// process keeps that process alive for inspection/resume.
async fn kill_before_terminal(ctx: &RunContext, preserve_required: bool) {
    if preserve_required {
        let ids: Vec<String> = ctx
            .inner
            .store
            .processes_for_run(&ctx.run.id)
            .unwrap_or_default()
            .into_iter()
            .filter(|p| !p.keep_alive_after_run && !p.required_for_completion)
            .filter(|p| matches!(p.status.as_str(), "starting" | "running"))
            .map(|p| p.id)
            .collect();
        let mut set = tokio::task::JoinSet::new();
        for id in ids {
            let processes = ctx.inner.processes.clone();
            set.spawn(async move {
                let _ = processes.kill(&id).await;
            });
        }
        while set.join_next().await.is_some() {}
    } else {
        ctx.inner.processes.kill_run_processes(&ctx.run.id).await;
    }
}

async fn finish_terminal(ctx: &mut RunContext, status: &str, summary: &str) -> Result<()> {
    // H9 cancel recheck at the terminal edge: a cancel that
    // landed during final inference/verification (router
    // ignored the token) must not finish succeeded_*.
    if status.starts_with("succeeded") && (ctx.cancel.is_cancelled() || cancel_requested(ctx)) {
        return finish_cancelled_ctx(ctx).await;
    }
    // Final task-wide required-process gate (verdict 4): a
    // succeeded_* transition must never land while any run of
    // the task has a required process that is not exited 0 —
    // settle checked before verification, this re-checks at
    // the terminal edge so no path (resume, repair loop,
    // verification timing) can already-be-succeeded when a
    // required process later fails.
    if status.starts_with("succeeded") {
        // Waive/supersede-aware gate (verdict 8), same store
        // helper as settle so the two edges cannot disagree.
        let blockers: Vec<ProcessRow> = ctx
            .inner
            .store
            .required_process_blockers(&ctx.task.id)
            .unwrap_or_default();
        if let Some(process) = blockers.first() {
            let kind = match process.status.as_str() {
                "starting" | "running" if ctx.inner.processes.is_live(&process.id) => {
                    "required_process_running"
                }
                "starting" | "running" | "interrupted_unknown" => "required_process_unknown",
                _ => "required_process_failed",
            };
            return finish_attention_ctx(
                ctx,
                kind,
                &format!(
                    "required process {} (run {}) is {} (exit {:?}); run cannot finish {status}",
                    process.id, process.run_id, process.status, process.exit_code
                ),
            )
            .await;
        }
    }
    kill_before_terminal(ctx, false).await;
    capture_diff_artifact(ctx);
    checkpoint_ctx_best_effort(ctx);
    // Cancel that landed during kill/diff capture still wins
    // over succeeded_* (H9).
    if status.starts_with("succeeded") && (ctx.cancel.is_cancelled() || cancel_requested(ctx)) {
        let _ = ctx.inner.store.transition_run(
            &ctx.run.id,
            "cancelled",
            "kernel",
            "cancelled",
            json!({}),
        );
        ctx.inner.notify.notify_waiters();
        return Ok(());
    }
    ctx.usage.wall_secs = ctx.wall.used().as_secs();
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

async fn finish_failed_ctx(ctx: &mut RunContext, kind: &str, detail: &str) -> Result<()> {
    kill_before_terminal(ctx, false).await;
    capture_diff_artifact(ctx);
    checkpoint_ctx_best_effort(ctx);
    ctx.usage.wall_secs = ctx.wall.used().as_secs();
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

async fn finish_attention_ctx(ctx: &mut RunContext, kind: &str, detail: &str) -> Result<()> {
    // needs_attention always preserves required processes:
    // they gate task-wide settle on resume and must survive
    // for inspection instead of being killed into a state
    // resume then has to treat as failed.
    kill_before_terminal(ctx, true).await;
    capture_diff_artifact(ctx);
    checkpoint_ctx_best_effort(ctx);
    ctx.usage.wall_secs = ctx.wall.used().as_secs();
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

async fn finish_attention(
    inner: &Arc<KernelInner>,
    task: &TaskRow,
    run: &RunRow,
    kind: &str,
    detail: &str,
) -> Result<()> {
    inner
        .processes
        .kill_run_processes_preserving_required(&run.id)
        .await;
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

async fn finish_cancelled_ctx(ctx: &mut RunContext) -> Result<()> {
    // Kill (bounded, parallel) before diff + terminal transition
    // (H9): a resume cannot start while old processes write.
    kill_before_terminal(ctx, false).await;
    capture_diff_artifact(ctx);
    checkpoint_ctx_best_effort(ctx);
    ctx.usage.wall_secs = ctx.wall.used().as_secs();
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
    let _ =
        ctx.inner
            .store
            .transition_run(&ctx.run.id, "cancelled", "kernel", "cancelled", json!({}));
    ctx.inner.notify.notify_waiters();
    Ok(())
}

async fn finish_cancelled(
    inner: &Arc<KernelInner>,
    task: &TaskRow,
    run: &RunRow,
    ctx: Option<&mut RunContext>,
) -> Result<()> {
    if let Some(ctx) = ctx {
        return finish_cancelled_ctx(ctx).await;
    }
    inner.processes.kill_run_processes(&run.id).await;
    let _ = inner
        .store
        .transition_run(&run.id, "cancelled", "kernel", "cancelled", json!({}));
    inner.notify.notify_waiters();
    let _ = task;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assistant_with_call(id: &str, name: &str) -> CanonicalMessage {
        CanonicalMessage {
            id: "ast_1".to_string(),
            role: Role::Assistant,
            content: String::new(),
            parts: Vec::new(),
            tool_calls: vec![agy_session::models::ToolCall {
                id: id.to_string(),
                name: name.to_string(),
                arguments_json: json!({}),
                thought_signature: None,
            }],
            tool_call_id: None,
            timestamp: String::new(),
            provider_entry: None,
        }
    }

    #[test]
    fn reconcile_crash_after_tool_success_uses_stored_result() {
        // H6 shape: durable success, checkpoint ends with dangling
        // assistant tool_calls and no tool result.
        let messages = vec![assistant_with_call("call-1", "write_file")];
        let (out, synthesized) = reconcile_messages(messages, &|id| {
            assert_eq!(id, "call-1");
            Some(("succeeded".to_string(), Some("wrote x.txt".to_string())))
        });
        assert_eq!(synthesized, 1);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].role, Role::Tool);
        assert_eq!(out[1].tool_call_id.as_deref(), Some("call-1"));
        assert_eq!(out[1].content, "wrote x.txt");
    }

    #[test]
    fn reconcile_running_and_missing_become_interrupted_unknown() {
        let messages = vec![
            assistant_with_call("call-run", "run_shell"),
            assistant_with_call("call-missing", "write_file"),
        ];
        let (out, synthesized) = reconcile_messages(messages, &|id| match id {
            "call-run" => Some(("running".to_string(), None)),
            _ => None,
        });
        assert_eq!(synthesized, 2);
        let tools: Vec<&CanonicalMessage> = out.iter().filter(|m| m.role == Role::Tool).collect();
        assert!(tools
            .iter()
            .all(|m| m.content.contains("interrupted_unknown")));
        assert!(tools.iter().all(|m| m.content.contains("NOT replayed")));
    }

    #[test]
    fn reconcile_keeps_existing_and_dedupes() {
        let mut messages = vec![assistant_with_call("call-1", "read_file")];
        messages.push(tool_message("call-1", "first"));
        messages.push(tool_message("call-1", "duplicate"));
        let (out, synthesized) = reconcile_messages(messages, &|_| None);
        assert_eq!(synthesized, 0);
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].content, "first");
    }

    #[test]
    fn scope_covers_fails_closed_on_changed_target() {
        let approved = GrantScope {
            tool_name: Some("write_file".into()),
            risk_class: Some("outside_workspace".into()),
            path: Some("/tmp/approved/file.txt".into()),
            ..Default::default()
        };
        let same = approved.clone();
        assert!(scope_covers(&approved, &same));
        let swapped = GrantScope {
            path: Some("/home/user/.ssh/authorized_keys".into()),
            ..approved.clone()
        };
        assert!(!scope_covers(&approved, &swapped));
        let unpinned = GrantScope {
            path: None,
            ..approved.clone()
        };
        assert!(!scope_covers(&unpinned, &same));
    }

    #[test]
    fn scope_covers_checks_every_dimension() {
        // Seam 6 probes at the executor layer: network, cost,
        // command_hash, capability, well-formedness, path bounds.
        let approved = GrantScope {
            tool_name: Some("run_shell".into()),
            risk_class: Some("external".into()),
            path: Some("/repo".into()),
            network_destination: Some("example.test".into()),
            max_estimated_cost_usd: Some(1.0),
            command_hash: Some("hash-a".into()),
            ..Default::default()
        };
        assert!(scope_covers(&approved, &approved.clone()));
        for mutate in [
            |s: &mut GrantScope| s.network_destination = Some("other.test".into()),
            |s: &mut GrantScope| s.network_destination = None,
            |s: &mut GrantScope| s.max_estimated_cost_usd = Some(2.0),
            |s: &mut GrantScope| s.max_estimated_cost_usd = None,
            |s: &mut GrantScope| s.command_hash = Some("hash-b".into()),
            |s: &mut GrantScope| s.command_hash = None,
            |s: &mut GrantScope| s.path = Some("/repo-other".into()),
            |s: &mut GrantScope| s.path = Some("/".into()),
            |s: &mut GrantScope| s.capability = Some("existing_checkout_write".into()),
            |s: &mut GrantScope| s.risk_class = Some("process".into()),
        ] {
            let mut requested = approved.clone();
            mutate(&mut requested);
            assert!(!scope_covers(&approved, &requested), "{requested:?}");
        }
        // Narrower decided path enforces on the live call:
        // inside the narrowed bound executes, outside does not.
        let narrower = GrantScope {
            tool_name: Some("write_file".into()),
            risk_class: Some("workspace_write".into()),
            path: Some("/repo/sub".into()),
            capability: Some("existing_checkout_write".into()),
            ..Default::default()
        };
        let inside = GrantScope {
            path: Some("/repo/sub/file.txt".into()),
            ..narrower.clone()
        };
        let outside = GrantScope {
            path: Some("/repo/other/file.txt".into()),
            ..narrower.clone()
        };
        assert!(scope_covers(&narrower, &inside));
        assert!(!scope_covers(&narrower, &outside));
        // Checkout scope covers benign only.
        let checkout = GrantScope {
            capability: Some("existing_checkout_write".into()),
            path: Some("/repo".into()),
            ..Default::default()
        };
        assert!(scope_covers(&checkout, &inside));
        let destructive = GrantScope {
            tool_name: Some("run_shell".into()),
            risk_class: Some("destructive".into()),
            path: Some("/repo".into()),
            command_hash: Some("h".into()),
            ..Default::default()
        };
        assert!(!scope_covers(&checkout, &destructive));
        // Grant-row expiry ceiling: 100y / no-expiry cover nothing.
        let row = |expires_at_ms: Option<i64>| GrantRow {
            id: "grant_x".into(),
            task_id: None,
            run_id: None,
            scope: checkout.clone(),
            source: "approval".into(),
            approval_id: None,
            expires_at_ms,
            revoked_at_ms: None,
            created_at_ms: now_ms(),
            inherited_from_grant_id: None,
        };
        assert!(grant_row_covers(
            &row(Some(now_ms() + 24 * 60 * 60 * 1000)),
            &inside
        ));
        assert!(!grant_row_covers(&row(None), &inside));
        assert!(!grant_row_covers(
            &row(Some(now_ms() + 100 * 365 * 24 * 60 * 60 * 1000)),
            &inside
        ));
    }

    #[test]
    fn verification_verdict_optional_semantics() {
        // Optional infra failure does not needs_attention.
        assert_eq!(
            verification_verdict(true, 0, false, 0, 1, 0),
            "succeeded_verified"
        );
        assert_eq!(
            verification_verdict(false, 0, false, 0, 1, 0),
            "succeeded_unverified"
        );
        assert_eq!(
            verification_verdict(false, 0, false, 1, 0, 1),
            "succeeded_unverified"
        );
        assert_eq!(
            verification_verdict(true, 0, true, 0, 0, 0),
            "needs_attention"
        );
        assert_eq!(
            verification_verdict(true, 1, false, 0, 0, 0),
            "failed_verification"
        );
    }

    #[test]
    fn wall_clock_excludes_park_time() {
        let mut wall = WallClock::new(10);
        wall.pause();
        let used_at_pause = wall.used();
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(wall.used(), used_at_pause);
        wall.resume();
        assert!(wall.used() >= used_at_pause);
        assert!(
            wall.remaining(&Budget {
                max_wall_secs: 11,
                ..Budget::default()
            }) <= Duration::from_secs(1)
        );
    }

    #[test]
    fn usage_roundtrip_and_seed_shape() {
        let usage = Usage {
            model_steps: 7,
            tool_calls: 3,
            wall_secs: 42,
            ..Usage::default()
        };
        let parsed = Usage::from_json(&usage.to_json().to_string()).unwrap();
        assert_eq!(parsed.model_steps, 7);
        assert_eq!(parsed.wall_secs, 42);
        assert!(Usage::from_json("{}").unwrap().is_zero());
        assert!(Usage::from_json("not json").is_none());
    }

    #[tokio::test]
    async fn guarded_panic_surfaces_as_error() {
        let outcome = guarded(async {
            panic!("boom");
            #[allow(unreachable_code)]
            ()
        })
        .await;
        assert!(outcome.unwrap_err().contains("panicked"));
        let ok = guarded(async { 41 + 1 }).await.unwrap();
        assert_eq!(ok, 42);
    }
    #[test]
    fn verification_detail_is_full_spec_no_argv_join_collision() {
        let spec = |argv: Vec<&str>, cwd: &str| VerificationSpec {
            name: "check".to_string(),
            argv: argv.into_iter().map(|a| a.to_string()).collect(),
            shell: None,
            cwd: cwd.to_string(),
            timeout_secs: 60,
            required: true,
        };
        let workspace = Path::new("/tmp/ws-detail");
        let a = verification_approval_detail(
            &spec(vec!["a b", "c"], "."),
            WorkspaceMode::ReadOnlyShared,
            workspace,
            "a b c",
        );
        let b = verification_approval_detail(
            &spec(vec!["a", "b c"], "."),
            WorkspaceMode::ReadOnlyShared,
            workspace,
            "a b c",
        );
        assert_ne!(a, b, "argv join collision must not reuse a decision");
        let other_cwd = verification_approval_detail(
            &spec(vec!["a b", "c"], "sub"),
            WorkspaceMode::ReadOnlyShared,
            workspace,
            "a b c",
        );
        assert_ne!(a, other_cwd, "cwd is part of the approval identity");
        assert_eq!(a["verification_spec"]["cwd"], ".");
        assert_eq!(a["verification_spec"]["argv"][0], "a b");
    }

    #[test]
    fn checkout_authorization_rechecks_grant_revoke_and_approval_expiry() {
        use crate::redact::Redactor;
        use crate::store::OwnerStore;
        let home =
            std::env::temp_dir().join(format!("kernel-exec-checkout-{}", uuid::Uuid::new_v4()));
        let store = OwnerStore::open(&home, Redactor::default()).unwrap();
        let mut req = CreateTaskRequest::new("checkout");
        req.repo_path = Some("/tmp/checkout-recheck".to_string());
        let created = store.create_task(&req, None, None, None).unwrap();
        let checkout_scope = GrantScope {
            capability: Some("existing_checkout_write".to_string()),
            path: Some("/tmp/checkout-recheck".to_string()),
            ..Default::default()
        };
        let requested = GrantScope {
            tool_name: Some("write_file".to_string()),
            risk_class: Some("workspace_write".to_string()),
            path: Some("/tmp/checkout-recheck/file.txt".to_string()),
            capability: Some("existing_checkout_write".to_string()),
            ..Default::default()
        };
        // Always-checkout: decision mints a grant; revoking it
        // invalidates the in-memory authorization (verdict 4).
        let approval = store
            .create_approval(
                &created.task.id,
                &created.run.id,
                None,
                "existing_checkout",
                "write in checkout",
                json!({}),
                &checkout_scope,
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        let decided = store
            .decide_approval(
                &approval.id,
                true,
                "human",
                None,
                Some(checkout_scope.clone()),
                "checkout",
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        assert!(decided.grant_id.is_some(), "minted grant_id persisted");
        let auth = CheckoutAuthorization {
            scope: checkout_scope.clone(),
            approval_id: approval.id.clone(),
            grant_id: decided.grant_id.clone(),
        };
        assert!(checkout_authorization_valid(
            &store,
            &auth,
            &requested,
            now_ms(),
        ));
        let grant = store
            .grants_for(&created.task.id, &created.run.id)
            .unwrap()
            .into_iter()
            .find(|g| g.approval_id.as_deref() == Some(approval.id.as_str()))
            .unwrap();
        store.revoke_grant(&grant.id).unwrap();
        assert!(
            !checkout_authorization_valid(&store, &auth, &requested, now_ms(),),
            "revoked always-checkout grant must card again"
        );
        // Approve-once: bound to the approval expiry.
        let once = store
            .create_approval(
                &created.task.id,
                &created.run.id,
                None,
                "existing_checkout",
                "write in checkout once",
                json!({}),
                &checkout_scope,
                Some(now_ms() + 1_000),
            )
            .unwrap();
        let once_decided = store
            .decide_approval(&once.id, true, "human", None, None, "once", None)
            .unwrap();
        assert_eq!(once_decided.grant_id, None, "once mints no grant");
        let once_auth = CheckoutAuthorization {
            scope: checkout_scope,
            approval_id: once.id,
            grant_id: once_decided.grant_id.clone(),
        };
        assert!(checkout_authorization_valid(
            &store,
            &once_auth,
            &requested,
            now_ms(),
        ));
        assert!(
            !checkout_authorization_valid(&store, &once_auth, &requested, now_ms() + 2_000,),
            "approve-once past approval expiry must card again"
        );
    }

    #[test]
    fn pre_fix_db_grant_backfill_revoke_bites_and_unbackfillable_fails_closed() {
        // Spot re-review blocker 3: approvals decided before
        // approvals.grant_id existed must backfill from decision
        // event payloads (fresh-mint and reused shapes), so a
        // later revoke cards again instead of NULL reading as
        // approve-once. A grant decision with no payload to
        // backfill from fails closed; a true once decision
        // (no decided scope) still authorizes.
        use crate::redact::Redactor;
        use crate::store::OwnerStore;
        let home =
            std::env::temp_dir().join(format!("kernel-exec-backfill-{}", uuid::Uuid::new_v4()));
        let store = OwnerStore::open(&home, Redactor::default()).unwrap();
        let mut req = CreateTaskRequest::new("backfill");
        req.repo_path = Some("/tmp/checkout-backfill".to_string());
        let created = store.create_task(&req, None, None, None).unwrap();
        let checkout_scope = GrantScope {
            capability: Some("existing_checkout_write".to_string()),
            path: Some("/tmp/checkout-backfill".to_string()),
            ..Default::default()
        };
        let requested = GrantScope {
            tool_name: Some("write_file".to_string()),
            risk_class: Some("workspace_write".to_string()),
            path: Some("/tmp/checkout-backfill/file.txt".to_string()),
            capability: Some("existing_checkout_write".to_string()),
            ..Default::default()
        };
        let decide_checkout = |store: &OwnerStore, summary: &str| {
            let approval = store
                .create_approval(
                    &created.task.id,
                    &created.run.id,
                    None,
                    "existing_checkout",
                    summary,
                    json!({}),
                    &checkout_scope,
                    Some(now_ms() + 3_600_000),
                )
                .unwrap();
            store
                .decide_approval(
                    &approval.id,
                    true,
                    "human",
                    None,
                    Some(checkout_scope.clone()),
                    "checkout",
                    Some(now_ms() + 3_600_000),
                )
                .unwrap()
        };
        // Fresh mint, then reused grant (same scope).
        let minted = decide_checkout(&store, "mint");
        let reused = decide_checkout(&store, "reuse");
        let grant_id = minted.grant_id.clone().expect("minted grant");
        assert_eq!(reused.grant_id.as_deref(), Some(grant_id.as_str()));
        // Unbackfillable: grant decision whose event will vanish.
        let orphan_scope = GrantScope {
            path: Some("/tmp/checkout-orphan".to_string()),
            ..checkout_scope.clone()
        };
        let orphan = store
            .create_approval(
                &created.task.id,
                &created.run.id,
                None,
                "existing_checkout",
                "orphan",
                json!({}),
                &orphan_scope,
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        let orphan_decided = store
            .decide_approval(
                &orphan.id,
                true,
                "human",
                None,
                Some(orphan_scope.clone()),
                "checkout",
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        assert!(orphan_decided.grant_id.is_some());
        // True once decision.
        let once = store
            .create_approval(
                &created.task.id,
                &created.run.id,
                None,
                "existing_checkout",
                "once",
                json!({}),
                &checkout_scope,
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        store
            .decide_approval(&once.id, true, "human", None, None, "once", None)
            .unwrap();

        // Simulate the pre-fix DB: no grant_id column, old
        // checksum, orphan decision event gone.
        store.release_instance_lock();
        drop(store);
        {
            let conn = rusqlite::Connection::open(home.join("kernel.sqlite3")).unwrap();
            conn.execute_batch(&format!(
                "ALTER TABLE approvals DROP COLUMN grant_id;
                 UPDATE schema_migrations SET checksum = 'pre-fix';
                 DELETE FROM events WHERE kind = 'tool.approved'
                   AND json_extract(payload_json, '$.approval_id') = '{}';",
                orphan.id
            ))
            .unwrap();
        }
        let store = OwnerStore::open(&home, Redactor::default()).unwrap();
        for (label, id) in [("minted", &minted.id), ("reused", &reused.id)] {
            let row = store.get_approval(id).unwrap().unwrap();
            assert_eq!(
                row.grant_id.as_deref(),
                Some(grant_id.as_str()),
                "{label} approval backfilled from decision payload"
            );
            let auth = CheckoutAuthorization {
                scope: checkout_scope.clone(),
                approval_id: id.clone(),
                grant_id: row.grant_id.clone(),
            };
            assert!(
                checkout_authorization_valid(&store, &auth, &requested, now_ms()),
                "{label} authorization valid before revoke"
            );
        }
        // Revoke bites both backfilled shapes.
        store.revoke_grant(&grant_id).unwrap();
        for (label, id) in [("minted", &minted.id), ("reused", &reused.id)] {
            let row = store.get_approval(id).unwrap().unwrap();
            let auth = CheckoutAuthorization {
                scope: checkout_scope.clone(),
                approval_id: id.clone(),
                grant_id: row.grant_id.clone(),
            };
            assert!(
                !checkout_authorization_valid(&store, &auth, &requested, now_ms()),
                "{label} authorization must card again after revoke"
            );
        }
        // Unbackfillable: NULL grant_id + decided scope fails
        // closed (re-card), never approve-once.
        let orphan_row = store.get_approval(&orphan.id).unwrap().unwrap();
        assert_eq!(orphan_row.grant_id, None);
        assert!(orphan_row.decided_scope_json.is_some());
        let orphan_auth = CheckoutAuthorization {
            scope: orphan_scope,
            approval_id: orphan.id.clone(),
            grant_id: None,
        };
        let orphan_requested = GrantScope {
            path: Some("/tmp/checkout-orphan/file.txt".to_string()),
            ..requested.clone()
        };
        assert!(
            !checkout_authorization_valid(&store, &orphan_auth, &orphan_requested, now_ms()),
            "unbackfillable grant decision must fail closed"
        );
        // Once still authorizes on approval expiry alone.
        let once_row = store.get_approval(&once.id).unwrap().unwrap();
        assert_eq!(once_row.grant_id, None);
        assert!(once_row.decided_scope_json.is_none());
        let once_auth = CheckoutAuthorization {
            scope: checkout_scope.clone(),
            approval_id: once.id.clone(),
            grant_id: None,
        };
        assert!(checkout_authorization_valid(
            &store,
            &once_auth,
            &requested,
            now_ms()
        ));
        store.release_instance_lock();
    }

    #[test]
    fn checkout_authorization_reused_grant_revoke_cards_again() {
        use crate::redact::Redactor;
        use crate::store::OwnerStore;
        let home = std::env::temp_dir().join(format!(
            "kernel-exec-checkout-reuse-{}",
            uuid::Uuid::new_v4()
        ));
        let store = OwnerStore::open(&home, Redactor::default()).unwrap();
        let mut req = CreateTaskRequest::new("checkout reuse");
        req.repo_path = Some("/tmp/checkout-reuse-revoke".to_string());
        let created = store.create_task(&req, None, None, None).unwrap();
        let checkout_scope = GrantScope {
            capability: Some("existing_checkout_write".to_string()),
            path: Some("/tmp/checkout-reuse-revoke".to_string()),
            ..Default::default()
        };
        let requested = GrantScope {
            tool_name: Some("write_file".to_string()),
            risk_class: Some("workspace_write".to_string()),
            path: Some("/tmp/checkout-reuse-revoke/file.txt".to_string()),
            capability: Some("existing_checkout_write".to_string()),
            ..Default::default()
        };
        // Identical grant already active (concurrent run / --yes
        // elsewhere) before the prep decision: deciding
        // "always checkout" reuses it, keeping its null
        // approval_id (rereview3 verdict 2 probe shape).
        let (preexisting, minted) = store
            .ensure_checkout_grant(&checkout_scope, "test", Some(now_ms() + 3_600_000))
            .unwrap();
        assert!(minted);
        assert_eq!(preexisting.approval_id, None);
        let approval = store
            .create_approval(
                &created.task.id,
                &created.run.id,
                None,
                "existing_checkout",
                "write in checkout",
                json!({}),
                &checkout_scope,
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        let decided = store
            .decide_approval(
                &approval.id,
                true,
                "human",
                None,
                Some(checkout_scope.clone()),
                "checkout",
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        assert_eq!(
            decided.grant_id.as_deref(),
            Some(preexisting.id.as_str()),
            "reused grant_id persisted on the approval row"
        );
        assert_eq!(store.list_grants(10).unwrap().len(), 1, "reuse, no stack");
        let auth = CheckoutAuthorization {
            scope: checkout_scope,
            approval_id: approval.id.clone(),
            grant_id: decided.grant_id.clone(),
        };
        assert!(checkout_authorization_valid(
            &store,
            &auth,
            &requested,
            now_ms(),
        ));
        store.revoke_grant(&preexisting.id).unwrap();
        assert!(
            !checkout_authorization_valid(&store, &auth, &requested, now_ms()),
            "revoking the reused grant must card again, not read as approve-once"
        );
    }

    #[test]
    fn checkout_authorization_narrower_scope_grant_revoke_cards_again() {
        use crate::redact::Redactor;
        use crate::store::OwnerStore;
        let home = std::env::temp_dir().join(format!(
            "kernel-exec-checkout-narrow-{}",
            uuid::Uuid::new_v4()
        ));
        let store = OwnerStore::open(&home, Redactor::default()).unwrap();
        let mut req = CreateTaskRequest::new("checkout narrower");
        req.repo_path = Some("/tmp/checkout-narrower".to_string());
        let created = store.create_task(&req, None, None, None).unwrap();
        let root_scope = GrantScope {
            capability: Some("existing_checkout_write".to_string()),
            path: Some("/tmp/checkout-narrower".to_string()),
            ..Default::default()
        };
        // Decided scope narrower than the checkout root: the
        // minted grant's bound does not cover the repo root, so
        // grants_for filtering excludes it (verdict 2 second
        // shape); exact grant_id lookup must still find it.
        let narrower = GrantScope {
            capability: Some("existing_checkout_write".to_string()),
            path: Some("/tmp/checkout-narrower/sub".to_string()),
            ..Default::default()
        };
        let in_scope = GrantScope {
            tool_name: Some("write_file".to_string()),
            risk_class: Some("workspace_write".to_string()),
            path: Some("/tmp/checkout-narrower/sub/file.txt".to_string()),
            capability: Some("existing_checkout_write".to_string()),
            ..Default::default()
        };
        let out_of_scope = GrantScope {
            path: Some("/tmp/checkout-narrower/other.txt".to_string()),
            ..in_scope.clone()
        };
        let approval = store
            .create_approval(
                &created.task.id,
                &created.run.id,
                None,
                "existing_checkout",
                "write in checkout",
                json!({}),
                &root_scope,
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        let decided = store
            .decide_approval(
                &approval.id,
                true,
                "human",
                None,
                Some(narrower.clone()),
                "checkout",
                Some(now_ms() + 3_600_000),
            )
            .unwrap();
        let grant_id = decided.grant_id.clone().expect("grant persisted");
        let auth = CheckoutAuthorization {
            scope: narrower,
            approval_id: approval.id.clone(),
            grant_id: decided.grant_id.clone(),
        };
        assert!(checkout_authorization_valid(
            &store,
            &auth,
            &in_scope,
            now_ms(),
        ));
        assert!(
            !checkout_authorization_valid(&store, &auth, &out_of_scope, now_ms()),
            "narrower decided scope does not cover the root"
        );
        store.revoke_grant(&grant_id).unwrap();
        assert!(
            !checkout_authorization_valid(&store, &auth, &in_scope, now_ms()),
            "revoking the narrower-than-root grant must card again"
        );
    }
}
