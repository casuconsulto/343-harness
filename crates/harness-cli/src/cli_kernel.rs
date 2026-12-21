//! `harness task|runs|approval|kernel` commands (spec §8.2).
//! Mutations go through the local daemon so scheduler/cancel/
//! approval wakeups stay coherent; read-only inspection may open
//! the store directly with --direct. `runs` (not `run`) because
//! the existing interactive `harness run` command keeps its name
//! (parent default: keep `runs`; a `run` alias would shadow the
//! interactive command, so there is none).
//!
//! Every mutating command sends an Idempotency-Key (generated when
//! not supplied) and prints it in the response json, so a retried
//! command is safe to replay (M11/B4).

use clap::Subcommand;
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Subcommand, Debug)]
pub enum TaskCommands {
    /// Create a durable dev task and queue its first run
    Create {
        #[arg(long)]
        repo: PathBuf,
        #[arg(long)]
        prompt: String,
        #[arg(long)]
        title: Option<String>,
        /// Verification shell command (repeatable, required)
        #[arg(long = "verify")]
        verify: Vec<String>,
        /// Verification argv as a JSON array, e.g.
        /// --verify-argv '["cargo","test"]' (repeatable)
        #[arg(long = "verify-argv")]
        verify_argv: Vec<String>,
        /// weak | standard | strong (validated; typos are errors)
        #[arg(long)]
        tier: Option<String>,
        #[arg(long)]
        provider: Option<String>,
        /// worktree (default) | read-only | existing
        #[arg(long, default_value = "worktree")]
        mode: String,
        /// Base ref for the worktree (branch/tag/commit)
        #[arg(long)]
        base_ref: Option<String>,
        /// Estimated-cost cap in USD for the whole task
        #[arg(long)]
        max_cost_usd: Option<f64>,
        #[arg(long)]
        max_model_steps: Option<u64>,
        #[arg(long)]
        max_tool_calls: Option<u64>,
        #[arg(long)]
        max_wall_secs: Option<u64>,
        #[arg(long)]
        max_input_tokens: Option<u64>,
        #[arg(long)]
        max_output_tokens: Option<u64>,
        #[arg(long)]
        priority: Option<i64>,
        /// Restrict routing to these pool entries (repeatable)
        #[arg(long = "allowed-entry")]
        allowed_entries: Vec<String>,
        /// Exclude these pool entries from routing (repeatable)
        #[arg(long = "denied-entry")]
        denied_entries: Vec<String>,
        #[arg(long)]
        requires_vision: bool,
        #[arg(long)]
        minimum_context_tokens: Option<u64>,
        #[arg(long)]
        max_attempts: Option<u64>,
        #[arg(long)]
        requested_model: Option<String>,
        /// Explicitly mint/reuse the recorded 24h checkout
        /// grant for this repo (benign write/patch/shell/process
        /// in this checkout only; destructive/outside/secret/
        /// protected still prompt). Requires --mode existing.
        /// Recorded as a checkout grant, revocable via grants.
        #[arg(long)]
        grant_existing_checkout_write: bool,
        /// Idempotency key (generated and printed when omitted)
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    List {
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        direct: bool,
    },
    Show {
        task_id: String,
        #[arg(long)]
        direct: bool,
    },
    /// Show the task tree containing a task (any node id
    /// resolves to its root): nested, or --flat preorder
    /// pages. --direct is read-only store inspection.
    Tree {
        task_id: String,
        #[arg(long)]
        flat: bool,
        /// Flat pagination cursor: node seq to page after
        #[arg(long)]
        after_seq: Option<i64>,
        #[arg(long)]
        limit: Option<i64>,
        /// Re-print whenever the tree snapshot changes
        #[arg(long)]
        watch: bool,
        #[arg(long)]
        direct: bool,
    },
    /// List a task's direct children in spawn order, with
    /// the review queue (terminal, unintegrated diffs)
    Children {
        task_id: String,
        /// Pagination cursor: spawn_seq to page after
        #[arg(long)]
        after_seq: Option<i64>,
        #[arg(long)]
        limit: Option<i64>,
        #[arg(long)]
        direct: bool,
    },
    /// Mark a child's integration status (operator verdict
    /// on its diff; moves no code). Daemon-only mutation:
    /// there is deliberately no --direct form.
    Integrate {
        child_task_id: String,
        /// pending | integrated | rejected | superseded
        #[arg(long)]
        status: String,
        #[arg(long)]
        note: Option<String>,
        /// Required (with --note) to integrate a child that
        /// did not succeed verified; recorded on the event
        #[arg(long)]
        accept_unverified: bool,
    },
    /// Waive a failed required process so it no longer blocks
    /// task success (explicit human act; recorded as a
    /// process.required_waived event; the agent has no waive
    /// surface). Replaying the same waive returns the
    /// original record.
    WaiveProcess {
        task_id: String,
        process_id: String,
        /// Optional reason recorded on the waive event
        #[arg(long)]
        reason: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum RootsCommands {
    /// List root tasks with tree aggregates (node counts by
    /// status, pending approvals, budget totals)
    List {
        #[arg(long)]
        limit: Option<i64>,
        #[arg(long)]
        direct: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum RunCommands {
    List {
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        direct: bool,
    },
    Show {
        run_id: String,
        #[arg(long)]
        direct: bool,
    },
    Events {
        run_id: String,
        #[arg(long)]
        follow: bool,
        #[arg(long)]
        direct: bool,
    },
    Cancel {
        run_id: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    Resume {
        run_id: String,
        #[arg(long)]
        fresh_worktree: bool,
        /// Required to resume a succeeded_verified /
        /// failed_verification run
        #[arg(long)]
        force: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    Message {
        run_id: String,
        message: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// List grants applying to a run
    Grants { run_id: String },
    /// Clean up a finished run's worktree (branch kept unless
    /// --delete-branch)
    Cleanup {
        run_id: String,
        #[arg(long)]
        delete_branch: bool,
    },
    /// Export the run's checkpoint session json (M13)
    ExportSession {
        run_id: String,
        /// Write the session json to this file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        direct: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum ApprovalCommands {
    List {
        #[arg(long, default_value = "pending")]
        status: String,
        #[arg(long)]
        direct: bool,
    },
    Decide {
        approval_id: String,
        #[arg(long, conflicts_with = "deny")]
        approve: bool,
        #[arg(long)]
        deny: bool,
        /// once | run | task | checkout (run/task/checkout mint an expiring grant; checkout only from a checkout card)
        #[arg(long, default_value = "once")]
        scope: String,
        /// Grant lifetime in hours for scope run|task|checkout (checkout: benign calls in that checkout across tasks)
        #[arg(long, default_value_t = 24)]
        grant_expires_hours: u64,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Revoke a grant by id
    Revoke { grant_id: String },
}

#[derive(Subcommand, Debug)]
pub enum KernelCommands {
    Health {
        #[arg(long)]
        direct: bool,
    },
    Recover {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        direct: bool,
    },
}

fn daemon_url() -> String {
    std::env::var("HARNESS_URL").unwrap_or_else(|_| "http://127.0.0.1:8085".to_string())
}

fn daemon_token() -> Option<String> {
    // Whitespace-only token is unset (M7), same normalization as
    // the server bind check.
    std::env::var("HARNESS_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
}

pub(crate) fn new_idempotency_key(supplied: Option<String>) -> String {
    // Same normalization as the server: trimmed, capped at
    // 200 chars, empty = generate (B4 residual).
    crate::kernel_api::normalize_idempotency_key(supplied)
        .unwrap_or_else(|| format!("cli_{}", uuid::Uuid::new_v4()))
}

/// Waive request shape (pure, so the cli→api contract is
/// testable without a daemon): explicit user action on the
/// task's failed required process, reason optional. No
/// idempotency key: the store waive itself is idempotent
/// (replay returns the original record).
pub(crate) fn waive_process_request(
    task_id: &str,
    process_id: &str,
    reason: Option<&str>,
) -> (String, Value) {
    (
        format!(
            "/api/tasks/{}/processes/{}/waive",
            seg(task_id),
            seg(process_id)
        ),
        json!({ "reason": reason.map(str::trim).filter(|s| !s.is_empty()) }),
    )
}

/// Tree request path (pure): nested by default, flat
/// preorder pages with after_seq/limit when asked.
pub(crate) fn tree_request(
    task_id: &str,
    flat: bool,
    after_seq: Option<i64>,
    limit: Option<i64>,
) -> String {
    let mut path = format!("/api/tasks/{}/tree", seg(task_id));
    let mut query: Vec<String> = Vec::new();
    if flat {
        query.push("flat=true".to_string());
    }
    if let Some(after_seq) = after_seq {
        query.push(format!("after_seq={after_seq}"));
    }
    if let Some(limit) = limit {
        query.push(format!("limit={limit}"));
    }
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query.join("&"));
    }
    path
}

/// Children request path (pure): spawn_seq pagination.
pub(crate) fn children_request(
    task_id: &str,
    after_seq: Option<i64>,
    limit: Option<i64>,
) -> String {
    let mut path = format!("/api/tasks/{}/children", seg(task_id));
    let mut query: Vec<String> = Vec::new();
    if let Some(after_seq) = after_seq {
        query.push(format!("after_seq={after_seq}"));
    }
    if let Some(limit) = limit {
        query.push(format!("limit={limit}"));
    }
    if !query.is_empty() {
        path.push('?');
        path.push_str(&query.join("&"));
    }
    path
}

/// Roots request path (pure).
pub(crate) fn roots_request(limit: Option<i64>) -> String {
    match limit {
        Some(limit) => format!("/api/roots?limit={limit}"),
        None => "/api/roots".to_string(),
    }
}

/// Integration request shape (pure): status validated here
/// so a typo fails before the daemon round-trip; the api
/// validates again (named 400). No idempotency key: the
/// store marking itself replays on same-status re-mark.
pub(crate) fn integrate_request(
    child_task_id: &str,
    status: &str,
    note: Option<&str>,
    accept_unverified: bool,
) -> anyhow::Result<(String, Value)> {
    if kernel::IntegrationStatus::parse(status).is_none() {
        anyhow::bail!(
            "unknown integration status '{status}' (pending|integrated|rejected|superseded)"
        );
    }
    if accept_unverified && note.map(|n| n.trim().is_empty()).unwrap_or(true) {
        anyhow::bail!("--accept-unverified requires --note recording the reason");
    }
    Ok((
        format!("/api/tasks/{}/integration", seg(child_task_id)),
        json!({
            "status": status,
            "note": note.map(str::trim).filter(|s| !s.is_empty()),
            "accept_unverified": accept_unverified,
        }),
    ))
}

/// Direct (read-only store) tree value mirroring the api
/// shape: nested, or flat preorder pages with seq cursors.
pub(crate) fn direct_tree_value(
    store: &kernel::ReadOnlyStore,
    task_id: &str,
    flat: bool,
    after_seq: Option<i64>,
    limit: Option<i64>,
) -> anyhow::Result<Value> {
    let task = store
        .get_task(task_id)?
        .ok_or_else(|| anyhow::anyhow!("task {task_id} not found"))?;
    let tree = store
        .tree(task_id)?
        .ok_or_else(|| anyhow::anyhow!("task {task_id} not found"))?;
    let snapshot_seq = store.latest_event_seq().unwrap_or(0);
    if flat {
        fn flatten(node: &kernel::TaskTreeNode, out: &mut Vec<Value>) {
            let mut value = serde_json::to_value(node).unwrap_or(json!({}));
            if let Some(obj) = value.as_object_mut() {
                obj.insert("seq".to_string(), json!(out.len() + 1));
                obj.insert(
                    "child_task_ids".to_string(),
                    json!(node
                        .children
                        .iter()
                        .map(|child| child.task.id.clone())
                        .collect::<Vec<_>>()),
                );
                obj.remove("children");
            }
            out.push(value);
            for child in &node.children {
                flatten(child, out);
            }
        }
        let mut nodes = Vec::new();
        flatten(&tree, &mut nodes);
        let total = nodes.len() as i64;
        let after = after_seq.unwrap_or(0).max(0);
        let page: Vec<Value> = nodes
            .into_iter()
            .filter(|node| node["seq"].as_i64().unwrap_or(0) > after)
            .take(limit.unwrap_or(100).clamp(1, 1000) as usize)
            .collect();
        let next_after_seq = page.last().and_then(|node| node["seq"].as_i64());
        Ok(json!({
            "root_task_id": task.root_task_id,
            "task_id": task_id,
            "snapshot_seq": snapshot_seq,
            "flat": true,
            "nodes": page,
            "total": total,
            "next_after_seq": next_after_seq,
            "has_more": next_after_seq.map(|seq| seq < total).unwrap_or(false),
            "direct": true,
        }))
    } else {
        Ok(json!({
            "root_task_id": task.root_task_id,
            "task_id": task_id,
            "snapshot_seq": snapshot_seq,
            "flat": false,
            "tree": tree,
            "direct": true,
        }))
    }
}

/// Direct children value mirroring the api shape.
pub(crate) fn direct_children_value(
    store: &kernel::ReadOnlyStore,
    task_id: &str,
    after_seq: Option<i64>,
    limit: Option<i64>,
) -> anyhow::Result<Value> {
    let task = store
        .get_task(task_id)?
        .ok_or_else(|| anyhow::anyhow!("task {task_id} not found"))?;
    let tree = store
        .tree(task_id)?
        .ok_or_else(|| anyhow::anyhow!("task {task_id} not found"))?;
    fn find<'a>(node: &'a kernel::TaskTreeNode, task_id: &str) -> Option<&'a kernel::TaskTreeNode> {
        if node.task.id == task_id {
            return Some(node);
        }
        node.children.iter().find_map(|child| find(child, task_id))
    }
    let node = find(&tree, task_id).ok_or_else(|| anyhow::anyhow!("task {task_id} not found"))?;
    let after = after_seq.unwrap_or(0);
    let total = node.children.len() as i64;
    let page: Vec<&kernel::TaskTreeNode> = node
        .children
        .iter()
        .filter(|child| child.task.spawn_seq.unwrap_or(0) > after)
        .take(limit.unwrap_or(100).clamp(1, 1000) as usize)
        .collect();
    let next_after_seq = page.last().and_then(|child| child.task.spawn_seq);
    let review_queue = store
        .review_queue(task_id)
        .unwrap_or_default()
        .iter()
        .map(|child| child.id.clone())
        .collect::<Vec<_>>();
    Ok(json!({
        "root_task_id": task.root_task_id,
        "task_id": task_id,
        "children": page,
        "total": total,
        "next_after_seq": next_after_seq,
        "has_more": next_after_seq
            .map(|seq| {
                node.children
                    .iter()
                    .any(|child| child.task.spawn_seq.unwrap_or(0) > seq)
            })
            .unwrap_or(false),
        "review_queue": review_queue,
        "direct": true,
    }))
}

/// Direct roots value mirroring the api aggregates.
pub(crate) fn direct_roots_value(
    store: &kernel::ReadOnlyStore,
    limit: Option<i64>,
) -> anyhow::Result<Value> {
    let roots = store.roots(limit.unwrap_or(100).clamp(1, 1000))?;
    Ok(json!({
        "roots": roots
            .iter()
            .map(|summary| {
                let allocated = store
                    .budget_reservation_for(&summary.root.id)
                    .ok()
                    .flatten()
                    .map(|reservation| json!(reservation.allocated))
                    .unwrap_or_else(|| {
                        json!(summary.root.effective_budget().unwrap_or_default())
                    });
                json!({
                    "root": summary.root,
                    "task_count": summary.task_count,
                    "counts_by_status": summary.counts_by_status,
                    "pending_approvals": summary.pending_approvals,
                    "budget": {
                        "allocated": allocated,
                        "consumed": summary.consumed,
                    },
                    "consumed": summary.consumed,
                })
            })
            .collect::<Vec<_>>(),
        "direct": true,
    }))
}

/// Decide request shape (pure): grant lifetime as a relative
/// ttl the server turns into an absolute expiry, never a
/// client-computed timestamp that changes per retry and
/// defeats idempotent replay (B4 verdict 5).
pub(crate) fn decide_body(
    approve: bool,
    scope: &str,
    grant_expires_hours: u64,
    note: Option<&str>,
) -> Value {
    let grant_ttl_ms = if approve && scope != "once" {
        Some((grant_expires_hours as i64) * 60 * 60 * 1000)
    } else {
        None
    };
    json!({
        "decision": if approve { "approve" } else { "deny" },
        "scope": scope,
        "note": note,
        "grant_ttl_ms": grant_ttl_ms,
    })
}

/// Percent-encode one path/query segment (ids and statuses are
/// normally tame; this keeps a stray slash/space from changing the
/// request shape).
pub(crate) fn seg(raw: &str) -> String {
    let mut out = String::new();
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub(crate) async fn daemon_request(
    method: &str,
    path: &str,
    body: Option<Value>,
) -> anyhow::Result<Value> {
    daemon_request_keyed(method, path, body, None).await
}

pub(crate) async fn daemon_request_keyed(
    method: &str,
    path: &str,
    body: Option<Value>,
    idempotency_key: Option<&str>,
) -> anyhow::Result<Value> {
    let url = format!("{}{}", daemon_url(), path);
    let client = reqwest::Client::new();
    let mut req = match method {
        "POST" => client.post(&url),
        _ => client.get(&url),
    };
    if let Some(token) = daemon_token() {
        req = req.bearer_auth(token);
    }
    if let Some(key) = idempotency_key {
        req = req.header("idempotency-key", key);
    }
    if let Some(body) = body {
        req = req.json(&body);
    }
    let response = req.send().await.map_err(|e| {
        anyhow::anyhow!(
            "cannot reach harness daemon at {} ({e}); start it with `harness serve`",
            daemon_url()
        )
    })?;
    let status = response.status();
    let value: Value = response.json().await.unwrap_or(json!({}));
    if !status.is_success() {
        let detail = value.to_string();
        let detail: String = detail.chars().take(1000).collect();
        anyhow::bail!("daemon returned {}: {}", status, detail);
    }
    Ok(value)
}

pub(crate) fn print_json(value: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
    );
}

/// Print a mutation response with the idempotency key that was
/// sent, so the exact command can be replayed safely.
pub(crate) fn print_keyed(mut value: Value, key: &str) {
    if let Some(obj) = value.as_object_mut() {
        obj.entry("idempotency_key".to_string())
            .or_insert_with(|| json!(key));
    }
    print_json(&value);
}

/// --direct inspection. Refuses to create the state home or the
/// database: if they do not already exist there is nothing to
/// inspect, and creating them would make "read-only" a lie (lows).
/// Opens through the store's read-only api; the existence guard
/// keeps the error honest when there is no state yet.
pub(crate) fn direct_store() -> anyhow::Result<kernel::ReadOnlyStore> {
    let home = kernel::store::resolve_state_home();
    let db = home.join("kernel.sqlite3");
    if !db.is_file() {
        anyhow::bail!(
            "--direct: no kernel database at {}; refusing to create state for read-only inspection (start the daemon once, or drop --direct)",
            db.display()
        );
    }
    // Truly read-only open (lane B): no create, no migrate, no
    // WAL checkpoint writes from inspection.
    Ok(kernel::ReadOnlyStore::open_read_only(
        &home,
        kernel::redact::Redactor::new(Vec::new()),
    )?)
}

pub(crate) fn validate_tier(tier: Option<&str>) -> anyhow::Result<Option<String>> {
    match tier {
        None => Ok(None),
        Some(t) if crate::kernel_api::VALID_TIERS.contains(&t) => Ok(Some(t.to_string())),
        Some(other) => anyhow::bail!(
            "unknown tier '{}' (weak|standard|strong); refusing to silently drop the minimum",
            other
        ),
    }
}

/// Build the create-task body exactly as the cli sends it. Kept as
/// a pure function so the http-layer test can prove the cli shape
/// creates a task with verification intact (B5 regression: this
/// used to send {"command": ...}, which serde silently dropped).
#[allow(clippy::too_many_arguments)]
pub(crate) fn create_task_body(
    repo: &std::path::Path,
    prompt: &str,
    title: Option<&str>,
    verify: &[String],
    verify_argv: &[String],
    tier: Option<&str>,
    provider: Option<&str>,
    mode: &str,
    base_ref: Option<&str>,
    budget: Value,
    priority: Option<i64>,
    routing_constraints: Value,
) -> anyhow::Result<Value> {
    let workspace_mode = match mode {
        "worktree" => "worktree",
        "read-only" | "read_only" => "read_only_shared",
        "existing" => "existing_checkout",
        other => anyhow::bail!("unknown mode '{}' (worktree|read-only|existing)", other),
    };
    let tier = validate_tier(tier)?;
    let mut verification: Vec<Value> = verify
        .iter()
        .map(|command| {
            json!({
                "name": command,
                "shell": command,
                "required": true,
            })
        })
        .collect();
    for raw in verify_argv {
        let argv: Vec<String> = serde_json::from_str(raw).map_err(|e| {
            anyhow::anyhow!(
                "--verify-argv must be a JSON array of strings, e.g. '[\"cargo\",\"test\"]': {e}"
            )
        })?;
        if argv.is_empty() || argv.iter().any(|a| a.trim().is_empty()) {
            anyhow::bail!("--verify-argv must be a non-empty JSON array of non-empty strings");
        }
        verification.push(json!({
            "name": argv.join(" "),
            "argv": argv,
            "required": true,
        }));
    }
    let mut routing = json!({});
    if let Some(tier) = tier {
        routing["minimum_tier"] = json!(tier);
    }
    if let Some(provider) = provider {
        routing["pinned_entry"] = json!(provider);
    }
    // No source_kind: provenance is derived by the daemon from the
    // authenticated surface, never asserted by the client (H2).
    let mut body = json!({
        "title": title,
        "prompt": prompt,
        "repo_path": repo.display().to_string(),
        "workspace_mode": workspace_mode,
        "routing": routing,
        "verification": verification,
    });
    if let Some(base_ref) = base_ref {
        body["base_ref"] = json!(base_ref);
    }
    if budget.as_object().map(|o| !o.is_empty()).unwrap_or(false) {
        body["budget"] = budget;
    }
    if let Some(priority) = priority {
        body["priority"] = json!(priority);
    }
    if let Some(extra) = routing_constraints.as_object() {
        for (k, v) in extra {
            body[k] = v.clone();
        }
    }
    Ok(body)
}

fn budget_body(
    max_cost_usd: Option<f64>,
    max_model_steps: Option<u64>,
    max_tool_calls: Option<u64>,
    max_wall_secs: Option<u64>,
    max_input_tokens: Option<u64>,
    max_output_tokens: Option<u64>,
) -> anyhow::Result<Value> {
    let mut budget = json!({});
    if let Some(cost) = max_cost_usd {
        if !cost.is_finite() || cost < 0.0 {
            anyhow::bail!("--max-cost-usd must be a finite number >= 0");
        }
        budget["max_estimated_cost_usd"] = json!(cost);
    }
    if let Some(v) = max_model_steps {
        budget["max_model_steps"] = json!(v);
    }
    if let Some(v) = max_tool_calls {
        budget["max_tool_calls"] = json!(v);
    }
    if let Some(v) = max_wall_secs {
        budget["max_wall_secs"] = json!(v);
    }
    if let Some(v) = max_input_tokens {
        budget["max_input_tokens"] = json!(v);
    }
    if let Some(v) = max_output_tokens {
        budget["max_output_tokens"] = json!(v);
    }
    Ok(budget)
}

/// Statuses at which `events --follow` stops: terminal plus the
/// two parked-for-human states (lows: follow used to hang forever
/// on needs_attention/interrupted).
pub(crate) fn follow_is_done(status: &str) -> bool {
    kernel::model::run_is_terminal(status) || matches!(status, "needs_attention" | "interrupted")
}

pub async fn run_task_command(cmd: TaskCommands) -> anyhow::Result<()> {
    match cmd {
        TaskCommands::Create {
            repo,
            prompt,
            title,
            verify,
            verify_argv,
            tier,
            provider,
            mode,
            base_ref,
            max_cost_usd,
            max_model_steps,
            max_tool_calls,
            max_wall_secs,
            max_input_tokens,
            max_output_tokens,
            priority,
            allowed_entries,
            denied_entries,
            requires_vision,
            minimum_context_tokens,
            max_attempts,
            requested_model,
            grant_existing_checkout_write,
            idempotency_key,
        } => {
            if grant_existing_checkout_write && mode != "existing" {
                anyhow::bail!("--grant-existing-checkout-write requires --mode existing");
            }
            let budget = budget_body(
                max_cost_usd,
                max_model_steps,
                max_tool_calls,
                max_wall_secs,
                max_input_tokens,
                max_output_tokens,
            )?;
            let mut body = create_task_body(
                &repo,
                &prompt,
                title.as_deref(),
                &verify,
                &verify_argv,
                tier.as_deref(),
                provider.as_deref(),
                &mode,
                base_ref.as_deref(),
                budget,
                priority,
                {
                    let mut extra = json!({});
                    if !allowed_entries.is_empty() {
                        extra["allowed_entries"] = json!(allowed_entries);
                    }
                    if !denied_entries.is_empty() {
                        extra["denied_entries"] = json!(denied_entries);
                    }
                    if requires_vision {
                        extra["requires_vision"] = json!(true);
                    }
                    if let Some(v) = minimum_context_tokens {
                        extra["minimum_context_tokens"] = json!(v);
                    }
                    if let Some(v) = max_attempts {
                        extra["max_attempts"] = json!(v);
                    }
                    if let Some(v) = requested_model {
                        extra["requested_model"] = json!(v);
                    }
                    extra
                },
            )?;
            if grant_existing_checkout_write {
                body["grant_existing_checkout_write"] = json!(true);
            }
            let key = new_idempotency_key(idempotency_key);
            let mut value =
                daemon_request_keyed("POST", "/api/tasks", Some(body), Some(&key)).await?;
            if grant_existing_checkout_write {
                // Revoke stickiness, stated in the output:
                // revoke wins; this flag is an explicit
                // per-invocation re-grant.
                if let Some(obj) = value.as_object_mut() {
                    obj.insert(
                        "grant_note".to_string(),
                        json!("--grant-existing-checkout-write is an explicit per-invocation re-grant: revoking the checkout grant wins until a later explicit grant flag / ui --yes turn re-grants it"),
                    );
                }
            }
            print_keyed(value, &key);
        }
        TaskCommands::List { status, direct } => {
            if direct {
                let store = direct_store()?;
                let tasks = store.list_tasks(status.as_deref(), 100)?;
                print_json(&json!({"tasks": tasks}));
            } else {
                let path = match status {
                    Some(s) => format!("/api/tasks?status={}", seg(&s)),
                    None => "/api/tasks".to_string(),
                };
                print_json(&daemon_request("GET", &path, None).await?);
            }
        }
        TaskCommands::Show { task_id, direct } => {
            if direct {
                let store = direct_store()?;
                let task = store.get_task(&task_id)?;
                let runs = store.runs_for_task(&task_id)?;
                print_json(&json!({"task": task, "runs": runs}));
            } else {
                print_json(
                    &daemon_request("GET", &format!("/api/tasks/{}", seg(&task_id)), None).await?,
                );
            }
        }
        TaskCommands::Tree {
            task_id,
            flat,
            after_seq,
            limit,
            watch,
            direct,
        } => {
            // --watch re-prints on snapshot change (poll;
            // ctrl-c ends it). One-shot otherwise.
            let mut last_printed: Option<String> = None;
            loop {
                let value = if direct {
                    let store = direct_store()?;
                    direct_tree_value(&store, &task_id, flat, after_seq, limit)?
                } else {
                    daemon_request("GET", &tree_request(&task_id, flat, after_seq, limit), None)
                        .await?
                };
                let rendered =
                    serde_json::to_string_pretty(&value).unwrap_or_else(|_| value.to_string());
                if last_printed.as_deref() != Some(rendered.as_str()) {
                    println!("{rendered}");
                    last_printed = Some(rendered);
                }
                if !watch {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        }
        TaskCommands::Children {
            task_id,
            after_seq,
            limit,
            direct,
        } => {
            if direct {
                let store = direct_store()?;
                print_json(&direct_children_value(&store, &task_id, after_seq, limit)?);
            } else {
                print_json(
                    &daemon_request("GET", &children_request(&task_id, after_seq, limit), None)
                        .await?,
                );
            }
        }
        TaskCommands::Integrate {
            child_task_id,
            status,
            note,
            accept_unverified,
        } => {
            // Operator mutation through the daemon (auth
            // token applies); no --direct form, marking is a
            // recorded act, not inspection.
            let (path, body) =
                integrate_request(&child_task_id, &status, note.as_deref(), accept_unverified)?;
            print_json(&daemon_request("POST", &path, Some(body)).await?);
        }
        TaskCommands::WaiveProcess {
            task_id,
            process_id,
            reason,
        } => {
            // Explicit user waive through the daemon (auth
            // token applies like every kernel mutation); no
            // --direct path, waive is a recorded human act,
            // not inspection.
            let (path, body) = waive_process_request(&task_id, &process_id, reason.as_deref());
            print_json(&daemon_request("POST", &path, Some(body)).await?);
        }
    }
    Ok(())
}

pub async fn run_roots_command(cmd: RootsCommands) -> anyhow::Result<()> {
    match cmd {
        RootsCommands::List { limit, direct } => {
            if direct {
                let store = direct_store()?;
                print_json(&direct_roots_value(&store, limit)?);
            } else {
                print_json(&daemon_request("GET", &roots_request(limit), None).await?);
            }
        }
    }
    Ok(())
}

pub async fn run_runs_command(cmd: RunCommands) -> anyhow::Result<()> {
    match cmd {
        RunCommands::List { status, direct } => {
            if direct {
                let store = direct_store()?;
                let runs = store.list_runs(status.as_deref(), None, 100)?;
                print_json(&json!({"runs": runs}));
            } else {
                let path = match status {
                    Some(s) => format!("/api/runs?status={}", seg(&s)),
                    None => "/api/runs".to_string(),
                };
                print_json(&daemon_request("GET", &path, None).await?);
            }
        }
        RunCommands::Show { run_id, direct } => {
            if direct {
                let store = direct_store()?;
                print_json(&json!({
                    "run": store.get_run(&run_id)?,
                    "tool_calls": store.tool_calls_for_run(&run_id)?,
                    "artifacts": store.artifacts_for_run(&run_id)?,
                    "processes": store.processes_for_run(&run_id)?,
                    "verifications": store.verifications_for_run(&run_id)?,
                }));
            } else {
                print_json(
                    &daemon_request("GET", &format!("/api/runs/{}", seg(&run_id)), None).await?,
                );
            }
        }
        RunCommands::Events {
            run_id,
            follow,
            direct,
        } => {
            let mut seq = 0i64;
            loop {
                let events: Vec<Value> = if direct {
                    let store = direct_store()?;
                    store
                        .events_after(seq, Some(&run_id), 200)?
                        .iter()
                        .map(|e| serde_json::to_value(e).unwrap_or(json!({})))
                        .collect()
                } else {
                    let value = daemon_request(
                        "GET",
                        &format!("/api/runs/{}/events?after_seq={}", seg(&run_id), seq),
                        None,
                    )
                    .await?;
                    value
                        .get("events")
                        .and_then(|e| e.as_array())
                        .cloned()
                        .unwrap_or_default()
                };
                let mut done = false;
                for event in &events {
                    seq = event.get("seq").and_then(|s| s.as_i64()).unwrap_or(seq);
                    println!("{}", event);
                    match event.get("kind").and_then(|k| k.as_str()) {
                        Some("run.finished") | Some("run.cancelled") => done = true,
                        Some("run.status_changed") => {
                            if let Some(status) = event
                                .get("payload")
                                .and_then(|p| p.get("new_status"))
                                .and_then(|s| s.as_str())
                            {
                                if follow_is_done(status) {
                                    done = true;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if !follow || done {
                    break;
                }
                // Also check the run row itself: a status reached
                // without a status_changed event in this batch must
                // still end the follow.
                let status: Option<String> = if direct {
                    direct_store()?.get_run(&run_id)?.map(|r| r.status)
                } else {
                    daemon_request("GET", &format!("/api/runs/{}", seg(&run_id)), None)
                        .await
                        .ok()
                        .and_then(|v| {
                            v.get("run")
                                .and_then(|r| r.get("status"))
                                .and_then(|s| s.as_str())
                                .map(|s| s.to_string())
                        })
                };
                match status {
                    Some(status) if follow_is_done(&status) => break,
                    None => break,
                    _ => {}
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        }
        RunCommands::Cancel {
            run_id,
            idempotency_key,
        } => {
            let key = new_idempotency_key(idempotency_key);
            let value = daemon_request_keyed(
                "POST",
                &format!("/api/runs/{}/cancel", seg(&run_id)),
                Some(json!({})),
                Some(&key),
            )
            .await?;
            print_keyed(value, &key);
        }
        RunCommands::Resume {
            run_id,
            fresh_worktree,
            force,
            idempotency_key,
        } => {
            let key = new_idempotency_key(idempotency_key);
            let value = daemon_request_keyed(
                "POST",
                &format!("/api/runs/{}/resume", seg(&run_id)),
                Some(json!({"fresh_worktree": fresh_worktree, "force": force})),
                Some(&key),
            )
            .await?;
            print_keyed(value, &key);
        }
        RunCommands::Message {
            run_id,
            message,
            idempotency_key,
        } => {
            let key = new_idempotency_key(idempotency_key);
            let value = daemon_request_keyed(
                "POST",
                &format!("/api/runs/{}/message", seg(&run_id)),
                Some(json!({"message": message})),
                Some(&key),
            )
            .await?;
            print_keyed(value, &key);
        }
        RunCommands::Grants { run_id } => {
            let run = daemon_request("GET", &format!("/api/runs/{}", seg(&run_id)), None).await?;
            let task_id = run
                .get("run")
                .and_then(|r| r.get("task_id"))
                .and_then(|t| t.as_str())
                .ok_or_else(|| anyhow::anyhow!("daemon run response has no task_id"))?
                .to_string();
            print_json(
                &daemon_request(
                    "GET",
                    &format!(
                        "/api/grants?task_id={}&run_id={}",
                        seg(&task_id),
                        seg(&run_id)
                    ),
                    None,
                )
                .await?,
            );
        }
        RunCommands::Cleanup {
            run_id,
            delete_branch,
        } => {
            print_json(
                &daemon_request(
                    "POST",
                    &format!("/api/runs/{}/cleanup", seg(&run_id)),
                    Some(json!({"delete_branch": delete_branch})),
                )
                .await?,
            );
        }
        RunCommands::ExportSession {
            run_id,
            out,
            direct,
        } => {
            let session: Value = if direct {
                let store = direct_store()?;
                let checkpoint = store
                    .load_checkpoint(&run_id)?
                    .ok_or_else(|| anyhow::anyhow!("run {run_id} has no checkpoint session"))?;
                serde_json::from_str(&checkpoint)
                    .map_err(|e| anyhow::anyhow!("checkpoint is not valid session json: {e}"))?
            } else {
                let value =
                    daemon_request("GET", &format!("/api/runs/{}/session", seg(&run_id)), None)
                        .await?;
                value
                    .get("session")
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("daemon export response has no session"))?
            };
            match out {
                Some(path) => {
                    std::fs::write(
                        &path,
                        serde_json::to_string_pretty(&session).unwrap_or_default(),
                    )?;
                    print_json(&json!({
                        "ok": true,
                        "run_id": run_id,
                        "path": path.display().to_string(),
                    }));
                }
                None => print_json(&session),
            }
        }
    }
    Ok(())
}

pub async fn run_approval_command(cmd: ApprovalCommands) -> anyhow::Result<()> {
    match cmd {
        ApprovalCommands::List { status, direct } => {
            if direct {
                let store = direct_store()?;
                let approvals = store.list_approvals(Some(&status), 100)?;
                print_json(&json!({"approvals": approvals}));
            } else {
                print_json(
                    &daemon_request(
                        "GET",
                        &format!("/api/approvals?status={}", seg(&status)),
                        None,
                    )
                    .await?,
                );
            }
        }
        ApprovalCommands::Decide {
            approval_id,
            approve,
            deny,
            scope,
            grant_expires_hours,
            note,
            idempotency_key,
        } => {
            if !approve && !deny {
                anyhow::bail!("pass --approve or --deny");
            }
            if !matches!(scope.as_str(), "once" | "run" | "task" | "checkout") {
                anyhow::bail!("unknown scope '{}' (once|run|task|checkout)", scope);
            }
            if grant_expires_hours == 0 || grant_expires_hours > 24 * 30 {
                anyhow::bail!("--grant-expires-hours must be between 1 and {}", 24 * 30);
            }
            let key = new_idempotency_key(idempotency_key);
            let value = daemon_request_keyed(
                "POST",
                &format!("/api/approvals/{}/decision", seg(&approval_id)),
                Some(decide_body(
                    approve,
                    &scope,
                    grant_expires_hours,
                    note.as_deref(),
                )),
                Some(&key),
            )
            .await?;
            print_keyed(value, &key);
        }
        ApprovalCommands::Revoke { grant_id } => {
            print_json(
                &daemon_request(
                    "POST",
                    &format!("/api/grants/{}/revoke", seg(&grant_id)),
                    Some(json!({})),
                )
                .await?,
            );
        }
    }
    Ok(())
}

pub async fn run_kernel_command(cmd: KernelCommands) -> anyhow::Result<()> {
    match cmd {
        KernelCommands::Health { direct } => {
            if direct {
                let store = direct_store()?;
                print_json(&json!({
                    "store": store.health_counts()?,
                    "direct": true,
                }));
            } else {
                print_json(&daemon_request("GET", "/api/kernel/health", None).await?);
            }
        }
        KernelCommands::Recover { dry_run, direct } => {
            if !dry_run {
                anyhow::bail!("recovery runs at daemon startup; only --dry-run is supported here");
            }
            if direct {
                let store = direct_store()?;
                print_json(&json!({
                    "dry_run": true,
                    "direct": true,
                    "health": store.health_counts()?,
                    "expired_lease_runs": store.expired_lease_runs("")?
                        .iter().map(|r| &r.id).collect::<Vec<_>>(),
                    "waiting_approval_runs": store.waiting_approval_runs()?
                        .iter().map(|r| &r.id).collect::<Vec<_>>(),
                    "note": "dry run: no state changed; recovery runs at kernel open",
                }));
            } else {
                print_json(&daemon_request("GET", "/api/kernel/recover/dry-run", None).await?);
            }
        }
    }
    Ok(())
}

/// Slice 3 representation layer (`harness views …`): registry
/// and patch-loop commands against the daemon, same auth and
/// idempotency discipline as task/runs/approval. Views are
/// clients; the cli is the operator surface for the registry.
#[derive(Subcommand, Debug)]
pub enum ViewsCommands {
    /// List registered views (chat is the only shipped built-in)
    List {
        #[arg(long)]
        include_retired: bool,
    },
    /// Show one view: pin, version + patch history
    Show { view_id: String },
    /// Describe a change: spawns a view-author kernel task with
    /// a stand-alone brief (current bundle, manifest, contract,
    /// vocabulary). With --bundle/--generation, propose that
    /// patch directly instead (validate + preview, no task).
    Patch {
        view_id: String,
        /// The change, in words
        description: String,
        /// binding | structure | skin
        #[arg(long, default_value = "structure")]
        layer: String,
        /// Propose this bundle json file ({manifest, components,
        /// skin, files}) instead of spawning a view-author task
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Propose generation-lines from this file instead
        #[arg(long)]
        generation: Option<PathBuf>,
        /// Authoring task id recorded as agent:<task_id>
        #[arg(long)]
        author_task_id: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Apply a proposed patch (pin move to its version)
    Apply {
        view_id: String,
        patch_id: String,
        /// Confirm capability widening beyond the pinned version
        #[arg(long)]
        confirm_capability_widening: bool,
    },
    /// Roll back the pin (previous version, or --to-version)
    Rollback {
        view_id: String,
        #[arg(long)]
        to_version: Option<i64>,
    },
    /// Pin an explicit version
    Pin {
        view_id: String,
        version: i64,
        #[arg(long)]
        confirm_capability_widening: bool,
    },
    /// Retire a view (soft: bundles/history remain)
    Retire { view_id: String },
    /// Export a static read-only html (bundle + snapshot,
    /// commands disabled) to a file or stdout
    Export {
        view_id: String,
        #[arg(long)]
        version: Option<i64>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

/// Patch request shape (pure): describe spawns the view-author
/// task; bundle/generation propose directly. Exactly one mode.
pub(crate) fn views_patch_request(
    view_id: &str,
    description: &str,
    layer: &str,
    bundle: Option<Value>,
    generation_lines: Option<String>,
    author_task_id: Option<&str>,
) -> anyhow::Result<(String, Value)> {
    if !matches!(layer, "binding" | "structure" | "skin") {
        anyhow::bail!("unknown layer '{layer}' (binding|structure|skin)");
    }
    if bundle.is_some() && generation_lines.is_some() {
        anyhow::bail!("pass --bundle or --generation, not both");
    }
    if bundle.is_none() && generation_lines.is_none() {
        return Ok((
            format!("/api/views/{}/patch/describe", seg(view_id)),
            json!({ "description": description, "layer": layer }),
        ));
    }
    let mut body = json!({
        "description": description,
        "layer": layer,
        "author_task_id": author_task_id,
    });
    if let Some(bundle) = bundle {
        body["bundle"] = bundle;
    }
    if let Some(lines) = generation_lines {
        body["generation_lines"] = json!(lines);
    }
    Ok((format!("/api/views/{}/patch/propose", seg(view_id)), body))
}

async fn daemon_request_text(path: &str) -> anyhow::Result<String> {
    let url = format!("{}{}", daemon_url(), path);
    let client = reqwest::Client::new();
    let mut req = client.get(&url);
    if let Some(token) = daemon_token() {
        req = req.bearer_auth(token);
    }
    let response = req.send().await.map_err(|e| {
        anyhow::anyhow!(
            "cannot reach harness daemon at {} ({e}); start it with `harness serve`",
            daemon_url()
        )
    })?;
    let status = response.status();
    let text = response.text().await.unwrap_or_default();
    if !status.is_success() {
        let detail: String = text.chars().take(1000).collect();
        anyhow::bail!("daemon returned {}: {}", status, detail);
    }
    Ok(text)
}

pub async fn run_views_command(cmd: ViewsCommands) -> anyhow::Result<()> {
    match cmd {
        ViewsCommands::List { include_retired } => {
            let path = if include_retired {
                "/api/views?include_retired=true"
            } else {
                "/api/views"
            };
            print_json(&daemon_request("GET", path, None).await?);
        }
        ViewsCommands::Show { view_id } => {
            print_json(
                &daemon_request("GET", &format!("/api/views/{}", seg(&view_id)), None).await?,
            );
        }
        ViewsCommands::Patch {
            view_id,
            description,
            layer,
            bundle,
            generation,
            author_task_id,
            idempotency_key,
        } => {
            let bundle = match bundle {
                Some(path) => {
                    let text = std::fs::read_to_string(&path).map_err(|e| {
                        anyhow::anyhow!("cannot read bundle {}: {e}", path.display())
                    })?;
                    Some(serde_json::from_str::<Value>(&text).map_err(|e| {
                        anyhow::anyhow!("bundle {} is not valid json: {e}", path.display())
                    })?)
                }
                None => None,
            };
            let generation_lines = match generation {
                Some(path) => Some(std::fs::read_to_string(&path).map_err(|e| {
                    anyhow::anyhow!("cannot read generation file {}: {e}", path.display())
                })?),
                None => None,
            };
            let (path, body) = views_patch_request(
                &view_id,
                &description,
                &layer,
                bundle,
                generation_lines,
                author_task_id.as_deref(),
            )?;
            let key = new_idempotency_key(idempotency_key);
            let value = daemon_request_keyed("POST", &path, Some(body), Some(&key)).await?;
            print_keyed(value, &key);
        }
        ViewsCommands::Apply {
            view_id,
            patch_id,
            confirm_capability_widening,
        } => {
            print_json(
                &daemon_request(
                    "POST",
                    &format!(
                        "/api/views/{}/patches/{}/apply",
                        seg(&view_id),
                        seg(&patch_id)
                    ),
                    Some(json!({
                        "confirm_capability_widening": confirm_capability_widening
                    })),
                )
                .await?,
            );
        }
        ViewsCommands::Rollback {
            view_id,
            to_version,
        } => {
            print_json(
                &daemon_request(
                    "POST",
                    &format!("/api/views/{}/rollback", seg(&view_id)),
                    Some(json!({ "to_version": to_version })),
                )
                .await?,
            );
        }
        ViewsCommands::Pin {
            view_id,
            version,
            confirm_capability_widening,
        } => {
            print_json(
                &daemon_request(
                    "POST",
                    &format!("/api/views/{}/pin", seg(&view_id)),
                    Some(json!({
                        "version": version,
                        "confirm_capability_widening": confirm_capability_widening
                    })),
                )
                .await?,
            );
        }
        ViewsCommands::Retire { view_id } => {
            print_json(
                &daemon_request(
                    "POST",
                    &format!("/api/views/{}/retire", seg(&view_id)),
                    Some(json!({})),
                )
                .await?,
            );
        }
        ViewsCommands::Export {
            view_id,
            version,
            out,
        } => {
            let path = match version {
                Some(v) => format!("/api/views/{}/export?version={v}", seg(&view_id)),
                None => format!("/api/views/{}/export", seg(&view_id)),
            };
            let html = daemon_request_text(&path).await?;
            match out {
                Some(path) => {
                    std::fs::write(&path, &html)?;
                    print_json(&json!({
                        "ok": true,
                        "view_id": view_id,
                        "version": version,
                        "path": path.display().to_string(),
                        "bytes": html.len(),
                    }));
                }
                None => print!("{html}"),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_sends_shell_and_argv_shapes() {
        let body = create_task_body(
            std::path::Path::new("/tmp/repo"),
            "do it",
            None,
            &["cargo test".to_string()],
            &["[\"cargo\",\"check\"]".to_string()],
            Some("strong"),
            None,
            "worktree",
            Some("main"),
            json!({"max_estimated_cost_usd": 2.5}),
            None,
            json!({}),
        )
        .unwrap();
        let verification = body["verification"].as_array().unwrap();
        assert_eq!(verification[0]["name"], "cargo test");
        assert_eq!(verification[0]["shell"], "cargo test");
        assert!(
            verification[0].get("command").is_none(),
            "B5: no command field"
        );
        assert_eq!(verification[1]["argv"], json!(["cargo", "check"]));
        assert_eq!(body["routing"]["minimum_tier"], "strong");
        assert_eq!(body["base_ref"], "main");
        assert!(
            body.get("source_kind").is_none(),
            "H2: no client provenance"
        );
    }

    #[test]
    fn invalid_tier_and_argv_rejected() {
        assert!(validate_tier(Some("Strong")).is_err());
        assert!(validate_tier(Some("strong")).is_ok());
        assert!(create_task_body(
            std::path::Path::new("/tmp/repo"),
            "x",
            None,
            &[],
            &["not json".to_string()],
            None,
            None,
            "worktree",
            None,
            json!({}),
            None,
            json!({}),
        )
        .is_err());
    }

    #[test]
    fn follow_terminates_on_parked_states() {
        assert!(follow_is_done("succeeded_verified"));
        assert!(follow_is_done("needs_attention"));
        assert!(follow_is_done("interrupted"));
        assert!(!follow_is_done("running"));
        assert!(!follow_is_done("waiting_approval"));
    }

    #[test]
    fn idempotency_key_generated_or_kept() {
        assert_eq!(new_idempotency_key(Some("abc".into())), "abc");
        assert_eq!(new_idempotency_key(Some("  abc  ".into())), "abc");
        assert!(new_idempotency_key(None).starts_with("cli_"));
        assert!(new_idempotency_key(Some("  ".into())).starts_with("cli_"));
        // Capped like the server (200 chars + truncation mark).
        assert!(new_idempotency_key(Some("x".repeat(500))).chars().count() == 200);
    }

    #[test]
    fn views_patch_request_shapes() {
        // Describe: spawns the view-author task.
        let (path, body) =
            views_patch_request("office", "two floors", "structure", None, None, None).unwrap();
        assert_eq!(path, "/api/views/office/patch/describe");
        assert_eq!(body["description"], "two floors");
        // Generation lines propose directly, author recorded.
        let (path, body) = views_patch_request(
            "office",
            "two floors",
            "skin",
            None,
            Some("root = Panel()".to_string()),
            Some("task_1"),
        )
        .unwrap();
        assert_eq!(path, "/api/views/office/patch/propose");
        assert_eq!(body["generation_lines"], "root = Panel()");
        assert_eq!(body["author_task_id"], "task_1");
        // Both shapes / bad layer are named errors.
        assert!(views_patch_request(
            "office",
            "x",
            "structure",
            Some(json!({})),
            Some("root = Panel()".to_string()),
            None
        )
        .is_err());
        assert!(views_patch_request("office", "x", "code", None, None, None).is_err());
    }

    #[test]
    fn waive_process_request_shape() {
        let (path, body) = waive_process_request("task_1", "process_2", Some("  flake  "));
        assert_eq!(path, "/api/tasks/task_1/processes/process_2/waive");
        assert_eq!(body, json!({"reason": "flake"}));
        // Reason optional; blank reason is no reason.
        let (_, body) = waive_process_request("task_1", "process_2", None);
        assert_eq!(body, json!({"reason": null}));
        let (_, body) = waive_process_request("task_1", "process_2", Some("   "));
        assert_eq!(body, json!({"reason": null}));
        // Ids are segment-encoded, never path-shaping.
        let (path, _) = waive_process_request("a/b", "c d", None);
        assert_eq!(path, "/api/tasks/a%2Fb/processes/c%20d/waive");
    }

    #[test]
    fn decide_body_sends_ttl_not_absolute_expiry() {
        // B4: identical body on retry — no client timestamp.
        let body = decide_body(true, "run", 24, Some("ok"));
        assert_eq!(body["decision"], "approve");
        assert_eq!(body["grant_ttl_ms"], 24 * 60 * 60 * 1000);
        assert!(body.get("grant_expires_at_ms").is_none());
        assert_eq!(body, decide_body(true, "run", 24, Some("ok")));
        // Once/deny mint no grant: no ttl.
        assert_eq!(
            decide_body(true, "once", 24, None)["grant_ttl_ms"],
            json!(null)
        );
        assert_eq!(
            decide_body(false, "run", 24, None)["grant_ttl_ms"],
            json!(null)
        );
    }
    #[test]
    fn tree_children_roots_integrate_request_shapes() {
        assert_eq!(
            tree_request("task_1", false, None, None),
            "/api/tasks/task_1/tree"
        );
        assert_eq!(
            tree_request("task_1", true, Some(2), Some(5)),
            "/api/tasks/task_1/tree?flat=true&after_seq=2&limit=5"
        );
        assert_eq!(
            children_request("a/b", Some(1), None),
            "/api/tasks/a%2Fb/children?after_seq=1"
        );
        assert_eq!(roots_request(None), "/api/roots");
        assert_eq!(roots_request(Some(3)), "/api/roots?limit=3");
        let (path, body) =
            integrate_request("child_1", "integrated", Some("  reviewed  "), true).unwrap();
        assert_eq!(path, "/api/tasks/child_1/integration");
        assert_eq!(
            body,
            json!({"status": "integrated", "note": "reviewed", "accept_unverified": true})
        );
        // Typos and unreasoned accept-unverified fail locally.
        assert!(integrate_request("child_1", "merged", None, false).is_err());
        assert!(integrate_request("child_1", "integrated", None, true).is_err());
        assert!(integrate_request("child_1", "rejected", None, false).is_ok());
    }

    #[test]
    fn direct_tree_children_roots_read_only_shapes() {
        // --direct inspection mirrors the api shapes from the
        // read-only store: nested + flat tree, children page,
        // roots aggregates.
        let home = std::env::temp_dir().join(format!(
            "harness-cli-direct-tree-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let store = kernel::OwnerStore::open(&home, kernel::Redactor::default()).unwrap();
        let mut req = kernel::CreateTaskRequest::new("root prompt");
        req.repo_path = Some("/tmp/repo".to_string());
        let root = store.create_task(&req, None, None, None).unwrap();
        let child = store
            .spawn_child(
                &root.run.id,
                &kernel::SpawnChildRequest::new("child brief"),
                "cli-direct-spawn",
            )
            .unwrap();
        let ro = kernel::ReadOnlyStore::open_read_only(&home, kernel::Redactor::default()).unwrap();

        let nested = direct_tree_value(&ro, &child.task.id, false, None, None).unwrap();
        assert_eq!(nested["root_task_id"], json!(root.task.id));
        assert_eq!(nested["direct"], true);
        assert_eq!(nested["tree"]["task"]["id"], json!(root.task.id));
        assert_eq!(
            nested["tree"]["children"][0]["task"]["id"],
            json!(child.task.id)
        );
        assert!(nested["snapshot_seq"].as_i64().unwrap() > 0);

        let flat = direct_tree_value(&ro, &root.task.id, true, Some(1), Some(1)).unwrap();
        assert_eq!(flat["total"], 2);
        assert_eq!(flat["nodes"].as_array().unwrap().len(), 1);
        assert_eq!(flat["nodes"][0]["seq"], 2);
        assert_eq!(flat["nodes"][0]["task"]["id"], json!(child.task.id));
        assert_eq!(flat["has_more"], false);

        let children = direct_children_value(&ro, &root.task.id, None, None).unwrap();
        assert_eq!(children["total"], 1);
        assert_eq!(children["children"][0]["task"]["id"], json!(child.task.id));
        assert_eq!(children["review_queue"], json!([]));

        let roots = direct_roots_value(&ro, None).unwrap();
        assert_eq!(roots["roots"].as_array().unwrap().len(), 1);
        assert_eq!(roots["roots"][0]["task_count"], 2);
        assert_eq!(roots["roots"][0]["root"]["id"], json!(root.task.id));
        assert!(roots["roots"][0]["budget"]["allocated"].is_object());

        assert!(direct_tree_value(&ro, "task_nope", false, None, None).is_err());
    }
}
