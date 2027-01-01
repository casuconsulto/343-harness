//! Slice 2 child-agent store surface (spec §5–§12): spawn
//! transaction with caps/idempotency/ancestry/recursive-brief
//! tripwire, durable budget subdivision over
//! `budget_reservations`, tree/children/roots queries, cancel
//! cascade, integration marking, and grant inheritance with
//! provenance. Executor tool execution (lane B) calls these
//! through the kernel; a child never holds a store handle.
//!
//! Event vocabulary is exactly spec §12.2: `child.spawned`,
//! `child.spawn_rejected`, `child.message_queued`,
//! `child.wait_started`, `child.wait_finished`,
//! `child.handoff`, `child.cancelled`,
//! `child.integration_marked`, `budget.allocated`,
//! `budget.released`, `budget.topped_up`, `budget.exhausted`,
//! `grant.inherited`, `grant.inheritance_void`. Every payload
//! carries `root_task_id` / `parent_task_id` / `depth` where a
//! task context exists.

use crate::model::*;
use crate::sha256::sha256_hex;
use crate::store::{
    command_hash, command_record_tx, command_replay_tx, get_grant_tx, get_run_tx, get_task_tx,
    grant_from_row, run_from_row, set_owner_only, task_from_row, validate_grant_scope, KernelStore,
    StoreError, StoreResult,
};
use rusqlite::{params, OptionalExtension, Transaction};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

const BRIEF_MAX_BYTES: usize = 128 * 1024;
const PARENT_SUMMARY_MAX_BYTES: usize = 16 * 1024;
/// Parent keeps 25% of its remainder unallocated unless the
/// spawn/topup explicitly spends the reserve (spec §8.1).
const RESERVE_NUMERATOR: u64 = 1;
const RESERVE_DENOMINATOR: u64 = 4;
/// Default child allocation: a quarter of the parent's
/// available (post-reserve) remainder.
const DEFAULT_SHARE_NUMERATOR: u64 = 1;
const DEFAULT_SHARE_DENOMINATOR: u64 = 4;

fn tree_fields(task: &TaskRow) -> Value {
    json!({
        "root_task_id": task.root_task_id,
        "parent_task_id": task.parent_task_id,
        "parent_run_id": task.parent_run_id,
        "depth": task.depth,
        "role": task.role,
    })
}

fn merge_payload(base: Value, extra: Value) -> Value {
    let mut out = base;
    if let (Some(obj), Some(extra_obj)) = (out.as_object_mut(), extra.as_object()) {
        for (key, value) in extra_obj {
            obj.insert(key.clone(), value.clone());
        }
    }
    out
}

// ---- budget arithmetic over reservations ----

fn zero_budget() -> Budget {
    Budget {
        max_model_steps: 0,
        max_tool_calls: 0,
        max_wall_secs: 0,
        max_estimated_cost_usd: Some(0.0),
        max_input_tokens: Some(0),
        max_output_tokens: Some(0),
    }
}

/// Sum child allocations. An uncapped dimension in any child
/// makes the sum uncapped in that dimension (it claims an
/// unbounded share), which drives the parent remainder in
/// that dimension to zero rather than pretending it is free.
fn sum_allocations(allocations: &[Budget]) -> Budget {
    let mut total = zero_budget();
    for allocation in allocations {
        total.max_model_steps = total
            .max_model_steps
            .saturating_add(allocation.max_model_steps);
        total.max_tool_calls = total
            .max_tool_calls
            .saturating_add(allocation.max_tool_calls);
        total.max_wall_secs = total.max_wall_secs.saturating_add(allocation.max_wall_secs);
        total.max_estimated_cost_usd = match (
            total.max_estimated_cost_usd,
            allocation.max_estimated_cost_usd,
        ) {
            (Some(a), Some(b)) => Some(a + b),
            _ => None,
        };
        total.max_input_tokens = match (total.max_input_tokens, allocation.max_input_tokens) {
            (Some(a), Some(b)) => Some(a.saturating_add(b)),
            _ => None,
        };
        total.max_output_tokens = match (total.max_output_tokens, allocation.max_output_tokens) {
            (Some(a), Some(b)) => Some(a.saturating_add(b)),
            _ => None,
        };
    }
    total
}

/// Parent remainder (spec §8.1): allocation − own consumed −
/// active child allocations − released child consumption.
/// Released children's unused share has returned; their
/// consumed share stays charged.
fn remainder_of(
    allocation: &Budget,
    own_consumed: &BudgetConsumption,
    active_allocations: &[Budget],
    released_consumed: &BudgetConsumption,
) -> Budget {
    let active = sum_allocations(active_allocations);
    Budget {
        max_model_steps: allocation
            .max_model_steps
            .saturating_sub(own_consumed.model_steps)
            .saturating_sub(active.max_model_steps)
            .saturating_sub(released_consumed.model_steps),
        max_tool_calls: allocation
            .max_tool_calls
            .saturating_sub(own_consumed.tool_calls)
            .saturating_sub(active.max_tool_calls)
            .saturating_sub(released_consumed.tool_calls),
        max_wall_secs: allocation
            .max_wall_secs
            .saturating_sub(own_consumed.wall_secs)
            .saturating_sub(active.max_wall_secs)
            .saturating_sub(released_consumed.wall_secs),
        max_estimated_cost_usd: allocation.max_estimated_cost_usd.map(|cap| {
            (cap - own_consumed.estimated_cost_usd
                - active.max_estimated_cost_usd.unwrap_or(f64::INFINITY)
                - released_consumed.estimated_cost_usd)
                .max(0.0)
        }),
        max_input_tokens: allocation.max_input_tokens.map(|cap| {
            cap.saturating_sub(own_consumed.input_tokens)
                .saturating_sub(active.max_input_tokens.unwrap_or(u64::MAX))
                .saturating_sub(released_consumed.input_tokens)
        }),
        max_output_tokens: allocation.max_output_tokens.map(|cap| {
            cap.saturating_sub(own_consumed.output_tokens)
                .saturating_sub(active.max_output_tokens.unwrap_or(u64::MAX))
                .saturating_sub(released_consumed.output_tokens)
        }),
    }
}

/// Remainder minus the parent reserve, unless the caller
/// explicitly spends it.
fn available_of(remainder: &Budget, use_reserve: bool) -> Budget {
    if use_reserve {
        return remainder.clone();
    }
    let reserve = remainder.share(RESERVE_NUMERATOR, RESERVE_DENOMINATOR);
    Budget {
        max_model_steps: remainder
            .max_model_steps
            .saturating_sub(reserve.max_model_steps),
        max_tool_calls: remainder
            .max_tool_calls
            .saturating_sub(reserve.max_tool_calls),
        max_wall_secs: remainder
            .max_wall_secs
            .saturating_sub(reserve.max_wall_secs),
        max_estimated_cost_usd: remainder
            .max_estimated_cost_usd
            .map(|cap| (cap - reserve.max_estimated_cost_usd.unwrap_or(0.0)).max(0.0)),
        max_input_tokens: remainder
            .max_input_tokens
            .map(|cap| cap.saturating_sub(reserve.max_input_tokens.unwrap_or(0))),
        max_output_tokens: remainder
            .max_output_tokens
            .map(|cap| cap.saturating_sub(reserve.max_output_tokens.unwrap_or(0))),
    }
}

fn reservation_from_row(row: &rusqlite::Row) -> rusqlite::Result<BudgetReservationRow> {
    let allocated_json: String = row.get("allocated_json")?;
    let consumed_json: String = row.get("consumed_json")?;
    Ok(BudgetReservationRow {
        id: row.get("id")?,
        root_task_id: row.get("root_task_id")?,
        task_id: row.get("task_id")?,
        parent_task_id: row.get("parent_task_id")?,
        allocated: serde_json::from_str(&allocated_json).unwrap_or_default(),
        consumed: serde_json::from_str(&consumed_json).unwrap_or_default(),
        status: row.get("status")?,
        created_at_ms: row.get("created_at_ms")?,
        updated_at_ms: row.get("updated_at_ms")?,
    })
}

pub(crate) fn get_reservation_tx(
    tx: &Transaction,
    task_id: &str,
) -> StoreResult<Option<BudgetReservationRow>> {
    Ok(tx
        .query_row(
            "SELECT * FROM budget_reservations WHERE task_id = ?1",
            params![task_id],
            reservation_from_row,
        )
        .optional()?)
}

/// Reservation for a task, synthesizing (and persisting) one
/// from the task's effective budget when missing — legacy rows
/// the migration could not see, or a child created before this
/// code path existed. Synthesis never invents budget: the
/// allocation is exactly the recorded allocation/task budget.
pub(crate) fn ensure_reservation_tx(
    tx: &Transaction,
    task: &TaskRow,
) -> StoreResult<BudgetReservationRow> {
    if let Some(existing) = get_reservation_tx(tx, &task.id)? {
        return Ok(existing);
    }
    let allocated = task
        .effective_budget()
        .map_err(|e| StoreError::Other(anyhow::anyhow!(e)))?;
    let now = now_ms();
    tx.execute(
        "INSERT INTO budget_reservations(id, root_task_id, task_id, parent_task_id, allocated_json, consumed_json, status, created_at_ms, updated_at_ms)
         VALUES(?1, ?2, ?3, ?4, ?5, '{}', 'active', ?6, ?6)",
        params![
            new_id("budget"),
            task.root_task_id,
            task.id,
            task.parent_task_id,
            serde_json::to_string(&allocated).unwrap_or_else(|_| "{}".into()),
            now
        ],
    )?;
    Ok(get_reservation_tx(tx, &task.id)?.expect("just inserted"))
}

fn child_reservations_tx(
    tx: &Transaction,
    parent_task_id: &str,
) -> StoreResult<Vec<BudgetReservationRow>> {
    let mut stmt = tx.prepare(
        "SELECT * FROM budget_reservations WHERE parent_task_id = ?1 ORDER BY created_at_ms",
    )?;
    let rows = stmt.query_map(params![parent_task_id], reservation_from_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub(crate) fn parent_remainder_tx(
    tx: &Transaction,
    parent: &TaskRow,
) -> StoreResult<(BudgetReservationRow, Budget)> {
    let own = ensure_reservation_tx(tx, parent)?;
    let children = child_reservations_tx(tx, &parent.id)?;
    let active: Vec<Budget> = children
        .iter()
        .filter(|row| row.status == "active")
        .map(|row| row.allocated.clone())
        .collect();
    let mut released_consumed = BudgetConsumption::default();
    for row in children.iter().filter(|row| row.status != "active") {
        released_consumed = released_consumed.saturating_add(&row.consumed);
    }
    let remainder = remainder_of(&own.allocated, &own.consumed, &active, &released_consumed);
    Ok((own, remainder))
}

/// Release a child's unused allocation back to its parent
/// (spec §8.1). Idempotent: an already-released reservation
/// returns its recorded amounts with `replayed: true` and
/// appends no second event. Roots cannot release (the root
/// reservation is the tree budget).
pub(crate) fn release_budget_tx(
    store: &KernelStore,
    tx: &Transaction,
    task: &TaskRow,
    reason: &str,
    actor_kind: &str,
) -> StoreResult<BudgetRelease> {
    let reservation = ensure_reservation_tx(tx, task)?;
    let released = BudgetConsumption::released_from(&reservation.allocated, &reservation.consumed);
    if reservation.status == "released" {
        return Ok(BudgetRelease {
            task_id: task.id.clone(),
            released,
            consumed: reservation.consumed,
            event_seq: None,
            replayed: true,
        });
    }
    if task.parent_task_id.is_none() {
        return Err(StoreError::Validation(
            "root task budget cannot be released; it is the tree budget".into(),
        ));
    }
    let now = now_ms();
    tx.execute(
        "UPDATE budget_reservations SET status = 'released', updated_at_ms = ?1 WHERE task_id = ?2",
        params![now, task.id],
    )?;
    let seq = store.append_event_tx(
        tx,
        Some(&task.id),
        None,
        "budget.released",
        actor_kind,
        None,
        merge_payload(
            tree_fields(task),
            json!({
                "task_id": task.id,
                "reason": reason,
                "allocated": reservation.allocated,
                "consumed": reservation.consumed,
                "released": released,
            }),
        ),
    )?;
    Ok(BudgetRelease {
        task_id: task.id.clone(),
        released,
        consumed: reservation.consumed,
        event_seq: Some(seq),
        replayed: false,
    })
}

/// Resume of a child whose allocation was released at a
/// terminal transition (spec §8.1: resume mints no fresh
/// budget): the unused share must still fit the parent's
/// remainder, otherwise the resume would double-spend money
/// the parent already reallocated. Reactivates the
/// reservation in the resume transaction; a parent topup
/// first (which reactivates at consumed+topup) is the way
/// through a refusal.
pub(crate) fn reactivate_reservation_on_resume_tx(
    store: &KernelStore,
    tx: &Transaction,
    task_id: &str,
) -> StoreResult<()> {
    if store.schema_version() < 2 {
        return Ok(());
    }
    let Some(task) = get_task_tx(tx, task_id)? else {
        return Ok(());
    };
    let Some(parent_task_id) = task.parent_task_id.clone() else {
        return Ok(());
    };
    let reservation = ensure_reservation_tx(tx, &task)?;
    if reservation.status == "active" {
        return Ok(());
    }
    let unused = reservation.allocated.remaining_after(&reservation.consumed);
    let parent = get_task_tx(tx, &parent_task_id)?
        .ok_or_else(|| StoreError::NotFound(format!("task {parent_task_id}")))?;
    let (_own, remainder) = parent_remainder_tx(tx, &parent)?;
    if !unused.is_within(&remainder) {
        return Err(StoreError::InvalidTransition(format!(
            "budget_remainder_insufficient_for_resume: child {task_id} unused allocation no longer fits the parent remainder; top up the child first"
        )));
    }
    tx.execute(
        "UPDATE budget_reservations SET status = 'active', updated_at_ms = ?1 WHERE task_id = ?2",
        params![now_ms(), task_id],
    )?;
    store.append_event_tx(
        tx,
        Some(task_id),
        None,
        "budget.allocated",
        "kernel",
        None,
        merge_payload(
            tree_fields(&task),
            json!({
                "task_id": task_id,
                "allocated": reservation.allocated,
                "reactivated_on_resume": true,
            }),
        ),
    )?;
    Ok(())
}

/// Merge cumulative consumption into a task's reservation
/// (monotonic per dimension) and emit `budget.exhausted` on
/// the crossing. Returns the resulting status, or `None` when
/// the task has no reservation row yet (pre-v2 read shapes).
pub(crate) fn record_consumption_tx(
    store: &KernelStore,
    tx: &Transaction,
    task: &TaskRow,
    consumption: &BudgetConsumption,
) -> StoreResult<Option<BudgetStatus>> {
    let Some(reservation) = get_reservation_tx(tx, &task.id)? else {
        return Ok(None);
    };
    let was_exhausted = reservation.consumed.exhausts(&reservation.allocated);
    let consumed = reservation.consumed.merged_max(consumption);
    if consumed != reservation.consumed {
        tx.execute(
            "UPDATE budget_reservations SET consumed_json = ?1, updated_at_ms = ?2 WHERE task_id = ?3",
            params![
                serde_json::to_string(&consumed).unwrap_or_else(|_| "{}".into()),
                now_ms(),
                task.id
            ],
        )?;
    }
    let exhausted = consumed.exhausts(&reservation.allocated);
    if exhausted && !was_exhausted {
        store.append_event_tx(
            tx,
            Some(&task.id),
            None,
            "budget.exhausted",
            "kernel",
            None,
            merge_payload(
                tree_fields(task),
                json!({
                    "task_id": task.id,
                    "reason": "budget_exhausted",
                    "allocated": reservation.allocated,
                    "consumed": consumed,
                }),
            ),
        )?;
    }
    Ok(Some(BudgetStatus {
        task_id: task.id.clone(),
        allocated: reservation.allocated.clone(),
        consumed,
        remaining: reservation.allocated.remaining_after(&consumed),
        exhausted,
        reservation_status: reservation.status.clone(),
    }))
}

/// Void every grant inherited (directly or transitively) from
/// `source_grant_id`: revoke the rows and emit one
/// `grant.inheritance_void` per voided grant (spec §9.1).
/// Already-revoked rows are untouched.
pub(crate) fn void_inherited_tx(
    store: &KernelStore,
    tx: &Transaction,
    source_grant_id: &str,
    reason: &str,
) -> StoreResult<Vec<String>> {
    let mut voided = Vec::new();
    let mut frontier = vec![source_grant_id.to_string()];
    while let Some(source_id) = frontier.pop() {
        let children: Vec<GrantRow> = {
            let mut stmt = tx.prepare(
                "SELECT * FROM grants WHERE inherited_from_grant_id = ?1 AND revoked_at_ms IS NULL ORDER BY created_at_ms",
            )?;
            let rows = stmt.query_map(params![source_id], grant_from_row)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };
        for child in children {
            tx.execute(
                "UPDATE grants SET revoked_at_ms = ?1 WHERE id = ?2 AND revoked_at_ms IS NULL",
                params![now_ms(), child.id],
            )?;
            let task_fields = match &child.task_id {
                Some(task_id) => get_task_tx(tx, task_id)?
                    .map(|task| tree_fields(&task))
                    .unwrap_or_else(|| json!({})),
                None => json!({}),
            };
            store.append_event_tx(
                tx,
                child.task_id.as_deref(),
                child.run_id.as_deref(),
                "grant.inheritance_void",
                "kernel",
                None,
                merge_payload(
                    task_fields,
                    json!({
                        "grant_id": child.id,
                        "inherited_from_grant_id": source_id,
                        "reason": reason,
                    }),
                ),
            )?;
            frontier.push(child.id.clone());
            voided.push(child.id);
        }
    }
    Ok(voided)
}

/// Is an inherited grant's source chain still live? Rechecked
/// on every grant read (spec §9.1): revocation cascades
/// eagerly, but expiry does not write, so a source that merely
/// expired must still void the inheritance at use time.
pub(crate) fn grant_source_chain_live_tx(
    tx: &rusqlite::Connection,
    grant: &GrantRow,
    at_ms: i64,
) -> StoreResult<bool> {
    let mut source_id = grant.inherited_from_grant_id.clone();
    let mut hops = 0;
    while let Some(id) = source_id {
        hops += 1;
        if hops > 64 {
            return Ok(false);
        }
        let Some(source) = get_grant_tx(tx, &id)? else {
            return Ok(false);
        };
        if !source.is_enforceable(at_ms) {
            return Ok(false);
        }
        source_id = source.inherited_from_grant_id.clone();
    }
    Ok(true)
}

fn ancestry_tx(tx: &Transaction, task_id: &str) -> StoreResult<Vec<TaskRow>> {
    let mut chain = Vec::new();
    let mut current = get_task_tx(tx, task_id)?;
    let mut hops = 0;
    while let Some(task) = current {
        hops += 1;
        if hops > 128 {
            return Err(StoreError::Other(anyhow::anyhow!(
                "task ancestry for {task_id} exceeds 128 hops; parent pointers are corrupt"
            )));
        }
        let parent_id = task.parent_task_id.clone();
        chain.push(task);
        current = match parent_id {
            Some(parent_id) => get_task_tx(tx, &parent_id)?,
            None => None,
        };
    }
    chain.reverse();
    Ok(chain)
}

fn is_descendant_tx(tx: &Transaction, ancestor_task_id: &str, task_id: &str) -> StoreResult<bool> {
    if ancestor_task_id == task_id {
        return Ok(false);
    }
    let chain = ancestry_tx(tx, task_id)?;
    Ok(chain.iter().any(|task| task.id == ancestor_task_id))
}

fn assert_descendant_tx(
    tx: &Transaction,
    ancestor_task_id: &str,
    task_id: &str,
    action: &str,
) -> StoreResult<TaskRow> {
    let task =
        get_task_tx(tx, task_id)?.ok_or_else(|| StoreError::NotFound(format!("task {task_id}")))?;
    if !is_descendant_tx(tx, ancestor_task_id, task_id)? {
        return Err(StoreError::Validation(format!(
            "not_descendant: task {task_id} is not a descendant of {ancestor_task_id}; {action} may only address own descendants"
        )));
    }
    Ok(task)
}

// ---- routing attenuation (spec §10.1) ----

fn tier_rank(tier: Option<&str>) -> i64 {
    match tier {
        Some("weak") => 1,
        Some("standard") => 2,
        Some("strong") => 3,
        _ => 0,
    }
}

fn tier_name(rank: i64) -> Option<&'static str> {
    match rank {
        1 => Some("weak"),
        2 => Some("standard"),
        3 => Some("strong"),
        _ => None,
    }
}

fn role_default_tier(role: Option<&str>) -> Option<&'static str> {
    match role {
        Some("implement" | "review" | "research") => Some("standard"),
        Some("test" | "mechanical") => Some("weak"),
        _ => None,
    }
}

struct SpawnReject {
    code: &'static str,
    message: String,
}

fn reject(code: &'static str, message: impl Into<String>) -> SpawnReject {
    SpawnReject {
        code,
        message: message.into(),
    }
}

fn routing_string_list(value: &Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Compute the child's stored routing object from the parent's
/// routing and the spawn request, enforcing attenuation:
/// tier never drops below the parent's without explicit
/// recorded approval, allowed entries only narrow, denied
/// entries union, vision/context floors only rise, unknown
/// cost only when the parent already allowed it, and the
/// requested model never inherits.
fn attenuate_routing(
    parent_routing: &Value,
    req: &SpawnChildRequest,
) -> Result<Value, SpawnReject> {
    let requested = req.merged_routing();
    validate_routing_value(&requested).map_err(|e| reject("routing_attenuation", e))?;
    let mut out = serde_json::Map::new();

    let parent_tier = parent_routing.get("minimum_tier").and_then(Value::as_str);
    let requested_tier = requested.get("minimum_tier").and_then(Value::as_str);
    let effective_rank = match requested_tier {
        Some(tier) => {
            if tier_rank(Some(tier)) < tier_rank(parent_tier) && !req.allow_lower_tier {
                return Err(reject(
                    "routing_attenuation",
                    format!(
                        "child minimum_tier '{tier}' is below parent minimum_tier '{}'; set allow_lower_tier to record explicit approval",
                        parent_tier.unwrap_or("none")
                    ),
                ));
            }
            tier_rank(Some(tier))
        }
        None => tier_rank(parent_tier).max(tier_rank(role_default_tier(req.role.as_deref()))),
    };
    if let Some(name) = tier_name(effective_rank) {
        out.insert("minimum_tier".into(), json!(name));
    }

    let parent_allowed = routing_string_list(parent_routing, "allowed_entries");
    let requested_allowed = routing_string_list(&requested, "allowed_entries");
    let effective_allowed = if parent_allowed.is_empty() {
        requested_allowed
    } else if requested_allowed.is_empty() {
        parent_allowed.clone()
    } else {
        for entry in &requested_allowed {
            if !parent_allowed.contains(entry) {
                return Err(reject(
                    "routing_attenuation",
                    format!(
                        "child allowed_entries contains '{entry}' outside the parent's allowed entries"
                    ),
                ));
            }
        }
        requested_allowed
    };
    if !effective_allowed.is_empty() {
        out.insert("allowed_entries".into(), json!(effective_allowed));
    }

    let mut denied = routing_string_list(parent_routing, "denied_entries");
    for entry in routing_string_list(&requested, "denied_entries") {
        if !denied.contains(&entry) {
            denied.push(entry);
        }
    }
    if !denied.is_empty() {
        out.insert("denied_entries".into(), json!(denied));
    }

    let requires_vision = parent_routing
        .get("requires_vision")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || requested
            .get("requires_vision")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    if requires_vision {
        out.insert("requires_vision".into(), json!(true));
    }

    let min_context = [
        parent_routing
            .get("minimum_context_tokens")
            .and_then(Value::as_u64),
        requested
            .get("minimum_context_tokens")
            .and_then(Value::as_u64),
    ]
    .into_iter()
    .flatten()
    .max();
    if let Some(tokens) = min_context {
        out.insert("minimum_context_tokens".into(), json!(tokens));
    }

    let max_attempts = [
        parent_routing.get("max_attempts").and_then(Value::as_u64),
        requested.get("max_attempts").and_then(Value::as_u64),
    ]
    .into_iter()
    .flatten()
    .min();
    if let Some(attempts) = max_attempts {
        out.insert("max_attempts".into(), json!(attempts));
    }

    // Requested model is per-child and never inherits (§10.1).
    if let Some(model) = requested.get("requested_model").and_then(Value::as_str) {
        out.insert("requested_model".into(), json!(model));
    }

    // Lane is the child's own explicit choice; absent, the
    // executor defaults by depth (child lane below root).
    if let Some(lane) = requested.get("lane").and_then(Value::as_str) {
        out.insert("lane".into(), json!(lane));
    }

    let parent_unknown_cost = parent_routing
        .get("allow_unknown_cost")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let requested_unknown_cost = requested
        .get("allow_unknown_cost")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if requested_unknown_cost && !parent_unknown_cost {
        return Err(reject(
            "routing_attenuation",
            "child allow_unknown_cost widens the parent's routing; unknown-cost routing is inherited stricter only",
        ));
    }
    if parent_unknown_cost && requested_unknown_cost {
        out.insert("allow_unknown_cost".into(), json!(true));
    }

    // Entry/model pins are the child's own choice, bounded by
    // the parent's allowed entries when those exist.
    for key in ["pinned_entry", "provider"] {
        if let Some(pin) = requested.get(key).and_then(Value::as_str) {
            if !parent_allowed.is_empty() && !parent_allowed.iter().any(|entry| entry == pin) {
                return Err(reject(
                    "routing_attenuation",
                    format!("child {key} '{pin}' is outside the parent's allowed entries"),
                ));
            }
            out.insert(key.into(), json!(pin));
        }
    }
    for key in ["pinned_model", "model"] {
        if let Some(pin) = requested.get(key).and_then(Value::as_str) {
            out.insert(key.into(), json!(pin));
        }
    }
    let local_first = requested
        .get("local_first")
        .and_then(Value::as_bool)
        .or_else(|| parent_routing.get("local_first").and_then(Value::as_bool))
        .unwrap_or(false);
    if local_first {
        out.insert("local_first".into(), json!(true));
    }
    let cost_cap = [
        parent_routing
            .get("max_estimated_cost_usd")
            .and_then(Value::as_f64),
        requested
            .get("max_estimated_cost_usd")
            .and_then(Value::as_f64),
    ]
    .into_iter()
    .flatten()
    .fold(None::<f64>, |acc, cap| {
        Some(acc.map_or(cap, |a| a.min(cap)))
    });
    if let Some(cap) = cost_cap {
        out.insert("max_estimated_cost_usd".into(), json!(cap));
    }
    if req.prefer_distinct_entry {
        out.insert("prefer_distinct_entry".into(), json!(true));
    }
    Ok(Value::Object(out))
}

// ---- grant inheritance planning (spec §9.1) ----

struct PlannedGrant {
    scope: GrantScope,
    source_grant_id: String,
    expires_at_ms: i64,
}

const NEVER_INHERITABLE_RISKS: &[&str] = &[
    "destructive",
    "external",
    "unknown",
    "process_kill",
    "mcp_config_write",
];

fn parent_grants_tx(
    tx: &Transaction,
    parent_task_id: &str,
    parent_run_id: &str,
    at_ms: i64,
) -> StoreResult<Vec<GrantRow>> {
    let mut stmt = tx.prepare(
        "SELECT * FROM grants WHERE (task_id = ?1 AND (run_id IS NULL OR run_id = ?2))
            OR (task_id IS NULL AND run_id IS NULL)
         ORDER BY created_at_ms",
    )?;
    let rows = stmt.query_map(params![parent_task_id, parent_run_id], grant_from_row)?;
    let mut out = Vec::new();
    for row in rows {
        let grant = row?;
        if grant.is_enforceable(at_ms) && grant_source_chain_live_tx(tx, &grant, at_ms)? {
            out.push(grant);
        }
    }
    Ok(out)
}

fn plan_inherited_grants(
    parent_grants: &[GrantRow],
    requests: &[InheritedGrantRequest],
    child_workspace: WorkspaceMode,
    child_repo_path: Option<&str>,
    at_ms: i64,
) -> Result<Vec<PlannedGrant>, SpawnReject> {
    let mut planned = Vec::new();
    for request in requests {
        validate_grant_scope(&request.scope)
            .map_err(|e| reject("grant_attenuation", e.to_string()))?;
        if let Some(risk) = request.scope.risk_class.as_deref() {
            if NEVER_INHERITABLE_RISKS.contains(&risk) || risk.starts_with("secret") {
                return Err(reject(
                    "grant_not_inheritable",
                    format!(
                        "grant scope risk_class '{risk}' is never grant-covered for children and cannot be inherited"
                    ),
                ));
            }
        }
        if request.scope.is_checkout_scope() {
            // A worktree child has its own workspace and never
            // inherits the parent's checkout grant (§9.1); only
            // an existing-mode child in that same checkout may
            // rely on it, recorded at spawn.
            if child_workspace != WorkspaceMode::ExistingCheckout {
                return Err(reject(
                    "checkout_grant_not_inheritable",
                    "checkout grants do not inherit to worktree/read-only children; only an existing-mode child in the same checkout may rely on one",
                ));
            }
            let covers = match (request.scope.path.as_deref(), child_repo_path) {
                (Some(bound), Some(repo)) => {
                    let bound = Path::new(bound);
                    let repo = Path::new(repo);
                    repo == bound || repo.starts_with(bound)
                }
                _ => false,
            };
            if !covers {
                return Err(reject(
                    "grant_attenuation",
                    "inherited checkout grant path does not cover the child's checkout",
                ));
            }
        }
        let source = match &request.source_grant_id {
            Some(source_id) => parent_grants
                .iter()
                .find(|grant| &grant.id == source_id)
                .ok_or_else(|| {
                    reject(
                        "grant_attenuation",
                        format!(
                            "source grant {source_id} is not a live grant held by the parent"
                        ),
                    )
                })?,
            None => parent_grants
                .iter()
                .find(|grant| request.scope.is_subset_of(&grant.scope))
                .ok_or_else(|| {
                    reject(
                        "grant_attenuation",
                        "requested grant scope is not a subset of any live parent grant; grants attenuate only",
                    )
                })?,
        };
        if !request.scope.is_subset_of(&source.scope) {
            return Err(reject(
                "grant_attenuation",
                format!(
                    "requested grant scope is wider than source grant {} in some dimension; grants attenuate only",
                    source.id
                ),
            ));
        }
        let source_expiry = source.expires_at_ms.ok_or_else(|| {
            reject(
                "grant_attenuation",
                "source grant has no expiry and cannot be inherited",
            )
        })?;
        let expires_at_ms = request.expires_at_ms.unwrap_or(source_expiry);
        if expires_at_ms > source_expiry {
            return Err(reject(
                "grant_attenuation",
                "inherited grant expiry is later than the source grant's expiry",
            ));
        }
        if expires_at_ms <= at_ms {
            return Err(reject(
                "grant_attenuation",
                "inherited grant expiry is not in the future",
            ));
        }
        planned.push(PlannedGrant {
            scope: request.scope.clone(),
            source_grant_id: source.id.clone(),
            expires_at_ms,
        });
    }
    Ok(planned)
}

fn insert_inherited_grants_tx(
    store: &KernelStore,
    tx: &Transaction,
    child: &TaskRow,
    planned: &[PlannedGrant],
    now: i64,
) -> StoreResult<Vec<String>> {
    let mut ids = Vec::new();
    for grant in planned {
        let grant_id = new_id("grant");
        // Task-bound even for checkout shape: inheritance is
        // for this child only and must not leak to other tasks
        // in the checkout the way a task/run-NULL checkout
        // grant does.
        tx.execute(
            "INSERT INTO grants(id, task_id, run_id, scope_json, source, expires_at_ms, created_at_ms, inherited_from_grant_id)
             VALUES(?1, ?2, NULL, ?3, 'inherited', ?4, ?5, ?6)",
            params![
                grant_id,
                child.id,
                serde_json::to_string(&grant.scope).unwrap_or_else(|_| "{}".into()),
                grant.expires_at_ms,
                now,
                grant.source_grant_id
            ],
        )?;
        store.append_event_tx(
            tx,
            Some(&child.id),
            None,
            "grant.inherited",
            "kernel",
            None,
            merge_payload(
                tree_fields(child),
                json!({
                    "grant_id": grant_id,
                    "inherited_from_grant_id": grant.source_grant_id,
                    "scope": grant.scope,
                    "expires_at_ms": grant.expires_at_ms,
                }),
            ),
        )?;
        ids.push(grant_id);
    }
    Ok(ids)
}

impl KernelStore {
    /// Spawn a child task from a live parent run (spec §6.1,
    /// §5.2, §8.1, §9.1, §13). One transaction: idempotency
    /// replay, caps (depth/fanout/children-per-task/tree),
    /// child policy, recursive-brief tripwire, budget
    /// allocation against the parent remainder, routing and
    /// grant attenuation, brief artifact, task+run rows,
    /// reservation, inherited grants, and the
    /// `child.spawned` + `budget.allocated` events.
    ///
    /// `idempotency_key` is derived by the executor from
    /// (parent_run_id, tool_call_id) (§6.3); a retry replays
    /// the original child. Rejections append
    /// `child.spawn_rejected` with a named `reason_code` and
    /// return a Validation error whose message starts
    /// `spawn_rejected: <code>:`.
    pub fn spawn_child(
        &self,
        parent_run_id: &str,
        req: &SpawnChildRequest,
        idempotency_key: &str,
    ) -> StoreResult<SpawnedChild> {
        self.ensure_writable()?;
        if idempotency_key.trim().is_empty() {
            return Err(StoreError::Validation(
                "spawn_child requires an idempotency key derived from (parent_run_id, tool_call_id)"
                    .into(),
            ));
        }
        // Brief artifact bytes are content-addressed and
        // written pre-lock (same shape as create_artifact): a
        // rejected spawn leaves at most an orphan file with no
        // row, never a partial task.
        let redacted_brief = self.redactor.redact(&req.brief);
        let brief_hash = sha256_hex(redacted_brief.as_bytes());
        let brief_rel = format!("artifacts/sha256/{}/{}", &brief_hash[..2], brief_hash);
        let brief_abs = self.home.join(&brief_rel);
        if let Some(parent_dir) = brief_abs.parent() {
            std::fs::create_dir_all(parent_dir)
                .map_err(|e| StoreError::Other(anyhow::Error::from(e)))?;
        }
        if !brief_abs.exists() {
            let tmp = brief_abs.with_extension(format!("tmp{}", std::process::id()));
            std::fs::write(&tmp, redacted_brief.as_bytes())
                .map_err(|e| StoreError::Other(anyhow::Error::from(e)))?;
            set_owner_only(&tmp);
            let _ = std::fs::rename(&tmp, &brief_abs);
            let _ = std::fs::remove_file(&tmp);
        }

        let request_hash = command_hash(&[
            "spawn_child",
            parent_run_id,
            &serde_json::to_string(req).unwrap_or_default(),
        ]);
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        if let Some(resp) = command_replay_tx(&tx, idempotency_key, &request_hash)? {
            let task_id = resp["child_task_id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let run_id = resp["child_run_id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let task =
                get_task_tx(&tx, &task_id)?.ok_or_else(|| StoreError::NotFound(task_id.clone()))?;
            let run =
                get_run_tx(&tx, &run_id)?.ok_or_else(|| StoreError::NotFound(run_id.clone()))?;
            let allocated: Budget = serde_json::from_value(resp["allocated_budget"].clone())
                .unwrap_or_else(|_| task.effective_budget().unwrap_or_default());
            return Ok(SpawnedChild {
                brief_artifact_id: resp["brief_artifact_id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                depth: task.depth,
                spawn_seq: task.spawn_seq.unwrap_or(0),
                inherited_grant_ids: resp["inherited_grant_ids"]
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| item.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
                event_seq: resp["event_seq"].as_i64().unwrap_or(0),
                task,
                run,
                allocated_budget: allocated,
                replayed: true,
            });
        }

        let parent_run = get_run_tx(&tx, parent_run_id)?
            .ok_or_else(|| StoreError::NotFound(format!("run {parent_run_id}")))?;
        let parent = get_task_tx(&tx, &parent_run.task_id)?
            .ok_or_else(|| StoreError::NotFound(parent_run.task_id.clone()))?;

        // Every rejection after the parent is known records
        // child.spawn_rejected in the same transaction and
        // commits only that event.
        macro_rules! reject_spawn {
            ($reject:expr) => {{
                let rejection: SpawnReject = $reject;
                self.append_event_tx(
                    &tx,
                    Some(&parent.id),
                    Some(parent_run_id),
                    "child.spawn_rejected",
                    "agent",
                    Some(parent_run_id),
                    merge_payload(
                        tree_fields(&parent),
                        json!({
                            "reason_code": rejection.code,
                            "reason": rejection.message,
                            "child_depth": parent.depth + 1,
                            "role": req.role,
                            "title": req.title,
                            "workspace_mode": req.workspace_mode.as_str(),
                            "brief_sha256": brief_hash,
                        }),
                    ),
                )?;
                tx.commit()?;
                return Err(StoreError::Validation(format!(
                    "spawn_rejected: {}: {}",
                    rejection.code, rejection.message
                )));
            }};
        }

        let config = self.kernel_config();
        let now = now_ms();

        if req.brief.trim().is_empty() {
            reject_spawn!(reject("invalid_brief", "brief must not be empty"));
        }
        if req.brief.len() > BRIEF_MAX_BYTES {
            reject_spawn!(reject(
                "invalid_brief",
                format!("brief exceeds {BRIEF_MAX_BYTES} bytes")
            ));
        }
        if let Some(summary) = &req.parent_summary {
            if summary.len() > PARENT_SUMMARY_MAX_BYTES {
                reject_spawn!(reject(
                    "invalid_context",
                    format!("parent_summary exceeds {PARENT_SUMMARY_MAX_BYTES} bytes")
                ));
            }
        }
        if let Some(role) = &req.role {
            if role.trim().is_empty() || role.len() > 64 {
                reject_spawn!(reject(
                    "invalid_role",
                    "role must be a non-empty label of at most 64 bytes"
                ));
            }
        }
        if !run_is_live(&parent_run.status) || run_is_terminal(&parent.status) {
            reject_spawn!(reject(
                "parent_not_live",
                format!(
                    "parent run {parent_run_id} is {} and cannot spawn children",
                    parent_run.status
                )
            ));
        }
        match parent.child_policy_enum() {
            ChildPolicy::Deny => {
                reject_spawn!(reject(
                    "child_policy_deny",
                    "parent task child_policy is deny; this subtree cannot spawn"
                ));
            }
            ChildPolicy::ApproveEach if !req.spawn_approved => {
                reject_spawn!(reject(
                    "child_policy_approve_each",
                    "parent task child_policy is approve_each; spawn requires user approval first"
                ));
            }
            _ => {}
        }

        // Caps, counted and inserted in this transaction (§5.2).
        let child_depth = parent.depth + 1;
        if child_depth > config.max_child_depth as i64 {
            reject_spawn!(reject(
                "max_child_depth",
                format!(
                    "child depth {child_depth} exceeds max_child_depth {}",
                    config.max_child_depth
                )
            ));
        }
        let fanout: i64 = tx.query_row(
            "SELECT COUNT(*) FROM tasks WHERE parent_run_id = ?1
               AND status NOT IN ('succeeded_verified','succeeded_unverified','failed','failed_verification','cancelled')",
            params![parent_run_id],
            |row| row.get(0),
        )?;
        if fanout >= config.max_fanout_per_run as i64 {
            reject_spawn!(reject(
                "max_fanout_per_run",
                format!(
                    "parent run already has {fanout} non-terminal children (max_fanout_per_run {})",
                    config.max_fanout_per_run
                )
            ));
        }
        let children_total: i64 = tx.query_row(
            "SELECT COUNT(*) FROM tasks WHERE parent_task_id = ?1",
            params![parent.id],
            |row| row.get(0),
        )?;
        if children_total >= config.max_children_per_task as i64 {
            reject_spawn!(reject(
                "max_children_per_task",
                format!(
                    "parent task already spawned {children_total} children (max_children_per_task {})",
                    config.max_children_per_task
                )
            ));
        }
        let tree_total: i64 = tx.query_row(
            "SELECT COUNT(*) FROM tasks WHERE root_task_id = ?1",
            params![parent.root_task_id],
            |row| row.get(0),
        )?;
        if tree_total >= config.max_tree_tasks as i64 {
            reject_spawn!(reject(
                "max_tree_tasks",
                format!(
                    "tree already has {tree_total} tasks (max_tree_tasks {})",
                    config.max_tree_tasks
                )
            ));
        }

        // Recursive-brief tripwire (§13): byte-identical to an
        // ancestor's prompt/brief, unless explicitly allowed.
        if !req.allow_recursive_brief {
            let ancestors = ancestry_tx(&tx, &parent.id)?;
            if ancestors.iter().any(|task| task.prompt == redacted_brief) {
                reject_spawn!(reject(
                    "recursive_brief",
                    "brief is byte-identical to an ancestor's brief/prompt; set allow_recursive_brief to record an explicit override"
                ));
            }
        }

        // Workspace attenuation (§7.3).
        let child_repo_path = match (&req.repo_path, &parent.repo_path) {
            (Some(requested), Some(parent_repo)) if requested != parent_repo => {
                reject_spawn!(reject(
                    "workspace_attenuation",
                    "child repo_path differs from the parent's repo; a child never widens its workspace"
                ));
            }
            (Some(requested), _) => Some(requested.clone()),
            (None, parent_repo) => parent_repo.clone(),
        };
        if req.workspace_mode == WorkspaceMode::ExistingCheckout
            && parent.workspace_mode != WorkspaceMode::ExistingCheckout.as_str()
            && !req.workspace_approved
            && !req
                .grants
                .iter()
                .any(|grant| grant.scope.is_checkout_scope())
        {
            reject_spawn!(reject(
                "existing_workspace_not_authorized",
                "existing-mode child requires an existing-mode parent, a covering checkout grant, or user approval of the shared-write risk"
            ));
        }

        // Context attachments must come from this tree (§7.2).
        for artifact_id in &req.context_artifact_ids {
            let artifact_task: Option<Option<String>> = tx
                .query_row(
                    "SELECT task_id FROM artifacts WHERE id = ?1",
                    params![artifact_id],
                    |row| row.get(0),
                )
                .optional()?;
            match artifact_task {
                None => {
                    reject_spawn!(reject(
                        "invalid_context",
                        format!("context artifact {artifact_id} does not exist")
                    ));
                }
                Some(Some(task_id)) => {
                    let owner = get_task_tx(&tx, &task_id)?;
                    if owner
                        .map(|task| task.root_task_id != parent.root_task_id)
                        .unwrap_or(true)
                    {
                        reject_spawn!(reject(
                            "invalid_context",
                            format!("context artifact {artifact_id} belongs to a different tree")
                        ));
                    }
                }
                Some(None) => {
                    reject_spawn!(reject(
                        "invalid_context",
                        format!("context artifact {artifact_id} has no tree provenance")
                    ));
                }
            }
        }

        // Verification specs validate like task creation.
        for spec in &req.verification {
            let has_argv = !spec.argv.is_empty();
            let has_shell = spec
                .shell
                .as_deref()
                .map(|shell| !shell.trim().is_empty())
                .unwrap_or(false);
            if spec.name.trim().is_empty() || has_argv == has_shell {
                reject_spawn!(reject(
                    "invalid_verification",
                    format!(
                        "verification spec '{}' must have a name and exactly one of argv or shell",
                        spec.name
                    )
                ));
            }
        }

        // Routing attenuation (§10.1).
        let parent_routing = match parse_routing_json(&parent.routing_json) {
            Ok(value) => value,
            Err(e) => {
                reject_spawn!(reject("routing_attenuation", e));
            }
        };
        let child_routing = match attenuate_routing(&parent_routing, req) {
            Ok(value) => value,
            Err(rejection) => reject_spawn!(rejection),
        };

        // Budget allocation against the parent remainder (§8.1).
        let (_parent_reservation, remainder) = parent_remainder_tx(&tx, &parent)?;
        let available = available_of(&remainder, req.use_reserve);
        let allocated = match &req.budget {
            Some(requested) => {
                if let Err(e) = requested.validate() {
                    reject_spawn!(reject("invalid_budget", e));
                }
                if requested.max_model_steps == 0
                    || requested.max_tool_calls == 0
                    || requested.max_wall_secs == 0
                {
                    reject_spawn!(reject(
                        "invalid_budget",
                        "child budget max_model_steps/max_tool_calls/max_wall_secs must each be >= 1"
                    ));
                }
                if !requested.is_within(&available) {
                    reject_spawn!(reject(
                        "budget_exceeds_remainder",
                        format!(
                            "requested child budget exceeds the parent's available remainder{}",
                            if req.use_reserve {
                                ""
                            } else {
                                " (25% parent reserve held; set use_reserve to spend it)"
                            }
                        )
                    ));
                }
                requested.clone()
            }
            None => {
                let share = available.share(DEFAULT_SHARE_NUMERATOR, DEFAULT_SHARE_DENOMINATOR);
                if share.max_model_steps == 0
                    || share.max_tool_calls == 0
                    || share.max_wall_secs == 0
                {
                    reject_spawn!(reject(
                        "budget_exhausted",
                        "parent budget remainder cannot fund a default child allocation"
                    ));
                }
                share
            }
        };

        // Grant inheritance plan (§9.1), validated before any
        // row is inserted so a rejection writes only its event.
        let parent_grants = parent_grants_tx(&tx, &parent.id, parent_run_id, now)?;
        let planned_grants = match plan_inherited_grants(
            &parent_grants,
            &req.grants,
            req.workspace_mode,
            child_repo_path.as_deref(),
            now,
        ) {
            Ok(planned) => planned,
            Err(rejection) => reject_spawn!(rejection),
        };

        // Effective child policy: stricter-only inheritance,
        // read-only children default deny (§6.4).
        let requested_policy =
            req.child_policy
                .unwrap_or(if req.workspace_mode == WorkspaceMode::ReadOnlyShared {
                    ChildPolicy::Deny
                } else {
                    ChildPolicy::Allow
                });
        let effective_policy = parent.child_policy_enum().stricter(requested_policy);

        let spawn_seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(spawn_seq), 0) + 1 FROM tasks WHERE parent_task_id = ?1",
            params![parent.id],
            |row| row.get(0),
        )?;
        let root_priority: i64 = tx
            .query_row(
                "SELECT priority FROM runs WHERE task_id = ?1 ORDER BY attempt_index DESC LIMIT 1",
                params![parent.root_task_id],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(parent_run.priority);
        let priority = req
            .priority
            .unwrap_or(parent_run.priority)
            .min(root_priority);

        let child_task_id = new_id("task");
        let child_run_id = new_id("run");
        let brief_artifact_id = new_id("artifact");
        let title = req.title.clone().unwrap_or_else(|| {
            redacted_brief
                .lines()
                .next()
                .unwrap_or("child task")
                .chars()
                .take(80)
                .collect()
        });
        let routing_json = self.redactor.redact_value(&child_routing).to_string();
        let budget_json = serde_json::to_string(&allocated).unwrap_or_else(|_| "{}".into());
        let verification_json = self
            .redactor
            .redact_value(&serde_json::to_value(&req.verification).unwrap_or(json!([])))
            .to_string();
        let base_ref = req.base_ref.clone().or_else(|| parent.base_ref.clone());
        let base_commit = req
            .base_commit
            .clone()
            .or_else(|| parent.base_commit.clone());
        let repo_key = if child_repo_path == parent.repo_path {
            parent.repo_key.clone()
        } else {
            req.repo_key.clone()
        };

        tx.execute(
            "INSERT INTO tasks(id, title, prompt, status, source_kind, source_ref, repo_path, repo_key, workspace_mode, base_ref, base_commit, routing_json, budget_json, verification_json, created_at_ms, updated_at_ms, parent_task_id, parent_run_id, root_task_id, depth, spawn_seq, role, brief_artifact_id, budget_allocation_json, child_policy, integration_status)
             VALUES(?1, ?2, ?3, 'queued', 'child', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13, ?14, ?4, ?15, ?16, ?17, ?18, NULL, ?11, ?19, 'pending')",
            params![
                child_task_id,
                self.redactor.redact(&title),
                redacted_brief,
                parent_run_id,
                child_repo_path.as_deref().map(|v| self.redactor.redact(v)),
                repo_key,
                req.workspace_mode.as_str(),
                base_ref.as_deref().map(|v| self.redactor.redact(v)),
                base_commit,
                routing_json,
                budget_json,
                verification_json,
                now,
                parent.id,
                parent.root_task_id,
                child_depth,
                spawn_seq,
                req.role.as_deref().map(|v| self.redactor.redact(v)),
                effective_policy.as_str()
            ],
        )?;
        tx.execute(
            "INSERT INTO runs(id, task_id, parent_run_id, attempt_index, status, priority, base_commit, routing_json, budget_json, created_at_ms)
             VALUES(?1, ?2, ?3, 0, 'queued', ?4, ?5, ?6, ?7, ?8)",
            params![
                child_run_id,
                child_task_id,
                parent_run_id,
                priority,
                base_commit,
                routing_json,
                budget_json,
                now
            ],
        )?;
        let brief_metadata = json!({
            "redaction": "best_effort",
            "brief_sha256": brief_hash,
            "role": req.role,
            "context_artifact_ids": req.context_artifact_ids,
            "parent_summary": req.parent_summary.as_deref().map(|v| self.redactor.redact(v)),
            "allow_recursive_brief": req.allow_recursive_brief,
        });
        tx.execute(
            "INSERT INTO artifacts(id, task_id, run_id, kind, media_type, sha256, byte_len, storage_path, summary, metadata_json, created_at_ms)
             VALUES(?1, ?2, ?3, 'child_brief', 'text/plain', ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                brief_artifact_id,
                child_task_id,
                child_run_id,
                brief_hash,
                redacted_brief.len() as i64,
                brief_rel,
                self.redactor.redact(&title),
                self.redactor.redact_value(&brief_metadata).to_string(),
                now
            ],
        )?;
        tx.execute(
            "UPDATE tasks SET brief_artifact_id = ?1 WHERE id = ?2",
            params![brief_artifact_id, child_task_id],
        )?;
        self.append_event_tx(
            &tx,
            Some(&child_task_id),
            Some(&child_run_id),
            "artifact.created",
            "kernel",
            None,
            json!({
                "artifact_id": brief_artifact_id,
                "kind": "child_brief",
                "sha256": brief_hash,
                "byte_len": redacted_brief.len(),
                "root_task_id": parent.root_task_id,
                "parent_task_id": parent.id,
                "depth": child_depth,
            }),
        )?;
        tx.execute(
            "INSERT INTO budget_reservations(id, root_task_id, task_id, parent_task_id, allocated_json, consumed_json, status, created_at_ms, updated_at_ms)
             VALUES(?1, ?2, ?3, ?4, ?5, '{}', 'active', ?6, ?6)",
            params![
                new_id("budget"),
                parent.root_task_id,
                child_task_id,
                parent.id,
                budget_json,
                now
            ],
        )?;

        let child = get_task_tx(&tx, &child_task_id)?.expect("just inserted");
        let inherited_grant_ids =
            insert_inherited_grants_tx(self, &tx, &child, &planned_grants, now)?;

        self.append_event_tx(
            &tx,
            Some(&child_task_id),
            Some(&child_run_id),
            "task.created",
            "agent",
            Some(parent_run_id),
            merge_payload(
                tree_fields(&child),
                json!({
                    "title": title,
                    "source_kind": "child",
                    "source_ref": parent_run_id,
                    "workspace_mode": req.workspace_mode.as_str(),
                    "base_ref": base_ref,
                    "base_commit": base_commit,
                    "child_policy": effective_policy.as_str(),
                }),
            ),
        )?;
        self.append_event_tx(
            &tx,
            Some(&child_task_id),
            Some(&child_run_id),
            "run.queued",
            "kernel",
            None,
            merge_payload(
                tree_fields(&child),
                json!({"attempt_index": 0, "priority": priority}),
            ),
        )?;
        let event_seq = self.append_event_tx(
            &tx,
            Some(&child_task_id),
            Some(&child_run_id),
            "child.spawned",
            "agent",
            Some(parent_run_id),
            merge_payload(
                tree_fields(&child),
                json!({
                    "child_task_id": child_task_id,
                    "child_run_id": child_run_id,
                    "spawn_seq": spawn_seq,
                    "title": title,
                    "workspace_mode": req.workspace_mode.as_str(),
                    "brief_artifact_id": brief_artifact_id,
                    "brief_sha256": brief_hash,
                    "context_artifact_ids": req.context_artifact_ids,
                    "allocated_budget": allocated,
                    "use_reserve": req.use_reserve,
                    "allow_recursive_brief": req.allow_recursive_brief,
                    "allow_lower_tier": req.allow_lower_tier,
                    "spawn_approved": req.spawn_approved,
                    "workspace_approved": req.workspace_approved,
                    "child_policy": effective_policy.as_str(),
                    "inherited_grant_ids": inherited_grant_ids,
                }),
            ),
        )?;
        self.append_event_tx(
            &tx,
            Some(&child_task_id),
            Some(&child_run_id),
            "budget.allocated",
            "kernel",
            None,
            merge_payload(
                tree_fields(&child),
                json!({
                    "task_id": child_task_id,
                    "allocated": allocated,
                    "parent_remainder_before": remainder,
                    "use_reserve": req.use_reserve,
                }),
            ),
        )?;
        command_record_tx(
            &tx,
            idempotency_key,
            "spawn_child",
            Some(&child_task_id),
            &request_hash,
            json!({
                "child_task_id": child_task_id,
                "child_run_id": child_run_id,
                "brief_artifact_id": brief_artifact_id,
                "allocated_budget": allocated,
                "inherited_grant_ids": inherited_grant_ids,
                "event_seq": event_seq,
            }),
        )?;
        let run = get_run_tx(&tx, &child_run_id)?.expect("just inserted");
        tx.commit()?;
        Ok(SpawnedChild {
            task: child,
            run,
            brief_artifact_id,
            allocated_budget: allocated,
            depth: child_depth,
            spawn_seq,
            inherited_grant_ids,
            event_seq,
            replayed: false,
        })
    }

    // ---- budget methods (§8) ----

    /// Record a task's cumulative consumption (checkpoint
    /// path). Monotonic merge; emits `budget.exhausted` on
    /// the crossing so the executor can park the run
    /// `needs_attention` with reason `budget_exhausted`.
    pub fn record_budget_consumption(
        &self,
        task_id: &str,
        consumption: &BudgetConsumption,
    ) -> StoreResult<Option<BudgetStatus>> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let Some(task) = get_task_tx(&tx, task_id)? else {
            return Ok(None);
        };
        let status = record_consumption_tx(self, &tx, &task, consumption)?;
        tx.commit()?;
        Ok(status)
    }

    /// Release a child's unused allocation to its parent.
    /// Idempotent; see `release_budget_tx`. The executor calls
    /// this when a child reaches a terminal state it will not
    /// resume from; `succeeded_*`/`cancelled` run transitions
    /// already release automatically in the store.
    pub fn release_budget(
        &self,
        task_id: &str,
        reason: &str,
        actor_kind: &str,
    ) -> StoreResult<BudgetRelease> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let task = get_task_tx(&tx, task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {task_id}")))?;
        let release = release_budget_tx(self, &tx, &task, reason, actor_kind)?;
        tx.commit()?;
        Ok(release)
    }

    /// Additional allocation from the direct parent's
    /// remainder to an existing child (`budget.allocated`).
    /// Same attenuation/reserve rules as spawn; a released
    /// child reactivates with `consumed + additional` as its
    /// new allocation (the unused share already returned).
    pub fn allocate_budget(
        &self,
        parent_task_id: &str,
        child_task_id: &str,
        additional: &Budget,
        use_reserve: bool,
    ) -> StoreResult<(BudgetReservationRow, Option<i64>, bool)> {
        self.topup_impl(
            parent_task_id,
            child_task_id,
            additional,
            use_reserve,
            None,
            "budget.allocated",
        )
    }

    /// Parent topup of a non-terminal (or released) child
    /// (`budget.topped_up`, spec §8.1), idempotent under
    /// `idempotency_key` when given. Returns the reservation,
    /// the event seq, and whether this was a replay.
    pub fn topup_child_budget(
        &self,
        parent_task_id: &str,
        child_task_id: &str,
        additional: &Budget,
        use_reserve: bool,
        idempotency_key: Option<&str>,
    ) -> StoreResult<(BudgetReservationRow, Option<i64>, bool)> {
        self.topup_impl(
            parent_task_id,
            child_task_id,
            additional,
            use_reserve,
            idempotency_key,
            "budget.topped_up",
        )
    }

    fn topup_impl(
        &self,
        parent_task_id: &str,
        child_task_id: &str,
        additional: &Budget,
        use_reserve: bool,
        idempotency_key: Option<&str>,
        event_kind: &str,
    ) -> StoreResult<(BudgetReservationRow, Option<i64>, bool)> {
        self.ensure_writable()?;
        additional.validate().map_err(StoreError::Validation)?;
        let request_hash = command_hash(&[
            event_kind,
            parent_task_id,
            child_task_id,
            &serde_json::to_string(additional).unwrap_or_default(),
            if use_reserve { "reserve" } else { "no-reserve" },
        ]);
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        if let Some(key) = idempotency_key {
            if let Some(resp) = command_replay_tx(&tx, key, &request_hash)? {
                let reservation = get_reservation_tx(&tx, child_task_id)?
                    .ok_or_else(|| StoreError::NotFound(format!("task {child_task_id}")))?;
                return Ok((reservation, resp["event_seq"].as_i64(), true));
            }
        }
        let parent = get_task_tx(&tx, parent_task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {parent_task_id}")))?;
        let child = get_task_tx(&tx, child_task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {child_task_id}")))?;
        if child.parent_task_id.as_deref() != Some(parent_task_id) {
            return Err(StoreError::Validation(format!(
                "not_direct_child: task {child_task_id} is not a direct child of {parent_task_id}; budget only subdivides from the direct parent"
            )));
        }
        let (_own, remainder) = parent_remainder_tx(&tx, &parent)?;
        let available = available_of(&remainder, use_reserve);
        if !additional.is_within(&available) {
            return Err(StoreError::Validation(format!(
                "budget_exceeds_remainder: topup exceeds the parent's available remainder{}",
                if use_reserve {
                    ""
                } else {
                    " (25% parent reserve held; set use_reserve to spend it)"
                }
            )));
        }
        let reservation = ensure_reservation_tx(&tx, &child)?;
        let reactivated = reservation.status == "released";
        let new_allocated = if reactivated {
            // Unused share already returned to the parent; the
            // reactivated allocation is what was consumed plus
            // the new money, never the old allocation again.
            let consumed_as_budget = Budget {
                max_model_steps: reservation.consumed.model_steps,
                max_tool_calls: reservation.consumed.tool_calls,
                max_wall_secs: reservation.consumed.wall_secs,
                max_estimated_cost_usd: reservation
                    .allocated
                    .max_estimated_cost_usd
                    .map(|_| reservation.consumed.estimated_cost_usd),
                max_input_tokens: reservation
                    .allocated
                    .max_input_tokens
                    .map(|_| reservation.consumed.input_tokens),
                max_output_tokens: reservation
                    .allocated
                    .max_output_tokens
                    .map(|_| reservation.consumed.output_tokens),
            };
            consumed_as_budget.saturating_add(additional)
        } else {
            reservation.allocated.saturating_add(additional)
        };
        let now = now_ms();
        let budget_json = serde_json::to_string(&new_allocated).unwrap_or_else(|_| "{}".into());
        tx.execute(
            "UPDATE budget_reservations SET allocated_json = ?1, status = 'active', updated_at_ms = ?2 WHERE task_id = ?3",
            params![budget_json, now, child_task_id],
        )?;
        // The executor enforces the task/run budget_json, so
        // allocation and enforcement move together.
        tx.execute(
            "UPDATE tasks SET budget_json = ?1, budget_allocation_json = ?1, updated_at_ms = ?2 WHERE id = ?3",
            params![budget_json, now, child_task_id],
        )?;
        tx.execute(
            "UPDATE runs SET budget_json = ?1 WHERE task_id = ?2
               AND status NOT IN ('succeeded_verified','succeeded_unverified','failed','failed_verification','cancelled')",
            params![budget_json, child_task_id],
        )?;
        let seq = self.append_event_tx(
            &tx,
            Some(child_task_id),
            None,
            event_kind,
            "agent",
            None,
            merge_payload(
                tree_fields(&child),
                json!({
                    "task_id": child_task_id,
                    "additional": additional,
                    "allocated": new_allocated,
                    "use_reserve": use_reserve,
                    "reactivated": reactivated,
                }),
            ),
        )?;
        if let Some(key) = idempotency_key {
            command_record_tx(
                &tx,
                key,
                event_kind,
                Some(child_task_id),
                &request_hash,
                json!({"task_id": child_task_id, "event_seq": seq}),
            )?;
        }
        let updated = get_reservation_tx(&tx, child_task_id)?.expect("exists");
        tx.commit()?;
        Ok((updated, Some(seq), false))
    }

    pub fn budget_reservation_for(
        &self,
        task_id: &str,
    ) -> StoreResult<Option<BudgetReservationRow>> {
        if self.schema_version() < 2 {
            return Ok(None);
        }
        let conn = self.lock();
        Ok(conn
            .query_row(
                "SELECT * FROM budget_reservations WHERE task_id = ?1",
                params![task_id],
                reservation_from_row,
            )
            .optional()?)
    }

    pub fn budget_reservations_for_tree(
        &self,
        root_task_id: &str,
    ) -> StoreResult<Vec<BudgetReservationRow>> {
        if self.schema_version() < 2 {
            return Ok(Vec::new());
        }
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM budget_reservations WHERE root_task_id = ?1 ORDER BY created_at_ms",
        )?;
        let rows = stmt.query_map(params![root_task_id], reservation_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn budget_status(&self, task_id: &str) -> StoreResult<Option<BudgetStatus>> {
        let Some(task) = self.get_task(task_id)? else {
            return Ok(None);
        };
        if let Some(reservation) = self.budget_reservation_for(task_id)? {
            return Ok(Some(BudgetStatus {
                task_id: task_id.to_string(),
                remaining: reservation.allocated.remaining_after(&reservation.consumed),
                exhausted: reservation.consumed.exhausts(&reservation.allocated),
                allocated: reservation.allocated,
                consumed: reservation.consumed,
                reservation_status: reservation.status,
            }));
        }
        // Pre-v2 shape: synthesize from the task budget and the
        // latest run's usage without writing.
        let allocated = task.effective_budget().unwrap_or_default();
        let consumed = self
            .runs_for_task(task_id)?
            .last()
            .and_then(|run| BudgetConsumption::from_usage_json(&run.usage_json))
            .unwrap_or_default();
        Ok(Some(BudgetStatus {
            task_id: task_id.to_string(),
            remaining: allocated.remaining_after(&consumed),
            exhausted: consumed.exhausts(&allocated),
            allocated,
            consumed,
            reservation_status: "active".to_string(),
        }))
    }

    /// The parent's unreserved remainder right now (spec
    /// §8.1), or `None` when the task does not exist.
    pub fn parent_remainder(&self, parent_task_id: &str) -> StoreResult<Option<Budget>> {
        let Some(parent) = self.get_task(parent_task_id)? else {
            return Ok(None);
        };
        if self.schema_version() < 2 {
            return Ok(Some(parent.effective_budget().unwrap_or_default()));
        }
        // Query path: compute without persisting a synthesized
        // reservation, so ReadOnlyStore can call this.
        let conn = self.lock();
        let own = conn
            .query_row(
                "SELECT * FROM budget_reservations WHERE task_id = ?1",
                params![parent.id],
                reservation_from_row,
            )
            .optional()?;
        let (allocated, consumed) = match own {
            Some(row) => (row.allocated, row.consumed),
            None => (
                parent.effective_budget().unwrap_or_default(),
                BudgetConsumption::default(),
            ),
        };
        let children: Vec<BudgetReservationRow> = {
            let mut stmt = conn.prepare(
                "SELECT * FROM budget_reservations WHERE parent_task_id = ?1 ORDER BY created_at_ms",
            )?;
            let rows = stmt.query_map(params![parent.id], reservation_from_row)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };
        let active: Vec<Budget> = children
            .iter()
            .filter(|row| row.status == "active")
            .map(|row| row.allocated.clone())
            .collect();
        let mut released_consumed = BudgetConsumption::default();
        for row in children.iter().filter(|row| row.status != "active") {
            released_consumed = released_consumed.saturating_add(&row.consumed);
        }
        Ok(Some(remainder_of(
            &allocated,
            &consumed,
            &active,
            &released_consumed,
        )))
    }

    // ---- tree queries (§12.3/§12.4) ----

    pub fn children_of(&self, task_id: &str) -> StoreResult<Vec<TaskRow>> {
        if self.schema_version() < 2 {
            return Ok(Vec::new());
        }
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM tasks WHERE parent_task_id = ?1 ORDER BY spawn_seq, created_at_ms",
        )?;
        let rows = stmt.query_map(params![task_id], task_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn children_of_run(&self, parent_run_id: &str) -> StoreResult<Vec<TaskRow>> {
        if self.schema_version() < 2 {
            return Ok(Vec::new());
        }
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM tasks WHERE parent_run_id = ?1 ORDER BY spawn_seq, created_at_ms",
        )?;
        let rows = stmt.query_map(params![parent_run_id], task_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Every task in the tree containing `task_id` (any node
    /// resolves to its root), ordered depth/spawn order.
    pub fn tree_tasks(&self, task_id: &str) -> StoreResult<Vec<TaskRow>> {
        let Some(task) = self.get_task(task_id)? else {
            return Ok(Vec::new());
        };
        if self.schema_version() < 2 {
            return Ok(vec![task]);
        }
        let conn = self.lock();
        let mut stmt = conn.prepare(
            "SELECT * FROM tasks WHERE root_task_id = ?1 ORDER BY depth, spawn_seq, created_at_ms",
        )?;
        let rows = stmt.query_map(params![task.root_task_id], task_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Nested tree snapshot rooted at the tree containing
    /// `task_id`, consistent under one read transaction.
    pub fn tree(&self, task_id: &str) -> StoreResult<Option<TaskTreeNode>> {
        let Some(task) = self.get_task(task_id)? else {
            return Ok(None);
        };
        let tasks = self.tree_tasks(task_id)?;
        let root_id = task.root_task_id.clone();
        let mut by_parent: HashMap<Option<String>, Vec<TaskRow>> = HashMap::new();
        for node_task in tasks {
            by_parent
                .entry(node_task.parent_task_id.clone())
                .or_default()
                .push(node_task);
        }
        fn build(
            store: &KernelStore,
            task: TaskRow,
            by_parent: &HashMap<Option<String>, Vec<TaskRow>>,
        ) -> StoreResult<TaskTreeNode> {
            let latest_run = store.runs_for_task(&task.id)?.into_iter().last();
            let budget = store.budget_reservation_for(&task.id)?;
            let pending_approvals = {
                let conn = store.lock();
                conn.query_row(
                    "SELECT COUNT(*) FROM approvals WHERE task_id = ?1 AND status = 'pending'",
                    params![task.id],
                    |row| row.get::<_, i64>(0),
                )?
            };
            let handoff_artifact_id = {
                let conn = store.lock();
                conn.query_row(
                    "SELECT id FROM artifacts WHERE task_id = ?1 AND kind = 'child_handoff' ORDER BY created_at_ms DESC, rowid DESC LIMIT 1",
                    params![task.id],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
            };
            let mut children = Vec::new();
            if let Some(child_tasks) = by_parent.get(&Some(task.id.clone())) {
                for child_task in child_tasks {
                    children.push(build(store, child_task.clone(), by_parent)?);
                }
            }
            Ok(TaskTreeNode {
                task,
                latest_run,
                budget,
                pending_approvals,
                handoff_artifact_id,
                children,
            })
        }
        let Some(root) = by_parent
            .get(&None)
            .and_then(|roots| roots.iter().find(|task| task.id == root_id))
            .cloned()
            .or_else(|| {
                by_parent
                    .values()
                    .flatten()
                    .find(|task| task.id == root_id)
                    .cloned()
            })
        else {
            return Ok(None);
        };
        Ok(Some(build(self, root, &by_parent)?))
    }

    /// Roots with tree aggregates, newest first.
    pub fn roots(&self, limit: i64) -> StoreResult<Vec<RootSummary>> {
        let root_tasks: Vec<TaskRow> = if self.schema_version() < 2 {
            self.list_tasks(None, limit)?
        } else {
            let conn = self.lock();
            let mut stmt = conn.prepare(
                "SELECT * FROM tasks WHERE parent_task_id IS NULL ORDER BY created_at_ms DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit.clamp(1, 1000)], task_from_row)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };
        let mut summaries = Vec::new();
        for root in root_tasks {
            let tasks = self.tree_tasks(&root.id)?;
            let mut counts_by_status: BTreeMap<String, i64> = BTreeMap::new();
            for task in &tasks {
                *counts_by_status.entry(task.status.clone()).or_insert(0) += 1;
            }
            let pending_approvals = {
                let conn = self.lock();
                conn.query_row(
                    "SELECT COUNT(*) FROM approvals a JOIN tasks t ON t.id = a.task_id
                     WHERE t.root_task_id = ?1 AND a.status = 'pending'",
                    params![root.root_task_id],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap_or(0)
            };
            let mut consumed = BudgetConsumption::default();
            let reservations = self.budget_reservations_for_tree(&root.root_task_id)?;
            if reservations.is_empty() {
                // Pre-v2 read-only DB (or a tree with no
                // reservation rows yet): synthesize from each
                // task's recorded usage instead of reporting a
                // misleading zero aggregate.
                for task in &tasks {
                    if let Some(status) = self.budget_status(&task.id)? {
                        consumed = consumed.saturating_add(&status.consumed);
                    }
                }
            } else {
                for reservation in reservations {
                    consumed = consumed.saturating_add(&reservation.consumed);
                }
            }
            summaries.push(RootSummary {
                task_count: tasks.len() as i64,
                root,
                counts_by_status,
                pending_approvals,
                consumed,
            });
        }
        Ok(summaries)
    }

    /// Root-to-task ancestry chain (inclusive).
    pub fn ancestry_path(&self, task_id: &str) -> StoreResult<Vec<TaskRow>> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        ancestry_tx(&tx, task_id)
    }

    pub fn is_descendant(&self, ancestor_task_id: &str, task_id: &str) -> StoreResult<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        is_descendant_tx(&tx, ancestor_task_id, task_id)
    }

    /// Merge/review queue (§11.1): terminal children of a task
    /// with an unintegrated diff artifact.
    pub fn review_queue(&self, parent_task_id: &str) -> StoreResult<Vec<TaskRow>> {
        let mut out = Vec::new();
        for child in self.children_of(parent_task_id)? {
            if !run_is_terminal(&child.status)
                || child.integration_status_enum() != IntegrationStatus::Pending
            {
                continue;
            }
            let has_diff = {
                let conn = self.lock();
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM artifacts WHERE task_id = ?1 AND kind IN ('diff_patch','diff_summary'))",
                    params![child.id],
                    |row| row.get::<_, bool>(0),
                )?
            };
            if has_diff {
                out.push(child);
            }
        }
        Ok(out)
    }

    // ---- child addressing: message / cancel / integration ----

    /// Queue a message to a descendant's live run (§6.2),
    /// recorded as `message.user` (delivery shape the executor
    /// already consumes) plus `child.message_queued` with
    /// parent provenance, in one transaction. Messaging a
    /// terminal child is a named error, not a resume.
    pub fn message_child(
        &self,
        parent_task_id: &str,
        child_task_id: &str,
        message: &str,
        idempotency_key: Option<&str>,
    ) -> StoreResult<i64> {
        self.ensure_writable()?;
        let request_hash = command_hash(&["message_child", parent_task_id, child_task_id, message]);
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        if let Some(key) = idempotency_key {
            if let Some(resp) = command_replay_tx(&tx, key, &request_hash)? {
                return Ok(resp["event_seq"].as_i64().unwrap_or(0));
            }
        }
        let child = assert_descendant_tx(&tx, parent_task_id, child_task_id, "message_child")?;
        let run: Option<RunRow> = tx
            .query_row(
                "SELECT * FROM runs WHERE task_id = ?1
                   AND status IN ('queued','preparing','running','waiting_approval','waiting_children','verifying')
                 ORDER BY attempt_index DESC LIMIT 1",
                params![child_task_id],
                run_from_row,
            )
            .optional()?;
        let Some(run) = run else {
            return Err(StoreError::InvalidTransition(format!(
                "child_terminal: task {child_task_id} is {} with no live run; messaging a terminal child is not a resume",
                child.status
            )));
        };
        let seq = self.append_event_tx(
            &tx,
            Some(child_task_id),
            Some(&run.id),
            "message.user",
            "agent",
            Some(parent_task_id),
            json!({"content": message, "queued": true, "from_parent_task_id": parent_task_id}),
        )?;
        self.append_event_tx(
            &tx,
            Some(child_task_id),
            Some(&run.id),
            "child.message_queued",
            "agent",
            Some(parent_task_id),
            merge_payload(
                tree_fields(&child),
                json!({
                    "child_task_id": child_task_id,
                    "child_run_id": run.id,
                    "from_parent_task_id": parent_task_id,
                    "message_event_seq": seq,
                }),
            ),
        )?;
        if let Some(key) = idempotency_key {
            command_record_tx(
                &tx,
                key,
                "message_child",
                Some(child_task_id),
                &request_hash,
                json!({"child_task_id": child_task_id, "event_seq": seq}),
            )?;
        }
        tx.commit()?;
        Ok(seq)
    }

    /// Cancel a task and cascade to every non-terminal
    /// descendant, depth-first (§9.4), store side: cancel
    /// flags, pending-approval voiding, direct transitions
    /// for parked/queued runs, and `child.cancelled` events
    /// with reason `ancestor_cancelled` all commit in one
    /// tree transaction. Active runs keep their executor,
    /// which performs the terminal transition (and the budget
    /// release hook) when it observes the flag. Idempotent
    /// under `idempotency_key`; repeat cancels without a key
    /// append nothing for already-flagged runs.
    pub fn cancel_task_tree(
        &self,
        target_task_id: &str,
        actor_kind: &str,
        reason: &str,
        idempotency_key: Option<&str>,
    ) -> StoreResult<CancelCascadeResult> {
        self.ensure_writable()?;
        let request_hash = command_hash(&["cancel_task_tree", target_task_id, actor_kind, reason]);
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        if let Some(key) = idempotency_key {
            if let Some(resp) = command_replay_tx(&tx, key, &request_hash)? {
                let target = get_task_tx(&tx, target_task_id)?
                    .ok_or_else(|| StoreError::NotFound(format!("task {target_task_id}")))?;
                return Ok(CancelCascadeResult {
                    root_task_id: target.root_task_id,
                    target_task_id: target_task_id.to_string(),
                    cancelled_task_ids: resp["cancelled_task_ids"]
                        .as_array()
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(|item| item.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default(),
                    cancelled_run_ids: resp["cancelled_run_ids"]
                        .as_array()
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(|item| item.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default(),
                    skipped_task_ids: resp["skipped_task_ids"]
                        .as_array()
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(|item| item.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default(),
                    event_seq: resp["event_seq"].as_i64(),
                    replayed: true,
                });
            }
        }
        let target = get_task_tx(&tx, target_task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {target_task_id}")))?;
        // Subtree in depth-first post-order (deepest first).
        let tree_tasks: Vec<TaskRow> = {
            let mut stmt = tx.prepare(
                "SELECT * FROM tasks WHERE root_task_id = ?1 ORDER BY depth, spawn_seq, created_at_ms",
            )?;
            let rows = stmt.query_map(params![target.root_task_id], task_from_row)?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };
        let mut by_parent: HashMap<Option<String>, Vec<TaskRow>> = HashMap::new();
        for task in &tree_tasks {
            by_parent
                .entry(task.parent_task_id.clone())
                .or_default()
                .push(task.clone());
        }
        fn post_order(
            task: &TaskRow,
            by_parent: &HashMap<Option<String>, Vec<TaskRow>>,
            out: &mut Vec<TaskRow>,
        ) {
            if let Some(children) = by_parent.get(&Some(task.id.clone())) {
                for child in children {
                    post_order(child, by_parent, out);
                }
            }
            out.push(task.clone());
        }
        let mut ordered = Vec::new();
        post_order(&target, &by_parent, &mut ordered);

        let mut cancelled_task_ids = Vec::new();
        let mut cancelled_run_ids = Vec::new();
        let mut skipped_task_ids = Vec::new();
        let mut last_seq = None;
        for task in &ordered {
            let run: Option<RunRow> = tx
                .query_row(
                    "SELECT * FROM runs WHERE task_id = ?1
                       AND status IN ('queued','preparing','running','waiting_approval','waiting_children','verifying','needs_attention','interrupted')
                     ORDER BY attempt_index DESC LIMIT 1",
                    params![task.id],
                    run_from_row,
                )
                .optional()?;
            let Some(run) = run else {
                skipped_task_ids.push(task.id.clone());
                continue;
            };
            if run.cancel_requested {
                skipped_task_ids.push(task.id.clone());
                continue;
            }
            let is_target = task.id == target_task_id;
            let task_reason = if is_target {
                reason.to_string()
            } else {
                "ancestor_cancelled".to_string()
            };
            tx.execute(
                "UPDATE runs SET cancel_requested = 1 WHERE id = ?1",
                params![run.id],
            )?;
            let seq = self.append_event_tx(
                &tx,
                Some(&task.id),
                Some(&run.id),
                "run.cancel_requested",
                actor_kind,
                None,
                merge_payload(
                    tree_fields(task),
                    json!({
                        "previous_status": run.status,
                        "reason": task_reason,
                        "cancelling_task_id": target_task_id,
                        "cascade": !is_target,
                    }),
                ),
            )?;
            last_seq = Some(seq);
            self.cancel_pending_approvals_tx(&tx, &run)?;
            if matches!(
                run.status.as_str(),
                "queued"
                    | "waiting_approval"
                    | "waiting_children"
                    | "needs_attention"
                    | "interrupted"
            ) {
                self.transition_run_tx(
                    &tx,
                    &run,
                    "cancelled",
                    actor_kind,
                    &task_reason,
                    json!({"cancelling_task_id": target_task_id}),
                )?;
            }
            if task.parent_task_id.is_some() {
                let seq = self.append_event_tx(
                    &tx,
                    Some(&task.id),
                    Some(&run.id),
                    "child.cancelled",
                    actor_kind,
                    None,
                    merge_payload(
                        tree_fields(task),
                        json!({
                            "child_task_id": task.id,
                            "child_run_id": run.id,
                            "reason": task_reason,
                            "cancelling_task_id": target_task_id,
                        }),
                    ),
                )?;
                last_seq = Some(seq);
            }
            cancelled_task_ids.push(task.id.clone());
            cancelled_run_ids.push(run.id.clone());
        }
        if let Some(key) = idempotency_key {
            command_record_tx(
                &tx,
                key,
                "cancel_task_tree",
                Some(target_task_id),
                &request_hash,
                json!({
                    "cancelled_task_ids": cancelled_task_ids,
                    "cancelled_run_ids": cancelled_run_ids,
                    "skipped_task_ids": skipped_task_ids,
                    "event_seq": last_seq,
                }),
            )?;
        }
        tx.commit()?;
        Ok(CancelCascadeResult {
            root_task_id: target.root_task_id,
            target_task_id: target_task_id.to_string(),
            cancelled_task_ids,
            cancelled_run_ids,
            skipped_task_ids,
            event_seq: last_seq,
            replayed: false,
        })
    }

    /// Parent-scoped cancel (§6.2): ancestry-checked cascade.
    pub fn cancel_child(
        &self,
        parent_task_id: &str,
        child_task_id: &str,
        reason: Option<&str>,
        idempotency_key: Option<&str>,
    ) -> StoreResult<CancelCascadeResult> {
        {
            let mut conn = self.lock();
            let tx = conn.transaction()?;
            assert_descendant_tx(&tx, parent_task_id, child_task_id, "cancel_child")?;
        }
        self.cancel_task_tree(
            child_task_id,
            "agent",
            reason.unwrap_or("cancelled_by_parent"),
            idempotency_key,
        )
    }

    /// Mark a child's integration status (§11.1). Setting it
    /// is an event; it does not move code. Integrating a
    /// `failed_verification` child requires explicit
    /// `accept_unverified` with a note (§11.2). Re-marking the
    /// same status is an idempotent replay.
    pub fn mark_integration(
        &self,
        child_task_id: &str,
        status: IntegrationStatus,
        actor_kind: &str,
        note: Option<&str>,
        accept_unverified: bool,
    ) -> StoreResult<IntegrationMark> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let child = get_task_tx(&tx, child_task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {child_task_id}")))?;
        let mark =
            self.mark_integration_tx(&tx, &child, status, actor_kind, note, accept_unverified)?;
        tx.commit()?;
        Ok(mark)
    }

    /// Parent-scoped integration marking: ancestry-checked.
    pub fn mark_integration_for_parent(
        &self,
        parent_task_id: &str,
        child_task_id: &str,
        status: IntegrationStatus,
        note: Option<&str>,
        accept_unverified: bool,
    ) -> StoreResult<IntegrationMark> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let child = assert_descendant_tx(&tx, parent_task_id, child_task_id, "mark_integrated")?;
        let mark =
            self.mark_integration_tx(&tx, &child, status, "agent", note, accept_unverified)?;
        tx.commit()?;
        Ok(mark)
    }

    fn mark_integration_tx(
        &self,
        tx: &Transaction,
        child: &TaskRow,
        status: IntegrationStatus,
        actor_kind: &str,
        note: Option<&str>,
        accept_unverified: bool,
    ) -> StoreResult<IntegrationMark> {
        if child.parent_task_id.is_none() {
            return Err(StoreError::Validation(format!(
                "task {} is a root; integration status applies to children",
                child.id
            )));
        }
        let previous = child.integration_status.clone();
        if previous == status.as_str() {
            return Ok(IntegrationMark {
                child_task_id: child.id.clone(),
                previous_status: previous,
                status: status.as_str().to_string(),
                event_seq: None,
                replayed: true,
            });
        }
        // §11.2: integrating any child that did not succeed
        // verified (failed_verification, succeeded_unverified,
        // failed, cancelled, still live) requires explicit
        // accept_unverified with a recorded reason; the parent
        // succeeded_verified gate reads that record back.
        if status == IntegrationStatus::Integrated
            && child.status != "succeeded_verified"
            && !accept_unverified
        {
            return Err(StoreError::Validation(format!(
                "accept_unverified_required: integrating a {} child requires accept_unverified with a recorded reason",
                child.status
            )));
        }
        if accept_unverified && note.map(|text| text.trim().is_empty()).unwrap_or(true) {
            return Err(StoreError::Validation(
                "accept_unverified requires a note recording the reason".into(),
            ));
        }
        tx.execute(
            "UPDATE tasks SET integration_status = ?1, updated_at_ms = ?2 WHERE id = ?3",
            params![status.as_str(), now_ms(), child.id],
        )?;
        let seq = self.append_event_tx(
            tx,
            Some(&child.id),
            None,
            "child.integration_marked",
            actor_kind,
            None,
            merge_payload(
                tree_fields(child),
                json!({
                    "child_task_id": child.id,
                    "previous_status": previous,
                    "status": status.as_str(),
                    "note": note,
                    "accept_unverified": accept_unverified,
                    "child_status": child.status,
                }),
            ),
        )?;
        Ok(IntegrationMark {
            child_task_id: child.id.clone(),
            previous_status: previous,
            status: status.as_str().to_string(),
            event_seq: Some(seq),
            replayed: false,
        })
    }

    /// Inherit grants from a parent to an existing child
    /// outside spawn (§9.1); spawn uses the same planning and
    /// insertion inside its transaction. Ancestry-checked;
    /// every scope must attenuate a live parent grant.
    pub fn inherit_grants(
        &self,
        parent_task_id: &str,
        parent_run_id: &str,
        child_task_id: &str,
        requests: &[InheritedGrantRequest],
    ) -> StoreResult<Vec<GrantRow>> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let child = assert_descendant_tx(&tx, parent_task_id, child_task_id, "inherit_grants")?;
        let now = now_ms();
        let parent_grants = parent_grants_tx(&tx, parent_task_id, parent_run_id, now)?;
        let workspace =
            WorkspaceMode::parse(&child.workspace_mode).unwrap_or(WorkspaceMode::Worktree);
        let planned = plan_inherited_grants(
            &parent_grants,
            requests,
            workspace,
            child.repo_path.as_deref(),
            now,
        )
        .map_err(|rejection| {
            StoreError::Validation(format!("{}: {}", rejection.code, rejection.message))
        })?;
        let ids = insert_inherited_grants_tx(self, &tx, &child, &planned, now)?;
        let mut grants = Vec::new();
        for id in &ids {
            if let Some(grant) = get_grant_tx(&tx, id)? {
                grants.push(grant);
            }
        }
        tx.commit()?;
        Ok(grants)
    }

    // ---- wait / handoff event helpers (§12.2) ----

    /// Record `child.wait_started` for a parent run parking in
    /// `waiting_children` (§9.3). The park itself is the
    /// executor's state transition; this keeps the payload
    /// shape in one place.
    pub fn record_child_wait_started(
        &self,
        parent_task_id: &str,
        parent_run_id: &str,
        child_task_ids: &[String],
        timeout_secs: Option<u64>,
    ) -> StoreResult<i64> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let parent = get_task_tx(&tx, parent_task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {parent_task_id}")))?;
        for child_id in child_task_ids {
            assert_descendant_tx(&tx, parent_task_id, child_id, "wait_children")?;
        }
        let seq = self.append_event_tx(
            &tx,
            Some(parent_task_id),
            Some(parent_run_id),
            "child.wait_started",
            "agent",
            Some(parent_run_id),
            merge_payload(
                tree_fields(&parent),
                json!({
                    "child_task_ids": child_task_ids,
                    "timeout_secs": timeout_secs,
                }),
            ),
        )?;
        tx.commit()?;
        Ok(seq)
    }

    /// Record `child.wait_finished` with a status snapshot of
    /// the waited children (`outcome`: `all_terminal`,
    /// `timeout`, or executor-named).
    pub fn record_child_wait_finished(
        &self,
        parent_task_id: &str,
        parent_run_id: &str,
        child_task_ids: &[String],
        outcome: &str,
    ) -> StoreResult<i64> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let parent = get_task_tx(&tx, parent_task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {parent_task_id}")))?;
        let mut statuses = serde_json::Map::new();
        for child_id in child_task_ids {
            let child = assert_descendant_tx(&tx, parent_task_id, child_id, "wait_children")?;
            statuses.insert(child_id.clone(), json!(child.status));
        }
        let seq = self.append_event_tx(
            &tx,
            Some(parent_task_id),
            Some(parent_run_id),
            "child.wait_finished",
            "agent",
            Some(parent_run_id),
            merge_payload(
                tree_fields(&parent),
                json!({
                    "child_task_ids": child_task_ids,
                    "child_statuses": statuses,
                    "outcome": outcome,
                }),
            ),
        )?;
        tx.commit()?;
        Ok(seq)
    }

    /// Record `child.handoff` for a handoff artifact the
    /// executor wrote at child terminal state (§12.1). The
    /// artifact must belong to the child task.
    pub fn record_child_handoff(
        &self,
        child_task_id: &str,
        child_run_id: Option<&str>,
        handoff_artifact_id: &str,
        status: &str,
    ) -> StoreResult<i64> {
        self.ensure_writable()?;
        let mut conn = self.lock_writable()?;
        let tx = conn.transaction()?;
        let child = get_task_tx(&tx, child_task_id)?
            .ok_or_else(|| StoreError::NotFound(format!("task {child_task_id}")))?;
        let artifact_task: Option<Option<String>> = tx
            .query_row(
                "SELECT task_id FROM artifacts WHERE id = ?1",
                params![handoff_artifact_id],
                |row| row.get(0),
            )
            .optional()?;
        match artifact_task {
            Some(Some(task_id)) if task_id == child_task_id => {}
            Some(_) => {
                return Err(StoreError::Validation(format!(
                    "handoff artifact {handoff_artifact_id} does not belong to child task {child_task_id}"
                )));
            }
            None => {
                return Err(StoreError::NotFound(format!(
                    "artifact {handoff_artifact_id}"
                )));
            }
        }
        // Idempotent per artifact: a crash between artifact
        // create and this event, healed by the scheduler
        // sweep, must not double-record when both paths run.
        let existing_seq: Option<i64> = tx
            .query_row(
                "SELECT seq FROM events WHERE kind = 'child.handoff'
                   AND json_extract(payload_json, '$.handoff_artifact_id') = ?1
                 ORDER BY seq LIMIT 1",
                params![handoff_artifact_id],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(seq) = existing_seq {
            return Ok(seq);
        }
        let seq = self.append_event_tx(
            &tx,
            Some(child_task_id),
            child_run_id,
            "child.handoff",
            "kernel",
            None,
            merge_payload(
                tree_fields(&child),
                json!({
                    "child_task_id": child_task_id,
                    "child_run_id": child_run_id,
                    "handoff_artifact_id": handoff_artifact_id,
                    "status": status,
                    "integration_status": child.integration_status,
                }),
            ),
        )?;
        tx.commit()?;
        Ok(seq)
    }
}
