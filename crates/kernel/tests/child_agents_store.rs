//! Slice 2 lane A store tests: spawn transaction caps /
//! idempotency / ancestry / recursive brief, budget
//! subdivision, grant inheritance, cancel cascade,
//! integration marking, tree queries, and the
//! OwnerStore/ReadOnlyStore type split surface.

use kernel::model::*;
use kernel::{OwnerStore, ReadOnlyStore, Redactor};
use serde_json::json;
use std::path::PathBuf;

fn open_store(label: &str) -> (PathBuf, OwnerStore) {
    open_store_config(label, KernelConfig::default())
}

fn open_store_config(label: &str, config: KernelConfig) -> (PathBuf, OwnerStore) {
    let home = std::env::temp_dir().join(format!(
        "kernel-child-store-{}-{}",
        label,
        uuid::Uuid::new_v4()
    ));
    let store = OwnerStore::open_with_config(&home, Redactor::default(), config).unwrap();
    (home, store)
}

fn root_budget() -> Budget {
    Budget {
        max_model_steps: 100,
        max_tool_calls: 300,
        max_wall_secs: 7200,
        max_estimated_cost_usd: Some(4.0),
        max_input_tokens: Some(10_000),
        max_output_tokens: Some(10_000),
    }
}

fn make_root(store: &OwnerStore) -> kernel::store::CreatedTask {
    make_root_req(store, CreateTaskRequest::new("root task: build the thing"))
}

fn make_root_req(store: &OwnerStore, mut req: CreateTaskRequest) -> kernel::store::CreatedTask {
    req.budget = root_budget();
    if req.repo_path.is_none() {
        req.repo_path = Some("/tmp/repo".to_string());
    }
    store
        .create_task(&req, None, None, Some("base-sha"))
        .unwrap()
}

fn spawn(
    store: &OwnerStore,
    parent_run_id: &str,
    brief: &str,
    key: &str,
) -> Result<SpawnedChild, kernel::StoreError> {
    store.spawn_child(parent_run_id, &SpawnChildRequest::new(brief), key)
}

fn event_kinds(store: &OwnerStore) -> Vec<String> {
    store
        .events_after(0, None, 10_000)
        .unwrap()
        .into_iter()
        .map(|event| event.kind)
        .collect()
}

#[test]
fn spawn_creates_tree_child_brief_reservation_and_events() {
    let (_home, store) = open_store("basic");
    let root = make_root(&store);
    assert_eq!(root.task.root_task_id, root.task.id);
    assert_eq!(root.task.depth, 0);
    assert!(store
        .budget_reservation_for(&root.task.id)
        .unwrap()
        .is_some());

    let mut req = SpawnChildRequest::new("implement module a with tests");
    req.role = Some("implement".to_string());
    let child = store.spawn_child(&root.run.id, &req, "spawn-1").unwrap();
    assert!(!child.replayed);
    assert_eq!(child.depth, 1);
    assert_eq!(child.spawn_seq, 1);
    assert_eq!(
        child.task.parent_task_id.as_deref(),
        Some(root.task.id.as_str())
    );
    assert_eq!(
        child.task.parent_run_id.as_deref(),
        Some(root.run.id.as_str())
    );
    assert_eq!(child.task.root_task_id, root.task.id);
    assert_eq!(child.task.source_kind, "child");
    assert_eq!(child.task.source_ref.as_deref(), Some(root.run.id.as_str()));
    assert_eq!(child.task.role.as_deref(), Some("implement"));
    assert_eq!(child.task.prompt, "implement module a with tests");
    assert_eq!(
        child.run.parent_run_id.as_deref(),
        Some(root.run.id.as_str())
    );
    assert_eq!(child.run.status, "queued");
    // Default allocation: quarter of the post-reserve remainder
    // (100 steps -> 75 available -> 18).
    assert_eq!(child.allocated_budget.max_model_steps, 18);
    assert_eq!(child.allocated_budget.max_estimated_cost_usd, Some(0.75));

    let brief = store
        .get_artifact(&child.brief_artifact_id)
        .unwrap()
        .unwrap();
    assert_eq!(brief.kind, "child_brief");
    assert_eq!(brief.task_id.as_deref(), Some(child.task.id.as_str()));
    let (_row, bytes) = store.read_artifact_bytes(&brief.id).unwrap().unwrap();
    assert_eq!(bytes, b"implement module a with tests");

    let reservation = store
        .budget_reservation_for(&child.task.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        reservation.parent_task_id.as_deref(),
        Some(root.task.id.as_str())
    );
    assert_eq!(reservation.status, "active");
    assert_eq!(reservation.allocated.max_model_steps, 18);

    let kinds = event_kinds(&store);
    assert!(kinds.contains(&"child.spawned".to_string()), "{kinds:?}");
    assert!(kinds.contains(&"budget.allocated".to_string()), "{kinds:?}");
    let spawned = store
        .events_after(0, None, 10_000)
        .unwrap()
        .into_iter()
        .find(|event| event.kind == "child.spawned")
        .unwrap();
    assert_eq!(spawned.payload["root_task_id"], json!(root.task.id));
    assert_eq!(spawned.payload["parent_task_id"], json!(root.task.id));
    assert_eq!(spawned.payload["depth"], json!(1));

    // Tree / children / roots queries.
    assert_eq!(store.children_of(&root.task.id).unwrap().len(), 1);
    assert_eq!(store.children_of_run(&root.run.id).unwrap().len(), 1);
    assert_eq!(store.tree_tasks(&child.task.id).unwrap().len(), 2);
    let tree = store.tree(&child.task.id).unwrap().unwrap();
    assert_eq!(tree.task.id, root.task.id);
    assert_eq!(tree.children.len(), 1);
    assert_eq!(tree.children[0].task.id, child.task.id);
    assert!(tree.children[0].budget.is_some());
    let roots = store.roots(10).unwrap();
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].task_count, 2);
    assert_eq!(roots[0].counts_by_status["queued"], 2);
    assert!(store.is_descendant(&root.task.id, &child.task.id).unwrap());
    assert!(!store.is_descendant(&child.task.id, &root.task.id).unwrap());
    let path = store.ancestry_path(&child.task.id).unwrap();
    assert_eq!(path.len(), 2);
    assert_eq!(path[0].id, root.task.id);
}

#[test]
fn spawn_idempotency_replays_and_conflicts() {
    let (_home, store) = open_store("idem");
    let root = make_root(&store);
    let first = spawn(&store, &root.run.id, "do the slice", "key-1").unwrap();
    let replay = spawn(&store, &root.run.id, "do the slice", "key-1").unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.task.id, first.task.id);
    assert_eq!(replay.run.id, first.run.id);
    assert_eq!(store.children_of(&root.task.id).unwrap().len(), 1);
    let err = spawn(&store, &root.run.id, "different brief", "key-1").unwrap_err();
    assert!(err.to_string().contains("different request"), "{err}");
}

#[test]
fn spawn_caps_depth_fanout_children_and_tree() {
    let config = KernelConfig {
        max_child_depth: 1,
        max_fanout_per_run: 2,
        max_children_per_task: 3,
        max_tree_tasks: 10,
        ..KernelConfig::default()
    };
    let (_home, store) = open_store_config("caps", config);
    let root = make_root(&store);
    let a = spawn(&store, &root.run.id, "child a", "a").unwrap();
    let _b = spawn(&store, &root.run.id, "child b", "b").unwrap();
    // Fanout: two non-terminal children already.
    let err = spawn(&store, &root.run.id, "child c", "c").unwrap_err();
    assert!(err.to_string().contains("max_fanout_per_run"), "{err}");
    assert!(event_kinds(&store).contains(&"child.spawn_rejected".to_string()));
    // Depth: grandchild would be depth 2 > 1.
    let err = spawn(&store, &a.run.id, "grandchild", "g").unwrap_err();
    assert!(err.to_string().contains("max_child_depth"), "{err}");
    // Cancelling a frees fanout but children-per-task is total.
    store
        .cancel_child(&root.task.id, &a.task.id, None, None)
        .unwrap();
    let _c = spawn(&store, &root.run.id, "child c", "c2").unwrap();
    let err = spawn(&store, &root.run.id, "child d", "d").unwrap_err();
    // Fanout (b + c non-terminal) or children-per-task (3 total)
    // both name a cap; either is a named rejection, never queue.
    assert!(
        err.to_string().contains("max_fanout_per_run")
            || err.to_string().contains("max_children_per_task"),
        "{err}"
    );

    // Tree cap in isolation.
    let config = KernelConfig {
        max_tree_tasks: 2,
        ..KernelConfig::default()
    };
    let (_home, store) = open_store_config("tree-cap", config);
    let root = make_root(&store);
    spawn(&store, &root.run.id, "only child", "only").unwrap();
    let err = spawn(&store, &root.run.id, "one too many", "many").unwrap_err();
    assert!(err.to_string().contains("max_tree_tasks"), "{err}");
}

#[test]
fn budget_remainder_reserve_release_topup_and_exhaustion() {
    let (_home, store) = open_store("budget");
    let root = make_root(&store);
    // 80 steps exceeds the post-reserve available 75.
    let mut req = SpawnChildRequest::new("big child");
    req.budget = Some(Budget {
        max_model_steps: 80,
        ..root_budget()
    });
    let err = store.spawn_child(&root.run.id, &req, "big").unwrap_err();
    assert!(
        err.to_string().contains("budget_exceeds_remainder"),
        "{err}"
    );
    // Spending the reserve explicitly is recorded and allowed.
    req.use_reserve = true;
    req.budget = Some(Budget {
        max_model_steps: 80,
        max_tool_calls: 10,
        max_wall_secs: 60,
        max_estimated_cost_usd: Some(1.0),
        max_input_tokens: Some(100),
        max_output_tokens: Some(100),
    });
    let child = store.spawn_child(&root.run.id, &req, "big2").unwrap();
    assert_eq!(
        store
            .parent_remainder(&root.task.id)
            .unwrap()
            .unwrap()
            .max_model_steps,
        20
    );

    // Consumption syncs through update_run_fields usage and
    // record_budget_consumption; exhaustion events once.
    store
        .update_run_fields(
            &child.run.id,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(&json!({"model_steps": 30, "tool_calls": 5, "wall_secs": 10, "estimated_cost_usd": 0.5}).to_string()),
        )
        .unwrap();
    let status = store.budget_status(&child.task.id).unwrap().unwrap();
    assert_eq!(status.consumed.model_steps, 30);
    assert!(!status.exhausted);
    let status = store
        .record_budget_consumption(
            &child.task.id,
            &BudgetConsumption {
                model_steps: 80,
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
    assert!(status.exhausted);
    store
        .record_budget_consumption(
            &child.task.id,
            &BudgetConsumption {
                model_steps: 90,
                ..Default::default()
            },
        )
        .unwrap();
    let exhausted_events = event_kinds(&store)
        .iter()
        .filter(|kind| *kind == "budget.exhausted")
        .count();
    assert_eq!(exhausted_events, 1);

    // Release returns the unused share; consumed stays charged.
    let release = store
        .release_budget(&child.task.id, "test", "kernel")
        .unwrap();
    assert!(!release.replayed);
    assert_eq!(release.consumed.model_steps, 90);
    let again = store
        .release_budget(&child.task.id, "test", "kernel")
        .unwrap();
    assert!(again.replayed);
    assert_eq!(
        event_kinds(&store)
            .iter()
            .filter(|kind| *kind == "budget.released")
            .count(),
        1
    );
    // Parent remainder: 100 - 90 consumed by released child.
    assert_eq!(
        store
            .parent_remainder(&root.task.id)
            .unwrap()
            .unwrap()
            .max_model_steps,
        10
    );

    // Topup beyond remainder rejects; within remainder
    // reactivates the released reservation at consumed+topup.
    let too_much = Budget {
        max_model_steps: 50,
        max_tool_calls: 1,
        max_wall_secs: 1,
        max_estimated_cost_usd: Some(0.1),
        max_input_tokens: Some(1),
        max_output_tokens: Some(1),
    };
    let err = store
        .topup_child_budget(&root.task.id, &child.task.id, &too_much, true, None)
        .unwrap_err();
    assert!(
        err.to_string().contains("budget_exceeds_remainder"),
        "{err}"
    );
    let topup = Budget {
        max_model_steps: 5,
        ..too_much.clone()
    };
    let (reservation, seq, replayed) = store
        .topup_child_budget(&root.task.id, &child.task.id, &topup, true, Some("top-1"))
        .unwrap();
    assert!(!replayed);
    assert!(seq.is_some());
    assert_eq!(reservation.status, "active");
    assert_eq!(reservation.allocated.max_model_steps, 95);
    let (_reservation, _seq, replayed) = store
        .topup_child_budget(&root.task.id, &child.task.id, &topup, true, Some("top-1"))
        .unwrap();
    assert!(replayed);
    assert!(event_kinds(&store).contains(&"budget.topped_up".to_string()));
    // Task budget_json moved with the allocation.
    let task = store.get_task(&child.task.id).unwrap().unwrap();
    assert_eq!(task.effective_budget().unwrap().max_model_steps, 95);
}

#[test]
fn recursive_brief_and_child_policy() {
    let (_home, store) = open_store("policy");
    let root = make_root(&store);
    let err = spawn(&store, &root.run.id, "root task: build the thing", "rec").unwrap_err();
    assert!(err.to_string().contains("recursive_brief"), "{err}");
    let mut req = SpawnChildRequest::new("root task: build the thing");
    req.allow_recursive_brief = true;
    assert!(store.spawn_child(&root.run.id, &req, "rec2").is_ok());

    // Read-only children default to deny; stricter inheritance.
    let mut req = SpawnChildRequest::new("research the docs");
    req.workspace_mode = WorkspaceMode::ReadOnlyShared;
    let research = store.spawn_child(&root.run.id, &req, "research").unwrap();
    assert_eq!(research.task.child_policy, "deny");
    let err = spawn(&store, &research.run.id, "sub research", "sub").unwrap_err();
    assert!(err.to_string().contains("child_policy_deny"), "{err}");

    // Deny root cannot spawn; approve_each needs the flag.
    let mut deny_req = CreateTaskRequest::new("web turn");
    deny_req.child_policy = ChildPolicy::Deny;
    let deny_root = make_root_req(&store, deny_req);
    let err = spawn(&store, &deny_root.run.id, "nope", "nope").unwrap_err();
    assert!(err.to_string().contains("child_policy_deny"), "{err}");

    let mut approve_req = CreateTaskRequest::new("careful root");
    approve_req.child_policy = ChildPolicy::ApproveEach;
    let approve_root = make_root_req(&store, approve_req);
    let err = spawn(&store, &approve_root.run.id, "maybe", "maybe").unwrap_err();
    assert!(
        err.to_string().contains("child_policy_approve_each"),
        "{err}"
    );
    let mut req = SpawnChildRequest::new("approved child");
    req.spawn_approved = true;
    let child = store
        .spawn_child(&approve_root.run.id, &req, "approved")
        .unwrap();
    // approve_each cannot be relaxed by the child.
    assert_eq!(child.task.child_policy, "approve_each");
}

#[test]
fn routing_attenuation() {
    let (_home, store) = open_store("routing");
    let mut root_req = CreateTaskRequest::new("routed root");
    root_req.minimum_tier = Some("standard".to_string());
    root_req.allowed_entries = vec!["gemini".to_string(), "groq".to_string()];
    root_req.denied_entries = vec!["cohere".to_string()];
    let root = make_root_req(&store, root_req);

    let mut req = SpawnChildRequest::new("weak child");
    req.minimum_tier = Some("weak".to_string());
    let err = store.spawn_child(&root.run.id, &req, "weak").unwrap_err();
    assert!(err.to_string().contains("routing_attenuation"), "{err}");

    let mut req = SpawnChildRequest::new("mechanical child");
    req.role = Some("mechanical".to_string());
    req.minimum_tier = Some("weak".to_string());
    req.allow_lower_tier = true;
    req.allowed_entries = vec!["gemini".to_string()];
    req.denied_entries = vec!["cloudflare".to_string()];
    let child = store.spawn_child(&root.run.id, &req, "mech").unwrap();
    let routing: serde_json::Value = serde_json::from_str(&child.task.routing_json).unwrap();
    assert_eq!(routing["minimum_tier"], json!("weak"));
    assert_eq!(routing["allowed_entries"], json!(["gemini"]));
    assert_eq!(routing["denied_entries"], json!(["cohere", "cloudflare"]));

    let mut req = SpawnChildRequest::new("widening child");
    req.allowed_entries = vec!["gemini".to_string(), "openrouter".to_string()];
    let err = store.spawn_child(&root.run.id, &req, "widen").unwrap_err();
    assert!(err.to_string().contains("routing_attenuation"), "{err}");

    let mut req = SpawnChildRequest::new("unknown cost child");
    req.routing = json!({"allow_unknown_cost": true});
    let err = store
        .spawn_child(&root.run.id, &req, "unknown-cost")
        .unwrap_err();
    assert!(err.to_string().contains("routing_attenuation"), "{err}");
}

#[test]
fn grant_inheritance_subset_revoke_void_and_checkout_rules() {
    let (_home, store) = open_store("grants");
    let root = make_root(&store);
    let scope = GrantScope {
        tool_name: Some("write_file".to_string()),
        risk_class: Some("workspace_write".to_string()),
        path: Some("/tmp/repo".to_string()),
        ..Default::default()
    };
    let expiry = now_ms() + 3_600_000;
    let parent_grant = store
        .create_grant(
            &root.task.id,
            Some(&root.run.id),
            &scope,
            "test",
            Some(expiry),
        )
        .unwrap();

    // Wider path rejects the whole spawn.
    let mut wider = scope.clone();
    wider.path = Some("/tmp".to_string());
    let mut req = SpawnChildRequest::new("wider grant child");
    req.grants = vec![InheritedGrantRequest {
        scope: wider,
        source_grant_id: Some(parent_grant.id.clone()),
        expires_at_ms: None,
    }];
    let err = store.spawn_child(&root.run.id, &req, "wider").unwrap_err();
    assert!(err.to_string().contains("grant_attenuation"), "{err}");
    assert_eq!(store.children_of(&root.task.id).unwrap().len(), 0);

    // Subset inherits with provenance; expiry capped at source.
    let mut req = SpawnChildRequest::new("grant child");
    req.grants = vec![InheritedGrantRequest {
        scope: scope.clone(),
        source_grant_id: None,
        expires_at_ms: Some(expiry + 1000),
    }];
    let err = store
        .spawn_child(&root.run.id, &req, "late-expiry")
        .unwrap_err();
    assert!(err.to_string().contains("grant_attenuation"), "{err}");
    req.grants[0].expires_at_ms = None;
    let child = store
        .spawn_child(&root.run.id, &req, "grant-child")
        .unwrap();
    assert_eq!(child.inherited_grant_ids.len(), 1);
    let inherited = store
        .get_grant(&child.inherited_grant_ids[0])
        .unwrap()
        .unwrap();
    assert_eq!(
        inherited.inherited_from_grant_id.as_deref(),
        Some(parent_grant.id.as_str())
    );
    assert_eq!(inherited.expires_at_ms, Some(expiry));
    assert_eq!(inherited.task_id.as_deref(), Some(child.task.id.as_str()));
    assert!(event_kinds(&store).contains(&"grant.inherited".to_string()));
    assert!(store
        .grants_for(&child.task.id, &child.run.id)
        .unwrap()
        .iter()
        .any(|grant| grant.id == inherited.id));

    // Revoking the source voids the inheritance atomically.
    assert!(store.revoke_grant(&parent_grant.id).unwrap());
    let voided = store.get_grant(&inherited.id).unwrap().unwrap();
    assert!(voided.revoked_at_ms.is_some());
    assert!(event_kinds(&store).contains(&"grant.inheritance_void".to_string()));
    assert!(!store
        .grants_for(&child.task.id, &child.run.id)
        .unwrap()
        .iter()
        .any(|grant| grant.id == inherited.id));

    // Checkout grants never inherit to a worktree child.
    let checkout_scope = GrantScope {
        capability: Some("existing_checkout_write".to_string()),
        path: Some("/tmp/repo".to_string()),
        ..Default::default()
    };
    store
        .ensure_checkout_grant(&checkout_scope, "test", Some(expiry))
        .unwrap();
    let mut req = SpawnChildRequest::new("worktree checkout child");
    req.grants = vec![InheritedGrantRequest {
        scope: checkout_scope.clone(),
        source_grant_id: None,
        expires_at_ms: None,
    }];
    let err = store
        .spawn_child(&root.run.id, &req, "wt-checkout")
        .unwrap_err();
    assert!(
        err.to_string().contains("checkout_grant_not_inheritable"),
        "{err}"
    );

    // An existing-mode child of an existing-mode parent may
    // rely on the same checkout grant, recorded task-bound.
    let mut existing_req = CreateTaskRequest::new("existing root");
    existing_req.workspace_mode = WorkspaceMode::ExistingCheckout;
    let existing_root = make_root_req(&store, existing_req);
    let mut req = SpawnChildRequest::new("existing child");
    req.workspace_mode = WorkspaceMode::ExistingCheckout;
    req.grants = vec![InheritedGrantRequest {
        scope: checkout_scope,
        source_grant_id: None,
        expires_at_ms: None,
    }];
    let existing_child = store
        .spawn_child(&existing_root.run.id, &req, "existing-child")
        .unwrap();
    assert_eq!(existing_child.inherited_grant_ids.len(), 1);
    let inherited = store
        .get_grant(&existing_child.inherited_grant_ids[0])
        .unwrap()
        .unwrap();
    assert_eq!(
        inherited.task_id.as_deref(),
        Some(existing_child.task.id.as_str())
    );
    assert!(inherited.inherited_from_grant_id.is_some());
}

#[test]
fn cancel_cascade_message_and_ancestry() {
    let (_home, store) = open_store("cascade");
    let root = make_root(&store);
    let child = spawn(&store, &root.run.id, "child work", "child").unwrap();
    let grandchild = spawn(&store, &child.run.id, "grandchild work", "grand").unwrap();
    let sibling_root = make_root(&store);

    // Message only own descendants.
    let seq = store
        .message_child(&root.task.id, &grandchild.task.id, "status?", None)
        .unwrap();
    assert!(seq > 0);
    assert!(event_kinds(&store).contains(&"child.message_queued".to_string()));
    let err = store
        .message_child(&sibling_root.task.id, &child.task.id, "hi", None)
        .unwrap_err();
    assert!(err.to_string().contains("not_descendant"), "{err}");

    // Pending approval in the subtree voids with the cascade.
    let approval = store
        .create_approval(
            &grandchild.task.id,
            &grandchild.run.id,
            None,
            "tool",
            "run something",
            json!({}),
            &GrantScope::default(),
            Some(now_ms() + 3_600_000),
        )
        .unwrap();

    let result = store
        .cancel_task_tree(&root.task.id, "human", "operator_cancel", Some("cancel-1"))
        .unwrap();
    assert_eq!(result.cancelled_task_ids.len(), 3);
    // Depth-first: grandchild first, root last.
    assert_eq!(result.cancelled_task_ids[0], grandchild.task.id);
    assert_eq!(result.cancelled_task_ids[2], root.task.id);
    for task_id in [&child.task.id, &grandchild.task.id, &root.task.id] {
        assert_eq!(
            store.get_task(task_id).unwrap().unwrap().status,
            "cancelled"
        );
    }
    assert_eq!(
        store.get_approval(&approval.id).unwrap().unwrap().status,
        "cancelled"
    );
    let cancelled_events: Vec<_> = store
        .events_after(0, None, 10_000)
        .unwrap()
        .into_iter()
        .filter(|event| event.kind == "child.cancelled")
        .collect();
    assert_eq!(cancelled_events.len(), 2);
    assert!(cancelled_events
        .iter()
        .any(|event| event.payload["reason"] == json!("ancestor_cancelled")));
    // Cancelled children released their allocations.
    assert_eq!(
        store
            .budget_reservation_for(&child.task.id)
            .unwrap()
            .unwrap()
            .status,
        "released"
    );
    // Replay is idempotent.
    let replay = store
        .cancel_task_tree(&root.task.id, "human", "operator_cancel", Some("cancel-1"))
        .unwrap();
    assert!(replay.replayed);
    // Messaging a terminal child is a named error.
    let err = store
        .message_child(&root.task.id, &child.task.id, "hello?", None)
        .unwrap_err();
    assert!(err.to_string().contains("child_terminal"), "{err}");
}

#[test]
fn integration_marking_review_queue_and_terminal_release() {
    let (_home, store) = open_store("integration");
    let root = make_root(&store);
    let child = spawn(&store, &root.run.id, "diff child", "diff").unwrap();
    store
        .create_artifact(
            Some(&child.task.id),
            Some(&child.run.id),
            "diff_patch",
            "text/plain",
            b"diff --git a/x b/x",
            Some("diff"),
            json!({}),
        )
        .unwrap();
    store
        .transition_run(
            &child.run.id,
            "failed_verification",
            "kernel",
            "tests failed",
            json!({}),
        )
        .unwrap();
    // Failed verification keeps the allocation held for resume.
    assert_eq!(
        store
            .budget_reservation_for(&child.task.id)
            .unwrap()
            .unwrap()
            .status,
        "active"
    );
    assert_eq!(store.review_queue(&root.task.id).unwrap().len(), 1);
    // Integrating a failed-verification diff needs explicit
    // accept_unverified with a reason.
    let err = store
        .mark_integration_for_parent(
            &root.task.id,
            &child.task.id,
            IntegrationStatus::Integrated,
            None,
            false,
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("accept_unverified_required"),
        "{err}"
    );
    let mark = store
        .mark_integration_for_parent(
            &root.task.id,
            &child.task.id,
            IntegrationStatus::Integrated,
            Some("diff is correct, test was flaky"),
            true,
        )
        .unwrap();
    assert_eq!(mark.status, "integrated");
    assert!(event_kinds(&store).contains(&"child.integration_marked".to_string()));
    assert_eq!(store.review_queue(&root.task.id).unwrap().len(), 0);
    let replay = store
        .mark_integration_for_parent(
            &root.task.id,
            &child.task.id,
            IntegrationStatus::Integrated,
            Some("diff is correct, test was flaky"),
            true,
        )
        .unwrap();
    assert!(replay.replayed);

    // Succeeded child auto-releases unused allocation.
    let ok_child = spawn(&store, &root.run.id, "ok child", "ok").unwrap();
    store
        .transition_run(
            &ok_child.run.id,
            "succeeded_verified",
            "kernel",
            "done",
            json!({}),
        )
        .unwrap();
    assert_eq!(
        store
            .budget_reservation_for(&ok_child.task.id)
            .unwrap()
            .unwrap()
            .status,
        "released"
    );
}

#[test]
fn wait_and_handoff_events() {
    let (_home, store) = open_store("wait");
    let root = make_root(&store);
    let child = spawn(&store, &root.run.id, "waited child", "waited").unwrap();
    store
        .record_child_wait_started(
            &root.task.id,
            &root.run.id,
            std::slice::from_ref(&child.task.id),
            Some(60),
        )
        .unwrap();
    store
        .transition_run(
            &child.run.id,
            "succeeded_unverified",
            "kernel",
            "done",
            json!({}),
        )
        .unwrap();
    let handoff = store
        .create_artifact(
            Some(&child.task.id),
            Some(&child.run.id),
            "child_handoff",
            "application/json",
            br#"{"schema_version":1,"status":"succeeded_unverified"}"#,
            Some("handoff"),
            json!({}),
        )
        .unwrap();
    store
        .record_child_handoff(
            &child.task.id,
            Some(&child.run.id),
            &handoff.id,
            "succeeded_unverified",
        )
        .unwrap();
    store
        .record_child_wait_finished(
            &root.task.id,
            &root.run.id,
            std::slice::from_ref(&child.task.id),
            "all_terminal",
        )
        .unwrap();
    let kinds = event_kinds(&store);
    for kind in ["child.wait_started", "child.wait_finished", "child.handoff"] {
        assert!(kinds.contains(&kind.to_string()), "{kind} in {kinds:?}");
    }
    let tree = store.tree(&root.task.id).unwrap().unwrap();
    assert_eq!(
        tree.children[0].handoff_artifact_id.as_deref(),
        Some(handoff.id.as_str())
    );
}

#[test]
fn read_only_store_queries_without_mutators() {
    let (home, store) = open_store("readonly");
    let root = make_root(&store);
    let child = spawn(&store, &root.run.id, "ro child", "ro").unwrap();
    // Compile-level split: ReadOnlyStore names no mutator, so
    // `ro.spawn_child(...)` / `ro.append_event(...)` do not
    // compile. Runtime checks cover the query surface.
    let ro = store.read_only_view();
    assert!(ro.is_read_only());
    assert_eq!(ro.schema_version(), 3);
    assert_eq!(ro.children_of(&root.task.id).unwrap().len(), 1);
    assert!(ro.tree(&root.task.id).unwrap().is_some());
    assert_eq!(ro.roots(10).unwrap().len(), 1);
    assert!(ro.budget_status(&child.task.id).unwrap().is_some());
    assert!(ro.parent_remainder(&root.task.id).unwrap().is_some());
    // Direct read-only open while the owner holds the home.
    let direct = ReadOnlyStore::open_read_only(&home, Redactor::default()).unwrap();
    assert_eq!(direct.get_task(&child.task.id).unwrap().unwrap().depth, 1);
    assert_eq!(direct.tree_tasks(&root.task.id).unwrap().len(), 2);
}

#[test]
fn resume_of_released_child_reactivates_or_refuses_on_remainder() {
    let (_home, store) = open_store("resume-budget");
    let root = make_root(&store);
    let child = spawn(&store, &root.run.id, "resumable child", "resumable").unwrap();
    store
        .transition_run(&child.run.id, "cancelled", "human", "stop", json!({}))
        .unwrap();
    assert_eq!(
        store
            .budget_reservation_for(&child.task.id)
            .unwrap()
            .unwrap()
            .status,
        "released"
    );
    // Unused allocation still fits: resume reactivates it.
    let (run, replayed) = store.queue_resume_run(&child.run.id, None, false).unwrap();
    assert!(!replayed);
    assert_eq!(run.status, "queued");
    assert_eq!(
        store
            .budget_reservation_for(&child.task.id)
            .unwrap()
            .unwrap()
            .status,
        "active"
    );
    // Cancel again, then spend the remainder on a sibling so
    // the released allocation no longer fits.
    store
        .transition_run(&run.id, "cancelled", "human", "stop again", json!({}))
        .unwrap();
    let mut req = SpawnChildRequest::new("remainder eater");
    req.use_reserve = true;
    req.budget = Some(Budget {
        max_model_steps: 95,
        max_tool_calls: 10,
        max_wall_secs: 60,
        max_estimated_cost_usd: Some(1.0),
        max_input_tokens: Some(100),
        max_output_tokens: Some(100),
    });
    store.spawn_child(&root.run.id, &req, "eater").unwrap();
    let err = store.queue_resume_run(&run.id, None, false).unwrap_err();
    assert!(
        err.to_string()
            .contains("budget_remainder_insufficient_for_resume"),
        "{err}"
    );
}
