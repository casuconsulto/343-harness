//! Slice-2 lane B acceptance tests: child tools through the
//! executor with a scripted fake provider. Parents and children
//! are distinguished by prompt markers; child briefs are the
//! composed first user message, so markers survive composition.

use agy_session::models::{Role, ToolCall};
use kernel::model::*;
use kernel::{Kernel, KernelConfig};
use router::adapters::{AdapterRegistry, CompletionResponse, ProviderAdapter, ProviderRequest};
use router::config::{PoolEntry, RouterConfig, RoutingConfig};
use router::ledger::Ledger;
use router::negotiator::{ModelFetcher, ModelNegotiator, NegotiatedModel, OllamaLiveness};
use router::service::RouterService;
use router::ProviderError;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn tool_call(name: &str, args: serde_json::Value) -> ToolCall {
    ToolCall {
        id: format!("call_{}", uuid::Uuid::new_v4()),
        name: name.to_string(),
        arguments_json: args,
        thought_signature: None,
    }
}

/// Extract child_task_id values from tool-result JSON, deduped
/// in first-seen order (spawn results precede wait results).
fn child_ids(tool_contents: &[String]) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for content in tool_contents {
        let mut rest = content.as_str();
        while let Some(pos) = rest.find("\"child_task_id\": \"") {
            let after = &rest[pos + "\"child_task_id\": \"".len()..];
            if let Some(end) = after.find('"') {
                let id = after[..end].to_string();
                if !ids.contains(&id) {
                    ids.push(id);
                }
                rest = &after[end..];
            } else {
                break;
            }
        }
    }
    ids
}

struct ScriptedAdapter;

#[router::async_trait]
impl ProviderAdapter for ScriptedAdapter {
    fn protocol(&self) -> &str {
        "fake"
    }

    async fn complete(
        &self,
        _client: &router::adapters::HttpClient,
        _entry: &PoolEntry,
        _api_key: Option<&str>,
        request: &ProviderRequest<'_>,
    ) -> Result<CompletionResponse, ProviderError> {
        let prompt = request
            .messages
            .iter()
            .find(|m| m.role == Role::User)
            .map(|m| m.content.clone())
            .unwrap_or_default();
        let tool_contents: Vec<String> = request
            .messages
            .iter()
            .filter(|m| m.role == Role::Tool)
            .map(|m| m.content.clone())
            .collect();
        let results = tool_contents.len();
        let last_tool = tool_contents.last().cloned().unwrap_or_default();
        let ids = child_ids(&tool_contents);
        let resumed = request
            .messages
            .iter()
            .any(|m| m.role == Role::User && m.content.contains("Resumed from run"));
        let gate_seen = request
            .messages
            .iter()
            .any(|m| m.role == Role::User && m.content.contains("Completion gate"));
        let spawn = |brief: &str, title: &str| {
            tool_call(
                "spawn_child",
                json!({"brief": brief, "title": title, "role": "worker"}),
            )
        };
        let wait = || tool_call("wait_children", json!({}));
        let finish = |summary: &str| {
            tool_call("finish", json!({"summary": summary}))
        };

        let (content, tool_calls): (String, Vec<ToolCall>) =
            if prompt.starts_with("PARALLEL_PARENT") {
                match results {
                    0 => (
                        String::new(),
                        (0..3)
                            .map(|i| {
                                spawn(
                                    &format!("CHILD_WRITE:shared.txt:child-{i}"),
                                    &format!("child-{i}"),
                                )
                            })
                            .collect(),
                    ),
                    3 => (String::new(), vec![wait()]),
                    4 => (
                        String::new(),
                        ids.iter()
                            .take(3)
                            .map(|id| {
                                tool_call(
                                    "mark_integrated",
                                    json!({
                                        "child_task_id": id,
                                        "status": "integrated",
                                        "accept_unverified": true,
                                        "note": "reviewed diffs in test",
                                    }),
                                )
                            })
                            .collect(),
                    ),
                    _ => (String::new(), vec![finish("parallel parent done")]),
                }
            } else if prompt.starts_with("WAIT_PARENT") {
                match results {
                    0 => (
                        String::new(),
                        vec![spawn("CHILD_WRITE:shared.txt:wait-child", "wait-child")],
                    ),
                    1 => (String::new(), vec![wait()]),
                    _ => (String::new(), vec![finish("wait parent done")]),
                }
            } else if prompt.starts_with("APPROVAL_PARENT") {
                match results {
                    0 => (
                        String::new(),
                        vec![spawn("CHILD_UNKNOWN do the mystery thing", "mystery-child")],
                    ),
                    1 => (String::new(), vec![wait()]),
                    _ => (String::new(), vec![finish("approval parent done")]),
                }
            } else if prompt.starts_with("CANCEL_PARENT") {
                match results {
                    0 => (
                        String::new(),
                        vec![spawn("CHILD_PARENT_SLEEP spawn a sleeper", "sleeper-parent")],
                    ),
                    1 => (
                        String::new(),
                        vec![tool_call("wait_children", json!({"timeout_secs": 2}))],
                    ),
                    2 => (
                        String::new(),
                        vec![tool_call(
                            "cancel_child",
                            json!({"child_task_id": ids[0], "reason": "test cancel"}),
                        )],
                    ),
                    3 => (String::new(), vec![wait()]),
                    _ => (String::new(), vec![finish("cancel parent done")]),
                }
            } else if prompt.starts_with("BUDGET_PARENT") {
                match results {
                    0 => (
                        String::new(),
                        vec![tool_call(
                            "spawn_child",
                            json!({
                                "brief": "CHILD_STEPS loop until budget",
                                "title": "budget-child",
                                "role": "worker",
                                "budget": {
                                    "max_model_steps": 2,
                                    "max_tool_calls": 10,
                                    "max_wall_secs": 600,
                                    "max_estimated_cost_usd": 1.0
                                }
                            }),
                        )],
                    ),
                    1 => (String::new(), vec![wait()]),
                    2 => (
                        String::new(),
                        vec![tool_call(
                            "topup_child",
                            json!({
                                "child_task_id": ids[0],
                                "budget": {"max_model_steps": 10}
                            }),
                        )],
                    ),
                    3 => (
                        String::new(),
                        vec![tool_call(
                            "resume_child",
                            json!({"child_task_id": ids[0]}),
                        )],
                    ),
                    4 => (String::new(), vec![wait()]),
                    _ => (String::new(), vec![finish("budget parent done")]),
                }
            } else if let Some(outside) = prompt.strip_prefix("GRANT_PARENT:") {
                let outside = outside.trim().to_string();
                match results {
                    0 => (
                        String::new(),
                        vec![tool_call(
                            "spawn_child",
                            json!({
                                "brief": format!("CHILD_GRANT:{outside}"),
                                "title": "grant-child",
                                "role": "worker",
                                "grants": [{
                                    "scope": {
                                        "tool_name": "write_file",
                                        "risk_class": "outside_workspace",
                                        "path": outside
                                    }
                                }]
                            }),
                        )],
                    ),
                    1 => (String::new(), vec![wait()]),
                    _ => (String::new(), vec![finish("grant parent done")]),
                }
            } else if prompt.starts_with("GATE_PARENT") {
                match results {
                    0 => (
                        String::new(),
                        vec![spawn("CHILD_SHORT_SLEEP nap then finish", "gate-child")],
                    ),
                    1 => (String::new(), vec![finish("finishing too early")]),
                    2 if gate_seen => (String::new(), vec![wait()]),
                    _ => (String::new(), vec![finish("gate parent done")]),
                }
            } else if prompt.starts_with("ABANDON_PARENT") {
                match results {
                    0 => (
                        String::new(),
                        vec![spawn("CHILD_SLEEP sleep long", "abandon-child")],
                    ),
                    1 => (
                        String::new(),
                        vec![tool_call(
                            "finish",
                            json!({
                                "summary": "abandoning subtree",
                                "abandon_children": true,
                                "abandon_reason": "test abandon"
                            }),
                        )],
                    ),
                    _ => (String::new(), vec![finish("abandon parent done")]),
                }
            } else if prompt.starts_with("APPROVE_EACH_PARENT") {
                match results {
                    0 => (
                        String::new(),
                        vec![spawn("CHILD_PLAIN first", "first-child")],
                    ),
                    1 => (String::new(), vec![wait()]),
                    2 => (
                        String::new(),
                        vec![spawn("CHILD_PLAIN second", "second-child")],
                    ),
                    3 => (String::new(), vec![wait()]),
                    _ => (String::new(), vec![finish("approve-each parent done")]),
                }
            } else if prompt.starts_with("EXISTING_PARENT") {
                match results {
                    0 => (
                        String::new(),
                        vec![tool_call(
                            "spawn_child",
                            json!({
                                "brief": "CHILD_WRITE:shared.txt:existing-child",
                                "title": "existing-child",
                                "role": "worker",
                                "workspace_mode": "existing"
                            }),
                        )],
                    ),
                    1 => (String::new(), vec![wait()]),
                    _ => (String::new(), vec![finish("existing parent done")]),
                }
            } else if prompt.starts_with("SECRET_PARENT") {
                match results {
                    0 => (
                        String::new(),
                        vec![tool_call(
                            "spawn_child",
                            json!({
                                "brief": "CHILD_PLAIN with secret context",
                                "title": "secret-child",
                                "role": "worker",
                                "context": {
                                    "file_paths": [".env"],
                                    "parent_summary": "the env file is attached"
                                }
                            }),
                        )],
                    ),
                    1 => (String::new(), vec![wait()]),
                    _ => (String::new(), vec![finish("secret parent done")]),
                }
            } else if prompt.starts_with("RECOVERY_PARENT") {
                match results {
                    0 => (
                        String::new(),
                        vec![spawn("CHILD_RECOVERY sleep until interrupted", "recovery-child")],
                    ),
                    1 => (String::new(), vec![wait()]),
                    2 if last_tool.contains("needs_attention") => (
                        String::new(),
                        vec![tool_call(
                            "resume_child",
                            json!({"child_task_id": ids[0]}),
                        )],
                    ),
                    3 => (String::new(), vec![wait()]),
                    _ => (String::new(), vec![finish("recovery parent done")]),
                }
            } else if prompt.starts_with("PARKED_PARENT") {
                match results {
                    0 => (
                        String::new(),
                        vec![spawn("CHILD_SHORT_SLEEP parked load", "parked-child")],
                    ),
                    1 => (String::new(), vec![wait()]),
                    _ => (String::new(), vec![finish("parked parent done")]),
                }
            } else if prompt.starts_with("TREE_PARENT") {
                match results {
                    0 => (
                        String::new(),
                        vec![
                            spawn("CHILD_SHORT_SLEEP tree one", "tree-one"),
                            spawn("CHILD_SHORT_SLEEP tree two", "tree-two"),
                        ],
                    ),
                    2 => (String::new(), vec![wait()]),
                    _ => (String::new(), vec![finish("tree parent done")]),
                }
            } else if prompt.starts_with("VERIFIED_PARENT") {
                match results {
                    0 => (
                        String::new(),
                        vec![spawn("CHILD_WRITE:shared.txt:verified-child", "verified-child")],
                    ),
                    1 => (String::new(), vec![wait()]),
                    2 => (
                        String::new(),
                        vec![tool_call(
                            "mark_integrated",
                            json!({
                                "child_task_id": ids[0],
                                "status": "integrated",
                                "accept_unverified": false
                            }),
                        )],
                    ),
                    3 => (
                        String::new(),
                        vec![tool_call(
                            "mark_integrated",
                            json!({
                                "child_task_id": ids[0],
                                "status": "integrated",
                                "accept_unverified": true,
                                "note": "accepted unverified in test"
                            }),
                        )],
                    ),
                    _ => (String::new(), vec![finish("verified parent done")]),
                }
            } else if let Some(rest) = prompt.strip_prefix("CHILD_WRITE:") {
                let mut parts = rest.splitn(2, ':');
                let file = parts.next().unwrap_or("out.txt").trim().to_string();
                let body = parts
                    .next()
                    .unwrap_or("hello")
                    .lines()
                    .next()
                    .unwrap_or("hello")
                    .trim()
                    .to_string();
                if results == 0 {
                    (
                        String::new(),
                        vec![tool_call(
                            "write_file",
                            json!({"path": file, "content": body}),
                        )],
                    )
                } else {
                    (
                        String::new(),
                        vec![finish(&format!("child wrote {body}"))],
                    )
                }
            } else if prompt.starts_with("CHILD_UNKNOWN") {
                if results == 0 {
                    (
                        String::new(),
                        vec![tool_call("mystery_tool", json!({"x": 1}))],
                    )
                } else {
                    (String::new(), vec![finish("mystery child done")])
                }
            } else if prompt.starts_with("CHILD_PARENT_SLEEP") {
                match results {
                    0 => (
                        String::new(),
                        vec![spawn("GRANDCHILD_SLEEP sleep long", "grandchild")],
                    ),
                    1 => (String::new(), vec![wait()]),
                    _ => (String::new(), vec![finish("sleeper parent done")]),
                }
            } else if prompt.starts_with("GRANDCHILD_SLEEP")
                || prompt.starts_with("CHILD_SLEEP")
            {
                if results == 0 {
                    (
                        String::new(),
                        vec![tool_call(
                            "run_shell",
                            json!({"command": "sleep 30"}),
                        )],
                    )
                } else {
                    (String::new(), vec![finish("sleeper done")])
                }
            } else if prompt.starts_with("CHILD_SHORT_SLEEP") {
                if results == 0 {
                    (
                        String::new(),
                        vec![tool_call(
                            "run_shell",
                            json!({"command": "sleep 2"}),
                        )],
                    )
                } else {
                    (String::new(), vec![finish("short sleeper done")])
                }
            } else if prompt.starts_with("CHILD_STEPS") {
                if resumed {
                    (String::new(), vec![finish("budget child done after topup")])
                } else {
                    (
                        String::new(),
                        vec![tool_call("list_dir", json!({"path": "."}))],
                    )
                }
            } else if let Some(dir) = prompt.strip_prefix("CHILD_GRANT:") {
                let dir = dir.lines().next().unwrap_or("").trim().to_string();
                match results {
                    0 => (
                        String::new(),
                        vec![tool_call(
                            "write_file",
                            json!({"path": format!("{dir}/one.txt"), "content": "one"}),
                        )],
                    ),
                    1 => (
                        String::new(),
                        vec![tool_call(
                            "run_shell",
                            json!({"command": "sleep 3"}),
                        )],
                    ),
                    2 => (
                        String::new(),
                        vec![tool_call(
                            "write_file",
                            json!({"path": format!("{dir}/two.txt"), "content": "two"}),
                        )],
                    ),
                    _ => (String::new(), vec![finish("grant child done")]),
                }
            } else if prompt.starts_with("CHILD_RECOVERY") {
                if resumed {
                    (String::new(), vec![finish("recovery child done")])
                } else if results == 0 {
                    (
                        String::new(),
                        vec![tool_call(
                            "run_shell",
                            json!({"command": "sleep 30"}),
                        )],
                    )
                } else {
                    (String::new(), vec![finish("recovery child done")])
                }
            } else if prompt.starts_with("CHILD_PLAIN") {
                (String::new(), vec![finish("plain child done")])
            } else {
                (format!("ok: {}", prompt.lines().next().unwrap_or("")), Vec::new())
            };
        Ok(CompletionResponse {
            content,
            tool_calls,
            input_tokens: Some(10),
            output_tokens: Some(5),
            served_model: Some(request.model.to_string()),
            rate_limit: None,
        })
    }
}

struct FakeFetcher;

#[router::async_trait]
impl ModelFetcher for FakeFetcher {
    async fn fetch_models(
        &self,
        _client: &router::adapters::HttpClient,
        entry: &PoolEntry,
    ) -> Vec<NegotiatedModel> {
        vec![NegotiatedModel {
            id: "fake-model".to_string(),
            provider: entry.name.clone(),
            protocol: entry.protocol.clone(),
            input_cost_per_m: Some(1.0),
            output_cost_per_m: Some(2.0),
            context_length: Some(128_000),
            supports_tools: true,
            supports_vision: true,
            pricing_source: "advertised".to_string(),
        }]
    }
    async fn check_ollama_liveness(&self, base_url: &str) -> OllamaLiveness {
        OllamaLiveness {
            up: false,
            base_url: base_url.to_string(),
            models: Vec::new(),
            checked_at_unix: 0,
        }
    }
}

fn fake_router() -> RouterService {
    let entry: PoolEntry = serde_json::from_value(json!({
        "name": "fake-entry",
        "protocol": "fake",
        "base_url": "http://localhost",
        "api_keys": ["test-secret-value-12345"],
        "key_aliases": {"test-secret-value-12345": "fake-key-1"},
        "model": "fake-model",
        "max_concurrent": 16,
        "max_concurrent_per_key": 16
    }))
    .unwrap();
    let mut routing = RoutingConfig::default();
    routing.ollama_first = false;
    RouterService::builder(RouterConfig {
        routing,
        pool: vec![entry],
        local_classifier: None,
        quotas: HashMap::new(),
        quotas_from_file: HashSet::new(),
    })
    .ledger(Ledger::open(Some(Path::new(":memory:"))).unwrap())
    .negotiator(ModelNegotiator::with_fetcher(Arc::new(FakeFetcher)))
    .adapters(AdapterRegistry::new().with_adapter(Arc::new(ScriptedAdapter)))
    .state_json_path(None)
    .build()
    .unwrap()
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kernel-child-test-{}-{}", label, uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn git(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@test")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@test")
        .status()
        .unwrap();
    assert!(status.success(), "git {:?} failed", args);
}

fn make_repo(label: &str) -> PathBuf {
    let dir = temp_dir(label);
    git(&dir, &["init", "-q"]);
    std::fs::write(dir.join("README.md"), "hello\n").unwrap();
    std::fs::write(dir.join("shared.txt"), "original\n").unwrap();
    git(&dir, &["add", "-A"]);
    git(&dir, &["commit", "-qm", "initial"]);
    dir
}

fn make_kernel(home: &Path) -> Kernel {
    make_kernel_config(
        home,
        KernelConfig {
            heartbeat_secs: 1,
            lease_secs: 10,
            ..KernelConfig::default()
        },
    )
}

fn make_kernel_config(home: &Path, config: KernelConfig) -> Kernel {
    let kernel = Kernel::builder(fake_router())
        .home(home.to_path_buf())
        .config(config)
        .known_secrets(vec!["test-secret-value-12345".to_string()])
        .build()
        .unwrap();
    kernel.start().unwrap();
    kernel
}

fn task_request(prompt: &str, repo: &Path) -> CreateTaskRequest {
    CreateTaskRequest {
        title: Some(prompt.to_string()),
        prompt: prompt.to_string(),
        source_kind: "http".to_string(),
        repo_path: Some(repo.display().to_string()),
        workspace_mode: WorkspaceMode::Worktree,
        budget: Budget::default(),
        ..CreateTaskRequest::default()
    }
}

async fn wait_for_status(kernel: &Kernel, run_id: &str, statuses: &[&str]) -> RunRow {
    for _ in 0..1200 {
        let run = kernel.owner_store().get_run(run_id).unwrap().unwrap();
        if statuses.contains(&run.status.as_str()) {
            return run;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let run = kernel.owner_store().get_run(run_id).unwrap().unwrap();
    let tree = kernel
        .owner_store()
        .tree_tasks(&run.task_id)
        .unwrap_or_default();
    let events = kernel.owner_store().events_after(0, None, 500).unwrap();
    panic!(
        "run {run_id} stuck in {} (failure: {:?} {:?}), wanted {:?}\ntree: {:#?}\nevents: {}",
        run.status,
        run.failure_kind,
        run.failure_detail,
        statuses,
        tree.iter()
            .map(|t| (t.id.clone(), t.status.clone(), t.depth))
            .collect::<Vec<_>>(),
        events
            .iter()
            .map(|e| format!("{} {} {:?} {}", e.seq, e.kind, e.run_id, e.payload.get("tool_name").and_then(|v| v.as_str()).unwrap_or("")))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

async fn wait_until<F: FnMut() -> bool>(label: &str, mut check: F) {
    for _ in 0..1200 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {label}");
}

fn handoff_json(kernel: &Kernel, child_run_id: &str) -> serde_json::Value {
    let artifacts = kernel.owner_store().artifacts_for_run(child_run_id).unwrap();
    let handoff = artifacts
        .iter()
        .find(|a| a.kind == "child_handoff")
        .unwrap_or_else(|| panic!("no child_handoff artifact for run {child_run_id}: {artifacts:?}"));
    let (_, bytes) = kernel
        .owner_store()
        .read_artifact_bytes(&handoff.id)
        .unwrap()
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn parallel_children_worktrees_handoff_and_integration() {
    let home = temp_dir("home-parallel");
    let repo = make_repo("repo-parallel");
    let kernel = make_kernel(&home);
    let created = kernel
        .create_task(&task_request("PARALLEL_PARENT", &repo), None)
        .unwrap();
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    let children = kernel.owner_store().children_of(&created.task.id).unwrap();
    assert_eq!(children.len(), 3);
    let mut worktrees = HashSet::new();
    for (i, child) in children.iter().enumerate() {
        assert_eq!(child.status, "succeeded_unverified", "child {i}");
        assert_eq!(child.integration_status, "integrated", "child {i}");
        assert_eq!(child.depth, 1);
        let run = kernel
            .owner_store()
            .runs_for_task(&child.id)
            .unwrap()
            .into_iter()
            .last()
            .unwrap();
        let worktree = run.worktree_path.clone().unwrap();
        assert!(worktrees.insert(worktree.clone()), "distinct worktrees");
        let content =
            std::fs::read_to_string(Path::new(&worktree).join("shared.txt")).unwrap();
        assert_eq!(content, format!("child-{i}"));
        // Handoff artifact: kernel fields + agent summary.
        let handoff = handoff_json(&kernel, &run.id);
        assert_eq!(handoff["schema_version"], 1);
        assert_eq!(handoff["child_task_id"], child.id);
        assert_eq!(handoff["parent_task_id"], created.task.id);
        assert_eq!(handoff["root_task_id"], created.task.id);
        assert_eq!(handoff["depth"], 1);
        assert_eq!(handoff["status"], "succeeded_unverified");
        assert_eq!(handoff["summary"], format!("child wrote child-{i}"));
        assert!(!handoff["diff_artifacts"].as_array().unwrap().is_empty());
        assert!(handoff["files_changed"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f.as_str().unwrap_or("").contains("shared.txt")));
        assert_eq!(handoff["routing"]["entries"][0], "fake-entry");
        assert!(handoff["budget"]["allocated"]["max_model_steps"].as_u64().unwrap() > 0);
        assert!(handoff["budget"]["consumed"]["model_steps"].as_u64().unwrap() >= 2);
        // Allocation released after integration.
        let budget = kernel.owner_store().budget_status(&child.id).unwrap().unwrap();
        assert_eq!(budget.reservation_status, "released");
    }
    // Source checkout untouched by children.
    assert_eq!(
        std::fs::read_to_string(repo.join("shared.txt")).unwrap(),
        "original\n"
    );
    // Tree events carry root/depth enrichment.
    let events = kernel
        .owner_store()
        .events_after(0, Some(&created.run.id), 200)
        .unwrap();
    assert!(events.iter().any(|e| e.kind == "child.wait_started"));
    assert!(events.iter().any(|e| e.kind == "child.wait_finished"));
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn wait_park_releases_slot_under_global_cap_1() {
    let home = temp_dir("home-cap1");
    let repo = make_repo("repo-cap1");
    let kernel = make_kernel_config(
        &home,
        KernelConfig {
            max_concurrent_runs: 1,
            heartbeat_secs: 1,
            lease_secs: 10,
            ..KernelConfig::default()
        },
    );
    let created = kernel
        .create_task(&task_request("WAIT_PARENT", &repo), None)
        .unwrap();
    // With cap 1 this deadlocks unless the waiting parent
    // releases its slot for the child.
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    let children = kernel.owner_store().children_of(&created.task.id).unwrap();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].status, "succeeded_unverified");
    let events = kernel
        .owner_store()
        .events_after(0, Some(&created.run.id), 200)
        .unwrap();
    assert!(
        events.iter().any(|e| {
            e.kind == "run.status_changed"
                && e.payload.get("to").and_then(|v| v.as_str()) == Some("waiting_children")
                || e.payload.get("status").and_then(|v| v.as_str())
                    == Some("waiting_children")
                || e.payload.to_string().contains("waiting_children")
        }),
        "parent parked in waiting_children: {:?}",
        events.iter().map(|e| &e.kind).collect::<Vec<_>>()
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn approval_bubbles_with_tree_path_and_agent_cannot_decide() {
    let home = temp_dir("home-approval");
    let repo = make_repo("repo-approval");
    let kernel = make_kernel(&home);
    let created = kernel
        .create_task(&task_request("APPROVAL_PARENT", &repo), None)
        .unwrap();
    // Child's unknown tool cards to the user, labeled with the
    // tree path; parent parks in waiting_children meanwhile.
    let mut approval = None;
    for _ in 0..1200 {
        let pending = kernel
            .owner_store()
            .list_approvals(Some("pending"), 10)
            .unwrap();
        if let Some(found) = pending.into_iter().next() {
            approval = Some(found);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let approval = approval.expect("child approval card");
    assert!(
        approval.summary.contains("[tree:"),
        "summary carries tree path: {}",
        approval.summary
    );
    assert!(approval.summary.contains("APPROVAL_PARENT"), "{}", approval.summary);
    assert!(approval.summary.contains("depth 1"), "{}", approval.summary);
    let detail: serde_json::Value = serde_json::from_str(&approval.detail_json).unwrap();
    assert_eq!(detail["root_task_id"], created.task.id);
    assert_eq!(detail["depth"], 1);
    assert!(detail["tree_path"].is_array());
    // Parent is parked, holding no slot, while the card pends.
    let parent_run = kernel.owner_store().get_run(&created.run.id).unwrap().unwrap();
    assert_eq!(parent_run.status, "waiting_children");
    // Agent surface and parent identity cannot decide.
    let err = kernel
        .decide_approval(&approval.id, true, "agent", None, None, "once", None)
        .unwrap_err();
    assert!(err.to_string().contains("agent_decide_refused"), "{err}");
    let err = kernel
        .decide_approval(
            &approval.id,
            true,
            &created.task.id,
            None,
            None,
            "once",
            None,
        )
        .unwrap_err();
    assert!(err.to_string().contains("agent_decide_refused"), "{err}");
    // Human decides; child and parent complete.
    kernel
        .decide_approval(&approval.id, true, "test", None, None, "once", None)
        .unwrap();
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    let children = kernel.owner_store().children_of(&created.task.id).unwrap();
    assert_eq!(children[0].status, "succeeded_unverified");
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn cancel_child_cascades_to_grandchild_and_kills_processes() {
    let home = temp_dir("home-cancel");
    let repo = make_repo("repo-cancel");
    let kernel = make_kernel(&home);
    let created = kernel
        .create_task(&task_request("CANCEL_PARENT", &repo), None)
        .unwrap();
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    let tree = kernel.owner_store().tree_tasks(&created.task.id).unwrap();
    assert_eq!(tree.len(), 3, "root + child + grandchild");
    for task in tree.iter().filter(|t| t.id != created.task.id) {
        assert_eq!(task.status, "cancelled", "task {} depth {}", task.id, task.depth);
        let run = kernel
            .owner_store()
            .runs_for_task(&task.id)
            .unwrap()
            .into_iter()
            .last()
            .unwrap();
        let handoff = handoff_json(&kernel, &run.id);
        assert_eq!(handoff["status"], "cancelled");
        // No managed process left running.
        let processes = kernel.owner_store().processes_for_run(&run.id).unwrap();
        assert!(
            processes
                .iter()
                .all(|p| !matches!(p.status.as_str(), "starting" | "running")),
            "processes cleaned: {processes:?}"
        );
    }
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn budget_exhaustion_parks_then_topup_and_resume() {
    let home = temp_dir("home-budget");
    let repo = make_repo("repo-budget");
    let kernel = make_kernel(&home);
    let created = kernel
        .create_task(&task_request("BUDGET_PARENT", &repo), None)
        .unwrap();
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    let children = kernel.owner_store().children_of(&created.task.id).unwrap();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].status, "succeeded_unverified");
    let budget = kernel
        .owner_store()
        .budget_status(&children[0].id)
        .unwrap()
        .unwrap();
    assert_eq!(budget.allocated.max_model_steps, 12, "2 + topup 10");
    assert!(budget.consumed.model_steps >= 3);
    // The exhausted run parked needs_attention/budget_exhausted
    // before the topup+resume.
    let runs = kernel.owner_store().runs_for_task(&children[0].id).unwrap();
    assert!(runs.len() >= 2, "resume minted a new run");
    assert!(
        runs.iter().any(|r| r.failure_kind.as_deref() == Some("budget_exhausted")),
        "budget_exhausted recorded: {runs:?}"
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn inherited_grant_covers_child_and_revoke_rechecks() {
    let home = temp_dir("home-grant");
    let repo = make_repo("repo-grant");
    let outside = temp_dir("outside-grant");
    let kernel = make_kernel(&home);
    let mut request = task_request(
        &format!("GRANT_PARENT:{}", outside.display()),
        &repo,
    );
    request.grants = vec![GrantScope {
        tool_name: Some("write_file".into()),
        risk_class: Some("outside_workspace".into()),
        path: Some(outside.display().to_string()),
        ..Default::default()
    }];
    request.grant_expires_at_ms = Some(now_ms() + 3_600_000);
    let created = kernel.create_task(&request, None).unwrap();
    // First outside write is covered by the inherited grant:
    // file appears with no approval card.
    let one = outside.join("one.txt");
    wait_until("first granted write", || one.exists()).await;
    assert!(
        kernel
            .owner_store()
            .list_approvals(Some("pending"), 10)
            .unwrap()
            .is_empty(),
        "inherited grant covered the first write without a card"
    );
    // Revoke the source grant; the inherited grant dies with
    // it and the second write cards instead of executing.
    let parent_grants = kernel
        .owner_store()
        .grants_for(&created.task.id, &created.run.id)
        .unwrap();
    assert_eq!(parent_grants.len(), 1);
    assert!(kernel.revoke_grant(&parent_grants[0].id).unwrap());
    let mut approval = None;
    for _ in 0..1200 {
        let pending = kernel
            .owner_store()
            .list_approvals(Some("pending"), 10)
            .unwrap();
        if let Some(found) = pending.into_iter().next() {
            approval = Some(found);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let approval = approval.expect("second write cards after revoke");
    assert!(!outside.join("two.txt").exists());
    kernel
        .decide_approval(&approval.id, false, "test", Some("no"), None, "once", None)
        .unwrap();
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    assert!(!outside.join("two.txt").exists(), "denied write never landed");
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn parent_completion_gate_loops_back_until_children_settle() {
    let home = temp_dir("home-gate");
    let repo = make_repo("repo-gate");
    let kernel = make_kernel(&home);
    let created = kernel
        .create_task(&task_request("GATE_PARENT", &repo), None)
        .unwrap();
    let run = wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    assert!(
        run.result_summary.unwrap().contains("gate parent done"),
        "parent finished only after the gate loop-back + wait"
    );
    let children = kernel.owner_store().children_of(&created.task.id).unwrap();
    assert_eq!(children[0].status, "succeeded_unverified");
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn parent_finish_abandon_cancels_subtree() {
    let home = temp_dir("home-abandon");
    let repo = make_repo("repo-abandon");
    let kernel = make_kernel(&home);
    let created = kernel
        .create_task(&task_request("ABANDON_PARENT", &repo), None)
        .unwrap();
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    let children = kernel.owner_store().children_of(&created.task.id).unwrap();
    assert_eq!(children[0].status, "cancelled");
    let events = kernel
        .owner_store()
        .events_after(0, None, 500)
        .unwrap();
    assert!(
        events.iter().any(|e| {
            e.kind == "child.cancelled"
                && e.payload.to_string().contains("parent_completed_abandon")
        }),
        "abandon recorded with reason"
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn approve_each_cards_every_spawn() {
    let home = temp_dir("home-approve-each");
    let repo = make_repo("repo-approve-each");
    let kernel = make_kernel(&home);
    let mut request = task_request("APPROVE_EACH_PARENT", &repo);
    request.child_policy = ChildPolicy::ApproveEach;
    let created = kernel.create_task(&request, None).unwrap();
    // Approve spawn cards as they appear; exactly two spawns,
    // two cards (never grant-covered).
    let mut approved = 0;
    for _ in 0..2400 {
        let run = kernel.owner_store().get_run(&created.run.id).unwrap().unwrap();
        if run.status == "succeeded_unverified" {
            break;
        }
        for approval in kernel
            .owner_store()
            .list_approvals(Some("pending"), 10)
            .unwrap()
        {
            assert_eq!(approval.kind, "spawn_child");
            kernel
                .decide_approval(&approval.id, true, "test", None, None, "once", None)
                .unwrap();
            approved += 1;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    assert_eq!(approved, 2, "every spawn carded under approve_each");
    assert_eq!(
        kernel.owner_store().children_of(&created.task.id).unwrap().len(),
        2
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn existing_mode_child_cards_and_writes_checkout() {
    let home = temp_dir("home-existing");
    let repo = make_repo("repo-existing");
    let kernel = make_kernel(&home);
    let created = kernel
        .create_task(&task_request("EXISTING_PARENT", &repo), None)
        .unwrap();
    // Shared-write spawn card, then the child's own
    // existing-checkout prep card; approve both as they come.
    let mut kinds = Vec::new();
    for _ in 0..2400 {
        let run = kernel.owner_store().get_run(&created.run.id).unwrap().unwrap();
        if run.status == "succeeded_unverified" {
            break;
        }
        for approval in kernel
            .owner_store()
            .list_approvals(Some("pending"), 10)
            .unwrap()
        {
            kinds.push(approval.kind.clone());
            kernel
                .decide_approval(&approval.id, true, "test", None, None, "once", None)
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    assert!(
        kinds.iter().any(|k| k == "existing_workspace"),
        "spawn shared-write card: {kinds:?}"
    );
    assert_eq!(
        std::fs::read_to_string(repo.join("shared.txt")).unwrap(),
        "existing-child",
        "existing child wrote directly in the checkout"
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn approve_each_existing_child_gets_one_combined_card() {
    // Lane C double-card collapse: approve_each policy +
    // existing-mode shared write used to card twice for one
    // spawn. Now exactly one combined spawn_child card names
    // both reasons; the child's own existing-checkout prep
    // card is separate (it authorizes the child's writes,
    // not the spawn).
    let home = temp_dir("home-combined-card");
    let repo = make_repo("repo-combined-card");
    let kernel = make_kernel(&home);
    let mut request = task_request("EXISTING_PARENT", &repo);
    request.child_policy = ChildPolicy::ApproveEach;
    let created = kernel.create_task(&request, None).unwrap();
    let mut kinds = Vec::new();
    let mut combined = 0;
    for _ in 0..2400 {
        let run = kernel
            .owner_store()
            .get_run(&created.run.id)
            .unwrap()
            .unwrap();
        if run.status == "succeeded_unverified" {
            break;
        }
        for approval in kernel
            .owner_store()
            .list_approvals(Some("pending"), 10)
            .unwrap()
        {
            kinds.push(approval.kind.clone());
            if approval.detail_json.contains("combined_card") {
                combined += 1;
                assert_eq!(approval.kind, "spawn_child");
                assert!(
                    approval.summary.contains("approve_each"),
                    "{}",
                    approval.summary
                );
                assert!(
                    approval.summary.contains("existing-checkout"),
                    "{}",
                    approval.summary
                );
            }
            kernel
                .decide_approval(&approval.id, true, "test", None, None, "once", None)
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    assert_eq!(combined, 1, "one combined spawn card: {kinds:?}");
    assert!(
        !kinds.iter().any(|k| k == "existing_workspace"),
        "no second shared-write spawn card: {kinds:?}"
    );
    assert_eq!(
        std::fs::read_to_string(repo.join("shared.txt")).unwrap(),
        "existing-child",
        "existing child still wrote directly in the checkout"
    );
    kernel.shutdown().await.unwrap();
}


#[tokio::test]
async fn secret_context_attachment_cards_and_snapshots() {
    let home = temp_dir("home-secret-ctx");
    let repo = make_repo("repo-secret-ctx");
    std::fs::write(repo.join(".env"), "TOKEN=abc123\n").unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-qm", "env"]);
    let kernel = make_kernel(&home);
    let created = kernel
        .create_task(&task_request("SECRET_PARENT", &repo), None)
        .unwrap();
    let mut kinds = Vec::new();
    for _ in 0..2400 {
        let run = kernel.owner_store().get_run(&created.run.id).unwrap().unwrap();
        if run.status == "succeeded_unverified" {
            break;
        }
        for approval in kernel
            .owner_store()
            .list_approvals(Some("pending"), 10)
            .unwrap()
        {
            kinds.push(approval.kind.clone());
            kernel
                .decide_approval(&approval.id, true, "test", None, None, "once", None)
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    assert_eq!(kinds, vec!["context_attachment".to_string()]);
    // Snapshot artifact recorded on the parent run; composed
    // brief recorded on the child run.
    let parent_artifacts = kernel
        .owner_store()
        .artifacts_for_run(&created.run.id)
        .unwrap();
    assert!(parent_artifacts.iter().any(|a| a.kind == "context_attachment"));
    let children = kernel.owner_store().children_of(&created.task.id).unwrap();
    let child_run = kernel
        .owner_store()
        .runs_for_task(&children[0].id)
        .unwrap()
        .into_iter()
        .last()
        .unwrap();
    let child_artifacts = kernel.owner_store().artifacts_for_run(&child_run.id).unwrap();
    assert!(child_artifacts.iter().any(|a| a.kind == "child_brief_composed"));
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn recovery_waiting_children_parent_resumes_interrupted_child() {
    let home = temp_dir("home-recovery");
    let repo = make_repo("repo-recovery");
    let kernel = make_kernel(&home);
    let created = kernel
        .create_task(&task_request("RECOVERY_PARENT", &repo), None)
        .unwrap();
    // Parent parks on the sleeping child, then the kernel dies.
    wait_for_status(&kernel, &created.run.id, &["waiting_children"]).await;
    kernel.shutdown().await.unwrap();
    drop(kernel);
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Restart: child is interrupted/needs_attention (never
    // auto-replayed), parent wait settles with that truth,
    // parent resumes the child and finishes.
    let kernel2 = make_kernel(&home);
    wait_for_status(&kernel2, &created.run.id, &["succeeded_unverified"]).await;
    let children = kernel2.owner_store().children_of(&created.task.id).unwrap();
    assert_eq!(children[0].status, "succeeded_unverified");
    let runs = kernel2.owner_store().runs_for_task(&children[0].id).unwrap();
    assert!(runs.len() >= 2, "child resumed after restart");
    kernel2.shutdown().await.unwrap();
}

#[tokio::test]
async fn parked_parents_are_rows_not_executors_under_load() {
    // Parked-bound load shape (§9.3): many waiting parents,
    // global cap 2. Parked parents accumulate as
    // waiting_children rows while active runs never exceed
    // the cap, and every tree still completes.
    let home = temp_dir("home-parked");
    let repo = make_repo("repo-parked");
    let kernel = make_kernel_config(
        &home,
        KernelConfig {
            max_concurrent_runs: 2,
            heartbeat_secs: 1,
            lease_secs: 10,
            ..KernelConfig::default()
        },
    );
    let mut parents = Vec::new();
    for _ in 0..12 {
        parents.push(
            kernel
                .create_task(&task_request("PARKED_PARENT", &repo), None)
                .unwrap(),
        );
    }
    let mut max_waiting = 0usize;
    let mut max_active = 0usize;
    for _ in 0..2400 {
        let runs = kernel.owner_store().list_runs(None, None, 200).unwrap();
        let waiting = runs.iter().filter(|r| r.status == "waiting_children").count();
        let active = runs
            .iter()
            .filter(|r| matches!(r.status.as_str(), "preparing" | "running" | "verifying"))
            .count();
        max_waiting = max_waiting.max(waiting);
        max_active = max_active.max(active);
        if parents.iter().all(|parent| {
            kernel
                .owner_store()
                .get_run(&parent.run.id)
                .unwrap()
                .unwrap()
                .status
                == "succeeded_unverified"
        }) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    for parent in &parents {
        wait_for_status(&kernel, &parent.run.id, &["succeeded_unverified"]).await;
    }
    assert!(max_active <= 2, "active runs bounded by cap: {max_active}");
    assert!(
        max_waiting >= 4,
        "parked parents accumulated as rows: max waiting {max_waiting}"
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn per_tree_cap_does_not_head_of_line_block_other_trees() {
    let home = temp_dir("home-tree-cap");
    let repo = make_repo("repo-tree-cap");
    let kernel = make_kernel_config(
        &home,
        KernelConfig {
            max_concurrent_runs: 2,
            max_concurrent_runs_per_tree: Some(1),
            heartbeat_secs: 1,
            lease_secs: 10,
            ..KernelConfig::default()
        },
    );
    let tree_parent = kernel
        .create_task(&task_request("TREE_PARENT", &repo), None)
        .unwrap();
    // One child active under the per-tree cap, sibling queued,
    // parent parked.
    wait_until("tree child active + parent parked", || {
        let parent = kernel
            .owner_store()
            .get_run(&tree_parent.run.id)
            .unwrap()
            .unwrap();
        let children = kernel
            .owner_store()
            .children_of(&tree_parent.task.id)
            .unwrap();
        parent.status == "waiting_children"
            && children.len() == 2
            && children.iter().any(|c| c.status == "running")
    })
    .await;
    // An unrelated tree claims the free global slot instead of
    // queueing behind the tree-capped sibling.
    let other = kernel
        .create_task(
            &task_request("CHILD_WRITE:shared.txt:other-tree", &repo),
            None,
        )
        .unwrap();
    wait_for_status(&kernel, &other.run.id, &["succeeded_unverified"]).await;
    let parent = kernel
        .owner_store()
        .get_run(&tree_parent.run.id)
        .unwrap()
        .unwrap();
    assert_ne!(
        parent.status, "succeeded_unverified",
        "other tree finished while capped tree still working"
    );
    wait_for_status(&kernel, &tree_parent.run.id, &["succeeded_unverified"]).await;
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn integrated_unverified_requires_acceptance_for_verified_parent() {
    let home = temp_dir("home-verified");
    let repo = make_repo("repo-verified");
    let kernel = make_kernel(&home);
    let mut request = task_request("VERIFIED_PARENT", &repo);
    request.verification = vec![VerificationSpec {
        name: "true".to_string(),
        argv: vec!["true".to_string()],
        shell: None,
        cwd: ".".to_string(),
        timeout_secs: 30,
        required: true,
    }];
    let created = kernel.create_task(&request, None).unwrap();
    // First mark (accept_unverified=false) is rejected by the
    // store; second mark records explicit acceptance, so the
    // parent's own verification pass yields succeeded_verified.
    wait_for_status(&kernel, &created.run.id, &["succeeded_verified"]).await;
    let children = kernel.owner_store().children_of(&created.task.id).unwrap();
    assert_eq!(children[0].status, "succeeded_unverified");
    assert_eq!(children[0].integration_status, "integrated");
    assert!(
        kernel
            .owner_store()
            .integration_accepted_unverified(&children[0].id)
            .unwrap()
    );
    let marks = kernel
        .owner_store()
        .tool_calls_for_run(&created.run.id)
        .unwrap()
        .into_iter()
        .filter(|row| row.tool_name == "mark_integrated")
        .collect::<Vec<_>>();
    assert_eq!(marks.len(), 2);
    assert_eq!(marks[0].status, "failed", "unaccepted mark rejected");
    assert_eq!(marks[1].status, "succeeded");
    kernel.shutdown().await.unwrap();
}
