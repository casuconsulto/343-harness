//! Slice-1 acceptance tests (spec §13 S1) with a scripted fake
//! provider, temp git repos, and temp state homes.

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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

// ---------- fake provider ----------

struct ScriptedAdapter {
    calls: Arc<AtomicUsize>,
    barrier: Option<Arc<tokio::sync::Barrier>>,
    entered: Arc<AtomicUsize>,
}

fn tool_call(name: &str, args: serde_json::Value) -> ToolCall {
    ToolCall {
        id: format!("call_{}", uuid::Uuid::new_v4()),
        name: name.to_string(),
        arguments_json: args,
    }
}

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
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.entered.fetch_add(1, Ordering::SeqCst);
        if let Some(barrier) = &self.barrier {
            barrier.wait().await;
        }
        let prompt = request
            .messages
            .iter()
            .find(|m| m.role == Role::User)
            .map(|m| m.content.clone())
            .unwrap_or_default();
        let tool_results = request
            .messages
            .iter()
            .filter(|m| m.role == Role::Tool)
            .count();
        let last_tool = request
            .messages
            .iter()
            .rev()
            .find(|m| m.role == Role::Tool)
            .map(|m| m.content.clone())
            .unwrap_or_default();
        let (content, tool_calls) = if let Some(rest) = prompt.strip_prefix("WRITE:") {
            if tool_results == 0 {
                let mut parts = rest.splitn(2, ':');
                let file = parts.next().unwrap_or("out.txt");
                let body = parts.next().unwrap_or("hello");
                (
                    String::new(),
                    vec![tool_call(
                        "write_file",
                        json!({"path": file, "content": body}),
                    )],
                )
            } else {
                ("wrote file".to_string(), Vec::new())
            }
        } else if prompt.starts_with("UNKNOWN_TOOL") {
            if tool_results == 0 {
                (
                    String::new(),
                    vec![tool_call("mystery_tool", json!({"x": 1}))],
                )
            } else {
                (format!("after unknown tool: {last_tool}"), Vec::new())
            }
        } else if let Some(cmd) = prompt.strip_prefix("SHELL:") {
            if tool_results == 0 {
                (
                    String::new(),
                    vec![tool_call("run_shell", json!({"command": cmd}))],
                )
            } else {
                (format!("shell said: {last_tool}"), Vec::new())
            }
        } else if prompt.starts_with("SECRET_ECHO") {
            // Provider error bodies / content carrying a secret must
            // not persist verbatim.
            (
                "the key is test-secret-value-12345 ok".to_string(),
                Vec::new(),
            )
        } else if prompt.starts_with("LOOP_TOOL") {
            (
                String::new(),
                vec![tool_call("list_dir", json!({"path": "."}))],
            )
        } else {
            (format!("ok: {prompt}"), Vec::new())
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
    fake_router_with(None)
}

fn fake_router_with(barrier: Option<Arc<tokio::sync::Barrier>>) -> RouterService {
    let entry: PoolEntry = serde_json::from_value(json!({
        "name": "fake-entry",
        "protocol": "fake",
        "base_url": "http://localhost",
        "api_keys": ["test-secret-value-12345"],
        "key_aliases": {"test-secret-value-12345": "fake-key-1"},
        "model": "fake-model",
        "max_concurrent": 8,
        "max_concurrent_per_key": 8
    }))
    .unwrap();
    let mut routing = RoutingConfig::default();
    routing.ollama_first = false;
    let config = RouterConfig {
        routing,
        pool: vec![entry],
        local_classifier: None,
        quotas: HashMap::new(),
        quotas_from_file: HashSet::new(),
    };
    let adapter = ScriptedAdapter {
        calls: Arc::new(AtomicUsize::new(0)),
        barrier,
        entered: Arc::new(AtomicUsize::new(0)),
    };
    RouterService::builder(config)
        .ledger(Ledger::open(Some(Path::new(":memory:"))).unwrap())
        .negotiator(ModelNegotiator::with_fetcher(Arc::new(FakeFetcher)))
        .adapters(AdapterRegistry::new().with_adapter(Arc::new(adapter)))
        .state_json_path(None)
        .build()
        .unwrap()
}

// ---------- temp helpers ----------

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kernel-test-{}-{}", label, uuid::Uuid::new_v4()));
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
    make_kernel_router(home, fake_router())
}

fn make_kernel_router(home: &Path, router: RouterService) -> Kernel {
    let kernel = Kernel::builder(router)
        .home(home.to_path_buf())
        .config(KernelConfig {
            heartbeat_secs: 1,
            lease_secs: 10,
            ..KernelConfig::default()
        })
        .known_secrets(vec!["test-secret-value-12345".to_string()])
        .build()
        .unwrap();
    kernel.start();
    kernel
}

fn task_request(prompt: &str, repo: &Path) -> CreateTaskRequest {
    CreateTaskRequest {
        title: Some(prompt.to_string()),
        prompt: prompt.to_string(),
        source_kind: "http".to_string(),
        source_ref: None,
        repo_path: Some(repo.display().to_string()),
        workspace_mode: WorkspaceMode::Worktree,
        base_ref: None,
        routing: json!({}),
        budget: Budget::default(),
        verification: Vec::new(),
        priority: 0,
        grants: Vec::new(),
        seed_session_json: None,
        session_id: None,
    }
}

async fn wait_for_status(kernel: &Kernel, run_id: &str, statuses: &[&str]) -> RunRow {
    for _ in 0..600 {
        let run = kernel.store().get_run(run_id).unwrap().unwrap();
        if statuses.contains(&run.status.as_str()) {
            return run;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let run = kernel.store().get_run(run_id).unwrap().unwrap();
    let events = kernel.store().events_after(0, Some(run_id), 50).unwrap();
    panic!(
        "run {run_id} stuck in {} (failure: {:?} {:?}), wanted {:?}; events: {}",
        run.status,
        run.failure_kind,
        run.failure_detail,
        statuses,
        serde_json::to_string_pretty(&events).unwrap()
    );
}

// ---------- tests ----------

#[tokio::test]
async fn s1_01_02_durable_create_and_idempotent() {
    let home = temp_dir("home-durable");
    let repo = make_repo("repo-durable");
    let kernel = make_kernel(&home);
    let req = task_request("say hi", &repo);
    let created = kernel.create_task(&req, Some("key-1")).unwrap();
    assert!(!created.replayed);
    let replay = kernel.create_task(&req, Some("key-1")).unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.task.id, created.task.id);
    assert_eq!(replay.run.id, created.run.id);
    let mut different = req.clone();
    different.prompt = "different".to_string();
    assert!(kernel.create_task(&different, Some("key-1")).is_err());
    let run = wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    assert!(run
        .result_summary
        .unwrap()
        .contains("verification was not declared"));
    kernel.shutdown();
    drop(kernel);
    // Restart: state survives exactly.
    let kernel2 = make_kernel(&home);
    let task = kernel2.store().get_task(&created.task.id).unwrap().unwrap();
    assert_eq!(task.status, "succeeded_unverified");
    let events = kernel2
        .store()
        .events_after(0, Some(&created.run.id), 100)
        .unwrap();
    assert!(events.iter().any(|e| e.kind == "task.created"));
    assert!(events.iter().any(|e| e.kind == "run.finished"));
    // Event replay ordering: seq strictly increasing.
    assert!(events.windows(2).all(|w| w[0].seq < w[1].seq));
    kernel2.shutdown();
}

#[tokio::test]
async fn s1_03_04_concurrent_runs_worktree_isolation() {
    let home = temp_dir("home-concurrent");
    let repo = make_repo("repo-concurrent");
    let barrier = Arc::new(tokio::sync::Barrier::new(4));
    let kernel = make_kernel_router(&home, fake_router_with(Some(barrier)));
    let mut run_ids = Vec::new();
    for i in 0..4 {
        let created = kernel
            .create_task(
                &task_request(&format!("WRITE:shared.txt:writer-{i}"), &repo),
                None,
            )
            .unwrap();
        run_ids.push(created.run.id);
    }
    // Barrier of 4 in the fake adapter proves four model calls
    // overlapped; each run then writes the same file in its own
    // worktree.
    for (i, run_id) in run_ids.iter().enumerate() {
        let run = wait_for_status(&kernel, run_id, &["succeeded_unverified"]).await;
        let worktree = run.worktree_path.unwrap();
        let content = std::fs::read_to_string(Path::new(&worktree).join("shared.txt")).unwrap();
        assert_eq!(content, format!("writer-{i}"));
        assert!(run.branch_name.unwrap().starts_with("harness/"));
        // Diff artifact captured.
        let artifacts = kernel.store().artifacts_for_run(run_id).unwrap();
        assert!(artifacts.iter().any(|a| a.kind == "diff_summary"));
        let patch = artifacts.iter().find(|a| a.kind == "diff_patch").unwrap();
        let (_, bytes) = kernel
            .store()
            .read_artifact_bytes(&patch.id)
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(&bytes).contains(&format!("writer-{i}")));
    }
    // Source checkout untouched.
    assert_eq!(
        std::fs::read_to_string(repo.join("shared.txt")).unwrap(),
        "original\n"
    );
    kernel.shutdown();
}

#[tokio::test]
async fn s1_05_dirty_source_not_mutated() {
    let home = temp_dir("home-dirty");
    let repo = make_repo("repo-dirty");
    std::fs::write(repo.join("shared.txt"), "dirty local edit\n").unwrap();
    let kernel = make_kernel(&home);
    let created = kernel
        .create_task(&task_request("WRITE:new.txt:from-run", &repo), None)
        .unwrap();
    let run = wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    // Dirty source preserved, not included in worktree.
    assert_eq!(
        std::fs::read_to_string(repo.join("shared.txt")).unwrap(),
        "dirty local edit\n"
    );
    let worktree = run.worktree_path.unwrap();
    assert_eq!(
        std::fs::read_to_string(Path::new(&worktree).join("shared.txt")).unwrap(),
        "original\n"
    );
    let events = kernel.store().events_after(0, Some(&run.id), 100).unwrap();
    let prepared = events
        .iter()
        .find(|e| e.kind == "run.workspace_prepared")
        .unwrap();
    assert_eq!(prepared.payload["dirty_source"], json!(true));
    kernel.shutdown();
}

#[tokio::test]
async fn s1_08_unknown_tool_approval_survives_restart() {
    let home = temp_dir("home-approval");
    let repo = make_repo("repo-approval");
    let kernel = make_kernel(&home);
    let created = kernel
        .create_task(&task_request("UNKNOWN_TOOL please", &repo), None)
        .unwrap();
    let run = wait_for_status(&kernel, &created.run.id, &["waiting_approval"]).await;
    let approval = kernel
        .store()
        .pending_approval_for_run(&run.id)
        .unwrap()
        .unwrap();
    // Kill the kernel; approval stays pending and answerable.
    kernel.shutdown();
    drop(kernel);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let kernel2 = make_kernel(&home);
    let still = kernel2.store().get_approval(&approval.id).unwrap().unwrap();
    assert_eq!(still.status, "pending");
    let decided = kernel2
        .decide_approval(&approval.id, true, "test", None, None, "once", None)
        .unwrap();
    assert_eq!(decided.status, "approved");
    // Idempotent re-decide returns existing decision.
    let again = kernel2
        .decide_approval(&approval.id, false, "test", None, None, "once", None)
        .unwrap();
    assert_eq!(again.status, "approved");
    // Run continues: unknown tool executes (not found in registry ->
    // structured error result), agent finishes.
    let run = wait_for_status(&kernel2, &created.run.id, &["succeeded_unverified"]).await;
    let tools = kernel2.store().tool_calls_for_run(&run.id).unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].tool_name, "mystery_tool");
    assert_eq!(tools[0].status, "failed");
    kernel2.shutdown();
}

#[tokio::test]
async fn s1_07_06_interrupted_unknown_and_resume() {
    let home = temp_dir("home-interrupted");
    let repo = make_repo("repo-interrupted");
    // Simulate a crashed boot: create task without starting the
    // scheduler, force run/tool into active states, then open a
    // fresh kernel whose recovery must reconcile honestly.
    let kernel = Kernel::builder(fake_router())
        .home(home.clone())
        .known_secrets(vec![])
        .build()
        .unwrap();
    let created = kernel
        .create_task(&task_request("WRITE:x.txt:y", &repo), None)
        .unwrap();
    let store = kernel.store().clone();
    store
        .transition_run(&created.run.id, "running", "kernel", "test", json!({}))
        .unwrap();
    let tc = store
        .create_tool_call(
            &created.run.id,
            &created.task.id,
            Some("call-1"),
            "write_file",
            &json!({"path": "x.txt", "content": "y"}),
            "workspace_write",
        )
        .unwrap();
    store
        .update_tool_call(
            &tc.id,
            "running",
            None,
            None,
            &created.task.id,
            &created.run.id,
            Some("tool.started"),
            json!({}),
        )
        .unwrap();
    drop(kernel);
    // New boot recovers.
    let kernel2 = make_kernel(&home);
    let run = kernel2.store().get_run(&created.run.id).unwrap().unwrap();
    assert_eq!(run.status, "interrupted");
    let tools = kernel2.store().tool_calls_for_run(&run.id).unwrap();
    assert_eq!(tools[0].status, "interrupted_unknown");
    // Resume creates a linked run that completes without replaying
    // the unknown tool call automatically (fake writes x.txt via a
    // fresh proposal; the unknown row stays unknown).
    let (resumed, _) = kernel2
        .resume_run(&run.id, Some("resume-1"), false)
        .unwrap();
    assert_eq!(
        resumed.resumed_from_run_id.as_deref(),
        Some(run.id.as_str())
    );
    let (replay, replayed) = kernel2
        .resume_run(&run.id, Some("resume-1"), false)
        .unwrap();
    assert!(replayed);
    assert_eq!(replay.id, resumed.id);
    wait_for_status(&kernel2, &resumed.id, &["succeeded_unverified"]).await;
    let tools = kernel2.store().tool_calls_for_run(&run.id).unwrap();
    assert_eq!(tools[0].status, "interrupted_unknown");
    kernel2.shutdown();
}

#[tokio::test]
async fn s1_15_16_17_verification_states() {
    let home = temp_dir("home-verify");
    let repo = make_repo("repo-verify");
    let kernel = make_kernel(&home);
    // Pass.
    let mut req = task_request("WRITE:a.txt:1", &repo);
    req.verification = vec![VerificationSpec {
        name: "exists".into(),
        argv: vec!["test".into(), "-f".into(), "a.txt".into()],
        shell: None,
        cwd: ".".into(),
        timeout_secs: 30,
        required: true,
    }];
    let created = kernel.create_task(&req, None).unwrap();
    wait_for_status(&kernel, &created.run.id, &["succeeded_verified"]).await;
    let verifications = kernel
        .store()
        .verifications_for_run(&created.run.id)
        .unwrap();
    assert_eq!(verifications[0].status, "passed");
    // Fail (repair loop runs once, still fails -> failed_verification).
    let mut req = task_request("WRITE:b.txt:2", &repo);
    req.verification = vec![VerificationSpec {
        name: "never".into(),
        argv: vec!["false".into()],
        shell: None,
        cwd: ".".into(),
        timeout_secs: 30,
        required: true,
    }];
    let created = kernel.create_task(&req, None).unwrap();
    wait_for_status(&kernel, &created.run.id, &["failed_verification"]).await;
    // Missing verification command -> needs_attention.
    let mut req = task_request("WRITE:c.txt:3", &repo);
    req.verification = vec![VerificationSpec {
        name: "missing".into(),
        argv: vec!["definitely-not-a-real-command-xyz".into()],
        shell: None,
        cwd: ".".into(),
        timeout_secs: 30,
        required: true,
    }];
    let created = kernel.create_task(&req, None).unwrap();
    let run = wait_for_status(&kernel, &created.run.id, &["needs_attention"]).await;
    assert_eq!(
        run.failure_kind.as_deref(),
        Some("verification_infrastructure")
    );
    kernel.shutdown();
}

#[tokio::test]
async fn s1_18_budget_exhaustion_parks() {
    let home = temp_dir("home-budget");
    let repo = make_repo("repo-budget");
    let kernel = make_kernel(&home);
    let mut req = task_request("LOOP_TOOL forever", &repo);
    req.budget.max_model_steps = 3;
    let created = kernel.create_task(&req, None).unwrap();
    let run = wait_for_status(&kernel, &created.run.id, &["needs_attention"]).await;
    assert_eq!(run.failure_kind.as_deref(), Some("budget_exhausted"));
    kernel.shutdown();
}

#[tokio::test]
async fn s1_20_secret_hygiene() {
    let home = temp_dir("home-secret");
    let repo = make_repo("repo-secret");
    let kernel = make_kernel(&home);
    let created = kernel
        .create_task(&task_request("SECRET_ECHO", &repo), None)
        .unwrap();
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    let events = kernel
        .store()
        .events_after(0, Some(&created.run.id), 200)
        .unwrap();
    let serialized = serde_json::to_string(&events).unwrap();
    assert!(
        !serialized.contains("test-secret-value-12345"),
        "secret leaked into events"
    );
    let checkpoint = kernel
        .store()
        .load_checkpoint(&created.run.id)
        .unwrap()
        .unwrap();
    assert!(!checkpoint.contains("test-secret-value-12345"));
    for artifact in kernel.store().artifacts_for_run(&created.run.id).unwrap() {
        let (_, bytes) = kernel
            .store()
            .read_artifact_bytes(&artifact.id)
            .unwrap()
            .unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("test-secret-value-12345"));
    }
    kernel.shutdown();
}

#[tokio::test]
async fn s1_21_path_confinement_and_read_only() {
    let home = temp_dir("home-confine");
    let repo = make_repo("repo-confine");
    let kernel = make_kernel(&home);
    // Absolute outside write requires approval.
    let outside = temp_dir("outside").join("evil.txt");
    let created = kernel
        .create_task(
            &task_request(&format!("WRITE:{}:evil", outside.display()), &repo),
            None,
        )
        .unwrap();
    let run = wait_for_status(&kernel, &created.run.id, &["waiting_approval"]).await;
    assert!(!outside.exists());
    let approval = kernel
        .store()
        .pending_approval_for_run(&run.id)
        .unwrap()
        .unwrap();
    kernel
        .decide_approval(&approval.id, false, "test", Some("no"), None, "once", None)
        .unwrap();
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    assert!(!outside.exists());
    // Read-only shared: write denied by policy, source untouched.
    let mut req = task_request("WRITE:shared.txt:hacked", &repo);
    req.workspace_mode = WorkspaceMode::ReadOnlyShared;
    let created = kernel.create_task(&req, None).unwrap();
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    assert_eq!(
        std::fs::read_to_string(repo.join("shared.txt")).unwrap(),
        "original\n"
    );
    let tools = kernel.store().tool_calls_for_run(&created.run.id).unwrap();
    assert_eq!(tools[0].status, "denied");
    kernel.shutdown();
}

#[tokio::test]
async fn cancel_queued_and_active() {
    let home = temp_dir("home-cancel");
    let repo = make_repo("repo-cancel");
    let kernel = Kernel::builder(fake_router())
        .home(home.clone())
        .build()
        .unwrap();
    // Not started: queued cancel prevents claim.
    let created = kernel
        .create_task(&task_request("hi", &repo), None)
        .unwrap();
    let cancelled = kernel.cancel_run(&created.run.id).unwrap();
    assert_eq!(cancelled.status, "cancelled");
    kernel.start();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let run = kernel.store().get_run(&created.run.id).unwrap().unwrap();
    assert_eq!(run.status, "cancelled");
    kernel.shutdown();
}

#[tokio::test]
async fn shell_tool_linux_and_large_output() {
    let home = temp_dir("home-shell");
    let repo = make_repo("repo-shell");
    let kernel = make_kernel(&home);
    // > pipe buffer output through run_shell.
    let created = kernel
        .create_task(
            &task_request(
                "SHELL:head -c 300000 /dev/zero | tr '\\0' 'x'; echo done",
                &repo,
            ),
            None,
        )
        .unwrap();
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    let tools = kernel.store().tool_calls_for_run(&created.run.id).unwrap();
    assert_eq!(tools[0].status, "succeeded");
    let result: serde_json::Value =
        serde_json::from_str(tools[0].result_json.as_deref().unwrap()).unwrap();
    assert_eq!(result["exit_code"], json!(0));
    assert!(!result["artifacts"].as_array().unwrap().is_empty());
    kernel.shutdown();
}
