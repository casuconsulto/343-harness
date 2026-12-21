//! Slice-1 acceptance tests (spec §13 S1) with a scripted fake
//! provider, temp git repos, and temp state homes.

use agy_session::models::{Role, ToolCall};
use kernel::model::*;
use kernel::{Kernel, KernelConfig, Redactor};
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
    /// Block the executor thread synchronously inside inference
    /// (shutdown abort cannot take effect until it returns).
    sync_block: Option<Duration>,
}

fn tool_call(name: &str, args: serde_json::Value) -> ToolCall {
    ToolCall {
        id: format!("call_{}", uuid::Uuid::new_v4()),
        name: name.to_string(),
        arguments_json: args,
        thought_signature: None,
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
        if let Some(block) = self.sync_block {
            std::thread::sleep(block);
        }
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
        let resumed = request
            .messages
            .iter()
            .any(|m| m.role == Role::User && m.content.contains("Resumed from run"));
        let (content, tool_calls) = if prompt.contains("REQUIRED_BG") {
            if resumed {
                ("resumed done".to_string(), Vec::new())
            } else if tool_results == 0 {
                (
                    String::new(),
                    vec![tool_call(
                        "run_shell",
                        json!({"command": "sleep 2; exit 3", "background": true, "required_for_completion": true}),
                    )],
                )
            } else if tool_results == 1 {
                (
                    String::new(),
                    vec![tool_call("list_dir", json!({"path": "."}))],
                )
            } else {
                ("done".to_string(), Vec::new())
            }
        } else if let Some(rest) = prompt.strip_prefix("WRITE:") {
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
        } else if prompt.starts_with("EDIT_TEST") {
            if tool_results == 0 {
                (
                    String::new(),
                    vec![tool_call(
                        "write_file",
                        json!({"path": "out.txt", "content": "edited\n"}),
                    )],
                )
            } else if tool_results == 1 {
                (
                    String::new(),
                    vec![tool_call("run_shell", json!({"command": "cat out.txt"}))],
                )
            } else {
                ("edit+test done".to_string(), Vec::new())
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
    fake_router_full(barrier, None).0
}

fn fake_router_sync_block(block: Duration) -> (RouterService, Arc<AtomicUsize>) {
    let (router, entered) = fake_router_full(None, Some(block));
    (router, entered)
}

fn fake_router_full(
    barrier: Option<Arc<tokio::sync::Barrier>>,
    sync_block: Option<Duration>,
) -> (RouterService, Arc<AtomicUsize>) {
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
    let entered = Arc::new(AtomicUsize::new(0));
    let adapter = ScriptedAdapter {
        calls: Arc::new(AtomicUsize::new(0)),
        barrier,
        entered: entered.clone(),
        sync_block,
    };
    let router = RouterService::builder(config)
        .ledger(Ledger::open(Some(Path::new(":memory:"))).unwrap())
        .negotiator(ModelNegotiator::with_fetcher(Arc::new(FakeFetcher)))
        .adapters(AdapterRegistry::new().with_adapter(Arc::new(adapter)))
        .state_json_path(None)
        .build()
        .unwrap();
    (router, entered)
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
    kernel.start().unwrap();
    kernel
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
        ..CreateTaskRequest::default()
    }
}

async fn wait_for_status(kernel: &Kernel, run_id: &str, statuses: &[&str]) -> RunRow {
    for _ in 0..600 {
        let run = kernel.owner_store().get_run(run_id).unwrap().unwrap();
        if statuses.contains(&run.status.as_str()) {
            return run;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let run = kernel.owner_store().get_run(run_id).unwrap().unwrap();
    let events = kernel.owner_store().events_after(0, Some(run_id), 50).unwrap();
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
    kernel.shutdown().await.unwrap();
    drop(kernel);
    // Restart: state survives exactly.
    let kernel2 = make_kernel(&home);
    let task = kernel2.owner_store().get_task(&created.task.id).unwrap().unwrap();
    assert_eq!(task.status, "succeeded_unverified");
    let events = kernel2
        .owner_store()
        .events_after(0, Some(&created.run.id), 100)
        .unwrap();
    assert!(events.iter().any(|e| e.kind == "task.created"));
    assert!(events.iter().any(|e| e.kind == "run.finished"));
    // Event replay ordering: seq strictly increasing.
    assert!(events.windows(2).all(|w| w[0].seq < w[1].seq));
    kernel2.shutdown().await.unwrap();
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
        let artifacts = kernel.owner_store().artifacts_for_run(run_id).unwrap();
        assert!(artifacts.iter().any(|a| a.kind == "diff_summary"));
        let patch = artifacts.iter().find(|a| a.kind == "diff_patch").unwrap();
        let (_, bytes) = kernel
            .owner_store()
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
    kernel.shutdown().await.unwrap();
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
    let events = kernel.owner_store().events_after(0, Some(&run.id), 100).unwrap();
    let prepared = events
        .iter()
        .find(|e| e.kind == "run.workspace_prepared")
        .unwrap();
    assert_eq!(prepared.payload["dirty_source"], json!(true));
    kernel.shutdown().await.unwrap();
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
        .owner_store()
        .pending_approval_for_run(&run.id)
        .unwrap()
        .unwrap();
    // Kill the kernel; approval stays pending and answerable.
    kernel.shutdown().await.unwrap();
    drop(kernel);
    tokio::time::sleep(Duration::from_millis(100)).await;
    let kernel2 = make_kernel(&home);
    let still = kernel2.owner_store().get_approval(&approval.id).unwrap().unwrap();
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
    let tools = kernel2.owner_store().tool_calls_for_run(&run.id).unwrap();
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].tool_name, "mystery_tool");
    assert_eq!(tools[0].status, "failed");
    kernel2.shutdown().await.unwrap();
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
    let store = kernel.owner_store().clone();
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
    let run = kernel2.owner_store().get_run(&created.run.id).unwrap().unwrap();
    assert_eq!(run.status, "interrupted");
    let tools = kernel2.owner_store().tool_calls_for_run(&run.id).unwrap();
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
    let tools = kernel2.owner_store().tool_calls_for_run(&run.id).unwrap();
    assert_eq!(tools[0].status, "interrupted_unknown");
    kernel2.shutdown().await.unwrap();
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
        .owner_store()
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
    kernel.shutdown().await.unwrap();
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
    kernel.shutdown().await.unwrap();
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
        .owner_store()
        .events_after(0, Some(&created.run.id), 200)
        .unwrap();
    let serialized = serde_json::to_string(&events).unwrap();
    assert!(
        !serialized.contains("test-secret-value-12345"),
        "secret leaked into events"
    );
    let checkpoint = kernel
        .owner_store()
        .load_checkpoint(&created.run.id)
        .unwrap()
        .unwrap();
    assert!(!checkpoint.contains("test-secret-value-12345"));
    for artifact in kernel.owner_store().artifacts_for_run(&created.run.id).unwrap() {
        let (_, bytes) = kernel
            .owner_store()
            .read_artifact_bytes(&artifact.id)
            .unwrap()
            .unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains("test-secret-value-12345"));
    }
    kernel.shutdown().await.unwrap();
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
        .owner_store()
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
    let tools = kernel.owner_store().tool_calls_for_run(&created.run.id).unwrap();
    assert_eq!(tools[0].status, "denied");
    kernel.shutdown().await.unwrap();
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
    kernel.start().unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let run = kernel.owner_store().get_run(&created.run.id).unwrap().unwrap();
    assert_eq!(run.status, "cancelled");
    kernel.shutdown().await.unwrap();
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
    let tools = kernel.owner_store().tool_calls_for_run(&created.run.id).unwrap();
    assert_eq!(tools[0].status, "succeeded");
    let result: serde_json::Value =
        serde_json::from_str(tools[0].result_json.as_deref().unwrap()).unwrap();
    assert_eq!(result["exit_code"], json!(0));
    assert!(!result["artifacts"].as_array().unwrap().is_empty());
    kernel.shutdown().await.unwrap();
}

// ---------- lane B review-fix regression tests ----------

use kernel::store::{OwnerStore, ReadOnlyStore, StoreError};

fn open_store(label: &str) -> (PathBuf, OwnerStore) {
    let home = temp_dir(label);
    let store = OwnerStore::open(&home, kernel::Redactor::default()).unwrap();
    (home, store)
}

fn store_req(prompt: &str) -> CreateTaskRequest {
    CreateTaskRequest {
        prompt: prompt.to_string(),
        repo_path: Some("/tmp".to_string()),
        ..CreateTaskRequest::default()
    }
}

fn future_ms() -> i64 {
    kernel::model::now_ms() + 3_600_000
}

fn write_scope(path: &str) -> GrantScope {
    GrantScope {
        tool_name: Some("write_file".to_string()),
        risk_class: Some("workspace_write".to_string()),
        path: Some(path.to_string()),
        ..Default::default()
    }
}

fn sql(home: &Path, statement: &str) {
    let conn = rusqlite::Connection::open(home.join("kernel.sqlite3")).unwrap();
    conn.execute_batch(statement).unwrap();
}

#[test]
fn b3_second_kernel_same_home_fails_drop_releases() {
    let home = temp_dir("home-lock");
    let kernel = Kernel::builder(fake_router())
        .home(home.clone())
        .build()
        .unwrap();
    let err = Kernel::builder(fake_router())
        .home(home.clone())
        .build()
        .err()
        .expect("second kernel on same home must fail");
    let message = format!("{err:#}");
    assert!(message.contains("already holds"), "{message}");
    assert!(
        message.contains(&std::process::id().to_string()),
        "error names holder pid: {message}"
    );
    // Read-only open coexists with the lock holder.
    let ro = Kernel::open_read_only_store(&home).unwrap();
    assert!(ro.is_read_only());
    assert!(ro.health_counts().is_ok());
    // Slice 2 store type split: ReadOnlyStore names no
    // mutator, so `ro.create_task(...)` no longer compiles —
    // the read-only guarantee is by type, not runtime refusal.
    assert!(ro.list_tasks(None, 10).is_ok());
    drop(ro);
    // Drop (last clone) releases the lock.
    drop(kernel);
    let kernel2 = Kernel::builder(fake_router())
        .home(home.clone())
        .build()
        .unwrap();
    // Not started, no runtime: drop releases the lock.
    drop(kernel2);
    // Read-only open of a missing home creates nothing.
    let missing = temp_dir("home-missing").join("nope");
    assert!(ReadOnlyStore::open_read_only(&missing, kernel::Redactor::default()).is_err());
    assert!(!missing.exists());
}

#[test]
fn b4_resume_status_guard() {
    let (_home, store) = open_store("home-resume-guard");
    // Live sources always reject.
    for status in [
        "queued",
        "preparing",
        "running",
        "waiting_approval",
        "verifying",
    ] {
        let created = store
            .create_task(&store_req(status), None, None, None)
            .unwrap();
        if status != "queued" {
            store
                .transition_run(&created.run.id, status, "kernel", "test", json!({}))
                .unwrap();
        }
        let err = store
            .queue_resume_run_with_options(&created.run.id, None, false, true)
            .err()
            .unwrap_or_else(|| panic!("resume of {status} must reject even with force"));
        assert!(
            matches!(err, StoreError::InvalidTransition(_)),
            "{status}: {err}"
        );
    }
    // Resumable without force.
    for status in [
        "interrupted",
        "needs_attention",
        "cancelled",
        "succeeded_unverified",
        "failed",
    ] {
        let created = store
            .create_task(&store_req(status), None, None, None)
            .unwrap();
        store
            .transition_run(&created.run.id, status, "kernel", "test", json!({}))
            .unwrap();
        let (resumed, _) = store
            .queue_resume_run(&created.run.id, None, false)
            .unwrap_or_else(|e| panic!("resume of {status} should pass: {e}"));
        assert_eq!(resumed.status, "queued");
        // Double resume: the queued retry blocks a second one.
        let err = store
            .queue_resume_run(&created.run.id, None, false)
            .err()
            .expect("double resume must reject");
        assert!(matches!(err, StoreError::InvalidTransition(_)), "{err}");
    }
    // Terminal-verified statuses need force.
    for status in ["succeeded_verified", "failed_verification"] {
        let created = store
            .create_task(&store_req(status), None, None, None)
            .unwrap();
        store
            .transition_run(&created.run.id, status, "kernel", "test", json!({}))
            .unwrap();
        let err = store
            .queue_resume_run(&created.run.id, None, false)
            .err()
            .unwrap_or_else(|| panic!("resume of {status} without force must reject"));
        assert!(matches!(err, StoreError::InvalidTransition(_)), "{err}");
        let (resumed, _) = store
            .queue_resume_run_with_options(&created.run.id, None, false, true)
            .unwrap();
        assert_eq!(resumed.status, "queued");
    }
    // Resume alongside another live run of the task rejects.
    let created = store
        .create_task(&store_req("other-live"), None, None, None)
        .unwrap();
    store
        .transition_run(&created.run.id, "interrupted", "kernel", "test", json!({}))
        .unwrap();
    let (retry, _) = store
        .queue_resume_run(&created.run.id, None, false)
        .unwrap();
    store
        .transition_run(&retry.id, "interrupted", "kernel", "test", json!({}))
        .unwrap();
    // Queue a run from the retry, then try the original again.
    store.queue_resume_run(&retry.id, None, false).unwrap();
    assert!(store
        .queue_resume_run(&created.run.id, None, false)
        .is_err());
    // from_run_id must belong to the task.
    let other = store
        .create_task(&store_req("other-task"), None, None, None)
        .unwrap();
    let err = store
        .queue_run_for_task(&created.task.id, Some(&other.run.id), None, false, false)
        .err()
        .expect("cross-task from_run_id must reject");
    assert!(matches!(err, StoreError::Validation(_)), "{err}");
}

#[test]
fn b4_resume_carries_cumulative_usage() {
    let (_home, store) = open_store("home-usage-carry");
    let created = store
        .create_task(&store_req("usage"), None, None, None)
        .unwrap();
    store
        .update_run_fields(
            &created.run.id,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some("{\"model_steps\": 7, \"estimated_cost_usd\": 1.5}"),
        )
        .unwrap();
    store
        .transition_run(&created.run.id, "interrupted", "kernel", "test", json!({}))
        .unwrap();
    let (resumed, _) = store
        .queue_resume_run(&created.run.id, None, false)
        .unwrap();
    assert!(resumed.usage_json.contains("\"model_steps\": 7"));
}

#[test]
fn h9_cancel_atomic_and_idempotent() {
    let (_home, store) = open_store("home-cancel-atomic");
    // Queued: direct transition + pending approval cancelled.
    let created = store
        .create_task(&store_req("cancel-queued"), None, None, None)
        .unwrap();
    let approval = store
        .create_approval(
            &created.task.id,
            &created.run.id,
            None,
            "tool",
            "write",
            json!({}),
            &write_scope("/tmp/ws"),
            None,
        )
        .unwrap();
    let cancelled = store.request_cancel(&created.run.id, "human").unwrap();
    assert_eq!(cancelled.status, "cancelled");
    assert_eq!(
        store.get_approval(&approval.id).unwrap().unwrap().status,
        "cancelled"
    );
    // Deciding a cancelled approval refuses and mints no grant.
    let err = store
        .decide_approval(
            &approval.id,
            true,
            "test",
            None,
            Some(write_scope("/tmp/ws")),
            "task",
            Some(future_ms()),
        )
        .err()
        .expect("decide after cancel must refuse");
    assert!(matches!(err, StoreError::InvalidTransition(_)), "{err}");
    assert!(store
        .grants_for(&created.task.id, &created.run.id)
        .unwrap()
        .is_empty());
    // Duplicate cancel: no second event.
    store.request_cancel(&created.run.id, "human").unwrap();
    let events = store.events_after(0, Some(&created.run.id), 100).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "run.cancel_requested")
            .count(),
        1
    );
    // needs_attention / interrupted / waiting_approval cancel directly.
    for status in ["needs_attention", "interrupted", "waiting_approval"] {
        let created = store
            .create_task(&store_req(status), None, None, None)
            .unwrap();
        store
            .transition_run(&created.run.id, status, "kernel", "test", json!({}))
            .unwrap();
        let cancelled = store.request_cancel(&created.run.id, "human").unwrap();
        assert_eq!(cancelled.status, "cancelled", "{status}");
    }
    // Active run: flag only, duplicate adds no event, pending
    // approval cancelled and undecidable.
    let created = store
        .create_task(&store_req("cancel-active"), None, None, None)
        .unwrap();
    store
        .transition_run(&created.run.id, "running", "kernel", "test", json!({}))
        .unwrap();
    let approval = store
        .create_approval(
            &created.task.id,
            &created.run.id,
            None,
            "tool",
            "write",
            json!({}),
            &write_scope("/tmp/ws"),
            None,
        )
        .unwrap();
    let flagged = store.request_cancel(&created.run.id, "human").unwrap();
    assert_eq!(flagged.status, "running");
    assert!(flagged.cancel_requested);
    store.request_cancel(&created.run.id, "human").unwrap();
    let events = store.events_after(0, Some(&created.run.id), 100).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "run.cancel_requested")
            .count(),
        1
    );
    assert_eq!(
        store.get_approval(&approval.id).unwrap().unwrap().status,
        "cancelled"
    );
    assert!(store
        .decide_approval(&approval.id, true, "test", None, None, "once", None)
        .is_err());
}

#[test]
fn h9_recover_reconciles_queued_cancel_requested() {
    let (_home, store) = open_store("home-cancel-recover");
    let created = store
        .create_task(&store_req("stuck"), None, None, None)
        .unwrap();
    store
        .transition_run(&created.run.id, "running", "kernel", "test", json!({}))
        .unwrap();
    store.request_cancel(&created.run.id, "human").unwrap();
    // Simulate the legacy crash window: flagged but back in queued.
    store
        .transition_run(&created.run.id, "queued", "kernel", "test", json!({}))
        .unwrap();
    let report = store.recover("boot-test").unwrap();
    assert_eq!(report["reconciled_cancels"], json!(1));
    assert_eq!(
        store.get_run(&created.run.id).unwrap().unwrap().status,
        "cancelled"
    );
    // Claim also reconciles, and commits even when nothing is
    // claimable afterwards.
    let created = store
        .create_task(&store_req("stuck-2"), None, None, None)
        .unwrap();
    store
        .transition_run(&created.run.id, "running", "kernel", "test", json!({}))
        .unwrap();
    store.request_cancel(&created.run.id, "human").unwrap();
    store
        .transition_run(&created.run.id, "queued", "kernel", "test", json!({}))
        .unwrap();
    assert!(store
        .claim_next_run("w", "boot", 60_000, 4, 4)
        .unwrap()
        .is_none());
    assert_eq!(
        store.get_run(&created.run.id).unwrap().unwrap().status,
        "cancelled"
    );
}

#[test]
fn h11_one_live_run_per_session() {
    let (_home, store) = open_store("home-session");
    let mut req = store_req("first");
    req.session_id = Some("session-1".to_string());
    let first = store.create_task(&req, None, None, None).unwrap();
    let err = store
        .create_task(&req, None, None, None)
        .err()
        .expect("second live run for session must reject");
    match err {
        StoreError::SessionConflict { active_run_id, .. } => {
            assert_eq!(active_run_id, first.run.id);
        }
        other => panic!("expected SessionConflict, got {other}"),
    }
    // After the first run leaves live statuses, create passes.
    store.request_cancel(&first.run.id, "human").unwrap();
    store.create_task(&req, None, None, None).unwrap();
}

#[test]
fn h2_grant_expiry_subset_revoke_expire() {
    let (home, store) = open_store("home-grants");
    // Task grants without expiry reject; with expiry pass.
    let mut req = store_req("grants");
    req.grants = vec![GrantScope {
        capability: Some("existing_checkout_write".to_string()),
        path: Some("/tmp".to_string()),
        ..Default::default()
    }];
    let err = store.create_task(&req, None, None, None).err().unwrap();
    assert!(matches!(err, StoreError::Validation(_)), "{err}");
    req.grant_expires_at_ms = Some(future_ms());
    let created = store.create_task(&req, None, None, None).unwrap();
    let grants = store.grants_for(&created.task.id, &created.run.id).unwrap();
    assert_eq!(grants.len(), 1);
    assert!(grants[0].expires_at_ms.is_some());
    // Empty scope rejects even with expiry.
    let mut req = store_req("empty-scope");
    req.grants = vec![GrantScope::default()];
    req.grant_expires_at_ms = Some(future_ms());
    assert!(store.create_task(&req, None, None, None).is_err());

    // Approval-decision grants: wider scope, missing expiry,
    // garbage grant_for all reject; narrower + expiry passes.
    store
        .transition_run(
            &created.run.id,
            "waiting_approval",
            "kernel",
            "test",
            json!({}),
        )
        .unwrap();
    let approval = store
        .create_approval(
            &created.task.id,
            &created.run.id,
            None,
            "tool",
            "write",
            json!({}),
            &write_scope("/tmp/ws"),
            None,
        )
        .unwrap();
    let err = store
        .decide_approval(
            &approval.id,
            true,
            "test",
            None,
            Some(write_scope("/tmp")),
            "run",
            Some(future_ms()),
        )
        .err()
        .expect("wider path must reject");
    assert!(matches!(err, StoreError::Validation(_)), "{err}");
    let err = store
        .decide_approval(
            &approval.id,
            true,
            "test",
            None,
            Some(write_scope("/tmp/ws")),
            "run",
            None,
        )
        .err()
        .expect("run grant without expiry must reject");
    assert!(matches!(err, StoreError::Validation(_)), "{err}");
    let err = store
        .decide_approval(&approval.id, true, "test", None, None, "forever", None)
        .err()
        .expect("garbage grant scope string must reject");
    assert!(matches!(err, StoreError::Validation(_)), "{err}");
    let decided = store
        .decide_approval(
            &approval.id,
            true,
            "test",
            None,
            Some(write_scope("/tmp/ws/sub")),
            "run",
            Some(future_ms()),
        )
        .unwrap();
    assert_eq!(decided.status, "approved");
    let grants = store.grants_for(&created.task.id, &created.run.id).unwrap();
    assert_eq!(grants.len(), 2);
    let approval_grant = grants.iter().find(|g| g.source == "approval").unwrap();
    // Revoke appends an event exactly once.
    assert!(store.revoke_grant(&approval_grant.id).unwrap());
    assert!(!store.revoke_grant(&approval_grant.id).unwrap());
    let events = store.events_after(0, Some(&created.run.id), 200).unwrap();
    assert_eq!(
        events.iter().filter(|e| e.kind == "grant.revoked").count(),
        1
    );
    assert!(events.iter().any(|e| e.kind == "grant.created"));
    // Expiry sweep events exactly once.
    sql(
        &home,
        &format!(
            "UPDATE grants SET expires_at_ms = 1 WHERE id = '{}'",
            grants[0].id
        ),
    );
    assert_eq!(store.expire_grants().unwrap(), vec![grants[0].id.clone()]);
    assert!(store.expire_grants().unwrap().is_empty());
    // Task-grant expiry events carry the task, not a run.
    let events = store.events_after(0, None, 500).unwrap();
    assert_eq!(
        events
            .iter()
            .filter(|e| e.kind == "grant.expired" && e.payload["grant_id"] == json!(grants[0].id))
            .count(),
        1
    );
}

#[test]
fn m11_idempotency_cancel_decide_message() {
    let (_home, store) = open_store("home-idempotency");
    let created = store
        .create_task(&store_req("idem"), None, None, None)
        .unwrap();
    // Message: replay returns original seq, no duplicate event.
    let seq = store
        .message_run(&created.run.id, "hello", "human", Some("msg-1"))
        .unwrap();
    let replay = store
        .message_run(&created.run.id, "hello", "human", Some("msg-1"))
        .unwrap();
    assert_eq!(seq, replay);
    assert!(store
        .message_run(&created.run.id, "different", "human", Some("msg-1"))
        .is_err());
    let events = store.events_after(0, Some(&created.run.id), 100).unwrap();
    assert_eq!(
        events.iter().filter(|e| e.kind == "message.user").count(),
        1
    );
    // Decide: replay ok, conflicting reuse rejects.
    store
        .transition_run(
            &created.run.id,
            "waiting_approval",
            "kernel",
            "test",
            json!({}),
        )
        .unwrap();
    let approval = store
        .create_approval(
            &created.task.id,
            &created.run.id,
            None,
            "tool",
            "write",
            json!({}),
            &write_scope("/tmp/ws"),
            None,
        )
        .unwrap();
    let decided = store
        .decide_approval_with_key(
            &approval.id,
            true,
            "test",
            None,
            None,
            "once",
            None,
            Some("decide-1"),
        )
        .unwrap();
    assert_eq!(decided.status, "approved");
    let replay = store
        .decide_approval_with_key(
            &approval.id,
            true,
            "test",
            None,
            None,
            "once",
            None,
            Some("decide-1"),
        )
        .unwrap();
    assert_eq!(replay.status, "approved");
    assert!(store
        .decide_approval_with_key(
            &approval.id,
            false,
            "test",
            None,
            None,
            "once",
            None,
            Some("decide-1"),
        )
        .is_err());
    // Cancel: replay ok, key reuse on another run conflicts.
    let cancelled = store
        .request_cancel_with_key(&created.run.id, "human", Some("cancel-1"))
        .unwrap();
    assert_eq!(cancelled.status, "cancelled");
    let replay = store
        .request_cancel_with_key(&created.run.id, "human", Some("cancel-1"))
        .unwrap();
    assert_eq!(replay.id, created.run.id);
    let other = store
        .create_task(&store_req("other"), None, None, None)
        .unwrap();
    assert!(store
        .request_cancel_with_key(&other.run.id, "human", Some("cancel-1"))
        .is_err());
}

#[tokio::test]
async fn m11_create_replay_before_repo_validation() {
    let home = temp_dir("home-replay-first");
    let repo = make_repo("repo-replay-first");
    let kernel = make_kernel(&home);
    let req = task_request("say hi", &repo);
    let created = kernel.create_task(&req, Some("key-replay")).unwrap();
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    // Repo vanishes; a retry must still replay the original.
    std::fs::remove_dir_all(&repo).unwrap();
    let replay = kernel.create_task(&req, Some("key-replay")).unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.task.id, created.task.id);
    kernel.shutdown().await.unwrap();
}

#[test]
fn m14_claim_exclusivity_and_no_head_of_line_block() {
    let (_home, store) = open_store("home-claim");
    // Existing-checkout: exclusive per workspace.
    let workspace = temp_dir("shared-checkout");
    let mut req = store_req("checkout-1");
    req.workspace_mode = WorkspaceMode::ExistingCheckout;
    req.repo_path = Some(workspace.display().to_string());
    let first = store.create_task(&req, None, Some("repo-x"), None).unwrap();
    let second = store.create_task(&req, None, Some("repo-x"), None).unwrap();
    let claimed = store
        .claim_next_run("w", "boot", 60_000, 4, 4)
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, first.run.id);
    assert!(
        store
            .claim_next_run("w", "boot", 60_000, 4, 4)
            .unwrap()
            .is_none(),
        "second writer in same checkout must not claim"
    );
    assert!(!store.writing_slot_available(&second.run.id, 4).unwrap());
    store
        .transition_run(
            &first.run.id,
            "succeeded_unverified",
            "kernel",
            "test",
            json!({}),
        )
        .unwrap();
    let claimed = store
        .claim_next_run("w", "boot", 60_000, 4, 4)
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, second.run.id);
    store
        .transition_run(
            &second.run.id,
            "succeeded_unverified",
            "kernel",
            "test",
            json!({}),
        )
        .unwrap();

    // Shared workspace (worktree mode, no repo_key): exclusive.
    let mut req = store_req("shared-1");
    req.repo_path = Some(workspace.display().to_string());
    let first = store.create_task(&req, None, None, None).unwrap();
    store.create_task(&req, None, None, None).unwrap();
    let claimed = store
        .claim_next_run("w", "boot", 60_000, 4, 4)
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, first.run.id);
    assert!(store
        .claim_next_run("w", "boot", 60_000, 4, 4)
        .unwrap()
        .is_none());
    store
        .transition_run(
            &first.run.id,
            "succeeded_unverified",
            "kernel",
            "test",
            json!({}),
        )
        .unwrap();
    let claimed = store
        .claim_next_run("w", "boot", 60_000, 4, 4)
        .unwrap()
        .unwrap();
    store
        .transition_run(
            &claimed.id,
            "succeeded_unverified",
            "kernel",
            "test",
            json!({}),
        )
        .unwrap();

    // Head-of-line: 65 repo-capped runs queued ahead of one
    // claimable run from another repo.
    let (_home2, store) = open_store("home-claim-hol");
    for i in 0..66 {
        store
            .create_task(
                &store_req(&format!("capped-{i}")),
                None,
                Some("repo-a"),
                None,
            )
            .unwrap();
    }
    let claimable = store
        .create_task(&store_req("claimable"), None, Some("repo-b"), None)
        .unwrap();
    let first = store
        .claim_next_run("w", "boot", 60_000, 4, 1)
        .unwrap()
        .unwrap();
    assert_ne!(first.id, claimable.run.id);
    let second = store
        .claim_next_run("w", "boot", 60_000, 4, 1)
        .unwrap()
        .unwrap();
    assert_eq!(second.id, claimable.run.id);
}

#[test]
fn m15_migration_downgrade_and_checksum_policy() {
    // Newer DB refuses.
    let (home, store) = open_store("home-migrate-newer");
    drop(store);
    sql(
        &home,
        "INSERT INTO schema_migrations(version, applied_at_ms, checksum) VALUES(5, 0, 'future')",
    );
    let err = OwnerStore::open(&home, kernel::Redactor::default())
        .err()
        .expect("newer schema must refuse");
    assert!(format!("{err:#}").contains("newer"), "{err:#}");
    assert!(ReadOnlyStore::open_read_only(&home, kernel::Redactor::default()).is_err());

    // Checksum mismatch with intact schema: forward-migration
    // acceptance with recorded update + event.
    let (home, store) = open_store("home-migrate-checksum");
    drop(store);
    sql(
        &home,
        "UPDATE schema_migrations SET checksum = 'deadbeef' WHERE version = 1",
    );
    let store = OwnerStore::open(&home, kernel::Redactor::default()).unwrap();
    assert_eq!(store.schema_version(), 4);
    assert_eq!(store.health_counts().unwrap()["schema_version"], json!(4));
    let events = store.events_after(0, None, 100).unwrap();
    assert!(events.iter().any(|e| e.kind == "schema.checksum_updated"));
    drop(store);
    let conn = rusqlite::Connection::open(home.join("kernel.sqlite3")).unwrap();
    let checksum: String = conn
        .query_row(
            "SELECT checksum FROM schema_migrations WHERE version = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_ne!(checksum, "deadbeef");

    // Checksum mismatch with damaged schema: refuse.
    let (home, store) = open_store("home-migrate-corrupt");
    drop(store);
    sql(
        &home,
        "UPDATE schema_migrations SET checksum = 'deadbeef' WHERE version = 1; DROP TABLE grants;",
    );
    assert!(OwnerStore::open(&home, kernel::Redactor::default()).is_err());
}

#[test]
fn m16_checkpoint_sha_verified() {
    let (home, store) = open_store("home-checkpoint");
    let created = store
        .create_task(&store_req("ckpt"), None, None, None)
        .unwrap();
    store
        .save_checkpoint(&created.run.id, &created.task.id, "{\"messages\":[]}")
        .unwrap();
    assert_eq!(
        store.load_checkpoint(&created.run.id).unwrap().as_deref(),
        Some("{\"messages\":[]}")
    );
    sql(
        &home,
        &format!(
            "UPDATE run_checkpoints SET session_json = 'tampered' WHERE run_id = '{}'",
            created.run.id
        ),
    );
    let err = store.load_checkpoint(&created.run.id).err().unwrap();
    assert!(matches!(err, StoreError::CheckpointCorrupt { .. }), "{err}");
    // Resume refuses to copy a corrupt checkpoint.
    store
        .transition_run(&created.run.id, "interrupted", "kernel", "test", json!({}))
        .unwrap();
    let err = store
        .queue_resume_run(&created.run.id, None, false)
        .err()
        .unwrap();
    assert!(matches!(err, StoreError::CheckpointCorrupt { .. }), "{err}");
}

#[test]
fn m9_model_validation_and_routing_plumbing() {
    // deny_unknown_fields: the B5 `command` typo fails loudly.
    assert!(serde_json::from_value::<VerificationSpec>(json!({
        "name": "check", "command": "make test"
    }))
    .is_err());
    assert!(serde_json::from_value::<CreateTaskRequest>(json!({
        "prompt": "hi", "bogus_field": 1
    }))
    .is_err());
    let (_home, store) = open_store("home-model");
    // Invalid minimum_tier rejects at create, typed or in routing.
    let mut req = store_req("tier");
    req.minimum_tier = Some("Strong".to_string());
    let err = store.create_task(&req, None, None, None).err().unwrap();
    assert!(matches!(err, StoreError::Validation(_)), "{err}");
    let mut req = store_req("tier2");
    req.routing = json!({"minimum_tier": "bogus"});
    assert!(store.create_task(&req, None, None, None).is_err());
    // Typed routing fields merge into stored routing_json.
    let mut req = store_req("routing");
    req.minimum_tier = Some("strong".to_string());
    req.allowed_entries = vec!["entry-a".to_string()];
    req.denied_entries = vec!["entry-b".to_string()];
    req.requires_vision = true;
    req.minimum_context_tokens = Some(64_000);
    req.max_attempts = Some(3);
    req.requested_model = Some("model-x".to_string());
    let created = store.create_task(&req, None, None, None).unwrap();
    let routing: serde_json::Value = serde_json::from_str(&created.task.routing_json).unwrap();
    assert_eq!(routing["minimum_tier"], json!("strong"));
    assert_eq!(routing["allowed_entries"], json!(["entry-a"]));
    assert_eq!(routing["denied_entries"], json!(["entry-b"]));
    assert_eq!(routing["requires_vision"], json!(true));
    assert_eq!(routing["minimum_context_tokens"], json!(64_000));
    assert_eq!(routing["max_attempts"], json!(3));
    assert_eq!(routing["requested_model"], json!("model-x"));
    // Verification spec shape validated at create.
    let mut req = store_req("verify-both");
    req.verification = vec![VerificationSpec {
        name: "both".into(),
        argv: vec!["true".into()],
        shell: Some("true".into()),
        cwd: ".".into(),
        timeout_secs: 30,
        required: true,
    }];
    assert!(store.create_task(&req, None, None, None).is_err());
    let mut req = store_req("verify-neither");
    req.verification = vec![VerificationSpec {
        name: "neither".into(),
        argv: Vec::new(),
        shell: None,
        cwd: ".".into(),
        timeout_secs: 30,
        required: true,
    }];
    assert!(store.create_task(&req, None, None, None).is_err());
    // Corrupt stored JSON fails parsing instead of defaulting.
    assert!(parse_budget_json("{nope").is_err());
    assert!(parse_verification_json("[{\"name\":1}]").is_err());
    assert!(parse_routing_json("{\"minimum_tier\":\"bogus\"}").is_err());
    assert!(parse_routing_json("{\"minimum_tier\":\"strong\"}").is_ok());
}

// ---------- lane B re-review regression tests (verdict 2/3/4,
// approved-once restart, >5000-event checkpoint, config) ----------

fn existing_checkout_req(prompt: &str, repo: &Path, with_grant: bool) -> CreateTaskRequest {
    let mut req = task_request(prompt, repo);
    req.workspace_mode = WorkspaceMode::ExistingCheckout;
    if with_grant {
        let canonical = repo.canonicalize().unwrap();
        req.grants = vec![GrantScope {
            tool_name: Some("run_shell".to_string()),
            risk_class: Some("process".to_string()),
            path: Some(canonical.display().to_string()),
            capability: Some("existing_checkout_write".to_string()),
            ..Default::default()
        }];
        req.grant_expires_at_ms = Some(future_ms());
    }
    req
}

async fn wait_until<F: Fn() -> bool>(label: &str, check: F) {
    for _ in 0..400 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {label}");
}

#[test]
fn admission_atomic_bucket_global_and_cancel() {
    use kernel::store::Admission;
    let (_home, store) = open_store("home-admission");
    let workspace = temp_dir("admission-checkout");
    let mut req = store_req("checkout-a");
    req.workspace_mode = WorkspaceMode::ExistingCheckout;
    req.repo_path = Some(workspace.display().to_string());
    let a = store.create_task(&req, None, Some("repo-x"), None).unwrap();
    let b = store.create_task(&req, None, Some("repo-x"), None).unwrap();
    // A claims, then parks for approval (slot released).
    let claimed = store
        .claim_next_run("w", "boot1", 60_000, 4, 4)
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, a.run.id);
    store
        .transition_run(&a.run.id, "waiting_approval", "kernel", "park", json!({}))
        .unwrap();
    // Writer B claims the same checkout bucket.
    let claimed = store
        .claim_next_run("w", "boot1", 60_000, 4, 4)
        .unwrap()
        .unwrap();
    assert_eq!(claimed.id, b.run.id);
    // Approving A must queue, not run a second writer.
    let outcome = store
        .try_admit_run(
            &a.run.id, "running", "w2", "boot2", 60_000, 4, 4, "approved",
        )
        .unwrap();
    assert!(matches!(outcome, Admission::Queued { .. }), "{outcome:?}");
    assert_eq!(
        store.get_run(&a.run.id).unwrap().unwrap().status,
        "waiting_approval"
    );
    // B finishes: A admits, adopting boot/worker/lease in the tx.
    store
        .transition_run(
            &b.run.id,
            "succeeded_unverified",
            "kernel",
            "done",
            json!({}),
        )
        .unwrap();
    let outcome = store
        .try_admit_run(
            &a.run.id, "running", "w2", "boot2", 60_000, 4, 4, "approved",
        )
        .unwrap();
    match outcome {
        Admission::Admitted(run) => {
            assert_eq!(run.status, "running");
            assert_eq!(run.boot_id.as_deref(), Some("boot2"));
            assert_eq!(run.worker_id.as_deref(), Some("w2"));
            assert!(run.lease_expires_at_ms.unwrap() > kernel::model::now_ms());
            assert!(run.heartbeat_at_ms.is_some());
        }
        other => panic!("expected admitted, got {other:?}"),
    }
    // Global cap: A is the one active run; E queues at cap 1.
    let e = store
        .create_task(&store_req("e"), None, Some("repo-y"), None)
        .unwrap();
    store
        .transition_run(&e.run.id, "waiting_approval", "kernel", "park", json!({}))
        .unwrap();
    let outcome = store
        .try_admit_run(
            &e.run.id,
            "verifying",
            "w2",
            "boot2",
            60_000,
            1,
            4,
            "approved",
        )
        .unwrap();
    assert!(matches!(outcome, Admission::Queued { .. }), "{outcome:?}");
    // Cancelled runs never admit.
    let f = store
        .create_task(&store_req("f"), None, Some("repo-z"), None)
        .unwrap();
    store.request_cancel(&f.run.id, "human").unwrap();
    let outcome = store
        .try_admit_run(
            &f.run.id, "running", "w2", "boot2", 60_000, 4, 4, "approved",
        )
        .unwrap();
    assert!(matches!(outcome, Admission::Cancelled), "{outcome:?}");
    // Zero caps are validation errors, not queue-forever.
    assert!(store
        .try_admit_run(&e.run.id, "running", "w2", "boot2", 60_000, 0, 4, "approved")
        .is_err());
    assert!(store.claim_next_run("w", "boot", 60_000, 4, 0).is_err());
}

#[test]
fn admission_race_two_writers_one_bucket() {
    use kernel::store::Admission;
    let (_home, store) = open_store("home-admission-race");
    let workspace = temp_dir("admission-race-checkout");
    let mut req = store_req("race");
    req.workspace_mode = WorkspaceMode::ExistingCheckout;
    req.repo_path = Some(workspace.display().to_string());
    let a = store.create_task(&req, None, Some("repo-x"), None).unwrap();
    let b = store.create_task(&req, None, Some("repo-x"), None).unwrap();
    for run in [&a.run, &b.run] {
        store
            .transition_run(&run.id, "waiting_approval", "kernel", "park", json!({}))
            .unwrap();
    }
    let barrier = Arc::new(std::sync::Barrier::new(3));
    let mut threads = Vec::new();
    for run_id in [a.run.id.clone(), b.run.id.clone()] {
        let store = store.clone();
        let barrier = barrier.clone();
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            store
                .try_admit_run(&run_id, "running", "w", "boot", 60_000, 4, 4, "approved")
                .unwrap()
        }));
    }
    barrier.wait();
    let outcomes: Vec<Admission> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    let admitted = outcomes
        .iter()
        .filter(|o| matches!(o, Admission::Admitted(_)))
        .count();
    let queued = outcomes
        .iter()
        .filter(|o| matches!(o, Admission::Queued { .. }))
        .count();
    assert_eq!((admitted, queued), (1, 1), "{outcomes:?}");
}

#[tokio::test]
async fn tool_park_reentry_waits_for_same_bucket_writer() {
    let home = temp_dir("home-tool-park-admission");
    let repo = make_repo("repo-tool-park-admission");
    let kernel = make_kernel(&home);
    // A parks on an unknown-tool approval in the checkout.
    let a = kernel
        .create_task(
            &existing_checkout_req("UNKNOWN_TOOL please", &repo, true),
            None,
        )
        .unwrap();
    wait_for_status(&kernel, &a.run.id, &["waiting_approval"]).await;
    let approval = kernel
        .owner_store()
        .pending_approval_for_run(&a.run.id)
        .unwrap()
        .unwrap();
    // Writer B claims the same checkout and runs.
    let b = kernel
        .create_task(
            &existing_checkout_req("SHELL:sleep 3; echo writer-done", &repo, true),
            None,
        )
        .unwrap();
    wait_for_status(&kernel, &b.run.id, &["running"]).await;
    // Approve A: it must wait queued, not become a second writer.
    kernel
        .decide_approval(&approval.id, true, "test", None, None, "once", None)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        kernel.owner_store().get_run(&a.run.id).unwrap().unwrap().status,
        "waiting_approval",
        "approved A must wait for the checkout writer"
    );
    assert_eq!(
        kernel.owner_store().get_run(&b.run.id).unwrap().unwrap().status,
        "running"
    );
    let events = kernel
        .owner_store()
        .events_after(0, Some(&a.run.id), 200)
        .unwrap();
    assert!(
        events.iter().any(|e| e.kind == "run.admission_wait"),
        "admission wait event recorded"
    );
    wait_for_status(&kernel, &b.run.id, &["succeeded_unverified"]).await;
    wait_for_status(&kernel, &a.run.id, &["succeeded_unverified"]).await;
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn prep_park_reentry_respects_checkout_bucket() {
    let home = temp_dir("home-prep-park-admission");
    let repo = make_repo("repo-prep-park-admission");
    let kernel = make_kernel(&home);
    // A parks at existing-checkout prep (no grant).
    let a = kernel
        .create_task(&existing_checkout_req("plain prep", &repo, false), None)
        .unwrap();
    wait_for_status(&kernel, &a.run.id, &["waiting_approval"]).await;
    let approval = kernel
        .owner_store()
        .pending_approval_for_run(&a.run.id)
        .unwrap()
        .unwrap();
    assert_eq!(approval.kind, "existing_checkout");
    assert!(approval.tool_call_id.is_none());
    // Writer B (granted) claims the checkout.
    let b = kernel
        .create_task(
            &existing_checkout_req("SHELL:sleep 3; echo writer-done", &repo, true),
            None,
        )
        .unwrap();
    wait_for_status(&kernel, &b.run.id, &["running"]).await;
    kernel
        .decide_approval(&approval.id, true, "test", None, None, "once", None)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        kernel.owner_store().get_run(&a.run.id).unwrap().unwrap().status,
        "waiting_approval",
        "prep-approved A must wait for the checkout writer"
    );
    wait_for_status(&kernel, &b.run.id, &["succeeded_unverified"]).await;
    wait_for_status(&kernel, &a.run.id, &["succeeded_unverified"]).await;
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn verification_park_reentry_respects_global_cap() {
    let home = temp_dir("home-verification-admission");
    let repo = make_repo("repo-verification-admission");
    let kernel = make_kernel_config(
        &home,
        KernelConfig {
            max_concurrent_runs: 1,
            heartbeat_secs: 1,
            lease_secs: 10,
            ..KernelConfig::default()
        },
    );
    // A parks at read-only verification approval.
    let mut req = task_request("verify me", &repo);
    req.workspace_mode = WorkspaceMode::ReadOnlyShared;
    req.verification = vec![VerificationSpec {
        name: "check".into(),
        argv: vec!["true".into()],
        shell: None,
        cwd: ".".into(),
        timeout_secs: 30,
        required: true,
    }];
    let a = kernel.create_task(&req, None).unwrap();
    wait_for_status(&kernel, &a.run.id, &["waiting_approval"]).await;
    let approval = kernel
        .owner_store()
        .pending_approval_for_run(&a.run.id)
        .unwrap()
        .unwrap();
    assert_eq!(approval.kind, "verification");
    // B takes the single global slot.
    let b = kernel
        .create_task(&task_request("SHELL:sleep 3; echo done", &repo), None)
        .unwrap();
    wait_for_status(&kernel, &b.run.id, &["running"]).await;
    kernel
        .decide_approval(&approval.id, true, "test", None, None, "once", None)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        kernel.owner_store().get_run(&a.run.id).unwrap().unwrap().status,
        "waiting_approval",
        "verification-approved A must wait for the global slot"
    );
    wait_for_status(&kernel, &b.run.id, &["succeeded_unverified"]).await;
    wait_for_status(&kernel, &a.run.id, &["succeeded_verified"]).await;
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn boot_adoption_over_cap_queues_excess() {
    let home = temp_dir("home-adoption-cap");
    let repo = make_repo("repo-adoption-cap");
    let config = KernelConfig {
        max_concurrent_runs: 1,
        heartbeat_secs: 1,
        lease_secs: 10,
        ..KernelConfig::default()
    };
    let kernel = make_kernel_config(&home, config.clone());
    let a = kernel
        .create_task(&task_request("UNKNOWN_TOOL a", &repo), None)
        .unwrap();
    wait_for_status(&kernel, &a.run.id, &["waiting_approval"]).await;
    let b = kernel
        .create_task(&task_request("UNKNOWN_TOOL b", &repo), None)
        .unwrap();
    wait_for_status(&kernel, &b.run.id, &["waiting_approval"]).await;
    kernel.shutdown().await.unwrap();
    drop(kernel);

    let kernel2 = make_kernel_config(&home, config);
    let boot2 = kernel2.boot_id().to_string();
    let adopted_count = |kernel: &Kernel| {
        [&a.run.id, &b.run.id]
            .iter()
            .filter(|id| {
                kernel
                    .owner_store()
                    .get_run(id)
                    .unwrap()
                    .unwrap()
                    .boot_id
                    .as_deref()
                    == Some(boot2.as_str())
            })
            .count()
    };
    wait_until("one run adopted", || adopted_count(&kernel2) == 1).await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        adopted_count(&kernel2),
        1,
        "adoption over cap must queue the excess waiting run"
    );
    // Approve whichever was adopted; it completes, then the
    // queued one is adopted and can be approved.
    for _ in 0..2 {
        let adopted_id = [&a.run.id, &b.run.id]
            .into_iter()
            .find(|id| {
                let run = kernel2.owner_store().get_run(id).unwrap().unwrap();
                run.boot_id.as_deref() == Some(boot2.as_str()) && run.status == "waiting_approval"
            })
            .expect("an adopted waiting run")
            .clone();
        let approval = kernel2
            .owner_store()
            .pending_approval_for_run(&adopted_id)
            .unwrap()
            .unwrap();
        kernel2
            .decide_approval(&approval.id, true, "test", None, None, "once", None)
            .unwrap();
        wait_for_status(&kernel2, &adopted_id, &["succeeded_unverified"]).await;
        if adopted_count(&kernel2) < 2 {
            wait_until("second run adopted", || adopted_count(&kernel2) == 2).await;
        }
    }
    kernel2.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_blocked_executor_keeps_lock_and_closes_commands() {
    let home = temp_dir("home-shutdown-blocked");
    let repo = make_repo("repo-shutdown-blocked");
    let (router, entered) = fake_router_sync_block(Duration::from_millis(900));
    let kernel = Kernel::builder(router)
        .home(home.clone())
        .config(KernelConfig {
            heartbeat_secs: 1,
            lease_secs: 10,
            ..KernelConfig::default()
        })
        .build()
        .unwrap();
    kernel.start().unwrap();
    let created = kernel
        .create_task(&task_request("plain", &repo), None)
        .unwrap();
    wait_until("executor entered inference", || {
        entered.load(Ordering::SeqCst) >= 1
    })
    .await;
    let clone = kernel.clone();
    // Bounded shutdown fails loudly while the executor is
    // blocked in sync work; the flock is NOT released.
    let err = kernel
        .shutdown_with_timeout(Duration::from_millis(150))
        .await
        .err()
        .expect("shutdown must fail while executor is sync-blocked");
    assert!(format!("{err:#}").contains("lock kept"), "{err:#}");
    // Old clones cannot issue commands or restart.
    assert!(clone
        .create_task(&task_request("late", &repo), None)
        .is_err());
    assert!(clone.cancel_run(&created.run.id).is_err());
    assert!(clone.start().is_err());
    // Successor cannot open/recover until the executor is dead.
    let successor = Kernel::builder(fake_router()).home(home.clone()).build();
    assert!(successor.is_err(), "successor opened under a live executor");
    // Executor finishes its sync block and completes the run;
    // retry shutdown now succeeds and releases the lock.
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    kernel.shutdown().await.unwrap();
    assert!(clone
        .create_task(&task_request("late", &repo), None)
        .is_err());
    let successor = Kernel::builder(fake_router())
        .home(home.clone())
        .build()
        .unwrap();
    successor.shutdown().await.unwrap();
}

#[tokio::test]
async fn shutdown_kills_non_keep_alive_children() {
    let home = temp_dir("home-shutdown-child");
    let repo = make_repo("repo-shutdown-child");
    let kernel = make_kernel(&home);
    let created = kernel
        .create_task(&task_request("SHELL:sleep 30; echo done", &repo), None)
        .unwrap();
    wait_until("child process running", || {
        kernel
            .owner_store()
            .processes_for_run(&created.run.id)
            .unwrap()
            .iter()
            .any(|p| p.status == "running" && p.pid.is_some())
    })
    .await;
    let process = kernel.owner_store().processes_for_run(&created.run.id).unwrap()[0].clone();
    let pid = process.pid.unwrap();
    kernel.shutdown().await.unwrap();
    let after = kernel.owner_store().get_process(&process.id).unwrap().unwrap();
    assert!(
        matches!(after.status.as_str(), "killed" | "exited"),
        "child finalized by shutdown, got {}",
        after.status
    );
    #[cfg(target_os = "linux")]
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "non-keep-alive child {pid} orphaned past shutdown"
    );
    // Lock released: successor opens.
    let successor = Kernel::builder(fake_router())
        .home(home.clone())
        .build()
        .unwrap();
    successor.shutdown().await.unwrap();
}

#[tokio::test]
async fn process_manager_shutdown_keep_alive_monitor_detached() {
    use kernel::process::{ProcessManager, SpawnSpec};
    let spec = |command: &str, keep_alive: bool| SpawnSpec {
        argv: Some(vec!["sh".into(), "-c".into(), command.into()]),
        shell_command: None,
        shell_selection: "auto".into(),
        cwd: std::env::temp_dir(),
        env: HashMap::new(),
        stdin_data: None,
        background: true,
        purpose: "tool".into(),
        required_for_completion: false,
        keep_alive_after_run: keep_alive,
        tool_call_id: None,
    };
    // Keep-alive child survives shutdown but its monitor is
    // aborted: no finalize write from the dead boot afterwards.
    let (_home, store) = open_store("home-pm-keepalive");
    let created = store
        .create_task(&store_req("pm"), None, None, None)
        .unwrap();
    let manager = ProcessManager::new(store.clone(), "boot-test".into(), 8192);
    let id = manager
        .spawn(&created.task.id, &created.run.id, spec("sleep 0.3", true))
        .await
        .unwrap();
    manager.shutdown(Duration::from_secs(5)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(700)).await;
    let row = store.get_process(&id).unwrap().unwrap();
    assert_eq!(
        row.status, "running",
        "keep-alive monitor must not finalize after shutdown"
    );
    // Spawn after shutdown refuses.
    assert!(manager
        .spawn(&created.task.id, &created.run.id, spec("true", false))
        .await
        .is_err());
    // Non-keep-alive child is killed and reaped by shutdown.
    let (_home2, store2) = open_store("home-pm-kill");
    let created2 = store2
        .create_task(&store_req("pm2"), None, None, None)
        .unwrap();
    let manager2 = ProcessManager::new(store2.clone(), "boot-test".into(), 8192);
    let id2 = manager2
        .spawn(&created2.task.id, &created2.run.id, spec("sleep 30", false))
        .await
        .unwrap();
    manager2.shutdown(Duration::from_secs(10)).await.unwrap();
    let row2 = store2.get_process(&id2).unwrap().unwrap();
    assert!(
        matches!(row2.status.as_str(), "killed" | "exited"),
        "non-keep-alive child killed by shutdown, got {}",
        row2.status
    );
}

#[tokio::test]
async fn required_process_resume_bypass_gated_task_wide() {
    let home = temp_dir("home-required-resume");
    let repo = make_repo("repo-required-resume");
    let kernel = make_kernel(&home);
    let mut req = task_request("REQUIRED_BG please", &repo);
    req.budget.max_tool_calls = 1;
    let created = kernel.create_task(&req, None).unwrap();
    // Tool budget trips while the required process (sleep 2;
    // exit 3) is still running; needs_attention preserves it.
    let run = wait_for_status(&kernel, &created.run.id, &["needs_attention"]).await;
    assert_eq!(run.failure_kind.as_deref(), Some("budget_exhausted"));
    let processes = kernel.owner_store().processes_for_task(&created.task.id).unwrap();
    assert_eq!(processes.len(), 1);
    assert!(processes[0].required_for_completion);
    // Resume: the new run spawns no required process itself,
    // but task-wide settle must gate on the prior run's.
    let (resumed, _) = kernel.resume_run(&created.run.id, None, false).unwrap();
    let resumed = wait_for_status(&kernel, &resumed.id, &["needs_attention"]).await;
    assert_eq!(
        resumed.failure_kind.as_deref(),
        Some("required_process_failed"),
        "resume must not succeed while a prior required process fails"
    );
    let processes = kernel.owner_store().processes_for_task(&created.task.id).unwrap();
    assert_eq!(processes[0].status, "exited");
    assert_eq!(processes[0].exit_code, Some(3));
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn approved_once_prep_and_verification_survive_restart() {
    // Existing-checkout prep approval approved while down.
    let home = temp_dir("home-approved-once-prep");
    let repo = make_repo("repo-approved-once-prep");
    let kernel = make_kernel(&home);
    let created = kernel
        .create_task(&existing_checkout_req("plain prep", &repo, false), None)
        .unwrap();
    wait_for_status(&kernel, &created.run.id, &["waiting_approval"]).await;
    let approval = kernel
        .owner_store()
        .pending_approval_for_run(&created.run.id)
        .unwrap()
        .unwrap();
    kernel.shutdown().await.unwrap();
    drop(kernel);
    // Decide while down through a fresh store generation: an old
    // store clone is closed at shutdown and must refuse (rereview2
    // store-clone bypass), so this opens the db anew.
    let store = OwnerStore::open(&home, Redactor::default()).unwrap();
    store
        .decide_approval(&approval.id, true, "test", None, None, "once", None)
        .unwrap();
    drop(store);
    let kernel2 = make_kernel(&home);
    wait_for_status(&kernel2, &created.run.id, &["succeeded_unverified"]).await;
    let approvals = kernel2.owner_store().approvals_for_run(&created.run.id).unwrap();
    assert_eq!(
        approvals.len(),
        1,
        "approved-once prep re-parked: {approvals:?}"
    );
    assert_eq!(approvals[0].status, "approved");
    kernel2.shutdown().await.unwrap();

    // Verification approval approved while down.
    let home = temp_dir("home-approved-once-verification");
    let repo = make_repo("repo-approved-once-verification");
    let kernel = make_kernel(&home);
    let mut req = task_request("verify me", &repo);
    req.workspace_mode = WorkspaceMode::ReadOnlyShared;
    req.verification = vec![VerificationSpec {
        name: "check".into(),
        argv: vec!["true".into()],
        shell: None,
        cwd: ".".into(),
        timeout_secs: 30,
        required: true,
    }];
    let created = kernel.create_task(&req, None).unwrap();
    wait_for_status(&kernel, &created.run.id, &["waiting_approval"]).await;
    let approval = kernel
        .owner_store()
        .pending_approval_for_run(&created.run.id)
        .unwrap()
        .unwrap();
    kernel.shutdown().await.unwrap();
    drop(kernel);
    // Decide while down through a fresh store generation: an old
    // store clone is closed at shutdown and must refuse (rereview2
    // store-clone bypass), so this opens the db anew.
    let store = OwnerStore::open(&home, Redactor::default()).unwrap();
    store
        .decide_approval(&approval.id, true, "test", None, None, "once", None)
        .unwrap();
    drop(store);
    let kernel2 = make_kernel(&home);
    wait_for_status(&kernel2, &created.run.id, &["succeeded_verified"]).await;
    let approvals = kernel2.owner_store().approvals_for_run(&created.run.id).unwrap();
    assert_eq!(
        approvals.len(),
        1,
        "approved-once verification re-parked: {approvals:?}"
    );
    kernel2.shutdown().await.unwrap();
}

#[tokio::test]
async fn expired_non_tool_approval_not_reasked_after_restart() {
    let home = temp_dir("home-expired-approval");
    let repo = make_repo("repo-expired-approval");
    let kernel = make_kernel_config(
        &home,
        KernelConfig {
            approval_timeout_secs: 1,
            heartbeat_secs: 1,
            lease_secs: 10,
            ..KernelConfig::default()
        },
    );
    let created = kernel
        .create_task(&existing_checkout_req("plain prep", &repo, false), None)
        .unwrap();
    wait_for_status(&kernel, &created.run.id, &["waiting_approval"]).await;
    // Shut down before the park loop can expire it, let the
    // timeout pass while down, then restart: expiry surfaces,
    // no fresh approval is minted past the timeout.
    kernel.shutdown().await.unwrap();
    drop(kernel);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let kernel2 = make_kernel(&home);
    let run = wait_for_status(&kernel2, &created.run.id, &["needs_attention"]).await;
    assert_eq!(run.failure_kind.as_deref(), Some("approval_denied"));
    let approvals = kernel2.owner_store().approvals_for_run(&created.run.id).unwrap();
    assert_eq!(
        approvals.len(),
        1,
        "expired approval re-asked: {approvals:?}"
    );
    assert_eq!(approvals[0].status, "expired");
    kernel2.shutdown().await.unwrap();
}

#[tokio::test]
async fn checkpoint_over_5000_events_loads() {
    use agy_session::models::{CanonicalSession, PlanState, SessionSource};
    let home = temp_dir("home-checkpoint-5000");
    let repo = make_repo("repo-checkpoint-5000");
    let kernel = Kernel::builder(fake_router())
        .home(home.clone())
        .config(KernelConfig {
            heartbeat_secs: 1,
            lease_secs: 10,
            ..KernelConfig::default()
        })
        .build()
        .unwrap();
    let created = kernel
        .create_task(&task_request("plain", &repo), None)
        .unwrap();
    let session_json = |prompt: &str| {
        serde_json::to_string(&CanonicalSession {
            session_id: "sess-test".into(),
            source: SessionSource::Native,
            workspace_root: repo.clone(),
            created_at: "2026-12-20T00:00:00Z".into(),
            updated_at: "2026-12-20T00:00:00Z".into(),
            system_prompt: prompt.into(),
            active_skills: Vec::new(),
            plan_state: PlanState::default(),
            messages: Vec::new(),
            provider_events: Vec::new(),
        })
        .unwrap()
    };
    // Checkpoint A, then >5000 events, then checkpoint B: the
    // old event-log sha check read the first 5000 events, found
    // A's sha, and false-corrupted B.
    kernel
        .owner_store()
        .save_checkpoint(&created.run.id, &created.task.id, &session_json("v1"))
        .unwrap();
    {
        let mut conn = rusqlite::Connection::open(home.join("kernel.sqlite3")).unwrap();
        let tx = conn.transaction().unwrap();
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO events(id, task_id, run_id, kind, schema_version, actor_kind, payload_json, created_at_ms)
                     VALUES(?1, ?2, ?3, 'test.filler', 1, 'kernel', '{}', 0)",
                )
                .unwrap();
            for i in 0..5001 {
                stmt.execute(rusqlite::params![
                    format!("evt-filler-{i}"),
                    created.task.id,
                    created.run.id
                ])
                .unwrap();
            }
        }
        tx.commit().unwrap();
    }
    kernel
        .owner_store()
        .save_checkpoint(&created.run.id, &created.task.id, &session_json("v2"))
        .unwrap();
    kernel.start().unwrap();
    wait_for_status(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    kernel.shutdown().await.unwrap();
}

#[test]
fn kernel_builder_rejects_invalid_config_named() {
    let home = temp_dir("home-invalid-config");
    let err = Kernel::builder(fake_router())
        .home(home.clone())
        .config(KernelConfig {
            max_concurrent_runs: 0,
            ..KernelConfig::default()
        })
        .build()
        .err()
        .expect("zero global cap must fail startup");
    assert!(
        format!("{err:#}").contains("max_concurrent_runs"),
        "{err:#}"
    );
    let err = Kernel::builder(fake_router())
        .home(home)
        .config(KernelConfig {
            lease_secs: 5,
            heartbeat_secs: 5,
            ..KernelConfig::default()
        })
        .build()
        .err()
        .expect("lease <= heartbeat must fail startup");
    assert!(format!("{err:#}").contains("lease_secs"), "{err:#}");
}

// ─── Lane C seam5/6/7 + B4/M11 probes ─────────────────────────

fn checkout_scope(path: &Path) -> GrantScope {
    GrantScope {
        capability: Some("existing_checkout_write".to_string()),
        path: Some(path.display().to_string()),
        ..Default::default()
    }
}

#[test]
fn seam5_checkout_grant_persists_across_tasks_not_other_checkout() {
    let (_home, store) = open_store("home-checkout-grant");
    let repo = temp_dir("checkout-a").canonicalize().unwrap();
    let other = temp_dir("checkout-b").canonicalize().unwrap();
    let (grant, minted) = store
        .ensure_checkout_grant(
            &checkout_scope(&repo),
            "test",
            Some(kernel::model::now_ms() + 86_400_000),
        )
        .unwrap();
    assert!(minted);
    assert!(grant.task_id.is_none() && grant.run_id.is_none());
    // Reuse, not duplicate.
    let (again, minted) = store
        .ensure_checkout_grant(
            &checkout_scope(&repo),
            "test",
            Some(kernel::model::now_ms() + 86_400_000),
        )
        .unwrap();
    assert!(!minted);
    assert_eq!(again.id, grant.id);
    // Two tasks on same checkout both see it; other checkout not.
    for (path, expect) in [(&repo, 1), (&repo, 1), (&other, 0)] {
        let mut req = store_req("turn");
        req.repo_path = Some(path.display().to_string());
        req.workspace_mode = WorkspaceMode::ExistingCheckout;
        let created = store.create_task(&req, None, None, None).unwrap();
        let grants = store.grants_for(&created.task.id, &created.run.id).unwrap();
        assert_eq!(grants.len(), expect, "{}", path.display());
    }
    assert_eq!(store.list_grants(10).unwrap().len(), 1);
    // Revocable via existing path.
    assert!(store.revoke_grant(&grant.id).unwrap());
    assert!(store
        .active_checkout_grant("existing_checkout_write", &repo)
        .unwrap()
        .is_none());
}

#[test]
fn seam6_store_rejects_review_probes() {
    let (_home, store) = open_store("home-grant-probes");
    let repo = temp_dir("probe-repo").canonicalize().unwrap();
    let probes: Vec<GrantScope> = vec![
        // root-path capability-only
        GrantScope {
            capability: Some("existing_checkout_write".to_string()),
            path: Some("/".to_string()),
            ..Default::default()
        },
        // capability-only, no path
        GrantScope {
            capability: Some("existing_checkout_write".to_string()),
            ..Default::default()
        },
        // secret capability+path wildcard
        GrantScope {
            capability: Some("secret_write".to_string()),
            path: Some(repo.display().to_string()),
            ..Default::default()
        },
        // destructive without command hash
        GrantScope {
            tool_name: Some("run_shell".to_string()),
            risk_class: Some("destructive".to_string()),
            path: Some(repo.display().to_string()),
            ..Default::default()
        },
    ];
    for scope in probes {
        let mut req = store_req("probe");
        req.repo_path = Some(repo.display().to_string());
        req.workspace_mode = WorkspaceMode::ExistingCheckout;
        req.grants = vec![scope];
        req.grant_expires_at_ms = Some(future_ms());
        assert!(
            store.create_task(&req, None, None, None).is_err(),
            "{:?}",
            req.grants
        );
    }
    // 100y expiry ceiling.
    let mut req = store_req("probe-100y");
    req.repo_path = Some(repo.display().to_string());
    req.workspace_mode = WorkspaceMode::ExistingCheckout;
    req.grants = vec![checkout_scope(&repo)];
    req.grant_expires_at_ms = Some(kernel::model::now_ms() + 100 * 365 * 86_400_000);
    assert!(store.create_task(&req, None, None, None).is_err());
    // Changed command hash subset + checkout widening reject.
    let mut req = store_req("probe-decide");
    req.repo_path = Some(repo.display().to_string());
    req.workspace_mode = WorkspaceMode::ExistingCheckout;
    let created = store.create_task(&req, None, None, None).unwrap();
    let destructive = GrantScope {
        tool_name: Some("run_shell".to_string()),
        risk_class: Some("destructive".to_string()),
        path: Some(repo.display().to_string()),
        command_hash: Some("hash-a".to_string()),
        ..Default::default()
    };
    let approval = store
        .create_approval(
            &created.task.id,
            &created.run.id,
            None,
            "tool",
            "destructive",
            json!({}),
            &destructive,
            None,
        )
        .unwrap();
    let mut changed = destructive.clone();
    changed.command_hash = Some("hash-b".to_string());
    assert!(store
        .decide_approval(
            &approval.id,
            true,
            "test",
            None,
            Some(changed),
            "run",
            Some(future_ms()),
        )
        .is_err());
    // Tool card cannot widen to checkout scope.
    assert!(store
        .decide_approval(
            &approval.id,
            true,
            "test",
            None,
            Some(checkout_scope(&repo)),
            "checkout",
            Some(future_ms()),
        )
        .is_err());
    // Checkout card -> checkout grant persists task/run NULL.
    let prep = store
        .create_approval(
            &created.task.id,
            &created.run.id,
            None,
            "checkout",
            "existing_checkout_write",
            json!({}),
            &checkout_scope(&repo),
            None,
        )
        .unwrap();
    store
        .decide_approval(
            &prep.id,
            true,
            "test",
            None,
            Some(checkout_scope(&repo)),
            "checkout",
            Some(future_ms()),
        )
        .unwrap();
    let grants = store.list_grants(10).unwrap();
    assert_eq!(grants.len(), 1);
    assert!(grants[0].task_id.is_none() && grants[0].run_id.is_none());
}

#[test]
fn b4_resume_replay_before_guard_store_level() {
    let (_home, store) = open_store("home-resume-replay");
    let created = store
        .create_task(&store_req("x"), None, None, None)
        .unwrap();
    store
        .transition_run(&created.run.id, "interrupted", "kernel", "test", json!({}))
        .unwrap();
    let (run, replayed, seq) = store
        .queue_resume_run_with_options_seq(&created.run.id, Some("k1"), false, false)
        .unwrap();
    assert!(!replayed && seq.is_some());
    // Retry same key: replay, not guard conflict on live sibling.
    let (again, replayed, seq2) = store
        .queue_resume_run_with_options_seq(&created.run.id, Some("k1"), false, false)
        .unwrap();
    assert!(replayed);
    assert_eq!(again.id, run.id);
    assert_eq!(seq, seq2);
}

#[tokio::test]
async fn seam5_edit_test_turn_one_checkout_card_then_covered() {
    let home = temp_dir("home-edit-test");
    let repo = make_repo("repo-edit-test");
    let kernel = make_kernel(&home);
    let mut req = task_request("EDIT_TEST", &repo);
    req.workspace_mode = WorkspaceMode::ExistingCheckout;
    let created = kernel.create_task(&req, None).unwrap();
    wait_for_status(&kernel, &created.run.id, &["waiting_approval"]).await;
    let pending = kernel
        .owner_store()
        .pending_approval_for_run(&created.run.id)
        .unwrap()
        .expect("one checkout card");
    let requested: GrantScope = serde_json::from_str(&pending.requested_scope_json).unwrap();
    assert!(requested.is_checkout_scope(), "{requested:?}");
    assert!(requested.is_well_formed());
    kernel
        .decide_approval(
            &pending.id,
            true,
            "test",
            None,
            None,
            "checkout",
            Some(kernel::model::now_ms() + 86_400_000),
        )
        .unwrap();
    wait_for_status(
        &kernel,
        &created.run.id,
        &["succeeded_unverified", "completed"],
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(repo.join("out.txt")).unwrap(),
        "edited\n"
    );
    // Exactly one approval for the whole edit+test turn.
    let approvals = kernel.owner_store().list_approvals(None, 100).unwrap();
    assert_eq!(approvals.len(), 1, "{approvals:?}");
    // Next turn on same checkout: grant covers prep + tools.
    let created2 = kernel.create_task(&req, None).unwrap();
    wait_for_status(
        &kernel,
        &created2.run.id,
        &["succeeded_unverified", "completed"],
    )
    .await;
    assert_eq!(kernel.owner_store().list_approvals(None, 100).unwrap().len(), 1);
    // Destructive still prompts per action despite checkout grant.
    let mut req3 = task_request("SHELL:rm -rf out.txt", &repo);
    req3.workspace_mode = WorkspaceMode::ExistingCheckout;
    let created3 = kernel.create_task(&req3, None).unwrap();
    wait_for_status(&kernel, &created3.run.id, &["waiting_approval"]).await;
    let pending = kernel
        .owner_store()
        .pending_approval_for_run(&created3.run.id)
        .unwrap()
        .expect("destructive card");
    let requested: GrantScope = serde_json::from_str(&pending.requested_scope_json).unwrap();
    assert_eq!(requested.risk_class.as_deref(), Some("destructive"));
    assert!(requested.command_hash.is_some());
    kernel
        .decide_approval(&pending.id, false, "test", None, None, "once", None)
        .unwrap();
    wait_for_status(
        &kernel,
        &created3.run.id,
        &["succeeded_unverified", "completed"],
    )
    .await;
    assert!(repo.join("out.txt").exists());
    kernel.shutdown().await.unwrap();
}
