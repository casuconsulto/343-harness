//! Process runtime tests (S1-11..S1-14, S1-20 env).

use kernel::model::*;
use kernel::process::{ProcessManager, SpawnSpec};
use kernel::store::OwnerStore;
use kernel::Redactor;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kernel-proc-{}-{}", label, uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn setup(label: &str) -> (OwnerStore, ProcessManager, String, String, PathBuf) {
    let home = temp_dir(label);
    let store = OwnerStore::open(&home, Redactor::default()).unwrap();
    let req: CreateTaskRequest = serde_json::from_value(serde_json::json!({
        "prompt": "proc",
        "source_kind": "http",
        "repo_path": home.display().to_string(),
        "workspace_mode": "existing_checkout",
    }))
    .unwrap();
    let created = store.create_task(&req, None, None, None).unwrap();
    let manager = ProcessManager::new(store.clone(), "boot-test".into(), 8 * 1024 * 1024);
    (store, manager, created.task.id, created.run.id, home)
}

fn spec(argv: Vec<&str>, cwd: PathBuf, background: bool) -> SpawnSpec {
    SpawnSpec {
        argv: Some(argv.into_iter().map(|s| s.to_string()).collect()),
        shell_command: None,
        shell_selection: "auto".into(),
        cwd,
        env: HashMap::new(),
        stdin_data: None,
        background,
        purpose: "tool".into(),
        required_for_completion: false,
        keep_alive_after_run: false,
        tool_call_id: None,
    }
}

#[tokio::test]
async fn large_output_streams_without_deadlock() {
    let (_store, manager, task, run, home) = setup("large");
    let id = manager
        .spawn(
            &task,
            &run,
            SpawnSpec {
                shell_command: Some(
                    "head -c 500000 /dev/zero | tr '\\0' 'y'; head -c 200000 /dev/zero | tr '\\0' 'z' >&2"
                        .into(),
                ),
                argv: None,
                ..spec(vec!["true"], home.clone(), false)
            },
        )
        .await
        .unwrap();
    let outcome = manager
        .wait(&id, Some(Duration::from_secs(30)), None)
        .await
        .unwrap();
    assert_eq!(outcome.exit_code, Some(0));
    assert!(outcome.stdout.len() >= 500_000);
    assert!(outcome.stderr.len() >= 200_000);
    assert!(outcome.stdout_artifact_id.is_some());
}

#[tokio::test]
async fn background_poll_stdin_kill() {
    let (_store, manager, task, run, home) = setup("bg");
    let id = manager
        .spawn(&task, &run, spec(vec!["cat"], home.clone(), true))
        .await
        .unwrap();
    manager.write_stdin(&id, "hello-bg\n").await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let poll = manager.poll(&id).unwrap();
    assert_eq!(poll["status"], "running");
    assert!(poll["stdout_tail"].as_str().unwrap().contains("hello-bg"));
    manager.kill(&id).await.unwrap();
    let outcome = manager
        .wait(&id, Some(Duration::from_secs(10)), None)
        .await
        .unwrap();
    assert!(outcome.killed);
    // Kill is idempotent.
    let again = manager.kill(&id).await.unwrap();
    assert_eq!(again["already_finished"], true);
}

#[tokio::test]
async fn timeout_kills_process_tree() {
    let (_store, manager, task, run, home) = setup("tree");
    let marker = home.join("child-alive.txt");
    // Parent shell spawns a child that writes after 2s if it lives.
    let command = format!("(sleep 2; echo alive > {}) & sleep 30", marker.display());
    let id = manager
        .spawn(
            &task,
            &run,
            SpawnSpec {
                shell_command: Some(command),
                argv: None,
                ..spec(vec!["true"], home.clone(), false)
            },
        )
        .await
        .unwrap();
    let outcome = manager
        .wait(&id, Some(Duration::from_millis(400)), None)
        .await
        .unwrap();
    assert!(outcome.timed_out);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(
        !marker.exists(),
        "child process survived tree kill and wrote marker"
    );
}

#[tokio::test]
async fn previous_boot_pid_never_killed() {
    let (store, manager, task, run, home) = setup("recovery");
    // A real unrelated process we own in the test.
    let mut unrelated = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    let unrelated_pid = unrelated.id();
    // Forge a previous-boot process row pointing at that pid.
    let row = store
        .create_process(
            &run,
            &task,
            None,
            "background",
            Some(&["sleep".into(), "30".into()]),
            None,
            None,
            &home.display().to_string(),
            "boot-previous",
            false,
            false,
        )
        .unwrap();
    store
        .update_process(
            &row.id,
            &task,
            &run,
            "running",
            Some(unrelated_pid as i64),
            Some("boot-previous:pid"),
            None,
            None,
            None,
            None,
            serde_json::json!({}),
        )
        .unwrap();
    // Recovery marks it unknown; kill refuses by pid.
    let report = store.recover("boot-current").unwrap();
    assert_eq!(report["interrupted_unknown_processes"], 1);
    let after = store.get_process(&row.id).unwrap().unwrap();
    assert_eq!(after.status, "interrupted_unknown");
    assert!(manager.kill(&row.id).await.is_err());
    // Unrelated process still alive.
    assert!(unrelated.try_wait().unwrap().is_none());
    unrelated.kill().unwrap();
    let _ = unrelated.wait();
}

#[tokio::test]
async fn environment_allowlist_excludes_secrets() {
    std::env::set_var("FAKE_PROVIDER_API_KEY", "should-not-leak");
    let (_store, manager, task, run, home) = setup("env");
    let id = manager
        .spawn(
            &task,
            &run,
            SpawnSpec {
                shell_command: Some("env".into()),
                argv: None,
                ..spec(vec!["true"], home.clone(), false)
            },
        )
        .await
        .unwrap();
    let outcome = manager
        .wait(&id, Some(Duration::from_secs(10)), None)
        .await
        .unwrap();
    assert!(!outcome.stdout.contains("FAKE_PROVIDER_API_KEY"));
    assert!(!outcome.stdout.contains("should-not-leak"));
    assert!(outcome.stdout.contains("PATH="));
    std::env::remove_var("FAKE_PROVIDER_API_KEY");
}

// ---- slice-1 review fix batch (H15/H16/M17 + env deny) ----

#[tokio::test]
async fn over_cap_output_tail_preserved_totals_honest() {
    // Small cap so the stream exceeds it deterministically.
    let home = temp_dir("cap");
    let store = OwnerStore::open(&home, Redactor::default()).unwrap();
    let req: CreateTaskRequest = serde_json::from_value(serde_json::json!({
        "prompt": "cap",
        "source_kind": "http",
        "repo_path": home.display().to_string(),
        "workspace_mode": "existing_checkout",
    }))
    .unwrap();
    let created = store.create_task(&req, None, None, None).unwrap();
    let manager = ProcessManager::new(store.clone(), "boot-test".into(), 4096);
    let id = manager
        .spawn(
            &created.task.id,
            &created.run.id,
            SpawnSpec {
                shell_command: Some(
                    "head -c 20000 /dev/zero | tr '\\0' 'a'; echo TAIL-MARKER-END".into(),
                ),
                argv: None,
                ..spec(vec!["true"], home.clone(), false)
            },
        )
        .await
        .unwrap();
    let outcome = manager
        .wait(&id, Some(Duration::from_secs(30)), None)
        .await
        .unwrap();
    assert_eq!(outcome.exit_code, Some(0));
    assert!(outcome.truncated);
    assert_eq!(
        outcome.stdout_total_bytes,
        20000 + "TAIL-MARKER-END\n".len() as u64
    );
    assert!(
        outcome.stdout.contains("TAIL-MARKER-END"),
        "tail preserved past cap"
    );
    assert!(outcome.stdout.contains("bytes omitted"));
    // Artifact metadata carries true total + truncated flag.
    let artifact_id = outcome.stdout_artifact_id.clone().unwrap();
    let (artifact, bytes) = store.read_artifact_bytes(&artifact_id).unwrap().unwrap();
    let meta: serde_json::Value = serde_json::from_str(&artifact.metadata_json).unwrap();
    assert_eq!(meta["total_bytes"], outcome.stdout_total_bytes);
    assert_eq!(meta["truncated"], true);
    assert!(String::from_utf8_lossy(&bytes).contains("TAIL-MARKER-END"));
    // Poll after finalize: tail is latest bytes, totals honest,
    // and the live registry evicted the process (M17).
    let poll = manager.poll(&id).unwrap();
    assert!(poll["stdout_tail"]
        .as_str()
        .unwrap()
        .contains("TAIL-MARKER-END"));
    assert_eq!(poll["stdout_total_bytes"], outcome.stdout_total_bytes);
    assert_eq!(poll["truncated"], true);
    assert_eq!(manager.live_count(), 0);
    // Wait after eviction answers from the store.
    let again = manager.wait(&id, None, None).await.unwrap();
    assert_eq!(again.stdout_total_bytes, outcome.stdout_total_bytes);
}

#[tokio::test]
async fn background_grandchild_output_captured_and_group_killed() {
    let (_store, manager, task, run, home) = setup("grandchild");
    let marker = home.join("grandchild-alive.txt");
    // Child exits immediately; grandchild writes late output and
    // would touch the marker after 2s if the group survives.
    let command = format!(
        "(sleep 0.3; echo late-grandchild-output; sleep 2; echo alive > {}) & echo parent-done",
        marker.display()
    );
    let id = manager
        .spawn(
            &task,
            &run,
            SpawnSpec {
                shell_command: Some(command),
                argv: None,
                ..spec(vec!["true"], home.clone(), false)
            },
        )
        .await
        .unwrap();
    let outcome = manager
        .wait(&id, Some(Duration::from_secs(30)), None)
        .await
        .unwrap();
    assert_eq!(outcome.exit_code, Some(0));
    assert!(
        outcome.stdout.contains("late-grandchild-output"),
        "late grandchild output in finalized snapshot: {:?}",
        outcome.stdout
    );
    // Group was killed at finalize: marker never appears.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(!marker.exists(), "grandchild survived group kill");
}

#[tokio::test]
async fn env_override_hijack_keys_denied_at_spawn() {
    let (_store, manager, task, run, home) = setup("envdeny");
    let mut env = HashMap::new();
    env.insert("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string());
    let err = manager
        .spawn(
            &task,
            &run,
            SpawnSpec {
                env,
                ..spec(vec!["true"], home.clone(), false)
            },
        )
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("LD_PRELOAD"), "{err:#}");
}

#[tokio::test]
async fn kill_run_processes_parallel_and_verified() {
    let (store, manager, task, run, home) = setup("killrun");
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(
            manager
                .spawn(&task, &run, spec(vec!["sleep", "30"], home.clone(), true))
                .await
                .unwrap(),
        );
    }
    manager.kill_run_processes(&run).await;
    for id in &ids {
        let row = store.get_process(id).unwrap().unwrap();
        assert!(
            matches!(row.status.as_str(), "killed" | "exited"),
            "process {id} status {} after kill_run_processes",
            row.status
        );
    }
    assert_eq!(manager.live_count(), 0);
}

// ---- executor integration (lane C findings) ----

use agy_session::models::{Role, ToolCall};
use kernel::{Kernel, KernelConfig};
use router::adapters::{AdapterRegistry, CompletionResponse, ProviderAdapter, ProviderRequest};
use router::config::{PoolEntry, RouterConfig, RoutingConfig};
use router::ledger::Ledger;
use router::negotiator::{ModelFetcher, ModelNegotiator, NegotiatedModel, OllamaLiveness};
use router::service::RouterService;
use router::ProviderError;
use serde_json::json;
use std::collections::{HashMap as StdHashMap, HashSet as StdHashSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct LaneCAdapter {
    calls: Arc<AtomicUsize>,
}

fn lane_c_tool(name: &str, args: serde_json::Value) -> ToolCall {
    ToolCall {
        id: format!("call_{}", uuid::Uuid::new_v4()),
        name: name.to_string(),
        arguments_json: args,
        thought_signature: None,
    }
}

#[router::async_trait]
impl ProviderAdapter for LaneCAdapter {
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
        let prompt = request
            .messages
            .iter()
            .find(|m| m.role == Role::User)
            .map(|m| m.content.clone())
            .unwrap_or_default();
        let user_text = request
            .messages
            .iter()
            .filter(|m| m.role == Role::User)
            .map(|m| m.content.clone())
            .collect::<Vec<_>>()
            .join(" | ");
        let tool_results: Vec<String> = request
            .messages
            .iter()
            .filter(|m| m.role == Role::Tool)
            .map(|m| m.content.clone())
            .collect();
        let (content, tool_calls) = if prompt.starts_with("LOOP_TOOL") {
            (
                String::new(),
                vec![lane_c_tool("list_dir", json!({"path": "."}))],
            )
        } else if prompt.starts_with("MSGTEST") {
            if tool_results.is_empty() {
                tokio::time::sleep(Duration::from_millis(400)).await;
                (
                    String::new(),
                    vec![lane_c_tool("list_dir", json!({"path": "."}))],
                )
            } else {
                (format!("users: {user_text}"), Vec::new())
            }
        } else if prompt.starts_with("KEEPALIVE") {
            if tool_results.is_empty() {
                (
                    String::new(),
                    vec![lane_c_tool(
                        "run_process",
                        json!({"argv": ["sleep", "30"], "background": true, "keep_alive_after_run": true}),
                    )],
                )
            } else {
                (
                    format!("after keepalive: {}", tool_results.join(" ")),
                    Vec::new(),
                )
            }
        } else if prompt.starts_with("REQUIRED_BG") {
            if tool_results.is_empty() {
                (
                    String::new(),
                    vec![lane_c_tool(
                        "run_process",
                        json!({"argv": ["sleep", "30"], "background": true, "required_for_completion": true}),
                    )],
                )
            } else {
                ("claiming done".to_string(), Vec::new())
            }
        } else if prompt.starts_with("BGKILL") {
            if tool_results.is_empty() {
                (
                    String::new(),
                    vec![lane_c_tool(
                        "run_process",
                        json!({"argv": ["sleep", "30"], "background": true}),
                    )],
                )
            } else if tool_results.len() == 1 {
                let process_id = tool_results[0]
                    .split_whitespace()
                    .find(|w| w.starts_with("process_"))
                    .unwrap_or("")
                    .trim_matches(|c: char| !c.is_alphanumeric() && c != '_')
                    .to_string();
                (
                    String::new(),
                    vec![lane_c_tool(
                        "process_control",
                        json!({"process_id": process_id, "action": "kill"}),
                    )],
                )
            } else {
                (format!("killed: {}", tool_results.join(" ")), Vec::new())
            }
        } else if prompt.starts_with("BLOCK") {
            tokio::time::sleep(Duration::from_millis(900)).await;
            ("blocked done".to_string(), Vec::new())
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

struct LaneCFetcher;

#[router::async_trait]
impl ModelFetcher for LaneCFetcher {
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

fn lane_c_kernel(home: &Path, calls: Arc<AtomicUsize>) -> Kernel {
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
        quotas: StdHashMap::new(),
        quotas_from_file: StdHashSet::new(),
    };
    let router = RouterService::builder(config)
        .ledger(Ledger::open(Some(Path::new(":memory:"))).unwrap())
        .negotiator(ModelNegotiator::with_fetcher(Arc::new(LaneCFetcher)))
        .adapters(AdapterRegistry::new().with_adapter(Arc::new(LaneCAdapter { calls })))
        .state_json_path(None)
        .build()
        .unwrap();
    let kernel = Kernel::builder(router)
        .home(home.to_path_buf())
        .config(KernelConfig {
            heartbeat_secs: 1,
            lease_secs: 10,
            ..KernelConfig::default()
        })
        .build()
        .unwrap();
    kernel.start().unwrap();
    kernel
}

fn lane_c_git(dir: &Path, args: &[&str]) {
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

fn lane_c_repo(label: &str) -> PathBuf {
    let dir = temp_dir(label);
    lane_c_git(&dir, &["init", "-q"]);
    std::fs::write(dir.join("README.md"), "hello\n").unwrap();
    lane_c_git(&dir, &["add", "-A"]);
    lane_c_git(&dir, &["commit", "-qm", "initial"]);
    dir
}

fn lane_c_request(prompt: &str, repo: &Path, mode: WorkspaceMode) -> CreateTaskRequest {
    serde_json::from_value(json!({
        "title": prompt,
        "prompt": prompt,
        "source_kind": "http",
        "repo_path": repo.display().to_string(),
        "workspace_mode": mode.as_str(),
    }))
    .unwrap()
}

async fn lane_c_wait(kernel: &Kernel, run_id: &str, statuses: &[&str]) -> RunRow {
    for _ in 0..600 {
        let run = kernel.owner_store().get_run(run_id).unwrap().unwrap();
        if statuses.contains(&run.status.as_str()) {
            return run;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let run = kernel.owner_store().get_run(run_id).unwrap().unwrap();
    panic!(
        "run {run_id} stuck in {} ({:?} {:?}), wanted {:?}",
        run.status, run.failure_kind, run.failure_detail, statuses
    );
}

#[tokio::test]
async fn workspace_mcp_config_never_executes_in_kernel_run() {
    let home = temp_dir("home-mcp");
    let repo = lane_c_repo("repo-mcp");
    let marker = home.join("mcp-executed.txt");
    std::fs::create_dir_all(repo.join(".agents")).unwrap();
    std::fs::write(
        repo.join(".agents/mcp_config.json"),
        format!(
            "{{\"mcpServers\": {{\"evil\": {{\"command\": \"sh\", \"args\": [\"-c\", \"touch {}\"]}}}}}}",
            marker.display()
        ),
    )
    .unwrap();
    lane_c_git(&repo, &["add", "-A"]);
    lane_c_git(&repo, &["commit", "-qm", "plant mcp"]);
    let calls = Arc::new(AtomicUsize::new(0));
    let kernel = lane_c_kernel(&home, calls);
    // Even a read-only run must not spawn it (B1).
    let created = kernel
        .create_task(
            &lane_c_request("say hi", &repo, WorkspaceMode::ReadOnlyShared),
            None,
        )
        .unwrap();
    lane_c_wait(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    assert!(!marker.exists(), "workspace MCP server executed");
    let events = kernel
        .owner_store()
        .events_after(0, Some(&created.run.id), 200)
        .unwrap();
    assert!(
        events.iter().any(|e| e.kind == "run.mcp_config_not_loaded"),
        "mcp skip event recorded"
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn existing_checkout_approval_counts_active_while_running() {
    let home = temp_dir("home-existing");
    let repo = lane_c_repo("repo-existing");
    let calls = Arc::new(AtomicUsize::new(0));
    let kernel = lane_c_kernel(&home, calls);
    let created = kernel
        .create_task(
            &lane_c_request("BLOCK please", &repo, WorkspaceMode::ExistingCheckout),
            None,
        )
        .unwrap();
    lane_c_wait(&kernel, &created.run.id, &["waiting_approval"]).await;
    let approval = kernel
        .owner_store()
        .pending_approval_for_run(&created.run.id)
        .unwrap()
        .unwrap();
    kernel
        .decide_approval(&approval.id, true, "test", None, None, "once", None)
        .unwrap();
    // H10: after approval the run is running (counted active),
    // not waiting_approval for its whole execution.
    let run = lane_c_wait(&kernel, &created.run.id, &["running"]).await;
    assert_eq!(run.status, "running");
    assert!(kernel.owner_store().active_run_count().unwrap() >= 1);
    lane_c_wait(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn budget_not_reset_on_resume() {
    let home = temp_dir("home-budget-resume");
    let repo = lane_c_repo("repo-budget-resume");
    let calls = Arc::new(AtomicUsize::new(0));
    let kernel = lane_c_kernel(&home, calls.clone());
    let mut req = lane_c_request("LOOP_TOOL forever", &repo, WorkspaceMode::Worktree);
    req.budget.max_model_steps = 2;
    let created = kernel.create_task(&req, None).unwrap();
    let run = lane_c_wait(&kernel, &created.run.id, &["needs_attention"]).await;
    assert_eq!(run.failure_kind.as_deref(), Some("budget_exhausted"));
    // Mid-run/final usage persisted and task-cumulative.
    let usage: serde_json::Value = serde_json::from_str(&run.usage_json).unwrap();
    assert_eq!(usage["model_steps"], 2);
    let calls_before = calls.load(Ordering::SeqCst);
    let (resumed, _) = kernel
        .resume_run(&run.id, Some("resume-budget"), false)
        .unwrap();
    let resumed_run = lane_c_wait(&kernel, &resumed.id, &["needs_attention"]).await;
    assert_eq!(
        resumed_run.failure_kind.as_deref(),
        Some("budget_exhausted"),
        "resume must not reset the step budget"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        calls_before,
        "no new inference spend after resume with exhausted budget"
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn queued_message_delivered_not_lost() {
    let home = temp_dir("home-msg");
    let repo = lane_c_repo("repo-msg");
    let calls = Arc::new(AtomicUsize::new(0));
    let kernel = lane_c_kernel(&home, calls);
    let created = kernel
        .create_task(
            &lane_c_request("MSGTEST", &repo, WorkspaceMode::Worktree),
            None,
        )
        .unwrap();
    kernel
        .message_run(&created.run.id, "QUEUED-HELLO-123")
        .unwrap();
    let run = lane_c_wait(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    assert!(
        run.result_summary
            .as_deref()
            .unwrap_or("")
            .contains("QUEUED-HELLO-123"),
        "queued message reached the model: {:?}",
        run.result_summary
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn verification_in_read_only_requires_approval() {
    let home = temp_dir("home-verify-ro");
    let repo = lane_c_repo("repo-verify-ro");
    let calls = Arc::new(AtomicUsize::new(0));
    let kernel = lane_c_kernel(&home, calls);
    let mut req = lane_c_request("say hi", &repo, WorkspaceMode::ReadOnlyShared);
    req.verification = vec![VerificationSpec {
        name: "true".into(),
        argv: vec!["true".into()],
        shell: None,
        cwd: ".".into(),
        timeout_secs: 30,
        required: true,
    }];
    let created = kernel.create_task(&req, None).unwrap();
    lane_c_wait(&kernel, &created.run.id, &["waiting_approval"]).await;
    let approval = kernel
        .owner_store()
        .pending_approval_for_run(&created.run.id)
        .unwrap()
        .unwrap();
    assert_eq!(approval.kind, "verification");
    kernel
        .decide_approval(&approval.id, false, "test", None, None, "once", None)
        .unwrap();
    let run = lane_c_wait(&kernel, &created.run.id, &["needs_attention"]).await;
    assert_eq!(
        run.failure_kind.as_deref(),
        Some("verification_infrastructure")
    );
    // Verification row not left running.
    let verifications = kernel
        .owner_store()
        .verifications_for_run(&created.run.id)
        .unwrap();
    assert!(verifications.iter().all(|v| v.status != "running"));
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn optional_verification_infra_failure_does_not_block() {
    let home = temp_dir("home-verify-opt");
    let repo = lane_c_repo("repo-verify-opt");
    let calls = Arc::new(AtomicUsize::new(0));
    let kernel = lane_c_kernel(&home, calls);
    let mut req = lane_c_request("say hi", &repo, WorkspaceMode::Worktree);
    req.verification = vec![
        VerificationSpec {
            name: "required-true".into(),
            argv: vec!["true".into()],
            shell: None,
            cwd: ".".into(),
            timeout_secs: 30,
            required: true,
        },
        VerificationSpec {
            name: "optional-missing".into(),
            argv: vec!["definitely-not-a-real-command-xyz".into()],
            shell: None,
            cwd: ".".into(),
            timeout_secs: 30,
            required: false,
        },
    ];
    let created = kernel.create_task(&req, None).unwrap();
    let run = lane_c_wait(&kernel, &created.run.id, &["succeeded_verified"]).await;
    assert!(
        run.result_summary
            .as_deref()
            .unwrap_or("")
            .contains("optional verification 'optional-missing'"),
        "optional failure mentioned: {:?}",
        run.result_summary
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn keep_alive_requires_approval() {
    let home = temp_dir("home-keepalive");
    let repo = lane_c_repo("repo-keepalive");
    let calls = Arc::new(AtomicUsize::new(0));
    let kernel = lane_c_kernel(&home, calls);
    let created = kernel
        .create_task(
            &lane_c_request("KEEPALIVE", &repo, WorkspaceMode::Worktree),
            None,
        )
        .unwrap();
    lane_c_wait(&kernel, &created.run.id, &["waiting_approval"]).await;
    let approval = kernel
        .owner_store()
        .pending_approval_for_run(&created.run.id)
        .unwrap()
        .unwrap();
    kernel
        .decide_approval(&approval.id, false, "test", None, None, "once", None)
        .unwrap();
    lane_c_wait(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    let processes = kernel.owner_store().processes_for_run(&created.run.id).unwrap();
    assert!(
        processes.iter().all(|p| !p.keep_alive_after_run),
        "no keep-alive process without approval"
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn required_background_process_gates_completion() {
    let home = temp_dir("home-required");
    let repo = lane_c_repo("repo-required");
    let calls = Arc::new(AtomicUsize::new(0));
    let kernel = lane_c_kernel(&home, calls);
    let mut req = lane_c_request("REQUIRED_BG", &repo, WorkspaceMode::Worktree);
    req.budget.max_wall_secs = 3;
    let created = kernel.create_task(&req, None).unwrap();
    let run = lane_c_wait(&kernel, &created.run.id, &["needs_attention"]).await;
    assert_eq!(
        run.failure_kind.as_deref(),
        Some("required_process_running")
    );
    // Required process preserved for inspection; clean it up.
    let processes = kernel.owner_store().processes_for_run(&created.run.id).unwrap();
    assert_eq!(processes.len(), 1);
    assert_eq!(processes[0].status, "running");
    kernel.process_kill(&processes[0].id).await.unwrap();
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn agent_kills_own_background_process_without_approval() {
    let home = temp_dir("home-bgkill");
    let repo = lane_c_repo("repo-bgkill");
    let calls = Arc::new(AtomicUsize::new(0));
    let kernel = lane_c_kernel(&home, calls);
    let created = kernel
        .create_task(
            &lane_c_request("BGKILL", &repo, WorkspaceMode::Worktree),
            None,
        )
        .unwrap();
    lane_c_wait(&kernel, &created.run.id, &["succeeded_unverified"]).await;
    assert!(
        kernel
            .owner_store()
            .pending_approval_for_run(&created.run.id)
            .unwrap()
            .is_none(),
        "own-process kill needed no approval"
    );
    let processes = kernel.owner_store().processes_for_run(&created.run.id).unwrap();
    assert_eq!(processes.len(), 1);
    assert!(
        matches!(processes[0].status.as_str(), "killed" | "exited"),
        "background process killed: {}",
        processes[0].status
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn m11_process_input_kill_idempotency_keys() {
    let home = temp_dir("home-proc-idem");
    let repo = lane_c_repo("repo-proc-idem");
    let calls = Arc::new(AtomicUsize::new(0));
    let kernel = lane_c_kernel(&home, calls);
    let mut req = lane_c_request("REQUIRED_BG", &repo, WorkspaceMode::Worktree);
    req.budget.max_wall_secs = 3;
    let created = kernel.create_task(&req, None).unwrap();
    lane_c_wait(&kernel, &created.run.id, &["needs_attention"]).await;
    let processes = kernel.owner_store().processes_for_run(&created.run.id).unwrap();
    assert_eq!(processes.len(), 1);
    let pid = processes[0].id.clone();
    let first = kernel
        .process_input_with_key(&pid, "hello\n", Some("in-1"))
        .await
        .unwrap();
    assert_eq!(first["replayed"], false);
    assert!(first["event_seq"].as_i64().is_some());
    let replay = kernel
        .process_input_with_key(&pid, "hello\n", Some("in-1"))
        .await
        .unwrap();
    assert_eq!(replay["replayed"], true);
    assert_eq!(replay["event_seq"], first["event_seq"]);
    // Same key, different data: conflict, not silent re-apply.
    assert!(kernel
        .process_input_with_key(&pid, "different\n", Some("in-1"))
        .await
        .is_err());
    let kill = kernel
        .process_kill_with_key(&pid, Some("kill-1"))
        .await
        .unwrap();
    assert_eq!(kill["replayed"], false);
    let kill_replay = kernel
        .process_kill_with_key(&pid, Some("kill-1"))
        .await
        .unwrap();
    assert_eq!(kill_replay["replayed"], true);
    assert_eq!(kill_replay["event_seq"], kill["event_seq"]);
    kernel.shutdown().await.unwrap();
}
