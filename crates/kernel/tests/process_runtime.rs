//! Process runtime tests (S1-11..S1-14, S1-20 env).

use kernel::model::*;
use kernel::process::{ProcessManager, SpawnSpec};
use kernel::store::KernelStore;
use kernel::Redactor;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("kernel-proc-{}-{}", label, uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn setup(label: &str) -> (KernelStore, ProcessManager, String, String, PathBuf) {
    let home = temp_dir(label);
    let store = KernelStore::open(&home, Redactor::default()).unwrap();
    let req = CreateTaskRequest {
        title: None,
        prompt: "proc".into(),
        source_kind: "http".into(),
        source_ref: None,
        repo_path: Some(home.display().to_string()),
        workspace_mode: WorkspaceMode::ExistingCheckout,
        base_ref: None,
        routing: serde_json::json!({}),
        budget: Budget::default(),
        verification: Vec::new(),
        priority: 0,
        grants: Vec::new(),
        seed_session_json: None,
        session_id: None,
    };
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
