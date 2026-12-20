//! `harness task|runs|approval|kernel` commands (spec §8.2).
//! Mutations go through the local daemon so scheduler/cancel/
//! approval wakeups stay coherent; read-only inspection may open
//! the store directly with --direct. `runs` (not `run`) because
//! the existing interactive `harness run` command keeps its name.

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
        #[arg(long)]
        tier: Option<String>,
        #[arg(long)]
        provider: Option<String>,
        /// worktree (default) | read-only | existing
        #[arg(long, default_value = "worktree")]
        mode: String,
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
    },
    Resume {
        run_id: String,
        #[arg(long)]
        fresh_worktree: bool,
    },
    Message {
        run_id: String,
        message: String,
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
        /// once | run | task
        #[arg(long, default_value = "once")]
        scope: String,
        #[arg(long)]
        note: Option<String>,
    },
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
    std::env::var("HARNESS_TOKEN")
        .ok()
        .filter(|t| !t.is_empty())
}

async fn daemon_request(method: &str, path: &str, body: Option<Value>) -> anyhow::Result<Value> {
    let url = format!("{}{}", daemon_url(), path);
    let client = reqwest::Client::new();
    let mut req = match method {
        "POST" => client.post(&url),
        _ => client.get(&url),
    };
    if let Some(token) = daemon_token() {
        req = req.bearer_auth(token);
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
        anyhow::bail!("daemon returned {}: {}", status, value);
    }
    Ok(value)
}

fn print_json(value: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string())
    );
}

fn direct_store() -> anyhow::Result<kernel::KernelStore> {
    Ok(kernel::KernelStore::open(
        &kernel::store::resolve_state_home(),
        kernel::redact::Redactor::new(Vec::new()),
    )?)
}

pub async fn run_task_command(cmd: TaskCommands) -> anyhow::Result<()> {
    match cmd {
        TaskCommands::Create {
            repo,
            prompt,
            title,
            verify,
            tier,
            provider,
            mode,
        } => {
            let workspace_mode = match mode.as_str() {
                "worktree" => "worktree",
                "read-only" | "read_only" => "read_only_shared",
                "existing" => "existing_checkout",
                other => anyhow::bail!("unknown mode '{}' (worktree|read-only|existing)", other),
            };
            let verification: Vec<Value> = verify
                .iter()
                .map(|command| {
                    json!({
                        "name": command,
                        "command": command,
                        "required": true,
                    })
                })
                .collect();
            let body = json!({
                "title": title,
                "prompt": prompt,
                "source_kind": "cli",
                "repo_path": repo.display().to_string(),
                "workspace_mode": workspace_mode,
                "routing": {"minimum_tier": tier, "pinned_entry": provider},
                "verification": verification,
            });
            let value = daemon_request("POST", "/api/tasks", Some(body)).await?;
            print_json(&value);
        }
        TaskCommands::List { status, direct } => {
            if direct {
                let store = direct_store()?;
                let tasks = store.list_tasks(status.as_deref(), 100)?;
                print_json(&json!({"tasks": tasks}));
            } else {
                let path = match status {
                    Some(s) => format!("/api/tasks?status={}", s),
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
                print_json(&daemon_request("GET", &format!("/api/tasks/{}", task_id), None).await?);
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
                    Some(s) => format!("/api/runs?status={}", s),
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
                print_json(&daemon_request("GET", &format!("/api/runs/{}", run_id), None).await?);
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
                        &format!("/api/runs/{}/events?after_seq={}", run_id, seq),
                        None,
                    )
                    .await?;
                    value
                        .get("events")
                        .and_then(|e| e.as_array())
                        .cloned()
                        .unwrap_or_default()
                };
                let mut terminal = false;
                for event in &events {
                    seq = event.get("seq").and_then(|s| s.as_i64()).unwrap_or(seq);
                    println!("{}", event);
                    if matches!(
                        event.get("kind").and_then(|k| k.as_str()),
                        Some("run.finished") | Some("run.cancelled")
                    ) {
                        terminal = true;
                    }
                }
                if !follow || terminal {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        }
        RunCommands::Cancel { run_id } => {
            print_json(
                &daemon_request(
                    "POST",
                    &format!("/api/runs/{}/cancel", run_id),
                    Some(json!({})),
                )
                .await?,
            );
        }
        RunCommands::Resume {
            run_id,
            fresh_worktree,
        } => {
            print_json(
                &daemon_request(
                    "POST",
                    &format!("/api/runs/{}/resume", run_id),
                    Some(json!({"fresh_worktree": fresh_worktree})),
                )
                .await?,
            );
        }
        RunCommands::Message { run_id, message } => {
            print_json(
                &daemon_request(
                    "POST",
                    &format!("/api/runs/{}/message", run_id),
                    Some(json!({"message": message})),
                )
                .await?,
            );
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
                    &daemon_request("GET", &format!("/api/approvals?status={}", status), None)
                        .await?,
                );
            }
        }
        ApprovalCommands::Decide {
            approval_id,
            approve,
            deny,
            scope,
            note,
        } => {
            if !approve && !deny {
                anyhow::bail!("pass --approve or --deny");
            }
            print_json(
                &daemon_request(
                    "POST",
                    &format!("/api/approvals/{}/decision", approval_id),
                    Some(json!({
                        "decision": if approve { "approve" } else { "deny" },
                        "scope": scope,
                        "note": note,
                        "decided_by": "cli",
                    })),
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
                    "health": store.health_counts()?,
                    "expired_lease_runs": store.expired_lease_runs("")?
                        .iter().map(|r| &r.id).collect::<Vec<_>>(),
                    "waiting_approval_runs": store.waiting_approval_runs()?
                        .iter().map(|r| &r.id).collect::<Vec<_>>(),
                }));
            } else {
                let health = daemon_request("GET", "/api/kernel/health", None).await?;
                print_json(&json!({"dry_run": true, "health": health}));
            }
        }
    }
    Ok(())
}
