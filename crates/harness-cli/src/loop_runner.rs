use crate::engine::{run_turn, AgentEvent, ApprovalDecision, TurnOptions};
use crate::ui::{print_ledger_summary, print_pool_status};
use agy_session::discovery::list_agy_sessions;
use agy_session::importer::import_agy_session;
use agy_session::models::CanonicalSession;
use agy_session::storage::{load_session, save_session_redacted};
use colored::*;
use router::compactor::compact_session_if_needed;
use router::service::{CancelToken, RouterService};
use std::io::{self, Write};
use tokio::sync::mpsc;
use tools::registry::ToolRegistry;

pub async fn run_interactive_loop(
    mut session: CanonicalSession,
    router: RouterService,
    registry: ToolRegistry,
    initial_prompt: Option<String>,
    initial_provider: Option<String>,
) -> anyhow::Result<()> {
    println!(
        "\n{} {}",
        "Session:".bold(),
        session.session_id.bright_cyan()
    );
    println!(
        "{} {}",
        "Workspace:".bold(),
        session.workspace_root.display()
    );
    println!(
        "{} {}\n",
        "System rules loaded:".bold(),
        session.system_prompt.lines().count()
    );

    println!(
        "Type your instructions below (use @path/to/file to attach files).\nCommands: /provider <name>, /status, /ledger, /quota, /plan, /sessions, /resume <id>, /compact, /skills, /exit\n"
    );

    let mut next_prompt = initial_prompt;
    // Session-local provider pin: /provider affects only this loop.
    let mut pinned_entry: Option<String> = initial_provider;

    loop {
        let input = if let Some(p) = next_prompt.take() {
            p
        } else {
            let active_provider = pinned_entry.as_deref().unwrap_or("auto-pool");
            print!(
                "{}[{}]> ",
                "harness".bright_green().bold(),
                active_provider.bright_yellow()
            );
            io::stdout().flush()?;

            let mut line = String::new();
            if io::stdin().read_line(&mut line)? == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            trimmed.to_string()
        };

        // Handle slash commands
        if input.starts_with('/') {
            let parts: Vec<&str> = input.split_whitespace().collect();
            match parts[0] {
                "/exit" | "/quit" => {
                    let _ =
                        save_session_redacted(&session, &|text| router.ledger().redact_text(text));
                    println!("Exiting session. State saved.");
                    break;
                }
                "/status" => {
                    print_pool_status(
                        router.config(),
                        &router.health_snapshot(),
                        pinned_entry.as_deref(),
                    );
                    print_ledger_summary(router.ledger());
                    continue;
                }
                "/ledger" => {
                    print_ledger_summary(router.ledger());
                    continue;
                }
                "/quota" => {
                    let readiness = router.provider_readiness();
                    let statuses = router.ledger().quota_statuses(&readiness);
                    println!("\n{}", "--- Provider Quotas & Rotation ---".bold());
                    for st in statuses {
                        let flag = if st.paused {
                            "[PAUSED]".yellow()
                        } else if st.cooling_down {
                            format!("[COOLDOWN {}s]", st.cooldown_remaining_secs).red()
                        } else if st.exhausted {
                            "[EXHAUSTED]".red()
                        } else if st.in_rotation {
                            "[READY]".green()
                        } else {
                            "[UNCONFIGURED]".dimmed()
                        };
                        let tok_pct = st
                            .pct_tokens
                            .map(|p| format!(" ({:.1}%)", p))
                            .unwrap_or_default();
                        println!(
                            "  {:<22} {:<16} tokens: {}/{}{}  reqs: {}/{}",
                            st.provider.bright_white(),
                            flag,
                            st.daily_tokens,
                            st.token_quota,
                            tok_pct,
                            st.daily_requests,
                            st.request_quota
                        );
                    }
                    println!();
                    continue;
                }
                "/plan" => {
                    if session.plan_state.checklist.is_empty() {
                        println!("No active plan steps yet.");
                    } else {
                        println!("\n{}", "--- Active Plan Checklist ---".bold());
                        for step in &session.plan_state.checklist {
                            println!("  {}", step);
                        }
                        if !session.plan_state.touched_files.is_empty() {
                            let names: Vec<String> = session
                                .plan_state
                                .touched_files
                                .iter()
                                .map(|p| p.display().to_string())
                                .collect();
                            println!("  Touched files: {}", names.join(", "));
                        }
                        println!();
                    }
                    continue;
                }
                "/sessions" => {
                    let sessions = list_agy_sessions(Some(&session.workspace_root));
                    println!("\nFound {} sessions (showing top 10):", sessions.len());
                    for s in sessions.into_iter().take(10) {
                        let preview = s.title.or(s.preview).unwrap_or_default();
                        println!(
                            "  {} [{:?}] ({} msgs) {}",
                            s.session_id.bright_cyan(),
                            s.kind,
                            s.message_count,
                            preview.dimmed()
                        );
                    }
                    println!();
                    continue;
                }
                "/resume" => {
                    if let Some(target_id) = parts.get(1) {
                        let _ = save_session_redacted(&session, &|text| {
                            router.ledger().redact_text(text)
                        });
                        let ws = session.workspace_root.clone();
                        match load_session(&ws, target_id)
                            .or_else(|_| import_agy_session(target_id, &ws))
                        {
                            Ok(loaded) => {
                                let _ = save_session_redacted(&loaded, &|text| {
                                    router.ledger().redact_text(text)
                                });
                                println!(
                                    "Switched to session {} ({} messages).",
                                    loaded.session_id.bright_cyan(),
                                    loaded.messages.len()
                                );
                                session = loaded;
                            }
                            Err(e) => println!("{} {}", "[Error]".red(), e),
                        }
                    } else {
                        println!("Usage: /resume <session_id>");
                    }
                    continue;
                }
                "/provider" => {
                    if parts.len() > 1 {
                        let name = parts[1];
                        if router.config().pool.iter().any(|e| e.name == name) {
                            pinned_entry = Some(name.to_string());
                            println!("Pinned active provider to: {}", name.bright_green());
                        } else {
                            println!("Provider '{}' not found in config pool.", name.red());
                        }
                    } else {
                        pinned_entry = None;
                        println!("Reset provider to automatic pool priority.");
                    }
                    continue;
                }
                "/compact" => {
                    println!("Forcing context compaction...");
                    let compacted = compact_session_if_needed(
                        &mut session,
                        128000,
                        &router.config().routing,
                        router.ollama_router(),
                    )
                    .await;
                    if compacted {
                        println!("{}", "Session successfully compacted.".green());
                        let _ = save_session_redacted(&session, &|text| {
                            router.ledger().redact_text(text)
                        });
                    } else {
                        println!("Session history does not require compaction.");
                    }
                    continue;
                }
                "/skills" => {
                    println!("\nLoaded Skills ({}):", session.active_skills.len());
                    for skill in &session.active_skills {
                        println!("  - {}: {}", skill.name.bold(), skill.description);
                    }
                    println!();
                    continue;
                }
                _ => {
                    println!(
                        "Unknown command: {}. Available: /provider, /status, /ledger, /quota, /plan, /sessions, /resume, /compact, /skills, /exit",
                        parts[0]
                    );
                    continue;
                }
            }
        }

        // Run turn via shared event-driven AgentEngine
        let (tx, mut rx) = mpsc::unbounded_channel::<AgentEvent>();
        let cancel = CancelToken::new();

        let printer = tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                match ev {
                    AgentEvent::ContextAttached { files } => {
                        println!("{} {}", "[Attached]".cyan(), files.join(", "));
                    }
                    AgentEvent::Thinking { provider_hint, .. } => {
                        print!("{}", format!("Thinking ({})... ", provider_hint).dimmed());
                        let _ = io::stdout().flush();
                    }
                    AgentEvent::FocusUpdated { focus } => {
                        println!("\n{} {}", "[Focus]".bright_magenta(), focus);
                    }
                    AgentEvent::PlanUpdated { steps } => {
                        println!("\n{}", "[Plan Updated]".bright_cyan());
                        for s in steps {
                            let icon = match s.status.as_str() {
                                "done" => "[x]".green(),
                                "in_progress" => "[>]".yellow(),
                                "failed" => "[!]".red(),
                                "skipped" => "[-]".dimmed(),
                                _ => "[ ]".white(),
                            };
                            println!("  {} {}", icon, s.title);
                        }
                    }
                    AgentEvent::AssistantMessage { provider, content } => {
                        print!("\r                                        \r");
                        println!(
                            "\n{}:\n{}",
                            format!("[{}]", provider).bright_blue(),
                            content
                        );
                    }
                    AgentEvent::ToolProposed {
                        name,
                        summary,
                        diff_preview,
                        needs_approval,
                        ..
                    } => {
                        print!("\r                                        \r");
                        if !needs_approval {
                            println!(
                                "{} {} ({})",
                                "[Tool]".bright_magenta(),
                                name.bold(),
                                summary.dimmed()
                            );
                        }
                        if let Some(diff) = diff_preview {
                            if !needs_approval {
                                println!("{}", diff.dimmed());
                            }
                        }
                    }
                    AgentEvent::ToolCompleted {
                        success,
                        output_preview,
                        ..
                    } => {
                        let first_line = output_preview.lines().next().unwrap_or("");
                        if success {
                            println!("   {} {}", "[OK]".green(), first_line.dimmed());
                        } else {
                            println!("   {} {}", "[Failed]".red(), first_line);
                        }
                    }
                    AgentEvent::SessionSaved { filename } => {
                        println!("{}", format!("[State saved to {:?}]", filename).dimmed());
                    }
                    AgentEvent::Error { message } => {
                        print!("\r                                        \r");
                        println!("{} {}", "[Error]".red().bold(), message);
                    }
                    AgentEvent::TurnFinished { cancelled } => {
                        if cancelled {
                            println!("{}", "[Turn cancelled]".yellow());
                        }
                    }
                }
            }
        });

        run_turn(
            &mut session,
            &router,
            &registry,
            input,
            tx,
            TurnOptions {
                pinned_entry: pinned_entry.clone(),
                client: "cli".to_string(),
                cancel,
            },
            |tool_name, summary, diff_preview| async move {
                println!(
                    "\n{} Agent wants to run {}:\n  {}",
                    "[Permission]".bright_yellow().bold(),
                    tool_name.bold(),
                    summary
                );
                if let Some(diff) = diff_preview {
                    println!("{}", diff);
                }
                print!(
                    "Allow? [y=yes / n=no / a=always for this tool class, this session, 24h max]: "
                );
                let _ = io::stdout().flush();
                let mut line = String::new();
                if io::stdin().read_line(&mut line).is_ok() {
                    match line.trim().to_lowercase().as_str() {
                        "y" | "yes" => ApprovalDecision::Approve,
                        "a" | "always" => ApprovalDecision::ApproveAlwaysSession,
                        _ => ApprovalDecision::Deny,
                    }
                } else {
                    ApprovalDecision::Deny
                }
            },
        )
        .await;

        let _ = printer.await;
    }

    Ok(())
}
