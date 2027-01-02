use agy_session::discovery::list_agy_sessions;
use agy_session::importer::import_agy_session;
use agy_session::models::{CanonicalSession, PlanState, SessionSource};
use agy_session::rules::load_system_rules;
use agy_session::storage::{load_session, save_session_redacted};
use clap::{Parser, Subcommand};
use colored::*;
use loop_runner::run_interactive_loop;
use router::config::load_router_config;
use router::service::RouterService;
use std::path::PathBuf;
use tools::gate::PermissionPolicy;
use tools::registry::ToolRegistry;
use ui::{print_banner, print_ledger_summary, print_pool_status};
use uuid::Uuid;

mod accretion;
mod accretion_api;
mod cli_accretion;
mod cli_kernel;
mod cli_probe;
mod engine;
mod infra_report;
mod kernel_api;
mod loop_runner;
mod probe_api;
mod server;
mod tui;
mod ui;
mod views_api;

#[derive(Parser, Debug)]
#[command(
    name = "harness",
    author,
    version,
    about = "Local Multi-Provider Rust Coding Harness for Windows"
)]
struct Cli {
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// List native and discovered Windows agy sessions
    Sessions {
        #[arg(short, long)]
        workspace: Option<PathBuf>,
    },
    /// Resume an existing session or import from agy
    Resume {
        session_id: String,
        #[arg(short, long)]
        workspace: Option<PathBuf>,
        #[arg(short, long)]
        provider: Option<String>,
        #[arg(short, long)]
        yes: bool,
    },
    /// Start a new session in the workspace
    Run {
        #[arg(short, long)]
        workspace: Option<PathBuf>,
        #[arg(short, long)]
        provider: Option<String>,
        #[arg(short = 'm', long)]
        prompt: Option<String>,
        #[arg(short, long)]
        yes: bool,
    },
    /// Display configured pool entries, health, and cooldown state
    Status,
    /// Display persistent API token usage, costs, and key quota state
    Ledger {
        #[arg(short, long)]
        workspace: Option<PathBuf>,
    },
    /// Run as an OpenAI-compatible HTTP inference service daemon
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(short, long)]
        port: Option<u16>,
        #[arg(short, long)]
        token: Option<String>,
        #[arg(long)]
        allow_insecure_local_network: bool,
    },
    /// Launch interactive full-screen TUI coding partner (ratatui)
    Tui {
        /// Optional session ID to resume or import from Antigravity
        session_id: Option<String>,
        #[arg(short, long)]
        workspace: Option<PathBuf>,
        #[arg(short, long)]
        provider: Option<String>,
        #[arg(short, long)]
        yes: bool,
    },
    /// Launch the embedded Antigravity-style graphical web UI
    Ui {
        #[arg(short, long)]
        workspace: Option<PathBuf>,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(short, long)]
        port: Option<u16>,
        #[arg(short, long)]
        token: Option<String>,
        #[arg(short, long)]
        yes: bool,
        #[arg(long)]
        no_open: bool,
        #[arg(long)]
        allow_insecure_local_network: bool,
    },
    /// Durable dev tasks (kernel; talks to the daemon)
    Task {
        #[command(subcommand)]
        command: cli_kernel::TaskCommands,
    },
    /// Root tasks with child-tree aggregates (kernel)
    Roots {
        #[command(subcommand)]
        command: cli_kernel::RootsCommands,
    },
    /// Kernel runs (existing interactive `run` keeps its name)
    Runs {
        #[command(subcommand)]
        command: cli_kernel::RunCommands,
    },
    /// Kernel approvals
    Approval {
        #[command(subcommand)]
        command: cli_kernel::ApprovalCommands,
    },
    /// Kernel health/recovery
    Kernel {
        #[command(subcommand)]
        command: cli_kernel::KernelCommands,
    },
    /// Representation layer: view registry + live patch loop
    Views {
        #[command(subcommand)]
        command: cli_kernel::ViewsCommands,
    },
    /// Accretion registry: tools/skills/views/adapters/packs
    Registry {
        #[command(subcommand)]
        command: cli_accretion::RegistryCommands,
    },
    /// Provider accretion candidates (disabled until promoted)
    Provider {
        #[command(subcommand)]
        command: cli_accretion::ProviderCommands,
    },
    /// Promotion requests + gates (prod decide is oz-only)
    Promote {
        #[command(subcommand)]
        command: cli_accretion::PromoteCommands,
    },
    /// Catalog probe: tiered profiling, profiles, model tags
    Probe {
        #[command(subcommand)]
        command: cli_probe::ProbeCommands,
    },
    /// Prod deploy rollback to the recorded target
    Deploy {
        #[command(subcommand)]
        command: cli_accretion::DeployCommands,
    },
}

fn known_secrets_from(
    router_config: &router::config::RouterConfig,
    api_token: &Option<String>,
) -> Vec<String> {
    let mut known_secrets: Vec<String> = router_config
        .pool
        .iter()
        .flat_map(|entry| entry.resolved_keys().into_iter().map(|(key, _)| key))
        .collect();
    if let Some(token) = api_token {
        let token = token.trim();
        if !token.is_empty() {
            known_secrets.push(token.to_string());
        }
    }
    known_secrets
}

/// Legacy paths set ledger known-secrets too, so redaction
/// applies outside the kernel (seam: legacy known-secrets).
fn router_with_known_secrets(
    router_config: router::config::RouterConfig,
) -> anyhow::Result<RouterService> {
    let secrets = known_secrets_from(&router_config, &None);
    let router = RouterService::try_new(router_config)?;
    router.ledger().set_known_secrets(secrets);
    Ok(router)
}

fn save_imported_redacted(
    session: &CanonicalSession,
    router_config: &router::config::RouterConfig,
) -> anyhow::Result<PathBuf> {
    let secrets = known_secrets_from(router_config, &None);
    Ok(save_session_redacted(session, &|text| {
        let mut out = text.to_string();
        for secret in &secrets {
            if secret.len() >= 6 {
                out = out.replace(secret.as_str(), "[redacted]");
            }
        }
        router::ledger::redact_secret_patterns(&out)
    })?)
}

/// Build the durable kernel for serve/ui: state home resolution,
/// [kernel] config from providers.toml, known secrets registered
/// with the redactor (values never logged).
fn build_kernel(
    router: &RouterService,
    router_config: &router::config::RouterConfig,
    config_path: Option<&std::path::Path>,
    api_token: &Option<String>,
) -> anyhow::Result<kernel::Kernel> {
    let known_secrets = known_secrets_from(router_config, api_token);
    // M3: the router ledger/health/502 path redacts with the same
    // known-secrets set as the kernel.
    router.ledger().set_known_secrets(known_secrets.clone());
    let mut kernel_config = kernel::model::KernelConfig::default();
    let candidates: Vec<PathBuf> = match config_path {
        Some(path) => vec![path.to_path_buf()],
        None => vec![
            PathBuf::from(".harness/providers.toml"),
            PathBuf::from("providers.toml"),
            router::config::default_config_path(),
        ],
    };
    let mut resolved_config_path: Option<PathBuf> = None;
    for candidate in candidates {
        if let Ok(text) = std::fs::read_to_string(&candidate) {
            kernel_config = kernel::model::KernelConfig::from_toml_str(&text).map_err(|e| {
                anyhow::anyhow!("invalid kernel config in {}: {e}", candidate.display())
            })?;
            resolved_config_path = Some(std::fs::canonicalize(&candidate).unwrap_or(candidate));
            break;
        }
    }
    // Seed the protected registry from resolved live paths
    // (review B3: default-empty registry protected nothing).
    // Explicit [accretion] live_* config wins over seeds.
    let state_home = kernel::resolve_state_home();
    let ledger_path = router::ledger::default_ledger_path(None);
    let current_exe = std::env::current_exe().ok();
    kernel_config.accretion.seed_defaults(
        Some(&state_home),
        resolved_config_path.as_deref(),
        current_exe.as_deref(),
        Some(&ledger_path),
    );
    // Legacy gate registry bridge: gate construction seeds
    // from this env list until every registry site passes the
    // kernel list explicitly. Paths only, no secrets; task
    // process env is allowlisted and never inherits it.
    if let Ok(joined) = std::env::join_paths(kernel_config.accretion.protected_path_list()) {
        std::env::set_var("HARNESS_PROTECTED_PATHS", joined);
    }
    tracing::info!(
        protected_paths = ?kernel_config.accretion.protected_path_list(),
        "protected-path registry seeded"
    );
    // [accretion] cli load must not diverge from the kernel
    // parse: validate the same file with the cli parser too, so
    // a config one side accepts and the other rejects is a named
    // startup error here, not a surprise at preview time.
    let _accretion_config = accretion::load_accretion_config(config_path)?;
    Ok(kernel::Kernel::builder(router.clone())
        .config(kernel_config)
        .known_secrets(known_secrets)
        .build()?)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Logging was never initialized before dec 19 2026: every
    // info!/warn! in the workspace went nowhere, so a wedged serve
    // process left zero journal evidence. stderr so systemd captures
    // it; RUST_LOG overrides the info default.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();
    let cli = Cli::parse();
    print_banner();

    let router_config = load_router_config(cli.config.as_deref())?;

    match cli.command {
        Commands::Sessions { workspace } => {
            let ws = workspace.unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
            println!("Scanning for sessions (workspace: {:?})...\n", ws);
            let sessions = list_agy_sessions(Some(&ws));

            if sessions.is_empty() {
                println!("No sessions found.");
                return Ok(());
            }

            println!(
                "{:<38} {:<10} {:<10} {:<24} {}",
                "SESSION ID", "KIND", "MESSAGES", "UPDATED", "TITLE / PREVIEW"
            );
            println!("{}", "-".repeat(110));

            for s in sessions {
                let kind_str = format!("{:?}", s.kind);
                let updated = s.updated_at.as_deref().unwrap_or("unknown");
                let preview = s.title.or(s.preview).unwrap_or_default();
                println!(
                    "{:<38} {:<10} {:<10} {:<24} {}",
                    s.session_id.bright_cyan(),
                    kind_str,
                    s.message_count,
                    updated,
                    preview.dimmed()
                );
            }
            println!();
        }

        Commands::Status => {
            // Read-only inspection: no quota seeding, no legacy
            // state.json import/rename, no ledger creation/migration.
            let ledger_path = router::ledger::default_ledger_path(None);
            let ledger = if ledger_path.exists() {
                router::ledger::Ledger::open_read_only(&ledger_path)?
            } else {
                router::ledger::Ledger::open(Some(std::path::Path::new(":memory:")))?
            };
            let secrets = known_secrets_from(&router_config, &None);
            let router = RouterService::builder(router_config)
                .ledger(ledger)
                .read_only(true)
                .build()?;
            router.ledger().set_known_secrets(secrets);
            print_pool_status(router.config(), &router.health_snapshot(), None);
            print_ledger_summary(router.ledger());
        }

        Commands::Ledger { workspace } => {
            let ws = workspace.unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
            let ledger_path = router::ledger::default_ledger_path(Some(&ws));
            let ledger = router::ledger::Ledger::load(Some(&ledger_path));
            ledger.set_known_secrets(known_secrets_from(&router_config, &None));
            print_ledger_summary(&ledger);
        }

        Commands::Serve {
            host,
            port,
            token,
            allow_insecure_local_network,
        } => {
            let resolved_port = port
                .or_else(|| {
                    std::env::var("HARNESS_PORT")
                        .ok()
                        .and_then(|v| v.parse().ok())
                })
                .unwrap_or(8085);
            let resolved_token = token.or_else(|| std::env::var("HARNESS_API_TOKEN").ok());
            // Scrub token env after resolution so no child
            // process inherits it (review B1). Note: this does
            // not erase /proc/<pid>/environ (initial env); the
            // /proc deny in policy/gate + token-required
            // promotion surfaces are that boundary, and full
            // isolation is process separation.
            std::env::remove_var("HARNESS_API_TOKEN");
            std::env::remove_var("HARNESS_TOKEN");
            let ws = std::env::current_dir().unwrap_or_default();
            // Register SIGINT/SIGTERM before building/starting
            // the kernel: a startup-window signal queues for
            // run_server's graceful sequence instead of
            // default-killing mid-startup (rereview3 verdict 1).
            let signals = server::ShutdownSignals::register();
            let router = RouterService::try_new(router_config.clone())?;
            let kernel = build_kernel(
                &router,
                &router_config,
                cli.config.as_deref(),
                &resolved_token,
            )?;
            let views_config = views_api::load_views_config(cli.config.as_deref())?;
            server::run_server(
                router,
                kernel,
                &host,
                resolved_port,
                resolved_token,
                ws,
                PermissionPolicy::Ask,
                allow_insecure_local_network,
                signals,
                views_config,
            )
            .await?;
        }

        Commands::Ui {
            workspace,
            host,
            port,
            token,
            yes,
            no_open,
            allow_insecure_local_network,
        } => {
            let resolved_port = port
                .or_else(|| {
                    std::env::var("HARNESS_PORT")
                        .ok()
                        .and_then(|v| v.parse().ok())
                })
                .unwrap_or(8085);
            let resolved_token = token.or_else(|| std::env::var("HARNESS_API_TOKEN").ok());
            // Scrub token env after resolution so no child
            // process inherits it (review B1). Note: this does
            // not erase /proc/<pid>/environ (initial env); the
            // /proc deny in policy/gate + token-required
            // promotion surfaces are that boundary, and full
            // isolation is process separation.
            std::env::remove_var("HARNESS_API_TOKEN");
            std::env::remove_var("HARNESS_TOKEN");
            let ws = workspace.unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
            let policy = if yes {
                PermissionPolicy::Auto
            } else {
                PermissionPolicy::Ask
            };
            let url = format!("http://{}:{}/", host, resolved_port);

            // If a daemon is already bound to this port, this
            // invocation applies nothing. With --yes that must
            // refuse loudly: exiting cleanly left the operator
            // believing yes-mode was live on a server that
            // never got it (rereview2 seam 5 residual).
            if std::net::TcpStream::connect(format!("{}:{}", host, resolved_port)).is_ok() {
                match already_running_outcome(yes, &url) {
                    Ok(message) => {
                        println!("{message}");
                        if !no_open {
                            open_browser(&url);
                            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                        }
                        return Ok(());
                    }
                    Err(message) => anyhow::bail!("{message}"),
                }
            }

            if yes {
                println!(
                    "ui --yes: benign write/shell in a session checkout mints/reuses a recorded 24h checkout grant per turn. Revoking that grant wins until the next --yes turn explicitly re-grants it."
                );
            }
            if !no_open {
                let open_url = url.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(350)).await;
                    open_browser(&open_url);
                });
            }

            // Register SIGINT/SIGTERM before building/starting
            // the kernel (see serve arm; rereview3 verdict 1).
            let signals = server::ShutdownSignals::register();
            let router = RouterService::try_new(router_config.clone())?;
            let kernel = build_kernel(
                &router,
                &router_config,
                cli.config.as_deref(),
                &resolved_token,
            )?;
            let views_config = views_api::load_views_config(cli.config.as_deref())?;
            server::run_server(
                router,
                kernel,
                &host,
                resolved_port,
                resolved_token,
                ws,
                policy,
                allow_insecure_local_network,
                signals,
                views_config,
            )
            .await?;
        }

        Commands::Task { command } => {
            cli_kernel::run_task_command(command).await?;
        }
        Commands::Roots { command } => {
            cli_kernel::run_roots_command(command).await?;
        }
        Commands::Runs { command } => {
            cli_kernel::run_runs_command(command).await?;
        }
        Commands::Approval { command } => {
            cli_kernel::run_approval_command(command).await?;
        }
        Commands::Kernel { command } => {
            cli_kernel::run_kernel_command(command).await?;
        }
        Commands::Views { command } => {
            cli_kernel::run_views_command(command).await?;
        }
        Commands::Registry { command } => {
            cli_accretion::run_registry_command(command).await?;
        }
        Commands::Provider { command } => {
            cli_accretion::run_provider_command(command).await?;
        }
        Commands::Promote { command } => {
            cli_accretion::run_promote_command(command).await?;
        }
        Commands::Probe { command } => {
            cli_probe::run_probe(command, router_config).await?;
        }
        Commands::Deploy { command } => {
            cli_accretion::run_deploy_command(command).await?;
        }
        Commands::Tui {
            session_id,
            workspace,
            provider,
            yes,
        } => {
            let ws = workspace.unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
            let session = if let Some(sid) = session_id {
                match load_session(&ws, &sid) {
                    Ok(s) => s,
                    Err(_) => {
                        let imported = import_agy_session(&sid, &ws)?;
                        let _ = save_imported_redacted(&imported, &router_config);
                        imported
                    }
                }
            } else {
                let (system_prompt, active_skills) = load_system_rules(&ws);
                CanonicalSession {
                    session_id: format!("sess_{}", Uuid::new_v4()),
                    source: SessionSource::Native,
                    workspace_root: ws.clone(),
                    created_at: chrono::Utc::now().to_rfc3339(),
                    updated_at: chrono::Utc::now().to_rfc3339(),
                    system_prompt,
                    active_skills,
                    plan_state: PlanState::default(),
                    messages: Vec::new(),
                    provider_events: Vec::new(),
                }
            };

            let policy = if yes {
                PermissionPolicy::Auto
            } else {
                PermissionPolicy::Ask
            };
            let mut registry = ToolRegistry::new(policy);
            registry
                .load_mcp_servers_trusting_global_user_config_only(&ws)
                .await;

            let router = router_with_known_secrets(router_config)?;

            tui::run_tui(session, router, registry, provider).await?;
        }

        Commands::Resume {
            session_id,
            workspace,
            provider,
            yes,
        } => {
            let ws = workspace.unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
            let session = match load_session(&ws, &session_id) {
                Ok(s) => s,
                Err(_) => {
                    println!("Session not found locally in .harness. Attempting import from agy discovery...");
                    let imported = import_agy_session(&session_id, &ws)?;
                    let p = save_imported_redacted(&imported, &router_config)?;
                    println!("Imported and persisted to {:?}", p);
                    imported
                }
            };

            let policy = if yes {
                PermissionPolicy::Auto
            } else {
                PermissionPolicy::Ask
            };
            let mut registry = ToolRegistry::new(policy);
            registry
                .load_mcp_servers_trusting_global_user_config_only(&ws)
                .await;

            let router = router_with_known_secrets(router_config)?;

            run_interactive_loop(session, router, registry, None, provider).await?;
        }

        Commands::Run {
            workspace,
            provider,
            prompt,
            yes,
        } => {
            let ws = workspace.unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
            let (system_prompt, active_skills) = load_system_rules(&ws);
            let session_id = format!("sess_{}", Uuid::new_v4());

            let session = CanonicalSession {
                session_id: session_id.clone(),
                source: SessionSource::Native,
                workspace_root: ws.clone(),
                created_at: chrono::Utc::now().to_rfc3339(),
                updated_at: chrono::Utc::now().to_rfc3339(),
                system_prompt,
                active_skills,
                plan_state: PlanState::default(),
                messages: Vec::new(),
                provider_events: Vec::new(),
            };

            let policy = if yes {
                PermissionPolicy::Auto
            } else {
                PermissionPolicy::Ask
            };
            let mut registry = ToolRegistry::new(policy);
            registry
                .load_mcp_servers_trusting_global_user_config_only(&ws)
                .await;

            let router = router_with_known_secrets(router_config)?;

            run_interactive_loop(session, router, registry, prompt, provider).await?;
        }
    }

    Ok(())
}

/// `ui` against an already-running server: plain `ui` just
/// opens the browser, but `ui --yes` must refuse — the
/// running server's policy is unchanged and yes-mode is NOT
/// live. Pure so the refusal is unit-tested.
fn already_running_outcome(yes: bool, url: &str) -> Result<String, String> {
    if yes {
        Err(format!(
            "343-harness server already running at {url}; --yes was NOT applied (the running server keeps its existing approval policy). Stop it first, or use a different --port, to start with --yes."
        ))
    } else {
        Ok(format!("343-harness server already running at {url}"))
    }
}

fn open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/c", "start", "", url])
            .spawn();
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_yes_already_running_refuses_explicitly() {
        // Seam 5 residual: --yes against a running server
        // must not exit cleanly pretending yes-mode is live.
        let err = already_running_outcome(true, "http://127.0.0.1:8085/").unwrap_err();
        assert!(err.contains("--yes was NOT applied"), "{err}");
        assert!(err.contains("already running"), "{err}");
        let ok = already_running_outcome(false, "http://127.0.0.1:8085/").unwrap();
        assert!(ok.contains("already running"), "{ok}");
    }
}
