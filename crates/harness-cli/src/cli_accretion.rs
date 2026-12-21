//! Slice 4 cli (spec §11): `harness registry list|show|promote|
//! revoke|rollback`, `harness provider candidate add|probe|list`,
//! `harness promote request|list|decide|rollback`,
//! `harness deploy rollback`. Mutations go through the daemon
//! (operator surface) with idempotency keys; `--direct` is
//! read-only store inspection of the registry tables. Prod
//! decisions made here are oz's — the cli is the operator
//! surface, and the daemon/store refuse agent/view surfaces.

use crate::cli_kernel::{
    daemon_request, daemon_request_keyed, direct_store, new_idempotency_key, print_json,
    print_keyed, seg,
};
use clap::Subcommand;
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Subcommand, Debug)]
pub enum RegistryCommands {
    /// List registry artifacts (tool|skill|view|adapter|pack)
    List {
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        channel: Option<String>,
        #[arg(long)]
        direct: bool,
    },
    /// Show one artifact kind/name: versions + promotion history
    Show {
        kind: String,
        name: String,
        #[arg(long)]
        direct: bool,
    },
    /// Promote an artifact one channel step (dev|preview|prod).
    /// Prod is oz's call, unconditionally, hotfix included.
    Promote {
        artifact_id: String,
        /// proposed|dev|preview|prod
        #[arg(long = "to")]
        to_channel: String,
        #[arg(long)]
        hotfix: bool,
        /// Rollback target JSON object (default: derived prior state)
        #[arg(long)]
        rollback_target: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Revoke an artifact immediately (recorded; pinned runs
    /// card/fail at next use, never silently swap)
    Revoke {
        artifact_id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Roll back to the recorded prior channel/version
    Rollback {
        artifact_id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum ProviderCommands {
    /// Provider candidate accretion (disabled until promoted)
    Candidate {
        #[command(subcommand)]
        command: CandidateCommands,
    },
}

#[derive(Subcommand, Debug)]
pub enum CandidateCommands {
    /// Register a candidate entry definition (disabled, absent
    /// from rotation). Keys by env-var name only; the operator
    /// places values.
    Add {
        #[arg(long)]
        name: String,
        #[arg(long)]
        protocol: String,
        #[arg(long)]
        base_url: String,
        /// Env-var name holding the key (never the value)
        #[arg(long)]
        api_key_env: Option<String>,
        #[arg(long)]
        account_id_env: Option<String>,
        /// Config-exact model pin (no models endpoint upstream)
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        claims_vision: bool,
        #[arg(long)]
        claims_streaming: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Run the recorded probe suite against a candidate
    Probe {
        name: String,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// List provider candidates and their states
    List {
        #[arg(long)]
        direct: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum PromoteCommands {
    /// Create a promotion request; gates (§5.3) must all pass
    /// or no request exists. Gates evidence is a JSON file
    /// (build/test_log/baseline/review/changed_files/diff/…).
    Request {
        /// deploy|artifact|provider
        #[arg(long)]
        kind: String,
        /// dev|preview|prod
        #[arg(long = "to")]
        to_channel: String,
        #[arg(long)]
        task_id: Option<String>,
        #[arg(long)]
        artifact_id: Option<String>,
        #[arg(long)]
        candidate_name: Option<String>,
        /// Manifest JSON file (kind=artifact: registers it)
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Gates evidence JSON file
        #[arg(long)]
        gates: PathBuf,
        /// Rollback target JSON object (required for deploy/prod
        /// when not derivable from an artifact)
        #[arg(long)]
        rollback_target: Option<String>,
        #[arg(long)]
        hotfix: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// List promotion requests
    List {
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        direct: bool,
    },
    /// Decide a pending request (oz; prod always oz)
    Decide {
        request_id: String,
        /// approve|reject
        #[arg(long)]
        decision: String,
        /// Deploy confirmation naming the artifact (deploy/prod)
        #[arg(long)]
        confirm: Option<String>,
        /// Candidate binary to verify in the preview shadow
        /// before a preview-bound approval moves the channel
        #[arg(long)]
        preview_binary: Option<String>,
        /// Scratch git repo for the preview kernel-task step
        #[arg(long)]
        scratch_repo: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Roll a registry artifact back to its recorded target
    Rollback {
        artifact_id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum DeployCommands {
    /// Roll prod back to the recorded prior binary + backups.
    /// No recorded target = operator incident, not a command.
    Rollback {
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

fn read_json_file(path: &PathBuf, what: &str) -> anyhow::Result<Value> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("cannot read {what} {}: {e}", path.display()))?;
    serde_json::from_str(&text)
        .map_err(|e| anyhow::anyhow!("{what} {} is not valid json: {e}", path.display()))
}

fn parse_json_arg(raw: Option<String>, what: &str) -> anyhow::Result<Option<Value>> {
    match raw {
        None => Ok(None),
        Some(text) => {
            Ok(Some(serde_json::from_str(&text).map_err(|e| {
                anyhow::anyhow!("{what} is not valid json: {e}")
            })?))
        }
    }
}

/// Candidate add fields (pure, contract-testable): env names
/// only, no secret-shaped fields ever leave the cli.
pub(crate) struct CandidateAddBody<'a> {
    pub name: &'a str,
    pub protocol: &'a str,
    pub base_url: &'a str,
    pub api_key_env: Option<&'a str>,
    pub account_id_env: Option<&'a str>,
    pub model: Option<&'a str>,
    pub claims_vision: bool,
    pub claims_streaming: bool,
}

pub(crate) fn candidate_add_body(fields: CandidateAddBody<'_>) -> Value {
    let mut body = json!({
        "name": fields.name,
        "protocol": fields.protocol,
        "base_url": fields.base_url,
        "claims_vision": fields.claims_vision,
        "claims_streaming": fields.claims_streaming,
    });
    if let Some(env) = fields.api_key_env {
        body["api_key_env"] = json!(env);
    }
    if let Some(env) = fields.account_id_env {
        body["account_id_env"] = json!(env);
    }
    if let Some(model) = fields.model {
        body["model"] = json!(model);
    }
    body
}

pub async fn run_registry_command(cmd: RegistryCommands) -> anyhow::Result<()> {
    match cmd {
        RegistryCommands::List {
            kind,
            channel,
            direct,
        } => {
            if direct {
                let store = direct_store()?;
                let artifacts =
                    store.list_registry_artifacts(kind.as_deref(), channel.as_deref(), 1000)?;
                print_json(&json!({
                    "artifacts": artifacts,
                    "count": artifacts.len(),
                    "direct": true,
                }));
            } else {
                let mut query: Vec<String> = Vec::new();
                if let Some(kind) = &kind {
                    query.push(format!("kind={}", seg(kind)));
                }
                if let Some(channel) = &channel {
                    query.push(format!("channel={}", seg(channel)));
                }
                let path = if query.is_empty() {
                    "/api/registry".to_string()
                } else {
                    format!("/api/registry?{}", query.join("&"))
                };
                print_json(&daemon_request("GET", &path, None).await?);
            }
        }
        RegistryCommands::Show { kind, name, direct } => {
            if direct {
                let store = direct_store()?;
                let versions: Vec<_> = store
                    .list_registry_artifacts(Some(&kind), None, 10_000)?
                    .into_iter()
                    .filter(|r| r.name == name)
                    .collect();
                if versions.is_empty() {
                    anyhow::bail!("registry artifact {kind}/{name} not found");
                }
                let mut history = Vec::new();
                for version in &versions {
                    history.extend(store.registry_history(&version.id)?);
                }
                print_json(&json!({
                    "kind": kind,
                    "name": name,
                    "versions": versions,
                    "promotions": history,
                    "direct": true,
                }));
            } else {
                print_json(
                    &daemon_request(
                        "GET",
                        &format!("/api/registry/{}/{}", seg(&kind), seg(&name)),
                        None,
                    )
                    .await?,
                );
            }
        }
        RegistryCommands::Promote {
            artifact_id,
            to_channel,
            hotfix,
            rollback_target,
            idempotency_key,
        } => {
            let mut body = json!({ "to_channel": to_channel, "hotfix": hotfix });
            if let Some(target) = parse_json_arg(rollback_target, "--rollback-target")? {
                body["rollback_target"] = target;
            }
            let key = new_idempotency_key(idempotency_key);
            let value = daemon_request_keyed(
                "POST",
                &format!("/api/registry/{}/promote", seg(&artifact_id)),
                Some(body),
                Some(&key),
            )
            .await?;
            print_keyed(value, &key);
        }
        RegistryCommands::Revoke {
            artifact_id,
            reason,
            idempotency_key,
        } => {
            let key = new_idempotency_key(idempotency_key);
            let value = daemon_request_keyed(
                "POST",
                &format!("/api/registry/{}/revoke", seg(&artifact_id)),
                Some(json!({ "reason": reason })),
                Some(&key),
            )
            .await?;
            print_keyed(value, &key);
        }
        RegistryCommands::Rollback {
            artifact_id,
            reason,
            idempotency_key,
        } => {
            let key = new_idempotency_key(idempotency_key);
            let value = daemon_request_keyed(
                "POST",
                &format!("/api/registry/{}/rollback", seg(&artifact_id)),
                Some(json!({ "reason": reason })),
                Some(&key),
            )
            .await?;
            print_keyed(value, &key);
        }
    }
    Ok(())
}

pub async fn run_provider_command(cmd: ProviderCommands) -> anyhow::Result<()> {
    match cmd {
        ProviderCommands::Candidate { command } => match command {
            CandidateCommands::Add {
                name,
                protocol,
                base_url,
                api_key_env,
                account_id_env,
                model,
                claims_vision,
                claims_streaming,
                idempotency_key,
            } => {
                let body = candidate_add_body(CandidateAddBody {
                    name: &name,
                    protocol: &protocol,
                    base_url: &base_url,
                    api_key_env: api_key_env.as_deref(),
                    account_id_env: account_id_env.as_deref(),
                    model: model.as_deref(),
                    claims_vision,
                    claims_streaming,
                });
                let key = new_idempotency_key(idempotency_key);
                let value = daemon_request_keyed(
                    "POST",
                    "/api/providers/candidates",
                    Some(body),
                    Some(&key),
                )
                .await?;
                print_keyed(value, &key);
            }
            CandidateCommands::Probe {
                name,
                model,
                idempotency_key,
            } => {
                let key = new_idempotency_key(idempotency_key);
                let value = daemon_request_keyed(
                    "POST",
                    &format!("/api/providers/candidates/{}/probe", seg(&name)),
                    Some(json!({ "model": model })),
                    Some(&key),
                )
                .await?;
                print_keyed(value, &key);
            }
            CandidateCommands::List { direct } => {
                if direct {
                    let store = direct_store()?;
                    let candidates = store.list_provider_candidates(None)?;
                    print_json(&json!({
                        "candidates": candidates,
                        "count": candidates.len(),
                        "direct": true,
                    }));
                } else {
                    print_json(&daemon_request("GET", "/api/providers/candidates", None).await?);
                }
            }
        },
    }
    Ok(())
}

pub async fn run_promote_command(cmd: PromoteCommands) -> anyhow::Result<()> {
    match cmd {
        PromoteCommands::Request {
            kind,
            to_channel,
            task_id,
            artifact_id,
            candidate_name,
            manifest,
            gates,
            rollback_target,
            hotfix,
            idempotency_key,
        } => {
            let mut body = json!({
                "kind": kind,
                "to_channel": to_channel,
                "gates": read_json_file(&gates, "gates evidence")?,
                "hotfix": hotfix,
            });
            if let Some(task_id) = task_id {
                body["task_id"] = json!(task_id);
            }
            if let Some(artifact_id) = artifact_id {
                body["artifact_id"] = json!(artifact_id);
            }
            if let Some(candidate_name) = candidate_name {
                body["candidate_name"] = json!(candidate_name);
            }
            if let Some(manifest) = manifest {
                body["manifest"] = read_json_file(&manifest, "manifest")?;
            }
            if let Some(target) = parse_json_arg(rollback_target, "--rollback-target")? {
                body["rollback_target"] = target;
            }
            let key = new_idempotency_key(idempotency_key);
            let value =
                daemon_request_keyed("POST", "/api/promotions", Some(body), Some(&key)).await?;
            print_keyed(value, &key);
        }
        PromoteCommands::List { state, direct } => {
            if direct {
                let store = direct_store()?;
                let requests = store.list_promotion_requests(state.as_deref(), 1000)?;
                print_json(&json!({
                    "promotions": requests,
                    "count": requests.len(),
                    "direct": true,
                }));
            } else {
                let path = match &state {
                    Some(state) => format!("/api/promotions?state={}", seg(state)),
                    None => "/api/promotions".to_string(),
                };
                print_json(&daemon_request("GET", &path, None).await?);
            }
        }
        PromoteCommands::Decide {
            request_id,
            decision,
            confirm,
            preview_binary,
            scratch_repo,
            idempotency_key,
        } => {
            if !matches!(decision.as_str(), "approve" | "reject") {
                anyhow::bail!("unknown decision '{decision}' (approve|reject)");
            }
            let key = new_idempotency_key(idempotency_key);
            let value = daemon_request_keyed(
                "POST",
                &format!("/api/promotions/{}/decide", seg(&request_id)),
                Some(json!({
                    "decision": decision,
                    "confirm": confirm,
                    "preview_binary": preview_binary,
                    "scratch_repo": scratch_repo,
                })),
                Some(&key),
            )
            .await?;
            print_keyed(value, &key);
        }
        PromoteCommands::Rollback {
            artifact_id,
            reason,
            idempotency_key,
        } => {
            let key = new_idempotency_key(idempotency_key);
            let value = daemon_request_keyed(
                "POST",
                &format!("/api/registry/{}/rollback", seg(&artifact_id)),
                Some(json!({ "reason": reason })),
                Some(&key),
            )
            .await?;
            print_keyed(value, &key);
        }
    }
    Ok(())
}

pub async fn run_deploy_command(cmd: DeployCommands) -> anyhow::Result<()> {
    match cmd {
        DeployCommands::Rollback {
            reason,
            idempotency_key,
        } => {
            let key = new_idempotency_key(idempotency_key);
            let value = daemon_request_keyed(
                "POST",
                "/api/deploy/rollback",
                Some(json!({ "reason": reason })),
                Some(&key),
            )
            .await?;
            print_keyed(value, &key);
        }
    }
    Ok(())
}
