use agy_session::models::{CanonicalMessage, CanonicalSession, ProviderEvent, Role};
use agy_session::storage::save_session_redacted;
use chrono::Utc;
use router::service::{
    CancelToken, InferencePriority, InferenceRequest, InferenceTurnKind, RouterService,
    RoutingConstraints,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;
use tools::diff::preview_tool_diff;
use tools::gate::ApprovalRequirement;
use tools::path_safety::{is_hardlink_to_secret, resolve_tool_path, resolved_path_is_secret_like};
use tools::registry::ToolRegistry;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanStep {
    pub title: String,
    pub status: String, // "pending" | "in_progress" | "done" | "skipped" | "failed"
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalDecision {
    Approve,
    ApproveAlwaysSession,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentEvent {
    ContextAttached {
        files: Vec<String>,
    },
    Thinking {
        provider_hint: String,
        iteration: usize,
    },
    FocusUpdated {
        focus: String,
    },
    PlanUpdated {
        steps: Vec<PlanStep>,
    },
    AssistantMessage {
        provider: String,
        content: String,
    },
    ToolProposed {
        call_id: String,
        name: String,
        summary: String,
        diff_preview: Option<String>,
        needs_approval: bool,
    },
    ToolCompleted {
        call_id: String,
        name: String,
        success: bool,
        output_preview: String,
        diff_preview: Option<String>,
    },
    SessionSaved {
        filename: String,
    },
    TurnFinished {
        cancelled: bool,
    },
    Error {
        message: String,
    },
}

struct FileMention {
    cleaned: String,
    candidate: PathBuf,
}

/// `@path/to/file` mentions naming an existing file, deduplicated
/// by the spelling the user typed.
fn file_mentions(input: &str, workspace_root: &Path) -> Vec<FileMention> {
    let mut mentions: Vec<FileMention> = Vec::new();
    for token in input.split_whitespace() {
        if let Some(raw) = token.strip_prefix('@') {
            // Trailing sentence punctuation only: trimming both
            // ends turned `@.env` into `env` and hid the mention
            // entirely.
            let cleaned = raw
                .trim_start_matches(['"', '\'', '(', '['])
                .trim_end_matches([',', '.', ';', ':', ')', ']', '"', '\'']);
            if cleaned.is_empty() || cleaned.contains("://") {
                continue;
            }
            let candidate = if let Some(rest) = cleaned.strip_prefix("~/") {
                match dirs::home_dir() {
                    Some(home) => home.join(rest),
                    None => continue,
                }
            } else if Path::new(cleaned).is_absolute() {
                Path::new(cleaned).to_path_buf()
            } else {
                workspace_root.join(cleaned)
            };
            if candidate.is_file() && !mentions.iter().any(|m| m.cleaned == cleaned) {
                mentions.push(FileMention {
                    cleaned: cleaned.to_string(),
                    candidate,
                });
            }
        }
    }
    mentions
}

/// A mention is secret-like by name (`.env`, `~/.ssh/id_ed25519`,
/// anything under `.docker/`…), by symlink resolution into a
/// secret path, or by being a hardlink alias of a secret file.
fn mention_is_secret(workspace_root: &Path, mention: &FileMention) -> bool {
    let resolved = resolve_tool_path(workspace_root, &mention.cleaned);
    resolved_path_is_secret_like(workspace_root, &mention.cleaned, &resolved)
        || is_hardlink_to_secret(workspace_root, &mention.candidate)
}

/// Secret-like `@file` mentions in a prompt, by typed spelling.
/// These must never attach silently (rereview2 §2 `@file`,
/// parent default): `run_turn` cards each one through the
/// approval callback before attaching.
pub fn secret_file_mentions(input: &str, workspace_root: &Path) -> Vec<String> {
    file_mentions(input, workspace_root)
        .iter()
        .filter(|m| mention_is_secret(workspace_root, m))
        .map(|m| m.cleaned.clone())
        .collect()
}

/// Expands `@path/to/file` mentions by attaching up to 16 KB per
/// file. Secret-like mentions attach only when their typed
/// spelling is in `approved_secret_mentions` (the caller carded
/// them); otherwise they are refused, named in a notice appended
/// to the prompt, and returned in the blocked list.
fn expand_file_mentions_approved(
    input: &str,
    workspace_root: &Path,
    approved_secret_mentions: &HashSet<String>,
) -> (String, Vec<String>, Vec<String>) {
    let mut attached = Vec::new();
    let mut blocked = Vec::new();
    let mut blocks = Vec::new();

    for mention in file_mentions(input, workspace_root) {
        if mention_is_secret(workspace_root, &mention)
            && !approved_secret_mentions.contains(&mention.cleaned)
        {
            blocked.push(mention.cleaned);
            continue;
        }
        if let Ok(content) = std::fs::read_to_string(&mention.candidate) {
            let snippet = if content.len() > 16_384 {
                let cut = content.floor_char_boundary(16_384);
                format!("{}...\n[truncated at 16KB]", &content[..cut])
            } else {
                content
            };
            blocks.push(format!(
                "<attached_file path=\"{}\">\n{}\n</attached_file>",
                mention.cleaned, snippet
            ));
            attached.push(mention.cleaned);
        }
    }

    let mut enriched = input.to_string();
    if !blocks.is_empty() {
        enriched = format!("{}\n\n{}", enriched, blocks.join("\n\n"));
    }
    if !blocked.is_empty() {
        let notices: Vec<String> = blocked
            .iter()
            .map(|path| {
                format!(
                    "[attachment refused: @{path} is secret-like and was not approved; \
                     its contents were not attached]"
                )
            })
            .collect();
        enriched = format!("{}\n\n{}", enriched, notices.join("\n"));
    }
    (enriched, attached, blocked)
}

/// Expands `@path/to/file` mentions in a user prompt by attaching
/// up to 16 KB per valid file. Secret-like mentions are refused
/// (never attached silently); use the approval flow in
/// `run_turn` to attach one deliberately.
#[allow(dead_code)] // public no-approval entry point; run_turn cards first
pub fn expand_file_mentions(input: &str, workspace_root: &Path) -> (String, Vec<String>) {
    let (enriched, attached, _blocked) =
        expand_file_mentions_approved(input, workspace_root, &HashSet::new());
    (enriched, attached)
}

#[derive(Debug, Clone)]
pub struct TurnOptions {
    pub pinned_entry: Option<String>,
    pub client: String,
    pub cancel: CancelToken,
}

impl Default for TurnOptions {
    fn default() -> Self {
        Self {
            pinned_entry: None,
            client: "cli".to_string(),
            cancel: CancelToken::new(),
        }
    }
}

/// Runs one full agentic turn (user prompt -> LLM -> tool loop -> save) while emitting
/// structured `AgentEvent`s. Shared by CLI, TUI (`ratatui`), and Web UI (`axum`).
pub async fn run_turn<F, Fut>(
    session: &mut CanonicalSession,
    router: &RouterService,
    registry: &ToolRegistry,
    user_input: String,
    event_tx: mpsc::UnboundedSender<AgentEvent>,
    options: TurnOptions,
    mut request_approval: F,
) where
    F: FnMut(String, String, Option<String>) -> Fut,
    Fut: Future<Output = ApprovalDecision>,
{
    // Secret-like @file mentions card before attaching, naming
    // the path; a denial (or no approval) means the contents
    // never enter the prompt (rereview2 §2, parent default).
    // ApproveAlwaysSession approves this turn's mention only —
    // secret attaches are never remembered.
    let mut approved_secret_mentions: HashSet<String> = HashSet::new();
    for path in secret_file_mentions(&user_input, &session.workspace_root) {
        let decision = request_approval(
            "attach_file".to_string(),
            format!("attach secret-like file @{path} to the prompt"),
            None,
        )
        .await;
        match decision {
            ApprovalDecision::Approve | ApprovalDecision::ApproveAlwaysSession => {
                approved_secret_mentions.insert(path);
            }
            ApprovalDecision::Deny => {
                let _ = event_tx.send(AgentEvent::Error {
                    message: format!(
                        "attachment refused: @{path} is secret-like and was not approved"
                    ),
                });
            }
        }
    }
    let (enriched_input, attached_files, _blocked) = expand_file_mentions_approved(
        &user_input,
        &session.workspace_root,
        &approved_secret_mentions,
    );
    if !attached_files.is_empty() {
        let _ = event_tx.send(AgentEvent::ContextAttached {
            files: attached_files,
        });
    }

    session.messages.push(CanonicalMessage {
        id: format!("usr_{}", Utc::now().timestamp_millis()),
        role: Role::User,
        content: enriched_input,
        parts: Vec::new(),
        tool_calls: Vec::new(),
        tool_call_id: None,
        timestamp: Utc::now().to_rfc3339(),
        provider_entry: None,
    });

    let tools_def = registry.get_definitions();
    let max_tool_iterations = 25;
    let mut iteration = 0;
    let mut cancelled = false;

    while iteration < max_tool_iterations {
        if options.cancel.is_cancelled() {
            cancelled = true;
            break;
        }
        iteration += 1;

        let provider_hint = options
            .pinned_entry
            .clone()
            .unwrap_or_else(|| "auto-pool".to_string());
        let _ = event_tx.send(AgentEvent::Thinking {
            provider_hint,
            iteration,
        });

        let mut inference = InferenceRequest::new(
            options.client.clone(),
            session.system_prompt.clone(),
            session.messages.clone(),
        );
        inference.turn_kind = InferenceTurnKind::AgentStep;
        inference.tools = tools_def.clone();
        inference.cancel = options.cancel.clone();
        inference.constraints = RoutingConstraints {
            pinned_entry: options.pinned_entry.clone(),
            requires_tools: true,
            priority: InferencePriority::Dev,
            ..RoutingConstraints::default()
        };
        let res = router.infer(inference).await;
        if options.cancel.is_cancelled() {
            cancelled = true;
            break;
        }

        let routed = match res {
            Ok(routed) => routed,
            Err(e) => {
                for attempt in &e.attempts {
                    session.provider_events.push(ProviderEvent {
                        timestamp: Utc::now().to_rfc3339(),
                        entry_name: attempt.provider_entry.clone(),
                        model: attempt.model.clone().unwrap_or_default(),
                        event_kind: attempt.event_kind.clone(),
                        detail: attempt.detail.clone(),
                    });
                }
                let _ = event_tx.send(AgentEvent::Error {
                    message: e.to_string(),
                });
                break;
            }
        };
        for attempt in &routed.attempts {
            session.provider_events.push(ProviderEvent {
                timestamp: Utc::now().to_rfc3339(),
                entry_name: attempt.provider_entry.clone(),
                model: attempt.model.clone().unwrap_or_default(),
                event_kind: attempt.event_kind.clone(),
                detail: attempt.detail.clone(),
            });
        }
        if let Some(compaction) = &routed.compaction {
            session.provider_events.push(ProviderEvent {
                timestamp: Utc::now().to_rfc3339(),
                entry_name: routed.provider_entry.clone(),
                model: routed.model.clone(),
                event_kind: "compacted".to_string(),
                detail: format!(
                    "derived compaction {} -> {} messages ({} -> {} est tokens, {})",
                    compaction.original_message_count,
                    compaction.derived_message_count,
                    compaction.estimated_tokens_before,
                    compaction.estimated_tokens_after,
                    compaction.summary_source
                ),
            });
        }
        let used_entry = routed.provider_entry.clone();
        let completion = routed.response;

        if !completion.content.is_empty() {
            let _ = event_tx.send(AgentEvent::AssistantMessage {
                provider: used_entry.clone(),
                content: completion.content.clone(),
            });
        }

        if completion.tool_calls.is_empty() {
            session.messages.push(CanonicalMessage {
                id: format!("ast_{}", Utc::now().timestamp_millis()),
                role: Role::Assistant,
                content: completion.content,
                parts: Vec::new(),
                tool_calls: Vec::new(),
                tool_call_id: None,
                timestamp: Utc::now().to_rfc3339(),
                provider_entry: Some(used_entry),
            });
            break;
        }

        // Persist assistant tool-call turn
        session.messages.push(CanonicalMessage {
            id: format!("ast_{}", Utc::now().timestamp_millis()),
            role: Role::Assistant,
            content: completion.content,
            parts: Vec::new(),
            tool_calls: completion.tool_calls.clone(),
            tool_call_id: None,
            timestamp: Utc::now().to_rfc3339(),
            provider_entry: Some(used_entry),
        });

        for tc in completion.tool_calls {
            if options.cancel.is_cancelled() {
                cancelled = true;
                break;
            }

            // Intercept Antigravity-parity UI tools (`update_steps`, `update_focus`)
            if tc.name == "update_steps" {
                let steps: Vec<PlanStep> = tc
                    .arguments_json
                    .get("steps")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                session.plan_state.checklist = steps
                    .iter()
                    .map(|s| format!("[{}] {}", s.status, s.title))
                    .collect();
                let _ = event_tx.send(AgentEvent::PlanUpdated { steps });
            } else if tc.name == "update_focus" {
                let focus = tc
                    .arguments_json
                    .get("focus")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Working...")
                    .to_string();
                let _ = event_tx.send(AgentEvent::FocusUpdated { focus });
            }

            let diff_preview =
                preview_tool_diff(&tc.name, &tc.arguments_json, &session.workspace_root);
            let perm =
                registry.evaluate_permission(&tc.name, &tc.arguments_json, &session.workspace_root);

            let (approved, summary) = match perm {
                ApprovalRequirement::Allowed => {
                    let s = summarize_tool_call(&tc.name, &tc.arguments_json);
                    let _ = event_tx.send(AgentEvent::ToolProposed {
                        call_id: tc.id.clone(),
                        name: tc.name.clone(),
                        summary: s.clone(),
                        diff_preview: diff_preview.clone(),
                        needs_approval: false,
                    });
                    (true, s)
                }
                ApprovalRequirement::Denied(reason) => {
                    let _ = event_tx.send(AgentEvent::ToolCompleted {
                        call_id: tc.id.clone(),
                        name: tc.name.clone(),
                        success: false,
                        output_preview: reason.clone(),
                        diff_preview: None,
                    });
                    session.messages.push(CanonicalMessage {
                        id: format!("tool_{}", Utc::now().timestamp_millis()),
                        role: Role::Tool,
                        content: format!("Error: {}", reason),
                        parts: Vec::new(),
                        tool_calls: Vec::new(),
                        tool_call_id: Some(tc.id),
                        timestamp: Utc::now().to_rfc3339(),
                        provider_entry: None,
                    });
                    continue;
                }
                ApprovalRequirement::NeedsApproval {
                    summary,
                    diff_preview: gate_diff,
                } => {
                    let eff_diff = gate_diff.or_else(|| diff_preview.clone());
                    let _ = event_tx.send(AgentEvent::ToolProposed {
                        call_id: tc.id.clone(),
                        name: tc.name.clone(),
                        summary: summary.clone(),
                        diff_preview: eff_diff.clone(),
                        needs_approval: true,
                    });
                    let decision =
                        request_approval(tc.name.clone(), summary.clone(), eff_diff).await;
                    match decision {
                        ApprovalDecision::Approve => (true, summary),
                        ApprovalDecision::ApproveAlwaysSession => {
                            // scoped to the tool class actually approved,
                            // never the whole session (slice-1 H5 default)
                            registry.set_always_allow_for(
                                &tc.name,
                                &tc.arguments_json,
                                &session.workspace_root,
                            );
                            (true, summary)
                        }
                        ApprovalDecision::Deny => (false, summary),
                    }
                }
            };

            if !approved {
                let deny_msg = format!("User denied execution of '{}' ({})", tc.name, summary);
                let _ = event_tx.send(AgentEvent::ToolCompleted {
                    call_id: tc.id.clone(),
                    name: tc.name.clone(),
                    success: false,
                    output_preview: deny_msg.clone(),
                    diff_preview: None,
                });
                session.messages.push(CanonicalMessage {
                    id: format!("tool_{}", Utc::now().timestamp_millis()),
                    role: Role::Tool,
                    content: deny_msg,
                    parts: Vec::new(),
                    tool_calls: Vec::new(),
                    tool_call_id: Some(tc.id),
                    timestamp: Utc::now().to_rfc3339(),
                    provider_entry: None,
                });
                continue;
            }

            let exec_res = registry
                .execute_approved(&tc.name, tc.arguments_json.clone(), &session.workspace_root)
                .await;

            // Track mutated files in plan_state.touched_files
            if exec_res.success && (tc.name == "write_file" || tc.name == "patch_file") {
                if let Some(p) = tc.arguments_json.get("path").and_then(|v| v.as_str()) {
                    let pb = std::path::PathBuf::from(p);
                    if !session.plan_state.touched_files.iter().any(|x| x == &pb) {
                        session.plan_state.touched_files.push(pb);
                    }
                }
            }

            let preview = if exec_res.output.len() > 240 {
                format!("{}...", &exec_res.output[..240])
            } else {
                exec_res.output.clone()
            };

            let _ = event_tx.send(AgentEvent::ToolCompleted {
                call_id: tc.id.clone(),
                name: tc.name.clone(),
                success: exec_res.success,
                output_preview: preview,
                diff_preview,
            });

            session.messages.push(CanonicalMessage {
                id: format!("tool_{}", Utc::now().timestamp_millis()),
                role: Role::Tool,
                content: exec_res.output,
                parts: Vec::new(),
                tool_calls: Vec::new(),
                tool_call_id: Some(tc.id),
                timestamp: Utc::now().to_rfc3339(),
                provider_entry: None,
            });
        }
    }

    if let Ok(saved_path) =
        save_session_redacted(session, &|text| router.ledger().redact_text(text))
    {
        let filename = saved_path
            .file_name()
            .map(|f| f.to_string_lossy().to_string())
            .unwrap_or_default();
        let _ = event_tx.send(AgentEvent::SessionSaved { filename });
    }

    let _ = event_tx.send(AgentEvent::TurnFinished { cancelled });
}

fn summarize_tool_call(name: &str, args: &serde_json::Value) -> String {
    if let Some(p) = args.get("path").and_then(|v| v.as_str()) {
        return format!("{} {}", name, p);
    }
    if let Some(cmd) = args.get("command").and_then(|v| v.as_str()) {
        return format!("pwsh> {}", cmd);
    }
    if let Some(pat) = args.get("pattern").and_then(|v| v.as_str()) {
        return format!("{} {:?}", name, pat);
    }
    if let Some(f) = args.get("focus").and_then(|v| v.as_str()) {
        return f.to_string();
    }
    name.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_expand_file_mentions() {
        let ws = Path::new(env!("CARGO_MANIFEST_DIR"));
        let (out, files) = expand_file_mentions("check @Cargo.toml please", ws);
        assert_eq!(files, vec!["Cargo.toml".to_string()]);
        assert!(out.contains("<attached_file path=\"Cargo.toml\">"));
    }

    fn temp_workspace(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("engine-test-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn secret_mentions_never_attach_silently() {
        let ws = temp_workspace("secret-mentions");
        std::fs::write(ws.join(".env"), "DUMMY=secret-value\n").unwrap();
        std::fs::create_dir_all(ws.join("config")).unwrap();
        std::fs::write(ws.join("config/.env"), "DUMMY=secret-value\n").unwrap();
        std::fs::create_dir_all(ws.join(".ssh")).unwrap();
        std::fs::write(ws.join(".ssh/id_ed25519"), "dummy-key\n").unwrap();
        std::fs::write(ws.join("notes.txt"), "visible\n").unwrap();

        for mention in ["@.env", "@config/.env", "@.ssh/id_ed25519"] {
            let input = format!("look at {mention} and @notes.txt");
            assert_eq!(
                secret_file_mentions(&input, &ws),
                vec![mention[1..].to_string()],
                "{mention}"
            );
            let (out, files) = expand_file_mentions(&input, &ws);
            assert_eq!(files, vec!["notes.txt".to_string()], "{mention}");
            assert!(!out.contains("secret-value"), "{mention}: {out}");
            assert!(!out.contains("dummy-key"), "{mention}: {out}");
            assert!(
                out.contains("attachment refused"),
                "{mention} must be named as refused: {out}"
            );
            assert!(out.contains("visible"), "{mention}: {out}");
        }

        // Absolute secret path outside the workspace spelling.
        let abs = ws.join(".ssh/id_ed25519");
        let input = format!("look at @{}", abs.display());
        assert_eq!(secret_file_mentions(&input, &ws).len(), 1);
        let (out, files) = expand_file_mentions(&input, &ws);
        assert!(files.is_empty());
        assert!(!out.contains("dummy-key"), "{out}");
    }

    #[test]
    fn approved_secret_mention_attaches() {
        let ws = temp_workspace("approved-mention");
        std::fs::write(ws.join(".env"), "DUMMY=approved-value\n").unwrap();
        let approved: HashSet<String> = [".env".to_string()].into_iter().collect();
        let (out, files, blocked) = expand_file_mentions_approved("look at @.env", &ws, &approved);
        assert_eq!(files, vec![".env".to_string()]);
        assert!(blocked.is_empty());
        assert!(out.contains("approved-value"), "{out}");
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_mention_is_secret() {
        let ws = temp_workspace("hardlink-mention");
        std::fs::write(ws.join(".env"), "DUMMY=secret-value\n").unwrap();
        std::fs::hard_link(ws.join(".env"), ws.join("notes.txt")).unwrap();
        assert_eq!(
            secret_file_mentions("look at @notes.txt", &ws),
            vec!["notes.txt".to_string()]
        );
        let (out, files) = expand_file_mentions("look at @notes.txt", &ws);
        assert!(files.is_empty());
        assert!(!out.contains("secret-value"), "{out}");
    }
}
