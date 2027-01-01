use crate::archive::{default_archive_path, Tier, WindowArchive};
use crate::config::RoutingConfig;
use crate::ollama::OllamaRouter;
use agy_session::models::{CanonicalMessage, CanonicalSession, ProviderEvent, Role};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tracing::{error, info};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactionRecord {
    pub original_message_count: usize,
    pub derived_message_count: usize,
    pub compacted_message_count: usize,
    pub estimated_tokens_before: usize,
    pub estimated_tokens_after: usize,
    pub summary_source: String,
}

pub fn estimate_messages_tokens(system_prompt: &str, messages: &[CanonicalMessage]) -> usize {
    let mut total_chars = system_prompt.len();
    for msg in messages {
        // `content` mirrors text parts for most messages; count the
        // larger representation once instead of double-counting both.
        let parts_text_len: usize = msg
            .parts
            .iter()
            .map(|part| match part {
                agy_session::models::ContentPart::Text { text } => text.len(),
                agy_session::models::ContentPart::ImageUrl { .. } => 3_000,
            })
            .sum();
        total_chars += msg.content.len().max(parts_text_len);
        for tc in &msg.tool_calls {
            total_chars += tc.name.len();
            total_chars += tc.arguments_json.to_string().len();
        }
    }
    // Conservative heuristic: ~3.5 chars per token + safety margin.
    total_chars / 3
}

pub fn estimate_session_tokens(session: &CanonicalSession) -> usize {
    estimate_messages_tokens(&session.system_prompt, &session.messages)
}

/// Derive a compacted message list without mutating the caller's session.
///
/// The latest user message and trailing unresolved tool results (with the
/// assistant tool-call message that produced them) are preserved verbatim.
/// Returns the original messages and `None` when compaction is unnecessary
/// or cannot safely reduce the history.
pub async fn compact_messages_if_needed(
    session_id: &str,
    system_prompt: &str,
    messages: &[CanonicalMessage],
    context_window: usize,
    routing_cfg: &RoutingConfig,
    ollama_router: Option<&OllamaRouter>,
) -> (Vec<CanonicalMessage>, Option<CompactionRecord>) {
    compact_messages_to_target(
        session_id,
        system_prompt,
        messages,
        context_window,
        None,
        routing_cfg,
        ollama_router,
    )
    .await
}

pub async fn compact_messages_to_target(
    session_id: &str,
    system_prompt: &str,
    messages: &[CanonicalMessage],
    context_window: usize,
    target_tokens: Option<usize>,
    routing_cfg: &RoutingConfig,
    ollama_router: Option<&OllamaRouter>,
) -> (Vec<CanonicalMessage>, Option<CompactionRecord>) {
    let estimated = estimate_messages_tokens(system_prompt, messages);
    let ratio_threshold = (context_window as f32 * routing_cfg.compact_threshold_ratio) as usize;
    let threshold = target_tokens
        .map(|target| target.min(ratio_threshold.max(1)))
        .unwrap_or(ratio_threshold);
    // keep_recent_messages = 0 is config-reachable; clamp to 1 so the
    // split can never start at messages.len() and index out of bounds
    // in the tool-tail walk-back below.
    let keep_recent = routing_cfg.keep_recent_messages.max(1);
    if estimated <= threshold || messages.len() <= keep_recent {
        return (messages.to_vec(), None);
    }

    let mut split_index = messages.len().saturating_sub(keep_recent);

    // Do not orphan tool results from the assistant message that called
    // the tools. Walk back over a trailing tool-result run.
    while split_index > 0 && messages[split_index].role == Role::Tool {
        split_index -= 1;
    }

    // Preserve the latest user instruction verbatim.
    let latest_user = messages.iter().rposition(|m| m.role == Role::User);
    if let Some(latest_user) = latest_user {
        split_index = split_index.min(latest_user);
    }

    if split_index == 0 {
        return (messages.to_vec(), None);
    }

    // If a hard target was given (candidate context fit), compact more
    // aggressively when the default split still exceeds it: move the
    // split later, up to the latest user message, estimating the
    // extractive summary size as we go.
    if let Some(target) = target_tokens {
        let max_split = latest_user.unwrap_or(messages.len());
        while split_index < max_split {
            let recent_estimate = estimate_messages_tokens(system_prompt, &messages[split_index..]);
            let summary_estimate = split_index * 40 + 64;
            if recent_estimate + summary_estimate <= target {
                break;
            }
            split_index += 1;
            while split_index < max_split && messages[split_index].role == Role::Tool {
                split_index += 1;
            }
        }
    }

    info!(
        "Context tokens (~{}) exceeded threshold ({}) for window {}. Deriving compacted messages...",
        estimated, threshold, context_window
    );

    let older_messages = &messages[..split_index];
    let recent_messages = messages[split_index..].to_vec();

    let (summary_text, summary_source) = if let Some(ollama) = ollama_router {
        match ollama.summarize_messages(older_messages).await {
            Ok(s) => (
                format!(
                    "### Prior Session Summary (via local Ollama router):\n{}",
                    s
                ),
                "ollama".to_string(),
            ),
            Err(_) => (
                generate_extractive_summary(older_messages),
                "extractive".to_string(),
            ),
        }
    } else {
        (
            generate_extractive_summary(older_messages),
            "extractive".to_string(),
        )
    };

    // archive write path: the rotated window lands verbatim in
    // sqlite before the summary replaces it, so compaction is
    // not lossy. a failed archive write is loud, never silent:
    // compaction still proceeds (availability), and the error
    // names the window that was not preserved.
    if routing_cfg.archive_enabled {
        let path = if routing_cfg.archive_path.is_empty() {
            default_archive_path()
        } else {
            std::path::PathBuf::from(&routing_cfg.archive_path)
        };
        let tier = Tier::parse(&routing_cfg.archive_tier);
        match WindowArchive::open(&path).and_then(|mut archive| {
            archive.write_rotation(
                session_id,
                0,
                older_messages,
                &summary_text,
                tier,
            )
        }) {
            Ok(window_id) => info!(
                "archived rotated window {} ({} messages) to {}",
                window_id,
                older_messages.len(),
                path.display()
            ),
            Err(e) => error!(
                "window archive write failed for session {} ({} messages NOT preserved): {:#}",
                session_id,
                older_messages.len(),
                e
            ),
        }
    }

    let summary_message = CanonicalMessage {
        id: format!("compacted_{}", Utc::now().timestamp_millis()),
        role: Role::User,
        content: format!(
            "[Notice: Prior conversation turns were compacted to preserve context space]\n\n{}",
            summary_text
        ),
        parts: Vec::new(),
        tool_calls: Vec::new(),
        tool_call_id: None,
        timestamp: Utc::now().to_rfc3339(),
        provider_entry: Some("compactor".to_string()),
    };

    let mut summary_message = summary_message;
    if let Some(target) = target_tokens {
        // Cap the summary itself so derived messages fit the target when
        // the preserved recent tail fits on its own.
        let recent_estimate = estimate_messages_tokens(system_prompt, &recent_messages);
        let summary_budget_tokens = target.saturating_sub(recent_estimate);
        let summary_budget_chars = summary_budget_tokens.saturating_mul(3);
        if summary_message.content.len() > summary_budget_chars {
            let mut truncated: String = summary_message
                .content
                .chars()
                .take(summary_budget_chars.saturating_sub(32))
                .collect();
            truncated.push_str("\n[summary truncated to fit context]");
            summary_message.content = truncated;
        }
    }

    let mut derived = Vec::with_capacity(recent_messages.len() + 1);
    derived.push(summary_message);
    derived.extend(recent_messages);
    let estimated_after = estimate_messages_tokens(system_prompt, &derived);
    let record = CompactionRecord {
        original_message_count: messages.len(),
        derived_message_count: derived.len(),
        compacted_message_count: split_index,
        estimated_tokens_before: estimated,
        estimated_tokens_after: estimated_after,
        summary_source,
    };
    (derived, Some(record))
}

/// Compatibility wrapper for explicit user-requested session compaction
/// (`/compact`). Routing uses the derived form above and never calls this.
pub async fn compact_session_if_needed(
    session: &mut CanonicalSession,
    context_window: usize,
    routing_cfg: &RoutingConfig,
    ollama_router: Option<&OllamaRouter>,
) -> bool {
    let (derived, record) = compact_messages_if_needed(
        &session.session_id,
        &session.system_prompt,
        &session.messages,
        context_window,
        routing_cfg,
        ollama_router,
    )
    .await;
    let Some(record) = record else {
        return false;
    };
    session.messages = derived;
    session.provider_events.push(ProviderEvent {
        timestamp: Utc::now().to_rfc3339(),
        entry_name: "compactor".to_string(),
        model: "local".to_string(),
        event_kind: "compacted".to_string(),
        detail: format!(
            "Compacted {} turns into summary",
            record.compacted_message_count
        ),
    });
    true
}

fn generate_extractive_summary(messages: &[CanonicalMessage]) -> String {
    let mut lines = Vec::new();
    lines.push("### Compacted Conversation Summary:".to_string());
    for (i, msg) in messages.iter().enumerate() {
        let snippet = msg.content.lines().next().unwrap_or("").trim();
        let short = if snippet.chars().count() > 100 {
            format!("{}...", snippet.chars().take(100).collect::<String>())
        } else {
            snippet.to_string()
        };

        if !short.is_empty() {
            lines.push(format!("* Turn {}: [{:?}] {}", i + 1, msg.role, short));
        }

        for tc in &msg.tool_calls {
            lines.push(format!("  - Called tool: `{}`", tc.name));
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_session::models::ToolCall;

    fn msg(id: &str, role: Role, content: String) -> CanonicalMessage {
        CanonicalMessage {
            id: id.to_string(),
            role,
            content,
            parts: Vec::new(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            timestamp: "2026-12-19T00:00:00Z".to_string(),
            provider_entry: None,
        }
    }

    #[tokio::test]
    async fn derived_compaction_preserves_latest_user_and_tool_tail() {
        let mut messages = Vec::new();
        for i in 0..20 {
            messages.push(msg(
                &format!("old-{i}"),
                if i % 2 == 0 {
                    Role::User
                } else {
                    Role::Assistant
                },
                "x".repeat(300),
            ));
        }
        messages.push(msg("latest", Role::User, "latest instruction".to_string()));
        let mut assistant = msg("assistant-tools", Role::Assistant, String::new());
        assistant.tool_calls.push(ToolCall {
            id: "call-1".to_string(),
            name: "read_file".to_string(),
            arguments_json: serde_json::json!({"path":"README.md"}),
            thought_signature: None,
        });
        messages.push(assistant);
        let mut tool = msg("tool-result", Role::Tool, "tool output".to_string());
        tool.tool_call_id = Some("call-1".to_string());
        messages.push(tool);

        let original = messages.clone();
        let cfg = RoutingConfig {
            keep_recent_messages: 1,
            ..RoutingConfig::default()
        };
        let (derived, record) =
            compact_messages_if_needed("test-session", "system", &messages, 1_000, &cfg, None).await;
        assert_eq!(messages, original, "caller messages must not mutate");
        assert!(record.is_some());
        assert!(derived.iter().any(|m| m.id == "latest"));
        assert!(derived.iter().any(|m| m.id == "assistant-tools"));
        assert!(derived.iter().any(|m| m.id == "tool-result"));
        assert!(derived.len() < original.len());
    }

    #[tokio::test]
    async fn compaction_with_zero_keep_recent_does_not_panic() {
        // keep_recent_messages = 0 used to start the split at
        // messages.len() and index out of bounds in the walk-back.
        let mut messages = Vec::new();
        for i in 0..20 {
            messages.push(msg(
                &format!("old-{i}"),
                if i % 2 == 0 {
                    Role::User
                } else {
                    Role::Assistant
                },
                "x".repeat(300),
            ));
        }
        messages.push(msg("latest", Role::User, "latest instruction".to_string()));
        let cfg = RoutingConfig {
            keep_recent_messages: 0,
            ..RoutingConfig::default()
        };
        let (derived, record) =
            compact_messages_if_needed("test-session", "system", &messages, 1_000, &cfg, None).await;
        assert!(record.is_some());
        assert!(derived.iter().any(|m| m.id == "latest"));
        assert!(derived.len() < messages.len());
    }
}
