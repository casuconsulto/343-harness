use crate::archive::{default_archive_path, Tier, WindowArchive};
use crate::config::RoutingConfig;
use crate::ollama::OllamaRouter;
use agy_session::models::{CanonicalMessage, CanonicalSession, ProviderEvent, Role};
use chrono::Utc;
use tracing::{error, info};

pub fn estimate_session_tokens(session: &CanonicalSession) -> usize {
    let mut total_chars = session.system_prompt.len();
    for msg in &session.messages {
        total_chars += msg.content.len();
        for tc in &msg.tool_calls {
            total_chars += tc.name.len();
            total_chars += tc.arguments_json.to_string().len();
        }
    }
    // Conservative heuristic: ~3.5 chars per token + 20% safety margin -> chars / 3
    total_chars / 3
}

pub async fn compact_session_if_needed(
    session: &mut CanonicalSession,
    context_window: usize,
    routing_cfg: &RoutingConfig,
    ollama_router: Option<&OllamaRouter>,
) -> bool {
    let estimated = estimate_session_tokens(session);
    let threshold = (context_window as f32 * routing_cfg.compact_threshold_ratio) as usize;

    if estimated <= threshold || session.messages.len() <= routing_cfg.keep_recent_messages {
        return false;
    }

    info!(
        "Context tokens (~{}) exceeded threshold ({}) for window {}. Compacting session...",
        estimated, threshold, context_window
    );

    let split_index = session.messages.len().saturating_sub(routing_cfg.keep_recent_messages);
    let older_messages = &session.messages[..split_index];
    let recent_messages = session.messages[split_index..].to_vec();

    // Generate summary: try Ollama if available, otherwise extractive
    let summary_text = if let Some(ollama) = ollama_router {
        match ollama.summarize_messages(older_messages).await {
            Ok(s) => format!("### Prior Session Summary (via local Ollama router):\n{}", s),
            Err(_) => generate_extractive_summary(older_messages),
        }
    } else {
        generate_extractive_summary(older_messages)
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
                &session.session_id,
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
                session.session_id,
                older_messages.len(),
                e
            ),
        }
    }

    let summary_message = CanonicalMessage {
        id: format!("compacted_{}", Utc::now().timestamp()),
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

    let mut new_messages = Vec::new();
    new_messages.push(summary_message);
    new_messages.extend(recent_messages);
    session.messages = new_messages;

    session.provider_events.push(ProviderEvent {
        timestamp: Utc::now().to_rfc3339(),
        entry_name: "compactor".to_string(),
        model: "local".to_string(),
        event_kind: "compacted".to_string(),
        detail: format!("Compacted {} turns into summary", split_index),
    });

    true
}

fn generate_extractive_summary(messages: &[CanonicalMessage]) -> String {
    let mut lines = Vec::new();
    lines.push("### Compacted Conversation Summary:".to_string());
    for (i, msg) in messages.iter().enumerate() {
        let snippet = msg.content.lines().next().unwrap_or("").trim();
        let short = if snippet.len() > 100 {
            format!("{}...", &snippet[..100])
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
