use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionSource {
    Native,
    AgyImport { original_path: Option<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments_json: serde_json::Value,
    /// Gemini `thoughtSignature` from the part that carried this
    /// function call. Gemini 3.x rejects a rebuilt history whose
    /// functionCall parts lack the signature it issued (400
    /// "missing a thought_signature"), so it round-trips with the
    /// call through session/checkpoint serialization. `None` for
    /// every other provider and for pre-signature checkpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thought_signature: Option<String>,
}

/// One content part of a message, in wire order. The harness is
/// content-agnostic: parts pass through exactly as sent — text verbatim,
/// image urls verbatim (usually data: urls, bytes untouched). No
/// processing, resizing, or prompt injection anywhere downstream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentPart {
    Text { text: String },
    ImageUrl { url: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanonicalMessage {
    pub id: String,
    pub role: Role,
    pub content: String,
    /// Content parts as received (text + image_url), in order. Empty for
    /// messages built from a plain string; adapters fall back to `content`
    /// then, so text-only behaviour is unchanged.
    #[serde(default)]
    pub parts: Vec<ContentPart>,
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    #[serde(default)]
    pub tool_call_id: Option<String>,
    pub timestamp: String,
    #[serde(default)]
    pub provider_entry: Option<String>,
}

impl CanonicalMessage {
    /// Provider-facing parts: the stored parts when present, else the
    /// plain text content as a single text part. Text-only messages
    /// therefore behave exactly as before.
    pub fn content_parts(&self) -> Vec<ContentPart> {
        if self.parts.is_empty() {
            if self.content.is_empty() {
                Vec::new()
            } else {
                vec![ContentPart::Text {
                    text: self.content.clone(),
                }]
            }
        } else {
            self.parts.clone()
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanState {
    pub summary: Option<String>,
    #[serde(default)]
    pub checklist: Vec<String>,
    #[serde(default)]
    pub touched_files: Vec<PathBuf>,
    #[serde(default)]
    pub artifact_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderEvent {
    pub timestamp: String,
    pub entry_name: String,
    pub model: String,
    pub event_kind: String, // "selected" | "quota_429" | "auth_or_billing" | "timeout_5xx" | "bad_request_400" | "compacted"
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillDoc {
    pub name: String,
    pub description: String,
    pub instructions: String,
    pub source_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanonicalSession {
    pub session_id: String,
    pub source: SessionSource,
    pub workspace_root: PathBuf,
    pub created_at: String,
    pub updated_at: String,
    pub system_prompt: String,
    #[serde(default)]
    pub active_skills: Vec<SkillDoc>,
    #[serde(default)]
    pub plan_state: PlanState,
    pub messages: Vec<CanonicalMessage>,
    #[serde(default)]
    pub provider_events: Vec<ProviderEvent>,
}
