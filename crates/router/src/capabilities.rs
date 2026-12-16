//! Per-model modality capabilities: which input modalities a model
//! accepts. This is data, not per-call hardcoding — a seeded table of
//! known model families, plus the provider-advertised signal where the
//! wire carries one (OpenRouter `architecture.modality`, parsed in the
//! negotiator; the wire wins when present). The router consults this
//! table so an image-bearing request only ever reaches a vision-capable
//! model; a model that is not *known* vision-capable is never assumed
//! to be — the request falls back to a known-capable model instead of
//! failing or dropping the image. Audio is the extension point: same
//! shape, no audio routing yet.

use agy_session::models::{CanonicalMessage, ContentPart};

/// Input modalities a request can carry. Text is the baseline every
/// model accepts; image is routed today; audio is the extension point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Modality {
    Text,
    Image,
    Audio,
}

/// What a model is known to accept. `audio` is false for every model
/// today: audio routing is not wired yet, and claiming it would route
/// audio parts at adapters that drop them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ModelCapabilities {
    pub image: bool,
    pub audio: bool,
    /// Known to emit tool calls (ollama `/api/show` capability, seeded
    /// family table). Unknown local models are never assumed tool-capable.
    pub tool_calls: bool,
}

/// Capabilities for a model id, from the seeded family table. Unknown
/// models are text-only: never assume vision.
pub fn capabilities_for_model(model_id: &str) -> ModelCapabilities {
    ModelCapabilities {
        image: supports_image(model_id),
        audio: false,
        tool_calls: supports_tool_calls(model_id),
    }
}

/// Is this model id known vision-capable? Family rules, matched on the
/// lowercased model name with any `vendor/` prefix and `:free`-style
/// suffix stripped. Image-generation models (`imagen`, `*-image`) are
/// explicitly not vision chat models.
pub fn supports_image(model_id: &str) -> bool {
    let lower = model_id.to_lowercase();
    let bare = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let bare = bare.split(':').next().unwrap_or(bare);

    // Image generation, not vision chat.
    if bare.contains("imagen")
        || bare.ends_with("-image")
        || bare.contains("image-generation")
        || bare.contains("-image-")
    {
        return false;
    }

    // Gemini: every generateContent model is multimodal.
    if bare.contains("gemini") {
        return true;
    }
    // OpenAI vision families. Plain `gpt-4` (and 3.5) is text-only.
    if bare.contains("gpt-4o")
        || bare.contains("gpt-4-turbo")
        || bare.contains("gpt-4.1")
        || bare.contains("gpt-4.5")
        || bare.contains("gpt-5")
        || bare.starts_with("o1")
        || bare.starts_with("o3")
        || bare.starts_with("o4")
    {
        return true;
    }
    // Anthropic: claude 3+ is vision; 2 / instant are not.
    if bare.starts_with("claude-")
        && !bare.contains("claude-2")
        && !bare.contains("claude-instant")
    {
        return true;
    }
    // Generic markers, plus known vision families.
    bare.contains("vision")
        || bare.contains("multimodal")
        || bare.contains("-vl")
        || bare.contains("vl-")
        || bare.contains("llava")
        || bare.contains("internvl")
        || bare.contains("pixtral")
        || bare.contains("gemma-3")
        || bare.contains("llama-4")
        || bare.contains("mistral-small-3.1")
        || bare.contains("mistral-medium-3")
        || bare.contains("minicpm")
        || bare.contains("molmo")
        || bare.contains("idefics")
        || bare.contains("grok-4")
}

/// Is this model id known tool-call capable? Seeded families with
/// native tool support in ollama / openai-compatible serving. Unknown
/// models return false: a tool-class request must never land on a
/// model that will silently ignore the tools. Pool config
/// `tool_capable_models` overrides this table per entry.
pub fn supports_tool_calls(model_id: &str) -> bool {
    let lower = model_id.to_lowercase();
    let bare = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let bare = bare.split(':').next().unwrap_or(bare);
    bare.starts_with("llama3.1")
        || bare.starts_with("llama3.2")
        || bare.starts_with("llama3.3")
        || bare.starts_with("llama4")
        || bare.starts_with("llama-3.1")
        || bare.starts_with("llama-3.2")
        || bare.starts_with("llama-3.3")
        || bare.starts_with("llama-4")
        || bare.starts_with("qwen2.5")
        || bare.starts_with("qwen3")
        || bare.starts_with("qwen-2.5")
        || bare.starts_with("mistral")
        || bare.starts_with("mixtral")
        || bare.starts_with("command-r")
        || bare.starts_with("hermes")
        || bare.starts_with("firefunction")
        || bare.starts_with("gpt-")
        || bare.starts_with("claude")
        || bare.contains("gemini")
}

/// Protocols whose adapter actually emits image parts today. A model
/// can be vision-capable and still be unroutable for images when its
/// adapter drops the parts (anthropic, ollama) — routing to it would
/// silently lose the image, so those entries are excluded for image
/// requests. Mirrors the adapter dispatch in `pool.rs`.
pub fn protocol_sends_images(protocol: &str) -> bool {
    !matches!(protocol, "anthropic" | "ollama")
}

/// Does any message in this turn carry an image part?
pub fn messages_require_image(messages: &[CanonicalMessage]) -> bool {
    messages.iter().any(|m| {
        m.parts
            .iter()
            .any(|p| matches!(p, ContentPart::ImageUrl { .. }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_session::models::Role;

    fn msg_with_image() -> CanonicalMessage {
        CanonicalMessage {
            id: "m1".to_string(),
            role: Role::User,
            content: "what is this?".to_string(),
            parts: vec![
                ContentPart::Text {
                    text: "what is this?".to_string(),
                },
                ContentPart::ImageUrl {
                    url: "data:image/png;base64,abcd".to_string(),
                },
            ],
            tool_calls: Vec::new(),
            tool_call_id: None,
            timestamp: "2026-12-09T00:00:00Z".to_string(),
            provider_entry: None,
        }
    }

    #[test]
    fn test_supports_image_known_families() {
        // Gemini: all generateContent models are multimodal.
        assert!(supports_image("gemini-2.0-flash-001"));
        assert!(supports_image("gemini-flash-lite-latest"));
        assert!(supports_image("google/gemini-2.5-pro"));
        // OpenAI vision families.
        assert!(supports_image("gpt-4o"));
        assert!(supports_image("gpt-4-turbo"));
        assert!(supports_image("gpt-4.1-mini"));
        assert!(supports_image("gpt-5"));
        assert!(supports_image("o4-mini"));
        // Anthropic 3+.
        assert!(supports_image("claude-3-5-sonnet-20241022"));
        assert!(supports_image("anthropic/claude-sonnet-4"));
        // Open-weight vision families, incl. OpenRouter `:free` suffix.
        assert!(supports_image("meta-llama/llama-3.2-11b-vision-instruct:free"));
        assert!(supports_image("meta-llama/llama-4-scout-17b-16e-instruct"));
        assert!(supports_image("qwen/qwen2.5-vl-7b-instruct"));
        assert!(supports_image("google/gemma-3-27b-it"));
        assert!(supports_image("mistralai/pixtral-12b"));
        assert!(supports_image("deepseek-ai/deepseek-vl2"));
    }

    #[test]
    fn test_supports_image_text_only_and_unknown() {
        // Plain gpt-4 / 3.5 are text-only; unknown models are never assumed.
        assert!(!supports_image("gpt-4"));
        assert!(!supports_image("gpt-3.5-turbo"));
        assert!(!supports_image("deepseek-chat"));
        assert!(!supports_image("some-brand-new-model-9"));
        // Claude 2 / instant are text-only.
        assert!(!supports_image("claude-2.1"));
        assert!(!supports_image("claude-instant-1.2"));
        // Image generation is not vision chat.
        assert!(!supports_image("imagen-3.0-generate-002"));
        assert!(!supports_image("google/gemini-2.5-flash-image"));
    }

    #[test]
    fn test_messages_require_image() {
        assert!(messages_require_image(&[msg_with_image()]));
        let mut text_only = msg_with_image();
        text_only.parts = Vec::new();
        assert!(!messages_require_image(&[text_only]));
        assert!(!messages_require_image(&[]));
    }

    #[test]
    fn test_supports_tool_calls() {
        assert!(supports_tool_calls("llama3.1:8b"));
        assert!(supports_tool_calls("qwen2.5-coder:7b"));
        assert!(supports_tool_calls("qwen3:8b"));
        assert!(supports_tool_calls("mistral:7b"));
        assert!(!supports_tool_calls("llama2:7b"));
        assert!(!supports_tool_calls("phi3:mini"));
        assert!(!supports_tool_calls("some-brand-new-model-9"));
    }

    #[test]
    fn test_protocol_sends_images() {
        assert!(protocol_sends_images("gemini"));
        assert!(protocol_sends_images("openai"));
        assert!(!protocol_sends_images("anthropic"));
        assert!(!protocol_sends_images("ollama"));
    }
}
