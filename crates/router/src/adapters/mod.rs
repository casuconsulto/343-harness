use crate::config::PoolEntry;
use crate::error::ProviderError;
use agy_session::models::{CanonicalMessage, ToolCall};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

pub use reqwest::Client as HttpClient;

pub mod anthropic;
pub mod gemini;
pub mod ollama;
pub mod openai;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RateLimitSnapshot {
    pub remaining_requests: Option<u64>,
    pub limit_requests: Option<u64>,
    pub remaining_tokens: Option<u64>,
    pub limit_tokens: Option<u64>,
    pub reset_requests: Option<String>,
    pub reset_tokens: Option<String>,
    pub mechanism: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompletionResponse {
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
    pub input_tokens: Option<usize>,
    pub output_tokens: Option<usize>,
    #[serde(default)]
    pub served_model: Option<String>,
    #[serde(default)]
    pub rate_limit: Option<RateLimitSnapshot>,
}

/// One provider call, detached from any caller-owned session. Routing may
/// derive/compact `messages` without mutating the session they came from.
pub struct ProviderRequest<'a> {
    pub system_prompt: &'a str,
    pub messages: &'a [CanonicalMessage],
    pub tools: &'a [ToolDefinition],
    pub model: &'a str,
    /// Sampling temperature when the caller pins it (catalog probe
    /// temp 0); None keeps each adapter's existing default.
    pub temperature: Option<f64>,
    /// Output token cap when the caller pins it; None keeps defaults.
    pub max_tokens: Option<usize>,
}

#[async_trait]
pub trait ProviderAdapter: Send + Sync {
    fn protocol(&self) -> &str;

    async fn complete(
        &self,
        client: &reqwest::Client,
        entry: &PoolEntry,
        api_key: Option<&str>,
        request: &ProviderRequest<'_>,
    ) -> Result<CompletionResponse, ProviderError>;
}

/// Protocol -> adapter registry. Unknown protocols are an explicit error;
/// there is no silent OpenAI fallthrough.
#[derive(Clone, Default)]
pub struct AdapterRegistry {
    adapters: HashMap<String, Arc<dyn ProviderAdapter>>,
}

impl AdapterRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn production() -> Self {
        let mut registry = Self::new();
        registry.register(Arc::new(openai::OpenAIAdapter));
        registry.register(Arc::new(anthropic::AnthropicAdapter));
        registry.register(Arc::new(gemini::GeminiAdapter));
        registry.register(Arc::new(ollama::OllamaAdapter));
        registry
    }

    pub fn register(&mut self, adapter: Arc<dyn ProviderAdapter>) {
        self.adapters
            .insert(adapter.protocol().to_string(), adapter);
    }

    pub fn with_adapter(mut self, adapter: Arc<dyn ProviderAdapter>) -> Self {
        self.register(adapter);
        self
    }

    pub fn get(&self, protocol: &str) -> Option<Arc<dyn ProviderAdapter>> {
        self.adapters.get(protocol).cloned()
    }

    pub fn contains(&self, protocol: &str) -> bool {
        self.adapters.contains_key(protocol)
    }

    pub fn protocols(&self) -> Vec<String> {
        let mut protocols: Vec<String> = self.adapters.keys().cloned().collect();
        protocols.sort();
        protocols
    }
}
