pub use async_trait::async_trait;

pub mod adapters;
pub mod capabilities;
pub mod compactor;
pub mod config;
pub mod error;
pub mod health;
pub mod ledger;
pub mod negotiator;
pub mod ollama;
pub mod pool;
pub mod service;

pub use adapters::{
    AdapterRegistry, CompletionResponse, ProviderAdapter, ProviderRequest, ToolDefinition,
};
pub use capabilities::{
    capabilities_for_model, messages_require_image, protocol_sends_images, supports_image,
    supports_tool_calls, Modality, ModelCapabilities,
};
pub use compactor::{
    compact_messages_if_needed, compact_messages_to_target, compact_session_if_needed,
    estimate_messages_tokens, estimate_session_tokens, CompactionRecord,
};
pub use config::{
    default_config_path, load_router_config, CapabilityTier, ConcurrencyConfig,
    LocalClassifierConfig, ModelTierRule, PoolEntry, RouterConfig, RoutingConfig,
};
pub use error::{ErrorAction, ProviderError};
pub use health::{load_router_state, save_router_state, EntryHealth, RouterState};
pub use ledger::QuotaSnapshot;
pub use negotiator::{ModelFetcher, ModelListResult, ModelNegotiator, ResolvedModel};
pub use ollama::{IntentClassification, OllamaRouter, TaskComplexity};
#[allow(deprecated)]
pub use pool::PoolRouter;
pub use service::{
    AttemptOutcome, CancelToken, ChatCompletionOutcome, InferenceAttempt, InferencePriority,
    InferenceRequest, InferenceTurnKind, RoutedCompletion, RouterService, RouterServiceBuilder,
    RoutingConstraints, RoutingError,
};
