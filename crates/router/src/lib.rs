pub mod archive;
pub mod ledger;
pub mod negotiator;
pub mod adapters;
pub mod compactor;
pub mod config;
pub mod error;
pub mod health;
pub mod ollama;
pub mod pool;

pub use adapters::{CompletionResponse, ProviderAdapter, ToolDefinition};
pub use compactor::{compact_session_if_needed, estimate_session_tokens};
pub use config::{
    default_config_path, load_router_config, LocalClassifierConfig, PoolEntry, RouterConfig,
    RoutingConfig,
};
pub use error::{ErrorAction, ProviderError};
pub use health::{load_router_state, save_router_state, EntryHealth, RouterState};
pub use ollama::{IntentClassification, OllamaRouter, TaskComplexity};
pub use pool::PoolRouter;
