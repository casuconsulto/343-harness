pub use async_trait::async_trait;

pub mod accretion;
pub mod archive;
pub mod adapters;
pub mod capabilities;
pub mod capability;
pub mod compactor;
pub mod config;
pub mod error;
pub mod health;
pub mod ledger;
pub mod negotiator;
pub mod ollama;
pub mod pool;
pub mod probe;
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
    default_config_path, family_from_entry_name, load_router_config, CapabilityTier,
    ConcurrencyConfig, LocalClassifierConfig, ModelTierRule, PoolEntry, RouterConfig,
    RoutingConfig,
};
pub use error::{ErrorAction, ProviderError};
pub use health::{load_router_state, save_router_state, EntryHealth, RouterState};
pub use ledger::{LedgerPage, LedgerQuery, LedgerRow, QuotaSnapshot};
pub use negotiator::{ModelFetcher, ModelListResult, ModelNegotiator, ResolvedModel};
pub use ollama::{IntentClassification, OllamaRouter, TaskComplexity};
#[allow(deprecated)]
pub use pool::PoolRouter;
pub use capability::{EmbedRequest, EmbedResponse, EmbedRole, RerankRequest, RerankResponse};
pub use service::{RoutedEmbed, RoutedRerank};
pub use service::{
    AttemptOutcome, CancelToken, ChatCompletionOutcome, GroupedModel, GroupedModels,
    GroupedPricing, InferenceAttempt, InferencePriority, InferenceRequest, InferenceTurnKind,
    ProviderSection, RoutedCompletion, RouterService, RouterServiceBuilder, RoutingConstraints,
    RoutingError,
};

pub use accretion::{
    apply_config_tier, assign_tier_from_evidence, benchmark_pack_v0, builtin_quirk_registry,
    filter_rotation_pool, parse_candidate_definition_json, parse_candidate_definition_toml,
    rotation_pool_entries, run_benchmark_pack, run_probe_suite, AdapterProbeBackend, BenchmarkPack,
    BenchmarkReport, CandidateState, CapabilityAccounting, DegradationContext, DegradationDecision,
    DegradationPolicy, DegradationStep, DegradedLabel, OzTierOverride, ProbeBackend, ProbeOptions,
    ProbeReport, ProviderCandidate, ProviderCandidateDefinition, QuirkRegistry, TierAssignment,
    TierEvidence, TransitionActor,
};
