//! Compatibility shim. The concurrent router lives in `service.rs`;
//! `PoolRouter` is retained as a deprecated alias during migration.

pub use crate::service::{
    parse_openrouter_key_quota, AttemptOutcome, CancelToken, ChatCompletionOutcome,
    InferenceAttempt, InferencePriority, InferenceRequest, RoutedCompletion, RouterService,
    RouterServiceBuilder, RoutingConstraints, RoutingError,
};

#[deprecated(note = "use RouterService; routing is concurrent and cloneable")]
pub type PoolRouter = RouterService;
