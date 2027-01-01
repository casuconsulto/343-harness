//! Provider accretion + degradation policy (slice 4 spec §§6, 9).
//!
//! Additive only: nothing here changes live routing. Candidates
//! start disabled and absent from rotation; the probe suite and
//! benchmark pack produce recorded evidence; tier assignment rests
//! on that evidence (config lowers freely, raising needs a recorded
//! oz override); quirks are fixture-backed registry entries; the
//! degradation ladder never drops below a task's tier floor.
//!
//! Kernel/CLI lanes consume these types for the registry tables,
//! api, and cli surfaces (spec §11); persistence lives there, the
//! policy/evidence types live here.

pub mod benchmark;
pub mod candidate;
pub mod degradation;
pub mod probe;
pub mod quirk;

pub use benchmark::{
    apply_config_tier, assign_tier_from_evidence, benchmark_pack_v0, run_benchmark_pack,
    score_benchmark_response, BenchmarkPack, BenchmarkReport, BenchmarkResponse, BenchmarkTask,
    BenchmarkTaskKind, BenchmarkTaskScore, OzTierOverride, RubricCheck, TierAssignment, TierError,
    TierEvidence, TierSource, BENCHMARK_PACK_V0_VERSION,
};
pub use candidate::{
    candidate_env_prefix, filter_rotation_pool, is_env_var_name, looks_like_secret_value,
    parse_candidate_definition_json, parse_candidate_definition_toml, reject_literal_secret_fields,
    rotation_pool_entries, validate_candidate_against_pool, validate_candidate_base_url,
    CandidateError, CandidateState, CandidateTransition, ProviderCandidate,
    ProviderCandidateDefinition, TransitionActor, TransitionActorKind, SYSTEM_ENV_DENYLIST,
};
pub use degradation::{
    check_tier_meets_floor, ensure_tier_meets_floor, shape_tool_subset, shaping_for_tier,
    CapabilityAccounting, DegradationContext, DegradationDecision, DegradationError,
    DegradationPolicy, DegradationStep, DegradedLabel, TierDriftAssessment, VerificationRecord,
    WeakModelShapingProfile,
};
pub use probe::{
    recommended_quota_rails, redact_probe_text, run_probe_suite, AdapterProbeBackend,
    ErrorProbeKind, ErrorShape, ProbeBackend, ProbeCheck, ProbeCompletionRequest, ProbeEnvironment,
    ProbeKind, ProbeLimits, ProbeModelSummary, ProbeOptions, ProbePurpose, ProbeReport,
    ProbeStatus, QuotaDiscovery, QuotaRails, QuotaSource, StreamingProbeOutcome,
};
pub use quirk::{
    builtin_quirk_registry, detect_opaque_field_drops, detect_tool_call_opaque_drops,
    fixture_value_is_redacted, gemini_schema_sanitization_fixture,
    gemini_thought_signature_fixture, replay_quirk_entry, replay_schema_sanitization_fixture,
    replay_thought_signature_fixture, QuirkEntry, QuirkError, QuirkFixture, QuirkKind,
    QuirkRegistry, QuirkReplayOutcome, OPAQUE_TOOL_CALL_FIELDS,
};
