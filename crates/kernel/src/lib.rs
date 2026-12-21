//! Durable dev-run kernel (slice 1): tasks, runs, events,
//! approvals, artifacts, worktrees, processes, verification, and
//! recovery over the slice-0 concurrent RouterService.

pub mod accretion;
pub(crate) mod child_store;
pub mod executor;
pub mod kernel;
pub mod model;
pub mod policy;
pub mod process;
pub mod redact;
pub mod sha256;
pub mod store;
pub mod views;
pub mod worktree;

pub use kernel::{Kernel, KernelBuilder, RegistryFactory};
pub use accretion::{
    authorize_transition, check_brief_reference, check_self_task_mode, derive_source_kind,
    harness_version_satisfies, is_harness_repo, is_protected_path, normalize_remote_url,
    parse_manifest_json, parse_semver, protected_path_root, reject_secret_shaped, repo_remote_url,
    valid_content_hash, validate_manifest, validate_provider_candidate_definition,
    validate_skill_allowlist, verify_content_hash, Actor, ActorSurface, ArtifactKind, AuthorKind,
    BriefReferenceCheck, Channel, ExecutionMode, Manifest, PinViolation, Provenance,
    PromotionRequestRow, ProviderCandidateRow, ProviderCandidateState, QuirkFixtureRow,
    RegistryArtifactRow, RegistryPromotionRow, RiskClass, TaskArtifactPinRow, CAPABILITIES,
    CAPABILITY_VOCAB_VERSION, WIDENING_MANIFEST_FIELDS,
};
pub use model::{
    tier_rank, AccretionConfig, Budget, BudgetConsumption, BudgetRelease, BudgetReservationRow,
    BudgetStatus, CancelCascadeResult, ChildPolicy, CreateTaskRequest, DegradedInfo, GrantScope,
    InheritedGrantRequest, IntegrationMark, IntegrationStatus, KernelConfig, RootSummary,
    SpawnChildRequest, SpawnedChild, TaskTreeNode, VerificationSpec, WorkspaceMode,
};
pub use redact::Redactor;
pub use store::{resolve_state_home, OwnerStore, ReadOnlyStore, StoreError};
pub use views::{
    diff_bundles, diff_components, empty_snapshot, fold_snapshot_event, parse_generation_lines,
    presence_for_run, prompt_from_vocabulary, validate_bundle, ViewBundle, ViewBundleFile,
    ViewComponent, ViewManifest, ViewPatchRecord, ViewRecord, ViewSessionRecord, ViewVersionRecord,
    DEFAULT_MAX_BUNDLE_BYTES, VIEW_CAPABILITIES, VIEW_CONTRACT_VERSION,
};
