//! Durable dev-run kernel (slice 1): tasks, runs, events,
//! approvals, artifacts, worktrees, processes, verification, and
//! recovery over the slice-0 concurrent RouterService.

pub(crate) mod child_store;
pub mod executor;
pub mod kernel;
pub mod model;
pub mod policy;
pub mod process;
pub mod redact;
pub mod sha256;
pub mod store;
pub mod worktree;

pub use kernel::{Kernel, KernelBuilder, RegistryFactory};
pub use model::{
    Budget, BudgetConsumption, BudgetRelease, BudgetReservationRow, BudgetStatus,
    CancelCascadeResult, ChildPolicy, CreateTaskRequest, GrantScope, InheritedGrantRequest,
    IntegrationMark, IntegrationStatus, KernelConfig, RootSummary, SpawnChildRequest, SpawnedChild,
    TaskTreeNode, VerificationSpec, WorkspaceMode,
};
pub use redact::Redactor;
pub use store::{resolve_state_home, OwnerStore, ReadOnlyStore, StoreError};
