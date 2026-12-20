//! Durable dev-run kernel (slice 1): tasks, runs, events,
//! approvals, artifacts, worktrees, processes, verification, and
//! recovery over the slice-0 concurrent RouterService.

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
    Budget, CreateTaskRequest, GrantScope, KernelConfig, VerificationSpec, WorkspaceMode,
};
pub use redact::Redactor;
pub use store::{resolve_state_home, KernelStore, StoreError};
