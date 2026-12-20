pub mod builtin;
pub mod definition;
pub mod diff;
pub mod gate;
pub mod mcp;
pub mod registry;

pub use definition::{GrantScope, Tool, ToolContext, ToolExecutionResult};
pub use gate::{ApprovalRequirement, PermissionGate, PermissionPolicy};
pub use registry::ToolRegistry;
