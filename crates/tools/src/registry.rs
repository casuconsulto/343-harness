//! Tool registry. Registration rejects collisions with builtin
//! and kernel-reserved names (slice-1 review B2), and MCP servers
//! are only spawned from explicit caller trust approvals —
//! discovery alone spawns nothing (review B1).

use crate::builtin::{
    GlobSearchTool, GrepSearchTool, ListDirTool, PatchFileTool, ReadFileTool, RunShellTool,
    UpdateFocusTool, UpdateStepsTool, WriteFileTool,
};
use crate::definition::{Tool, ToolContext, ToolExecutionResult};
use crate::gate::{ApprovalRequirement, GateEvaluation, PermissionGate, PermissionPolicy};
use crate::mcp::{
    discover_mcp_servers, McpProcessClient, McpServerDescriptor, McpServerSource, McpSpawnOptions,
    McpToolWrapper, TrustedMcpServer,
};
use crate::path_safety::is_reserved_tool_name;
use router::adapters::ToolDefinition;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tracing::{info, warn};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolOrigin {
    Builtin,
    Mcp { server: String },
    External,
}

#[derive(Debug, Default, Clone)]
pub struct McpLoadReport {
    /// Servers actually spawned (trusted + reachable).
    pub spawned_servers: Vec<String>,
    /// Discovered servers not spawned: no matching trust approval.
    pub skipped_untrusted: Vec<String>,
    /// MCP tools rejected for colliding with an existing/builtin/
    /// kernel-reserved name.
    pub rejected_tools: Vec<String>,
    /// Trusted servers that failed to spawn or list tools.
    pub failed_servers: Vec<(String, String)>,
}

pub struct ToolRegistry {
    tools: HashMap<String, Arc<dyn Tool>>,
    origins: HashMap<String, ToolOrigin>,
    gate: PermissionGate,
}

impl ToolRegistry {
    pub fn new(policy: PermissionPolicy) -> Self {
        let mut registry = Self {
            tools: HashMap::new(),
            origins: HashMap::new(),
            gate: PermissionGate::new(policy),
        };
        registry.register_builtin();
        registry
    }

    fn register_builtin(&mut self) {
        for tool in [
            Arc::new(ReadFileTool) as Arc<dyn Tool>,
            Arc::new(WriteFileTool),
            Arc::new(PatchFileTool),
            Arc::new(ListDirTool),
            Arc::new(GlobSearchTool),
            Arc::new(GrepSearchTool),
            Arc::new(RunShellTool),
            Arc::new(UpdateStepsTool),
            Arc::new(UpdateFocusTool),
        ] {
            let name = tool.name().to_string();
            self.tools.insert(name.clone(), tool);
            self.origins.insert(name, ToolOrigin::Builtin);
        }
    }

    /// Register an external tool. Rejects (returns false) any name
    /// that collides with a builtin, a kernel-reserved name
    /// (`run_process`, `process_control`), or an existing tool —
    /// a registration must never shadow a trusted tool (B2).
    pub fn register_tool(&mut self, tool: Arc<dyn Tool>) -> bool {
        self.try_register_tool(tool, ToolOrigin::External).is_ok()
    }

    pub fn try_register_tool(
        &mut self,
        tool: Arc<dyn Tool>,
        origin: ToolOrigin,
    ) -> Result<(), String> {
        let name = tool.name().to_string();
        if name.trim().is_empty() {
            return Err("tool name is empty".to_string());
        }
        if origin != ToolOrigin::Builtin && is_reserved_tool_name(&name) {
            return Err(format!(
                "tool name '{}' collides with a builtin/kernel-reserved tool",
                name
            ));
        }
        if self.tools.contains_key(&name) {
            return Err(format!("tool name '{}' is already registered", name));
        }
        self.tools.insert(name.clone(), tool);
        self.origins.insert(name, origin);
        Ok(())
    }

    /// Discover MCP servers in/around the workspace. Inert:
    /// spawns nothing, registers nothing.
    pub fn discover_mcp_servers(&self, workspace_root: &Path) -> Vec<McpServerDescriptor> {
        discover_mcp_servers(workspace_root)
    }

    /// Legacy entry point kept for cli/tui/executor callers. It now
    /// only discovers and logs: workspace-configured (and global)
    /// MCP servers are NOT spawned without an explicit trust
    /// approval. Callers that have approval must use
    /// `load_trusted_mcp_servers`; legacy callers that want the
    /// user's own global config must opt in via
    /// `load_mcp_servers_trusting_global_user_config_only`.
    pub async fn load_mcp_servers(&mut self, workspace_root: &Path) {
        for descriptor in discover_mcp_servers(workspace_root) {
            warn!(
                "MCP server '{}' discovered from {:?} config {} but not spawned: \
                 explicit trust approval required (command: {} {:?})",
                descriptor.name,
                descriptor.source,
                descriptor.config_path.display(),
                descriptor.config.command,
                descriptor.config.args
            );
        }
    }

    /// Spawn exactly the discovered servers the caller has
    /// approved via `trusted` (name + command + args must match the
    /// discovered descriptor). Everything else is skipped.
    pub async fn load_trusted_mcp_servers(
        &mut self,
        workspace_root: &Path,
        trusted: &[TrustedMcpServer],
    ) -> McpLoadReport {
        let mut report = McpLoadReport::default();
        for descriptor in discover_mcp_servers(workspace_root) {
            let Some(approval) = trusted.iter().find(|t| t.matches(&descriptor)) else {
                report.skipped_untrusted.push(descriptor.name.clone());
                continue;
            };
            self.spawn_mcp_server(workspace_root, &descriptor, approval, &mut report)
                .await;
        }
        report
    }

    /// Explicit legacy opt-in: trust only the user's global MCP
    /// config (`~/.gemini/config/mcp_config.json`), never workspace
    /// config. Config-declared env is still not applied.
    pub async fn load_mcp_servers_trusting_global_user_config_only(
        &mut self,
        workspace_root: &Path,
    ) -> McpLoadReport {
        let trusted: Vec<TrustedMcpServer> = discover_mcp_servers(workspace_root)
            .iter()
            .filter(|d| d.source == McpServerSource::GlobalUserConfig)
            .map(TrustedMcpServer::from_approved_descriptor)
            .collect();
        self.load_trusted_mcp_servers(workspace_root, &trusted)
            .await
    }

    async fn spawn_mcp_server(
        &mut self,
        workspace_root: &Path,
        descriptor: &McpServerDescriptor,
        approval: &TrustedMcpServer,
        report: &mut McpLoadReport,
    ) {
        let options = McpSpawnOptions {
            env: approval.env.clone(),
            request_timeout: approval.request_timeout,
        };
        let client =
            match McpProcessClient::spawn_with_options(&descriptor.config, workspace_root, options)
                .await
            {
                Ok(client) => Arc::new(client),
                Err(e) => {
                    warn!(
                        "Could not start trusted MCP server '{}': {}",
                        descriptor.name, e
                    );
                    report
                        .failed_servers
                        .push((descriptor.name.clone(), e.to_string()));
                    return;
                }
            };
        let tools = match client.list_tools().await {
            Ok(tools) => tools,
            Err(e) => {
                warn!(
                    "Failed to list tools for MCP server '{}': {}",
                    descriptor.name, e
                );
                client.shutdown().await;
                report
                    .failed_servers
                    .push((descriptor.name.clone(), e.to_string()));
                return;
            }
        };
        report.spawned_servers.push(descriptor.name.clone());
        for (t_name, t_desc, t_schema) in tools {
            let prefixed_name = format!("{}_{}", descriptor.name, t_name);
            let wrapper = McpToolWrapper {
                name: prefixed_name.clone(),
                original_name: t_name,
                description: t_desc,
                input_schema: t_schema,
                client: client.clone(),
            };
            match self.try_register_tool(
                Arc::new(wrapper),
                ToolOrigin::Mcp {
                    server: descriptor.name.clone(),
                },
            ) {
                Ok(()) => info!("Registered MCP tool: {}", prefixed_name),
                Err(reason) => {
                    warn!("Rejected MCP tool '{}': {}", prefixed_name, reason);
                    report.rejected_tools.push(prefixed_name);
                }
            }
        }
        // If every tool was rejected, the client Arc drops here
        // and the server is killed on drop.
    }

    pub fn get_definitions(&self) -> Vec<ToolDefinition> {
        let mut definitions: Vec<ToolDefinition> = self
            .tools
            .values()
            .map(|t| ToolDefinition {
                name: t.name().to_string(),
                description: t.description().to_string(),
                parameters: t.schema(),
            })
            .collect();
        definitions.sort_by(|a, b| a.name.cmp(&b.name));
        definitions
    }

    pub fn has_tool(&self, name: &str) -> bool {
        self.tools.contains_key(name)
    }

    pub fn tool_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.tools.keys().cloned().collect();
        names.sort();
        names
    }

    pub fn tool_origin(&self, name: &str) -> Option<&ToolOrigin> {
        self.origins.get(name)
    }

    pub fn is_mcp_tool(&self, name: &str) -> bool {
        matches!(self.origins.get(name), Some(ToolOrigin::Mcp { .. }))
    }

    /// The tool object's own declared risk class. This — not the
    /// name — is what policy must key trust off (B2). MCP tools
    /// return None (approval required).
    pub fn tool_risk_class(&self, name: &str) -> Option<&'static str> {
        self.tools.get(name).and_then(|t| t.risk_class())
    }

    pub fn evaluate_permission(
        &self,
        name: &str,
        args: &Value,
        workspace_root: &Path,
    ) -> ApprovalRequirement {
        self.evaluate_permission_detailed(name, args, workspace_root)
            .requirement
    }

    pub fn evaluate_permission_detailed(
        &self,
        name: &str,
        args: &Value,
        workspace_root: &Path,
    ) -> GateEvaluation {
        let is_builtin = matches!(self.origins.get(name), Some(ToolOrigin::Builtin));
        self.gate.evaluate_registered(
            name,
            args,
            workspace_root,
            self.tool_risk_class(name),
            is_builtin,
        )
    }

    /// Legacy whole-session approve-always: disabled (fails
    /// closed). Use `set_always_allow_for` with the approved call.
    #[deprecated = "unscoped approve-always is disabled; use set_always_allow_for(tool, args, workspace)"]
    pub fn set_always_allow_session(&self) {
        #[allow(deprecated)]
        self.gate.set_always_allow_session();
    }

    /// Approve-always scoped to the class of the call actually
    /// approved (shell / outside_write / unknown_tool:<name> / …).
    /// Returns false when the class must prompt every time.
    pub fn set_always_allow_for(&self, name: &str, args: &Value, workspace_root: &Path) -> bool {
        let evaluation = self.evaluate_permission_detailed(name, args, workspace_root);
        match evaluation.always_allow_class {
            Some(class) => {
                self.gate.set_always_allow_class(&class);
                true
            }
            None => false,
        }
    }

    /// Execute a tool directly after an event-driven frontend (CLI/TUI/Web UI) has approved it.
    pub async fn execute_approved(
        &self,
        name: &str,
        args: Value,
        workspace_root: &Path,
    ) -> ToolExecutionResult {
        let tool = match self.tools.get(name) {
            Some(t) => t.clone(),
            None => {
                return ToolExecutionResult::error(format!("Tool '{}' not found", name));
            }
        };
        tool.execute(args, workspace_root).await
    }

    /// Execute with an explicit ToolContext (kernel runs). Policy
    /// and approvals are the kernel's job; this is the approved path.
    pub async fn execute_ctx(
        &self,
        name: &str,
        args: Value,
        ctx: &ToolContext,
    ) -> ToolExecutionResult {
        let tool = match self.tools.get(name) {
            Some(t) => t.clone(),
            None => {
                return ToolExecutionResult::error(format!("Tool '{}' not found", name));
            }
        };
        tool.execute_ctx(args, ctx).await
    }

    pub async fn execute(
        &self,
        name: &str,
        args: Value,
        workspace_root: &Path,
    ) -> ToolExecutionResult {
        let tool = match self.tools.get(name) {
            Some(t) => t.clone(),
            None => {
                return ToolExecutionResult::error(format!("Tool '{}' not found", name));
            }
        };

        let is_builtin = matches!(self.origins.get(name), Some(ToolOrigin::Builtin));
        if !self.gate.check_permission_registered(
            name,
            &args,
            workspace_root,
            self.tool_risk_class(name),
            is_builtin,
        ) {
            return ToolExecutionResult::error("Permission denied by user");
        }

        tool.execute(args, workspace_root).await
    }
}
