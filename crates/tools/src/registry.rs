//! Tool registry. Registration rejects collisions with builtin
//! and kernel-reserved names (slice-1 review B2), and MCP servers
//! are only spawned from explicit caller trust approvals —
//! discovery alone spawns nothing (review B1).

use crate::builtin::{
    child_tools, GlobSearchTool, GrepSearchTool, ListDirTool, PatchFileTool, ReadFileTool,
    RunShellTool, UpdateFocusTool, UpdateStepsTool, WriteFileTool,
};
use crate::definition::{Tool, ToolContext, ToolExecutionResult};
use crate::gate::{ApprovalRequirement, GateEvaluation, PermissionGate, PermissionPolicy};
use crate::mcp::{
    discover_mcp_servers, McpProcessClient, McpServerDescriptor, McpServerSource, McpSpawnOptions,
    McpToolWrapper, TrustedMcpServer,
};
use crate::path_safety::{is_reserved_tool_name, path_inside, resolve_tool_path};
use router::adapters::ToolDefinition;
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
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
        // Slice 2 child-agent tools: definitions + declared
        // risk only; execution is kernel-mediated through
        // ToolContext::child_callback (no store handle here).
        for tool in child_tools() {
            let name = tool.name().to_string();
            self.tools.insert(name.clone(), tool);
            self.origins.insert(name, ToolOrigin::Builtin);
        }
    }

    /// Register an external tool. Rejects (returns false) any name
    /// that collides with a builtin, a kernel-reserved name
    /// (`run_process`, `process_control`, `propose_verification`),
    /// or an existing tool — a registration must never shadow a
    /// trusted tool (B2).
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
                 explicit trust approval required ({})",
                router::ledger::redact_secret_patterns(&descriptor.name),
                descriptor.source,
                descriptor.config_path.display(),
                redacted_command_summary(&descriptor.config.command, &descriptor.config.args)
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
            workspace_root: Some(workspace_root.to_path_buf()),
        };
        // Never spawn with cwd = the (untrusted) workspace: a
        // relative command, `python -m`, or `npx` would resolve
        // against repo-controlled files, which no approval bound
        // (re-review B1). Global-config servers run from their
        // config dir; everything else from a neutral dir.
        let Some(spawn_cwd) = mcp_spawn_cwd(descriptor, workspace_root) else {
            // No directory outside the workspace exists to spawn
            // from (workspace is the filesystem root): refuse
            // rather than spawn inside the workspace.
            warn!(
                "Refusing to spawn MCP server '{}': no spawn cwd outside the workspace",
                router::ledger::redact_secret_patterns(&descriptor.name)
            );
            report.failed_servers.push((
                descriptor.name.clone(),
                "no spawn cwd outside the workspace".to_string(),
            ));
            return;
        };
        let client =
            match McpProcessClient::spawn_with_options(&descriptor.config, &spawn_cwd, options)
                .await
            {
                Ok(client) => Arc::new(client),
                Err(e) => {
                    let error = redacted_error_text(&e);
                    warn!(
                        "Could not start trusted MCP server '{}': {}",
                        router::ledger::redact_secret_patterns(&descriptor.name),
                        error
                    );
                    report.failed_servers.push((descriptor.name.clone(), error));
                    return;
                }
            };
        let tools = match client.list_tools().await {
            Ok(tools) => tools,
            Err(e) => {
                let error = redacted_error_text(&e);
                warn!(
                    "Failed to list tools for MCP server '{}': {}",
                    router::ledger::redact_secret_patterns(&descriptor.name),
                    error
                );
                client.shutdown().await;
                report.failed_servers.push((descriptor.name.clone(), error));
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
                Ok(()) => info!(
                    "Registered MCP tool: {}",
                    router::ledger::redact_secret_patterns(&prefixed_name)
                ),
                Err(reason) => {
                    warn!(
                        "Rejected MCP tool '{}': {}",
                        router::ledger::redact_secret_patterns(&prefixed_name),
                        router::ledger::redact_secret_patterns(&reason)
                    );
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

/// Spawn/list error text for logs and the load report:
/// pattern-redacted and bounded, since a server's JSON-RPC
/// error or stderr tail can carry secret-shaped text into
/// both (rereview3 verdict 7 log/error parity).
fn redacted_error_text(error: &anyhow::Error) -> String {
    let redacted = router::ledger::redact_secret_patterns(&format!("{error:#}"));
    redacted.chars().take(500).collect()
}

/// Bounded, redacted one-line summary of an MCP command for
/// logs: the command pattern-redacted and truncated, args
/// counted but never logged (an arg can be a bare secret value
/// no pattern recognizes; rereview2 redaction residual).
fn redacted_command_summary(command: &str, args: &[String]) -> String {
    let redacted = router::ledger::redact_secret_patterns(command);
    let bounded: String = redacted.chars().take(120).collect();
    format!("command: {bounded} ({} args, not logged)", args.len())
}

/// Working directory for an MCP server spawn. Never inside the
/// workspace (re-review B1): cwd is an implicit code-loading path
/// for relative commands, `python -m`, and `npx`, and the
/// workspace is repo-controlled. A global-config server runs
/// from its own config directory (the user's, outside the
/// workspace); any other server runs from the first candidate
/// outside the workspace among home, config/data dirs, the
/// system temp dir, and the workspace's own ancestors — the
/// temp fallback is checked like every other candidate, so a
/// workspace of `/tmp` does not put cwd back inside it
/// (rereview2 B1 residual). None when no outside directory
/// exists (workspace is the filesystem root); the caller
/// refuses to spawn rather than spawn inside.
fn mcp_spawn_cwd(descriptor: &McpServerDescriptor, workspace_root: &Path) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if descriptor.source == McpServerSource::GlobalUserConfig {
        if let Some(config_dir) = descriptor.config_path.parent() {
            candidates.push(config_dir.to_path_buf());
        }
    }
    if let Some(home) = dirs::home_dir() {
        candidates.push(home);
    }
    if let Some(config) = dirs::config_dir() {
        candidates.push(config);
    }
    if let Some(data) = dirs::data_dir() {
        candidates.push(data);
    }
    candidates.push(std::env::temp_dir());
    // Ancestors of the workspace are outside it by construction
    // (parent of /tmp is /); this is the fallback that covers
    // workspace=/tmp and workspace=$HOME shapes.
    let mut ancestor = workspace_root.parent().map(|p| p.to_path_buf());
    while let Some(dir) = ancestor {
        ancestor = dir.parent().map(|p| p.to_path_buf());
        candidates.push(dir);
    }
    mcp_spawn_cwd_from_candidates(workspace_root, &candidates)
}

fn mcp_spawn_cwd_from_candidates(workspace_root: &Path, candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates
        .iter()
        .find(|candidate| {
            candidate.is_dir()
                && !path_inside(
                    workspace_root,
                    &resolve_tool_path(workspace_root, &candidate.to_string_lossy()),
                )
        })
        .cloned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::McpServerConfig;
    use std::collections::HashMap;

    fn descriptor(source: McpServerSource, config_path: PathBuf) -> McpServerDescriptor {
        McpServerDescriptor {
            name: "srv".to_string(),
            config: McpServerConfig {
                command: "python3".to_string(),
                args: vec![],
                env: HashMap::new(),
            },
            source,
            config_path,
        }
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("registry-cwd-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn mcp_spawn_cwd_is_never_the_workspace() {
        let base = temp_dir("base");
        let ws = base.join("workspace");
        let config_dir = base.join("global-config");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&config_dir).unwrap();

        // Global config: runs from its config dir, not the
        // workspace (legacy auto-trust path, re-review B1).
        let global = descriptor(
            McpServerSource::GlobalUserConfig,
            config_dir.join("mcp_config.json"),
        );
        let cwd = mcp_spawn_cwd(&global, &ws).unwrap();
        assert_eq!(cwd, config_dir);
        assert!(!path_inside(
            &ws,
            &resolve_tool_path(&ws, &cwd.to_string_lossy())
        ));

        // Workspace config (explicitly trusted): still not the
        // workspace or its .agents dir.
        let agents = ws.join(".agents");
        std::fs::create_dir_all(&agents).unwrap();
        let workspace_cfg = descriptor(
            McpServerSource::WorkspaceConfig,
            agents.join("mcp_config.json"),
        );
        let cwd = mcp_spawn_cwd(&workspace_cfg, &ws).unwrap();
        assert_ne!(cwd, ws);
        assert!(
            !path_inside(&ws, &resolve_tool_path(&ws, &cwd.to_string_lossy())),
            "spawn cwd {cwd:?} inside workspace {ws:?}"
        );

        // Global config dir that happens to sit inside the
        // workspace does not get used either.
        let inside = descriptor(
            McpServerSource::GlobalUserConfig,
            agents.join("mcp_config.json"),
        );
        let cwd = mcp_spawn_cwd(&inside, &ws).unwrap();
        assert!(
            !path_inside(&ws, &resolve_tool_path(&ws, &cwd.to_string_lossy())),
            "spawn cwd {cwd:?} inside workspace {ws:?}"
        );
    }

    #[test]
    fn mcp_spawn_cwd_temp_fallback_not_inside_workspace() {
        // Rereview2 B1 residual: workspace = the temp dir itself
        // must not make the temp fallback the spawn cwd.
        let ws = std::env::temp_dir();
        let descriptor = descriptor(
            McpServerSource::WorkspaceConfig,
            ws.join(".agents/mcp_config.json"),
        );
        let cwd = mcp_spawn_cwd(&descriptor, &ws).unwrap();
        assert!(
            !path_inside(&ws, &resolve_tool_path(&ws, &cwd.to_string_lossy())),
            "spawn cwd {cwd:?} inside workspace {ws:?}"
        );
        // Candidate selection itself: inside candidates are
        // skipped, and no outside candidate means None (refuse).
        let base = temp_dir("candidates");
        let inner = base.join("inner");
        std::fs::create_dir_all(&inner).unwrap();
        assert_eq!(mcp_spawn_cwd_from_candidates(&base, &[inner.clone()]), None);
        assert_eq!(
            mcp_spawn_cwd_from_candidates(&inner, &[inner.clone(), base.clone()]),
            Some(base)
        );
    }

    #[test]
    fn spawn_error_text_redacts_and_bounds() {
        let dummy = "dummy-secret-value-123456";
        let error = anyhow::anyhow!("MCP error: auth failed api_key={dummy}");
        let text = redacted_error_text(&error);
        assert!(!text.contains(dummy), "{text}");
        assert!(text.contains("[redacted]"), "{text}");
        let long = anyhow::anyhow!("{}", "x".repeat(5000));
        assert!(redacted_error_text(&long).chars().count() <= 500);
    }

    #[test]
    fn command_summary_redacts_and_bounds() {
        let dummy = "dummy-secret-value-123456";
        let summary = redacted_command_summary(
            &format!("server --api-key={dummy}"),
            &[dummy.to_string(), "--flag".to_string()],
        );
        assert!(!summary.contains(dummy), "{summary}");
        assert!(summary.contains("[redacted]"), "{summary}");
        assert!(summary.contains("2 args, not logged"), "{summary}");
        let long = redacted_command_summary(&"x".repeat(500), &[]);
        assert!(long.chars().count() < 200, "{long}");
    }
}
