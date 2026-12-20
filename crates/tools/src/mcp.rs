//! MCP server discovery and process client.
//!
//! Trust model (slice-1 review B1): discovering a config never
//! spawns anything. Workspace config (`.agents/mcp_config.json`,
//! `.gemini/mcp_config.json`) is repo-controlled — including config
//! an agent planted in a worktree — and is untrusted by default.
//! Spawning requires an explicit `TrustedMcpServer` approval naming
//! the server, command, and args, passed by the caller. The spawn
//! environment is allowlisted (`env_clear` + the process-manager
//! allowlist); config-declared env is applied only when the caller
//! explicitly passes it in the approval/options. Stderr is piped
//! and drained, requests time out, and the child is killed on drop
//! (review M4).

use crate::definition::{Tool, ToolExecutionResult};
use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tracing::{debug, warn};

/// Environment keys passed through to MCP servers (the shared
/// process allowlist; provider keys are never inherited).
pub const MCP_ENV_ALLOWLIST: &[&str] = crate::path_safety::PROCESS_ENV_ALLOWLIST;

pub const DEFAULT_MCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Bounds for captured MCP stderr (re-review M3): a server must
/// not be able to grow memory or smuggle raw secrets into logs /
/// error text through its stderr stream.
pub const MAX_MCP_STDERR_LINES: usize = 50;
pub const MAX_MCP_STDERR_LINE_CHARS: usize = 500;
const MAX_MCP_STDERR_READ_BYTES: usize = 8192;

/// Redact secret-shaped patterns and bound length. Applied at
/// capture time so the stored tail, debug log, and any error
/// embedding the tail are all clean.
fn sanitize_mcp_text(text: &str) -> String {
    let redacted = router::ledger::redact_secret_patterns(text.trim_end());
    redacted.chars().take(MAX_MCP_STDERR_LINE_CHARS).collect()
}

/// Error text for a JSON-RPC `error` value: server-controlled,
/// so pattern-redacted and bounded like stderr before it can
/// reach a tool result, log, or persisted error (rereview3
/// verdict 7 log/error parity).
fn mcp_error_message(err: &Value) -> String {
    format!("MCP error: {}", sanitize_mcp_text(&err.to_string()))
}

fn record_stderr_line(tail: &Arc<std::sync::Mutex<VecDeque<String>>>, raw: &[u8]) {
    let line = sanitize_mcp_text(&String::from_utf8_lossy(raw));
    if line.is_empty() {
        return;
    }
    debug!("mcp stderr: {}", line);
    if let Ok(mut guard) = tail.lock() {
        if guard.len() >= MAX_MCP_STDERR_LINES {
            guard.pop_front();
        }
        guard.push_back(line);
    }
}

/// PATH for a spawned server with cwd-relative entries removed:
/// an empty entry, `.`, or a relative entry would let the
/// workspace (or any cwd) shadow the approved command
/// (re-review B1). Absolute entries inside the workspace are
/// dropped too (rereview2 B1 residual): a repo-controlled
/// `bin/` on PATH shadows the approved command exactly like a
/// relative entry does.
fn sanitized_path_env(value: &str, workspace_root: Option<&Path>) -> String {
    let separator = if cfg!(windows) { ';' } else { ':' };
    value
        .split(separator)
        .filter(|entry| {
            let entry = entry.trim();
            if entry.is_empty() || entry == "." || !Path::new(entry).is_absolute() {
                return false;
            }
            match workspace_root {
                Some(workspace) => !crate::path_safety::path_inside(
                    workspace,
                    &crate::path_safety::resolve_tool_path(workspace, entry),
                ),
                None => true,
            }
        })
        .collect::<Vec<_>>()
        .join(&separator.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpConfig {
    #[serde(rename = "mcpServers", default)]
    pub mcp_servers: HashMap<String, McpServerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct McpServerConfig {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
}

/// Where a discovered server config came from. Workspace config is
/// repo-controlled and untrusted; global user config is the user's
/// own, but still only spawned on explicit caller opt-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum McpServerSource {
    GlobalUserConfig,
    WorkspaceConfig,
}

/// A discovered MCP server. Discovery is inert: holding a
/// descriptor spawns nothing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerDescriptor {
    pub name: String,
    pub config: McpServerConfig,
    pub source: McpServerSource,
    pub config_path: PathBuf,
}

/// An explicit caller approval to spawn one MCP server, binding
/// name + command + args. Constructing this is the trust decision;
/// it must come from a human approval or an explicit operator
/// opt-in, never from the config file itself.
#[derive(Debug, Clone, PartialEq)]
pub struct TrustedMcpServer {
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    /// Env explicitly passed by the caller. Config-declared env is
    /// NOT applied unless the caller copies it in here.
    pub env: HashMap<String, String>,
    pub request_timeout: Duration,
}

impl TrustedMcpServer {
    pub fn approve(name: impl Into<String>, command: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            name: name.into(),
            command: command.into(),
            args,
            env: HashMap::new(),
            request_timeout: DEFAULT_MCP_REQUEST_TIMEOUT,
        }
    }

    /// Approve exactly the discovered descriptor the caller has
    /// reviewed (name + command + args pinned; env stays empty
    /// until `with_env`).
    pub fn from_approved_descriptor(descriptor: &McpServerDescriptor) -> Self {
        Self::approve(
            descriptor.name.clone(),
            descriptor.config.command.clone(),
            descriptor.config.args.clone(),
        )
    }

    pub fn with_env(mut self, env: HashMap<String, String>) -> Self {
        self.env = env;
        self
    }

    pub fn with_request_timeout(mut self, timeout: Duration) -> Self {
        self.request_timeout = timeout;
        self
    }

    pub fn matches(&self, descriptor: &McpServerDescriptor) -> bool {
        self.name == descriptor.name
            && self.command == descriptor.config.command
            && self.args == descriptor.config.args
    }
}

fn read_mcp_config(path: &Path) -> Option<McpConfig> {
    let content = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<McpConfig>(&content).ok()
}

/// Discover MCP servers from global user config and workspace
/// config. Returns descriptors only; spawns nothing. A workspace
/// entry shadows a global entry of the same name and carries the
/// workspace (untrusted) source, so it cannot inherit global trust.
pub fn discover_mcp_servers(workspace_root: &Path) -> Vec<McpServerDescriptor> {
    let global_path =
        dirs::home_dir().map(|home| home.join(".gemini").join("config").join("mcp_config.json"));
    discover_mcp_servers_with_global(workspace_root, global_path.as_deref())
}

pub fn discover_mcp_servers_with_global(
    workspace_root: &Path,
    global_config_path: Option<&Path>,
) -> Vec<McpServerDescriptor> {
    let mut by_name: HashMap<String, McpServerDescriptor> = HashMap::new();
    if let Some(global_path) = global_config_path {
        if let Some(cfg) = read_mcp_config(global_path) {
            for (name, config) in cfg.mcp_servers {
                by_name.insert(
                    name.clone(),
                    McpServerDescriptor {
                        name,
                        config,
                        source: McpServerSource::GlobalUserConfig,
                        config_path: global_path.to_path_buf(),
                    },
                );
            }
        }
    }
    for path in [
        workspace_root.join(".agents").join("mcp_config.json"),
        workspace_root.join(".gemini").join("mcp_config.json"),
    ] {
        if let Some(cfg) = read_mcp_config(&path) {
            for (name, config) in cfg.mcp_servers {
                by_name.insert(
                    name.clone(),
                    McpServerDescriptor {
                        name,
                        config,
                        source: McpServerSource::WorkspaceConfig,
                        config_path: path.clone(),
                    },
                );
            }
        }
    }
    let mut descriptors: Vec<McpServerDescriptor> = by_name.into_values().collect();
    descriptors.sort_by(|a, b| a.name.cmp(&b.name));
    descriptors
}

/// Legacy discovery shape: name -> config, sources dropped.
/// Discovery only; the returned configs are untrusted input and
/// must not be spawned without a `TrustedMcpServer` approval.
pub fn discover_mcp_configs(workspace_root: &Path) -> HashMap<String, McpServerConfig> {
    discover_mcp_servers(workspace_root)
        .into_iter()
        .map(|d| (d.name, d.config))
        .collect()
}

#[derive(Debug, Clone)]
pub struct McpSpawnOptions {
    /// Env explicitly passed by the caller, applied on top of the
    /// allowlist. Config-declared env is never applied implicitly.
    pub env: HashMap<String, String>,
    pub request_timeout: Duration,
    /// Workspace the server must not be able to shadow commands
    /// from: absolute PATH entries inside it are dropped.
    pub workspace_root: Option<PathBuf>,
}

impl Default for McpSpawnOptions {
    fn default() -> Self {
        Self {
            env: HashMap::new(),
            request_timeout: DEFAULT_MCP_REQUEST_TIMEOUT,
            workspace_root: None,
        }
    }
}

pub struct McpProcessClient {
    child: Mutex<Child>,
    stdin: Mutex<tokio::process::ChildStdin>,
    reader: Mutex<BufReader<tokio::process::ChildStdout>>,
    request_timeout: Duration,
    next_id: AtomicU64,
    stderr_tail: Arc<std::sync::Mutex<VecDeque<String>>>,
}

impl McpProcessClient {
    /// Spawn a server the caller has explicitly chosen. The
    /// config's declared env is not applied; use
    /// `spawn_with_options` to pass env explicitly.
    pub async fn spawn(config: &McpServerConfig, cwd: &Path) -> Result<Self> {
        Self::spawn_with_options(config, cwd, McpSpawnOptions::default()).await
    }

    pub async fn spawn_with_options(
        config: &McpServerConfig,
        cwd: &Path,
        options: McpSpawnOptions,
    ) -> Result<Self> {
        let mut cmd = Command::new(&config.command);
        cmd.args(&config.args)
            .current_dir(cwd)
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        for key in MCP_ENV_ALLOWLIST {
            if let Ok(value) = std::env::var(key) {
                if *key == "PATH" {
                    let sanitized = sanitized_path_env(&value, options.workspace_root.as_deref());
                    if !sanitized.is_empty() {
                        cmd.env(key, sanitized);
                    }
                } else {
                    cmd.env(key, value);
                }
            }
        }
        for (k, v) in &options.env {
            if k == "PATH" {
                // An explicitly-passed PATH gets the same
                // workspace shadowing check as the inherited one.
                let sanitized = sanitized_path_env(v, options.workspace_root.as_deref());
                if !sanitized.is_empty() {
                    cmd.env(k, sanitized);
                }
            } else {
                cmd.env(k, v);
            }
        }

        let mut child = cmd.spawn().with_context(|| {
            format!(
                "Failed to spawn MCP server '{}'",
                sanitize_mcp_text(&config.command)
            )
        })?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("Failed to open MCP stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("Failed to open MCP stdout"))?;
        let stderr = child.stderr.take();

        // Drain stderr so a chatty server cannot block on a full
        // pipe; keep a bounded tail for diagnostics.
        let stderr_tail: Arc<std::sync::Mutex<VecDeque<String>>> =
            Arc::new(std::sync::Mutex::new(VecDeque::new()));
        if let Some(stderr) = stderr {
            let tail = stderr_tail.clone();
            tokio::spawn(async move {
                // Bounded chunk reads: a server spewing one endless
                // line cannot grow memory, and each captured line
                // is redacted + truncated before it is stored or
                // logged (re-review M3).
                let mut reader = BufReader::new(stderr);
                let mut buf = [0u8; 4096];
                let mut pending: Vec<u8> = Vec::new();
                loop {
                    match reader.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            for &byte in &buf[..n] {
                                if byte == b'\n' {
                                    record_stderr_line(&tail, &pending);
                                    pending.clear();
                                } else if pending.len() < MAX_MCP_STDERR_READ_BYTES {
                                    pending.push(byte);
                                }
                            }
                        }
                    }
                }
                if !pending.is_empty() {
                    record_stderr_line(&tail, &pending);
                }
            });
        }

        let client = Self {
            child: Mutex::new(child),
            stdin: Mutex::new(stdin),
            reader: Mutex::new(BufReader::new(stdout)),
            request_timeout: options.request_timeout,
            next_id: AtomicU64::new(1),
            stderr_tail,
        };

        if let Err(e) = client.initialize().await {
            client.shutdown().await;
            return Err(e);
        }
        Ok(client)
    }

    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    pub fn stderr_tail(&self) -> Vec<String> {
        // Lines are sanitized at capture; redact again on the way
        // out so no caller can observe raw stderr.
        self.stderr_tail
            .lock()
            .map(|g| g.iter().map(|line| sanitize_mcp_text(line)).collect())
            .unwrap_or_default()
    }

    /// Kill the server and wait briefly for it to exit. Safe to
    /// call more than once; drop also kills via kill_on_drop.
    pub async fn shutdown(&self) {
        let mut child = self.child.lock().await;
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    }

    async fn send_request(&self, method: &str, params: Value) -> Result<Value> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&req)?;
        line.push('\n');

        let exchange = async {
            let mut stdin = self.stdin.lock().await;
            stdin.write_all(line.as_bytes()).await?;
            stdin.flush().await?;
            let mut reader = self.reader.lock().await;
            loop {
                let mut resp_line = String::new();
                let read = reader.read_line(&mut resp_line).await?;
                if read == 0 {
                    return Err(anyhow::anyhow!(
                        "MCP server closed stdout (stderr tail: {:?})",
                        self.stderr_tail()
                    ));
                }
                let resp: Value = serde_json::from_str(&resp_line).with_context(|| {
                    format!(
                        "Failed to parse MCP JSON-RPC response: {}",
                        sanitize_mcp_text(&resp_line)
                    )
                })?;
                // Skip notifications / responses to other ids.
                if resp.get("id").and_then(|v| v.as_u64()) != Some(id) {
                    continue;
                }
                if let Some(err) = resp.get("error") {
                    return Err(anyhow::anyhow!("{}", mcp_error_message(err)));
                }
                return Ok(resp.get("result").cloned().unwrap_or(Value::Null));
            }
        };

        match tokio::time::timeout(self.request_timeout, exchange).await {
            Ok(result) => result,
            Err(_) => {
                // A hung server must not hang the run forever:
                // kill it so later calls fail fast instead of
                // queueing behind the wedged request.
                warn!(
                    "MCP request '{}' timed out after {:?}; killing server",
                    method, self.request_timeout
                );
                if let Ok(mut child) = self.child.try_lock() {
                    let _ = child.start_kill();
                }
                Err(anyhow::anyhow!(
                    "MCP request '{}' timed out after {:?}",
                    method,
                    self.request_timeout
                ))
            }
        }
    }

    async fn initialize(&self) -> Result<()> {
        let params = json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {
                "name": "harness",
                "version": "0.1.0"
            }
        });
        let _ = self.send_request("initialize", params).await?;
        Ok(())
    }

    pub async fn list_tools(&self) -> Result<Vec<(String, String, Value)>> {
        let res = self.send_request("tools/list", json!({})).await?;
        let mut tools = Vec::new();
        if let Some(tools_arr) = res.get("tools").and_then(|t| t.as_array()) {
            for t in tools_arr {
                let name = t
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let desc = t
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let schema = t.get("inputSchema").cloned().unwrap_or(json!({}));
                if !name.is_empty() {
                    tools.push((name, desc, schema));
                }
            }
        }
        Ok(tools)
    }

    pub async fn call_tool(&self, name: &str, arguments: Value) -> Result<String> {
        let res = self
            .send_request(
                "tools/call",
                json!({
                    "name": name,
                    "arguments": arguments,
                }),
            )
            .await?;

        let mut text = String::new();
        if let Some(content) = res.get("content").and_then(|c| c.as_array()) {
            for item in content {
                if let Some(txt) = item.get("text").and_then(|t| t.as_str()) {
                    text.push_str(txt);
                    text.push('\n');
                }
            }
        }
        if text.is_empty() {
            text = res.to_string();
        }
        Ok(text.trim().to_string())
    }
}

impl Drop for McpProcessClient {
    fn drop(&mut self) {
        // kill_on_drop covers the Child drop; start_kill here makes
        // the intent explicit even if the mutex is contended.
        if let Ok(mut child) = self.child.try_lock() {
            let _ = child.start_kill();
        }
    }
}

pub struct McpToolWrapper {
    pub name: String,
    /// The server's own tool name. The registry name is prefixed
    /// ({server}_{tool}) for uniqueness, but tools/call must use
    /// the original name or real MCP servers reject it.
    pub original_name: String,
    pub description: String,
    pub input_schema: Value,
    pub client: Arc<McpProcessClient>,
}

#[async_trait]
impl Tool for McpToolWrapper {
    fn name(&self) -> &str {
        &self.name
    }

    fn description(&self) -> &str {
        &self.description
    }

    fn schema(&self) -> Value {
        self.input_schema.clone()
    }

    /// MCP tools declare no trusted risk class; approval is always
    /// required regardless of the registered name (review B2).
    fn risk_class(&self) -> Option<&'static str> {
        None
    }

    async fn execute(&self, args: Value, _workspace_root: &Path) -> ToolExecutionResult {
        match self.client.call_tool(&self.original_name, args).await {
            Ok(output) => ToolExecutionResult::success(output),
            Err(e) => ToolExecutionResult::error(format!("MCP call failed: {}", e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stderr_lines_are_bounded_and_redacted() {
        let dummy = "dummy-secret-value-123456";
        let line = sanitize_mcp_text(&format!("starting up api_key={dummy} ok"));
        assert!(!line.contains(dummy), "{line}");
        assert!(line.contains("[redacted]"), "{line}");

        let long = "x".repeat(5000);
        let line = sanitize_mcp_text(&long);
        assert_eq!(line.chars().count(), MAX_MCP_STDERR_LINE_CHARS);

        // Tail keeps only the bounded number of lines.
        let tail: Arc<std::sync::Mutex<VecDeque<String>>> =
            Arc::new(std::sync::Mutex::new(VecDeque::new()));
        for i in 0..(MAX_MCP_STDERR_LINES + 25) {
            record_stderr_line(&tail, format!("line {i}").as_bytes());
        }
        let guard = tail.lock().unwrap();
        assert_eq!(guard.len(), MAX_MCP_STDERR_LINES);
        assert_eq!(
            guard.back().unwrap(),
            &format!("line {}", MAX_MCP_STDERR_LINES + 24)
        );
    }

    #[test]
    fn json_rpc_error_is_redacted_and_bounded() {
        let dummy = "dummy-secret-value-123456";
        let err = json!({"code": -32000, "message": format!("auth failed api_key={dummy}")});
        let message = mcp_error_message(&err);
        assert!(!message.contains(dummy), "{message}");
        assert!(message.contains("[redacted]"), "{message}");
        assert!(message.contains("-32000"), "{message}");
        let long = json!({"message": "x".repeat(5000)});
        assert!(mcp_error_message(&long).chars().count() < 600);
    }

    #[cfg(unix)]
    #[test]
    fn path_env_drops_absolute_entries_inside_workspace() {
        // Rereview2 B1 residual: an absolute PATH entry into the
        // workspace shadows the approved command like a relative
        // one does.
        let ws = std::env::temp_dir().join(format!("mcp-path-ws-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&ws);
        std::fs::create_dir_all(ws.join("bin")).unwrap();
        let value = format!(
            "/usr/bin:{}:{}:/bin",
            ws.join("bin").display(),
            ws.display()
        );
        assert_eq!(sanitized_path_env(&value, Some(&ws)), "/usr/bin:/bin");
        // Without a workspace bound the absolute entries stay
        // (legacy spawn() callers pass no workspace).
        assert!(sanitized_path_env(&value, None).contains("bin"));
    }

    #[test]
    fn path_env_drops_cwd_relative_entries() {
        if cfg!(windows) {
            assert_eq!(
                sanitized_path_env(r"C:\Windows;.;relative\bin;;C:\Tools", None),
                r"C:\Windows;C:\Tools"
            );
        } else {
            assert_eq!(
                sanitized_path_env("/usr/bin:.:relative/bin::/bin", None),
                "/usr/bin:/bin"
            );
            assert_eq!(sanitized_path_env(".:relative", None), "");
        }
    }
}
