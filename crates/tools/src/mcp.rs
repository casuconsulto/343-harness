use crate::definition::{Tool, ToolExecutionResult};
use anyhow::{Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpConfig {
    #[serde(rename = "mcpServers", default)]
    pub mcp_servers: HashMap<String, McpServerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerConfig {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
}

pub fn discover_mcp_configs(workspace_root: &Path) -> HashMap<String, McpServerConfig> {
    let mut servers = HashMap::new();

    // 1. Global config: ~/.gemini/config/mcp_config.json
    if let Some(home) = dirs::home_dir() {
        let global_path = home.join(".gemini").join("config").join("mcp_config.json");
        if global_path.exists() {
            if let Ok(content) = std::fs::read_to_string(&global_path) {
                if let Ok(cfg) = serde_json::from_str::<McpConfig>(&content) {
                    servers.extend(cfg.mcp_servers);
                }
            }
        }
    }

    // 2. Workspace config: <workspace>/.agents/mcp_config.json or .gemini/mcp_config.json
    let ws_candidates = [
        workspace_root.join(".agents").join("mcp_config.json"),
        workspace_root.join(".gemini").join("mcp_config.json"),
    ];

    for path in ws_candidates {
        if path.exists() {
            if let Ok(content) = std::fs::read_to_string(&path) {
                if let Ok(cfg) = serde_json::from_str::<McpConfig>(&content) {
                    servers.extend(cfg.mcp_servers);
                }
            }
        }
    }

    servers
}

pub struct McpProcessClient {
    child: Mutex<Child>,
    stdin: Mutex<tokio::process::ChildStdin>,
    reader: Mutex<BufReader<tokio::process::ChildStdout>>,
}

impl McpProcessClient {
    pub async fn spawn(config: &McpServerConfig, cwd: &Path) -> Result<Self> {
        let mut cmd = Command::new(&config.command);
        cmd.args(&config.args)
            .current_dir(cwd)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit());

        for (k, v) in &config.env {
            cmd.env(k, v);
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("Failed to spawn MCP server '{}'", config.command))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| anyhow::anyhow!("Failed to open MCP stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| anyhow::anyhow!("Failed to open MCP stdout"))?;
        let reader = BufReader::new(stdout);

        let client = Self {
            child: Mutex::new(child),
            stdin: Mutex::new(stdin),
            reader: Mutex::new(reader),
        };

        client.initialize().await?;
        Ok(client)
    }

    async fn send_request(&self, method: &str, params: Value) -> Result<Value> {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });

        let mut line = serde_json::to_string(&req)?;
        line.push('\n');

        let mut stdin = self.stdin.lock().await;
        stdin.write_all(line.as_bytes()).await?;
        stdin.flush().await?;

        let mut reader = self.reader.lock().await;
        let mut resp_line = String::new();
        reader.read_line(&mut resp_line).await?;

        let resp: Value = serde_json::from_str(&resp_line)
            .with_context(|| format!("Failed to parse MCP JSON-RPC response: {}", resp_line))?;

        if let Some(err) = resp.get("error") {
            return Err(anyhow::anyhow!("MCP error: {}", err));
        }

        Ok(resp.get("result").cloned().unwrap_or(Value::Null))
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

    async fn execute(&self, args: Value, _workspace_root: &Path) -> ToolExecutionResult {
        match self.client.call_tool(&self.original_name, args).await {
            Ok(output) => ToolExecutionResult::success(output),
            Err(e) => ToolExecutionResult::error(format!("MCP call failed: {}", e)),
        }
    }
}
