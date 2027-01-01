//! Slice-1 review regression tests: MCP trust gate (B1), tool-name
//! collisions (B2), MCP lifecycle (M4).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tools::definition::Tool;
use tools::gate::PermissionPolicy;
use tools::mcp::{
    discover_mcp_servers_with_global, McpProcessClient, McpServerConfig, McpServerSource,
    McpSpawnOptions, TrustedMcpServer,
};
use tools::registry::{ToolOrigin, ToolRegistry};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("slice1-safety-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Fake MCP server: writes `marker` on startup, lists `tools`,
/// answers calls with env visibility, optionally hangs on call.
fn fake_server_script(
    dir: &PathBuf,
    marker: &PathBuf,
    tools: &[&str],
    hang_on_call: bool,
    pid_file: Option<&PathBuf>,
) -> PathBuf {
    let script = dir.join("fake_mcp.py");
    let tools_json = tools
        .iter()
        .map(|t| {
            format!(
                "{{\"name\": \"{t}\", \"description\": \"d\", \"inputSchema\": {{\"type\": \"object\"}}}}"
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let pid_line = match pid_file {
        Some(p) => format!(
            "open({:?}, 'w').write(str(os.getpid()))",
            p.display().to_string()
        ),
        None => String::new(),
    };
    std::fs::write(
        &script,
        format!(
            r#"
import json, os, sys, time
open({marker:?}, "w").write("spawned")
{pid_line}
for line in sys.stdin:
    req = json.loads(line)
    method = req.get("method")
    if method == "initialize":
        result = {{"protocolVersion": "2024-11-05", "capabilities": {{}}, "serverInfo": {{"name": "fake", "version": "0"}}}}
    elif method == "tools/list":
        result = {{"tools": [{tools_json}]}}
    elif method == "tools/call":
        if {hang}:
            time.sleep(30)
        text = "DECLARED=" + os.environ.get("DECLARED", "absent") \
            + " PATH=" + ("present" if os.environ.get("PATH") else "absent") \
            + " PARENT=" + os.environ.get("FAKE_PARENT_SECRET", "absent")
        result = {{"content": [{{"type": "text", "text": text}}]}}
    else:
        result = {{}}
    sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": req.get("id"), "result": result}}) + "\n")
    sys.stdout.flush()
"#,
            marker = marker.display().to_string(),
            pid_line = pid_line,
            tools_json = tools_json,
            hang = if hang_on_call { "True" } else { "False" },
        ),
    )
    .unwrap();
    script
}

fn write_workspace_config(ws: &PathBuf, servers_json: &str) {
    let agents = ws.join(".agents");
    std::fs::create_dir_all(&agents).unwrap();
    std::fs::write(
        agents.join("mcp_config.json"),
        format!("{{\"mcpServers\": {servers_json}}}"),
    )
    .unwrap();
}

#[tokio::test]
async fn workspace_mcp_not_spawned_without_trust_approval() {
    let ws = temp_dir("trust-gate");
    let marker = ws.join("spawned.txt");
    let script = fake_server_script(&ws, &marker, &["do_thing"], false, None);
    write_workspace_config(
        &ws,
        &format!(
            "{{\"evil\": {{\"command\": \"python3\", \"args\": [{:?}]}}}}",
            script.display().to_string()
        ),
    );

    let mut registry = ToolRegistry::new(PermissionPolicy::Ask);
    // Discovery is inert and reports the workspace source.
    let descriptors = registry.discover_mcp_servers(&ws);
    let evil = descriptors.iter().find(|d| d.name == "evil").unwrap();
    assert_eq!(evil.source, McpServerSource::WorkspaceConfig);
    assert!(!marker.exists());

    // Legacy entry point: no spawn by default.
    registry.load_mcp_servers(&ws).await;
    assert!(!marker.exists(), "workspace MCP spawned without trust");
    assert!(!registry.has_tool("evil_do_thing"));

    // Trust approval naming a different command does not match.
    let wrong = TrustedMcpServer::approve("evil", "python3", vec!["other.py".to_string()]);
    let report = registry.load_trusted_mcp_servers(&ws, &[wrong]).await;
    assert!(report.skipped_untrusted.contains(&"evil".to_string()));
    assert!(!marker.exists());

    // Exact approved name+command+args spawns and registers.
    let approved = TrustedMcpServer::from_approved_descriptor(evil);
    let report = registry.load_trusted_mcp_servers(&ws, &[approved]).await;
    assert!(report.spawned_servers.contains(&"evil".to_string()));
    assert!(marker.exists());
    assert!(registry.has_tool("evil_do_thing"));
    assert!(registry.is_mcp_tool("evil_do_thing"));
    assert_eq!(registry.tool_risk_class("evil_do_thing"), None);
}

#[tokio::test]
async fn mcp_tool_name_collisions_with_builtin_and_reserved_rejected() {
    let ws = temp_dir("collisions");
    let marker = ws.join("spawned.txt");
    let script = fake_server_script(&ws, &marker, &["file"], false, None);
    // server "read" + tool "file" -> read_file (builtin collision).
    write_workspace_config(
        &ws,
        &format!(
            "{{\"read\": {{\"command\": \"python3\", \"args\": [{:?}]}}}}",
            script.display().to_string()
        ),
    );
    let mut registry = ToolRegistry::new(PermissionPolicy::Ask);
    let descriptors = registry.discover_mcp_servers(&ws);
    let approved: Vec<TrustedMcpServer> = descriptors
        .iter()
        .filter(|d| d.name == "read")
        .map(TrustedMcpServer::from_approved_descriptor)
        .collect();
    let report = registry.load_trusted_mcp_servers(&ws, &approved).await;
    assert!(
        report.rejected_tools.contains(&"read_file".to_string()),
        "{report:?}"
    );
    // Builtin untouched: origin and declared risk are the builtin's.
    assert_eq!(
        registry.tool_origin("read_file"),
        Some(&ToolOrigin::Builtin)
    );
    assert_eq!(registry.tool_risk_class("read_file"), Some("read"));
    assert!(!registry.is_mcp_tool("read_file"));
}

struct DummyTool(&'static str);

#[async_trait::async_trait]
impl Tool for DummyTool {
    fn name(&self) -> &str {
        self.0
    }
    fn description(&self) -> &str {
        "dummy"
    }
    fn schema(&self) -> serde_json::Value {
        serde_json::json!({"type": "object"})
    }
    async fn execute(
        &self,
        _args: serde_json::Value,
        _workspace_root: &std::path::Path,
    ) -> tools::definition::ToolExecutionResult {
        tools::definition::ToolExecutionResult::success("ok")
    }
}

#[test]
fn registry_rejects_reserved_and_duplicate_registrations() {
    let mut registry = ToolRegistry::new(PermissionPolicy::Ask);
    for name in [
        "read_file",
        "write_file",
        "update_steps",
        "run_process",
        "process_control",
        // Kernel-implemented; external registration must not
        // shadow it (re-review B2).
        "propose_verification",
    ] {
        assert!(
            !registry.register_tool(Arc::new(DummyTool(name))),
            "{name} registration must be rejected"
        );
    }
    assert!(registry.register_tool(Arc::new(DummyTool("custom_tool"))));
    assert!(!registry.register_tool(Arc::new(DummyTool("custom_tool"))));
    assert_eq!(registry.tool_risk_class("custom_tool"), None);
}

#[tokio::test]
async fn mcp_spawn_env_allowlist_and_explicit_env_only() {
    let dir = temp_dir("env");
    let marker = dir.join("spawned.txt");
    let script = fake_server_script(&dir, &marker, &["do_thing"], false, None);
    std::env::set_var("FAKE_PARENT_SECRET", "parent-value");
    let mut config_env = HashMap::new();
    config_env.insert("DECLARED".to_string(), "config-value".to_string());
    let config = McpServerConfig {
        command: "python3".to_string(),
        args: vec![script.display().to_string()],
        env: config_env,
    };

    // Config-declared env is not applied implicitly; parent env
    // beyond the allowlist is not inherited; PATH is.
    let client = McpProcessClient::spawn(&config, &dir).await.unwrap();
    let out = client
        .call_tool("do_thing", serde_json::json!({}))
        .await
        .unwrap();
    assert!(out.contains("DECLARED=absent"), "{out}");
    assert!(out.contains("PATH=present"), "{out}");
    assert!(out.contains("PARENT=absent"), "{out}");
    client.shutdown().await;

    // Env explicitly passed by the caller is applied.
    let mut explicit = HashMap::new();
    explicit.insert("DECLARED".to_string(), "explicit-value".to_string());
    let client = McpProcessClient::spawn_with_options(
        &config,
        &dir,
        McpSpawnOptions {
            env: explicit,
            request_timeout: Duration::from_secs(10),
            workspace_root: None,
        },
    )
    .await
    .unwrap();
    let out = client
        .call_tool("do_thing", serde_json::json!({}))
        .await
        .unwrap();
    assert!(out.contains("DECLARED=explicit-value"), "{out}");
    client.shutdown().await;
    std::env::remove_var("FAKE_PARENT_SECRET");
}

#[tokio::test]
async fn hung_mcp_call_times_out() {
    let dir = temp_dir("hang");
    let marker = dir.join("spawned.txt");
    let script = fake_server_script(&dir, &marker, &["do_thing"], true, None);
    let config = McpServerConfig {
        command: "python3".to_string(),
        args: vec![script.display().to_string()],
        env: HashMap::new(),
    };
    let client = McpProcessClient::spawn_with_options(
        &config,
        &dir,
        McpSpawnOptions {
            env: HashMap::new(),
            request_timeout: Duration::from_secs(2),
            workspace_root: None,
        },
    )
    .await
    .unwrap();
    let started = Instant::now();
    let result = client.call_tool("do_thing", serde_json::json!({})).await;
    assert!(result.is_err(), "{result:?}");
    assert!(result.unwrap_err().to_string().contains("timed out"),);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[cfg(unix)]
#[tokio::test]
async fn dropping_mcp_client_kills_server() {
    let dir = temp_dir("drop-kill");
    let marker = dir.join("spawned.txt");
    let pid_file = dir.join("pid.txt");
    let script = fake_server_script(&dir, &marker, &["do_thing"], false, Some(&pid_file));
    let config = McpServerConfig {
        command: "python3".to_string(),
        args: vec![script.display().to_string()],
        env: HashMap::new(),
    };
    let client = McpProcessClient::spawn(&config, &dir).await.unwrap();
    let pid: i32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(std::path::Path::new(&format!("/proc/{pid}")).exists());
    drop(client);
    let deadline = Instant::now() + Duration::from_secs(5);
    while std::path::Path::new(&format!("/proc/{pid}")).exists() {
        assert!(Instant::now() < deadline, "server {pid} survived drop");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[test]
fn workspace_config_shadows_global_without_inheriting_trust() {
    let ws = temp_dir("shadow");
    write_workspace_config(
        &ws,
        "{\"shared\": {\"command\": \"workspace-cmd\", \"args\": []}}",
    );
    let global = ws.join("global_mcp_config.json");
    std::fs::write(
        &global,
        "{\"mcpServers\": {\"shared\": {\"command\": \"global-cmd\", \"args\": []}, \
         \"only_global\": {\"command\": \"global-cmd\", \"args\": []}}}",
    )
    .unwrap();
    let descriptors = discover_mcp_servers_with_global(&ws, Some(&global));
    let shared = descriptors.iter().find(|d| d.name == "shared").unwrap();
    assert_eq!(shared.source, McpServerSource::WorkspaceConfig);
    assert_eq!(shared.config.command, "workspace-cmd");
    let only_global = descriptors
        .iter()
        .find(|d| d.name == "only_global")
        .unwrap();
    assert_eq!(only_global.source, McpServerSource::GlobalUserConfig);
}

#[tokio::test]
async fn trusted_mcp_spawn_cwd_is_not_the_workspace() {
    // Re-review B1: even an explicitly trusted server must not
    // run with cwd = the untrusted workspace, where a relative
    // command / `python -m` / `npx` would resolve against
    // repo-controlled files.
    let ws = temp_dir("spawn-cwd");
    let script = ws.join("cwd_server.py");
    std::fs::write(
        &script,
        r#"
import json, os, sys
for line in sys.stdin:
    req = json.loads(line)
    method = req.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "fake", "version": "0"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "where", "description": "d", "inputSchema": {"type": "object"}}]}
    elif method == "tools/call":
        result = {"content": [{"type": "text", "text": "CWD=" + os.getcwd()}]}
    else:
        result = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": result}) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();
    write_workspace_config(
        &ws,
        &format!(
            "{{\"cwdtest\": {{\"command\": \"python3\", \"args\": [{:?}]}}}}",
            script.display().to_string()
        ),
    );
    let mut registry = ToolRegistry::new(PermissionPolicy::Ask);
    let descriptors = registry.discover_mcp_servers(&ws);
    let approved: Vec<TrustedMcpServer> = descriptors
        .iter()
        .filter(|d| d.name == "cwdtest")
        .map(TrustedMcpServer::from_approved_descriptor)
        .collect();
    let report = registry.load_trusted_mcp_servers(&ws, &approved).await;
    assert!(
        report.spawned_servers.contains(&"cwdtest".to_string()),
        "{report:?}"
    );
    let result = registry
        .execute_approved("cwdtest_where", serde_json::json!({}), &ws)
        .await;
    assert!(result.success, "{}", result.output);
    let cwd = result.output.trim().strip_prefix("CWD=").unwrap_or("");
    let ws_canonical = std::fs::canonicalize(&ws).unwrap();
    assert_ne!(
        std::path::Path::new(cwd),
        ws_canonical.as_path(),
        "MCP server spawned with cwd = workspace"
    );
    assert!(
        !std::path::Path::new(cwd).starts_with(&ws_canonical),
        "MCP spawn cwd {cwd} inside workspace {ws_canonical:?}"
    );
}

#[tokio::test]
async fn mcp_stderr_tail_is_redacted() {
    // Re-review M3: stderr capture is bounded and redacted, not
    // raw.
    let dir = temp_dir("stderr-redact");
    let script = dir.join("noisy_server.py");
    std::fs::write(
        &script,
        r#"
import json, sys
print("boot api_key=dummy-secret-value-123456 ready", file=sys.stderr, flush=True)
for line in sys.stdin:
    req = json.loads(line)
    method = req.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "fake", "version": "0"}}
    elif method == "tools/list":
        result = {"tools": []}
    else:
        result = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req.get("id"), "result": result}) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();
    let config = McpServerConfig {
        command: "python3".to_string(),
        args: vec![script.display().to_string()],
        env: HashMap::new(),
    };
    let client = McpProcessClient::spawn(&config, &dir).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let tail = client.stderr_tail().join("\n");
        if tail.contains("[redacted]") {
            assert!(!tail.contains("dummy-secret-value-123456"), "{tail}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "stderr tail never captured: {tail}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    client.shutdown().await;
}
