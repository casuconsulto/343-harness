//! MCP wrapper must call the server's original tool name, not the
//! registry-prefixed name (slice-1 acceptance).

use std::collections::HashMap;
use std::sync::Arc;
use tools::definition::Tool;
use tools::mcp::{McpProcessClient, McpServerConfig, McpToolWrapper};

#[tokio::test]
async fn mcp_call_uses_original_tool_name() {
    let dir = std::env::temp_dir().join(format!("mcp-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = dir.join("fake_mcp.py");
    let record = dir.join("called_name.txt");
    std::fs::write(
        &script,
        format!(
            r#"
import json, sys
for line in sys.stdin:
    req = json.loads(line)
    method = req.get("method")
    if method == "initialize":
        result = {{"protocolVersion": "2024-11-05", "capabilities": {{}}, "serverInfo": {{"name": "fake", "version": "0"}}}}
    elif method == "tools/list":
        result = {{"tools": [{{"name": "do_thing", "description": "d", "inputSchema": {{"type": "object"}}}}]}}
    elif method == "tools/call":
        name = req["params"]["name"]
        open({record:?}, "w").write(name)
        result = {{"content": [{{"type": "text", "text": "called:" + name}}]}}
    else:
        result = {{}}
    sys.stdout.write(json.dumps({{"jsonrpc": "2.0", "id": req.get("id"), "result": result}}) + "\n")
    sys.stdout.flush()
"#,
            record = record.display().to_string()
        ),
    )
    .unwrap();
    let config = McpServerConfig {
        command: "python3".to_string(),
        args: vec![script.display().to_string()],
        env: HashMap::new(),
    };
    let client = Arc::new(McpProcessClient::spawn(&config, &dir).await.unwrap());
    let tools = client.list_tools().await.unwrap();
    assert_eq!(tools[0].0, "do_thing");
    let wrapper = McpToolWrapper {
        name: "fakeserver_do_thing".to_string(),
        original_name: tools[0].0.clone(),
        description: tools[0].1.clone(),
        input_schema: tools[0].2.clone(),
        client,
    };
    let result = wrapper.execute(serde_json::json!({}), &dir).await;
    assert!(result.success, "{}", result.output);
    assert!(
        result.output.contains("called:do_thing"),
        "{}",
        result.output
    );
    assert_eq!(std::fs::read_to_string(&record).unwrap(), "do_thing");
}
