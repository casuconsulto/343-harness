use crate::definition::{Tool, ToolExecutionResult};
use crate::path_safety::{
    canonical_workspace, is_secret_like_path, resolve_tool_path, resolved_path_is_secret_like,
    HardlinkSecretFilter,
};
use async_trait::async_trait;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct ReadFileTool;

#[async_trait]
impl Tool for ReadFileTool {
    fn name(&self) -> &str {
        "read_file"
    }

    fn risk_class(&self) -> Option<&'static str> {
        Some("read")
    }

    fn description(&self) -> &str {
        "Read contents of a file in the workspace with optional line ranges (1-indexed)."
    }

    fn schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "path": { "type": "string", "description": "Relative or absolute file path" },
                "start_line": { "type": "integer", "description": "Optional starting line (1-indexed)" },
                "end_line": { "type": "integer", "description": "Optional ending line (inclusive)" }
            },
            "required": ["path"]
        })
    }

    async fn execute(&self, args: Value, workspace_root: &Path) -> ToolExecutionResult {
        let path_str = match args.get("path").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return ToolExecutionResult::error("Missing 'path' argument"),
        };

        let resolved = resolve_path(workspace_root, path_str);
        if !resolved.exists() {
            return ToolExecutionResult::error(format!("File does not exist: {:?}", resolved));
        }

        let content = match fs::read_to_string(&resolved) {
            Ok(c) => c,
            Err(e) => return ToolExecutionResult::error(format!("Failed to read file: {}", e)),
        };

        let lines: Vec<&str> = content.lines().collect();
        let start = args.get("start_line").and_then(|v| v.as_u64()).unwrap_or(1) as usize;
        let end = args
            .get("end_line")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize)
            .unwrap_or(lines.len());

        if start > lines.len() {
            return ToolExecutionResult::success(format!(
                "File has {} lines. Line {} is beyond EOF.",
                lines.len(),
                start
            ));
        }

        let slice_start = start.saturating_sub(1);
        let slice_end = end.min(lines.len());

        let mut out = Vec::new();
        for (idx, line) in lines[slice_start..slice_end].iter().enumerate() {
            out.push(format!("{}: {}", slice_start + idx + 1, line));
        }

        ToolExecutionResult::success(out.join("\n"))
    }
}

pub struct WriteFileTool;

#[async_trait]
impl Tool for WriteFileTool {
    fn name(&self) -> &str {
        "write_file"
    }

    fn risk_class(&self) -> Option<&'static str> {
        Some("workspace_write")
    }

    fn description(&self) -> &str {
        "Write full content to a file, creating parent directories automatically."
    }

    fn schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "path": { "type": "string", "description": "Relative or absolute file path" },
                "content": { "type": "string", "description": "Content to write" }
            },
            "required": ["path", "content"]
        })
    }

    async fn execute(&self, args: Value, workspace_root: &Path) -> ToolExecutionResult {
        let path_str = match args.get("path").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return ToolExecutionResult::error("Missing 'path' argument"),
        };
        let content = match args.get("content").and_then(|v| v.as_str()) {
            Some(c) => c,
            None => return ToolExecutionResult::error("Missing 'content' argument"),
        };

        let resolved = resolve_path(workspace_root, path_str);
        if let Some(parent) = resolved.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                return ToolExecutionResult::error(format!("Failed to create directories: {}", e));
            }
        }

        if let Err(e) = fs::write(&resolved, content) {
            return ToolExecutionResult::error(format!("Failed to write file: {}", e));
        }

        ToolExecutionResult::success(format!(
            "Successfully wrote {} bytes to {:?}",
            content.len(),
            resolved
        ))
    }
}

pub struct PatchFileTool;

#[async_trait]
impl Tool for PatchFileTool {
    fn name(&self) -> &str {
        "patch_file"
    }

    fn risk_class(&self) -> Option<&'static str> {
        Some("workspace_write")
    }

    fn description(&self) -> &str {
        "Surgically replace exact string target in a file. Fails if target is not found or appears multiple times."
    }

    fn schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "path": { "type": "string", "description": "File to patch" },
                "search": { "type": "string", "description": "Exact text to find" },
                "replace": { "type": "string", "description": "Replacement text" }
            },
            "required": ["path", "search", "replace"]
        })
    }

    async fn execute(&self, args: Value, workspace_root: &Path) -> ToolExecutionResult {
        let path_str = match args.get("path").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return ToolExecutionResult::error("Missing 'path' argument"),
        };
        let search = match args.get("search").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return ToolExecutionResult::error("Missing 'search' argument"),
        };
        let replace = match args.get("replace").and_then(|v| v.as_str()) {
            Some(r) => r,
            None => return ToolExecutionResult::error("Missing 'replace' argument"),
        };

        let resolved = resolve_path(workspace_root, path_str);
        if !resolved.exists() {
            return ToolExecutionResult::error(format!("File does not exist: {:?}", resolved));
        }

        let content = match fs::read_to_string(&resolved) {
            Ok(c) => c,
            Err(e) => return ToolExecutionResult::error(format!("Failed to read file: {}", e)),
        };

        // Normalize newlines for search matching
        let normalized_content = content.replace("\r\n", "\n");
        let normalized_search = search.replace("\r\n", "\n");
        let normalized_replace = replace.replace("\r\n", "\n");

        let matches: Vec<_> = normalized_content
            .match_indices(&normalized_search)
            .collect();
        if matches.is_empty() {
            return ToolExecutionResult::error(
                "Search target not found in file. Ensure exact whitespace and line match.",
            );
        }
        if matches.len() > 1 {
            return ToolExecutionResult::error(format!(
                "Search target found {} times in file. Provide more surrounding context to disambiguate.",
                matches.len()
            ));
        }

        let patched = normalized_content.replacen(&normalized_search, &normalized_replace, 1);
        if let Err(e) = fs::write(&resolved, patched) {
            return ToolExecutionResult::error(format!("Failed to write patched file: {}", e));
        }

        ToolExecutionResult::success(format!("Successfully patched {:?}", resolved))
    }
}

pub struct ListDirTool;

#[async_trait]
impl Tool for ListDirTool {
    fn name(&self) -> &str {
        "list_dir"
    }

    fn risk_class(&self) -> Option<&'static str> {
        Some("read")
    }

    fn description(&self) -> &str {
        "List files and folders in a directory up to max_depth (default: 2)."
    }

    fn schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "path": { "type": "string", "description": "Directory path" },
                "max_depth": { "type": "integer", "description": "Max traversal depth (default 2)" }
            }
        })
    }

    async fn execute(&self, args: Value, workspace_root: &Path) -> ToolExecutionResult {
        let path_str = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
        let max_depth = args.get("max_depth").and_then(|v| v.as_u64()).unwrap_or(2) as usize;

        let resolved = resolve_path(workspace_root, path_str);
        if !resolved.is_dir() {
            return ToolExecutionResult::error(format!("Directory does not exist: {:?}", resolved));
        }
        // A secret-like root (`.docker`, a symlink into `.ssh`, …)
        // lists nothing: even secret filenames stay hidden
        // (re-review H3 list_dir note).
        let canonical = resolve_tool_path(workspace_root, path_str);
        if resolved_path_is_secret_like(workspace_root, path_str, &canonical) {
            return ToolExecutionResult::success("(secret-like paths are skipped)".to_string());
        }

        let ws_canonical = canonical_workspace(workspace_root);
        let mut hardlinks = HardlinkSecretFilter::new(workspace_root, &resolved);
        let mut entries = Vec::new();
        for entry in WalkDir::new(&resolved)
            .max_depth(max_depth)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                let name = e.file_name().to_string_lossy();
                if name.eq_ignore_ascii_case(".git") || name == "target" || name == "node_modules" {
                    return false;
                }
                // Filter secret-like entries by workspace-relative
                // and full path, not listed-dir-relative, so a
                // listing rooted above a secret dir cannot reveal
                // its contents' names.
                if is_secret_like_path(&e.path().to_string_lossy()) {
                    return false;
                }
                if let Ok(rel) = e.path().strip_prefix(workspace_root) {
                    if is_secret_like_path(&rel.to_string_lossy()) {
                        return false;
                    }
                }
                if let Ok(rel) = e.path().strip_prefix(&ws_canonical) {
                    if is_secret_like_path(&rel.to_string_lossy()) {
                        return false;
                    }
                }
                // Hardlink aliases of secret files stay unlisted.
                if hardlinks.is_alias(e.path()) {
                    return false;
                }
                true
            })
            .flatten()
        {
            let rel = entry.path().strip_prefix(&resolved).unwrap_or(entry.path());
            let kind = if entry.file_type().is_dir() {
                "dir"
            } else {
                "file"
            };
            entries.push(format!("[{}] {}", kind, rel.display()));
        }

        ToolExecutionResult::success(entries.join("\n"))
    }
}

fn resolve_path(root: &Path, p: &str) -> PathBuf {
    let raw = Path::new(p);
    if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        root.join(raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_workspace(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fs-test-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn list_dir_hides_secret_entries_and_roots() {
        let ws = temp_workspace("list-secrets");
        std::fs::write(ws.join("visible.txt"), "x").unwrap();
        std::fs::write(ws.join(".env"), "x").unwrap();
        std::fs::write(ws.join("prod.pem"), "x").unwrap();
        std::fs::create_dir_all(ws.join(".docker")).unwrap();
        std::fs::write(ws.join(".docker/config.json"), "x").unwrap();
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("src/main.rs"), "x").unwrap();

        let result = ListDirTool
            .execute(json!({"path": ".", "max_depth": 3}), &ws)
            .await;
        assert!(result.output.contains("visible.txt"), "{}", result.output);
        assert!(result.output.contains("main.rs"), "{}", result.output);
        for hidden in [".env", "prod.pem", ".docker", "config.json"] {
            assert!(
                !result.output.contains(hidden),
                "{hidden} leaked: {}",
                result.output
            );
        }

        // Rooted at the secret dir itself: nothing listed.
        let result = ListDirTool.execute(json!({"path": ".docker"}), &ws).await;
        assert!(!result.output.contains("config.json"), "{}", result.output);
        assert!(result.output.contains("skipped"), "{}", result.output);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn list_dir_hides_hardlink_to_secret() {
        let ws = temp_workspace("list-hardlink");
        std::fs::write(ws.join(".env"), "dummy=1\n").unwrap();
        std::fs::hard_link(ws.join(".env"), ws.join("notes.txt")).unwrap();
        std::fs::write(ws.join("visible.txt"), "x").unwrap();
        let result = ListDirTool
            .execute(json!({"path": ".", "max_depth": 3}), &ws)
            .await;
        assert!(result.output.contains("visible.txt"), "{}", result.output);
        assert!(!result.output.contains("notes.txt"), "{}", result.output);
        assert!(!result.output.contains(".env"), "{}", result.output);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn list_dir_symlink_into_secret_dir_lists_nothing() {
        let ws = temp_workspace("list-symlink");
        std::fs::create_dir_all(ws.join(".ssh")).unwrap();
        std::fs::write(ws.join(".ssh/id_ed25519"), "x").unwrap();
        std::os::unix::fs::symlink(ws.join(".ssh"), ws.join("innocent")).unwrap();
        let result = ListDirTool.execute(json!({"path": "innocent"}), &ws).await;
        assert!(!result.output.contains("id_ed25519"), "{}", result.output);
    }
}
