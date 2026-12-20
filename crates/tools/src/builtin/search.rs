use crate::definition::{Tool, ToolExecutionResult};
use crate::path_safety::is_secret_like_path;
use async_trait::async_trait;
use regex::Regex;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct GlobSearchTool;

#[async_trait]
impl Tool for GlobSearchTool {
    fn name(&self) -> &str {
        "glob_search"
    }

    fn risk_class(&self) -> Option<&'static str> {
        Some("read")
    }

    fn description(&self) -> &str {
        "Search for files matching a filename wildcard pattern (e.g., '*.rs', 'Cargo.*')."
    }

    fn schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "pattern": { "type": "string", "description": "Filename pattern to match" },
                "path": { "type": "string", "description": "Starting directory (default: workspace root)" }
            },
            "required": ["pattern"]
        })
    }

    async fn execute(&self, args: Value, workspace_root: &Path) -> ToolExecutionResult {
        let pattern = match args.get("pattern").and_then(|v| v.as_str()) {
            Some(p) => p,
            None => return ToolExecutionResult::error("Missing 'pattern' argument"),
        };
        let path_str = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
        let start_dir = resolve_path(workspace_root, path_str);
        if is_secret_like_path(path_str) {
            return ToolExecutionResult::success(
                "No matching files found. (secret-like paths are skipped)",
            );
        }

        let regex_pattern = format!(
            "(?i)^{}$",
            regex::escape(pattern)
                .replace("\\*", ".*")
                .replace("\\?", ".")
        );
        let re = match Regex::new(&regex_pattern) {
            Ok(r) => r,
            Err(e) => return ToolExecutionResult::error(format!("Invalid glob pattern: {}", e)),
        };

        let mut matches = Vec::new();
        for entry in WalkDir::new(&start_dir)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                // Never descend into or read secret-like paths, .git
                // internals, build/vendor trees, or symlinks
                // (slice-1 review H3).
                if e.file_type().is_symlink() {
                    return false;
                }
                let name = e.file_name().to_string_lossy();
                if name == ".git" || name == "target" || name == "node_modules" {
                    return false;
                }
                let rel = e.path().strip_prefix(&start_dir).unwrap_or(e.path());
                !is_secret_like_path(&rel.to_string_lossy())
            })
            .flatten()
        {
            if entry.file_type().is_file() {
                let file_name = entry.file_name().to_string_lossy();
                if re.is_match(&file_name) {
                    let rel = entry
                        .path()
                        .strip_prefix(workspace_root)
                        .unwrap_or(entry.path());
                    matches.push(rel.display().to_string());
                }
            }
        }

        if matches.is_empty() {
            ToolExecutionResult::success("No matching files found.")
        } else {
            ToolExecutionResult::success(matches.join("\n"))
        }
    }
}

pub struct GrepSearchTool;

#[async_trait]
impl Tool for GrepSearchTool {
    fn name(&self) -> &str {
        "grep_search"
    }

    fn risk_class(&self) -> Option<&'static str> {
        Some("read")
    }

    fn description(&self) -> &str {
        "Search file contents for a regex pattern."
    }

    fn schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "pattern": { "type": "string", "description": "Regex pattern to search for" },
                "path": { "type": "string", "description": "Directory or file to search (default: workspace root)" }
            },
            "required": ["pattern"]
        })
    }

    async fn execute(&self, args: Value, workspace_root: &Path) -> ToolExecutionResult {
        let pattern = match args.get("pattern").and_then(|v| v.as_str()) {
            Some(p) => p,
            None => return ToolExecutionResult::error("Missing 'pattern' argument"),
        };
        let path_str = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
        let start_dir = resolve_path(workspace_root, path_str);
        if is_secret_like_path(path_str) {
            return ToolExecutionResult::success(
                "No matches found. (secret-like paths are skipped)",
            );
        }

        let re = match Regex::new(pattern) {
            Ok(r) => r,
            Err(e) => return ToolExecutionResult::error(format!("Invalid regex: {}", e)),
        };

        let mut matches = Vec::new();
        let max_matches = 100;

        for entry in WalkDir::new(&start_dir)
            .into_iter()
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                // Never descend into or read secret-like paths, .git
                // internals, build/vendor trees, or symlinks
                // (slice-1 review H3).
                if e.file_type().is_symlink() {
                    return false;
                }
                let name = e.file_name().to_string_lossy();
                if name == ".git" || name == "target" || name == "node_modules" {
                    return false;
                }
                let rel = e.path().strip_prefix(&start_dir).unwrap_or(e.path());
                !is_secret_like_path(&rel.to_string_lossy())
            })
            .flatten()
        {
            if entry.file_type().is_file() {
                if let Ok(content) = fs::read_to_string(entry.path()) {
                    let rel = entry
                        .path()
                        .strip_prefix(workspace_root)
                        .unwrap_or(entry.path());
                    for (line_idx, line) in content.lines().enumerate() {
                        if re.is_match(line) {
                            let truncated_line = if line.chars().count() > 120 {
                                format!("{}...", line.chars().take(120).collect::<String>())
                            } else {
                                line.to_string()
                            };
                            matches.push(format!(
                                "{}:{}: {}",
                                rel.display(),
                                line_idx + 1,
                                truncated_line.trim()
                            ));
                            if matches.len() >= max_matches {
                                matches.push("... (max 100 results reached)".to_string());
                                break;
                            }
                        }
                    }
                }
            }
            if matches.len() >= max_matches {
                break;
            }
        }

        if matches.is_empty() {
            ToolExecutionResult::success("No matches found.")
        } else {
            ToolExecutionResult::success(matches.join("\n"))
        }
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
        let dir = std::env::temp_dir().join(format!("search-test-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn grep_over_workspace_skips_secret_files() {
        let ws = temp_workspace("grep-secrets");
        std::fs::write(ws.join("notes.txt"), "needle in notes\n").unwrap();
        std::fs::write(ws.join(".env"), "needle in env file\n").unwrap();
        std::fs::write(ws.join("credentials.json"), "needle in credentials\n").unwrap();
        std::fs::create_dir_all(ws.join(".docker")).unwrap();
        std::fs::write(ws.join(".docker/config.json"), "needle in docker config\n").unwrap();
        std::fs::write(ws.join("auth.json"), "needle in auth\n").unwrap();
        let result = GrepSearchTool
            .execute(json!({"pattern": "needle", "path": "."}), &ws)
            .await;
        assert!(result.success, "{}", result.output);
        assert!(result.output.contains("notes.txt"), "{}", result.output);
        assert!(!result.output.contains("env file"), "{}", result.output);
        assert!(!result.output.contains("credentials"), "{}", result.output);
        assert!(
            !result.output.contains("docker config"),
            "{}",
            result.output
        );
        assert!(!result.output.contains("in auth"), "{}", result.output);
    }

    #[tokio::test]
    async fn grep_direct_secret_path_reads_nothing() {
        let ws = temp_workspace("grep-direct");
        std::fs::write(ws.join(".env"), "needle\n").unwrap();
        let result = GrepSearchTool
            .execute(json!({"pattern": "needle", "path": ".env"}), &ws)
            .await;
        assert!(!result.output.contains("needle\n"), "{}", result.output);
        assert!(result.output.contains("skipped"), "{}", result.output);
    }

    #[tokio::test]
    async fn glob_skips_secret_files() {
        let ws = temp_workspace("glob-secrets");
        std::fs::write(ws.join("visible.txt"), "x").unwrap();
        std::fs::write(ws.join("prod.pem"), "x").unwrap();
        std::fs::write(ws.join("token.txt"), "x").unwrap();
        let result = GlobSearchTool
            .execute(json!({"pattern": "*.txt", "path": "."}), &ws)
            .await;
        assert!(result.output.contains("visible.txt"), "{}", result.output);
        assert!(!result.output.contains("token.txt"), "{}", result.output);
        let result = GlobSearchTool
            .execute(json!({"pattern": "*.pem", "path": "."}), &ws)
            .await;
        assert!(!result.output.contains("prod.pem"), "{}", result.output);
    }
}
