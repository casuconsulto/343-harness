use crate::definition::{Tool, ToolExecutionResult};
use crate::path_safety::{
    canonical_workspace, is_secret_like_path, resolve_tool_path, resolved_path_is_secret_like,
    HardlinkSecretFilter,
};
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
        if search_root_is_secret(workspace_root, path_str) {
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
        let mut hardlinks = HardlinkSecretFilter::new(workspace_root, &start_dir);
        for entry in WalkDir::new(&start_dir)
            .into_iter()
            .filter_entry(|e| walk_entry_allowed(workspace_root, e, &mut hardlinks))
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
        if search_root_is_secret(workspace_root, path_str) {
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

        let mut hardlinks = HardlinkSecretFilter::new(workspace_root, &start_dir);
        for entry in WalkDir::new(&start_dir)
            .into_iter()
            .filter_entry(|e| walk_entry_allowed(workspace_root, e, &mut hardlinks))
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

/// True when a search root is secret-like under any spelling:
/// the raw argument, its symlink-resolved canonical path (a
/// symlinked dir into `.docker`/`.ssh`/…), or its
/// workspace-relative form. Checking only the raw argument let
/// `grep_search {path: ".docker"}` leak `.docker/config.json`
/// (re-review verdict 1 / H3).
fn search_root_is_secret(workspace_root: &Path, path_str: &str) -> bool {
    let resolved = resolve_tool_path(workspace_root, path_str);
    resolved_path_is_secret_like(workspace_root, path_str, &resolved)
}

/// True when a walked entry is secret-like, evaluated against its
/// workspace-relative and full paths — never the search-root-
/// relative path, which loses the root context that makes e.g.
/// `.docker/config.json` secret (re-review verdict 1 / H3).
fn entry_is_secret(workspace_root: &Path, entry_path: &Path) -> bool {
    if is_secret_like_path(&entry_path.to_string_lossy()) {
        return true;
    }
    if let Ok(rel) = entry_path.strip_prefix(workspace_root) {
        if is_secret_like_path(&rel.to_string_lossy()) {
            return true;
        }
    }
    let ws = canonical_workspace(workspace_root);
    if let Ok(rel) = entry_path.strip_prefix(&ws) {
        if is_secret_like_path(&rel.to_string_lossy()) {
            return true;
        }
    }
    false
}

/// WalkDir filter shared by glob/grep: never descend into or read
/// secret-like paths, .git internals, build/vendor trees, or
/// symlinks (slice-1 review H3).
fn walk_entry_allowed(
    workspace_root: &Path,
    entry: &walkdir::DirEntry,
    hardlinks: &mut HardlinkSecretFilter,
) -> bool {
    if entry.depth() == 0 {
        return true;
    }
    if entry.file_type().is_symlink() {
        return false;
    }
    let name = entry.file_name().to_string_lossy();
    if name.eq_ignore_ascii_case(".git") || name == "target" || name == "node_modules" {
        return false;
    }
    if entry_is_secret(workspace_root, entry.path()) {
        return false;
    }
    // A hardlink alias of a secret file (`notes.txt` -> `.env`
    // inode) is skipped like the secret itself; naming it
    // directly cards at the policy/gate layer instead.
    !hardlinks.is_alias(entry.path())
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
    async fn grep_rooted_at_secret_dir_reads_nothing() {
        // Re-review verdict 1 probe: path=".docker" must not
        // return .docker/config.json contents. Same for the other
        // secret dirs, nested spellings, and glob.
        let ws = temp_workspace("grep-secret-root");
        for dir in [".docker", ".kube", ".ssh", ".aws", ".gnupg"] {
            std::fs::create_dir_all(ws.join(dir)).unwrap();
            std::fs::write(ws.join(dir).join("config.json"), "needle secret\n").unwrap();
            std::fs::write(ws.join(dir).join("config"), "needle secret\n").unwrap();
            let result = GrepSearchTool
                .execute(json!({"pattern": "needle", "path": dir}), &ws)
                .await;
            assert!(
                !result.output.contains("needle secret"),
                "{dir}: {}",
                result.output
            );
            assert!(
                result.output.contains("skipped"),
                "{dir}: {}",
                result.output
            );
            let result = GlobSearchTool
                .execute(json!({"pattern": "*", "path": dir}), &ws)
                .await;
            assert!(
                !result.output.contains("config"),
                "glob {dir}: {}",
                result.output
            );
        }
        // Nested secret dir as root, and via `..` spelling.
        std::fs::create_dir_all(ws.join("sub/.docker")).unwrap();
        std::fs::write(ws.join("sub/.docker/config.json"), "needle nested\n").unwrap();
        for root in ["sub/.docker", "sub/../.docker", "./.docker"] {
            let result = GrepSearchTool
                .execute(json!({"pattern": "needle", "path": root}), &ws)
                .await;
            assert!(
                !result.output.contains("needle"),
                "{root}: {}",
                result.output
            );
        }
        // Benign subdir root still searches.
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("src/main.txt"), "needle visible\n").unwrap();
        let result = GrepSearchTool
            .execute(json!({"pattern": "needle", "path": "src"}), &ws)
            .await;
        assert!(
            result.output.contains("needle visible"),
            "{}",
            result.output
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn grep_rooted_at_symlink_into_secret_dir_reads_nothing() {
        let ws = temp_workspace("grep-symlink-root");
        std::fs::create_dir_all(ws.join(".docker")).unwrap();
        std::fs::write(ws.join(".docker/config.json"), "needle secret\n").unwrap();
        std::os::unix::fs::symlink(ws.join(".docker"), ws.join("innocent")).unwrap();
        let result = GrepSearchTool
            .execute(json!({"pattern": "needle", "path": "innocent"}), &ws)
            .await;
        assert!(
            !result.output.contains("needle secret"),
            "{}",
            result.output
        );
        let result = GlobSearchTool
            .execute(json!({"pattern": "*", "path": "innocent"}), &ws)
            .await;
        assert!(!result.output.contains("config"), "{}", result.output);
        // Whole-workspace search must not descend the symlink
        // either.
        let result = GrepSearchTool
            .execute(json!({"pattern": "needle", "path": "."}), &ws)
            .await;
        assert!(
            !result.output.contains("needle secret"),
            "{}",
            result.output
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn grep_and_glob_skip_hardlink_to_secret() {
        let ws = temp_workspace("hardlink");
        std::fs::write(ws.join(".env"), "needle secret\n").unwrap();
        std::fs::hard_link(ws.join(".env"), ws.join("notes.txt")).unwrap();
        std::fs::write(ws.join("visible.txt"), "needle visible\n").unwrap();
        let result = GrepSearchTool
            .execute(json!({"pattern": "needle", "path": "."}), &ws)
            .await;
        assert!(result.output.contains("visible.txt"), "{}", result.output);
        assert!(!result.output.contains("notes.txt"), "{}", result.output);
        assert!(!result.output.contains("secret"), "{}", result.output);
        let result = GlobSearchTool
            .execute(json!({"pattern": "*.txt", "path": "."}), &ws)
            .await;
        assert!(result.output.contains("visible.txt"), "{}", result.output);
        assert!(!result.output.contains("notes.txt"), "{}", result.output);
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
