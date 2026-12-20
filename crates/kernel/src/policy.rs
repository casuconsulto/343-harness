//! Risk classification and approval policy (spec §7.10). Unknown
//! tools, including MCP tools without declared risk, require
//! approval. Grants are scoped; matching is exact per dimension.

use crate::model::{GrantRow, GrantScope, WorkspaceMode};
use crate::redact::is_secret_like_path;
use serde_json::Value;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub enum PolicyDecision {
    Allow,
    Deny(String),
    NeedsApproval {
        summary: String,
        risk_class: String,
        scope: GrantScope,
    },
}

pub struct ToolKnowledge {
    pub known: bool,
    pub declared_risk: Option<&'static str>,
}

pub fn builtin_risk(tool_name: &str) -> Option<&'static str> {
    match tool_name {
        "read_file" | "list_dir" | "glob_search" | "grep_search" => Some("read"),
        "write_file" | "patch_file" => Some("workspace_write"),
        "run_shell" | "run_process" | "process_control" => Some("process"),
        "update_steps" | "update_focus" => Some("read"),
        _ => None,
    }
}

/// Resolve a tool path against the workspace, canonicalizing the
/// existing prefix so symlink escapes are detected (spec §7.8).
pub fn resolve_tool_path(workspace: &Path, raw: &str) -> PathBuf {
    let path = Path::new(raw);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        workspace.join(path)
    };
    // Canonicalize the longest existing ancestor, then re-append
    // the normalized remainder.
    let mut existing = joined.clone();
    let mut remainder: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(name) => {
                remainder.push(name.to_os_string());
                existing.pop();
            }
            None => break,
        }
    }
    let mut resolved = existing
        .canonicalize()
        .unwrap_or_else(|_| normalize_lexically(&existing));
    for part in remainder.iter().rev() {
        resolved.push(part);
    }
    normalize_lexically(&resolved)
}

pub fn normalize_lexically(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub fn path_inside(workspace: &Path, resolved: &Path) -> bool {
    let ws = workspace
        .canonicalize()
        .unwrap_or_else(|_| normalize_lexically(workspace));
    resolved == ws || resolved.starts_with(&ws)
}

fn is_git_internal(workspace: &Path, resolved: &Path) -> bool {
    let ws = workspace
        .canonicalize()
        .unwrap_or_else(|_| normalize_lexically(workspace));
    if let Ok(rel) = resolved.strip_prefix(&ws) {
        return rel
            .components()
            .next()
            .map(|c| c.as_os_str() == ".git")
            .unwrap_or(false);
    }
    resolved.components().any(|c| c.as_os_str() == ".git")
}

const DESTRUCTIVE_PATTERNS: &[&str] = &[
    "rm -rf /",
    "rm -rf ~",
    "rm -rf .",
    "mkfs",
    "dd if=",
    "of=/dev/",
    "git push --force",
    "git push -f",
    "git reset --hard",
    "git clean -fd",
    "git clean -fdx",
    "drop table",
    "drop database",
    "shutdown",
    "reboot",
    "format c:",
    "del /s",
    "remove-item -recurse -force c:",
    "remove-item -recurse -force /",
    ":(){",
    "chmod -r 777 /",
    "chown -r",
];

pub fn destructive_command(command: &str) -> bool {
    let lower = command.to_lowercase();
    DESTRUCTIVE_PATTERNS.iter().any(|p| lower.contains(p))
}

fn approve(summary: String, risk: &str, scope: GrantScope) -> PolicyDecision {
    PolicyDecision::NeedsApproval {
        summary,
        risk_class: risk.to_string(),
        scope,
    }
}

pub fn classify(
    tool_name: &str,
    args: &Value,
    workspace: &Path,
    mode: WorkspaceMode,
    knowledge: &ToolKnowledge,
) -> PolicyDecision {
    let risk = knowledge.declared_risk.or_else(|| builtin_risk(tool_name));
    if !knowledge.known || risk.is_none() {
        return approve(
            format!("unknown tool '{}' (no declared risk)", tool_name),
            "unknown",
            GrantScope {
                tool_name: Some(tool_name.to_string()),
                risk_class: Some("unknown".to_string()),
                ..Default::default()
            },
        );
    }
    match tool_name {
        "read_file" | "list_dir" | "glob_search" | "grep_search" => {
            let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let resolved = resolve_tool_path(workspace, raw);
            if is_secret_like_path(raw) || is_secret_like_path(&resolved.to_string_lossy()) {
                return approve(
                    format!("{} secret-like path {}", tool_name, raw),
                    "read",
                    GrantScope {
                        tool_name: Some(tool_name.to_string()),
                        risk_class: Some("read".to_string()),
                        path: Some(resolved.display().to_string()),
                        capability: Some("secret_read".to_string()),
                        ..Default::default()
                    },
                );
            }
            if !path_inside(workspace, &resolved) {
                return approve(
                    format!("{} outside workspace: {}", tool_name, raw),
                    "outside_workspace",
                    GrantScope {
                        tool_name: Some(tool_name.to_string()),
                        risk_class: Some("outside_workspace".to_string()),
                        path: Some(resolved.display().to_string()),
                        ..Default::default()
                    },
                );
            }
            PolicyDecision::Allow
        }
        "write_file" | "patch_file" => {
            if mode == WorkspaceMode::ReadOnlyShared {
                return PolicyDecision::Deny(
                    "write tools are denied in read_only_shared mode".to_string(),
                );
            }
            let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let resolved = resolve_tool_path(workspace, raw);
            if is_git_internal(workspace, &resolved) {
                return PolicyDecision::Deny(
                    ".git internals are not writable through file tools".to_string(),
                );
            }
            if !path_inside(workspace, &resolved) {
                return approve(
                    format!("{} outside workspace: {}", tool_name, raw),
                    "outside_workspace",
                    GrantScope {
                        tool_name: Some(tool_name.to_string()),
                        risk_class: Some("outside_workspace".to_string()),
                        path: Some(resolved.display().to_string()),
                        ..Default::default()
                    },
                );
            }
            if mode == WorkspaceMode::ExistingCheckout {
                return approve(
                    format!("{} in existing checkout: {}", tool_name, raw),
                    "workspace_write",
                    GrantScope {
                        tool_name: Some(tool_name.to_string()),
                        risk_class: Some("workspace_write".to_string()),
                        path: Some(
                            workspace
                                .canonicalize()
                                .unwrap_or_else(|_| workspace.to_path_buf())
                                .display()
                                .to_string(),
                        ),
                        capability: Some("existing_checkout_write".to_string()),
                        ..Default::default()
                    },
                );
            }
            PolicyDecision::Allow
        }
        "run_shell" | "run_process" => {
            if mode == WorkspaceMode::ReadOnlyShared {
                return PolicyDecision::Deny(
                    "process tools are denied in read_only_shared mode".to_string(),
                );
            }
            let command_text = if tool_name == "run_shell" {
                args.get("command")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string()
            } else {
                args.get("argv")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .unwrap_or_default()
            };
            let cwd_raw = args.get("cwd").and_then(|v| v.as_str()).unwrap_or(".");
            let cwd = resolve_tool_path(workspace, cwd_raw);
            if !path_inside(workspace, &cwd) {
                return approve(
                    format!("{} with cwd outside workspace: {}", tool_name, cwd_raw),
                    "outside_workspace",
                    GrantScope {
                        tool_name: Some(tool_name.to_string()),
                        risk_class: Some("outside_workspace".to_string()),
                        path: Some(cwd.display().to_string()),
                        ..Default::default()
                    },
                );
            }
            if destructive_command(&command_text) {
                return approve(
                    format!("destructive command: {}", command_text),
                    "destructive",
                    GrantScope {
                        tool_name: Some(tool_name.to_string()),
                        risk_class: Some("destructive".to_string()),
                        ..Default::default()
                    },
                );
            }
            if mode == WorkspaceMode::ExistingCheckout {
                return approve(
                    format!("{} in existing checkout: {}", tool_name, command_text),
                    "process",
                    GrantScope {
                        tool_name: Some(tool_name.to_string()),
                        risk_class: Some("process".to_string()),
                        path: Some(
                            workspace
                                .canonicalize()
                                .unwrap_or_else(|_| workspace.to_path_buf())
                                .display()
                                .to_string(),
                        ),
                        capability: Some("existing_checkout_write".to_string()),
                        ..Default::default()
                    },
                );
            }
            PolicyDecision::Allow
        }
        "process_control" => {
            let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
            if action == "kill" {
                return approve(
                    "kill managed process".to_string(),
                    "process",
                    GrantScope {
                        tool_name: Some(tool_name.to_string()),
                        risk_class: Some("process".to_string()),
                        capability: Some("process_kill".to_string()),
                        ..Default::default()
                    },
                );
            }
            PolicyDecision::Allow
        }
        "update_steps" | "update_focus" => PolicyDecision::Allow,
        _ => approve(
            format!("tool '{}' requires approval", tool_name),
            risk.unwrap_or("unknown"),
            GrantScope {
                tool_name: Some(tool_name.to_string()),
                risk_class: Some(risk.unwrap_or("unknown").to_string()),
                ..Default::default()
            },
        ),
    }
}

/// True when an active grant covers the requested scope.
pub fn grant_covers(grants: &[GrantRow], requested: &GrantScope, at_ms: i64) -> bool {
    grants
        .iter()
        .filter(|g| g.is_active(at_ms))
        .any(|g| g.scope.matches(requested))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn knowledge(known: bool) -> ToolKnowledge {
        ToolKnowledge {
            known,
            declared_risk: None,
        }
    }

    #[test]
    fn unknown_and_mcp_tools_require_approval() {
        let ws = std::env::temp_dir();
        let d = classify(
            "someserver_do_thing",
            &serde_json::json!({}),
            &ws,
            WorkspaceMode::Worktree,
            &knowledge(true),
        );
        assert!(matches!(d, PolicyDecision::NeedsApproval { .. }));
        let d = classify(
            "nope",
            &serde_json::json!({}),
            &ws,
            WorkspaceMode::Worktree,
            &knowledge(false),
        );
        assert!(matches!(d, PolicyDecision::NeedsApproval { .. }));
    }

    #[test]
    fn read_only_denies_writes_and_processes() {
        let ws = std::env::temp_dir();
        for (tool, args) in [
            (
                "write_file",
                serde_json::json!({"path": "a.txt", "content": "x"}),
            ),
            ("run_shell", serde_json::json!({"command": "ls"})),
        ] {
            let d = classify(
                tool,
                &args,
                &ws,
                WorkspaceMode::ReadOnlyShared,
                &knowledge(true),
            );
            assert!(matches!(d, PolicyDecision::Deny(_)), "{tool}: {d:?}");
        }
    }

    #[test]
    fn scoped_grant_does_not_cover_other_path() {
        let grant = GrantRow {
            id: "grant_1".into(),
            task_id: Some("task_1".into()),
            run_id: None,
            scope: GrantScope {
                tool_name: Some("write_file".into()),
                risk_class: Some("outside_workspace".into()),
                path: Some("/tmp/allowed".into()),
                ..Default::default()
            },
            source: "approval".into(),
            approval_id: None,
            expires_at_ms: None,
            revoked_at_ms: None,
            created_at_ms: 0,
        };
        let inside = GrantScope {
            tool_name: Some("write_file".into()),
            risk_class: Some("outside_workspace".into()),
            path: Some("/tmp/allowed/file.txt".into()),
            ..Default::default()
        };
        let outside = GrantScope {
            path: Some("/tmp/other/file.txt".into()),
            ..inside.clone()
        };
        assert!(grant_covers(&[grant.clone()], &inside, 1000));
        assert!(!grant_covers(&[grant], &outside, 1000));
    }
}
