//! Legacy CLI/TUI permission gate. Uses the same path resolution
//! and secret/protected checks as kernel policy (slice-1 review
//! H5): relative-path escapes, `.git`/MCP-config writes, and secret
//! reads all prompt; approve-always is scoped to the tool class
//! actually approved, never the whole session.

use crate::path_safety::{
    builtin_risk, command_references_secret_or_protected, destructive_command, external_command,
    is_hardlink_to_secret, path_inside, protected_write_reason, resolve_tool_path,
    resolved_path_is_secret_like,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PermissionPolicy {
    Auto, // Allow everything (--yes)
    Ask,  // Prompt for writes/shell
    Deny, // Block shell, external/protected/secret access, unknown tools
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalRequirement {
    Allowed,
    NeedsApproval {
        summary: String,
        diff_preview: Option<String>,
    },
    Denied(String),
}

/// Evaluation plus the approve-always class this approval belongs
/// to, if any. `always_allow_class` is None for classes that must
/// prompt every time (destructive/external shell, secret access,
/// protected writes, process kill).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateEvaluation {
    pub requirement: ApprovalRequirement,
    pub always_allow_class: Option<String>,
}

impl GateEvaluation {
    fn allowed() -> Self {
        Self {
            requirement: ApprovalRequirement::Allowed,
            always_allow_class: None,
        }
    }
    fn denied(reason: String) -> Self {
        Self {
            requirement: ApprovalRequirement::Denied(reason),
            always_allow_class: None,
        }
    }
    fn needs_approval(summary: String, diff_preview: Option<String>, class: Option<&str>) -> Self {
        Self {
            requirement: ApprovalRequirement::NeedsApproval {
                summary,
                diff_preview,
            },
            always_allow_class: class.map(str::to_string),
        }
    }
}

/// Legacy approve-always lifetime: this tool class, this
/// session/process, 24h max — never persisted, never wider.
pub const ALWAYS_ALLOW_TTL: Duration = Duration::from_secs(24 * 60 * 60);

pub struct PermissionGate {
    policy: PermissionPolicy,
    always_allowed_classes: Mutex<HashMap<String, Instant>>,
}

impl PermissionGate {
    pub fn new(policy: PermissionPolicy) -> Self {
        Self {
            policy,
            always_allowed_classes: Mutex::new(HashMap::new()),
        }
    }

    pub fn policy(&self) -> PermissionPolicy {
        self.policy
    }

    /// Legacy whole-session approve-always. No longer grants
    /// anything: without knowing which tool class was approved it
    /// cannot be scoped, so it fails closed. Callers must use
    /// `set_always_allow_for` with the approved call.
    #[deprecated = "unscoped approve-always is disabled; use set_always_allow_for(tool, args, workspace)"]
    pub fn set_always_allow_session(&self) {}

    /// Approve-always scoped to the class of the call that was
    /// actually approved. Returns true when a class was recorded;
    /// destructive/external/secret/protected approvals record
    /// nothing and prompt again next time.
    pub fn set_always_allow_for(
        &self,
        tool_name: &str,
        args: &Value,
        workspace_root: &Path,
    ) -> bool {
        let evaluation = self.evaluate_detailed(tool_name, args, workspace_root, None, true);
        match evaluation.always_allow_class {
            Some(class) => {
                self.always_allowed_classes
                    .lock()
                    .unwrap()
                    .insert(class, Instant::now() + ALWAYS_ALLOW_TTL);
                true
            }
            None => false,
        }
    }

    pub fn set_always_allow_class(&self, class: &str) {
        self.always_allowed_classes
            .lock()
            .unwrap()
            .insert(class.to_string(), Instant::now() + ALWAYS_ALLOW_TTL);
    }

    fn class_allowed(&self, class: &str) -> bool {
        let mut classes = self.always_allowed_classes.lock().unwrap();
        match classes.get(class) {
            Some(expires) if *expires > Instant::now() => true,
            Some(_) => {
                classes.remove(class);
                false
            }
            None => false,
        }
    }

    /// Non-blocking approval evaluation for event-driven frontends
    /// (CLI, TUI, Web UI). Assumes builtin names are the builtins;
    /// the registry uses `evaluate_registered` with origin/risk.
    pub fn evaluate(
        &self,
        tool_name: &str,
        args: &Value,
        workspace_root: &Path,
    ) -> ApprovalRequirement {
        self.evaluate_detailed(tool_name, args, workspace_root, None, true)
            .requirement
    }

    pub fn evaluate_detailed_legacy(
        &self,
        tool_name: &str,
        args: &Value,
        workspace_root: &Path,
    ) -> GateEvaluation {
        self.evaluate_detailed(tool_name, args, workspace_root, None, true)
    }

    /// Evaluation with registry knowledge: `declared_risk` is the
    /// tool object's own risk class and `is_builtin` its registry
    /// origin. A non-builtin tool carrying a builtin name (or a
    /// builtin name with a mismatched declared risk) is treated as
    /// unknown and prompts (review B2).
    pub fn evaluate_registered(
        &self,
        tool_name: &str,
        args: &Value,
        workspace_root: &Path,
        declared_risk: Option<&'static str>,
        is_builtin: bool,
    ) -> GateEvaluation {
        self.evaluate_detailed(tool_name, args, workspace_root, declared_risk, is_builtin)
    }

    fn evaluate_detailed(
        &self,
        tool_name: &str,
        args: &Value,
        workspace_root: &Path,
        declared_risk: Option<&'static str>,
        is_builtin: bool,
    ) -> GateEvaluation {
        if self.policy == PermissionPolicy::Auto {
            return GateEvaluation::allowed();
        }
        let deny = self.policy == PermissionPolicy::Deny;

        // Name alone confers no trust.
        let expected_risk = builtin_risk(tool_name);
        let trusted_builtin = is_builtin
            && expected_risk.is_some()
            && declared_risk
                .map(|r| Some(r) == expected_risk)
                .unwrap_or(true);
        if !trusted_builtin {
            if deny {
                return GateEvaluation::denied(format!(
                    "unknown tool '{}' blocked by policy",
                    tool_name
                ));
            }
            let class = format!("unknown_tool:{tool_name}");
            if self.class_allowed(&class) {
                return GateEvaluation::allowed();
            }
            return GateEvaluation::needs_approval(
                format!("unknown tool '{}'", tool_name),
                crate::diff::preview_tool_diff(tool_name, args, workspace_root),
                Some(&class),
            );
        }

        match tool_name {
            "update_steps" | "update_focus" => GateEvaluation::allowed(),
            // Slice 2 child tools are kernel-mediated; the
            // legacy gate has no kernel to mediate through, so
            // they prompt here and then fail by name at execute
            // time outside a kernel run.
            "spawn_child" | "wait_children" | "message_child" | "cancel_child"
            | "list_children" | "topup_child" | "mark_integrated" | "resume_child"
            | "finish" => GateEvaluation::needs_approval(
                format!("{} (kernel-mediated child tool)", tool_name),
                None,
                None,
            ),
            "read_file" | "list_dir" | "glob_search" | "grep_search" => {
                let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
                let resolved = resolve_tool_path(workspace_root, raw);
                if resolved_path_is_secret_like(workspace_root, raw, &resolved)
                    || is_hardlink_to_secret(workspace_root, &resolved)
                {
                    if deny {
                        return GateEvaluation::denied(format!(
                            "secret-like read blocked by policy: {}",
                            raw
                        ));
                    }
                    return GateEvaluation::needs_approval(
                        format!("{} secret-like path {}", tool_name, raw),
                        None,
                        None,
                    );
                }
                if !path_inside(workspace_root, &resolved) {
                    if deny {
                        return GateEvaluation::denied(format!(
                            "read outside workspace blocked by policy: {}",
                            raw
                        ));
                    }
                    if self.class_allowed("outside_read") {
                        return GateEvaluation::allowed();
                    }
                    return GateEvaluation::needs_approval(
                        format!("{} outside workspace: {}", tool_name, raw),
                        None,
                        Some("outside_read"),
                    );
                }
                // Inside reads/searches are allowed; search traversal
                // skips secret-like paths (review H3).
                GateEvaluation::allowed()
            }
            "write_file" | "patch_file" => {
                let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
                let resolved = resolve_tool_path(workspace_root, raw);
                if let Some(reason) = protected_write_reason(workspace_root, &resolved) {
                    if deny {
                        return GateEvaluation::denied(format!("{}: {}", reason, raw));
                    }
                    return GateEvaluation::needs_approval(
                        format!("{} protected path {} ({})", tool_name, raw, reason),
                        None,
                        None,
                    );
                }
                if resolved_path_is_secret_like(workspace_root, raw, &resolved)
                    || is_hardlink_to_secret(workspace_root, &resolved)
                {
                    if deny {
                        return GateEvaluation::denied(format!(
                            "secret-like write blocked by policy: {}",
                            raw
                        ));
                    }
                    return GateEvaluation::needs_approval(
                        format!("{} secret-like path {}", tool_name, raw),
                        None,
                        None,
                    );
                }
                if !path_inside(workspace_root, &resolved) {
                    if deny {
                        return GateEvaluation::denied(format!(
                            "Blocked write outside workspace: {}",
                            raw
                        ));
                    }
                    if self.class_allowed("outside_write") {
                        return GateEvaluation::allowed();
                    }
                    return GateEvaluation::needs_approval(
                        format!("{} (outside workspace): {}", tool_name, raw),
                        crate::diff::preview_tool_diff(tool_name, args, workspace_root),
                        Some("outside_write"),
                    );
                }
                GateEvaluation::allowed()
            }
            "run_shell" | "run_process" => {
                if deny {
                    return GateEvaluation::denied(
                        "Shell/process execution disabled by policy".to_string(),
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
                            crate::path_safety::shell_join_argv(
                                &a.iter()
                                    .filter_map(|v| v.as_str().map(str::to_string))
                                    .collect::<Vec<_>>(),
                            )
                        })
                        .unwrap_or_default()
                };
                let cwd_raw = args.get("cwd").and_then(|v| v.as_str()).unwrap_or(".");
                let cwd = resolve_tool_path(workspace_root, cwd_raw);
                if !path_inside(workspace_root, &cwd) {
                    return GateEvaluation::needs_approval(
                        format!("{} with cwd outside workspace: {}", tool_name, cwd_raw),
                        None,
                        None,
                    );
                }
                if destructive_command(&command_text) {
                    return GateEvaluation::needs_approval(
                        format!("destructive command: {}", command_text),
                        None,
                        None,
                    );
                }
                if external_command(&command_text) {
                    return GateEvaluation::needs_approval(
                        format!("external command: {}", command_text),
                        None,
                        None,
                    );
                }
                if command_references_secret_or_protected(&command_text) {
                    return GateEvaluation::needs_approval(
                        format!("command references secret/protected path: {}", command_text),
                        None,
                        None,
                    );
                }
                let class = if tool_name == "run_shell" {
                    "shell"
                } else {
                    "process"
                };
                if self.class_allowed(class) {
                    return GateEvaluation::allowed();
                }
                GateEvaluation::needs_approval(
                    format!("{}> {}", tool_name, command_text),
                    None,
                    Some(class),
                )
            }
            "process_control" => {
                let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
                if action == "kill" {
                    if deny {
                        return GateEvaluation::denied(
                            "process kill blocked by policy".to_string(),
                        );
                    }
                    GateEvaluation::needs_approval("process_control kill".to_string(), None, None)
                } else {
                    GateEvaluation::allowed()
                }
            }
            _ => GateEvaluation::needs_approval(
                format!("unknown tool '{}'", tool_name),
                crate::diff::preview_tool_diff(tool_name, args, workspace_root),
                None,
            ),
        }
    }

    pub fn check_permission(&self, tool_name: &str, args: &Value, workspace_root: &Path) -> bool {
        self.check_permission_registered(tool_name, args, workspace_root, None, true)
    }

    pub fn check_permission_registered(
        &self,
        tool_name: &str,
        args: &Value,
        workspace_root: &Path,
        declared_risk: Option<&'static str>,
        is_builtin: bool,
    ) -> bool {
        let evaluation =
            self.evaluate_detailed(tool_name, args, workspace_root, declared_risk, is_builtin);
        match evaluation.requirement {
            ApprovalRequirement::Allowed => true,
            ApprovalRequirement::Denied(_) => false,
            ApprovalRequirement::NeedsApproval { summary, .. } => {
                self.prompt(&summary, evaluation.always_allow_class.as_deref())
            }
        }
    }

    fn prompt(&self, summary: &str, always_allow_class: Option<&str>) -> bool {
        if let Some(class) = always_allow_class {
            print!(
                "\n[Permission] {}\nAllow? [y=yes / n=no / a=always for this tool class ({}) this session, 24h max]: ",
                summary, class
            );
        } else {
            print!("\n[Permission] {}\nAllow? [y/n]: ", summary);
        }
        let _ = io::stdout().flush();
        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_ok() {
            let answer = line.trim().to_lowercase();
            if answer == "a" || answer == "always" {
                if let Some(class) = always_allow_class {
                    self.set_always_allow_class(class);
                    return true;
                }
                return false;
            }
            return answer == "y" || answer == "yes";
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;

    fn temp_workspace(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("gate-test-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn needs_approval(gate: &PermissionGate, tool: &str, args: Value, ws: &Path) -> bool {
        matches!(
            gate.evaluate(tool, &args, ws),
            ApprovalRequirement::NeedsApproval { .. }
        )
    }

    #[test]
    fn relative_escape_git_and_mcp_config_writes_prompt() {
        let ws = temp_workspace("escape");
        let gate = PermissionGate::new(PermissionPolicy::Ask);
        for path in [
            "../../.ssh/authorized_keys",
            ".git/hooks/pre-commit",
            ".agents/mcp_config.json",
            ".gemini/mcp_config.json",
            ".env",
        ] {
            assert!(
                needs_approval(
                    &gate,
                    "write_file",
                    json!({"path": path, "content": "x"}),
                    &ws
                ),
                "{path}"
            );
        }
        assert!(!needs_approval(
            &gate,
            "write_file",
            json!({"path": "src/main.rs", "content": "x"}),
            &ws
        ));
    }

    #[test]
    fn secret_and_outside_reads_prompt_inside_reads_allow() {
        let ws = temp_workspace("reads");
        std::fs::write(ws.join("notes.txt"), "hi").unwrap();
        let gate = PermissionGate::new(PermissionPolicy::Ask);
        assert!(needs_approval(
            &gate,
            "read_file",
            json!({"path": ".env"}),
            &ws
        ));
        assert!(needs_approval(
            &gate,
            "read_file",
            json!({"path": "../../.ssh/id_ed25519"}),
            &ws
        ));
        assert!(needs_approval(
            &gate,
            "grep_search",
            json!({"pattern": ".", "path": ".env"}),
            &ws
        ));
        assert!(!needs_approval(
            &gate,
            "read_file",
            json!({"path": "notes.txt"}),
            &ws
        ));
        // Grep over the workspace is allowed because traversal
        // skips secret-like paths.
        assert!(!needs_approval(
            &gate,
            "grep_search",
            json!({"pattern": ".", "path": "."}),
            &ws
        ));
    }

    #[cfg(unix)]
    #[test]
    fn hardlink_to_secret_prompts_read_and_write() {
        let ws = temp_workspace("hardlink");
        std::fs::write(ws.join(".env"), "dummy=1\n").unwrap();
        std::fs::hard_link(ws.join(".env"), ws.join("notes.txt")).unwrap();
        std::fs::write(ws.join("plain.txt"), "hi\n").unwrap();
        let gate = PermissionGate::new(PermissionPolicy::Ask);
        assert!(needs_approval(
            &gate,
            "read_file",
            json!({"path": "notes.txt"}),
            &ws
        ));
        assert!(needs_approval(
            &gate,
            "write_file",
            json!({"path": "notes.txt", "content": "x"}),
            &ws
        ));
        assert!(!needs_approval(
            &gate,
            "read_file",
            json!({"path": "plain.txt"}),
            &ws
        ));
        // Deny policy blocks the alias outright.
        let deny = PermissionGate::new(PermissionPolicy::Deny);
        assert!(matches!(
            deny.evaluate("read_file", &json!({"path": "notes.txt"}), &ws),
            ApprovalRequirement::Denied(_)
        ));
    }

    #[test]
    fn approve_always_scoped_to_approved_class_only() {
        let ws = temp_workspace("always");
        let gate = PermissionGate::new(PermissionPolicy::Ask);
        // Approving an unknown MCP tool always must not allow shell
        // or outside writes (the old session-wide bug).
        assert!(gate.set_always_allow_for("someserver_do_thing", &json!({}), &ws));
        assert!(!needs_approval(
            &gate,
            "someserver_do_thing",
            json!({}),
            &ws
        ));
        assert!(needs_approval(
            &gate,
            "run_shell",
            json!({"command": "ls"}),
            &ws
        ));
        assert!(needs_approval(
            &gate,
            "write_file",
            json!({"path": "../outside.txt", "content": "x"}),
            &ws
        ));
        // Approving shell always must not allow destructive shell.
        assert!(gate.set_always_allow_for("run_shell", &json!({"command": "ls"}), &ws));
        assert!(!needs_approval(
            &gate,
            "run_shell",
            json!({"command": "cargo test"}),
            &ws
        ));
        assert!(needs_approval(
            &gate,
            "run_shell",
            json!({"command": "rm -rf /"}),
            &ws
        ));
        assert!(needs_approval(
            &gate,
            "run_shell",
            json!({"command": "git push"}),
            &ws
        ));
        // Destructive approval records no always class.
        let gate2 = PermissionGate::new(PermissionPolicy::Ask);
        assert!(!gate2.set_always_allow_for("run_shell", &json!({"command": "rm -rf /"}), &ws));
        assert!(needs_approval(
            &gate2,
            "run_shell",
            json!({"command": "ls"}),
            &ws
        ));
    }

    #[test]
    fn deny_policy_blocks_secret_protected_unknown_and_shell() {
        let ws = temp_workspace("deny");
        let gate = PermissionGate::new(PermissionPolicy::Deny);
        for (tool, args) in [
            ("read_file", json!({"path": ".env"})),
            (
                "write_file",
                json!({"path": ".git/hooks/pre-commit", "content": "x"}),
            ),
            ("run_shell", json!({"command": "ls"})),
            ("someserver_do_thing", json!({})),
        ] {
            assert!(
                matches!(
                    gate.evaluate(tool, &args, &ws),
                    ApprovalRequirement::Denied(_)
                ),
                "{tool}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn dangling_symlink_write_outside_prompts() {
        let ws = temp_workspace("symlink");
        let outside =
            std::env::temp_dir().join(format!("gate-outside-{}-target.txt", std::process::id()));
        let _ = std::fs::remove_file(&outside);
        std::os::unix::fs::symlink(&outside, ws.join("link.txt")).unwrap();
        let gate = PermissionGate::new(PermissionPolicy::Ask);
        assert!(needs_approval(
            &gate,
            "write_file",
            json!({"path": "link.txt", "content": "x"}),
            &ws
        ));
    }
    #[test]
    fn approve_always_class_expires() {
        let gate = PermissionGate::new(PermissionPolicy::Ask);
        gate.set_always_allow_class("workspace_write");
        assert!(gate.class_allowed("workspace_write"));
        gate.always_allowed_classes.lock().unwrap().insert(
            "workspace_write".to_string(),
            Instant::now() - Duration::from_secs(1),
        );
        assert!(!gate.class_allowed("workspace_write"));
    }
}
