use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PermissionPolicy {
    Auto, // Allow everything (--yes)
    Ask,  // Prompt for writes/shell
    Deny, // Block shell and external writes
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

pub struct PermissionGate {
    policy: PermissionPolicy,
    always_allowed_shell: Arc<AtomicBool>,
    always_allowed_writes: Arc<AtomicBool>,
}

impl PermissionGate {
    pub fn new(policy: PermissionPolicy) -> Self {
        Self {
            policy,
            always_allowed_shell: Arc::new(AtomicBool::new(false)),
            always_allowed_writes: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn policy(&self) -> PermissionPolicy {
        self.policy
    }

    pub fn set_always_allow_session(&self) {
        self.always_allowed_shell.store(true, Ordering::Relaxed);
        self.always_allowed_writes.store(true, Ordering::Relaxed);
    }

    /// Non-blocking approval evaluation for event-driven frontends (CLI, TUI, Web UI).
    pub fn evaluate(
        &self,
        tool_name: &str,
        args: &Value,
        workspace_root: &Path,
    ) -> ApprovalRequirement {
        if self.policy == PermissionPolicy::Auto {
            return ApprovalRequirement::Allowed;
        }

        match tool_name {
            "read_file" | "list_dir" | "glob_search" | "grep_search" | "update_steps"
            | "update_focus" => ApprovalRequirement::Allowed,
            "write_file" | "patch_file" => {
                let path_str = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
                let path = Path::new(path_str);
                let outside_ws = path.is_absolute() && !path.starts_with(workspace_root);
                if outside_ws {
                    if self.policy == PermissionPolicy::Deny {
                        return ApprovalRequirement::Denied(format!(
                            "Blocked write outside workspace: {}",
                            path_str
                        ));
                    }
                    if self.always_allowed_writes.load(Ordering::Relaxed) {
                        return ApprovalRequirement::Allowed;
                    }
                    return ApprovalRequirement::NeedsApproval {
                        summary: format!("{} (outside workspace): {}", tool_name, path_str),
                        diff_preview: crate::diff::preview_tool_diff(
                            tool_name,
                            args,
                            workspace_root,
                        ),
                    };
                }
                ApprovalRequirement::Allowed
            }
            "run_shell" => {
                if self.policy == PermissionPolicy::Deny {
                    return ApprovalRequirement::Denied(
                        "Shell execution disabled by policy".to_string(),
                    );
                }
                if self.always_allowed_shell.load(Ordering::Relaxed) {
                    return ApprovalRequirement::Allowed;
                }
                let cmd = args.get("command").and_then(|v| v.as_str()).unwrap_or("");
                ApprovalRequirement::NeedsApproval {
                    summary: format!("pwsh> {}", cmd),
                    diff_preview: None,
                }
            }
            "run_process" => {
                if self.policy == PermissionPolicy::Deny {
                    return ApprovalRequirement::Denied(
                        "Process execution disabled by policy".to_string(),
                    );
                }
                let argv = args.get("argv").map(|v| v.to_string()).unwrap_or_default();
                ApprovalRequirement::NeedsApproval {
                    summary: format!("run_process {}", argv),
                    diff_preview: None,
                }
            }
            "process_control" => {
                let action = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
                if action == "kill" {
                    ApprovalRequirement::NeedsApproval {
                        summary: "process_control kill".to_string(),
                        diff_preview: None,
                    }
                } else {
                    ApprovalRequirement::Allowed
                }
            }
            // Unknown tools (including MCP tools without declared
            // risk) require approval; slice 1 stops default-allowing.
            _ => ApprovalRequirement::NeedsApproval {
                summary: format!("unknown tool '{}'", tool_name),
                diff_preview: crate::diff::preview_tool_diff(tool_name, args, workspace_root),
            },
        }
    }

    pub fn check_permission(&self, tool_name: &str, args: &Value, workspace_root: &Path) -> bool {
        if self.policy == PermissionPolicy::Auto {
            return true;
        }

        match tool_name {
            "read_file" | "list_dir" | "glob_search" | "grep_search" => true,
            "write_file" | "patch_file" => {
                if let Some(path_str) = args.get("path").and_then(|v| v.as_str()) {
                    let path = Path::new(path_str);
                    if path.is_absolute() && !path.starts_with(workspace_root) {
                        return self.prompt_user(format!(
                            "Tool '{}' wants to write outside workspace: {:?}",
                            tool_name, path
                        ));
                    }
                }
                true
            }
            "run_shell" => {
                if self.policy == PermissionPolicy::Deny {
                    return false;
                }
                if self.always_allowed_shell.load(Ordering::Relaxed) {
                    return true;
                }
                let cmd = args.get("command").and_then(|v| v.as_str()).unwrap_or("");
                self.prompt_shell(cmd)
            }
            // Unknown tools are never default-allowed.
            _ => self.prompt_user(format!(
                "Tool '{}' is unknown / has no declared risk. Allow?",
                tool_name
            )),
        }
    }

    fn prompt_user(&self, message: String) -> bool {
        print!("{} [y/n]: ", message);
        let _ = io::stdout().flush();
        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_ok() {
            let answer = line.trim().to_lowercase();
            return answer == "y" || answer == "yes";
        }
        false
    }

    fn prompt_shell(&self, cmd: &str) -> bool {
        print!("\n[Permission] Agent wants to execute shell:\n  pwsh> {}\nAllow? [y=yes / n=no / a=always for this session]: ", cmd);
        let _ = io::stdout().flush();
        let mut line = String::new();
        if io::stdin().read_line(&mut line).is_ok() {
            let answer = line.trim().to_lowercase();
            if answer == "a" || answer == "always" {
                self.always_allowed_shell.store(true, Ordering::Relaxed);
                return true;
            }
            return answer == "y" || answer == "yes";
        }
        false
    }
}
