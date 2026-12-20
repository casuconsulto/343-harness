use crate::definition::{Tool, ToolExecutionResult};
use crate::path_safety::PROCESS_ENV_ALLOWLIST;
use async_trait::async_trait;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tracing::info;

pub struct RunShellTool;

/// Program word safe to log for a shell command: leading
/// env assignments are skipped (`API_KEY=… cmd` logs `cmd`,
/// never the assignment — the old first-word log leaked the
/// value, rereview3 verdict 7), quoted assignment values do
/// not split into loggable fragments, and the result is
/// pattern-redacted and bounded. A command that is only
/// assignments logs a placeholder, not a value.
fn loggable_program(command: &str) -> String {
    // Quote-aware token split (single/double quotes and
    // backslash escapes), enough to keep `KEY="a b" cmd`
    // from logging the `b"` fragment.
    let mut tokens: Vec<String> = Vec::new();
    let mut token = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            in_token = true;
            if c == q {
                quote = None;
            } else if c == '\\' && q == '"' {
                if let Some(next) = chars.next() {
                    token.push(next);
                }
            } else {
                token.push(c);
            }
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                in_token = true;
            }
            '\\' => {
                in_token = true;
                if let Some(next) = chars.next() {
                    token.push(next);
                }
            }
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut token));
                    in_token = false;
                }
            }
            _ => {
                in_token = true;
                token.push(c);
            }
        }
    }
    if in_token {
        tokens.push(token);
    }
    let is_assignment = |tok: &str| {
        tok.split_once('=')
            .map(|(key, _)| {
                !key.is_empty()
                    && !key.chars().next().unwrap().is_ascii_digit()
                    && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            })
            .unwrap_or(false)
    };
    let program = tokens
        .iter()
        .find(|tok| !is_assignment(tok))
        .map(|tok| tok.as_str())
        .unwrap_or("(env assignment only)");
    let redacted = router::ledger::redact_secret_patterns(program);
    redacted.chars().take(64).collect()
}

/// Resolve a shell selection to (binary, args-before-command).
/// `auto`: linux bash -lc then sh -lc; windows pwsh, powershell,
/// then cmd /C (spec §7.9). Explicit shells must exist.
pub fn resolve_shell(selection: &str) -> Result<(String, Vec<String>), String> {
    let candidates: Vec<(&str, Vec<&str>)> = match selection {
        "auto" => {
            if cfg!(windows) {
                vec![
                    ("pwsh", vec!["-NoProfile", "-NonInteractive", "-Command"]),
                    (
                        "powershell",
                        vec!["-NoProfile", "-NonInteractive", "-Command"],
                    ),
                    ("cmd", vec!["/C"]),
                ]
            } else {
                vec![("bash", vec!["-lc"]), ("sh", vec!["-lc"])]
            }
        }
        "bash" => vec![("bash", vec!["-lc"])],
        "sh" => vec![("sh", vec!["-lc"])],
        "pwsh" => vec![("pwsh", vec!["-NoProfile", "-NonInteractive", "-Command"])],
        "powershell" => vec![(
            "powershell",
            vec!["-NoProfile", "-NonInteractive", "-Command"],
        )],
        "cmd" => vec![("cmd", vec!["/C"])],
        other => return Err(format!("unknown shell '{}'", other)),
    };
    for (bin, args) in &candidates {
        if is_executable_available(bin) {
            return Ok((
                bin.to_string(),
                args.iter().map(|a| a.to_string()).collect(),
            ));
        }
    }
    Err(format!(
        "shell '{}' not available (tried: {})",
        selection,
        candidates
            .iter()
            .map(|(b, _)| *b)
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

pub fn is_executable_available(bin: &str) -> bool {
    if bin.contains('/') || bin.contains('\\') {
        return Path::new(bin).is_file();
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.join(bin).is_file() {
                return true;
            }
            #[cfg(windows)]
            {
                if dir.join(format!("{}.exe", bin)).is_file() {
                    return true;
                }
            }
        }
    }
    false
}

#[async_trait]
impl Tool for RunShellTool {
    fn name(&self) -> &str {
        "run_shell"
    }
    fn description(&self) -> &str {
        "Execute a shell command inside the workspace (portable shell selection; kernel runs route through the process manager)."
    }
    fn schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "command": { "type": "string" },
                "shell": { "type": "string", "description": "auto (default), bash, sh, pwsh, powershell, or cmd" },
                "cwd": { "type": "string" },
                "timeout_secs": { "type": "integer" },
                "background": { "type": "boolean", "description": "Kernel runs only: return a process id immediately" }
            },
            "required": ["command"]
        })
    }
    fn risk_class(&self) -> Option<&'static str> {
        Some("process")
    }
    async fn execute(&self, args: Value, workspace_root: &Path) -> ToolExecutionResult {
        let command_str = match args.get("command").and_then(|v| v.as_str()) {
            Some(c) => c.to_string(),
            None => return ToolExecutionResult::error("Missing 'command' argument"),
        };
        let shell_sel = args
            .get("shell")
            .and_then(|v| v.as_str())
            .unwrap_or("auto")
            .to_string();
        let (shell_bin, mut shell_args) = match resolve_shell(&shell_sel) {
            Ok(v) => v,
            Err(e) => return ToolExecutionResult::error(e),
        };
        shell_args.push(command_str.clone());
        let cwd_path: PathBuf = match args.get("cwd").and_then(|v| v.as_str()) {
            Some(p) => {
                let path = Path::new(p);
                if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    workspace_root.join(path)
                }
            }
            None => workspace_root.to_path_buf(),
        };
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(|v| v.as_u64())
            .unwrap_or(60);
        // Never log the command verbatim: args can carry
        // secrets. Program word (env assignments skipped) +
        // redacted cwd + length only (verdict 7).
        let program = loggable_program(&command_str);
        info!(
            "Executing shell command in {}: {} ({} chars, args not logged)",
            router::ledger::redact_secret_patterns(&cwd_path.display().to_string()),
            program,
            command_str.len()
        );
        let mut command = Command::new(&shell_bin);
        command
            .args(&shell_args)
            .current_dir(&cwd_path)
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        for key in PROCESS_ENV_ALLOWLIST {
            if let Ok(value) = std::env::var(key) {
                command.env(key, value);
            }
        }
        let mut child = match command.spawn() {
            Ok(c) => c,
            Err(e) => return ToolExecutionResult::error(format!("Failed to spawn shell: {}", e)),
        };
        let mut stdout_handle = child.stdout.take();
        let mut stderr_handle = child.stderr.take();
        // Drain concurrently from spawn: output cannot deadlock pipes.
        let drain = async move {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let read_out = async {
                if let Some(h) = stdout_handle.as_mut() {
                    let _ = h.read_to_end(&mut out).await;
                }
                out
            };
            let read_err = async {
                if let Some(h) = stderr_handle.as_mut() {
                    let _ = h.read_to_end(&mut err).await;
                }
                err
            };
            tokio::join!(read_out, read_err)
        };
        let wait_and_drain = async {
            let status = child.wait().await;
            let (out, err) = drain.await;
            (status, out, err)
        };
        match tokio::time::timeout(Duration::from_secs(timeout_secs), wait_and_drain).await {
            Ok((Ok(status), stdout_bytes, stderr_bytes)) => {
                let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
                let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
                let code = status.code().unwrap_or(-1);
                let mut parts = Vec::new();
                if !stdout.is_empty() {
                    parts.push(stdout);
                }
                if !stderr.is_empty() {
                    parts.push(format!("[STDERR]\n{}", stderr));
                }
                parts.push(format!("[Process exited with code {}]", code));
                let mut result = if status.success() {
                    ToolExecutionResult::success(parts.join("\n\n"))
                } else {
                    ToolExecutionResult::error(parts.join("\n\n"))
                };
                result.exit_code = Some(code);
                result
            }
            Ok((Err(e), _, _)) => ToolExecutionResult::error(format!("Shell wait failed: {}", e)),
            Err(_) => ToolExecutionResult::error(format!(
                "Command timed out after {} seconds.",
                timeout_secs
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loggable_program_skips_env_assignments() {
        let dummy = "dummy-secret-value-123456";
        // The verdict-7 leak: first word was the assignment.
        let program = loggable_program(&format!("API_KEY={dummy} cargo test"));
        assert_eq!(program, "cargo");
        assert!(!program.contains(dummy));
        // Multiple assignments, quoted value with a space.
        assert_eq!(
            loggable_program(&format!("A=1 API_KEY=\"{dummy} tail\" ls -la")),
            "ls"
        );
        assert_eq!(
            loggable_program(&format!("API_KEY='{dummy} tail' ls")),
            "ls"
        );
        // Assignment-only command logs no value.
        let program = loggable_program(&format!("API_KEY={dummy}"));
        assert!(!program.contains(dummy), "{program}");
        // Ordinary commands and paths still log their program.
        assert_eq!(loggable_program("cargo test --workspace"), "cargo");
        assert_eq!(loggable_program("/usr/bin/git status"), "/usr/bin/git");
        assert_eq!(loggable_program(""), "(env assignment only)");
    }
}
