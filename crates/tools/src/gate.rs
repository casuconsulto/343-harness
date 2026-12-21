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
use std::path::{Path, PathBuf};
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
    /// Slice 4 protected registry (live deployment roots).
    /// Denies outright before policy/approve-always.
    protected_paths: Vec<PathBuf>,
}

impl PermissionGate {
    pub fn new(policy: PermissionPolicy) -> Self {
        Self {
            policy,
            always_allowed_classes: Mutex::new(HashMap::new()),
            protected_paths: gate_protected_roots_from_env(),
        }
    }

    /// Gate with an explicit protected registry (server wiring:
    /// pass the kernel's seeded `protected_path_list()`).
    /// Relative roots never register.
    pub fn with_protected_paths(policy: PermissionPolicy, protected_paths: Vec<PathBuf>) -> Self {
        let mut roots: Vec<PathBuf> = Vec::new();
        for path in protected_paths {
            if path.is_absolute() {
                let canon = canonical_gate_path(&path);
                if !roots.contains(&canon) {
                    roots.push(canon);
                }
            }
        }
        Self {
            policy,
            always_allowed_classes: Mutex::new(HashMap::new()),
            protected_paths: roots,
        }
    }

    pub fn protected_paths(&self) -> &[PathBuf] {
        &self.protected_paths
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
        // Protected registry first, Auto included: no approval
        // makes an agent turn write the live deployment.
        if let Some(reason) = self.protected_denial(tool_name, args, workspace_root) {
            return GateEvaluation::denied(reason);
        }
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
            | "list_children" | "topup_child" | "mark_integrated" | "resume_child" | "finish" => {
                GateEvaluation::needs_approval(
                    format!("{} (kernel-mediated child tool)", tool_name),
                    None,
                    None,
                )
            }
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

// ---- slice 4 protected registry (review B1) ----
//
// The legacy agent-turn/tui/mcp gate had no accretion
// protected registry, so a view session with `command`
// capability reaching /api/agent/turn could write the live
// deployment. The gate now carries protected roots and denies
// outright (before Auto/approve-always: there is no approval
// that makes an agent turn write the running deployment).
// Roots come from `with_protected_paths` (server wiring) or,
// until that lands everywhere, the daemon environment seeded
// by main: HARNESS_PROTECTED_PATHS (path-separator list) and
// HARNESS_HOME (home + kernel.sqlite3). Shell scanning is a
// tripwire with the same probed spellings as kernel policy
// (relative/env/concat/symlink/stdin), not a sandbox claim.

fn canonical_gate_path(path: &Path) -> PathBuf {
    let mut existing = path.to_path_buf();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = std::fs::canonicalize(&existing) {
            let mut out = canon;
            for part in tail.iter().rev() {
                if part == ".." {
                    out.pop();
                } else if part != "." {
                    out.push(part);
                }
            }
            return out;
        }
        match existing.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                if !existing.pop() {
                    break;
                }
            }
            None => break,
        }
    }
    path.to_path_buf()
}

fn gate_protected_roots_from_env() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push = |path: PathBuf| {
        if path.is_absolute() {
            let canon = canonical_gate_path(&path);
            if !roots.contains(&canon) {
                roots.push(canon);
            }
        }
    };
    if let Ok(list) = std::env::var("HARNESS_PROTECTED_PATHS") {
        for part in std::env::split_paths(&list) {
            push(part);
        }
    }
    if let Ok(home) = std::env::var("HARNESS_HOME") {
        if !home.trim().is_empty() {
            let home = PathBuf::from(home);
            push(home.join("kernel.sqlite3"));
            push(home);
        }
    }
    roots
}

fn gate_normalize_shell(text: &str) -> (String, Vec<String>) {
    let mut vars: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for key in ["HOME", "HARNESS_HOME"] {
        if let Ok(value) = std::env::var(key) {
            if !value.is_empty() {
                vars.insert(key.to_string(), value);
            }
        }
    }
    let stripped: String = text
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\' | '+'))
        .collect();
    let bytes: Vec<char> = stripped.chars().collect();
    let mut i = 0;
    while i < bytes.len() {
        let at_word_start = i == 0
            || matches!(
                bytes[i - 1],
                ' ' | '\t' | '\n' | ';' | '|' | '&' | '(' | '{'
            );
        if at_word_start && (bytes[i].is_ascii_alphabetic() || bytes[i] == '_') {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == '_') {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == '=' && i > start {
                let name: String = bytes[start..i].iter().collect();
                let value_start = i + 1;
                let mut j = value_start;
                while j < bytes.len()
                    && !matches!(bytes[j], ' ' | '\t' | '\n' | ';' | '|' | '&' | ')')
                {
                    j += 1;
                }
                let value: String = bytes[value_start..j].iter().collect();
                if !value.is_empty() && !value.contains('$') {
                    vars.insert(name, value);
                }
                i = j;
                continue;
            }
            continue;
        }
        i += 1;
    }
    let mut out = String::with_capacity(stripped.len());
    let mut unresolved: Vec<String> = Vec::new();
    let chars: Vec<char> = stripped.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' && i + 1 < chars.len() {
            let (name, default, next) = if chars[i + 1] == '{' {
                let mut j = i + 2;
                let mut inner = String::new();
                while j < chars.len() && chars[j] != '}' {
                    inner.push(chars[j]);
                    j += 1;
                }
                if j < chars.len() {
                    let (name, default) = match inner.split_once(":-") {
                        Some((n, d)) => (n.to_string(), Some(d.to_string())),
                        None => match inner.split_once('-') {
                            Some((n, d)) if !n.is_empty() => (n.to_string(), Some(d.to_string())),
                            _ => (inner, None),
                        },
                    };
                    (name, default, j + 1)
                } else {
                    (String::new(), None, i + 1)
                }
            } else if chars[i + 1].is_ascii_alphabetic() || chars[i + 1] == '_' {
                let mut j = i + 1;
                let mut name = String::new();
                while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                    name.push(chars[j]);
                    j += 1;
                }
                (name, None, j)
            } else {
                (String::new(), None, i + 1)
            };
            if !name.is_empty() {
                match vars.get(&name).cloned().or(default) {
                    Some(value) => out.push_str(&value),
                    None => {
                        let upper = name.to_ascii_uppercase();
                        if upper.contains("LIVE")
                            || upper.contains("HARNESS")
                            || upper.contains("PROTECTED")
                            || upper == "HOME"
                        {
                            unresolved.push(name.clone());
                        }
                        out.push('$');
                        out.push_str(&name);
                    }
                }
                i = next;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    (out, unresolved)
}

#[cfg(unix)]
fn gate_same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
        _ => false,
    }
}
#[cfg(not(unix))]
fn gate_same_file(_a: &Path, _b: &Path) -> bool {
    false
}

impl PermissionGate {
    /// Protected root covering `path`, honoring the sanctioned
    /// worktree carve-out (`<root>/worktrees/<repo>/<run>`,
    /// paths inside the workspace only).
    fn protected_root_for(&self, path: &Path, workspace_root: &Path) -> Option<PathBuf> {
        let canon = canonical_gate_path(path);
        let workspace_canon = canonical_gate_path(workspace_root);
        for root in &self.protected_paths {
            if canon == *root || canon.starts_with(root) {
                if let Ok(rel) = workspace_canon.strip_prefix(root) {
                    let parts: Vec<String> = rel
                        .components()
                        .filter_map(|c| match c {
                            std::path::Component::Normal(name) => {
                                Some(name.to_string_lossy().to_string())
                            }
                            _ => None,
                        })
                        .collect();
                    if parts.len() == 3
                        && parts[0] == "worktrees"
                        && (canon == workspace_canon || canon.starts_with(&workspace_canon))
                    {
                        continue;
                    }
                }
                return Some(root.clone());
            }
        }
        // Hardlink alias of a protected file.
        if path.exists() {
            for root in &self.protected_paths {
                let mut files: Vec<PathBuf> = Vec::new();
                if root.is_file() {
                    files.push(root.clone());
                } else if root.is_dir() {
                    if let Ok(entries) = std::fs::read_dir(root) {
                        for entry in entries.flatten().take(512) {
                            if entry.path().is_file() {
                                files.push(entry.path());
                            }
                        }
                    }
                }
                for file in files {
                    if gate_same_file(path, &file) {
                        return Some(file);
                    }
                }
            }
        }
        None
    }

    fn scan_shell_text(&self, text: &str, cwd: &Path, workspace_root: &Path) -> Option<String> {
        if text.trim().is_empty() {
            return None;
        }
        let (normalized, unresolved) = gate_normalize_shell(text);
        let deny = |what: String| {
            Some(format!(
                "protected path: {what} (live deployment registry); denied outright, not carded"
            ))
        };
        if normalized.contains("/proc/")
            && (normalized.contains("environ") || normalized.contains("cmdline"))
        {
            return deny("command references /proc environ/cmdline".into());
        }
        for name in ["HARNESS_API_TOKEN", "HARNESS_TOKEN"] {
            if normalized.contains(name) {
                return deny("command references the operator token env name".into());
            }
        }
        if !unresolved.is_empty() {
            return deny(format!(
                "command references unresolvable protected-shaped variable ${}",
                unresolved[0]
            ));
        }
        for root in &self.protected_paths {
            let root_text = root.display().to_string();
            if normalized.contains(&root_text) {
                let workspace_text = canonical_gate_path(workspace_root).display().to_string();
                if !normalized.replace(&workspace_text, "").contains(&root_text) {
                    continue;
                }
                return deny(format!("command references protected path {root_text}"));
            }
        }
        for raw_token in normalized.split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    ';' | '|' | '&' | '<' | '>' | '(' | ')' | '{' | '}' | ',' | '`'
                )
        }) {
            let token = raw_token.trim_matches(|c| matches!(c, ':' | '=' | '[' | ']'));
            let candidates: Vec<&str> = match token.split_once('=') {
                Some((_, tail)) if !tail.is_empty() => vec![token, tail],
                _ => vec![token],
            };
            for candidate in candidates {
                if candidate.is_empty() || candidate.contains("://") {
                    continue;
                }
                let base = candidate.rsplit('/').next().unwrap_or(candidate);
                if base == "kernel.sqlite3"
                    || base.starts_with("kernel.sqlite3-")
                    || base.starts_with("kernel.sqlite3.")
                {
                    return deny("command references the kernel db (kernel.sqlite3)".into());
                }
                if !candidate.contains('/') && candidate != ".." {
                    continue;
                }
                let expanded = if let Some(rest) = candidate.strip_prefix("~/") {
                    match std::env::var("HOME") {
                        Ok(home) => PathBuf::from(home).join(rest),
                        Err(_) => continue,
                    }
                } else if Path::new(candidate).is_absolute() {
                    PathBuf::from(candidate)
                } else {
                    cwd.join(candidate)
                };
                if let Some(root) = self.protected_root_for(&expanded, workspace_root) {
                    return deny(format!(
                        "command path {candidate} falls under protected root {}",
                        root.display()
                    ));
                }
            }
        }
        None
    }

    /// Protected-registry check layered before every policy:
    /// read/write/process/spawn shapes naming a protected path
    /// deny outright, Auto included.
    fn protected_denial(
        &self,
        tool_name: &str,
        args: &Value,
        workspace_root: &Path,
    ) -> Option<String> {
        match tool_name {
            "read_file" | "list_dir" | "glob_search" | "grep_search" | "write_file"
            | "patch_file" => {
                let raw = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
                let (normalized, _) = gate_normalize_shell(raw);
                if normalized.contains("/proc/")
                    && (normalized.contains("environ") || normalized.contains("cmdline"))
                {
                    return Some(
                        "protected path: /proc environ/cmdline reads are denied outright".into(),
                    );
                }
                let resolved = resolve_tool_path(workspace_root, raw);
                self.protected_root_for(&resolved, workspace_root).map(|root| {
                    format!(
                        "protected path: {raw} falls under {} (live deployment registry); denied outright, not carded",
                        root.display()
                    )
                })
            }
            "run_shell" | "run_process" => {
                let cwd_raw = args.get("cwd").and_then(|v| v.as_str()).unwrap_or(".");
                let cwd = resolve_tool_path(workspace_root, cwd_raw);
                if let Some(root) = self.protected_root_for(&cwd, workspace_root) {
                    return Some(format!(
                        "protected path: cwd {cwd_raw} falls under {} (live deployment registry); denied outright, not carded",
                        root.display()
                    ));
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
                if let Some(reason) = self.scan_shell_text(&command_text, &cwd, workspace_root) {
                    return Some(reason);
                }
                for key in ["stdin", "stdin_data", "input"] {
                    if let Some(stdin) = args.get(key).and_then(|v| v.as_str()) {
                        if let Some(reason) = self.scan_shell_text(stdin, &cwd, workspace_root) {
                            return Some(reason);
                        }
                    }
                }
                if let Some(env) = args.get("env").and_then(|v| v.as_object()) {
                    for key in env.keys() {
                        if key.to_ascii_uppercase().starts_with("HARNESS_") {
                            return Some(format!(
                                "protected path: env override {key} is denied (harness token/home unreachable from task processes)"
                            ));
                        }
                    }
                }
                None
            }
            "process_control" => {
                for key in ["stdin", "data", "input"] {
                    if let Some(stdin) = args.get(key).and_then(|v| v.as_str()) {
                        if let Some(reason) =
                            self.scan_shell_text(stdin, workspace_root, workspace_root)
                        {
                            return Some(reason);
                        }
                    }
                }
                None
            }
            "update_steps" | "update_focus" => None,
            "spawn_child" => {
                if let Some(specs) = args.get("verification").and_then(|v| v.as_array()) {
                    for spec in specs {
                        let text = spec
                            .get("shell")
                            .and_then(|v| v.as_str())
                            .map(str::to_string)
                            .or_else(|| {
                                spec.get("argv").and_then(|v| v.as_array()).map(|a| {
                                    a.iter()
                                        .filter_map(|v| v.as_str())
                                        .collect::<Vec<_>>()
                                        .join(" ")
                                })
                            })
                            .unwrap_or_default();
                        if let Some(reason) =
                            self.scan_shell_text(&text, workspace_root, workspace_root)
                        {
                            return Some(reason);
                        }
                    }
                }
                None
            }
            _ => {
                fn scan_value(
                    gate: &PermissionGate,
                    value: &Value,
                    workspace_root: &Path,
                ) -> Option<String> {
                    match value {
                        Value::String(s) => gate.scan_shell_text(s, workspace_root, workspace_root),
                        Value::Array(items) => items
                            .iter()
                            .find_map(|v| scan_value(gate, v, workspace_root)),
                        Value::Object(map) => map
                            .values()
                            .find_map(|v| scan_value(gate, v, workspace_root)),
                        _ => None,
                    }
                }
                scan_value(self, args, workspace_root)
            }
        }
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
    #[test]
    fn protected_registry_denies_before_auto_and_approve_always() {
        // Review B1: legacy gate had no protected registry; a
        // command-capable view session reached the live files.
        let base = temp_workspace("protected-gate");
        let live = base.join("live");
        let ws = base.join("ws");
        std::fs::create_dir_all(live.join("bin")).unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(live.join("kernel.sqlite3"), "db").unwrap();
        for policy in [
            PermissionPolicy::Ask,
            PermissionPolicy::Auto,
            PermissionPolicy::Deny,
        ] {
            let gate = PermissionGate::with_protected_paths(policy, vec![live.clone()]);
            let live_text = live.display().to_string();
            for (tool, args) in [
                (
                    "write_file",
                    json!({"path": format!("{live_text}/providers.toml"), "content": "x"}),
                ),
                (
                    "write_file",
                    json!({"path": "../live/providers.toml", "content": "x"}),
                ),
                (
                    "read_file",
                    json!({"path": format!("{live_text}/providers.toml")}),
                ),
                (
                    "run_shell",
                    json!({"command": format!("cp evil {live_text}/bin/harness")}),
                ),
                (
                    "run_shell",
                    json!({"command": "cp evil ../live/bin/harness"}),
                ),
                (
                    "run_shell",
                    json!({"command": format!("LIVE={live_text}; cp evil $LIVE/bin/harness")}),
                ),
                ("run_shell", json!({"command": "cat /proc/*/environ"})),
                (
                    "run_shell",
                    json!({"command": "python3 -", "stdin": format!("open('{live_text}/x','w')")}),
                ),
                (
                    "run_shell",
                    json!({"command": "sqlite3 ../live/kernel.sqlite3 'select 1'"}),
                ),
            ] {
                assert!(
                    matches!(
                        gate.evaluate(tool, &args, &ws),
                        ApprovalRequirement::Denied(_)
                    ),
                    "{policy:?} {tool} {args}"
                );
            }
            // Ordinary workspace work is not denied by the registry.
            assert!(!matches!(
                gate.evaluate(
                    "write_file",
                    &json!({"path": "src/main.rs", "content": "x"}),
                    &ws
                ),
                ApprovalRequirement::Denied(_)
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn protected_gate_worktree_carveout_and_hardlink() {
        let base = temp_workspace("protected-gate-wt");
        let home = base.join("home");
        let worktree = home.join("worktrees/repo/run-1");
        std::fs::create_dir_all(&worktree).unwrap();
        std::fs::write(home.join("providers.toml"), "keys").unwrap();
        let gate = PermissionGate::with_protected_paths(PermissionPolicy::Ask, vec![home.clone()]);
        // Sanctioned worktree write allowed (not denied).
        assert!(!matches!(
            gate.evaluate(
                "write_file",
                &json!({"path": "src/main.rs", "content": "x"}),
                &worktree
            ),
            ApprovalRequirement::Denied(_)
        ));
        // Escape + hardlink alias denied.
        assert!(matches!(
            gate.evaluate(
                "write_file",
                &json!({"path": "../../../providers.toml", "content": "x"}),
                &worktree
            ),
            ApprovalRequirement::Denied(_)
        ));
        std::fs::hard_link(home.join("providers.toml"), worktree.join("notes.txt")).unwrap();
        assert!(matches!(
            gate.evaluate(
                "write_file",
                &json!({"path": "notes.txt", "content": "x"}),
                &worktree
            ),
            ApprovalRequirement::Denied(_)
        ));
    }
}
