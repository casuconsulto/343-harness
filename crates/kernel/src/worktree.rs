//! Git worktree preparation and diff capture (spec §7.6). The
//! source checkout is never stashed, reset, cleaned, or otherwise
//! mutated to make preparation succeed.

use crate::redact::is_secret_like_path;
use crate::sha256::sha256_hex;
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;

pub fn git(cwd: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .with_context(|| format!("run git {:?}", args))?;
    if !output.status.success() {
        return Err(anyhow!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

pub fn git_bytes(cwd: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .with_context(|| format!("run git {:?}", args))?;
    if !output.status.success() {
        return Err(anyhow!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
}

pub fn is_git_work_tree(path: &Path) -> bool {
    git(path, &["rev-parse", "--is-inside-work-tree"])
        .map(|s| s == "true")
        .unwrap_or(false)
}

pub fn repo_key_for(repo_path: &Path) -> Result<String> {
    let common = git(repo_path, &["rev-parse", "--git-common-dir"])?;
    let common_path = {
        let p = PathBuf::from(&common);
        if p.is_absolute() {
            p
        } else {
            repo_path.join(p)
        }
    };
    let canonical = common_path
        .canonicalize()
        .unwrap_or(common_path)
        .display()
        .to_string();
    Ok(sha256_hex(canonical.as_bytes())[..16].to_string())
}

pub fn resolve_base_commit(repo_path: &Path, base_ref: Option<&str>) -> Result<String> {
    let base_ref = base_ref.unwrap_or("HEAD");
    git(
        repo_path,
        &["rev-parse", &format!("{}^{{commit}}", base_ref)],
    )
    .with_context(|| format!("resolve base ref {}", base_ref))
}

pub fn source_is_dirty(repo_path: &Path) -> bool {
    git(repo_path, &["status", "--porcelain"])
        .map(|s| !s.is_empty())
        .unwrap_or(false)
}

#[derive(Debug, Clone)]
pub struct PreparedWorkspace {
    pub workspace_path: PathBuf,
    pub worktree_path: Option<PathBuf>,
    pub branch_name: Option<String>,
    pub base_commit: Option<String>,
    pub dirty_source: bool,
    pub has_submodules: bool,
    pub has_lfs: bool,
    pub reused: bool,
}

fn short_id(id: &str) -> String {
    id.rsplit('_')
        .next()
        .unwrap_or(id)
        .chars()
        .take(8)
        .collect()
}

/// Prepare a writing worktree for a run, or reuse the run's
/// existing worktree/branch on resume.
pub fn prepare_worktree(
    state_home: &Path,
    repo_path: &Path,
    task_id: &str,
    run_id: &str,
    base_ref: Option<&str>,
    existing_worktree: Option<&str>,
    existing_branch: Option<&str>,
) -> Result<PreparedWorkspace> {
    let repo = repo_path
        .canonicalize()
        .with_context(|| format!("canonicalize repo path {:?}", repo_path))?;
    if !is_git_work_tree(&repo) {
        return Err(anyhow!(
            "repo path {:?} is not inside a git work tree; worktree mode requires git (use existing_checkout with explicit shared-workspace approval for non-git workspaces)",
            repo
        ));
    }
    let dirty_source = source_is_dirty(&repo);
    let has_submodules = repo.join(".gitmodules").exists();
    let has_lfs = std::fs::read_to_string(repo.join(".gitattributes"))
        .map(|s| s.contains("filter=lfs"))
        .unwrap_or(false);
    let base_commit = resolve_base_commit(&repo, base_ref)?;

    if let Some(existing) = existing_worktree {
        let path = PathBuf::from(existing);
        if path.is_dir() && is_git_work_tree(&path) {
            return Ok(PreparedWorkspace {
                workspace_path: path.clone(),
                worktree_path: Some(path),
                branch_name: existing_branch.map(|s| s.to_string()),
                base_commit: Some(base_commit),
                dirty_source,
                has_submodules,
                has_lfs,
                reused: true,
            });
        }
    }

    let repo_key = repo_key_for(&repo)?;
    let branch = existing_branch
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("harness/{}-{}", short_id(task_id), short_id(run_id)));
    let worktree_path = state_home.join("worktrees").join(&repo_key).join(run_id);
    if let Some(parent) = worktree_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if worktree_path.exists() {
        // Leftover from a crashed preparation: reuse only if it is
        // a valid worktree, otherwise fail honestly.
        if is_git_work_tree(&worktree_path) {
            return Ok(PreparedWorkspace {
                workspace_path: worktree_path.clone(),
                worktree_path: Some(worktree_path),
                branch_name: Some(branch),
                base_commit: Some(base_commit),
                dirty_source,
                has_submodules,
                has_lfs,
                reused: true,
            });
        }
        return Err(anyhow!(
            "worktree path {:?} exists but is not a git work tree; refusing to delete it",
            worktree_path
        ));
    }
    let branch_exists = git(
        &repo,
        &["rev-parse", "--verify", &format!("refs/heads/{}", branch)],
    )
    .is_ok();
    let wt = worktree_path.display().to_string();
    if branch_exists {
        git(&repo, &["worktree", "add", &wt, &branch])?;
    } else {
        git(
            &repo,
            &["worktree", "add", "-b", &branch, &wt, &base_commit],
        )?;
    }
    Ok(PreparedWorkspace {
        workspace_path: worktree_path.clone(),
        worktree_path: Some(worktree_path),
        branch_name: Some(branch),
        base_commit: Some(base_commit),
        dirty_source,
        has_submodules,
        has_lfs,
        reused: false,
    })
}

#[derive(Debug, Clone)]
pub struct DiffCapture {
    pub summary: Value,
    pub patch: Vec<u8>,
    pub changed_files: Vec<String>,
    pub head_commit: Option<String>,
}

/// Capture status/diff/untracked evidence at run finish. Untracked
/// contents are included only under the size cap and never for
/// secret-like paths (spec §7.6).
pub fn capture_diff(workspace: &Path, base_commit: Option<&str>, cap_bytes: usize) -> DiffCapture {
    if !is_git_work_tree(workspace) {
        return DiffCapture {
            summary: json!({"git": false, "note": "workspace is not a git work tree; no diff captured"}),
            patch: Vec::new(),
            changed_files: Vec::new(),
            head_commit: None,
        };
    }
    let status = git(workspace, &["status", "--porcelain=v2"]).unwrap_or_default();
    let stat = git(workspace, &["diff", "--stat", "HEAD"]).unwrap_or_default();
    let head = git(workspace, &["rev-parse", "HEAD"]).ok();
    let mut patch = git_bytes(workspace, &["diff", "--binary", "HEAD"]).unwrap_or_default();
    // Committed changes relative to base, when the agent committed.
    if let (Some(base), Some(head_sha)) = (base_commit, head.as_deref()) {
        if base != head_sha {
            if let Ok(committed) = git_bytes(
                workspace,
                &["diff", "--binary", &format!("{}..{}", base, head_sha)],
            ) {
                if !committed.is_empty() {
                    patch.extend_from_slice(b"\n# committed changes vs base\n");
                    patch.extend_from_slice(&committed);
                }
            }
        }
    }
    let untracked =
        git(workspace, &["ls-files", "--others", "--exclude-standard"]).unwrap_or_default();
    let mut untracked_list = Vec::new();
    for rel in untracked.lines().filter(|l| !l.trim().is_empty()) {
        let path = workspace.join(rel);
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        untracked_list.push(json!({"path": rel, "byte_len": size}));
        if !is_secret_like_path(rel) && (size as usize) < cap_bytes && patch.len() < cap_bytes {
            if let Ok(content) = std::fs::read(&path) {
                if std::str::from_utf8(&content).is_ok() {
                    patch.extend_from_slice(format!("\n# untracked file: {}\n", rel).as_bytes());
                    patch.extend_from_slice(&content);
                    patch.push(b'\n');
                }
            }
        }
    }
    let mut changed = Vec::new();
    for line in status.lines() {
        // porcelain v2: "1 XY ... path", "2 XY ... path\torig", "? path"
        let path = if let Some(rest) = line.strip_prefix("? ") {
            Some(rest.to_string())
        } else if line.starts_with("1 ") || line.starts_with("2 ") {
            line.rsplit(' ').next().map(|s| s.to_string())
        } else {
            None
        };
        if let Some(p) = path {
            if !changed.contains(&p) {
                changed.push(p);
            }
        }
    }
    let truncated = patch.len() > cap_bytes;
    if truncated {
        patch.truncate(cap_bytes);
    }
    DiffCapture {
        summary: json!({
            "git": true,
            "status_porcelain_v2": status,
            "diff_stat": stat,
            "changed_files": changed,
            "untracked": untracked_list,
            "base_commit": base_commit,
            "head_commit": head,
            "patch_truncated": truncated,
        }),
        patch,
        changed_files: changed,
        head_commit: head,
    }
}

/// Remove a clean worktree. Dirty worktrees are never deleted
/// automatically; branch deletion is a separate explicit action.
pub fn cleanup_worktree(repo_path: &Path, worktree_path: &Path) -> Result<()> {
    if source_is_dirty(worktree_path) {
        return Err(anyhow!(
            "worktree {:?} is dirty; refusing automatic cleanup",
            worktree_path
        ));
    }
    git(
        repo_path,
        &["worktree", "remove", &worktree_path.display().to_string()],
    )?;
    Ok(())
}

pub fn delete_branch(repo_path: &Path, branch: &str) -> Result<()> {
    git(repo_path, &["branch", "-D", branch])?;
    Ok(())
}
