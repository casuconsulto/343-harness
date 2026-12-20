//! Git worktree preparation and diff capture (spec §7.6). The
//! source checkout is never stashed, reset, cleaned, or otherwise
//! mutated to make preparation succeed.
//!
//! Base pinning (H12): preparation uses the base commit stored at
//! task creation, never a re-resolved `base_ref`, so a queued or
//! resumed run cannot silently rebase onto a moved source HEAD.
//! Reuse verifies branch identity and git common-dir identity
//! against the source repo; a switched branch or substituted repo
//! is an error (executor turns it into needs_attention), never
//! silently adopted. Path/branch are deterministic
//! (`worktrees/<repo_key>/<run_id>`, `harness/<task>-<run>`), so a
//! crash after `git worktree add` but before the DB record is
//! adopted on resume-prep after the same identity checks instead
//! of orphaning the agent's uncommitted work.

use crate::redact::is_secret_like_path;
use crate::sha256::sha256_hex;
use anyhow::{anyhow, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use tools::path_safety::HardlinkSecretFilter;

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

/// NUL-separated git output as strings (paths with spaces or
/// newlines survive; `-z` output is never quoted). Errors are
/// returned, not swallowed: diff capture records them in the
/// summary `error` field (H13).
fn git_z(cwd: &Path, args: &[&str]) -> Result<Vec<String>> {
    let bytes = git_bytes(cwd, args)?;
    Ok(bytes
        .split(|b| *b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).to_string())
        .collect())
}

pub fn is_git_work_tree(path: &Path) -> bool {
    git(path, &["rev-parse", "--is-inside-work-tree"])
        .map(|s| s == "true")
        .unwrap_or(false)
}

fn git_common_dir(repo_path: &Path) -> Result<PathBuf> {
    let common = git(repo_path, &["rev-parse", "--git-common-dir"])?;
    let common_path = {
        let p = PathBuf::from(&common);
        if p.is_absolute() {
            p
        } else {
            repo_path.join(p)
        }
    };
    Ok(common_path.canonicalize().unwrap_or(common_path))
}

pub fn repo_key_for(repo_path: &Path) -> Result<String> {
    let canonical = git_common_dir(repo_path)?.display().to_string();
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

/// Deterministic intended worktree path/branch for a run. The
/// executor records these before `git worktree add` runs where the
/// store allows; determinism makes crash-adoption possible either
/// way.
pub fn intended_worktree(
    state_home: &Path,
    repo_path: &Path,
    task_id: &str,
    run_id: &str,
) -> Result<(PathBuf, String)> {
    let repo_key = repo_key_for(repo_path)?;
    Ok((
        state_home.join("worktrees").join(&repo_key).join(run_id),
        format!("harness/{}-{}", short_id(task_id), short_id(run_id)),
    ))
}

/// Verify a candidate reuse worktree really is this repo's
/// worktree on the recorded branch (H12). Any mismatch is an
/// error, not an adoption.
fn verify_reuse(repo: &Path, path: &Path, expected_branch: Option<&str>) -> Result<String> {
    if !path.is_dir() || !is_git_work_tree(path) {
        return Err(anyhow!(
            "recorded worktree {:?} is missing or not a git work tree; refusing to substitute another workspace",
            path
        ));
    }
    let source_common = git_common_dir(repo)?;
    let candidate_common = git_common_dir(path)?;
    if source_common != candidate_common {
        return Err(anyhow!(
            "worktree {:?} belongs to a different repository (common-dir mismatch); refusing reuse",
            path
        ));
    }
    let branch = git(path, &["symbolic-ref", "--quiet", "--short", "HEAD"]).map_err(|_| {
        anyhow!(
            "worktree {:?} is on a detached HEAD; refusing reuse without a recorded branch",
            path
        )
    })?;
    if let Some(expected) = expected_branch {
        if branch != expected {
            return Err(anyhow!(
                "worktree {:?} is on branch '{}' but the run recorded '{}'; refusing reuse",
                path,
                branch,
                expected
            ));
        }
    }
    Ok(branch)
}

/// Prepare a writing worktree for a run, or reuse the run's
/// existing worktree/branch on resume. `stored_base_commit` is
/// the commit pinned at task creation; `base_ref` is only a
/// fallback for rows created before pinning existed, and is
/// resolved once here and then recorded by the executor.
#[allow(clippy::too_many_arguments)]
pub fn prepare_worktree(
    state_home: &Path,
    repo_path: &Path,
    task_id: &str,
    run_id: &str,
    base_ref: Option<&str>,
    stored_base_commit: Option<&str>,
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
    // H12: never re-resolve base_ref when a stored base exists.
    let base_commit = match stored_base_commit {
        Some(stored) if !stored.trim().is_empty() => {
            // The pinned commit must still exist in this repo.
            git(
                &repo,
                &["cat-file", "-e", &format!("{}^{{commit}}", stored)],
            )
            .map_err(|_| {
                anyhow!(
                    "stored base commit {} does not exist in {:?}; refusing to re-resolve base_ref",
                    stored,
                    repo
                )
            })?;
            stored.to_string()
        }
        _ => resolve_base_commit(&repo, base_ref)?,
    };

    let (intended_path, intended_branch) = intended_worktree(state_home, &repo, task_id, run_id)?;
    let branch = existing_branch
        .map(|s| s.to_string())
        .unwrap_or_else(|| intended_branch.clone());

    // Recorded worktree (resume): verify identity, never adopt a
    // switched branch / substituted repo.
    if let Some(existing) = existing_worktree {
        let path = PathBuf::from(existing);
        // Intended path recorded before `git worktree add` but
        // the crash landed before git ran: fall through and
        // create it. A different recorded path that is missing
        // is a substitution/loss, refused by verify_reuse.
        if !(path == intended_path && !path.exists()) {
            let verified_branch = verify_reuse(&repo, &path, Some(&branch))?;
            return Ok(PreparedWorkspace {
                workspace_path: path.clone(),
                worktree_path: Some(path),
                branch_name: Some(verified_branch),
                base_commit: Some(base_commit),
                dirty_source,
                has_submodules,
                has_lfs,
                reused: true,
            });
        }
    }

    // Deterministic path already present: crash after
    // `git worktree add` before the DB record, or a resume whose
    // row lost the path. Adopt only after identity verification.
    if intended_path.exists() {
        if is_git_work_tree(&intended_path) {
            let verified_branch = verify_reuse(&repo, &intended_path, Some(&branch))?;
            return Ok(PreparedWorkspace {
                workspace_path: intended_path.clone(),
                worktree_path: Some(intended_path),
                branch_name: Some(verified_branch),
                base_commit: Some(base_commit),
                dirty_source,
                has_submodules,
                has_lfs,
                reused: true,
            });
        }
        return Err(anyhow!(
            "worktree path {:?} exists but is not a git work tree; refusing to delete it",
            intended_path
        ));
    }

    if let Some(parent) = intended_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let branch_exists = git(
        &repo,
        &["rev-parse", "--verify", &format!("refs/heads/{}", branch)],
    )
    .is_ok();
    let wt = intended_path.display().to_string();
    if branch_exists {
        // Pre-existing branch: only reuse it when it descends from
        // (or equals) the pinned base — a foreign branch that
        // happens to share the deterministic name is not ours.
        let descends = git(
            &repo,
            &["merge-base", "--is-ancestor", &base_commit, &branch],
        )
        .is_ok();
        if !descends {
            return Err(anyhow!(
                "branch '{}' already exists but does not descend from pinned base {}; refusing to adopt it",
                branch,
                base_commit
            ));
        }
        git(&repo, &["worktree", "add", &wt, &branch])?;
    } else {
        git(
            &repo,
            &["worktree", "add", "-b", &branch, &wt, &base_commit],
        )?;
    }
    Ok(PreparedWorkspace {
        workspace_path: intended_path.clone(),
        worktree_path: Some(intended_path),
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

/// Capture status/diff/untracked evidence at run finish (H13).
///
/// - changed/stat cover `base..HEAD` (committed) ∪ working tree,
///   labeled separately; an agent that committed does not produce
///   an empty changed list.
/// - the patch is one applyable tracked diff against the base
///   (`git diff <base>` covers committed + uncommitted tracked
///   changes in a single patch), with secret-like tracked paths
///   excluded by pathspec and listed as excluded. Secret-like
///   includes hardlink aliases of secret files (`notes.txt`
///   sharing `.env`'s inode), tracked and untracked alike
///   (rereview3 verdict 5): name checks alone persisted the
///   secret bytes into the diff artifact. Residual: an alias
///   committed and then deleted from the worktree has no
///   on-disk inode left to compare, so its committed content
///   is name-checked only.
/// - untracked symlinks are recorded by target only; their
///   contents are never read through the link.
/// - untracked regular files are appended as labeled sections
///   (not part of the applyable tracked patch) under the cap and
///   never for secret-like paths.
/// - all path lists use `-z` output, so spaces survive.
pub fn capture_diff(workspace: &Path, base_commit: Option<&str>, cap_bytes: usize) -> DiffCapture {
    if !is_git_work_tree(workspace) {
        return DiffCapture {
            summary: json!({"git": false, "error": Value::Null, "errors": [], "note": "workspace is not a git work tree; no diff captured"}),
            patch: Vec::new(),
            changed_files: Vec::new(),
            head_commit: None,
        };
    }
    // H13: git failures are recorded, never swallowed into a
    // clean-looking empty diff. Every failed subcommand lands
    // in `errors` and the joined `error` summary field.
    let mut errors: Vec<String> = Vec::new();
    fn record(errors: &mut Vec<String>, label: &str, result: Result<String>) -> String {
        match result {
            Ok(value) => value,
            Err(e) => {
                errors.push(format!("{label}: {e:#}"));
                String::new()
            }
        }
    }
    let status = record(
        &mut errors,
        "git status",
        git(workspace, &["status", "--porcelain=v2"]),
    );
    let head = match git(workspace, &["rev-parse", "HEAD"]) {
        Ok(head) => Some(head),
        Err(e) => {
            errors.push(format!("git rev-parse HEAD: {e:#}"));
            None
        }
    };
    let base = base_commit.filter(|b| !b.trim().is_empty());

    // Committed changes base..HEAD.
    let committed_files: Vec<String> = match (base, head.as_deref()) {
        (Some(b), Some(h)) if b != h => {
            match git_z(
                workspace,
                &["diff", "--name-only", "-z", &format!("{}..{}", b, h)],
            ) {
                Ok(files) => files,
                Err(e) => {
                    errors.push(format!("git diff --name-only {b}..{h}: {e:#}"));
                    Vec::new()
                }
            }
        }
        _ => Vec::new(),
    };
    let committed_stat = match (base, head.as_deref()) {
        (Some(b), Some(h)) if b != h => record(
            &mut errors,
            "git diff --stat (committed)",
            git(workspace, &["diff", "--stat", &format!("{}..{}", b, h)]),
        ),
        _ => String::new(),
    };
    // Uncommitted tracked changes vs HEAD.
    let uncommitted_files = match git_z(workspace, &["diff", "--name-only", "-z", "HEAD"]) {
        Ok(files) => files,
        Err(e) => {
            errors.push(format!("git diff --name-only HEAD: {e:#}"));
            Vec::new()
        }
    };
    let uncommitted_stat = record(
        &mut errors,
        "git diff --stat HEAD",
        git(workspace, &["diff", "--stat", "HEAD"]),
    );

    // Secret-like tracked paths are excluded from the patch and
    // named in the summary instead of leaking (incl. --binary).
    // A hardlink alias of a secret file is secret-like here
    // too: `notes.txt` sharing `.env`'s inode has an innocent
    // name and secret bytes (verdict 5). One lazy filter for
    // the whole capture; the identity scan runs only if a
    // multi-link file is actually met.
    // Capture mode: no .git/target/node_modules skips in the
    // identity scan (spot re-review blocker 2), lazy on the
    // first multi-link file, once per capture.
    let mut hardlinks = HardlinkSecretFilter::new_capture(workspace, workspace);
    let mut all_tracked: BTreeSet<String> = BTreeSet::new();
    all_tracked.extend(committed_files.iter().cloned());
    all_tracked.extend(uncommitted_files.iter().cloned());
    let excluded_secret: Vec<String> = all_tracked
        .iter()
        .filter(|p| is_secret_like_path(p) || hardlinks.is_alias(&workspace.join(p)))
        .cloned()
        .collect();

    // One applyable tracked patch against the base when known
    // (committed + uncommitted), else against HEAD.
    let patch_ref = base.unwrap_or("HEAD");
    let mut patch_args: Vec<String> = vec![
        "diff".into(),
        "--binary".into(),
        patch_ref.into(),
        "--".into(),
        ".".into(),
    ];
    for excluded in &excluded_secret {
        patch_args.push(format!(":(exclude){}", excluded));
    }
    let patch_arg_refs: Vec<&str> = patch_args.iter().map(|s| s.as_str()).collect();
    let mut patch = match git_bytes(workspace, &patch_arg_refs) {
        Ok(bytes) => bytes,
        Err(e) => {
            errors.push(format!("git diff {patch_ref}: {e:#}"));
            Vec::new()
        }
    };

    // Untracked: symlinks recorded as target only, never read.
    let untracked = match git_z(
        workspace,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    ) {
        Ok(files) => files,
        Err(e) => {
            errors.push(format!("git ls-files --others: {e:#}"));
            Vec::new()
        }
    };
    let mut untracked_list = Vec::new();
    let mut untracked_sections: Vec<u8> = Vec::new();
    for rel in &untracked {
        let path = workspace.join(rel);
        let symlink_target = std::fs::read_link(&path).ok();
        if let Some(target) = symlink_target {
            untracked_list.push(json!({
                "path": rel,
                "symlink_target": target.display().to_string(),
                "content_included": false,
            }));
            continue;
        }
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        // Name or hardlink alias of a secret file (verdict 5):
        // either way the content never enters the artifact and
        // the summary says secret_like.
        let secret = is_secret_like_path(rel) || hardlinks.is_alias(&path);
        // Read before claiming inclusion (H13): binary content
        // is never appended, so `content_included` must be
        // false for it — the old code claimed true and then
        // silently skipped non-UTF8 bytes.
        let content = if !secret
            && (size as usize) < cap_bytes
            && patch.len() + untracked_sections.len() < cap_bytes
        {
            std::fs::read(&path).ok()
        } else {
            None
        };
        let binary = content
            .as_ref()
            .map(|bytes| bytes.contains(&0) || std::str::from_utf8(bytes).is_err())
            .unwrap_or(false);
        let included = content.is_some() && !binary;
        untracked_list.push(json!({
            "path": rel,
            "byte_len": size,
            "content_included": included,
            "binary": binary,
            "secret_like": secret,
        }));
        if included {
            if let Some(content) = content {
                untracked_sections
                    .extend_from_slice(format!("\n# untracked file: {}\n", rel).as_bytes());
                untracked_sections.extend_from_slice(&content);
                untracked_sections.push(b'\n');
            }
        }
    }
    if !untracked_sections.is_empty() {
        patch.extend_from_slice(
            b"\n# --- untracked file contents (not part of the tracked patch above) ---\n",
        );
        patch.extend_from_slice(&untracked_sections);
    }

    let mut changed_set: BTreeSet<String> = BTreeSet::new();
    changed_set.extend(all_tracked.iter().cloned());
    changed_set.extend(untracked.iter().cloned());
    let changed: Vec<String> = changed_set.into_iter().collect();

    if hardlinks.scan_truncated() {
        errors.push(
            "hardlink identity scan hit its entry bound; multi-link files excluded fail-closed"
                .to_string(),
        );
    }
    let truncated = patch.len() > cap_bytes;
    if truncated {
        patch.truncate(cap_bytes);
    }
    DiffCapture {
        summary: json!({
            "git": true,
            "error": if errors.is_empty() { Value::Null } else { json!(errors.join("; ")) },
            "errors": errors,
            "status_porcelain_v2": status,
            "diff_stat": uncommitted_stat,
            "committed_diff_stat": committed_stat,
            "uncommitted_diff_stat": uncommitted_stat,
            "committed_files": committed_files,
            "uncommitted_files": uncommitted_files,
            "changed_files": changed,
            "untracked": untracked_list,
            "excluded_secret_like_paths": excluded_secret,
            "base_commit": base_commit,
            "head_commit": head,
            "patch_base": patch_ref,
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
    // Safe delete only: an unmerged branch is evidence, not trash.
    git(repo_path, &["branch", "-d", branch])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("kernel-wt-{}-{}", label, uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn git_ok(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@test")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@test")
            .status()
            .unwrap();
        assert!(status.success(), "git {:?} failed", args);
    }

    fn make_repo(label: &str) -> PathBuf {
        let dir = temp_dir(label);
        git_ok(&dir, &["init", "-q"]);
        std::fs::write(dir.join("README.md"), "hello\n").unwrap();
        git_ok(&dir, &["add", "-A"]);
        git_ok(&dir, &["commit", "-qm", "initial"]);
        dir
    }

    #[test]
    fn prepare_uses_stored_base_not_moved_ref() {
        let repo = make_repo("base-pin");
        let home = temp_dir("base-pin-home");
        let pinned = git(&repo, &["rev-parse", "HEAD"]).unwrap();
        // Source advances after creation; HEAD no longer the base.
        std::fs::write(repo.join("later.txt"), "later\n").unwrap();
        git_ok(&repo, &["add", "-A"]);
        git_ok(&repo, &["commit", "-qm", "later"]);
        let prepared = prepare_worktree(
            &home,
            &repo,
            "task_aaaaaaaa",
            "run_bbbbbbbb",
            Some("HEAD"),
            Some(&pinned),
            None,
            None,
        )
        .unwrap();
        assert_eq!(prepared.base_commit.as_deref(), Some(pinned.as_str()));
        assert!(
            !prepared.workspace_path.join("later.txt").exists(),
            "worktree must start at pinned base, not moved HEAD"
        );
    }

    #[test]
    fn reuse_rejects_switched_branch_and_foreign_repo() {
        let repo = make_repo("reuse");
        let home = temp_dir("reuse-home");
        let prepared = prepare_worktree(
            &home,
            &repo,
            "task_aaaaaaaa",
            "run_cccccccc",
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let wt = prepared.workspace_path.clone();
        let branch = prepared.branch_name.clone().unwrap();
        // Same identity: reuse ok.
        let again = prepare_worktree(
            &home,
            &repo,
            "task_aaaaaaaa",
            "run_cccccccc",
            None,
            prepared.base_commit.as_deref(),
            Some(&wt.display().to_string()),
            Some(&branch),
        )
        .unwrap();
        assert!(again.reused);
        // Switched branch: refused.
        git_ok(&wt, &["checkout", "-qb", "someone-elses-branch"]);
        let err = prepare_worktree(
            &home,
            &repo,
            "task_aaaaaaaa",
            "run_cccccccc",
            None,
            prepared.base_commit.as_deref(),
            Some(&wt.display().to_string()),
            Some(&branch),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("refusing reuse"), "{err:#}");
        // Foreign repo at recorded path shape: refused.
        let other = make_repo("reuse-other");
        let err = prepare_worktree(
            &home,
            &repo,
            "task_aaaaaaaa",
            "run_dddddddd",
            None,
            None,
            Some(&other.display().to_string()),
            Some("harness/aaaaaaaa-dddddddd"),
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("refusing"), "{err:#}");
    }

    #[test]
    fn diff_covers_committed_and_untracked_symlink_target_only() {
        let repo = make_repo("diff");
        let base = git(&repo, &["rev-parse", "HEAD"]).unwrap();
        // Agent commits a change (incl. a path with spaces and a
        // tracked secret-like file).
        std::fs::write(repo.join("committed file.txt"), "committed\n").unwrap();
        std::fs::write(repo.join(".env"), "TOKEN=should-not-leak\n").unwrap();
        git_ok(&repo, &["add", "-A"]);
        git_ok(&repo, &["commit", "-qm", "agent work"]);
        // Uncommitted tracked change.
        std::fs::write(repo.join("README.md"), "changed\n").unwrap();
        // Untracked symlink to a secret outside the repo.
        let secret = temp_dir("diff-secret").join("id_test");
        std::fs::write(&secret, "PRIVATE-KEY-MATERIAL").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&secret, repo.join("notes.txt")).unwrap();

        let capture = capture_diff(&repo, Some(&base), 1024 * 1024);
        let patch = String::from_utf8_lossy(&capture.patch).to_string();
        assert!(
            capture
                .changed_files
                .iter()
                .any(|f| f == "committed file.txt"),
            "committed file with spaces in changed list: {:?}",
            capture.changed_files
        );
        assert!(capture.changed_files.iter().any(|f| f == "README.md"));
        assert!(capture.changed_files.iter().any(|f| f == "notes.txt"));
        assert!(
            patch.contains("committed file.txt") && patch.contains("+committed"),
            "applyable base patch includes committed change:\n{patch}"
        );
        assert!(patch.contains("+changed"), "uncommitted change in patch");
        assert!(
            !patch.contains("should-not-leak"),
            "tracked secret-like content excluded from patch"
        );
        assert!(
            !patch.contains("PRIVATE-KEY-MATERIAL"),
            "untracked symlink content never read through link"
        );
        let untracked = capture.summary["untracked"].as_array().unwrap();
        let link = untracked.iter().find(|u| u["path"] == "notes.txt").unwrap();
        assert_eq!(link["content_included"], false);
        assert!(link["symlink_target"].as_str().unwrap().contains("id_test"));
        assert!(capture.summary["excluded_secret_like_paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == ".env"));
        assert!(capture.summary["committed_files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "committed file.txt"));
    }
    #[cfg(unix)]
    #[test]
    fn diff_untracked_hardlink_to_secret_excluded() {
        // Rereview3 verdict 5: untracked `notes.txt` hardlinked
        // to `.env` persisted secret bytes in the patch
        // artifact with content_included:true.
        let repo = make_repo("diff-hardlink-untracked");
        let base = git(&repo, &["rev-parse", "HEAD"]).unwrap();
        std::fs::write(repo.join(".env"), "dummy-hardlink-content-12345\n").unwrap();
        std::fs::hard_link(repo.join(".env"), repo.join("notes.txt")).unwrap();
        // Benign multi-link control: two innocent names, both
        // included (multi-link alone is not secret-like).
        std::fs::write(repo.join("a.txt"), "plain a\n").unwrap();
        std::fs::hard_link(repo.join("a.txt"), repo.join("b.txt")).unwrap();

        let capture = capture_diff(&repo, Some(&base), 1024 * 1024);
        let patch = String::from_utf8_lossy(&capture.patch).to_string();
        assert!(
            !patch.contains("dummy-hardlink-content-12345"),
            "hardlink alias content must not enter the artifact:\n{patch}"
        );
        let untracked = capture.summary["untracked"].as_array().unwrap();
        let notes = untracked.iter().find(|u| u["path"] == "notes.txt").unwrap();
        assert_eq!(notes["secret_like"], true, "{notes}");
        assert_eq!(notes["content_included"], false, "{notes}");
        for name in ["a.txt", "b.txt"] {
            let entry = untracked.iter().find(|u| u["path"] == name).unwrap();
            assert_eq!(entry["secret_like"], false, "{entry}");
            assert_eq!(entry["content_included"], true, "{entry}");
        }
        assert!(
            patch.contains("plain a"),
            "benign content included:\n{patch}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn diff_tracked_hardlink_to_secret_excluded() {
        // Verdict 5, tracked shape: the alias is committed, so
        // the base patch would carry the secret bytes under
        // the innocent name unless the pathspec excludes it.
        let repo = make_repo("diff-hardlink-tracked");
        let base = git(&repo, &["rev-parse", "HEAD"]).unwrap();
        std::fs::write(repo.join(".env"), "dummy-tracked-hardlink-67890\n").unwrap();
        std::fs::hard_link(repo.join(".env"), repo.join("notes.txt")).unwrap();
        std::fs::write(repo.join("feature.txt"), "feature work\n").unwrap();
        git_ok(&repo, &["add", "notes.txt", "feature.txt"]);
        git_ok(&repo, &["commit", "-qm", "agent work"]);
        // Uncommitted change through the alias as well.
        std::fs::write(
            repo.join("notes.txt"),
            "dummy-tracked-hardlink-67890\nmore\n",
        )
        .unwrap();

        let capture = capture_diff(&repo, Some(&base), 1024 * 1024);
        let patch = String::from_utf8_lossy(&capture.patch).to_string();
        assert!(
            !patch.contains("dummy-tracked-hardlink-67890"),
            "tracked alias content must not enter the artifact:\n{patch}"
        );
        assert!(
            patch.contains("+feature work"),
            "ordinary tracked change still in patch:\n{patch}"
        );
        assert!(
            capture.summary["excluded_secret_like_paths"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p == "notes.txt"),
            "alias named as excluded: {}",
            capture.summary
        );
    }

    #[cfg(unix)]
    #[test]
    fn diff_untracked_hardlink_to_skipped_dir_secret_excluded() {
        // Spot re-review blocker 2 probe: untracked notes.txt
        // hardlinked to node_modules/pkg/.env leaked secret
        // bytes into the patch artifact because the identity
        // scan skipped node_modules.
        let repo = make_repo("diff-hardlink-skipped-dir");
        let base = git(&repo, &["rev-parse", "HEAD"]).unwrap();
        std::fs::create_dir_all(repo.join("node_modules/pkg")).unwrap();
        std::fs::write(
            repo.join("node_modules/pkg/.env"),
            "dummy-skipped-dir-content-99999\n",
        )
        .unwrap();
        std::fs::hard_link(repo.join("node_modules/pkg/.env"), repo.join("notes.txt")).unwrap();
        // Benign multi-link inside node_modules stays included.
        std::fs::write(repo.join("node_modules/pkg/readme.txt"), "plain readme\n").unwrap();
        std::fs::hard_link(
            repo.join("node_modules/pkg/readme.txt"),
            repo.join("node_modules/pkg/readme-copy.txt"),
        )
        .unwrap();

        let capture = capture_diff(&repo, Some(&base), 1024 * 1024);
        let patch = String::from_utf8_lossy(&capture.patch).to_string();
        assert!(
            !patch.contains("dummy-skipped-dir-content-99999"),
            "skipped-dir secret alias must not enter the artifact:\n{patch}"
        );
        let untracked = capture.summary["untracked"].as_array().unwrap();
        let notes = untracked.iter().find(|u| u["path"] == "notes.txt").unwrap();
        assert_eq!(notes["secret_like"], true, "{notes}");
        assert_eq!(notes["content_included"], false, "{notes}");
        for name in [
            "node_modules/pkg/readme.txt",
            "node_modules/pkg/readme-copy.txt",
        ] {
            let entry = untracked.iter().find(|u| u["path"] == name).unwrap();
            assert_eq!(entry["secret_like"], false, "{entry}");
            assert_eq!(entry["content_included"], true, "{entry}");
        }
        assert!(patch.contains("plain readme"), "benign included:\n{patch}");
    }

    #[test]
    fn diff_git_failure_is_recorded_in_error_field() {
        let repo = make_repo("diff-bogus-base");
        let capture = capture_diff(
            &repo,
            Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
            1024 * 1024,
        );
        assert_eq!(capture.summary["git"], true);
        let error = capture.summary["error"].as_str().unwrap_or_default();
        assert!(
            error.contains("diff"),
            "bogus base must surface in error field, got: {}",
            capture.summary
        );
        assert!(!capture.summary["errors"].as_array().unwrap().is_empty());
    }

    #[test]
    fn diff_untracked_binary_content_not_included() {
        let repo = make_repo("diff-binary");
        let base = git(&repo, &["rev-parse", "HEAD"]).unwrap();
        std::fs::write(repo.join("blob.bin"), [0u8, 159, 146, 150, 0, 1, 2]).unwrap();
        std::fs::write(repo.join("notes.txt"), "plain text\n").unwrap();
        let capture = capture_diff(&repo, Some(&base), 1024 * 1024);
        let untracked = capture.summary["untracked"].as_array().unwrap();
        let blob = untracked.iter().find(|u| u["path"] == "blob.bin").unwrap();
        assert_eq!(blob["content_included"], false);
        assert_eq!(blob["binary"], true);
        let notes = untracked.iter().find(|u| u["path"] == "notes.txt").unwrap();
        assert_eq!(notes["content_included"], true);
        assert_eq!(notes["binary"], false);
        assert!(capture.summary["error"].is_null(), "{}", capture.summary);
    }
}
