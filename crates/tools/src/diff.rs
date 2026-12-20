use crate::path_safety::{
    is_hardlink_to_secret, path_inside, protected_write_reason, resolve_tool_path,
    resolved_path_is_secret_like,
};
use serde_json::Value;
use std::path::Path;

/// Pure-Rust compact unified diff generator (no external crate needed).
/// Shows up to `max_lines` of diff hunks so TUI/CLI/Web UI previews stay crisp.
pub fn generate_unified_diff(
    path_label: &str,
    old_text: &str,
    new_text: &str,
    max_lines: usize,
) -> String {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();

    let mut out = Vec::new();
    out.push(format!("--- a/{}", path_label));
    out.push(format!("+++ b/{}", path_label));

    // Find common prefix and suffix
    let mut prefix = 0;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }

    let mut old_end = old_lines.len();
    let mut new_end = new_lines.len();
    while old_end > prefix && new_end > prefix && old_lines[old_end - 1] == new_lines[new_end - 1] {
        old_end -= 1;
        new_end -= 1;
    }

    if prefix == old_end && prefix == new_end {
        out.push("(no changes)".to_string());
        return out.join("\n");
    }

    let ctx = 2usize;
    let hunk_start = prefix.saturating_sub(ctx);
    let old_hunk_end = (old_end + ctx).min(old_lines.len());
    let new_hunk_end = (new_end + ctx).min(new_lines.len());

    out.push(format!(
        "@@ -{},{} +{},{} @@",
        hunk_start + 1,
        old_hunk_end - hunk_start,
        hunk_start + 1,
        new_hunk_end - hunk_start
    ));

    for line in &old_lines[hunk_start..prefix] {
        out.push(format!(" {}", line));
    }
    for line in &old_lines[prefix..old_end] {
        out.push(format!("-{}", line));
    }
    for line in &new_lines[prefix..new_end] {
        out.push(format!("+{}", line));
    }
    for line in &old_lines[old_end..old_hunk_end] {
        out.push(format!(" {}", line));
    }

    if out.len() > max_lines {
        let omitted = out.len() - max_lines;
        out.truncate(max_lines);
        out.push(format!("... ({} more diff lines omitted)", omitted));
    }

    out.join("\n")
}

/// Computes a pre-execution diff preview for mutating file tools
/// (`patch_file`, `write_file`). Never reads secret-like,
/// protected, or outside-workspace file content into the preview:
/// an approval prompt must not become a secret-read channel.
pub fn preview_tool_diff(tool_name: &str, args: &Value, workspace_root: &Path) -> Option<String> {
    let path_str = args.get("path").and_then(|v| v.as_str())?;
    let resolved = resolve_tool_path(workspace_root, path_str);
    if resolved_path_is_secret_like(workspace_root, path_str, &resolved)
        || is_hardlink_to_secret(workspace_root, &resolved)
        || protected_write_reason(workspace_root, &resolved).is_some()
        || !path_inside(workspace_root, &resolved)
    {
        return None;
    }
    match tool_name {
        "patch_file" => {
            // The tool takes search/replace (target/replacement
            // accepted as legacy aliases).
            let target = args
                .get("search")
                .or_else(|| args.get("target"))
                .and_then(|v| v.as_str())?;
            let replacement = args
                .get("replace")
                .or_else(|| args.get("replacement"))
                .and_then(|v| v.as_str())?;
            let old_text = std::fs::read_to_string(&resolved).ok()?;
            if !old_text.contains(target) {
                return Some(format!("[preview] target block not found in {}", path_str));
            }
            let new_text = old_text.replacen(target, replacement, 1);
            Some(generate_unified_diff(path_str, &old_text, &new_text, 40))
        }
        "write_file" => {
            let new_text = args.get("content").and_then(|v| v.as_str())?;
            let old_text = std::fs::read_to_string(&resolved).unwrap_or_default();
            Some(generate_unified_diff(path_str, &old_text, new_text, 40))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unified_diff_basic() {
        let old = "line1\nline2\nline3\nline4\n";
        let new = "line1\nline2_mod\nline3\nline4\n";
        let diff = generate_unified_diff("demo.rs", old, new, 30);
        assert!(diff.contains("--- a/demo.rs"));
        assert!(diff.contains("-line2"));
        assert!(diff.contains("+line2_mod"));
    }
}
