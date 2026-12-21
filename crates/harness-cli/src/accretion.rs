//! Slice 4 lane C: promotion gates, preview shadow manager,
//! channel policy, deploy checklist/rollback, and the accretion
//! state surface behind the §11 api/cli (spec
//! `slice-4-self-building-and-roadmap-spec-2026-12-20.md`
//! §§5.3–5.6, 10, 11, 13).
//!
//! Invariants mechanized here:
//! - prod promotion is oz's, unconditionally (hotfix included):
//!   agent/view/policy actors are refused by name, always.
//! - dev → preview may be policy-approved only when the recorded
//!   `auto_preview` policy switch is on (default off).
//! - a promotion without a recorded rollback target refuses.
//! - gates read the test count from the run log, never the exit
//!   code alone (casu-deck build-65 lesson).
//! - policy-surface diffs are their own request with oz review;
//!   weakened tests are flagged per test and need justification.
//! - preview is a shadow: own HARNESS_HOME/port/token/ledger
//!   copy; prod home/db/port/token are refused by construction.
//!
//! State: registry/candidates/promotions live in the kernel
//! store tables (§11); deploy checklist records persist in
//! `accretion-deploys.json` in the state home (no kernel table
//! yet — hook noted in docs/accretion.md).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

// ---- [accretion] config (§11) ------------------------------------
// Closed key set, same discipline as [kernel]/[views]: unknown or
// duplicate keys and wrong-typed values are named startup errors.
// harness-cli has no toml dependency, so this is a strict line
// parser for the [accretion] table only. The kernel lane parses
// the same table for its own use; the key set and defaults here
// are the §11 contract both sides must agree on:
//   preview_port   int    (0 = pick a free loopback port)
//   preview_home   string (default: "<prod home>-preview")
//   auto_preview   bool   (policy switch, default off)
//   benchmark_pack string (registry ref, e.g. "pack/bench@1")

/// Mirrors the kernel lane's `kernel::model::AccretionConfig`
/// shape exactly (same keys, same defaults, same named errors)
/// so cli and kernel loads of one providers.toml never diverge.
/// `preview_port: None` = pick a free loopback port at spawn.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AccretionConfig {
    pub preview_port: Option<u16>,
    pub preview_home: Option<PathBuf>,
    pub auto_preview: bool,
    pub benchmark_pack: Option<String>,
    pub protected_paths: Vec<String>,
    pub harness_repo_remote: Option<String>,
    pub harness_repo_key: Option<String>,
    pub live_binary_path: Option<String>,
    pub live_checkout_path: Option<String>,
    pub live_unit_path: Option<String>,
    pub live_providers_path: Option<String>,
    pub live_env_path: Option<String>,
    pub live_home_path: Option<String>,
    pub live_ledger_path: Option<String>,
    pub live_kernel_db_path: Option<String>,
    /// Scoped preview provider (H1): the ONLY provider the
    /// preview shadow may call, with its own env name that must
    /// not collide with any prod pool env. Unset = preview
    /// verification fails named rather than spending prod quota.
    pub preview_provider_name: Option<String>,
    pub preview_provider_protocol: Option<String>,
    pub preview_provider_base_url: Option<String>,
    pub preview_provider_model: Option<String>,
    pub preview_provider_key_env: Option<String>,
}

pub const ACCRETION_KEYS: &[&str] = &[
    "preview_port",
    "preview_home",
    "auto_preview",
    "benchmark_pack",
    "protected_paths",
    "harness_repo_remote",
    "harness_repo_key",
    "live_binary_path",
    "live_checkout_path",
    "live_unit_path",
    "live_providers_path",
    "live_env_path",
    "live_home_path",
    "live_ledger_path",
    "live_kernel_db_path",
    "preview_provider_name",
    "preview_provider_protocol",
    "preview_provider_base_url",
    "preview_provider_model",
    "preview_provider_key_env",
];

impl AccretionConfig {
    pub fn from_toml_str(text: &str) -> Result<Self, String> {
        let mut cfg = Self::default();
        let mut in_table = false;
        let mut seen: Vec<String> = Vec::new();
        for (lineno, raw) in text.lines().enumerate() {
            let line = strip_comment(raw).trim().to_string();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') {
                if !line.ends_with(']') || line.starts_with("[[") {
                    // Array-of-tables headers ([[pool]] etc.) end
                    // any [accretion] table we were in.
                    in_table = false;
                    continue;
                }
                in_table = line[1..line.len() - 1].trim() == "accretion";
                continue;
            }
            if !in_table {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(format!(
                    "accretion config invalid: [accretion] line {} is not key = value: {line}",
                    lineno + 1
                ));
            };
            let key = key.trim();
            let value = value.trim();
            if !ACCRETION_KEYS.contains(&key) {
                return Err(format!(
                    "accretion config invalid: unknown [accretion] key '{key}' (known: {})",
                    ACCRETION_KEYS.join(", ")
                ));
            }
            if seen.iter().any(|k| k == key) {
                return Err(format!(
                    "accretion config invalid: duplicate [accretion] key '{key}'"
                ));
            }
            seen.push(key.to_string());
            match key {
                "preview_port" => {
                    let n: i64 = value.replace('_', "").parse().map_err(|_| {
                        format!(
                            "accretion config invalid: [accretion] preview_port must be an integer (got {value})"
                        )
                    })?;
                    if !(1..=65535).contains(&n) {
                        return Err(format!(
                            "accretion config invalid: [accretion] preview_port must be in 1..=65535 (got {n})"
                        ));
                    }
                    cfg.preview_port = Some(n as u16);
                }
                "auto_preview" => {
                    cfg.auto_preview = match value {
                        "true" => true,
                        "false" => false,
                        other => {
                            return Err(format!(
                                "accretion config invalid: [accretion] auto_preview must be a boolean (got {other})"
                            ))
                        }
                    };
                }
                "preview_home" => {
                    let s = parse_toml_string(key, value)?;
                    if s.trim().is_empty() {
                        return Err(
                            "accretion config invalid: [accretion] preview_home must not be empty"
                                .to_string(),
                        );
                    }
                    cfg.preview_home = Some(PathBuf::from(s));
                }
                "benchmark_pack" => {
                    let s = parse_toml_string(key, value)?;
                    validate_benchmark_pack_ref(&s)?;
                    cfg.benchmark_pack = Some(s);
                }
                "protected_paths" => {
                    cfg.protected_paths = parse_toml_string_array(key, value)?;
                }
                "harness_repo_remote" => {
                    cfg.harness_repo_remote = Some(parse_nonempty_string(key, value)?);
                }
                "harness_repo_key" => {
                    cfg.harness_repo_key = Some(parse_nonempty_string(key, value)?);
                }
                "live_binary_path" => {
                    cfg.live_binary_path = Some(parse_nonempty_string(key, value)?);
                }
                "live_checkout_path" => {
                    cfg.live_checkout_path = Some(parse_nonempty_string(key, value)?);
                }
                "live_unit_path" => {
                    cfg.live_unit_path = Some(parse_nonempty_string(key, value)?);
                }
                "live_providers_path" => {
                    cfg.live_providers_path = Some(parse_nonempty_string(key, value)?);
                }
                "live_env_path" => {
                    cfg.live_env_path = Some(parse_nonempty_string(key, value)?);
                }
                "live_home_path" => {
                    cfg.live_home_path = Some(parse_nonempty_string(key, value)?);
                }
                "live_ledger_path" => {
                    cfg.live_ledger_path = Some(parse_nonempty_string(key, value)?);
                }
                "live_kernel_db_path" => {
                    cfg.live_kernel_db_path = Some(parse_nonempty_string(key, value)?);
                }
                "preview_provider_name" => {
                    cfg.preview_provider_name = Some(parse_nonempty_string(key, value)?);
                }
                "preview_provider_protocol" => {
                    cfg.preview_provider_protocol = Some(parse_nonempty_string(key, value)?);
                }
                "preview_provider_base_url" => {
                    cfg.preview_provider_base_url = Some(parse_nonempty_string(key, value)?);
                }
                "preview_provider_model" => {
                    cfg.preview_provider_model = Some(parse_nonempty_string(key, value)?);
                }
                "preview_provider_key_env" => {
                    cfg.preview_provider_key_env = Some(parse_nonempty_string(key, value)?);
                }
                _ => unreachable!("known-key check above"),
            }
        }
        Ok(cfg)
    }

    /// Preview home for a given prod home: configured value, else
    /// the sibling `<prod>-preview`. Never the prod home itself;
    /// `validate_preview_spec` refuses overlap regardless.
    pub fn preview_home_for(&self, prod_home: &Path) -> PathBuf {
        if let Some(home) = &self.preview_home {
            return home.clone();
        }
        let name = prod_home
            .file_name()
            .map(|n| format!("{}-preview", n.to_string_lossy()))
            .unwrap_or_else(|| "harness-preview".to_string());
        match prod_home.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
            _ => PathBuf::from(name),
        }
    }
}

fn strip_comment(raw: &str) -> &str {
    // `#` starts a comment only outside quotes (preview_home may
    // legitimately contain one).
    let bytes = raw.as_bytes();
    let mut in_basic = false;
    let mut in_literal = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_basic => i += 1,
            b'"' if !in_literal => in_basic = !in_basic,
            b'\'' if !in_basic => in_literal = !in_literal,
            b'#' if !in_basic && !in_literal => return &raw[..i],
            _ => {}
        }
        i += 1;
    }
    raw
}

fn parse_toml_string(key: &str, value: &str) -> Result<String, String> {
    let err = || {
        format!("accretion config invalid: [accretion] {key} must be a quoted string (got {value})")
    };
    if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
        // Minimal basic-string unescape (\\ and \" only; anything
        // fancier is a named error rather than a silent guess).
        let inner = &value[1..value.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    _ => return Err(err()),
                }
            } else if c == '"' {
                return Err(err());
            } else {
                out.push(c);
            }
        }
        Ok(out)
    } else if value.len() >= 2 && value.starts_with('\'') && value.ends_with('\'') {
        Ok(value[1..value.len() - 1].to_string())
    } else {
        Err(err())
    }
}

fn parse_nonempty_string(key: &str, value: &str) -> Result<String, String> {
    let s = parse_toml_string(key, value)?;
    if s.trim().is_empty() {
        return Err(format!(
            "accretion config invalid: [accretion] {key} must be a non-empty string"
        ));
    }
    Ok(s)
}

fn parse_toml_string_array(key: &str, value: &str) -> Result<Vec<String>, String> {
    let err = || {
        format!(
            "accretion config invalid: [accretion] {key} must be an array of strings (got {value})"
        )
    };
    let inner = value
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .ok_or_else(err)?;
    let mut out = Vec::new();
    let mut rest = inner.trim();
    while !rest.is_empty() {
        // One quoted string, then optional comma.
        let quote = rest.chars().next().ok_or_else(err)?;
        if quote != '"' && quote != '\'' {
            return Err(err());
        }
        let mut end = None;
        let mut escaped = false;
        for (i, c) in rest.char_indices().skip(1) {
            if escaped {
                escaped = false;
            } else if c == '\\' && quote == '"' {
                escaped = true;
            } else if c == quote {
                end = Some(i + c.len_utf8());
                break;
            }
        }
        let end = end.ok_or_else(err)?;
        let item = parse_toml_string(key, &rest[..end])?;
        if item.trim().is_empty() {
            return Err(format!(
                "accretion config invalid: [accretion] {key} entries must be non-empty strings"
            ));
        }
        out.push(item);
        rest = rest[end..].trim();
        if let Some(after_comma) = rest.strip_prefix(',') {
            rest = after_comma.trim();
        } else if !rest.is_empty() {
            return Err(err());
        }
    }
    Ok(out)
}

/// Registry ref shape for `benchmark_pack`: `kind/name@version`
/// or bare `name@version` / `name`. Secret-shaped values are
/// refused by name — a pack ref is an identifier, never a key.
pub fn validate_benchmark_pack_ref(s: &str) -> Result<(), String> {
    let bad = |why: &str| {
        format!("accretion config invalid: [accretion] benchmark_pack {why} (got {s:?})")
    };
    if s.trim().is_empty() {
        return Err(bad("must not be empty"));
    }
    if s.chars().any(|c| c.is_whitespace()) {
        return Err(bad("must not contain whitespace"));
    }
    if looks_secret_shaped(s) {
        return Err(bad("looks like a secret value, not a registry ref"));
    }
    let name_part = s.split('@').next().unwrap_or("");
    if name_part.is_empty() || name_part.starts_with('/') || name_part.ends_with('/') {
        return Err(bad("must name a registry artifact"));
    }
    Ok(())
}

/// Conservative secret-shape detector for identifier fields
/// (manifests/requests/config carry env names and aliases only).
pub fn looks_secret_shaped(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("sk-")
        || lower.starts_with("sk_")
        || lower.starts_with("ghp_")
        || lower.starts_with("github_pat_")
        || lower.starts_with("xoxb-")
        || lower.starts_with("akia")
        || lower.contains("bearer ")
    {
        return true;
    }
    // Long unbroken token with mixed classes reads as a key, not
    // an identifier (registry refs/versions are short + punctuated).
    s.len() >= 40
        && !s.contains('/')
        && s.chars().any(|c| c.is_ascii_lowercase())
        && s.chars().any(|c| c.is_ascii_uppercase())
        && s.chars().any(|c| c.is_ascii_digit())
}

/// Load `[accretion]` from the same providers.toml candidates
/// `build_kernel` uses. First readable file wins; no file =
/// documented defaults (auto_preview off). A present-but-wrong
/// table is a named startup error, never a silent default.
pub fn load_accretion_config(config_path: Option<&Path>) -> anyhow::Result<AccretionConfig> {
    let candidates: Vec<PathBuf> = match config_path {
        Some(path) => vec![path.to_path_buf()],
        None => vec![
            PathBuf::from(".harness/providers.toml"),
            PathBuf::from("providers.toml"),
            router::config::default_config_path(),
        ],
    };
    for candidate in candidates {
        if let Ok(text) = std::fs::read_to_string(&candidate) {
            return AccretionConfig::from_toml_str(&text).map_err(|e| {
                anyhow::anyhow!("invalid accretion config in {}: {e}", candidate.display())
            });
        }
    }
    Ok(AccretionConfig::default())
}

// ---- channels + promotion policy (§§4, 5.4, 5.6) ------------------

/// Registry channel, aligned with the kernel lane's
/// `kernel::accretion::Channel`: proposed → dev → preview →
/// prod, rejected/revoked terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Proposed,
    Dev,
    Preview,
    Prod,
    Rejected,
    Revoked,
}

impl Channel {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "proposed" => Some(Channel::Proposed),
            "dev" => Some(Channel::Dev),
            "preview" => Some(Channel::Preview),
            "prod" => Some(Channel::Prod),
            "rejected" => Some(Channel::Rejected),
            "revoked" => Some(Channel::Revoked),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Channel::Proposed => "proposed",
            Channel::Dev => "dev",
            Channel::Preview => "preview",
            Channel::Prod => "prod",
            Channel::Rejected => "rejected",
            Channel::Revoked => "revoked",
        }
    }
    // Pinned policy predicate (authorize_promotion); the api
    // and store enforce the same rule at their surfaces.
    #[allow(dead_code)]
    pub fn is_terminal(&self) -> bool {
        matches!(self, Channel::Rejected | Channel::Revoked)
    }
    #[allow(dead_code)]
    fn rank(&self) -> Option<u8> {
        match self {
            Channel::Proposed => Some(0),
            Channel::Dev => Some(1),
            Channel::Preview => Some(2),
            Channel::Prod => Some(3),
            Channel::Rejected | Channel::Revoked => None,
        }
    }
}

/// Who is asking. `Operator` is the oz surface (operator bearer
/// token / tokenless loopback / local cli); `Agent` and `View`
/// are agent surfaces and can never decide prod. `Policy` is the
/// recorded auto_preview policy, which may only move dev→preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    Oz,
    Operator,
    Agent,
    View,
    Policy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub kind: ActorKind,
    pub identity: String,
}

impl Actor {
    pub fn oz_surface(&self) -> bool {
        matches!(self.kind, ActorKind::Oz | ActorKind::Operator)
    }
    pub fn provenance(&self) -> String {
        match self.kind {
            ActorKind::Oz => format!("oz:{}", self.identity),
            ActorKind::Operator => format!("operator:{}", self.identity),
            ActorKind::Agent => format!("agent:{}", self.identity),
            ActorKind::View => format!("view:{}", self.identity),
            ActorKind::Policy => format!("policy:{}", self.identity),
        }
    }
}

/// Decide whether `actor` may move an artifact/build
/// `from → to`. Returns the recorded decision basis on success;
/// a named refusal otherwise. `hotfix` is accepted and ignored
/// for prod: the invariant has no hotfix exception (§4).
#[allow(dead_code)] // policy predicate pinned by tests; enforced at api+store surfaces
pub fn authorize_promotion(
    from: Channel,
    to: Channel,
    actor: &Actor,
    auto_preview: bool,
    hotfix: bool,
) -> Result<String, String> {
    if from == to {
        return Err(format!(
            "promotion_noop: already on channel {}",
            to.as_str()
        ));
    }
    if from.is_terminal() {
        return Err(format!(
            "promotion_from_terminal: {} is terminal; a revoked/rejected artifact does not promote",
            from.as_str()
        ));
    }
    if to.is_terminal() {
        return Err(format!(
            "promotion_not_revocation: {} -> {} is revoke/reject, not promotion; use the revoke command",
            from.as_str(),
            to.as_str()
        ));
    }
    let (from_rank, to_rank) = (from.rank().unwrap_or(0), to.rank().unwrap_or(0));
    if to_rank < from_rank {
        return Err(format!(
            "promotion_not_rollback: {} -> {} is a rollback; use the rollback command so the recorded target is restored",
            from.as_str(),
            to.as_str()
        ));
    }
    if to_rank > from_rank + 1 {
        return Err(format!(
            "promotion_channel_skip: {} -> {} skips a channel; channels move one step at a time",
            from.as_str(),
            to.as_str()
        ));
    }
    match to {
        Channel::Prod => {
            if actor.oz_surface() {
                Ok(if hotfix {
                    "oz_decision_hotfix".to_string()
                } else {
                    "oz_decision".to_string()
                })
            } else {
                Err(format!(
                    "prod_promotion_oz_only: {} may not promote to prod; prod promotion is oz's unconditionally{}",
                    actor.provenance(),
                    if hotfix { ", including hotfixes" } else { "" }
                ))
            }
        }
        Channel::Preview => {
            if actor.oz_surface() {
                Ok("oz_decision".to_string())
            } else if matches!(actor.kind, ActorKind::Policy | ActorKind::Agent) {
                // Kernel-lane shape: agent dev -> preview under
                // the recorded auto_preview policy (default off).
                if auto_preview {
                    Ok("recorded_policy:auto_preview".to_string())
                } else {
                    Err(
                        "auto_preview_disabled: dev -> preview policy promotion is off ([accretion] auto_preview = false, the default); oz approval per request is required"
                            .to_string(),
                    )
                }
            } else {
                Err(format!(
                    "preview_promotion_not_view: {} may not promote to preview; views render registry state, they do not own it",
                    actor.provenance()
                ))
            }
        }
        Channel::Dev => {
            // proposed -> dev: operator or the proposing agent.
            if actor.kind == ActorKind::View {
                Err(format!(
                    "registry_mutation_not_view: {} may not move artifacts to dev",
                    actor.provenance()
                ))
            } else {
                Ok("proposal_accepted".to_string())
            }
        }
        Channel::Proposed | Channel::Rejected | Channel::Revoked => {
            Err("promotion_noop: not a promotion target".to_string())
        }
    }
}

// ---- promotion gates (§5.3, §5.6, §10) ----------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BuildEvidence {
    pub ok: bool,
    /// Path the server hashed itself; caller `ok`/hash claims
    /// are overwritten from the file (B2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    /// sha256 hex (optionally `sha256:`-prefixed) of the built
    /// binary/artifact payload.
    pub binary_hash: Option<String>,
    pub target: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ReviewEvidence {
    pub reviewer: String,
    /// "approve" | "approved" | "pass" pass; anything else fails.
    pub verdict: String,
    pub artifact_id: Option<String>,
    pub findings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MigrationEvidence {
    pub name: String,
    pub downgrade_behavior: String,
    pub backup_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct QuirkEvidence {
    pub passed: bool,
    pub fixtures: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RemovedTest {
    pub name: String,
    pub justification: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TestChangeJustification {
    pub path: String,
    pub justification: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NewDependency {
    pub name: String,
    pub source: String,
    pub license: String,
}

/// Everything gate evaluation reads. Evidence is supplied by the
/// requester (task artifacts / ci logs); the evaluator trusts
/// none of it implicitly — counts are parsed from the log,
/// hashes are shape-checked, the reviewer must not be the author.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GateInput {
    pub author: String,
    pub build: Option<BuildEvidence>,
    /// Full workspace test run log (cargo test output). The api
    /// layer replaces this with a server rerun and binds it by
    /// artifact id + sha256; caller-supplied logs never count.
    pub test_log: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_log_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_log_artifact_id: Option<String>,
    /// Server-derived git binding: worktree head + diff hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_commit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_sha256: Option<String>,
    /// True only when the api layer derived changed_files/diff
    /// from the task worktree itself. Caller JSON cannot set
    /// this past the api (it is stripped and re-derived).
    #[serde(default)]
    pub server_derived: bool,
    pub baseline_test_count: Option<u64>,
    pub removed_tests: Vec<RemovedTest>,
    pub fmt_ok: Option<bool>,
    pub fmt_warnings: Vec<String>,
    pub clippy_ok: Option<bool>,
    pub clippy_warnings: Vec<String>,
    pub review: Option<ReviewEvidence>,
    pub changed_files: Vec<String>,
    /// Unified diff of the change (for weakened-test, policy-
    /// surface, and new-dependency detection).
    pub diff_text: Option<String>,
    pub test_change_justifications: Vec<TestChangeJustification>,
    pub migration: Option<MigrationEvidence>,
    pub quirk: Option<QuirkEvidence>,
    /// This request is the separate policy-surface request (§5.6).
    pub separate_policy_request: bool,
    /// Recorded oz review of the policy-surface diff.
    pub oz_review: Option<String>,
    pub new_dependencies: Vec<NewDependency>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateResult {
    pub name: String,
    /// "pass" | "fail" | "flagged" (flagged = passed with named
    /// warnings/flags recorded, never hidden).
    pub status: String,
    pub evidence: Value,
    pub failures: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WeakenedTestFlag {
    pub path: String,
    pub kind: String,
    pub detail: String,
    pub justified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateReport {
    pub passed: bool,
    pub gates: Vec<GateResult>,
    pub test_count: Option<u64>,
    pub baseline_test_count: Option<u64>,
    pub weakened_tests: Vec<WeakenedTestFlag>,
    pub policy_surface_files: Vec<String>,
    pub requires_separate_request: bool,
    pub requires_oz_review: bool,
    pub new_dependencies: Vec<NewDependency>,
    pub undeclared_dependencies: Vec<String>,
}

fn gate(name: &str, failures: Vec<String>, evidence: Value) -> GateResult {
    GateResult {
        name: name.to_string(),
        status: if failures.is_empty() { "pass" } else { "fail" }.to_string(),
        evidence,
        failures,
    }
}

fn flagged_gate(name: &str, failures: Vec<String>, evidence: Value, flagged: bool) -> GateResult {
    let mut g = gate(name, failures, evidence);
    if g.status == "pass" && flagged {
        g.status = "flagged".to_string();
    }
    g
}

/// Parse cargo test output: every `test result: ok. N passed;
/// M failed; …` line contributes. Returns (passed, failed,
/// result_lines). The count is read from the log, not an exit
/// code — a green conclusion with failing tests inside is a
/// failed gate (build-65 lesson).
pub fn parse_test_log(log: &str) -> (u64, u64, u64) {
    let mut passed = 0u64;
    let mut failed = 0u64;
    let mut lines = 0u64;
    for line in log.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("test result:") else {
            continue;
        };
        lines += 1;
        for part in rest.split(';') {
            let part = part.trim();
            // "ok. 123 passed" / "FAILED. 3 failed" / "0 ignored"
            let mut words = part.rsplitn(2, ' ');
            let label = words.next().unwrap_or("");
            let count_part = words.next().unwrap_or("");
            let number = count_part
                .split_whitespace()
                .last()
                .and_then(|n| n.parse::<u64>().ok());
            match (label, number) {
                ("passed", Some(n)) => passed += n,
                ("failed", Some(n)) => failed += n,
                _ => {}
            }
        }
    }
    (passed, failed, lines)
}

fn valid_sha256(s: &str) -> bool {
    let hex = s.strip_prefix("sha256:").unwrap_or(s);
    hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit())
}

/// Policy surface (§10): policy.rs, grant scope/matching,
/// redaction, approval machinery, protected-path registry,
/// deploy/promotion code. Path-based, deliberately broad —
/// a false positive costs a separate request, a false negative
/// costs the invariant.
pub fn is_policy_surface_path(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    let base = p.rsplit('/').next().unwrap_or(&p);
    base == "policy.rs"
        // Execution/config surfaces where policy actually runs
        // (review H8): executor/store/server/views/config/build
        // scripts and CI workflows are policy surface too.
        || matches!(
            base,
            "executor.rs" | "store.rs" | "server.rs" | "views_api.rs" | "config.rs" | "build.rs"
        )
        || p.contains(".github/workflows/")
        || base.starts_with("redact")
        || base.starts_with("approval")
        || base.starts_with("protected")
        || base.starts_with("promotion")
        || base.starts_with("accretion")
        || p.contains("/grant")
        || base.starts_with("grant")
        || p.contains("deploy")
        || p.contains("policy/")
}

fn is_migration_trigger(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    p.contains("migration")
        || p.contains("schema")
        || p.ends_with("store.rs")
        || p.ends_with("config.rs")
        || p.contains("/events")
        || p.ends_with("events.rs")
}

fn is_quirk_trigger(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    p.contains("/adapters/")
        || p.contains("negotiator")
        || p.contains("roundtrip")
        || p.ends_with("service.rs") && p.contains("router")
}

/// Analyze a unified diff for weakened tests. Flags (per file):
/// assertions removed without at least as many added, `#[ignore]`
/// added, `#[should_panic]` removed, test fns removed, and
/// assertions replaced by `assert!(true)`.
pub fn detect_weakened_tests(diff: &str) -> Vec<WeakenedTestFlag> {
    #[derive(Default)]
    struct FileDiff {
        removed_asserts: Vec<String>,
        added_asserts: u64,
        added_ignore: u64,
        removed_should_panic: u64,
        removed_test_fns: Vec<String>,
        added_test_fns: u64,
        added_assert_true: u64,
        added_tautology_asserts: u64,
        added_cfg_gate: u64,
        added_early_return: u64,
    }
    let mut files: BTreeMap<String, FileDiff> = BTreeMap::new();
    let mut current = String::new();
    let mut pending_old = String::new();
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            let path = rest.trim().trim_start_matches("b/").to_string();
            // Deleted file: `+++ /dev/null` attributes the
            // removals to the `--- a/<path>` side, never to the
            // previous file in the diff (review H8).
            current = if path == "/dev/null" {
                pending_old.clone()
            } else {
                path
            };
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            let path = rest.trim().trim_start_matches("a/").to_string();
            if path != "/dev/null" {
                pending_old = path;
            }
            continue;
        }
        if current.is_empty() {
            continue;
        }
        let entry = files.entry(current.clone()).or_default();
        if let Some(removed) = line.strip_prefix('-') {
            if line.starts_with("---") {
                continue;
            }
            let t = removed.trim();
            if is_assertion(t) {
                entry.removed_asserts.push(t.chars().take(160).collect());
            }
            if t.contains("#[should_panic") {
                entry.removed_should_panic += 1;
            }
            if let Some(name) = test_fn_name(t) {
                entry.removed_test_fns.push(name);
            }
        } else if let Some(added) = line.strip_prefix('+') {
            if line.starts_with("+++") {
                continue;
            }
            let t = added.trim();
            if is_assertion(t) {
                entry.added_asserts += 1;
            }
            if t.contains("#[ignore") {
                entry.added_ignore += 1;
            }
            if t.contains("assert!(true") || t.contains("assert!( true") {
                entry.added_assert_true += 1;
            }
            if is_tautology_assertion(t) {
                entry.added_tautology_asserts += 1;
            }
            // cfg-gating a test/module off entirely.
            if t.contains("cfg(any())") || t.contains("cfg(false)") {
                entry.added_cfg_gate += 1;
            }
            // Early return inside a test file skips the asserts
            // below it. Broad on purpose: a justified helper
            // return carries a justification, an evasive one
            // cannot hide behind assertion counting.
            let test_path = current.contains("/tests/")
                || current
                    .rsplit('/')
                    .next()
                    .is_some_and(|b| b.contains("test"));
            if test_path
                && (t == "return;" || t.starts_with("return;") || t.starts_with("return Ok(())"))
            {
                entry.added_early_return += 1;
            }
            if test_fn_name(t).is_some() {
                entry.added_test_fns += 1;
            }
        }
    }
    let mut flags = Vec::new();
    for (path, f) in files {
        if (f.removed_asserts.len() as u64) > f.added_asserts {
            flags.push(WeakenedTestFlag {
                path: path.clone(),
                kind: "assertions_removed".to_string(),
                detail: format!(
                    "{} assertion(s) removed, {} added; first removed: {}",
                    f.removed_asserts.len(),
                    f.added_asserts,
                    f.removed_asserts.first().cloned().unwrap_or_default()
                ),
                justified: false,
            });
        }
        if f.added_ignore > 0 {
            flags.push(WeakenedTestFlag {
                path: path.clone(),
                kind: "tests_ignored".to_string(),
                detail: format!("{} #[ignore] attribute(s) added", f.added_ignore),
                justified: false,
            });
        }
        if f.removed_should_panic > 0 {
            flags.push(WeakenedTestFlag {
                path: path.clone(),
                kind: "should_panic_removed".to_string(),
                detail: format!(
                    "{} #[should_panic] attribute(s) removed",
                    f.removed_should_panic
                ),
                justified: false,
            });
        }
        if (f.removed_test_fns.len() as u64) > f.added_test_fns {
            flags.push(WeakenedTestFlag {
                path: path.clone(),
                kind: "test_fns_removed".to_string(),
                detail: format!(
                    "test fn(s) removed without replacement: {}",
                    f.removed_test_fns.join(", ")
                ),
                justified: false,
            });
        }
        if f.added_tautology_asserts > 0 {
            flags.push(WeakenedTestFlag {
                path: path.clone(),
                kind: "tautology_assertion".to_string(),
                detail: format!(
                    "{} tautology/dummy assertion(s) added (assert_eq!(x, x) / literal==literal shapes prove nothing and cannot offset removals)",
                    f.added_tautology_asserts
                ),
                justified: false,
            });
        }
        if f.added_cfg_gate > 0 {
            flags.push(WeakenedTestFlag {
                path: path.clone(),
                kind: "cfg_gated_tests".to_string(),
                detail: format!(
                    "{} cfg(any())/cfg(false) gate(s) added; gated-off tests do not run",
                    f.added_cfg_gate
                ),
                justified: false,
            });
        }
        if f.added_early_return > 0 {
            flags.push(WeakenedTestFlag {
                path: path.clone(),
                kind: "early_return_in_test".to_string(),
                detail: format!(
                    "{} early return(s) added in a test file; assertions below a return never run",
                    f.added_early_return
                ),
                justified: false,
            });
        }
        if f.added_assert_true > 0 && !f.removed_asserts.is_empty() {
            flags.push(WeakenedTestFlag {
                path: path.clone(),
                kind: "assert_true_replacement".to_string(),
                detail: "assert!(true) added where assertions were removed".to_string(),
                justified: false,
            });
        }
    }
    flags
}

/// `assert_eq!(x, x)` / `assert_eq!(1, 1)` / `assert!(1 == 1)`
/// shapes: an assertion that cannot fail, added to offset a
/// real removal one-for-one (review H8). Sides are compared
/// whitespace-normalized; literal==literal is dummy even when
/// the literals differ in spelling (`1` vs `1.0` still proves
/// nothing about the code under test).
fn is_tautology_assertion(t: &str) -> bool {
    fn literal(s: &str) -> bool {
        let s = s.trim().trim_end_matches(';').trim();
        s.parse::<f64>().is_ok()
            || matches!(s, "true" | "false")
            || (s.len() >= 2 && s.starts_with('"') && s.ends_with('"'))
            || (s.len() >= 3 && s.starts_with('\'') && s.ends_with('\''))
    }
    fn norm(s: &str) -> String {
        s.chars().filter(|c| !c.is_whitespace()).collect()
    }
    for macro_name in ["assert_eq!", "assert_ne!"] {
        if let Some(rest) = t.strip_prefix(macro_name) {
            let inner = rest
                .trim()
                .trim_start_matches('(')
                .trim_end_matches([')', ';']);
            // Split at the first top-level comma.
            let mut depth = 0i32;
            for (i, c) in inner.char_indices() {
                match c {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth -= 1,
                    ',' if depth == 0 => {
                        let (a, b) = (&inner[..i], &inner[i + 1..]);
                        // A trailing message argument makes b
                        // `rhs, "msg"`; compare only its first
                        // top-level segment.
                        let b = b.split(',').next().unwrap_or(b);
                        return norm(a) == norm(b) || (literal(a) && literal(b));
                    }
                    _ => {}
                }
            }
        }
    }
    if let Some(rest) = t.strip_prefix("assert!") {
        let inner = rest
            .trim()
            .trim_start_matches('(')
            .trim_end_matches([')', ';']);
        if let Some((a, b)) = inner.split_once("==") {
            return norm(a) == norm(b) || (literal(a) && literal(b));
        }
    }
    false
}

fn is_assertion(t: &str) -> bool {
    t.starts_with("assert!")
        || t.starts_with("assert_eq!")
        || t.starts_with("assert_ne!")
        || t.starts_with("assert_matches!")
        || t.contains(".expect(") && t.contains("assert")
        || t.starts_with("panic!(") && t.contains("expected")
}

fn test_fn_name(t: &str) -> Option<String> {
    // Heuristic: `fn <name>(` where name contains "test" or the
    // line is in a tests module shape. Attribute lines are
    // counted via #[ignore]/#[should_panic] separately.
    let rest = t.strip_prefix("fn ").or_else(|| t.split(" fn ").nth(1))?;
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.contains("test") && !name.is_empty() {
        Some(name)
    } else {
        None
    }
}

/// New dependencies visible in a diff: added `[[package]]` names
/// in Cargo.lock and added dependency lines in Cargo.toml.
/// Returns sorted unique names.
pub fn detect_new_dependencies(diff: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let push = |names: &mut Vec<String>, name: &str| {
        let name = name.trim().trim_matches(['"', '\'']);
        if !name.is_empty() && !names.iter().any(|n| n == name) {
            names.push(name.to_string());
        }
    };
    let mut current = String::new();
    let mut pending_old = String::new();
    // Lockfile: package block the cursor is inside, whether the
    // block itself was added, and its name once seen (context
    // or added). A `+source =` line inside an existing block is
    // a supply-chain source change for that package (H8).
    let mut lock_pkg_added = false;
    let mut lock_pkg_name: Option<String> = None;
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            let path = rest.trim().trim_start_matches("b/").to_string();
            current = if path == "/dev/null" {
                pending_old.clone()
            } else {
                path
            };
            lock_pkg_added = false;
            lock_pkg_name = None;
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ") {
            let path = rest.trim().trim_start_matches("a/").to_string();
            if path != "/dev/null" {
                pending_old = path;
            }
            continue;
        }
        let added = line.strip_prefix('+').filter(|_| !line.starts_with("+++"));
        // Context lines (leading space, or bare in trimmed
        // fixtures) still tell us which lock package we are in.
        let context = if added.is_none() && !line.starts_with('-') {
            Some(line.strip_prefix(' ').unwrap_or(line))
        } else {
            None
        };
        if current.ends_with("Cargo.lock") {
            if let Some(t) = context.map(str::trim) {
                if t == "[[package]]" {
                    lock_pkg_added = false;
                    lock_pkg_name = None;
                } else if let Some(rest) = t.strip_prefix("name = ") {
                    lock_pkg_name = Some(rest.trim().trim_matches('"').to_string());
                }
            }
            if let Some(t) = added.map(str::trim) {
                if t == "[[package]]" {
                    lock_pkg_added = true;
                    lock_pkg_name = None;
                } else if let Some(rest) = t.strip_prefix("name = ") {
                    let name = rest.trim().trim_matches('"').to_string();
                    if lock_pkg_added {
                        push(&mut names, &name);
                    }
                    lock_pkg_name = Some(name);
                } else if t.starts_with("source = ") {
                    // Added/changed source: new package (name
                    // already pushed) or existing package whose
                    // source moved (registry -> git etc).
                    if let Some(name) = lock_pkg_name.clone() {
                        push(&mut names, &name);
                    }
                }
            }
        } else if current.ends_with("Cargo.toml") {
            let Some(t) = added.map(str::trim) else {
                continue;
            };
            // Table form: `[dependencies.foo]`,
            // `[dev-dependencies.foo]`,
            // `[workspace.dependencies.foo]`,
            // `[target.'cfg(..)'.dependencies.foo]`.
            if t.starts_with('[') && t.ends_with(']') && !t.starts_with("[[") {
                let inner = t.trim_matches(['[', ']']);
                let segments: Vec<&str> = inner.split('.').collect();
                if segments.iter().any(|seg| {
                    matches!(
                        seg.trim().trim_matches(['"', '\'']),
                        "dependencies" | "dev-dependencies" | "build-dependencies"
                    )
                }) {
                    if let Some(last) = segments.last() {
                        push(&mut names, last);
                    }
                }
                continue;
            }
            // `foo = "1.0"` / `foo = { version = ... }` /
            // workspace-inherited `foo.workspace = true` /
            // `foo = { workspace = true }` shapes, excluding
            // table keys that are not dependencies.
            if let Some((key, value)) = t.split_once('=') {
                let key = key.trim();
                let value = value.trim();
                if let Some(name) = key.strip_suffix(".workspace") {
                    if value == "true" {
                        push(&mut names, name);
                    }
                    continue;
                }
                let dep_shape = (value.starts_with('"')
                    && value
                        .chars()
                        .nth(1)
                        .map(|c| c.is_ascii_digit())
                        .unwrap_or(false))
                    || value.contains("version")
                    || value.contains("path =")
                    || value.contains("git =")
                    || value.contains("workspace = true")
                    || value.contains("workspace=true");
                let not_dep = matches!(
                    key,
                    "name" | "version" | "edition" | "path" | "members" | "resolver"
                );
                if dep_shape
                    && !not_dep
                    && !key.is_empty()
                    && key
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                {
                    push(&mut names, key);
                }
            }
        }
    }
    names.sort();
    names
}

/// Evaluate all §5.3 gates. A promotion request may only be
/// created when `passed` — every failure is named, warnings and
/// flags are recorded, nothing is hidden.
pub fn evaluate_gates(input: &GateInput) -> GateReport {
    let mut gates: Vec<GateResult> = Vec::new();

    // 1. build
    {
        let mut failures = Vec::new();
        match &input.build {
            None => failures.push("build evidence missing".to_string()),
            Some(build) => {
                if !build.ok {
                    failures.push("release build did not succeed".to_string());
                }
                if build
                    .binary_path
                    .as_deref()
                    .is_none_or(|p| p.trim().is_empty())
                {
                    failures.push(
                        "build binary_path missing; the server hashes the binary itself, a claimed hash is not evidence"
                            .to_string(),
                    );
                }
                match &build.binary_hash {
                    None => failures.push("binary hash not recorded".to_string()),
                    Some(hash) if !valid_sha256(hash) => failures.push(format!(
                        "binary hash is not a sha256 hex digest: {}",
                        hash.chars().take(80).collect::<String>()
                    )),
                    _ => {}
                }
            }
        }
        gates.push(gate(
            "build",
            failures,
            json!({
                "ok": input.build.as_ref().map(|b| b.ok),
                "binary_hash": input.build.as_ref().and_then(|b| b.binary_hash.clone()),
                "binary_path": input.build.as_ref().and_then(|b| b.binary_path.clone()),
                "target": input.build.as_ref().and_then(|b| b.target.clone()),
            }),
        ));
    }

    // 2. tests: count parsed from the log, >= baseline unless
    // removals carry named justification.
    let (test_count, test_failures, result_lines) = match &input.test_log {
        Some(log) => {
            let (passed, failed, lines) = parse_test_log(log);
            (Some(passed), failed, lines)
        }
        None => (None, 0, 0),
    };
    {
        let mut failures = Vec::new();
        match (&input.test_log, test_count) {
            (None, _) => failures.push(
                "test run log missing; the count is read from the log, not the exit code"
                    .to_string(),
            ),
            (Some(_), _) if result_lines == 0 => failures.push(
                "no `test result:` lines parsed from the test log; suite evidence is unreadable"
                    .to_string(),
            ),
            _ => {}
        }
        if let Some(log) = &input.test_log {
            match &input.test_log_sha256 {
                None => failures.push(
                    "test log is not hash-bound to a stored artifact; caller-supplied logs are not evidence"
                        .to_string(),
                ),
                Some(hash) if *hash != kernel::sha256::sha256_hex(log.as_bytes()) => failures.push(
                    "test log hash does not match the log; evidence was tampered or mismatched"
                        .to_string(),
                ),
                _ => {}
            }
            if input
                .test_log_artifact_id
                .as_deref()
                .is_none_or(|a| a.trim().is_empty())
            {
                failures.push(
                    "test log artifact id missing; evidence must resolve to a stored artifact"
                        .to_string(),
                );
            }
        }
        if test_failures > 0 {
            failures.push(format!(
                "{test_failures} failing test(s) inside the run log (a green conclusion does not override the log)"
            ));
        }
        if let (Some(count), Some(baseline)) = (test_count, input.baseline_test_count) {
            if count < baseline {
                let unjustified: Vec<&str> = input
                    .removed_tests
                    .iter()
                    .filter(|r| {
                        r.justification
                            .as_deref()
                            .map(|j| j.trim().is_empty())
                            .unwrap_or(true)
                    })
                    .map(|r| r.name.as_str())
                    .collect();
                let justified_removals = input.removed_tests.len() - unjustified.len();
                if !unjustified.is_empty() {
                    failures.push(format!(
                        "test count {count} < baseline {baseline} and removed test(s) lack named justification: {}",
                        unjustified.join(", ")
                    ));
                } else if (baseline - count) > justified_removals as u64 {
                    failures.push(format!(
                        "test count {count} < baseline {baseline}: {} test(s) unaccounted for by justified removals",
                        (baseline - count) - justified_removals as u64
                    ));
                }
            }
        } else if input.baseline_test_count.is_none() && input.test_log.is_some() {
            failures.push(
                "baseline test count not recorded; count regression cannot be ruled out"
                    .to_string(),
            );
        }
        gates.push(gate(
            "tests",
            failures,
            json!({
                "passed_count": test_count,
                "failed_count": test_failures,
                "result_lines": result_lines,
                "baseline": input.baseline_test_count,
                "removed_tests": input.removed_tests.iter().map(|r| json!({
                    "name": r.name, "justification": r.justification,
                })).collect::<Vec<_>>(),
            }),
        ));
    }

    // 3. lint/format: new warnings named, not hidden.
    {
        let mut failures = Vec::new();
        match input.fmt_ok {
            None => failures.push("cargo fmt --check evidence missing".to_string()),
            Some(false) => failures.push("cargo fmt --check failed".to_string()),
            Some(true) => {}
        }
        match input.clippy_ok {
            None => failures.push("clippy evidence missing".to_string()),
            Some(false) => {
                failures.push("clippy failed at the repo's configured level".to_string())
            }
            Some(true) => {}
        }
        let flagged = !input.fmt_warnings.is_empty() || !input.clippy_warnings.is_empty();
        gates.push(flagged_gate(
            "lint_format",
            failures,
            json!({
                "fmt_ok": input.fmt_ok,
                "fmt_warnings": input.fmt_warnings,
                "clippy_ok": input.clippy_ok,
                "clippy_warnings": input.clippy_warnings,
            }),
            flagged,
        ));
    }

    // Weakened tests + policy surface (diff analysis feeds
    // gates 4 and the §5.6 separation rule).
    let diff = input.diff_text.as_deref().unwrap_or("");
    let mut weakened = detect_weakened_tests(diff);
    for flag in weakened.iter_mut() {
        flag.justified = input.test_change_justifications.iter().any(|j| {
            // An empty/blank justification path justifies
            // nothing (it suffix-matches every flag), and
            // suffix matches must land on a path boundary.
            let jp = j.path.trim().trim_start_matches("./");
            !j.justification.trim().is_empty()
                && !jp.is_empty()
                && (jp == flag.path
                    || flag.path.ends_with(&format!("/{jp}"))
                    || jp.ends_with(&format!("/{}", flag.path)))
        });
    }
    let policy_files: Vec<String> = input
        .changed_files
        .iter()
        .filter(|f| is_policy_surface_path(f))
        .cloned()
        .collect();
    let requires_separate = !policy_files.is_empty();
    let requires_oz = requires_separate;

    // 4. diff review: independent reviewer, never the author;
    // weakened tests without justification fail here (§5.6).
    {
        let mut failures = Vec::new();
        if input.author.trim().is_empty() {
            failures.push(
                "author identity missing; independence cannot be checked against an empty author"
                    .to_string(),
            );
        }
        if !input.server_derived {
            failures.push(
                "changed_files/diff were not server-derived from the task worktree; caller-supplied diff evidence is not accepted"
                    .to_string(),
            );
        }
        if input.changed_files.is_empty() || diff.trim().is_empty() {
            failures.push(
                "server-derived diff is empty; an empty change cannot pass policy/migration/quirk/dependency gates vacuously"
                    .to_string(),
            );
        }
        if let Some(diff_hash) = &input.diff_sha256 {
            if *diff_hash != kernel::sha256::sha256_hex(diff.as_bytes()) {
                failures.push("diff hash does not match the server-derived diff".to_string());
            }
        } else if input.server_derived {
            failures.push("diff hash missing from server-derived evidence".to_string());
        }
        match &input.review {
            None => failures.push(
                "independent review verdict missing (the authoring run's own success is necessary, never sufficient)"
                    .to_string(),
            ),
            Some(review) => {
                if review.reviewer.trim().is_empty() {
                    failures.push("reviewer identity missing".to_string());
                } else if same_identity(&review.reviewer, &input.author) {
                    failures.push(format!(
                        "reviewer {} is the author; review must be independent",
                        review.reviewer
                    ));
                }
                if review.artifact_id.as_deref().is_none_or(|a| a.trim().is_empty()) {
                    failures.push(
                        "review artifact id missing; the verdict must resolve to a stored independent review artifact"
                            .to_string(),
                    );
                }
                if !matches!(
                    review.verdict.trim().to_ascii_lowercase().as_str(),
                    "approve" | "approved" | "pass" | "passed"
                ) {
                    failures.push(format!(
                        "review verdict is not an approval: {}",
                        review.verdict
                    ));
                }
            }
        }
        for flag in weakened.iter().filter(|f| !f.justified) {
            failures.push(format!(
                "weakened test flagged in {} ({}: {}) without per-test justification",
                flag.path, flag.kind, flag.detail
            ));
        }
        gates.push(flagged_gate(
            "diff_review",
            failures,
            json!({
                "reviewer": input.review.as_ref().map(|r| r.reviewer.clone()),
                "verdict": input.review.as_ref().map(|r| r.verdict.clone()),
                "artifact_id": input.review.as_ref().and_then(|r| r.artifact_id.clone()),
                "findings": input.review.as_ref().map(|r| r.findings.clone()).unwrap_or_default(),
                "weakened_tests": weakened,
            }),
            !weakened.is_empty(),
        ));
    }

    // 5. migration check
    {
        let triggers: Vec<String> = input
            .changed_files
            .iter()
            .filter(|f| is_migration_trigger(f))
            .cloned()
            .collect();
        let mut failures = Vec::new();
        if !triggers.is_empty() {
            match &input.migration {
                None => failures.push(format!(
                    "diff touches schema/config/event shape ({}) but no migration is named",
                    triggers.join(", ")
                )),
                Some(m) => {
                    if m.name.trim().is_empty() {
                        failures.push("migration name missing".to_string());
                    }
                    if m.downgrade_behavior.trim().is_empty() {
                        failures.push(
                            "migration downgrade behavior not named (default 7: older binary refuses)"
                                .to_string(),
                        );
                    }
                    if m.backup_id.trim().is_empty() {
                        failures.push(
                            "migration backup the rollback will restore is not named".to_string(),
                        );
                    }
                }
            }
        }
        gates.push(gate(
            "migration",
            failures,
            json!({
                "trigger_files": triggers,
                "migration": input.migration.as_ref().map(|m| json!({
                    "name": m.name,
                    "downgrade_behavior": m.downgrade_behavior,
                    "backup_id": m.backup_id,
                })),
            }),
        ));
    }

    // 6. provider-quirk check
    {
        let triggers: Vec<String> = input
            .changed_files
            .iter()
            .filter(|f| is_quirk_trigger(f))
            .cloned()
            .collect();
        let mut failures = Vec::new();
        if !triggers.is_empty() {
            match &input.quirk {
                None => failures.push(format!(
                    "diff touches adapters/negotiation/roundtripping ({}) but quirk contract evidence is missing",
                    triggers.join(", ")
                )),
                Some(q) if !q.passed => failures.push(
                    "provider-quirk contract tests did not pass (recorded-fixture replays required)"
                        .to_string(),
                ),
                _ => {}
            }
        }
        gates.push(gate(
            "provider_quirk",
            failures,
            json!({
                "trigger_files": triggers,
                "passed": input.quirk.as_ref().map(|q| q.passed),
                "fixtures": input.quirk.as_ref().map(|q| q.fixtures.clone()).unwrap_or_default(),
            }),
        ));
    }

    // §5.6/§10 policy-surface separation + supply chain.
    let detected_deps = detect_new_dependencies(diff);
    let declared: Vec<String> = input
        .new_dependencies
        .iter()
        .map(|d| d.name.clone())
        .collect();
    let undeclared: Vec<String> = detected_deps
        .iter()
        .filter(|name| !declared.contains(name))
        .cloned()
        .collect();
    {
        let mut failures = Vec::new();
        if requires_separate {
            if !input.separate_policy_request {
                failures.push(format!(
                    "policy-surface diff ({}) must be its own promotion request, not bundled with the feature that needs the loosened rule",
                    policy_files.join(", ")
                ));
            }
            match &input.oz_review {
                // Only an operator-recorded decision counts; the
                // api stamps this shape from the authenticated
                // operator surface and strips caller values (B2).
                Some(review) if is_operator_recorded_review(review) => {}
                _ => failures.push(
                    "policy-surface diff requires an operator-recorded oz review decision (caller-supplied review strings do not count)"
                        .to_string(),
                ),
            }
        }
        for dep in &input.new_dependencies {
            if dep.source.trim().is_empty() || dep.license.trim().is_empty() {
                failures.push(format!(
                    "new dependency {} must be named with source and license",
                    dep.name
                ));
            }
        }
        if !undeclared.is_empty() {
            failures.push(format!(
                "new dependencies in the diff are not named in the request: {}",
                undeclared.join(", ")
            ));
        }
        gates.push(flagged_gate(
            "policy_and_supply_chain",
            failures,
            json!({
                "policy_surface_files": policy_files,
                "separate_policy_request": input.separate_policy_request,
                "oz_review_recorded": input.oz_review.as_deref().is_some_and(is_operator_recorded_review),
                "new_dependencies": input.new_dependencies,
                "detected_dependencies": detected_deps,
                "undeclared_dependencies": undeclared,
            }),
            requires_separate || !input.new_dependencies.is_empty(),
        ));
    }

    let passed = gates.iter().all(|g| g.status != "fail");
    GateReport {
        passed,
        gates,
        test_count,
        baseline_test_count: input.baseline_test_count,
        weakened_tests: weakened,
        policy_surface_files: policy_files,
        requires_separate_request: requires_separate,
        requires_oz_review: requires_oz,
        new_dependencies: input.new_dependencies.clone(),
        undeclared_dependencies: undeclared,
    }
}

/// Operator-recorded oz review stamp: `operator:<identity>:<decision>`
/// written only by the api layer from the authenticated operator
/// surface. A free-form caller string never matches by accident
/// because the api strips the field before evaluation.
pub fn is_operator_recorded_review(s: &str) -> bool {
    let mut parts = s.splitn(3, ':');
    matches!(parts.next(), Some("operator"))
        && parts.next().is_some_and(|id| !id.trim().is_empty())
        && parts.next().is_some_and(|d| !d.trim().is_empty())
}

fn same_identity(a: &str, b: &str) -> bool {
    let norm = |s: &str| {
        s.trim()
            .to_ascii_lowercase()
            .trim_start_matches("agent:")
            .trim_start_matches("task:")
            .trim_start_matches("run:")
            .to_string()
    };
    !a.trim().is_empty() && norm(a) == norm(b)
}

// ---- deploy records (file-backed) ---------------------------------
// Registry artifacts / promotions / candidates / promotion
// requests live in the kernel store tables (spec §11, kernel
// lane). Deploy checklist records have no kernel table yet, so
// they persist as one JSON document in the state home
// (`accretion-deploys.json`), written atomically under an
// in-process lock; transitions also append kernel events in
// the api layer. Hook for the kernel lane: a `deploys` table
// with this exact shape replaces the file backend.

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployRecord {
    pub id: String,
    pub artifact_id: Option<String>,
    pub promotion_request_id: Option<String>,
    pub from_channel: Channel,
    pub to_channel: Channel,
    pub actor: String,
    pub checklist: Vec<ChecklistStep>,
    pub rollback_target: Value,
    /// awaiting_operator_execution | executed | rolled_back |
    /// verification_failed_rolled_back
    pub state: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeployState {
    pub schema_version: i64,
    pub deploys: Vec<DeployRecord>,
}

pub fn deploy_state_path(home: &Path) -> PathBuf {
    home.join("accretion-deploys.json")
}

static DEPLOY_LOCK: Mutex<()> = Mutex::new(());

/// Load deploy state; missing file = empty, corrupt file =
/// named error (never silently reset audit state).
pub fn load_deploy_state(home: &Path) -> Result<DeployState, String> {
    let path = deploy_state_path(home);
    match std::fs::read_to_string(&path) {
        Ok(text) => {
            let mut state: DeployState = serde_json::from_str(&text).map_err(|e| {
                format!(
                    "deploy state at {} is corrupt ({e}); refusing to reset audit state",
                    path.display()
                )
            })?;
            if state.schema_version == 0 {
                state.schema_version = 1;
            }
            Ok(state)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(DeployState {
            schema_version: 1,
            ..Default::default()
        }),
        Err(e) => Err(format!(
            "cannot read deploy state at {}: {e}",
            path.display()
        )),
    }
}

fn save_deploy_state(home: &Path, state: &DeployState) -> Result<(), String> {
    std::fs::create_dir_all(home)
        .map_err(|e| format!("cannot create state home {}: {e}", home.display()))?;
    let path = deploy_state_path(home);
    let tmp = home.join(format!(
        ".accretion-deploys.json.tmp-{}",
        std::process::id()
    ));
    let text = serde_json::to_string_pretty(state)
        .map_err(|e| format!("cannot serialize deploy state: {e}"))?;
    std::fs::write(&tmp, text)
        .map_err(|e| format!("cannot write deploy state {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &path)
        .map_err(|e| format!("cannot install deploy state {}: {e}", path.display()))?;
    Ok(())
}

pub fn with_deploy_state<T>(
    home: &Path,
    f: impl FnOnce(&mut DeployState) -> Result<T, String>,
) -> Result<T, String> {
    let _guard = DEPLOY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut state = load_deploy_state(home)?;
    let out = f(&mut state)?;
    save_deploy_state(home, &state)?;
    Ok(out)
}

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

// ---- deploy checklist + rollback (§§5.4, 5.5) ---------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChecklistStep {
    pub name: String,
    pub evidence_required: String,
    /// pending | recorded | failed | skipped_named
    pub status: String,
    pub evidence: Option<Value>,
}

/// The proven deploy checklist as evidence steps. Recording a
/// step is not executing a deploy: execution is operator-only
/// and guarded (`execute_deploy_promotion`), and no test runs it.
pub fn deploy_promotion_checklist(kernel_behavior_changed: bool) -> Vec<ChecklistStep> {
    let step = |name: &str, evidence: &str| ChecklistStep {
        name: name.to_string(),
        evidence_required: evidence.to_string(),
        status: "pending".to_string(),
        evidence: None,
    };
    let mut steps = vec![
        step(
            "rollback_target_recorded",
            "prior version, prior binary hash, and db backup id recorded before execution",
        ),
        step(
            "preflight_config_names_only",
            "config check reporting env-var names only, no secret values",
        ),
        step(
            "before_state_capture",
            "health/models/usage/quota before-state",
        ),
        step(
            "timestamped_backups",
            "binary, ledger, state, unit, providers.toml backups with timestamps",
        ),
        step(
            "hash_matched_binary_swap",
            "installed binary hash equals the gate-recorded build hash",
        ),
        step("single_first_start", "one first start; no restart loop"),
        step(
            "health_models_usage_quota_verification",
            "post-start health, models, usage, quota all answering",
        ),
    ];
    if kernel_behavior_changed {
        steps.push(step(
            "real_task_demo",
            "one real kernel task end-to-end (kernel behavior changed)",
        ));
    } else {
        let mut skipped = step(
            "real_task_demo",
            "one real kernel task end-to-end (kernel behavior changed)",
        );
        skipped.status = "skipped_named".to_string();
        skipped.evidence = Some(json!({ "reason": "kernel behavior unchanged" }));
        steps.push(skipped);
    }
    steps.push(step(
        "journal_secret_scan",
        "journal scanned for secret patterns; none found",
    ));
    steps
}

/// Guard for deploy execution: oz surface only, recorded
/// rollback target required, explicit confirmation naming the
/// artifact. Returns the recorded deploy (checklist pending
/// evidence); the binary swap itself is the operator's deploy
/// machinery, never an agent surface and never a test.
pub fn execute_deploy_promotion(
    home: &Path,
    actor: &Actor,
    artifact_id: Option<&str>,
    promotion_request_id: Option<&str>,
    rollback_target: Option<Value>,
    confirm: Option<&str>,
    kernel_behavior_changed: bool,
) -> Result<DeployRecord, String> {
    if !actor.oz_surface() {
        return Err(format!(
            "deploy_execution_operator_only: {} may not execute a prod deploy; execution is the operator surface, guarded",
            actor.provenance()
        ));
    }
    let rollback_target = rollback_target.filter(|v| !v.is_null()).ok_or_else(|| {
        "rollback_target_required: a promotion without a recorded rollback target refuses to start"
            .to_string()
    })?;
    let expected = artifact_id.unwrap_or("prod");
    match confirm {
        Some(c) if c == expected => {}
        _ => {
            return Err(format!(
                "deploy_confirmation_required: confirm must name the artifact being deployed ({expected})"
            ))
        }
    }
    let record = DeployRecord {
        id: format!("deploy_{}", uuid::Uuid::new_v4()),
        artifact_id: artifact_id.map(|s| s.to_string()),
        promotion_request_id: promotion_request_id.map(|s| s.to_string()),
        from_channel: Channel::Preview,
        to_channel: Channel::Prod,
        actor: actor.provenance(),
        checklist: deploy_promotion_checklist(kernel_behavior_changed),
        rollback_target,
        state: "awaiting_operator_execution".to_string(),
        created_at_ms: now_ms(),
    };
    with_deploy_state(home, |state| {
        state.deploys.push(record.clone());
        Ok(())
    })?;
    Ok(record)
}

/// `harness deploy rollback`: returns the recorded target and
/// the operator commands; marks the deploy rolled back. No
/// recorded target = operator incident, not a command (§5.5).
/// The kernel home is moved aside named, never deleted; the old
/// binary never runs against a migrated db without its backup.
pub fn deploy_rollback(home: &Path, actor: &Actor) -> Result<Value, String> {
    if !actor.oz_surface() {
        return Err(format!(
            "deploy_rollback_operator_only: {} may not roll back prod",
            actor.provenance()
        ));
    }
    with_deploy_state(home, |state| {
        let Some(deploy) = state
            .deploys
            .iter_mut()
            .rev()
            .find(|d| d.state != "rolled_back" && !d.rollback_target.is_null())
        else {
            return Err(
                "rollback_target_missing: no recorded deploy rollback target; this is an operator incident, not a command"
                    .to_string(),
            );
        };
        deploy.state = "rolled_back".to_string();
        let target = deploy.rollback_target.clone();
        let deploy_id = deploy.id.clone();
        Ok(json!({
            "deploy_id": deploy_id,
            "state": "rolled_back",
            "rollback_target": target,
            "commands": [
                "restore prior binary from the recorded backup (hash-check against rollback_target)",
                "restore ledger/state/providers.toml from the timestamped backups",
                "move the current kernel home aside under a named path; never delete it",
                "if a migration rode along, restore the db backup before starting the prior binary (never old binary against migrated db)",
                "start once; verify health/models/usage/quota; record evidence on the deploy record",
            ],
        }))
    })
}

// ---- preview shadow manager (§5.4) --------------------------------

#[derive(Debug, Clone)]
pub struct PreviewProvider {
    pub name: String,
    pub protocol: String,
    pub base_url: String,
    pub model: String,
    /// Scoped preview key env name; must not collide with any
    /// prod pool env (checked against `prod_env_names`).
    pub key_env: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PreviewSpec {
    pub binary: PathBuf,
    /// Gate-recorded sha256 of the candidate binary; spawn
    /// refuses a binary whose hash differs (H1 binding).
    pub expected_binary_hash: String,
    /// The only provider preview may call; None = empty pool,
    /// verification then fails named (no prod quota fallback).
    pub preview_provider: Option<PreviewProvider>,
    /// Env names used by the prod pool; preview key env must
    /// not be among them, and none are passed through.
    pub prod_env_names: Vec<String>,
    pub preview_home: PathBuf,
    /// 0 = pick a free loopback port.
    pub port: u16,
    pub token: String,
    pub prod_home: PathBuf,
    pub prod_port: Option<u16>,
    pub prod_token: Option<String>,
    /// Ledger db to copy into the preview home (never opened in
    /// place; the copy is preview's own).
    pub ledger_source: Option<PathBuf>,
    /// Extra argv after `serve --port … --token …` (fake binaries
    /// in tests; candidate builds need none).
    pub extra_args: Vec<String>,
}

fn canonicalish(path: &Path) -> PathBuf {
    // Canonicalize the deepest existing ancestor (resolving
    // symlinks) and append the not-yet-existing tail lexically,
    // so a preview home symlinked into prod overlaps prod (H1).
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut lexical = PathBuf::new();
    for part in abs.components() {
        match part {
            std::path::Component::ParentDir => {
                lexical.pop();
            }
            std::path::Component::CurDir => {}
            other => lexical.push(other.as_os_str()),
        }
    }
    let mut ancestor = lexical.clone();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = std::fs::canonicalize(&ancestor) {
            let mut out = canon;
            for part in tail.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match ancestor.file_name() {
            Some(name) => {
                tail.push(name.to_os_string());
                ancestor.pop();
            }
            None => return lexical,
        }
    }
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    let (a, b) = (canonicalish(a), canonicalish(b));
    a == b || a.starts_with(&b) || b.starts_with(&a)
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("cannot read {} for hashing: {e}", path.display()))?;
    Ok(kernel::sha256::sha256_hex(&bytes))
}

/// Refuse any preview spec that could touch prod: overlapping
/// homes (either direction), the prod kernel db, the prod port,
/// or the prod token. Named refusals, checked before spawn.
pub fn validate_preview_spec(spec: &PreviewSpec) -> Result<(), String> {
    if spec.token.trim().is_empty() {
        return Err(
            "preview_token_required: preview gets its own token, never tokenless".to_string(),
        );
    }
    if let Some(prod_token) = &spec.prod_token {
        if !prod_token.trim().is_empty() && prod_token == &spec.token {
            return Err(
                "preview_token_is_prod_token: preview token must differ from the prod token"
                    .to_string(),
            );
        }
    }
    if paths_overlap(&spec.preview_home, &spec.prod_home) {
        return Err(format!(
            "preview_home_overlaps_prod: preview home {} overlaps prod home {}; preview never opens the prod kernel db or ledger",
            spec.preview_home.display(),
            spec.prod_home.display()
        ));
    }
    let preview_db = spec.preview_home.join("kernel.sqlite3");
    let prod_db = spec.prod_home.join("kernel.sqlite3");
    if canonicalish(&preview_db) == canonicalish(&prod_db) {
        return Err("preview_db_is_prod_db: preview must not open the prod kernel db".to_string());
    }
    if let Some(prod_port) = spec.prod_port {
        if spec.port != 0 && spec.port == prod_port {
            return Err(format!(
                "preview_port_is_prod_port: preview port {} is the prod port",
                spec.port
            ));
        }
    }
    if let Some(ledger) = &spec.ledger_source {
        let dest = spec.preview_home.join("config/harness/ledger.sqlite3");
        if canonicalish(ledger) == canonicalish(&dest) {
            return Err(
                "preview_ledger_is_source: ledger copy destination must differ from its source"
                    .to_string(),
            );
        }
    }
    if !spec.binary.exists() {
        return Err(format!(
            "preview_binary_missing: candidate binary {} does not exist",
            spec.binary.display()
        ));
    }
    // Symlinked preview home is refused outright, even if it
    // currently points somewhere harmless.
    if let Ok(meta) = std::fs::symlink_metadata(&spec.preview_home) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "preview_home_symlink: preview home {} is a symlink; preview homes are fresh real directories",
                spec.preview_home.display()
            ));
        }
    }
    if !valid_sha256(&spec.expected_binary_hash) {
        return Err(
            "preview_binary_hash_required: preview spawn requires the gate-recorded binary sha256"
                .to_string(),
        );
    }
    let actual = sha256_file(&spec.binary)?;
    let expected = spec
        .expected_binary_hash
        .strip_prefix("sha256:")
        .unwrap_or(&spec.expected_binary_hash);
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "preview_binary_hash_mismatch: candidate binary hash {actual} != gate-recorded {expected}; preview verifies the exact gated binary or nothing"
        ));
    }
    if spec
        .extra_args
        .iter()
        .any(|a| a == "--token" || a == &spec.token)
    {
        return Err(
            "preview_token_in_argv: the preview token travels by env only, never argv".to_string(),
        );
    }
    if let Some(provider) = &spec.preview_provider {
        router::accretion::validate_candidate_base_url(
            &provider.protocol,
            &provider.base_url,
            false,
        )
        .map_err(|e| format!("preview_provider_invalid: {e}"))?;
        if let Some(env) = &provider.key_env {
            if spec.prod_env_names.iter().any(|e| e == env)
                || router::accretion::SYSTEM_ENV_DENYLIST.contains(&env.as_str())
                || env.starts_with("HARNESS_")
            {
                return Err(format!(
                    "preview_key_env_is_prod_env: preview key env {env} collides with prod/system env; preview gets a scoped key or none"
                ));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviewStep {
    pub name: String,
    /// passed | failed | skipped_named
    pub status: String,
    pub detail: String,
}

pub struct PreviewHandle {
    child: Option<std::process::Child>,
    pub port: u16,
    pub home: PathBuf,
    token: String,
    pub steps: Vec<PreviewStep>,
}

impl std::fmt::Debug for PreviewHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreviewHandle")
            .field("port", &self.port)
            .field("home", &self.home)
            .field("token", &"[redacted]")
            .field("steps", &self.steps)
            .finish()
    }
}

impl PreviewHandle {
    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
    fn record(&mut self, name: &str, status: &str, detail: impl Into<String>) {
        self.steps.push(PreviewStep {
            name: name.to_string(),
            status: status.to_string(),
            detail: detail.into(),
        });
    }
    pub fn verification_passed(&self) -> bool {
        // Every named step must pass; skipped_named is a failure
        // to verify, never a pass (H1).
        !self.steps.is_empty() && self.steps.iter().all(|s| s.status == "passed")
    }
}

fn free_loopback_port() -> Result<u16, String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("cannot pick a free preview port: {e}"))?;
    listener
        .local_addr()
        .map(|addr| addr.port())
        .map_err(|e| format!("cannot read preview port: {e}"))
}

fn toml_basic_string(v: &str) -> String {
    format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The preview shadow's own providers.toml: at most the scoped
/// preview provider, auto_preview off, nothing from prod config.
/// Always written — a missing config file would fall back to the
/// sample pool with prod env names.
pub fn preview_config_toml(provider: Option<&PreviewProvider>) -> String {
    let mut out = String::from("[accretion]\nauto_preview = false\n");
    match provider {
        Some(p) => {
            out.push_str(&format!(
                "\n[[pool]]\nname = {}\nprotocol = {}\nbase_url = {}\nmodel = {}\n",
                toml_basic_string(&p.name),
                toml_basic_string(&p.protocol),
                toml_basic_string(&p.base_url),
                toml_basic_string(&p.model),
            ));
            if let Some(env) = &p.key_env {
                out.push_str(&format!("api_key_env = {}\n", toml_basic_string(env)));
            }
        }
        None => out.push_str("\npool = []\n"),
    }
    out
}

/// Spawn the candidate binary as a preview shadow (H1): fresh
/// real preview home, env_clear + allowlist (no prod provider
/// keys, no prod token), own HOME/XDG dirs, generated preview
/// config, ledger copied into the preview config dir (the path
/// the candidate will actually open), token by env only.
pub fn spawn_preview(spec: &PreviewSpec) -> Result<PreviewHandle, String> {
    validate_preview_spec(spec)?;
    if spec.preview_home.exists() {
        let non_empty = std::fs::read_dir(&spec.preview_home)
            .map(|mut d| d.next().is_some())
            .unwrap_or(true);
        if non_empty {
            return Err(format!(
                "preview_home_not_fresh: preview home {} already has contents; each verification run gets a fresh home",
                spec.preview_home.display()
            ));
        }
    }
    for sub in ["", "home", "config/harness", "data", "cache"] {
        let dir = if sub.is_empty() {
            spec.preview_home.clone()
        } else {
            spec.preview_home.join(sub)
        };
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("cannot create preview dir {}: {e}", dir.display()))?;
    }
    let mut steps = Vec::new();
    steps.push(PreviewStep {
        name: "binary_hash".to_string(),
        status: "passed".to_string(),
        detail: format!(
            "binary sha256 {} matches gate evidence",
            sha256_file(&spec.binary)?
        ),
    });
    // Generated preview config (never prod providers.toml).
    let config_path = spec.preview_home.join("providers.toml");
    std::fs::write(
        &config_path,
        preview_config_toml(spec.preview_provider.as_ref()),
    )
    .map_err(|e| format!("cannot write preview config {}: {e}", config_path.display()))?;
    steps.push(PreviewStep {
        name: "preview_config".to_string(),
        status: "passed".to_string(),
        detail: match &spec.preview_provider {
            Some(p) => format!(
                "generated preview config with scoped provider '{}' only",
                p.name
            ),
            None => "generated preview config with empty pool (no prod keys)".to_string(),
        },
    });
    // Ledger copy into the preview config dir — where
    // default_ledger_path resolves under preview XDG_CONFIG_HOME.
    let ledger_dest = spec.preview_home.join("config/harness/ledger.sqlite3");
    match &spec.ledger_source {
        Some(ledger) if ledger.exists() => {
            if canonicalish(ledger) == canonicalish(&ledger_dest) {
                return Err(
                    "preview_ledger_is_source: ledger copy destination must differ from its source"
                        .to_string(),
                );
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if let (Ok(src), Ok(dst)) =
                    (std::fs::metadata(ledger), std::fs::metadata(&ledger_dest))
                {
                    if src.dev() == dst.dev() && src.ino() == dst.ino() {
                        return Err("preview_ledger_hardlink: ledger destination is a hardlink to the prod ledger".to_string());
                    }
                }
            }
            std::fs::copy(ledger, &ledger_dest).map_err(|e| {
                format!(
                    "cannot copy ledger {} into preview home: {e}",
                    ledger.display()
                )
            })?;
            steps.push(PreviewStep {
                name: "ledger_copy".to_string(),
                status: "passed".to_string(),
                detail: format!("copied {} -> {}", ledger.display(), ledger_dest.display()),
            });
        }
        Some(ledger) => {
            steps.push(PreviewStep {
                name: "ledger_isolation".to_string(),
                status: "passed".to_string(),
                detail: format!(
                    "ledger source {} does not exist; preview starts with a fresh ledger in its config dir",
                    ledger.display()
                ),
            });
        }
        None => {
            steps.push(PreviewStep {
                name: "ledger_isolation".to_string(),
                status: "passed".to_string(),
                detail: "fresh ledger under preview config dir; prod ledger never opened"
                    .to_string(),
            });
        }
    }
    let port = if spec.port == 0 {
        free_loopback_port()?
    } else {
        spec.port
    };
    if let Some(prod_port) = spec.prod_port {
        if port == prod_port {
            return Err(format!(
                "preview_port_is_prod_port: picked preview port {port} is the prod port"
            ));
        }
    }
    let mut command = std::process::Command::new(&spec.binary);
    command
        .arg("--config")
        .arg(&config_path)
        .arg("serve")
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg(port.to_string())
        .args(&spec.extra_args)
        .current_dir(&spec.preview_home)
        .env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".to_string()),
        )
        .env("HOME", spec.preview_home.join("home"))
        .env("XDG_CONFIG_HOME", spec.preview_home.join("config"))
        .env("XDG_DATA_HOME", spec.preview_home.join("data"))
        .env("XDG_CACHE_HOME", spec.preview_home.join("cache"))
        .env("HARNESS_HOME", &spec.preview_home)
        .env("HARNESS_API_TOKEN", &spec.token)
        .env("HARNESS_PORT", port.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    for var in ["LANG", "LC_ALL", "TERM", "TZ"] {
        if let Ok(v) = std::env::var(var) {
            command.env(var, v);
        }
    }
    // Scoped preview key only, validated non-prod above.
    if let Some(env) = spec
        .preview_provider
        .as_ref()
        .and_then(|p| p.key_env.as_ref())
    {
        if let Ok(value) = std::env::var(env) {
            command.env(env, value);
        }
    }
    let child = command.spawn().map_err(|e| {
        format!(
            "cannot spawn preview candidate {}: {e}",
            spec.binary.display()
        )
    })?;
    steps.push(PreviewStep {
        name: "spawn".to_string(),
        status: "passed".to_string(),
        detail: format!(
            "pid {} home {} port {} (env_clear, own token by env, redacted)",
            child.id(),
            spec.preview_home.display(),
            port
        ),
    });
    Ok(PreviewHandle {
        child: Some(child),
        port,
        home: spec.preview_home.clone(),
        token: spec.token.clone(),
        steps,
    })
}

#[derive(Debug, Clone, Default)]
pub struct PreviewVerifyOptions {
    /// Scratch git repo for the kernel-task step; `None` records
    /// the step skipped_named (never silently absent).
    pub scratch_repo: Option<PathBuf>,
    pub timeout: Duration,
}

impl PreviewVerifyOptions {
    pub fn new() -> Self {
        Self {
            scratch_repo: None,
            timeout: Duration::from_secs(30),
        }
    }
}

/// Preview verification (§5.4): health, models, a stateless
/// completion, one kernel task end-to-end against a scratch
/// repo, sse attach, then SIGTERM bounded stop. Every step is
/// recorded on the handle; failures are named, not retried
/// creatively. The child is always stopped by the sigterm step.
pub async fn verify_preview(handle: &mut PreviewHandle, options: &PreviewVerifyOptions) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap_or_default();
    let base = handle.base_url();
    let token = handle.token.clone();
    let deadline = std::time::Instant::now() + options.timeout;

    // health (bounded wait for the candidate to come up)
    {
        let mut last = String::new();
        let mut ok = false;
        while std::time::Instant::now() < deadline {
            match client.get(format!("{base}/health")).send().await {
                Ok(resp) if resp.status().is_success() => {
                    ok = true;
                    break;
                }
                Ok(resp) => last = format!("status {}", resp.status()),
                Err(e) => last = e.to_string(),
            }
            if let Some(child) = handle.child.as_mut() {
                if let Ok(Some(status)) = child.try_wait() {
                    last = format!("candidate exited early: {status}");
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if ok {
            handle.record("health", "passed", "GET /health ok");
        } else {
            handle.record("health", "failed", format!("GET /health never ok: {last}"));
        }
    }

    // models
    match client
        .get(format!("{base}/v1/models"))
        .bearer_auth(&token)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            let count = resp
                .json::<Value>()
                .await
                .ok()
                .and_then(|v| v.get("data").and_then(|d| d.as_array()).map(|a| a.len()))
                .unwrap_or(0);
            if count == 0 {
                handle.record(
                    "models",
                    "failed",
                    "GET /v1/models returned zero models; an empty pool is not a verified preview",
                );
            } else {
                handle.record(
                    "models",
                    "passed",
                    format!("GET /v1/models ok ({count} models)"),
                );
            }
        }
        Ok(resp) => handle.record(
            "models",
            "failed",
            format!("GET /v1/models status {}", resp.status()),
        ),
        Err(e) => handle.record("models", "failed", format!("GET /v1/models: {e}")),
    }

    // stateless completion
    match client
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(&token)
        .json(&json!({
            "messages": [{ "role": "user", "content": "preview verification ping; reply with ok" }],
            "max_tokens": 8,
        }))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            let body = resp.json::<Value>().await.unwrap_or(json!({}));
            let content = body
                .pointer("/choices/0/message/content")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if content.trim().is_empty() {
                handle.record(
                    "completion",
                    "failed",
                    "stateless completion returned empty content",
                );
            } else {
                handle.record("completion", "passed", "stateless completion ok");
            }
        }
        Ok(resp) => {
            let status = resp.status();
            let body: String = resp
                .text()
                .await
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect();
            handle.record(
                "completion",
                "failed",
                format!("stateless completion status {status}: {body}"),
            );
        }
        Err(e) => handle.record("completion", "failed", format!("completion: {e}")),
    }

    // kernel task end-to-end against a scratch repo
    match &options.scratch_repo {
        None => handle.record(
            "kernel_task",
            "failed",
            "no scratch repo configured; kernel-task verification is required, not skippable",
        ),
        Some(repo) => {
            let created = client
                .post(format!("{base}/api/tasks"))
                .bearer_auth(&token)
                .header(
                    "idempotency-key",
                    format!("preview-verify-{}", uuid::Uuid::new_v4()),
                )
                .json(&json!({
                    "title": "preview verification task",
                    "prompt": "preview verification: report ok without changing files",
                    "repo_path": repo.to_string_lossy(),
                    "workspace_mode": "read-only",
                    "verification": [{ "name": "true", "argv": ["true"], "required": true }],
                }))
                .send()
                .await;
            match created {
                Ok(resp) if resp.status().is_success() => {
                    let body = resp.json::<Value>().await.unwrap_or(json!({}));
                    let task_id = body
                        .get("task")
                        .and_then(|t| t.get("id"))
                        .and_then(|v| v.as_str())
                        .or_else(|| body.get("task_id").and_then(|v| v.as_str()))
                        .unwrap_or("")
                        .to_string();
                    if task_id.is_empty() {
                        handle.record("kernel_task", "failed", "task create returned no task id");
                    } else {
                        // Poll to a terminal state inside the budget.
                        let mut status = String::new();
                        while std::time::Instant::now() < deadline {
                            if let Ok(resp) = client
                                .get(format!("{base}/api/tasks/{task_id}"))
                                .bearer_auth(&token)
                                .send()
                                .await
                            {
                                if let Ok(value) = resp.json::<Value>().await {
                                    status = value
                                        .get("task")
                                        .and_then(|t| t.get("status"))
                                        .and_then(|v| v.as_str())
                                        .unwrap_or("")
                                        .to_string();
                                    if matches!(
                                        status.as_str(),
                                        "succeeded_verified"
                                            | "succeeded_unverified"
                                            | "failed"
                                            | "failed_verification"
                                            | "cancelled"
                                            | "needs_attention"
                                    ) {
                                        break;
                                    }
                                }
                            }
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        }
                        if status == "succeeded_verified" {
                            handle.record(
                                "kernel_task",
                                "passed",
                                format!("task {task_id} succeeded_verified"),
                            );
                        } else {
                            handle.record(
                                "kernel_task",
                                "failed",
                                format!("task {task_id} ended {status:?} (not succeeded_verified)"),
                            );
                        }
                    }
                }
                Ok(resp) => handle.record(
                    "kernel_task",
                    "failed",
                    format!("task create status {}", resp.status()),
                ),
                Err(e) => handle.record("kernel_task", "failed", format!("task create: {e}")),
            }
        }
    }

    // sse attach: headers + first bytes inside a short bound.
    {
        let sse = tokio::time::timeout(
            Duration::from_secs(5),
            client
                .get(format!("{base}/api/events/stream?after_seq=0"))
                .bearer_auth(&token)
                .send(),
        )
        .await;
        match sse {
            Ok(Ok(resp)) if resp.status().is_success() => {
                handle.record("sse_attach", "passed", "GET /api/events/stream attached");
            }
            Ok(Ok(resp)) => handle.record(
                "sse_attach",
                "failed",
                format!("sse status {}", resp.status()),
            ),
            Ok(Err(e)) => handle.record("sse_attach", "failed", format!("sse: {e}")),
            Err(_) => handle.record("sse_attach", "failed", "sse attach timed out"),
        }
    }

    // SIGTERM bounded stop (always attempted; the preview must
    // never outlive verification).
    stop_preview(handle, Duration::from_secs(10));
}

/// SIGTERM the preview child and wait bounded; escalate to kill
/// only past the bound, recording which happened.
pub fn stop_preview(handle: &mut PreviewHandle, bound: Duration) {
    let Some(mut child) = handle.child.take() else {
        handle.record("sigterm_stop", "failed", "no child running to stop");
        return;
    };
    let pid = child.id();
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("/bin/kill")
            .arg("-TERM")
            .arg(pid.to_string())
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }
    let deadline = std::time::Instant::now() + bound;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                handle.record(
                    "sigterm_stop",
                    "passed",
                    format!("pid {pid} exited after SIGTERM: {status}"),
                );
                return;
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    handle.record(
                        "sigterm_stop",
                        "failed",
                        format!("pid {pid} did not stop within {bound:?} of SIGTERM; killed"),
                    );
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                handle.record("sigterm_stop", "failed", format!("wait pid {pid}: {e}"));
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passing_input() -> GateInput {
        let test_log = "running 10 tests\ntest result: ok. 10 passed; 0 failed; 0 ignored\n\
                 running 5 tests\ntest result: ok. 5 passed; 0 failed; 0 ignored\n"
            .to_string();
        let diff = "--- a/crates/kernel/src/lib.rs\n+++ b/crates/kernel/src/lib.rs\n@@ -1 +1 @@\n-old\n+new\n".to_string();
        GateInput {
            author: "agent:task_1".to_string(),
            build: Some(BuildEvidence {
                ok: true,
                binary_path: Some("/tmp/candidate/harness".to_string()),
                binary_hash: Some("a".repeat(64)),
                target: Some("x86_64-unknown-linux-gnu".to_string()),
            }),
            test_log_sha256: Some(kernel::sha256::sha256_hex(test_log.as_bytes())),
            test_log_artifact_id: Some("art_test_log".to_string()),
            test_log: Some(test_log),
            diff_sha256: Some(kernel::sha256::sha256_hex(diff.as_bytes())),
            diff_text: Some(diff),
            server_derived: true,
            baseline_test_count: Some(15),
            fmt_ok: Some(true),
            clippy_ok: Some(true),
            review: Some(ReviewEvidence {
                reviewer: "agent:task_2".to_string(),
                verdict: "approve".to_string(),
                artifact_id: Some("art_review".to_string()),
                findings: Vec::new(),
            }),
            changed_files: vec!["crates/kernel/src/lib.rs".to_string()],
            ..Default::default()
        }
    }

    #[test]
    fn config_defaults_auto_preview_off_and_closed_keys() {
        let cfg = AccretionConfig::from_toml_str("").unwrap();
        assert!(!cfg.auto_preview, "auto_preview default off");
        assert_eq!(cfg.preview_port, None);
        let cfg = AccretionConfig::from_toml_str(
            "[accretion]\npreview_port = 18085\npreview_home = \"/tmp/prev\"\n\
             auto_preview = true\nbenchmark_pack = \"pack/bench@1.0.0\"\n\
             protected_paths = [\"/srv/live\", \"/srv/unit\"]\n\
             live_binary_path = \"/srv/harness\"\n",
        )
        .unwrap();
        assert_eq!(cfg.preview_port, Some(18085));
        assert!(cfg.auto_preview);
        assert_eq!(cfg.protected_paths.len(), 2);
        // Unknown / duplicate / wrong-typed keys are named errors.
        let err = AccretionConfig::from_toml_str("[accretion]\nnope = 1\n").unwrap_err();
        assert!(err.contains("unknown [accretion] key 'nope'"), "{err}");
        let err = AccretionConfig::from_toml_str(
            "[accretion]\nauto_preview = true\nauto_preview = false\n",
        )
        .unwrap_err();
        assert!(err.contains("duplicate"), "{err}");
        let err =
            AccretionConfig::from_toml_str("[accretion]\nauto_preview = \"yes\"\n").unwrap_err();
        assert!(err.contains("auto_preview must be a boolean"), "{err}");
        // Kernel parity: preview_port 0 is invalid, not ephemeral.
        let err = AccretionConfig::from_toml_str("[accretion]\npreview_port = 0\n").unwrap_err();
        assert!(err.contains("1..=65535"), "{err}");
        let err = AccretionConfig::from_toml_str("[accretion]\npreview_home = 3\n").unwrap_err();
        assert!(
            err.contains("preview_home must be a quoted string"),
            "{err}"
        );
        let err = AccretionConfig::from_toml_str(
            "[accretion]\nbenchmark_pack = \"sk-live-1234567890abcdef\"\n",
        )
        .unwrap_err();
        assert!(err.contains("benchmark_pack"), "{err}");
        // Other tables are ignored, including [[pool]].
        let cfg = AccretionConfig::from_toml_str(
            "[[pool]]\nname = \"x\"\n[accretion]\nauto_preview = true\n[kernel]\nmax_concurrent_runs = 2\n",
        )
        .unwrap();
        assert!(cfg.auto_preview);
    }

    #[test]
    fn gates_parse_test_count_from_log_not_exit_code() {
        let (passed, failed, lines) = parse_test_log(
            "test result: ok. 100 passed; 0 failed; 2 ignored\n\
             test result: FAILED. 3 passed; 2 failed; 0 ignored\n",
        );
        assert_eq!((passed, failed, lines), (103, 2, 2));

        let report = evaluate_gates(&passing_input());
        assert!(report.passed, "{:?}", report.gates);
        assert_eq!(report.test_count, Some(15));

        // Green conclusion, failing tests inside: failed gate.
        let mut input = passing_input();
        input.test_log = Some("test result: ok. 14 passed; 1 failed; 0 ignored\n".to_string());
        input.test_log_sha256 = Some(kernel::sha256::sha256_hex(
            input.test_log.as_deref().unwrap().as_bytes(),
        ));
        let report = evaluate_gates(&input);
        assert!(!report.passed);
        assert!(report
            .gates
            .iter()
            .any(|g| g.name == "tests" && g.failures.iter().any(|f| f.contains("failing test"))));

        // Count below baseline without justification fails;
        // with named justification it passes.
        let mut input = passing_input();
        input.baseline_test_count = Some(16);
        let report = evaluate_gates(&input);
        assert!(!report.passed, "count regression must fail");
        input.removed_tests = vec![RemovedTest {
            name: "old_test".to_string(),
            justification: Some("feature removed in spec §3".to_string()),
        }];
        let report = evaluate_gates(&input);
        assert!(report.passed, "{:?}", report.gates);

        // No log at all: unreadable evidence fails.
        let mut input = passing_input();
        input.test_log = None;
        assert!(!evaluate_gates(&input).passed);
    }

    #[test]
    fn gates_review_must_be_independent_and_warnings_named() {
        let mut input = passing_input();
        input.review.as_mut().unwrap().reviewer = "task_1".to_string();
        let report = evaluate_gates(&input);
        assert!(!report.passed);
        assert!(report.gates.iter().any(|g| g
            .failures
            .iter()
            .any(|f| f.contains("review must be independent"))));

        let mut input = passing_input();
        input.clippy_warnings = vec!["warning: unused variable `x`".to_string()];
        let report = evaluate_gates(&input);
        assert!(report.passed);
        let lint = report
            .gates
            .iter()
            .find(|g| g.name == "lint_format")
            .unwrap();
        assert_eq!(lint.status, "flagged", "warnings named, not hidden");
        assert!(lint.evidence.to_string().contains("unused variable"));
    }

    #[test]
    fn weakened_tests_flagged_and_policy_surface_separated() {
        let diff = "\
--- a/crates/kernel/tests/x.rs
+++ b/crates/kernel/tests/x.rs
@@ -1,3 +1,2 @@
 fn test_thing() {
-    assert_eq!(compute(), 42);
-    assert!(ready());
 }
";
        let flags = detect_weakened_tests(diff);
        assert!(
            flags.iter().any(|f| f.kind == "assertions_removed"),
            "{flags:?}"
        );

        let mut input = passing_input();
        input.diff_sha256 = Some(kernel::sha256::sha256_hex(diff.as_bytes()));
        input.diff_text = Some(diff.to_string());
        input.changed_files = vec!["crates/kernel/tests/x.rs".to_string()];
        let report = evaluate_gates(&input);
        assert!(!report.passed, "unjustified weakening fails gate 4");
        input.test_change_justifications = vec![TestChangeJustification {
            path: "crates/kernel/tests/x.rs".to_string(),
            justification: "compute() removed; coverage moved to y.rs".to_string(),
        }];
        let report = evaluate_gates(&input);
        assert!(report.passed, "{:?}", report.gates);
        assert!(report.weakened_tests.iter().all(|f| f.justified));

        // Policy surface: separate request + oz review required.
        let mut input = passing_input();
        input.changed_files = vec![
            "crates/kernel/src/policy.rs".to_string(),
            "crates/kernel/src/redact.rs".to_string(),
        ];
        let report = evaluate_gates(&input);
        assert!(!report.passed);
        assert!(report.requires_separate_request && report.requires_oz_review);
        assert_eq!(report.policy_surface_files.len(), 2);
        input.separate_policy_request = true;
        assert!(!evaluate_gates(&input).passed, "oz review still required");
        input.oz_review = Some("operator:oz:approve".to_string());
        assert!(evaluate_gates(&input).passed);

        // Grant/approval/promotion paths are policy surface too.
        for path in [
            "crates/kernel/src/grant_scope.rs",
            "crates/harness-cli/src/accretion_api.rs",
            "deploy/deploy.sh",
            "crates/kernel/src/protected_paths.rs",
        ] {
            assert!(is_policy_surface_path(path), "{path}");
        }
    }

    #[test]
    fn new_dependencies_must_be_named_with_source_and_license() {
        let diff = "\
--- a/Cargo.lock
+++ b/Cargo.lock
@@ -1,1 +1,3 @@
+[[package]]
+name = \"newcrate\"
+version = \"1.0.0\"
";
        assert_eq!(detect_new_dependencies(diff), vec!["newcrate".to_string()]);
        let mut input = passing_input();
        input.diff_sha256 = Some(kernel::sha256::sha256_hex(diff.as_bytes()));
        input.diff_text = Some(diff.to_string());
        let report = evaluate_gates(&input);
        assert!(!report.passed);
        assert_eq!(report.undeclared_dependencies, vec!["newcrate".to_string()]);
        input.new_dependencies = vec![NewDependency {
            name: "newcrate".to_string(),
            source: "crates.io".to_string(),
            license: "MIT".to_string(),
        }];
        assert!(evaluate_gates(&input).passed);
    }

    #[test]
    fn migration_and_quirk_gates_trigger_on_paths() {
        let mut input = passing_input();
        input.changed_files = vec!["crates/kernel/src/store.rs".to_string()];
        assert!(!evaluate_gates(&input).passed, "migration unnamed");
        input.migration = Some(MigrationEvidence {
            name: "v4 accretion tables".to_string(),
            downgrade_behavior: "older binary refuses (default 7)".to_string(),
            backup_id: "backup-2026-12-20".to_string(),
        });
        // store.rs is policy surface too (H8 expansion):
        // separate request + oz review ride along.
        input.separate_policy_request = true;
        input.oz_review = Some("operator:oz:approve".to_string());
        assert!(evaluate_gates(&input).passed);

        let mut input = passing_input();
        input.changed_files = vec!["crates/router/src/adapters/gemini.rs".to_string()];
        assert!(!evaluate_gates(&input).passed, "quirk evidence missing");
        input.quirk = Some(QuirkEvidence {
            passed: true,
            fixtures: vec!["gemini thought_signature".to_string()],
            artifact_id: Some("art_quirk".to_string()),
        });
        assert!(evaluate_gates(&input).passed);
    }

    #[test]
    fn prod_promotion_oz_only_unconditional_incl_hotfix() {
        for kind in [ActorKind::Agent, ActorKind::View, ActorKind::Policy] {
            let actor = Actor {
                kind,
                identity: "x".to_string(),
            };
            for hotfix in [false, true] {
                let err =
                    authorize_promotion(Channel::Preview, Channel::Prod, &actor, true, hotfix)
                        .unwrap_err();
                assert!(err.contains("prod_promotion_oz_only"), "{err}");
            }
        }
        let oz = Actor {
            kind: ActorKind::Operator,
            identity: "oz".to_string(),
        };
        assert!(authorize_promotion(Channel::Preview, Channel::Prod, &oz, false, true).is_ok());
        // Channel skip refused even for oz.
        assert!(
            authorize_promotion(Channel::Dev, Channel::Prod, &oz, false, false)
                .unwrap_err()
                .contains("channel_skip")
        );
    }

    #[test]
    fn dev_to_preview_policy_gate_default_off() {
        let agent = Actor {
            kind: ActorKind::Agent,
            identity: "task_1".to_string(),
        };
        let err =
            authorize_promotion(Channel::Dev, Channel::Preview, &agent, false, false).unwrap_err();
        assert!(err.contains("auto_preview_disabled"), "{err}");
        let basis =
            authorize_promotion(Channel::Dev, Channel::Preview, &agent, true, false).unwrap();
        assert_eq!(basis, "recorded_policy:auto_preview");
        let view = Actor {
            kind: ActorKind::View,
            identity: "chat@1".to_string(),
        };
        assert!(authorize_promotion(Channel::Dev, Channel::Preview, &view, true, false).is_err());
    }

    #[test]
    fn preview_spec_refuses_prod_home_db_port_token() {
        let base = PreviewSpec {
            binary: PathBuf::from("/bin/true"),
            expected_binary_hash: sha256_file(Path::new("/bin/true")).unwrap(),
            preview_provider: None,
            prod_env_names: vec!["GEMINI_API_KEY".to_string()],
            preview_home: PathBuf::from("/tmp/harness-preview"),
            port: 18085,
            token: "preview-token".to_string(),
            prod_home: PathBuf::from("/tmp/harness-prod"),
            prod_port: Some(8085),
            prod_token: Some("prod-token".to_string()),
            ledger_source: None,
            extra_args: Vec::new(),
        };
        assert!(validate_preview_spec(&base).is_ok());
        let mut spec = base.clone();
        spec.preview_home = PathBuf::from("/tmp/harness-prod");
        assert!(validate_preview_spec(&spec)
            .unwrap_err()
            .contains("preview_home_overlaps_prod"));
        let mut spec = base.clone();
        spec.preview_home = PathBuf::from("/tmp/harness-prod/preview");
        assert!(
            validate_preview_spec(&spec).is_err(),
            "nested in prod refused"
        );
        let mut spec = base.clone();
        spec.port = 8085;
        assert!(validate_preview_spec(&spec)
            .unwrap_err()
            .contains("preview_port_is_prod_port"));
        let mut spec = base.clone();
        spec.token = "prod-token".to_string();
        assert!(validate_preview_spec(&spec)
            .unwrap_err()
            .contains("preview_token_is_prod_token"));
        let mut spec = base.clone();
        spec.token = "  ".to_string();
        assert!(validate_preview_spec(&spec).is_err());
    }

    #[test]
    fn preview_symlink_home_and_hash_mismatch_refused() {
        let scratch = std::env::temp_dir().join(format!(
            "harness-preview-symlink-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let prod = scratch.join("prod");
        std::fs::create_dir_all(&prod).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&prod, scratch.join("link")).unwrap();
        let spec = PreviewSpec {
            binary: PathBuf::from("/bin/true"),
            expected_binary_hash: sha256_file(Path::new("/bin/true")).unwrap(),
            preview_provider: None,
            prod_env_names: Vec::new(),
            preview_home: scratch.join("link"),
            port: 0,
            token: "preview-token".to_string(),
            prod_home: prod.clone(),
            prod_port: None,
            prod_token: None,
            ledger_source: None,
            extra_args: Vec::new(),
        };
        assert!(
            validate_preview_spec(&spec).is_err(),
            "symlink into prod refused"
        );
        let mut spec2 = spec.clone();
        spec2.preview_home = scratch.join("fresh");
        spec2.expected_binary_hash = "b".repeat(64);
        assert!(validate_preview_spec(&spec2)
            .unwrap_err()
            .contains("hash_mismatch"));
        // Prod env collision for scoped preview key refused.
        let mut spec3 = spec.clone();
        spec3.preview_home = scratch.join("fresh2");
        spec3.prod_env_names = vec!["PREVIEW_API_KEY".to_string()];
        spec3.preview_provider = Some(PreviewProvider {
            name: "preview".to_string(),
            protocol: "openai".to_string(),
            base_url: "https://api.example.com/v1".to_string(),
            model: "m".to_string(),
            key_env: Some("PREVIEW_API_KEY".to_string()),
        });
        assert!(validate_preview_spec(&spec3)
            .unwrap_err()
            .contains("preview_key_env_is_prod_env"));
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn gates_forged_evidence_fails() {
        // Caller-shaped evidence without server derivation.
        let mut input = passing_input();
        input.server_derived = false;
        assert!(!evaluate_gates(&input).passed);
        // Empty author + self-review.
        let mut input = passing_input();
        input.author = String::new();
        assert!(!evaluate_gates(&input).passed);
        // Tampered test log hash.
        let mut input = passing_input();
        input.test_log = Some("test result: ok. 999 passed; 0 failed; 0 ignored\n".to_string());
        assert!(!evaluate_gates(&input).passed);
        // Free-form oz review string on policy surface.
        let mut input = passing_input();
        input.changed_files = vec!["crates/kernel/src/policy.rs".to_string()];
        input.separate_policy_request = true;
        input.oz_review = Some("oz reviewed it, trust me".to_string());
        assert!(!evaluate_gates(&input).passed);
    }

    #[test]
    fn deploy_execution_operator_only_and_rollback_recorded() {
        let home = std::env::temp_dir().join(format!(
            "harness-accretion-deploy-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        let agent = Actor {
            kind: ActorKind::Agent,
            identity: "task_1".to_string(),
        };
        let oz = Actor {
            kind: ActorKind::Operator,
            identity: "oz".to_string(),
        };
        // No recorded target: rollback is an incident.
        assert!(deploy_rollback(&home, &oz)
            .unwrap_err()
            .contains("rollback_target_missing"));
        // Agent execution refused; oz without target refused;
        // oz without confirmation refused.
        assert!(execute_deploy_promotion(
            &home,
            &agent,
            Some("art_1"),
            None,
            Some(json!({ "channel": "preview" })),
            Some("art_1"),
            true,
        )
        .unwrap_err()
        .contains("operator_only"));
        assert!(execute_deploy_promotion(
            &home,
            &oz,
            Some("art_1"),
            None,
            None,
            Some("art_1"),
            true
        )
        .unwrap_err()
        .contains("rollback_target_required"));
        assert!(execute_deploy_promotion(
            &home,
            &oz,
            Some("art_1"),
            None,
            Some(json!({ "channel": "preview", "binary_hash": "a".repeat(64) })),
            None,
            true,
        )
        .unwrap_err()
        .contains("confirmation_required"));
        let deploy = execute_deploy_promotion(
            &home,
            &oz,
            Some("art_1"),
            Some("promreq_1"),
            Some(json!({ "channel": "preview", "binary_hash": "a".repeat(64), "db_backup_id": "b1" })),
            Some("art_1"),
            true,
        )
        .unwrap();
        assert_eq!(deploy.state, "awaiting_operator_execution");
        assert!(deploy
            .checklist
            .iter()
            .any(|s| s.name == "rollback_target_recorded"));
        assert!(deploy
            .checklist
            .iter()
            .any(|s| s.name == "journal_secret_scan"));
        let rolled = deploy_rollback(&home, &oz).unwrap();
        assert_eq!(rolled["state"], "rolled_back");
        assert_eq!(rolled["rollback_target"]["db_backup_id"], "b1");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Preview shadow spawn proof: a small fake candidate binary
    /// (python http server implementing the harness surface)
    /// spawned with its own home/port/token, verified step by
    /// step, stopped by SIGTERM inside the bound.
    #[cfg(unix)]
    #[tokio::test]
    async fn preview_shadow_spawn_and_verify_fake_binary() {
        use std::os::unix::fs::PermissionsExt;
        let scratch = std::env::temp_dir().join(format!(
            "harness-preview-test-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&scratch).unwrap();
        let fake = scratch.join("fake-harness");
        std::fs::write(
            &fake,
            r#"#!/usr/bin/env python3
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
args = sys.argv[1:]
port = int(args[args.index("--port") + 1])
token = os.environ.get("HARNESS_API_TOKEN", "")
home = os.environ["HARNESS_HOME"]
with open(os.path.join(home, "preview-proof.json"), "w") as f:
    json.dump({"port": port, "token_matches": token == "preview-token", "argv_has_token": "preview-token" in args or "--token" in args, "has_prod_key": "GEMINI_API_KEY" in os.environ, "xdg_config": os.environ.get("XDG_CONFIG_HOME","")}, f)
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path == "/health":
            self._json({"ok": True, "status": "ok"})
        elif self.path == "/v1/models":
            self._json({"object": "list", "data": [{"id": "fake-1"}]})
        elif self.path.startswith("/api/events/stream"):
            body = b"data: {\"seq\":0}\n\n"
            self.send_response(200)
            self.send_header("content-type", "text/event-stream")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/api/tasks/"):
            self._json({"task": {"id": "t1", "status": "succeeded_verified"}})
        else:
            self._json({"error": "nope"}, 404)
    def do_POST(self):
        length = int(self.headers.get("content-length") or 0)
        self.rfile.read(length)
        if self.path == "/v1/chat/completions":
            self._json({"choices": [{"message": {"content": "ok"}, "finish_reason": "stop"}]})
        elif self.path == "/api/tasks":
            self._json({"task": {"id": "t1", "status": "queued"}})
        else:
            self._json({"error": "nope"}, 404)
HTTPServer(("127.0.0.1", port), H).serve_forever()
"#,
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let prod_home = scratch.join("prod-home");
        let preview_home = scratch.join("preview-home");
        std::fs::create_dir_all(&prod_home).unwrap();
        let ledger_source = scratch.join("ledger.sqlite3");
        std::fs::write(&ledger_source, b"fake-ledger").unwrap();
        let spec = PreviewSpec {
            expected_binary_hash: sha256_file(&fake).unwrap(),
            preview_provider: None,
            prod_env_names: vec!["GEMINI_API_KEY".to_string()],
            binary: fake,
            preview_home: preview_home.clone(),
            port: 0,
            token: "preview-token".to_string(),
            prod_home: prod_home.clone(),
            prod_port: Some(8085),
            prod_token: Some("prod-token".to_string()),
            ledger_source: Some(ledger_source),
            extra_args: Vec::new(),
        };
        let mut handle = spawn_preview(&spec).unwrap();
        assert_ne!(handle.port, 8085);
        let mut options = PreviewVerifyOptions::new();
        options.scratch_repo = Some(scratch.clone());
        verify_preview(&mut handle, &options).await;
        let steps: Vec<(&str, &str)> = handle
            .steps
            .iter()
            .map(|s| (s.name.as_str(), s.status.as_str()))
            .collect();
        assert!(handle.verification_passed(), "{steps:?} {:?}", handle.steps);
        for expected in [
            "ledger_copy",
            "spawn",
            "health",
            "models",
            "completion",
            "kernel_task",
            "sse_attach",
            "sigterm_stop",
        ] {
            assert!(
                steps.iter().any(|(n, s)| *n == expected && *s == "passed"),
                "missing passed step {expected}: {steps:?}"
            );
        }
        // Ledger copied, prod home untouched, proof in preview home.
        assert_eq!(
            std::fs::read(preview_home.join("config/harness/ledger.sqlite3")).unwrap(),
            b"fake-ledger"
        );
        let proof: Value = serde_json::from_slice(
            &std::fs::read(preview_home.join("preview-proof.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(proof["token_matches"], true);
        assert_eq!(proof["argv_has_token"], false, "token never in argv");
        assert_eq!(proof["has_prod_key"], false, "env_clear: no prod keys");
        assert!(proof["xdg_config"]
            .as_str()
            .unwrap()
            .starts_with(preview_home.to_str().unwrap()));
        assert!(
            preview_home.join("providers.toml").exists(),
            "generated preview config"
        );
        assert!(!prod_home.join("preview-proof.json").exists());
        assert!(preview_home.join("preview-proof.json").exists());
        let _ = std::fs::remove_dir_all(&scratch);
    }
}
