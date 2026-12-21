//! Slice 4 accretion registry domain (spec §§4, 5.1–5.2, 7, 9,
//! 11): manifest validation with a closed, versioned capability
//! vocabulary, lifecycle/channel transitions with type-enforced
//! actor surfaces (prod promotion is the operator's, always),
//! provider-candidate / quirk-fixture / promotion-request row
//! shapes, per-task artifact pins, and the self-modification
//! helpers (repo identity, protected paths, brief reference).
//!
//! This module is pure validation + types; persistence and the
//! in-transaction events live in `store.rs`. Nothing here runs
//! an artifact: manifests declare capabilities, existing policy
//! machinery enforces them (spec §2, no sandbox claim).

use crate::model::{AccretionConfig, WorkspaceMode};
use crate::redact::is_secret_key_name;
use crate::sha256::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Component, Path, PathBuf};

/// Capability vocabulary version. Unknown capability strings
/// reject at registration; the vocabulary is closed and
/// versioned like event vocabulary (spec §7.1). Raising this
/// is a spec change, not a manifest edit.
pub const CAPABILITY_VOCAB_VERSION: u32 = 1;

pub const CAPABILITIES: &[&str] = &[
    "fs.read.workspace",
    "fs.write.workspace",
    "fs.read.outside_workspace",
    "fs.write.outside_workspace",
    "process.spawn.argv",
    "process.spawn.shell",
    "network.http",
    "network.listen.loopback",
    "env.read.allowlist",
    "registry.read",
    "registry.propose",
    "provider.probe",
    "view.render",
    "view.command",
    "context.read",
    "context.pack",
    "skill.select",
    "artifact.read",
    "artifact.write",
];

/// Manifest fields that would let an artifact widen its own
/// authority. A skill (or any artifact) carrying one rejects
/// by name (spec §§7.2, 10): skills narrow, never widen; no
/// manifest lowers a tier floor, mints a grant, or names a
/// protected path as allowed.
pub const WIDENING_MANIFEST_FIELDS: &[&str] = &[
    "grants",
    "grant",
    "widen_grants",
    "grant_scope",
    "tier_floor",
    "minimum_tier",
    "lower_tier_floor",
    "protected_paths",
    "allowed_protected_paths",
    "approvals",
    "bypass_approval",
    "approval_bypass",
    "policy",
    "capabilities_widen",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    Tool,
    Skill,
    View,
    Adapter,
    Pack,
}

impl ArtifactKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ArtifactKind::Tool => "tool",
            ArtifactKind::Skill => "skill",
            ArtifactKind::View => "view",
            ArtifactKind::Adapter => "adapter",
            ArtifactKind::Pack => "pack",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tool" => Some(Self::Tool),
            "skill" => Some(Self::Skill),
            "view" => Some(Self::View),
            "adapter" => Some(Self::Adapter),
            "pack" => Some(Self::Pack),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskClass {
    Read,
    Write,
    Process,
    Network,
    External,
    Unknown,
}

impl RiskClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskClass::Read => "read",
            RiskClass::Write => "write",
            RiskClass::Process => "process",
            RiskClass::Network => "network",
            RiskClass::External => "external",
            RiskClass::Unknown => "unknown",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "read" => Some(Self::Read),
            "write" => Some(Self::Write),
            "process" => Some(Self::Process),
            "network" => Some(Self::Network),
            "external" => Some(Self::External),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorKind {
    Agent,
    Oz,
    Import,
}

impl AuthorKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            AuthorKind::Agent => "agent",
            AuthorKind::Oz => "oz",
            AuthorKind::Import => "import",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "agent" => Some(Self::Agent),
            "oz" => Some(Self::Oz),
            "import" => Some(Self::Import),
            _ => None,
        }
    }
}

/// Registry channel / lifecycle state (spec §7.3):
/// `proposed → dev → preview → prod`, `→ rejected`,
/// `→ revoked` from any channel. Rejected and revoked are
/// terminal; rollback is a recorded promotion back to a named
/// prior channel/version, not a lifecycle transition.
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
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "proposed" => Some(Self::Proposed),
            "dev" => Some(Self::Dev),
            "preview" => Some(Self::Preview),
            "prod" => Some(Self::Prod),
            "rejected" => Some(Self::Rejected),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }
    pub fn is_terminal(&self) -> bool {
        matches!(self, Channel::Rejected | Channel::Revoked)
    }
    /// Forward lifecycle transitions only. Rollback
    /// (prod→preview, preview→dev, prod→dev) is deliberately
    /// not in this table: it goes through the rollback path,
    /// which requires the recorded rollback target.
    pub fn can_transition_to(&self, to: Channel) -> bool {
        use Channel::*;
        matches!(
            (self, to),
            (Proposed, Dev)
                | (Proposed, Rejected)
                | (Proposed, Revoked)
                | (Dev, Preview)
                | (Dev, Rejected)
                | (Dev, Revoked)
                | (Preview, Prod)
                | (Preview, Rejected)
                | (Preview, Revoked)
                | (Prod, Revoked)
        )
    }
    /// Rollback moves to a strictly earlier live channel.
    pub fn is_rollback_to(&self, to: Channel) -> bool {
        use Channel::*;
        matches!((self, to), (Prod, Preview) | (Prod, Dev) | (Preview, Dev))
    }
}

/// Who is asking, by surface. Type-enforced (spec §4): prod
/// promotion requires `Operator`; an `Agent` or `View` actor
/// attempting it is an error at the store boundary, not a
/// policy card. Views are clients (slice 3): they never mutate
/// the registry at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorSurface {
    /// oz / the operator surface (cli, operator api token).
    Operator,
    /// A kernel task/run acting for itself.
    Agent,
    /// A representation view session.
    View,
}

impl ActorSurface {
    pub fn as_str(&self) -> &'static str {
        match self {
            ActorSurface::Operator => "operator",
            ActorSurface::Agent => "agent",
            ActorSurface::View => "view",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "operator" | "oz" | "human" => Some(Self::Operator),
            "agent" => Some(Self::Agent),
            "view" => Some(Self::View),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Actor {
    pub surface: ActorSurface,
    pub id: String,
}

impl Actor {
    pub fn operator(id: impl Into<String>) -> Self {
        Self {
            surface: ActorSurface::Operator,
            id: id.into(),
        }
    }
    pub fn agent(id: impl Into<String>) -> Self {
        Self {
            surface: ActorSurface::Agent,
            id: id.into(),
        }
    }
    pub fn view(id: impl Into<String>) -> Self {
        Self {
            surface: ActorSurface::View,
            id: id.into(),
        }
    }
    /// Provenance string recorded on promotions/events,
    /// e.g. `operator:oz`, `agent:run_…`.
    pub fn provenance(&self) -> String {
        format!("{}:{}", self.surface.as_str(), self.id)
    }
}

/// Gate a channel transition by actor surface (spec §4):
/// - prod: operator only, unconditionally.
/// - preview: operator, or agent under recorded `auto_preview`
///   policy (default off).
/// - proposed→dev, rejection: operator or agent (an agent may
///   build/withdraw its own proposal).
/// - revoke: operator or agent (fail-safe direction; recorded
///   with provenance either way).
/// - view: nothing. Views render registry state; they do not
///   own it.
pub fn authorize_transition(
    actor: &Actor,
    from: Channel,
    to: Channel,
    auto_preview: bool,
) -> Result<(), String> {
    if actor.surface == ActorSurface::View {
        return Err(format!(
            "view surface may not mutate the registry ({} -> {} refused); views are clients, promotion is operator/agent surface work",
            from.as_str(),
            to.as_str()
        ));
    }
    if to == Channel::Prod && actor.surface != ActorSurface::Operator {
        return Err(format!(
            "prod promotion is oz's call, unconditionally: {} surface may not promote to prod (spec §4)",
            actor.surface.as_str()
        ));
    }
    if to == Channel::Preview && actor.surface == ActorSurface::Agent && !auto_preview {
        return Err(
            "dev -> preview by an agent requires the recorded auto_preview policy (default off); operator promotion or enabling [accretion] auto_preview is required"
                .to_string(),
        );
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    #[serde(default)]
    pub task: Option<String>,
    #[serde(default)]
    pub run: Option<String>,
    pub author: AuthorKind,
}

/// How a tool artifact executes. Agent-authored tools run as
/// managed processes, never in-process in the daemon
/// (spec §§7.2, 14.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    ManagedProcess,
    InProcess,
}

impl ExecutionMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ExecutionMode::ManagedProcess => "managed_process",
            ExecutionMode::InProcess => "in_process",
        }
    }
}

/// Registry manifest (spec §7.1). The db row is authority; the
/// file in the artifact's worktree is the authoring surface.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub name: String,
    pub kind: ArtifactKind,
    /// Semver; the content hash is identity.
    pub version: String,
    /// `sha256:<64 lowercase hex>` over the artifact payload.
    pub content_hash: String,
    pub provenance: Provenance,
    /// Kernel/api compatibility range, e.g. `>=0.2`, `>=0.2, <1.0`.
    #[serde(default = "default_harness_versions")]
    pub harness_versions: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default = "default_capability_vocab_version")]
    pub capability_vocab_version: u32,
    pub risk: RiskClass,
    /// Kind-specific entrypoint (argv[0]/module/file). Required
    /// for tool/adapter/view; optional for skill/pack.
    #[serde(default)]
    pub entrypoint: Option<String>,
    /// Tool execution declaration. Required for agent-authored
    /// tools, and must be `managed_process` for them.
    #[serde(default)]
    pub execution: Option<ExecutionMode>,
    /// Verification command/artifact reference.
    #[serde(default)]
    pub tests: Option<String>,
    /// Declared dependencies (spec §10 supply chain).
    #[serde(default)]
    pub dependencies: Vec<String>,
    /// Skill only: tool allowlist. Narrows, never widens; must
    /// be a subset of the tools available to the task.
    #[serde(default)]
    pub tool_allowlist: Vec<String>,
    /// Skill/pack only: instruction/context text reference or
    /// inline text. Context is untrusted input to policy.
    #[serde(default)]
    pub instructions: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

fn default_harness_versions() -> String {
    ">=0.1".to_string()
}
fn default_capability_vocab_version() -> u32 {
    CAPABILITY_VOCAB_VERSION
}

/// Parse a manifest from JSON, rejecting widening fields by
/// name before serde's unknown-field error can blur which
/// field attempted the widening.
pub fn parse_manifest_json(value: &Value) -> Result<Manifest, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "manifest must be a JSON object".to_string())?;
    for field in WIDENING_MANIFEST_FIELDS {
        if obj.contains_key(*field) {
            return Err(format!(
                "manifest field '{field}' rejected: artifacts narrow, never widen — no manifest mints grants, lowers tier floors, or names protected paths as allowed (spec §§7.2, 10)"
            ));
        }
    }
    reject_secret_shaped(value, "manifest")?;
    serde_json::from_value(value.clone()).map_err(|e| format!("manifest invalid: {e}"))
}

pub fn valid_artifact_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .map(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            .unwrap_or(false)
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// Strict semver core with optional prerelease/build:
/// `MAJOR.MINOR.PATCH[-pre][+build]`, numeric, no leading
/// zeroes in the core.
pub fn parse_semver(version: &str) -> Option<(u64, u64, u64)> {
    let (core, _rest) = match version.split_once(['-', '+']) {
        Some((core, rest)) => {
            if rest.is_empty()
                || !rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
            {
                return None;
            }
            (core, rest)
        }
        None => (version, ""),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut nums = [0u64; 3];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty()
            || !part.chars().all(|c| c.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return None;
        }
        nums[i] = part.parse().ok()?;
    }
    Some((nums[0], nums[1], nums[2]))
}

fn parse_version_loose(version: &str) -> Option<(u64, u64, u64)> {
    let parts: Vec<&str> = version.trim().split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let mut nums = [0u64; 3];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        nums[i] = part.parse().ok()?;
    }
    Some((nums[0], nums[1], nums[2]))
}

/// Validate a `harness_versions` range: comma-separated
/// clauses `>=x.y[.z]`, `<=`, `>`, `<`, `=`.
pub fn valid_harness_version_range(range: &str) -> bool {
    !range.trim().is_empty()
        && range.split(',').all(|clause| {
            let clause = clause.trim();
            let version = clause
                .strip_prefix(">=")
                .or_else(|| clause.strip_prefix("<="))
                .or_else(|| clause.strip_prefix('>'))
                .or_else(|| clause.strip_prefix('<'))
                .or_else(|| clause.strip_prefix('='));
            match version {
                Some(v) => parse_version_loose(v).is_some(),
                None => false,
            }
        })
}

pub fn harness_version_satisfies(range: &str, version: &str) -> bool {
    let Some(actual) = parse_version_loose(version) else {
        return false;
    };
    if !valid_harness_version_range(range) {
        return false;
    }
    range.split(',').all(|clause| {
        let clause = clause.trim();
        for (op, v) in [
            (">=", clause.strip_prefix(">=")),
            ("<=", clause.strip_prefix("<=")),
            (">", clause.strip_prefix('>')),
            ("<", clause.strip_prefix('<')),
            ("=", clause.strip_prefix('=')),
        ] {
            if let Some(v) = v {
                let Some(want) = parse_version_loose(v) else {
                    return false;
                };
                return match op {
                    ">=" => actual >= want,
                    "<=" => actual <= want,
                    ">" => actual > want,
                    "<" => actual < want,
                    _ => actual == want,
                };
            }
        }
        false
    })
}

pub fn valid_content_hash(hash: &str) -> bool {
    match hash.strip_prefix("sha256:") {
        Some(hex) => {
            hex.len() == 64
                && hex
                    .chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        }
        None => false,
    }
}

/// Content hash is identity: payload bytes must hash to the
/// manifest's declared `content_hash`, or registration/run
/// refuses (spec §7.1, §14.9).
pub fn verify_content_hash(manifest: &Manifest, payload: &[u8]) -> Result<(), String> {
    let actual = format!("sha256:{}", sha256_hex(payload));
    if actual != manifest.content_hash {
        return Err(format!(
            "content hash mismatch for {} {} {}: manifest declares {}, payload hashes to {}",
            manifest.kind.as_str(),
            manifest.name,
            manifest.version,
            manifest.content_hash,
            actual
        ));
    }
    Ok(())
}

fn env_var_name_shaped(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .chars()
            .next()
            .map(|c| c.is_ascii_uppercase() || c == '_')
            .unwrap_or(false)
        && value
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// Secret-shaped value scan (spec §§4, 10): manifests, briefs,
/// promotion requests, and probe artifacts carry env names and
/// aliases only. A secret-shaped value rejects outright —
/// redaction is for logs, registration refuses.
pub fn reject_secret_shaped(value: &Value, what: &str) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            for (key, v) in map {
                // Env-var *names* are the sanctioned shape:
                // `key_env = "GEMINI_API_KEY"` names where the
                // operator placed the value, never the value.
                let key_lower = key.to_ascii_lowercase();
                let names_env = key_lower.ends_with("_env")
                    || key_lower.ends_with("_env_var")
                    || key_lower == "env_var"
                    || key_lower == "key_env_name";
                if let Value::String(s) = v {
                    if names_env && env_var_name_shaped(s) {
                        continue;
                    }
                    if is_secret_key_name(key) && !s.trim().is_empty() {
                        return Err(format!(
                            "{what} field '{key}' rejected: secret-shaped values never enter manifests/artifacts; name the env var instead (e.g. key_env)"
                        ));
                    }
                }
                reject_secret_shaped(v, what)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                reject_secret_shaped(item, what)?;
            }
            Ok(())
        }
        Value::String(s) => {
            if secret_shaped_string(s) {
                return Err(format!(
                    "{what} rejected: a value is secret-shaped (provider key / token / private-key shape); env names and aliases only"
                ));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn secret_shaped_string(s: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sk-ant-",
        "sk-proj-",
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "AKIA",
        "xoxb-",
        "xoxp-",
        "AIza",
        "-----BEGIN",
    ];
    // Prefix must start a token: `sk-` inside `task-2` is an id,
    // not a key. Preceded by an alphanumeric = mid-word, skip.
    for prefix in PREFIXES {
        let mut from = 0;
        while let Some(pos) = s[from..].find(prefix) {
            let at = from + pos;
            let boundary = at == 0
                || !s[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric());
            if boundary {
                return true;
            }
            from = at + prefix.len();
        }
    }
    // `api_key = <value>` / `password: <value>` assignment
    // shapes with a non-trivial value.
    let lower = s.to_ascii_lowercase();
    for needle in [
        "api_key",
        "api-key",
        "apikey",
        "secret",
        "password",
        "passwd",
        "access_token",
        "auth_token",
        "private_key",
    ] {
        let mut search_from = 0;
        while let Some(pos) = lower[search_from..].find(needle) {
            let after = &lower[search_from + pos + needle.len()..];
            let after = after.trim_start();
            if let Some(rest) = after.strip_prefix('=').or_else(|| after.strip_prefix(':')) {
                let value = rest.trim_start().trim_matches(['"', '\'']);
                let token: String = value
                    .chars()
                    .take_while(|c| !c.is_whitespace() && !matches!(c, '"' | '\'' | ',' | ';'))
                    .collect();
                // Env names and placeholders are not values.
                if token.len() >= 8
                    && !env_var_name_shaped(&token)
                    && !token.starts_with('<')
                    && !token.starts_with("${")
                {
                    return true;
                }
            }
            search_from += pos + needle.len();
        }
    }
    // Bearer tokens.
    if let Some(pos) = lower.find("bearer ") {
        let token: String = s[pos + 7..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .collect();
        if token.len() >= 16 {
            return true;
        }
    }
    false
}

/// Full manifest validation. `payload`, when present, is
/// hash-verified. Skill allowlist *subset* checking needs the
/// available-tool universe and lives in
/// `validate_skill_allowlist` (the store supplies builtins +
/// registered tools).
pub fn validate_manifest(manifest: &Manifest, payload: Option<&[u8]>) -> Result<(), String> {
    if !valid_artifact_name(&manifest.name) {
        return Err(format!(
            "manifest name '{}' invalid: lowercase alphanumerics, '.', '_', '-', max 64 chars, starting alphanumeric",
            manifest.name
        ));
    }
    if parse_semver(&manifest.version).is_none() {
        return Err(format!(
            "manifest version '{}' is not semver (MAJOR.MINOR.PATCH[-pre][+build])",
            manifest.version
        ));
    }
    if !valid_content_hash(&manifest.content_hash) {
        return Err(format!(
            "manifest content_hash '{}' invalid: expected sha256:<64 lowercase hex>",
            manifest.content_hash
        ));
    }
    if let Some(payload) = payload {
        verify_content_hash(manifest, payload)?;
    }
    if !valid_harness_version_range(&manifest.harness_versions) {
        return Err(format!(
            "manifest harness_versions '{}' invalid: comma-separated >=,<=,>,<,= clauses over x.y[.z]",
            manifest.harness_versions
        ));
    }
    if manifest.capability_vocab_version == 0
        || manifest.capability_vocab_version > CAPABILITY_VOCAB_VERSION
    {
        return Err(format!(
            "manifest capability_vocab_version {} unsupported (this kernel speaks v{}); unknown vocabulary rejects, it does not degrade",
            manifest.capability_vocab_version, CAPABILITY_VOCAB_VERSION
        ));
    }
    for capability in &manifest.capabilities {
        if !CAPABILITIES.contains(&capability.as_str()) {
            return Err(format!(
                "unknown capability '{capability}': the capability vocabulary is closed (v{CAPABILITY_VOCAB_VERSION}: {})",
                CAPABILITIES.join(", ")
            ));
        }
    }
    // Name collisions: registry tools may never shadow
    // builtins or kernel-reserved names (spec §7.2, the
    // slice-1 mcp collision lesson applied to ourselves).
    if manifest.kind == ArtifactKind::Tool
        && tools::path_safety::is_reserved_tool_name(&manifest.name)
    {
        return Err(format!(
            "tool name '{}' collides with a builtin/reserved tool name; registration refused",
            manifest.name
        ));
    }
    match manifest.kind {
        ArtifactKind::Tool | ArtifactKind::Adapter | ArtifactKind::View => {
            match manifest.entrypoint.as_deref() {
                Some(entry) if !entry.trim().is_empty() => {}
                _ => {
                    return Err(format!(
                        "{} manifest '{}' requires a non-empty entrypoint",
                        manifest.kind.as_str(),
                        manifest.name
                    ))
                }
            }
        }
        ArtifactKind::Skill | ArtifactKind::Pack => {}
    }
    if manifest.kind == ArtifactKind::Tool && manifest.provenance.author == AuthorKind::Agent {
        match manifest.execution {
            Some(ExecutionMode::ManagedProcess) => {}
            Some(ExecutionMode::InProcess) => {
                return Err(format!(
                    "agent-authored tool '{}' declares in_process execution: agent-authored code never runs in-process in the daemon; declare managed_process (spec §§7.2, 14.4)",
                    manifest.name
                ));
            }
            None => {
                return Err(format!(
                    "agent-authored tool '{}' must declare its execution mode; managed_process is required (in_process is rejected for agent authors)",
                    manifest.name
                ));
            }
        }
    }
    if manifest.kind == ArtifactKind::Skill {
        for tool in &manifest.tool_allowlist {
            if tool.trim().is_empty() {
                return Err(format!(
                    "skill '{}' tool_allowlist contains an empty tool name",
                    manifest.name
                ));
            }
        }
        // A skill grants nothing (spec §7.2): process/network
        // capabilities on a skill are a widening attempt in
        // capability clothing.
        for capability in &manifest.capabilities {
            if capability.starts_with("process.")
                || capability.starts_with("network.")
                || capability.starts_with("fs.write")
                || capability == "registry.propose"
                || capability == "provider.probe"
            {
                return Err(format!(
                    "skill '{}' declares capability '{capability}': skills shape context and narrow tools, they grant nothing",
                    manifest.name
                ));
            }
        }
    } else if !manifest.tool_allowlist.is_empty() {
        return Err(format!(
            "{} manifest '{}' carries tool_allowlist; only skills narrow tool sets",
            manifest.kind.as_str(),
            manifest.name
        ));
    }
    // Secret scan over the serialized manifest as a whole, so
    // no field is exempt by construction.
    let serialized =
        serde_json::to_value(manifest).map_err(|e| format!("manifest does not serialize: {e}"))?;
    reject_secret_shaped(&serialized, "manifest")?;
    Ok(())
}

/// Skill allowlist must be a subset of the tools actually
/// available (builtins + registered). Naming a tool that does
/// not exist — or that the task cannot use — is not narrowing.
pub fn validate_skill_allowlist(
    manifest: &Manifest,
    available_tools: &[String],
) -> Result<(), String> {
    if manifest.kind != ArtifactKind::Skill {
        return Ok(());
    }
    for tool in &manifest.tool_allowlist {
        if !available_tools.iter().any(|t| t == tool) {
            return Err(format!(
                "skill '{}' tool_allowlist names '{tool}', which is not an available tool; an allowlist narrows the available set, it cannot invent or widen it",
                manifest.name
            ));
        }
    }
    Ok(())
}

// ---- registry row shapes (store persistence, spec §11) ----

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistryArtifactRow {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub version: String,
    pub content_hash: String,
    pub manifest: Manifest,
    pub channel: String,
    pub provenance_task_id: Option<String>,
    pub provenance_run_id: Option<String>,
    pub author: String,
    pub risk: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub revoked_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegistryPromotionRow {
    pub id: String,
    pub artifact_id: String,
    pub from_channel: String,
    pub to_channel: String,
    /// Actor provenance, e.g. `operator:oz`.
    pub actor: String,
    pub actor_surface: String,
    pub evidence_artifact_id: Option<String>,
    /// Recorded before the promotion executed (spec §4):
    /// prior version/channel the rollback returns to.
    pub rollback_target: Value,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderCandidateState {
    Candidate,
    Probing,
    Probed,
    Preview,
    Prod,
    Rejected,
}

impl ProviderCandidateState {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProviderCandidateState::Candidate => "candidate",
            ProviderCandidateState::Probing => "probing",
            ProviderCandidateState::Probed => "probed",
            ProviderCandidateState::Preview => "preview",
            ProviderCandidateState::Prod => "prod",
            ProviderCandidateState::Rejected => "rejected",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "candidate" => Some(Self::Candidate),
            "probing" => Some(Self::Probing),
            "probed" => Some(Self::Probed),
            "preview" => Some(Self::Preview),
            "prod" => Some(Self::Prod),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
    /// `candidate → probing → probed → preview → prod`, or
    /// `→ rejected` (spec §6.1). Re-probing from probed and
    /// resetting a failed probe to candidate are the only
    /// backward edges; prod is reached only from preview.
    pub fn can_transition_to(&self, to: ProviderCandidateState) -> bool {
        use ProviderCandidateState::*;
        matches!(
            (self, to),
            (Candidate, Probing)
                | (Candidate, Rejected)
                | (Probing, Probed)
                | (Probing, Candidate)
                | (Probing, Rejected)
                | (Probed, Probing)
                | (Probed, Preview)
                | (Probed, Rejected)
                | (Preview, Prod)
                | (Preview, Rejected)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderCandidateRow {
    pub entry_name: String,
    /// Pool entry definition (name, protocol, base url,
    /// env-var *names* only — never key values).
    pub definition: Value,
    pub state: String,
    pub probe_artifact_ids: Vec<String>,
    pub tier: Option<String>,
    pub tier_evidence_artifact_id: Option<String>,
    pub rejection_reason: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Validate a provider candidate definition (spec §6.1): the
/// operator places keys by env-var name; an agent proposes the
/// definition and never handles a value.
pub fn validate_provider_candidate_definition(
    entry_name: &str,
    definition: &Value,
) -> Result<(), String> {
    if !valid_artifact_name(entry_name) {
        return Err(format!(
            "provider candidate entry_name '{entry_name}' invalid"
        ));
    }
    let obj = definition
        .as_object()
        .ok_or_else(|| "provider candidate definition must be a JSON object".to_string())?;
    reject_secret_shaped(definition, "provider candidate definition")?;
    for key in ["protocol", "base_url"] {
        match obj.get(key).and_then(|v| v.as_str()) {
            Some(s) if !s.trim().is_empty() => {}
            _ => {
                return Err(format!(
                    "provider candidate '{entry_name}' definition requires non-empty '{key}'"
                ))
            }
        }
    }
    if let Some(name) = obj.get("name").and_then(|v| v.as_str()) {
        if name != entry_name {
            return Err(format!(
                "provider candidate definition name '{name}' does not match entry_name '{entry_name}'"
            ));
        }
    }
    // Every env-name field, every spelling (`key_env`,
    // `api_key_env`, `api_key_envs`, `account_id_env`, any
    // `*_env` / `*_envs` / `*_env_var`), at any nesting depth:
    // one shared validator, no spelling rides through as a
    // plain definition field (review medium).
    fn validate_env_fields(entry_name: &str, value: &Value) -> Result<(), String> {
        match value {
            Value::Object(map) => {
                for (key, v) in map {
                    let lower = key.to_ascii_lowercase();
                    let plural = lower.ends_with("_envs");
                    let singular = lower.ends_with("_env")
                        || lower.ends_with("_env_var")
                        || lower == "env_var"
                        || lower == "key_env_name";
                    if plural {
                        match v.as_array() {
                            Some(items)
                                if items.iter().all(|item| {
                                    item.as_str().is_some_and(env_var_name_shaped)
                                }) => {}
                            _ => {
                                return Err(format!(
                                    "provider candidate '{entry_name}' {key} must be an array of env-var names (UPPER_SNAKE), never key values"
                                ))
                            }
                        }
                    } else if singular {
                        match v.as_str() {
                            Some(s) if env_var_name_shaped(s) => {}
                            _ => {
                                return Err(format!(
                                    "provider candidate '{entry_name}' {key} must be an env-var name (UPPER_SNAKE), never a key value"
                                ))
                            }
                        }
                    } else {
                        validate_env_fields(entry_name, v)?;
                    }
                }
                Ok(())
            }
            Value::Array(items) => {
                for item in items {
                    validate_env_fields(entry_name, item)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    validate_env_fields(entry_name, definition)?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuirkFixtureRow {
    pub id: String,
    pub provider: String,
    pub name: String,
    pub fixture_artifact_id: Option<String>,
    pub fix_commit: Option<String>,
    /// Field/shape, observed failure, redacted exchange ref.
    pub detail: Value,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PromotionRequestRow {
    pub id: String,
    pub task_id: Option<String>,
    /// `deploy` | `artifact` | `provider`.
    pub kind: String,
    pub artifact_id: Option<String>,
    pub provider_entry_name: Option<String>,
    pub target_channel: Option<String>,
    /// Gate evidence (spec §5.3): build/tests/lint/review/
    /// migration/quirk results as recorded by the gates.
    pub gates: Value,
    pub rollback_target: Value,
    /// `pending` | `approved` | `rejected`.
    pub state: String,
    pub requested_by: String,
    pub decided_by: Option<String>,
    pub decided_at_ms: Option<i64>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskArtifactPinRow {
    pub task_id: String,
    pub artifact_id: String,
    pub kind: String,
    pub name: String,
    /// Exact version pinned at task creation (spec §7.3):
    /// upgrades apply to new tasks, never silently mid-run.
    pub version: String,
    pub pinned_at_ms: i64,
}

/// One pin that no longer resolves to a runnable artifact.
/// Revocation is immediate: a run pinning a revoked version
/// cards/fails honestly at next use, never silently swaps.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PinViolation {
    pub kind: String,
    pub name: String,
    pub version: String,
    /// `revoked` | `rejected` | `missing`.
    pub problem: String,
}

// ---- self-modification helpers (spec §5.1–5.2) ----

/// Normalize a git remote url to a canonical identity:
/// `host/owner/repo`, lowercased, scheme/user/port/`.git`
/// stripped, scp-like `git@host:owner/repo` unfolded. A clone
/// under a different path or spelling is still recognized as
/// self; a fork without the registered remote is not.
pub fn normalize_remote_url(url: &str) -> String {
    let url = url.trim().trim_end_matches('/');
    let rest = if let Some((_, after)) = url.split_once("://") {
        after
    } else if let Some((user_host, path)) = url.split_once(':') {
        // scp-like git@github.com:owner/repo (no scheme).
        if !user_host.contains('/') {
            let host = user_host.rsplit('@').next().unwrap_or(user_host);
            return finish_remote_identity(host, path);
        }
        url
    } else {
        url
    };
    // scheme form: [user@]host[:port]/path
    let (host_port, path) = match rest.split_once('/') {
        Some((h, p)) => (h, p),
        None => (rest, ""),
    };
    let host = host_port
        .rsplit('@')
        .next()
        .unwrap_or(host_port)
        .split(':')
        .next()
        .unwrap_or(host_port);
    finish_remote_identity(host, path)
}

fn finish_remote_identity(host: &str, path: &str) -> String {
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    format!(
        "{}/{}",
        host.to_ascii_lowercase(),
        path.to_ascii_lowercase()
    )
}

/// Read `remote.origin.url` for a repo path, if any. Identity
/// detection only; failure means "not recognizably self",
/// never an error that blocks an ordinary task.
pub fn repo_remote_url(repo_path: &Path) -> Option<String> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(["config", "--get", "remote.origin.url"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let url = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if url.is_empty() {
        None
    } else {
        Some(url)
    }
}

/// True when the repo resolves to the registered harness
/// identity (canonical remote or registered repo key).
pub fn is_harness_repo(
    remote_url: Option<&str>,
    repo_key: Option<&str>,
    config: &AccretionConfig,
) -> bool {
    if let (Some(remote), Some(registered)) = (remote_url, config.harness_repo_remote.as_deref()) {
        if normalize_remote_url(remote) == normalize_remote_url(registered) {
            return true;
        }
    }
    if let (Some(key), Some(registered)) = (repo_key, config.harness_repo_key.as_deref()) {
        if !key.is_empty() && key == registered {
            return true;
        }
    }
    false
}

/// `source_kind` derivation (spec §5.1): derived by the
/// kernel, never asserted by the client. A self-task records
/// `self_modification` whatever the client claimed; anything
/// else keeps the client's provenance kind.
pub fn derive_source_kind(
    client_source_kind: &str,
    remote_url: Option<&str>,
    repo_key: Option<&str>,
    config: &AccretionConfig,
) -> String {
    if is_harness_repo(remote_url, repo_key, config) {
        "self_modification".to_string()
    } else {
        client_source_kind.to_string()
    }
}

/// Existing-checkout mode is refused for self-tasks: worktree
/// only, no checkout grant can cover the live checkout.
pub fn check_self_task_mode(is_self: bool, mode: WorkspaceMode) -> Result<(), String> {
    if is_self && mode != WorkspaceMode::Worktree {
        return Err(format!(
            "self-modification tasks run in a worktree only; workspace_mode '{}' is refused for the harness repo (the live deployment is a protected path, spec §§4, 5.1)",
            mode.as_str()
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BriefReferenceCheck {
    pub has_spec_or_defect_reference: bool,
    pub matched: Option<String>,
    /// No reference: creation cards for oz to confirm scope
    /// (discussion-first, mechanized).
    pub needs_card: bool,
}

/// A self-task brief must name the slice/spec it implements or
/// the defect it fixes (spec §5.1). Explicit markers only —
/// the word "fix" in passing is not a defect reference.
pub fn check_brief_reference(title: Option<&str>, prompt: &str) -> BriefReferenceCheck {
    let text = format!("{} {}", title.unwrap_or(""), prompt).to_ascii_lowercase();
    for marker in [
        "spec:", "spec ", "slice ", "slice-", "defect:", "defect ", "bug:", "bug ", ".md",
        "issue #", "issue:",
    ] {
        if text.contains(marker) {
            return BriefReferenceCheck {
                has_spec_or_defect_reference: true,
                matched: Some(marker.trim().to_string()),
                needs_card: false,
            };
        }
    }
    BriefReferenceCheck {
        has_spec_or_defect_reference: false,
        matched: None,
        needs_card: true,
    }
}

/// Lexical path normalization for protected-path checks:
/// `.` dropped, `..` folded where possible, no filesystem
/// access (the protected path may not exist on this box).
pub fn normalize_path_lexically(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// True when `path` is a protected path or under one. The
/// live deployment (binary, checkout, unit, providers.toml,
/// env, state home, ledger, kernel db) is never writable by a
/// kernel task; policy denies outright, it does not card.
pub fn is_protected_path(path: &Path, protected: &[PathBuf]) -> bool {
    let normalized = normalize_path_lexically(path);
    protected.iter().any(|root| {
        let root = normalize_path_lexically(root);
        !root.as_os_str().is_empty() && (normalized == root || normalized.starts_with(&root))
    })
}

/// The protected root a path falls under, for denial reasons.
pub fn protected_path_root<'a>(path: &Path, protected: &'a [PathBuf]) -> Option<&'a PathBuf> {
    let normalized = normalize_path_lexically(path);
    protected.iter().find(|root| {
        let root = normalize_path_lexically(root);
        !root.as_os_str().is_empty() && (normalized == root || normalized.starts_with(&root))
    })
}
