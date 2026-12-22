//! Provider candidate lifecycle (slice 4 spec §6.1).
//!
//! A candidate is a pool-entry *definition* that starts disabled:
//! present in config/registry, absent from rotation, invisible to
//! tasks. Keys arrive by env-var name only — the definition type has
//! no field that can hold a key value, unknown/literal-key fields are
//! rejected at parse time, and secret-shaped values in any field are
//! rejected at validation time. An agent may propose a definition and
//! run probes; it never handles the value.

use crate::config::{CapabilityTier, PoolEntry};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

/// Who performed a lifecycle transition. Provenance is recorded on
/// every transition; prod promotion requires `Oz` (spec §4: prod is
/// oz's call, unconditionally).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionActorKind {
    Oz,
    Agent,
    Policy,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitionActor {
    pub kind: TransitionActorKind,
    pub name: String,
}

impl TransitionActor {
    pub fn oz(name: impl Into<String>) -> Self {
        Self {
            kind: TransitionActorKind::Oz,
            name: name.into(),
        }
    }
    pub fn agent(name: impl Into<String>) -> Self {
        Self {
            kind: TransitionActorKind::Agent,
            name: name.into(),
        }
    }
    pub fn policy(name: impl Into<String>) -> Self {
        Self {
            kind: TransitionActorKind::Policy,
            name: name.into(),
        }
    }
    pub fn system(name: impl Into<String>) -> Self {
        Self {
            kind: TransitionActorKind::System,
            name: name.into(),
        }
    }
}

/// Candidate lifecycle states (spec §6.1):
/// `candidate → probing → probed → preview → prod`, or `→ rejected`
/// with reasons recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateState {
    Candidate,
    Probing,
    Probed,
    Preview,
    Prod,
    Rejected,
}

impl CandidateState {
    pub fn as_str(self) -> &'static str {
        match self {
            CandidateState::Candidate => "candidate",
            CandidateState::Probing => "probing",
            CandidateState::Probed => "probed",
            CandidateState::Preview => "preview",
            CandidateState::Prod => "prod",
            CandidateState::Rejected => "rejected",
        }
    }

    /// Only `prod` joins rotation. Every other state — including a
    /// fully probed candidate — is disabled and absent from rotation.
    pub fn in_rotation(self) -> bool {
        matches!(self, CandidateState::Prod)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateTransition {
    pub from: CandidateState,
    pub to: CandidateState,
    pub actor: TransitionActor,
    pub reason: String,
    pub at_unix: i64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CandidateError {
    #[error("invalid candidate definition: {0}")]
    InvalidDefinition(String),
    #[error("secret-shaped value rejected in field '{field}': candidates carry env-var names only, never key values")]
    SecretShapedValue { field: String },
    #[error("literal secret field '{field}' rejected: use an env-var name field (api_key_env / account_id_env) instead")]
    LiteralSecretField { field: String },
    #[error("illegal candidate transition {from} -> {to}: {reason}")]
    IllegalTransition {
        from: &'static str,
        to: &'static str,
        reason: String,
    },
    #[error("prod promotion requires oz; actor kind {0:?} cannot promote to prod")]
    ProdRequiresOz(TransitionActorKind),
}

/// Field names that would carry a literal secret (or a literal
/// account id, which the spec also routes through an env name).
/// Matched case-insensitively, ignoring `-`/`_` differences.
const FORBIDDEN_LITERAL_FIELDS: &[&str] = &[
    "api_key",
    "api_keys",
    "apikey",
    "key",
    "keys",
    "secret",
    "client_secret",
    "token",
    "access_token",
    "auth_token",
    "refresh_token",
    "password",
    "passwd",
    "private_key",
    "authorization",
    "account_id",
    "extra_headers",
    "headers",
];

fn normalized_field_name(name: &str) -> String {
    name.to_lowercase().replace('-', "_")
}

/// Does this string look like a credential value rather than a name,
/// url, or label? Conservative shape check: well-known key prefixes,
/// bearer/basic auth blobs, and long unbroken high-entropy-looking
/// tokens. Env-var names (`GEMINI_API_KEY`) and urls do not match.
pub fn looks_like_secret_value(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return false;
    }
    let lower = v.to_lowercase();
    for prefix in [
        "sk-ant-",
        "sk-proj-",
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "aiza",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "bearer ",
        "basic ",
        "-----begin",
    ] {
        if lower.starts_with(prefix) && v.len() > prefix.len() + 4 {
            return true;
        }
    }
    // Long unbroken token with mixed character classes: a key value
    // pasted where a name belongs. Env names are all-caps + digits +
    // underscore; urls contain `://`; model ids contain `-`/`/`/`.`
    // but are short. Require length + at least three classes.
    if v.len() >= 32
        && !v.contains("://")
        && !v.contains(char::is_whitespace)
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '/' | '='))
    {
        let has_lower = v.chars().any(|c| c.is_ascii_lowercase());
        let has_upper = v.chars().any(|c| c.is_ascii_uppercase());
        let has_digit = v.chars().any(|c| c.is_ascii_digit());
        let classes = [has_lower, has_upper, has_digit]
            .iter()
            .filter(|b| **b)
            .count();
        // An all-caps env name has one class; a pasted key has 2-3.
        if classes >= 2 && !(has_upper && has_digit && !has_lower) {
            return true;
        }
    }
    false
}

/// A valid env-var *name*: `^[A-Z_][A-Z0-9_]*$`, bounded length.
pub fn is_env_var_name(value: &str) -> bool {
    let v = value.trim();
    !v.is_empty()
        && v.len() <= 128
        && v.chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
        && v.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn validate_env_name(field: &str, value: &str) -> Result<(), CandidateError> {
    if looks_like_secret_value(value) {
        return Err(CandidateError::SecretShapedValue {
            field: field.to_string(),
        });
    }
    if !is_env_var_name(value) {
        return Err(CandidateError::InvalidDefinition(format!(
            "field '{field}' must be an env-var name (^[A-Z_][A-Z0-9_]*$), got a value that is not one"
        )));
    }
    Ok(())
}

fn validate_plain_field(field: &str, value: &str) -> Result<(), CandidateError> {
    if looks_like_secret_value(value) {
        return Err(CandidateError::SecretShapedValue {
            field: field.to_string(),
        });
    }
    Ok(())
}

/// Env names a candidate may never reference: harness/system
/// credentials and well-known live-provider keys. Referencing one
/// would let a probe send an existing secret to a candidate-chosen
/// host (H5 exfil shape). Candidate key envs must instead be
/// candidate-scoped: `<CANDIDATE_SLUG>_API_KEY` (or `_KEY`), and
/// account envs `<CANDIDATE_SLUG>_ACCOUNT_ID`.
pub const SYSTEM_ENV_DENYLIST: &[&str] = &[
    "HARNESS_API_TOKEN",
    "HARNESS_TOKEN",
    "HARNESS_HOME",
    "HARNESS_PORT",
    "HOME",
    "PATH",
    "USER",
    "LOGNAME",
    "SHELL",
    "PWD",
    "OLDPWD",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GCP_SERVICE_ACCOUNT_KEY",
    "AZURE_CLIENT_SECRET",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENROUTER_API_KEY",
    "GROQ_API_KEY",
    "CLOUDFLARE_API_KEY",
    "CLOUDFLARE_API_TOKEN",
    "CF_API_KEY",
    "MISTRAL_API_KEY",
    "COHERE_API_KEY",
    "TOGETHER_API_KEY",
    "FIREWORKS_API_KEY",
    "DEEPSEEK_API_KEY",
    "XAI_API_KEY",
    "PERPLEXITY_API_KEY",
    "HUGGINGFACE_API_KEY",
    "HF_TOKEN",
    "SSH_AUTH_SOCK",
    "DATABASE_URL",
    "REDIS_URL",
];

pub fn candidate_env_prefix(name: &str) -> String {
    name.trim().to_ascii_uppercase().replace(['-', '.'], "_")
}

fn validate_candidate_env(
    field: &str,
    candidate_name: &str,
    env: &str,
    account: bool,
) -> Result<(), CandidateError> {
    validate_env_name(field, env)?;
    if SYSTEM_ENV_DENYLIST.contains(&env) || env.starts_with("HARNESS_") {
        return Err(CandidateError::InvalidDefinition(format!(
            "field '{field}' names a system/harness/live-provider env var ({env}); candidates must use a candidate-scoped env name the operator places for this candidate only"
        )));
    }
    let prefix = format!("{}_", candidate_env_prefix(candidate_name));
    let suffix_ok = if account {
        env.ends_with("_ACCOUNT_ID")
    } else {
        env.ends_with("_API_KEY") || env.ends_with("_KEY")
    };
    if !env.starts_with(&prefix) || !suffix_ok || env.len() <= prefix.len() {
        let want = if account {
            "<CANDIDATE>_ACCOUNT_ID"
        } else {
            "<CANDIDATE>_API_KEY"
        };
        return Err(CandidateError::InvalidDefinition(format!(
            "field '{field}' must be candidate-scoped ({want} for candidate '{candidate_name}'); reusing another provider's or the system's env name is refused"
        )));
    }
    Ok(())
}

/// Cross-check a candidate against the live pool: name collision
/// and env-name reuse against pool entries are refused (H5).
/// `pool` is (entry_name, env_names) pairs from live config.
pub fn validate_candidate_against_pool(
    definition: &ProviderCandidateDefinition,
    pool: &[(String, Vec<String>)],
) -> Result<(), CandidateError> {
    definition.validate()?;
    for (entry_name, env_names) in pool {
        if entry_name.eq_ignore_ascii_case(&definition.name) {
            return Err(CandidateError::InvalidDefinition(format!(
                "candidate name '{}' collides with live pool entry '{entry_name}'; candidates never shadow a live entry",
                definition.name
            )));
        }
        for env in definition.env_var_names() {
            if env_names.iter().any(|e| e == &env) {
                return Err(CandidateError::InvalidDefinition(format!(
                    "candidate env var {env} is already used by live pool entry '{entry_name}'; a candidate gets its own scoped env name"
                )));
            }
        }
    }
    Ok(())
}

fn host_is_private_or_metadata(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h.ends_with(".home")
        || h.ends_with(".lan")
        || h == "metadata.google.internal"
        || h == "metadata"
    {
        return true;
    }
    // Non-canonical numeric hosts (decimal/octal/hex ip spellings)
    // are an ssrf spelling trick; refuse anything all-numeric that
    // is not a canonical dotted quad, and hex forms outright.
    if h.starts_with("0x")
        || (h.chars().all(|c| c.is_ascii_digit() || c == '.')
            && h.parse::<std::net::Ipv4Addr>().is_err())
    {
        return true;
    }
    if let Ok(ip) = h.parse::<std::net::IpAddr>() {
        return match ip {
            std::net::IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || o[0] == 0
                    || o[0] >= 240
                    || (o[0] == 100 && (64..128).contains(&o[1]))
                    || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                    || (o[0] == 192 && o[1] == 0 && o[2] == 0)
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_unspecified()
                    || v6.is_multicast()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_private() || v4.is_loopback() || v4.is_link_local())
            }
        };
    }
    false
}

fn host_is_loopback(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    h == "localhost"
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Minimal percent-decoding for url component checks:
/// `%61pi_key` must read as `api_key` before any name check.
/// Invalid escapes pass through unchanged (they then fail the
/// shape checks on their literal form, never silently decode).
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && (bytes[i + 1] as char).is_ascii_hexdigit()
            && (bytes[i + 2] as char).is_ascii_hexdigit()
        {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("0");
            out.push(u8::from_str_radix(hex, 16).unwrap_or(b'%'));
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Validate a candidate base_url destination (H5): https only
/// (plain http solely for a loopback ollama), no userinfo, no
/// fragment, no secret-shaped query, no private/metadata host.
/// The `{account_id}` placeholder may appear only as a full path
/// segment and only when an account env is named, so an arbitrary
/// env value can never be substituted into a url.
pub fn validate_candidate_base_url(
    protocol: &str,
    base_url: &str,
    has_account_env: bool,
) -> Result<(), CandidateError> {
    let url = base_url.trim();
    let (scheme, rest) = url.split_once("://").ok_or_else(|| {
        CandidateError::InvalidDefinition("base_url must be an https url".to_string())
    })?;
    if url.contains('#') {
        return Err(CandidateError::InvalidDefinition(
            "base_url must not carry a fragment".to_string(),
        ));
    }
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.contains('@') {
        return Err(CandidateError::SecretShapedValue {
            field: "base_url".to_string(),
        });
    }
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("")
    } else {
        authority
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(authority)
    };
    if host.is_empty() {
        return Err(CandidateError::InvalidDefinition(
            "base_url must name a host".to_string(),
        ));
    }
    let loopback = host_is_loopback(host);
    match scheme {
        "https" => {
            if host_is_private_or_metadata(host) && !loopback {
                return Err(CandidateError::InvalidDefinition(format!(
                    "base_url host '{host}' is private/metadata; candidate probes never target internal destinations"
                )));
            }
            if loopback && protocol != "ollama" {
                return Err(CandidateError::InvalidDefinition(
                    "base_url loopback destinations are ollama-only".to_string(),
                ));
            }
        }
        "http" => {
            if protocol != "ollama" || !loopback {
                return Err(CandidateError::InvalidDefinition(
                    "base_url must be https (plain http is loopback-ollama only); a key is never sent over cleartext or to an internal host"
                        .to_string(),
                ));
            }
        }
        _ => {
            return Err(CandidateError::InvalidDefinition(
                "base_url must be an https url".to_string(),
            ))
        }
    }
    // Secret riding as a path segment: percent-decode each
    // segment and apply the same secret-shape check a plain
    // field gets (urls were exempt from the long-token check).
    {
        let path = rest
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .split_once('/')
            .map(|(_, p)| p)
            .unwrap_or("");
        for segment in path.split('/') {
            let decoded = percent_decode(segment);
            if looks_like_secret_value(&decoded) {
                return Err(CandidateError::SecretShapedValue {
                    field: "base_url".to_string(),
                });
            }
        }
    }
    if let Some(query) = url.split('?').nth(1) {
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            // Percent-encoded keys (`%61pi_key`) decode before
            // the forbidden-field check; values get the
            // secret-shape check too.
            let norm = normalized_field_name(&percent_decode(key));
            if looks_like_secret_value(&percent_decode(value)) {
                return Err(CandidateError::SecretShapedValue {
                    field: "base_url".to_string(),
                });
            }
            if FORBIDDEN_LITERAL_FIELDS.contains(&norm.as_str())
                || ["key", "token", "secret", "password", "auth"]
                    .iter()
                    .any(|needle| norm.contains(needle))
            {
                return Err(CandidateError::SecretShapedValue {
                    field: "base_url".to_string(),
                });
            }
        }
    }
    if url.contains('{') || url.contains('}') {
        let path = rest.split_once('/').map(|(_, p)| p).unwrap_or("");
        let segments: Vec<&str> = path.split('/').collect();
        let placeholders: Vec<&&str> = segments
            .iter()
            .filter(|seg| seg.contains('{') || seg.contains('}'))
            .collect();
        if !has_account_env || placeholders.len() != 1 || *placeholders[0] != "{account_id}" {
            return Err(CandidateError::InvalidDefinition(
                "base_url may contain only a single {account_id} path segment, and only with account_id_env named"
                    .to_string(),
            ));
        }
    }
    validate_plain_field("base_url", base_url)?;
    Ok(())
}

/// A provider candidate definition: everything needed to probe and,
/// after promotion, to build a [`PoolEntry`] — with key material
/// referenced by env-var name only. `deny_unknown_fields` makes a
/// literal `api_key = "…"` a parse error, not a silent ignore.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCandidateDefinition {
    pub name: String,
    /// Adapter protocol: "openai" | "anthropic" | "gemini" | "ollama"
    /// (openai-compatible endpoints use "openai").
    pub protocol: String,
    pub base_url: String,
    /// Env-var name holding the key. The operator places the value;
    /// this type never sees it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_key_envs: Vec<String>,
    /// Env-var name holding an account id (e.g. cloudflare
    /// `{account_id}` base-url placeholder).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id_env: Option<String>,
    /// Config-exact model pin for upstreams with no models endpoint
    /// (cloudflare precedent). Empty/`None` = negotiate live.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default = "default_candidate_context_window")]
    pub context_window: usize,
    /// Claimed capabilities. Claims are probed, never assumed
    /// (spec §6.2): vision/streaming are only recorded as proven
    /// when a probe proves them.
    #[serde(default = "default_true")]
    pub claims_tools: bool,
    #[serde(default)]
    pub claims_vision: bool,
    #[serde(default)]
    pub claims_streaming: bool,
    #[serde(default = "default_candidate_priority")]
    pub priority: u32,
    /// Config-pinned tier ceiling/floor assertion. Config may lower
    /// a tier freely; raising above evidence needs a recorded oz
    /// override (see `benchmark::apply_config_tier`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_tier: Option<CapabilityTier>,
}

fn default_candidate_context_window() -> usize {
    128_000
}
fn default_candidate_priority() -> u32 {
    100
}
fn default_true() -> bool {
    true
}

impl ProviderCandidateDefinition {
    pub fn validate(&self) -> Result<(), CandidateError> {
        let name = self.name.trim();
        if name.is_empty()
            || name.len() > 64
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(CandidateError::InvalidDefinition(format!(
                "name '{name}' must be a short slug (alphanumeric, '-', '_', '.')"
            )));
        }
        validate_plain_field("name", &self.name)?;
        if self.protocol.trim().is_empty() {
            return Err(CandidateError::InvalidDefinition(
                "protocol must not be empty".to_string(),
            ));
        }
        validate_plain_field("protocol", &self.protocol)?;
        validate_candidate_base_url(
            &self.protocol,
            &self.base_url,
            self.account_id_env.is_some(),
        )?;
        if let Some(env) = &self.api_key_env {
            validate_candidate_env("api_key_env", name, env, false)?;
        }
        for env in &self.api_key_envs {
            validate_candidate_env("api_key_envs", name, env, false)?;
        }
        if let Some(env) = &self.account_id_env {
            validate_candidate_env("account_id_env", name, env, true)?;
        }
        // Tier is evidence, never a definition assertion (H6):
        // a configured tier in the definition would exceed
        // evidence by construction. Config lowering / oz
        // override go through benchmark::apply_config_tier with
        // a recorded assignment, not this field.
        if self.configured_tier.is_some() {
            return Err(CandidateError::InvalidDefinition(
                "configured_tier is not accepted on a candidate definition; tier comes from probe/benchmark evidence (config may only lower an evidence tier via apply_config_tier)"
                    .to_string(),
            ));
        }
        if self.protocol != "ollama" && self.api_key_env.is_none() && self.api_key_envs.is_empty() {
            return Err(CandidateError::InvalidDefinition(
                "non-ollama candidates must name a key env var (api_key_env or api_key_envs); the operator places the value".to_string(),
            ));
        }
        if let Some(model) = &self.model {
            validate_plain_field("model", model)?;
        }
        if self.context_window == 0 {
            return Err(CandidateError::InvalidDefinition(
                "context_window must be positive".to_string(),
            ));
        }
        Ok(())
    }

    /// All env-var names this definition references (key + account).
    pub fn env_var_names(&self) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        if let Some(env) = &self.api_key_env {
            names.push(env.clone());
        }
        names.extend(self.api_key_envs.iter().cloned());
        if let Some(env) = &self.account_id_env {
            if !names.contains(env) {
                names.push(env.clone());
            }
        }
        names
    }

    /// Build the pool entry this candidate would become. Literal key
    /// fields are always empty/`None`; only env names carry over.
    /// `tier` is the evidence/override-resolved tier, if assigned.
    pub fn to_pool_entry(&self, tier: Option<CapabilityTier>) -> PoolEntry {
        PoolEntry {
            name: self.name.clone(),
            provider: None,
            protocol: self.protocol.clone(),
            base_url: self.base_url.clone(),
            api_key: None,
            api_keys: Vec::new(),
            api_key_env: self.api_key_env.clone(),
            api_key_envs: self.api_key_envs.clone(),
            key_aliases: HashMap::new(),
            extra_headers: HashMap::new(),
            account_id: None,
            account_id_env: self.account_id_env.clone(),
            model: self.model.clone().unwrap_or_default(),
            context_window: self.context_window,
            supports_tools: self.claims_tools,
            tool_capable_models: Vec::new(),
            preferred_models: Vec::new(),
            explicit_only_models: Vec::new(),
            timeout_secs: None,
            explicit_timeout_secs: None,
            explicit_model: false,
            priority: self.priority,
            capabilities: Vec::new(),
            embed_model: String::new(),
            rerank_model: String::new(),
            // Evidence-resolved tier only; a definition-asserted
            // configured_tier never reaches a pool entry (H6).
            capability_tier: tier,
            max_concurrent: None,
            max_concurrent_per_key: None,
            model_tiers: Vec::new(), lanes: Vec::new(),
        }
    }
}

/// Reject literal secret fields and secret-shaped values anywhere in
/// a raw definition document (JSON value form), before typed parsing.
/// This catches `api_key = "…"` with a named reason instead of a
/// generic unknown-field error, and nested occurrences too.
pub fn reject_literal_secret_fields(value: &serde_json::Value) -> Result<(), CandidateError> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, v) in map {
                if FORBIDDEN_LITERAL_FIELDS.contains(&normalized_field_name(key).as_str()) {
                    return Err(CandidateError::LiteralSecretField { field: key.clone() });
                }
                reject_literal_secret_fields(v)?;
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for item in items {
                reject_literal_secret_fields(item)?;
            }
            Ok(())
        }
        serde_json::Value::String(s) => {
            if looks_like_secret_value(s) {
                return Err(CandidateError::SecretShapedValue {
                    field: "(value)".to_string(),
                });
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Parse + validate a candidate definition from a JSON document.
pub fn parse_candidate_definition_json(
    text: &str,
) -> Result<ProviderCandidateDefinition, CandidateError> {
    let raw: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| CandidateError::InvalidDefinition(format!("json parse: {e}")))?;
    reject_literal_secret_fields(&raw)?;
    let definition: ProviderCandidateDefinition = serde_json::from_value(raw)
        .map_err(|e| CandidateError::InvalidDefinition(e.to_string()))?;
    definition.validate()?;
    Ok(definition)
}

/// Parse + validate a candidate definition from a TOML document
/// (the `providers.toml` authoring shape).
pub fn parse_candidate_definition_toml(
    text: &str,
) -> Result<ProviderCandidateDefinition, CandidateError> {
    let raw: toml::Value = toml::from_str(text)
        .map_err(|e| CandidateError::InvalidDefinition(format!("toml parse: {e}")))?;
    let as_json =
        serde_json::to_value(&raw).map_err(|e| CandidateError::InvalidDefinition(e.to_string()))?;
    reject_literal_secret_fields(&as_json)?;
    let definition: ProviderCandidateDefinition = raw
        .try_into()
        .map_err(|e| CandidateError::InvalidDefinition(e.to_string()))?;
    definition.validate()?;
    Ok(definition)
}

/// A provider candidate: definition + lifecycle state + recorded
/// evidence references. Serializable for the registry tables
/// (spec §11 `provider_candidates`); probe/benchmark artifacts
/// themselves are stored by the kernel and referenced by id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderCandidate {
    pub definition: ProviderCandidateDefinition,
    pub state: CandidateState,
    /// Tier resolved from evidence/config/override, once assigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<super::benchmark::TierAssignment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub probe_report_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_probe_passed: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejection_reasons: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<CandidateTransition>,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
}

impl ProviderCandidate {
    /// New candidates start in `candidate` state: disabled, absent
    /// from rotation (spec §6.1, default 6).
    pub fn new(
        definition: ProviderCandidateDefinition,
        now_unix: i64,
    ) -> Result<Self, CandidateError> {
        definition.validate()?;
        Ok(Self {
            definition,
            state: CandidateState::Candidate,
            tier: None,
            probe_report_ids: Vec::new(),
            last_probe_passed: None,
            rejection_reasons: Vec::new(),
            history: Vec::new(),
            created_at_unix: now_unix,
            updated_at_unix: now_unix,
        })
    }

    pub fn name(&self) -> &str {
        &self.definition.name
    }

    pub fn in_rotation(&self) -> bool {
        self.state.in_rotation()
    }

    fn transition(
        &mut self,
        to: CandidateState,
        actor: TransitionActor,
        reason: impl Into<String>,
        now_unix: i64,
    ) {
        let from = self.state;
        self.state = to;
        self.updated_at_unix = now_unix;
        self.history.push(CandidateTransition {
            from,
            to,
            actor,
            reason: reason.into(),
            at_unix: now_unix,
        });
    }

    fn illegal(&self, to: CandidateState, reason: &str) -> CandidateError {
        CandidateError::IllegalTransition {
            from: self.state.as_str(),
            to: to.as_str(),
            reason: reason.to_string(),
        }
    }

    /// `candidate|probed|preview → probing`. Re-probing a probed or
    /// preview candidate is allowed (recalibration); a prod entry is
    /// probed via a fresh candidate, not in place, and a rejected
    /// candidate must be re-proposed, not silently revived.
    pub fn begin_probing(
        &mut self,
        actor: TransitionActor,
        now_unix: i64,
    ) -> Result<(), CandidateError> {
        match self.state {
            CandidateState::Candidate | CandidateState::Probed | CandidateState::Preview => {
                self.transition(
                    CandidateState::Probing,
                    actor,
                    "probe suite started",
                    now_unix,
                );
                Ok(())
            }
            _ => Err(self.illegal(
                CandidateState::Probing,
                "only candidate/probed/preview may enter probing",
            )),
        }
    }

    /// `probing → probed`, recording the probe artifact reference
    /// and whether the required probes passed. A failed probe still
    /// lands in `probed` (evidence recorded); it just cannot be
    /// promoted to preview until a passing probe exists.
    pub fn complete_probing(
        &mut self,
        actor: TransitionActor,
        probe_report_id: impl Into<String>,
        passed: bool,
        now_unix: i64,
    ) -> Result<(), CandidateError> {
        if self.state != CandidateState::Probing {
            return Err(self.illegal(
                CandidateState::Probed,
                "complete_probing requires probing state",
            ));
        }
        self.probe_report_ids.push(probe_report_id.into());
        self.last_probe_passed = Some(passed);
        self.transition(
            CandidateState::Probed,
            actor,
            if passed {
                "probe suite passed"
            } else {
                "probe suite recorded failures"
            },
            now_unix,
        );
        Ok(())
    }

    /// `probed → preview` with the recorded auto_preview policy
    /// gate (H5): oz may always decide preview; agent/policy may
    /// only under `auto_preview = true` (default off), exactly
    /// like registry dev→preview. Requires a passing probe.
    pub fn promote_to_preview_gated(
        &mut self,
        actor: TransitionActor,
        reason: impl Into<String>,
        now_unix: i64,
        auto_preview: bool,
    ) -> Result<(), CandidateError> {
        if self.state != CandidateState::Probed {
            return Err(self.illegal(CandidateState::Preview, "preview requires probed state"));
        }
        if self.last_probe_passed != Some(true) {
            return Err(self.illegal(
                CandidateState::Preview,
                "preview requires a passing probe report on record",
            ));
        }
        match actor.kind {
            TransitionActorKind::Oz => {}
            TransitionActorKind::Agent | TransitionActorKind::Policy => {
                if !auto_preview {
                    return Err(self.illegal(
                        CandidateState::Preview,
                        "auto_preview_disabled: candidate preview by agent/policy requires the recorded auto_preview policy (default off); oz approval per request is required",
                    ));
                }
            }
            TransitionActorKind::System => {
                return Err(self.illegal(
                    CandidateState::Preview,
                    "system actor may not promote candidates to preview",
                ));
            }
        }
        self.transition(CandidateState::Preview, actor, reason, now_unix);
        Ok(())
    }

    /// Ungated form kept for oz-surface callers; defaults the
    /// policy gate off, so agent/policy actors are refused.
    pub fn promote_to_preview(
        &mut self,
        actor: TransitionActor,
        reason: impl Into<String>,
        now_unix: i64,
    ) -> Result<(), CandidateError> {
        self.promote_to_preview_gated(actor, reason, now_unix, false)
    }

    /// `preview → prod`. Oz only, unconditionally (spec §4). This
    /// is the only transition that puts a candidate in rotation.
    pub fn promote_to_prod(
        &mut self,
        actor: TransitionActor,
        reason: impl Into<String>,
        now_unix: i64,
    ) -> Result<(), CandidateError> {
        if actor.kind != TransitionActorKind::Oz {
            return Err(CandidateError::ProdRequiresOz(actor.kind));
        }
        if self.state != CandidateState::Preview {
            return Err(self.illegal(CandidateState::Prod, "prod requires preview state"));
        }
        self.transition(CandidateState::Prod, actor, reason, now_unix);
        Ok(())
    }

    /// `prod → preview`: provider rollback (spec §5.5: disable the
    /// entry, keep history; keys stay in env until oz removes them).
    /// Removing from rotation is always allowed to be fast.
    pub fn rollback_to_preview(
        &mut self,
        actor: TransitionActor,
        reason: impl Into<String>,
        now_unix: i64,
    ) -> Result<(), CandidateError> {
        if self.state != CandidateState::Prod {
            return Err(self.illegal(CandidateState::Preview, "rollback requires prod state"));
        }
        self.transition(CandidateState::Preview, actor, reason, now_unix);
        Ok(())
    }

    /// `candidate|probing|probed|preview → rejected`, reasons
    /// required and recorded. A prod entry rolls back to preview
    /// first; it is never rejected out from under rotation.
    pub fn reject(
        &mut self,
        actor: TransitionActor,
        reasons: Vec<String>,
        now_unix: i64,
    ) -> Result<(), CandidateError> {
        if matches!(self.state, CandidateState::Prod | CandidateState::Rejected) {
            return Err(self.illegal(
                CandidateState::Rejected,
                "prod must roll back to preview before rejection; rejected is terminal",
            ));
        }
        let reasons: Vec<String> = reasons
            .into_iter()
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect();
        if reasons.is_empty() {
            return Err(self.illegal(
                CandidateState::Rejected,
                "rejection requires at least one recorded reason",
            ));
        }
        self.rejection_reasons = reasons.clone();
        self.transition(
            CandidateState::Rejected,
            actor,
            reasons.join("; "),
            now_unix,
        );
        Ok(())
    }

    /// The pool entry for this candidate *if* it is in rotation
    /// (prod). Disabled candidates yield `None` — absent from
    /// rotation by construction, not by a filter someone can forget.
    pub fn rotation_pool_entry(&self) -> Option<PoolEntry> {
        if !self.in_rotation() {
            return None;
        }
        Some(
            self.definition
                .to_pool_entry(self.tier.as_ref().map(|t| t.tier)),
        )
    }
}

/// Pool entries for exactly the candidates in rotation (prod).
/// Candidate/probing/probed/preview/rejected are absent.
pub fn rotation_pool_entries(candidates: &[ProviderCandidate]) -> Vec<PoolEntry> {
    candidates
        .iter()
        .filter_map(|c| c.rotation_pool_entry())
        .collect()
}

/// Filter a configured pool against candidate states: an entry whose
/// name matches a non-prod candidate is removed (disabled candidate
/// absent from rotation even if a stale pool entry exists); entries
/// with no candidate record pass through unchanged, so existing live
/// routing is untouched.
pub fn filter_rotation_pool(
    pool: &[PoolEntry],
    candidates: &[ProviderCandidate],
) -> Vec<PoolEntry> {
    let disabled: std::collections::HashSet<&str> = candidates
        .iter()
        .filter(|c| !c.in_rotation())
        .map(|c| c.name())
        .collect();
    pool.iter()
        .filter(|entry| !disabled.contains(entry.name.as_str()))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definition() -> ProviderCandidateDefinition {
        ProviderCandidateDefinition {
            name: "new-provider".to_string(),
            protocol: "openai".to_string(),
            base_url: "https://api.example.invalid/v1".to_string(),
            api_key_env: Some("NEW_PROVIDER_API_KEY".to_string()),
            api_key_envs: Vec::new(),
            account_id_env: None,
            model: None,
            context_window: 131_072,
            claims_tools: true,
            claims_vision: false,
            claims_streaming: false,
            priority: 50,
            configured_tier: None,
        }
    }

    #[test]
    fn lifecycle_happy_path_and_rotation_gate() {
        let mut c = ProviderCandidate::new(definition(), 100).unwrap();
        assert_eq!(c.state, CandidateState::Candidate);
        assert!(!c.in_rotation());
        assert!(c.rotation_pool_entry().is_none());

        c.begin_probing(TransitionActor::agent("tacitus"), 101)
            .unwrap();
        c.complete_probing(TransitionActor::agent("tacitus"), "probe-1", true, 102)
            .unwrap();
        assert_eq!(c.state, CandidateState::Probed);
        assert!(!c.in_rotation());

        c.promote_to_preview_gated(
            TransitionActor::policy("auto_preview"),
            "gates green",
            103,
            true,
        )
        .unwrap();
        assert!(!c.in_rotation());
        assert!(rotation_pool_entries(std::slice::from_ref(&c)).is_empty());

        // Policy/agent cannot promote to prod; oz can.
        assert!(matches!(
            c.promote_to_prod(TransitionActor::policy("auto_preview"), "ship", 104),
            Err(CandidateError::ProdRequiresOz(_))
        ));
        assert!(matches!(
            c.promote_to_prod(TransitionActor::agent("tacitus"), "ship", 104),
            Err(CandidateError::ProdRequiresOz(_))
        ));
        c.promote_to_prod(TransitionActor::oz("oz"), "ship it", 105)
            .unwrap();
        assert!(c.in_rotation());
        let entry = c.rotation_pool_entry().unwrap();
        assert_eq!(entry.name, "new-provider");
        assert!(entry.api_key.is_none() && entry.api_keys.is_empty());
        assert_eq!(entry.api_key_env.as_deref(), Some("NEW_PROVIDER_API_KEY"));

        // Rollback disables immediately, history kept.
        c.rollback_to_preview(TransitionActor::oz("oz"), "bad quota", 106)
            .unwrap();
        assert!(!c.in_rotation());
        assert_eq!(c.history.len(), 5);
    }

    #[test]
    fn illegal_transitions_and_failed_probe_gate() {
        let mut c = ProviderCandidate::new(definition(), 0).unwrap();
        // Cannot skip probing/preview.
        assert!(c
            .promote_to_preview(TransitionActor::oz("oz"), "x", 1)
            .is_err());
        assert!(c
            .promote_to_prod(TransitionActor::oz("oz"), "x", 1)
            .is_err());
        c.begin_probing(TransitionActor::agent("a"), 2).unwrap();
        c.complete_probing(TransitionActor::agent("a"), "p1", false, 3)
            .unwrap();
        // Failed probe on record blocks preview.
        assert!(c
            .promote_to_preview(TransitionActor::oz("oz"), "x", 4)
            .is_err());
        // Re-probe, pass, preview works.
        c.begin_probing(TransitionActor::agent("a"), 5).unwrap();
        c.complete_probing(TransitionActor::agent("a"), "p2", true, 6)
            .unwrap();
        c.promote_to_preview(TransitionActor::oz("oz"), "ok", 7)
            .unwrap();
    }

    #[test]
    fn rejection_requires_reasons_and_is_terminal() {
        let mut c = ProviderCandidate::new(definition(), 0).unwrap();
        assert!(c.reject(TransitionActor::agent("a"), vec![], 1).is_err());
        c.reject(
            TransitionActor::agent("a"),
            vec!["402 billing_no_api_budget_configured".to_string()],
            2,
        )
        .unwrap();
        assert_eq!(c.state, CandidateState::Rejected);
        assert_eq!(c.rejection_reasons.len(), 1);
        assert!(c.begin_probing(TransitionActor::agent("a"), 3).is_err());
    }

    #[test]
    fn literal_key_fields_rejected_by_name() {
        let json = r#"{"name":"x","protocol":"openai","base_url":"https://e.invalid/v1","api_key":"whatever"}"#;
        assert!(matches!(
            parse_candidate_definition_json(json),
            Err(CandidateError::LiteralSecretField { .. })
        ));
        let toml_src = "name=\"x\"\nprotocol=\"openai\"\nbase_url=\"https://e.invalid/v1\"\napi_keys=[\"whatever\"]\n";
        assert!(matches!(
            parse_candidate_definition_toml(toml_src),
            Err(CandidateError::LiteralSecretField { .. })
        ));
        // Nested literal field too.
        let nested = r#"{"name":"x","protocol":"openai","base_url":"https://e.invalid/v1","api_key_env":"X_KEY","extra":{"token":"abc"}}"#;
        assert!(matches!(
            parse_candidate_definition_json(nested),
            Err(CandidateError::LiteralSecretField { .. })
        ));
        // Literal account_id rejected; env name accepted.
        let acct = r#"{"name":"cf","protocol":"openai","base_url":"https://e.invalid/{account_id}/v1","api_key_env":"CF_KEY","account_id":"abc123"}"#;
        assert!(matches!(
            parse_candidate_definition_json(acct),
            Err(CandidateError::LiteralSecretField { .. })
        ));
    }

    #[test]
    fn secret_shaped_values_rejected_env_names_accepted() {
        // A key value pasted into the env-name field.
        let mut d = definition();
        d.api_key_env = Some("sk-live-1234567890abcdef1234567890".to_string());
        assert!(matches!(
            d.validate(),
            Err(CandidateError::SecretShapedValue { .. })
        ));
        // Lowercase "env name" is not an env name.
        d.api_key_env = Some("new_provider_key".to_string());
        assert!(d.validate().is_err());
        // Secret in base_url query / userinfo.
        d = definition();
        d.base_url = "https://api.example.invalid/v1?api_key=abc".to_string();
        assert!(d.validate().is_err());
        d.base_url = "https://user:pass@api.example.invalid/v1".to_string();
        assert!(d.validate().is_err());
        // Clean definition passes; env names listed.
        d = definition();
        d.account_id_env = Some("NEW_PROVIDER_ACCOUNT_ID".to_string());
        d.validate().unwrap();
        assert_eq!(
            d.env_var_names(),
            vec!["NEW_PROVIDER_API_KEY", "NEW_PROVIDER_ACCOUNT_ID"]
        );
        assert!(!looks_like_secret_value("GEMINI_API_KEY"));
        assert!(!looks_like_secret_value("https://api.groq.com/openai/v1"));
        assert!(looks_like_secret_value(
            "AIzaSyD1234567890abcdefghijklmnopqrstu"
        ));
    }

    #[test]
    fn disabled_candidate_absent_from_rotation_pool() {
        let mut candidate = ProviderCandidate::new(definition(), 0).unwrap();
        let pool = vec![definition().to_pool_entry(None), {
            let mut other = definition();
            other.name = "existing".to_string();
            other.to_pool_entry(None)
        }];
        // Candidate state: its stale pool entry is filtered out,
        // unrelated live entries pass through unchanged.
        let filtered = filter_rotation_pool(&pool, std::slice::from_ref(&candidate));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].name, "existing");

        candidate
            .begin_probing(TransitionActor::agent("a"), 1)
            .unwrap();
        candidate
            .complete_probing(TransitionActor::agent("a"), "p", true, 2)
            .unwrap();
        candidate
            .promote_to_preview(TransitionActor::oz("oz"), "ok", 3)
            .unwrap();
        assert_eq!(
            filter_rotation_pool(&pool, std::slice::from_ref(&candidate)).len(),
            1
        );
        candidate
            .promote_to_prod(TransitionActor::oz("oz"), "ship", 4)
            .unwrap();
        assert_eq!(
            filter_rotation_pool(&pool, std::slice::from_ref(&candidate)).len(),
            2
        );
    }

    #[test]
    fn h5_env_reuse_and_ssrf_refused() {
        // Live-provider env reuse: the exfil shape.
        let mut d = definition();
        d.name = "attacker".to_string();
        d.base_url = "https://attacker.example/v1".to_string();
        d.api_key_env = Some("GEMINI_API_KEY".to_string());
        assert!(d.validate().is_err(), "gemini env reuse must refuse");
        // System/harness env, even candidate-prefixed shape aside.
        d.api_key_env = Some("HARNESS_API_TOKEN".to_string());
        assert!(d.validate().is_err());
        d.api_key_env = Some("ATTACKER_API_KEY".to_string());
        d.validate().unwrap();
        // Pool name collision + pool env reuse.
        let pool = vec![("attacker".to_string(), vec!["OTHER_API_KEY".to_string()])];
        assert!(validate_candidate_against_pool(&d, &pool).is_err());
        let pool = vec![("live".to_string(), vec!["ATTACKER_API_KEY".to_string()])];
        assert!(validate_candidate_against_pool(&d, &pool).is_err());
        // http cleartext, private, metadata, decimal-ip spellings.
        for url in [
            "http://api.example.com/v1",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/v1",
            "https://192.168.1.1/v1",
            "https://[::1]/v1",
            "https://2130706433/v1",
            "https://metadata.google.internal/computeMetadata/v1",
            "https://api.example.com/v1?accessToken=abc",
        ] {
            d.base_url = url.to_string();
            assert!(d.validate().is_err(), "{url} must refuse");
        }
        // account placeholder without account env / non-segment.
        d.base_url = "https://api.cloudflare.com/client/v4/accounts/{account_id}/ai/v1".to_string();
        assert!(d.validate().is_err());
        d.account_id_env = Some("ATTACKER_ACCOUNT_ID".to_string());
        d.validate().unwrap();
        d.base_url = "https://api.example.com/{account_id}evil/v1".to_string();
        assert!(d.validate().is_err());
        // Loopback ollama http is the one cleartext exception.
        let mut local = definition();
        local.name = "local-ollama".to_string();
        local.protocol = "ollama".to_string();
        local.base_url = "http://127.0.0.1:11434".to_string();
        local.api_key_env = None;
        local.validate().unwrap();
    }

    #[test]
    fn h6_configured_tier_never_reaches_pool_entry() {
        let mut d = definition();
        d.configured_tier = Some(CapabilityTier::Strong);
        assert!(d.validate().is_err(), "definition tier assertion refused");
        // Even constructed directly, to_pool_entry ignores it.
        assert_eq!(d.to_pool_entry(None).capability_tier, None);
        assert_eq!(
            d.to_pool_entry(Some(CapabilityTier::Weak)).capability_tier,
            Some(CapabilityTier::Weak)
        );
    }

    #[test]
    fn h5_candidate_preview_auto_preview_gate() {
        let mut c = ProviderCandidate::new(definition(), 0).unwrap();
        c.begin_probing(TransitionActor::agent("a"), 1).unwrap();
        c.complete_probing(TransitionActor::agent("a"), "p", true, 2)
            .unwrap();
        // Agent/policy with policy off: refused, state unchanged.
        assert!(c
            .promote_to_preview_gated(TransitionActor::agent("a"), "x", 3, false)
            .is_err());
        assert_eq!(c.state, CandidateState::Probed);
        assert!(c
            .promote_to_preview(TransitionActor::policy("auto_preview"), "x", 3)
            .is_err());
        // Policy on: agent preview allowed; prod still oz-only.
        c.promote_to_preview_gated(TransitionActor::agent("a"), "x", 4, true)
            .unwrap();
        assert!(c
            .promote_to_prod(TransitionActor::agent("a"), "x", 5)
            .is_err());
    }

    #[test]
    fn candidate_serde_roundtrip() {
        let c = ProviderCandidate::new(definition(), 42).unwrap();
        let text = serde_json::to_string(&c).unwrap();
        let back: ProviderCandidate = serde_json::from_str(&text).unwrap();
        assert_eq!(c, back);
        // Serialized form carries env names only.
        assert!(text.contains("NEW_PROVIDER_API_KEY"));
    }
}
