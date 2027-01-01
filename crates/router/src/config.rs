use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaCapConfig {
    /// Daily token cap for this provider (0 = unlimited).
    #[serde(default)]
    pub daily_tokens: u64,
    /// Daily request cap for this provider (0 = unlimited).
    #[serde(default)]
    pub daily_requests: u64,
    /// Monthly token cap for this provider (0 = unlimited).
    #[serde(default)]
    pub monthly_tokens: u64,
}

/// Default harness-configured safety rails per provider (editable in `providers.toml` under `[quotas.<provider>]`).
/// Note: these are harness-side rails, not provider-reported limits (see `/quota` `cap_source`).
pub fn default_quota_caps() -> HashMap<String, QuotaCapConfig> {
    let entries: &[(&str, u64, u64, u64)] = &[
        ("groq", 500_000, 14_400, 0),
        ("openrouter", 0, 200, 0),
        ("gemini", 1_000_000, 1_500, 0),
        ("cerebras", 1_000_000, 14_400, 0),
        ("mistral", 150_000, 1_000, 0),
        ("nvidia", 100_000, 500, 0),
        ("cohere", 100_000, 1_000, 0),
        ("cloudflare", 100_000, 1_000, 0),
        ("ollama", 0, 0, 0),
    ];
    entries
        .iter()
        .map(|&(p, dt, dr, mt)| {
            (
                p.to_string(),
                QuotaCapConfig {
                    daily_tokens: dt,
                    daily_requests: dr,
                    monthly_tokens: mt,
                },
            )
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterConfig {
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default)]
    pub pool: Vec<PoolEntry>,
    #[serde(default)]
    pub local_classifier: Option<LocalClassifierConfig>,
    /// Harness-configured quota caps per provider (moved out of hardcoded ledger constants).
    #[serde(default = "default_quota_caps")]
    pub quotas: HashMap<String, QuotaCapConfig>,
    /// Providers whose caps came from `[quotas.<provider>]` in providers.toml
    /// (per-provider origin — a file that lists only some providers must not
    /// relabel the others' compiled defaults as file-sourced).
    #[serde(skip)]
    pub quotas_from_file: HashSet<String>,
}

impl RouterConfig {
    /// Provider families in pool-priority order: a family ranks by
    /// its best (lowest) entry priority, ties break by family name.
    /// This is the section order for the model selector and the
    /// infra report.
    pub fn provider_families(&self) -> Vec<String> {
        let mut best: HashMap<String, u32> = HashMap::new();
        for entry in &self.pool {
            let family = entry.provider_family();
            let slot = best.entry(family).or_insert(entry.priority);
            *slot = (*slot).min(entry.priority);
        }
        let mut families: Vec<(u32, String)> =
            best.into_iter().map(|(family, prio)| (prio, family)).collect();
        families.sort();
        families.into_iter().map(|(_, family)| family).collect()
    }

    /// Entries of one family, priority-ordered (name breaks ties).
    pub fn family_entries<'a>(&'a self, family: &str) -> Vec<&'a PoolEntry> {
        let mut entries: Vec<&PoolEntry> = self
            .pool
            .iter()
            .filter(|entry| entry.provider_family().eq_ignore_ascii_case(family.trim()))
            .collect();
        entries.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.name.cmp(&b.name))
        });
        entries
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CapabilityTier {
    Weak,
    #[default]
    Standard,
    Strong,
}

impl CapabilityTier {
    pub fn as_str(self) -> &'static str {
        match self {
            CapabilityTier::Weak => "weak",
            CapabilityTier::Standard => "standard",
            CapabilityTier::Strong => "strong",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelTierRule {
    pub prefix: String,
    pub tier: CapabilityTier,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConcurrencyConfig {
    #[serde(default = "default_global_concurrency")]
    pub global: usize,
    #[serde(default = "default_per_entry_concurrency")]
    pub per_entry: usize,
    #[serde(default = "default_per_key_concurrency")]
    pub per_key: usize,
    #[serde(default = "default_queue_timeout_secs")]
    pub queue_timeout_secs: u64,
}

impl Default for ConcurrencyConfig {
    fn default() -> Self {
        Self {
            global: default_global_concurrency(),
            per_entry: default_per_entry_concurrency(),
            per_key: default_per_key_concurrency(),
            queue_timeout_secs: default_queue_timeout_secs(),
        }
    }
}

fn default_global_concurrency() -> usize {
    16
}
fn default_per_entry_concurrency() -> usize {
    4
}
fn default_per_key_concurrency() -> usize {
    2
}
fn default_queue_timeout_secs() -> u64 {
    120
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingConfig {
    #[serde(default = "default_cooldown_secs")]
    pub default_cooldown_secs: u64,
    #[serde(default = "default_rate_limit_cooldown_secs")]
    pub rate_limit_cooldown_secs: u64,
    #[serde(default = "default_compact_threshold_ratio")]
    pub compact_threshold_ratio: f32,
    #[serde(default = "default_keep_recent_messages")]
    pub keep_recent_messages: usize,
    /// When true, probe local/Tailscale Ollama first (with liveness cache) before cloud cascade.
    /// Local-first is the default for every caller class (oz, dec 16 2026);
    /// per-caller and per-request overrides below can flip it.
    #[serde(default = "default_true")]
    pub ollama_first: bool,
    /// Per-caller local-first override, keyed by `x-harness-client` name:
    /// `[routing.caller_local_first] casu-deck = true`. Wins over
    /// `ollama_first`; the `x-harness-routing` request header wins over both.
    #[serde(default)]
    pub caller_local_first: HashMap<String, bool>,
    /// window archive write path (slice 1): rotated windows land
    /// verbatim in sqlite at compaction time. on by default;
    /// disabling returns compaction to lossy.
    #[serde(default = "default_true")]
    pub archive_enabled: bool,
    /// archive sqlite path; empty = default config-dir location.
    #[serde(default)]
    pub archive_path: String,
    /// scope tier stamped on archived windows:
    /// public | internal | private (unknown errs private).
    #[serde(default = "default_archive_tier")]
    pub archive_tier: String,
    #[serde(default)]
    pub concurrency: ConcurrencyConfig,
}

fn default_archive_tier() -> String {
    "internal".to_string()
}

fn default_cooldown_secs() -> u64 {
    300
}
fn default_rate_limit_cooldown_secs() -> u64 {
    90
}
fn default_compact_threshold_ratio() -> f32 {
    0.80
}
fn default_keep_recent_messages() -> usize {
    12
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            default_cooldown_secs: default_cooldown_secs(),
            rate_limit_cooldown_secs: default_rate_limit_cooldown_secs(),
            compact_threshold_ratio: default_compact_threshold_ratio(),
            keep_recent_messages: default_keep_recent_messages(),
            ollama_first: true,
            caller_local_first: HashMap::new(),
            archive_enabled: true,
            archive_path: String::new(),
            archive_tier: default_archive_tier(),
            concurrency: ConcurrencyConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalClassifierConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_ollama_url")]
    pub base_url: String,
    /// Empty string means dynamically negotiate from Ollama `/api/tags`.
    #[serde(default)]
    pub model: String,
    #[serde(default = "default_ollama_purpose")]
    pub purpose: String, // "intent_routing" | "compaction_summarizer"
}

fn default_true() -> bool {
    true
}
fn default_ollama_url() -> String {
    std::env::var("OLLAMA_HOST").unwrap_or_else(|_| "http://127.0.0.1:11434".to_string())
}
fn default_ollama_purpose() -> String {
    "intent_routing".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyConfig {
    pub key: String,
    #[serde(default)]
    pub alias: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolEntry {
    pub name: String,
    /// Optional provider family naming the group this entry belongs
    /// to for presentation + pinning scope (oz 2026-12-22): the
    /// gemini accounts (`gemini`, `gemini-2` …) present and pin as
    /// one `gemini` section and round-robin behind it. Entries keep
    /// their own keys, cooldowns, quotas, priorities, lanes, and
    /// capabilities; ledger rows still record the serving entry.
    /// Absent = derived by [`PoolEntry::provider_family`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub protocol: String, // "openai" | "anthropic" | "gemini" | "ollama" (OpenAI-compatible endpoints, incl. Cloudflare, use "openai")
    pub base_url: String,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub api_keys: Vec<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub api_key_envs: Vec<String>,
    #[serde(default)]
    pub key_aliases: HashMap<String, String>,
    #[serde(default)]
    pub extra_headers: HashMap<String, String>,
    /// Optional account ID (e.g., Cloudflare Workers AI `{account_id}` placeholder).
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub account_id_env: Option<String>,
    /// Optional explicit model pin. Empty or `"auto"` triggers live `/models` negotiation.
    #[serde(default)]
    pub model: String,
    #[serde(default = "default_context_window")]
    pub context_window: usize,
    #[serde(default = "default_true")]
    pub supports_tools: bool,
    /// Per-model tool-call capability override for this entry (model id
    /// prefixes). Non-empty = exactly these models are tool-capable on
    /// this entry. Empty = seeded capability table for ollama entries,
    /// entry-level `supports_tools` for cloud entries.
    #[serde(default)]
    pub tool_capable_models: Vec<String>,
    /// Autopick preference order (model id prefixes, first = most
    /// preferred). Eligible models sort by this order before cost;
    /// unlisted models rank after every listed one, stable in
    /// discovery order. Without it, equal-cost local models autopick
    /// in `/api/tags` order — which put a cpu reasoning model first
    /// for tool requests (oz, dec 16 2026).
    #[serde(default)]
    pub preferred_models: Vec<String>,
    /// Models never autopicked (model id prefixes): selectable only
    /// when the caller names the model explicitly (or config pins
    /// it). For slow reasoning models that must not eat interactive
    /// requests by accident.
    #[serde(default)]
    pub explicit_only_models: Vec<String>,
    /// Autopick request timeout seconds. Default: 25 for ollama
    /// (a slow local pick must cascade to cloud, not hold the
    /// request), 120 for cloud entries.
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    /// Explicit-model request timeout seconds (caller named the
    /// model, or config pinned it). Default 120 — explicit
    /// phi4-mini reasoning gets its time.
    #[serde(default)]
    pub explicit_timeout_secs: Option<u64>,
    /// Runtime only: this attempt's model was explicitly requested
    /// or config-pinned, not autopicked. Set by the pool router.
    #[serde(skip)]
    pub explicit_model: bool,
    #[serde(default = "default_priority")]
    pub priority: u32,
    /// Capability opt-ins beyond chat: "embed", "rerank" (oz
    /// 2026-12-21). Empty = chat only. Absent capability is never
    /// routed here — the nvidia embed activation gate.
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub embed_model: String,
    #[serde(default)]
    pub rerank_model: String,
    /// Capability tier for models on this entry. Defaults to weak for
    /// ollama and standard for cloud entries when omitted.
    #[serde(default)]
    pub capability_tier: Option<CapabilityTier>,
    /// Per-entry provider-call concurrency override.
    #[serde(default)]
    pub max_concurrent: Option<usize>,
    /// Per-key provider-call concurrency override.
    #[serde(default)]
    pub max_concurrent_per_key: Option<usize>,
    /// Model-prefix tier overrides, first match wins.
    #[serde(default)]
    pub model_tiers: Vec<ModelTierRule>,
    /// Routing lanes ("root", "child"). Empty = all lanes.
    /// Child-only entries lead child, excluded from root
    /// (oz 2026-12-21: nim child/routine, gemini root).
    #[serde(default)]
    pub lanes: Vec<String>,
}

/// Family derived from an entry name alone: up to the first `-`,
/// trimmed lowercase. The fallback for ledger rows whose entry is
/// no longer in the pool (protocol/config no longer knowable).
pub fn family_from_entry_name(name: &str) -> String {
    let name = name.trim();
    let family = name.split('-').next().unwrap_or(name);
    let family = if family.is_empty() { name } else { family };
    family.to_ascii_lowercase()
}

impl PoolEntry {
    /// Provider family for presentation + pinning scope. Explicit
    /// `provider` config wins; derivation when absent: protocol
    /// `gemini` → `gemini`, protocol `ollama` → `ollama`, otherwise
    /// the entry name up to the first `-` (`nvidia-qwen` → `nvidia`,
    /// `cohere` → `cohere`). Canonical form is trimmed lowercase, so
    /// pin matching is case-insensitive like entry names.
    pub fn provider_family(&self) -> String {
        if let Some(provider) = self
            .provider
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            return provider.to_ascii_lowercase();
        }
        match self.protocol.trim().to_ascii_lowercase().as_str() {
            "gemini" => "gemini".to_string(),
            "ollama" => "ollama".to_string(),
            _ => family_from_entry_name(&self.name),
        }
    }

    /// Does a caller pin name this entry — by entry name or by
    /// provider family? A family pin (`"gemini"`) matches every
    /// entry in the family; an entry pin (`"gemini-2"`) matches
    /// only that entry (its family is `gemini`, not `gemini-2`).
    pub fn matches_pin(&self, pin: &str) -> bool {
        let pin = pin.trim();
        !pin.is_empty()
            && (self.name.eq_ignore_ascii_case(pin)
                || self.provider_family().eq_ignore_ascii_case(pin))
    }

    pub fn supports_capability(&self, cap: &str) -> bool {
        cap == "chat" || self.capabilities.iter().any(|c| c.eq_ignore_ascii_case(cap))
    }

    pub fn capability_tier_for_model(&self, model: &str) -> CapabilityTier {
        let model_lc = model.to_lowercase();
        for rule in &self.model_tiers {
            if model_lc.starts_with(&rule.prefix.to_lowercase()) {
                return rule.tier;
            }
        }
        self.capability_tier
            .unwrap_or(if self.protocol == "ollama" {
                CapabilityTier::Weak
            } else {
                CapabilityTier::Standard
            })
    }

    pub fn effective_max_concurrent(&self, routing: &RoutingConfig) -> usize {
        self.max_concurrent
            .unwrap_or(if self.protocol == "ollama" {
                1
            } else {
                routing.concurrency.per_entry
            })
            .max(1)
    }

    pub fn effective_max_concurrent_per_key(&self, routing: &RoutingConfig) -> usize {
        self.max_concurrent_per_key
            .unwrap_or(routing.concurrency.per_key)
            .max(1)
    }

    pub fn serves_lane(&self, lane: &str) -> bool {
        self.lanes.is_empty()
            || self.lanes.iter().any(|l| l.eq_ignore_ascii_case(lane))
    }
    pub fn lane_explicit(&self, lane: &str) -> bool {
        self.lanes.iter().any(|l| l.eq_ignore_ascii_case(lane))
    }

    /// Is `model` on this entry known tool-call capable?
    pub fn model_supports_tools(&self, model: &str) -> bool {
        if !self.supports_tools {
            return false;
        }
        if !self.tool_capable_models.is_empty() {
            let m = model.to_lowercase();
            return self
                .tool_capable_models
                .iter()
                .any(|p| m.starts_with(&p.to_lowercase()));
        }
        if self.protocol == "ollama" {
            return crate::capabilities::supports_tool_calls(model);
        }
        true
    }

    /// Is `model` excluded from autopick on this entry?
    pub fn is_explicit_only(&self, model: &str) -> bool {
        let m = model.to_lowercase();
        self.explicit_only_models
            .iter()
            .any(|p| m.starts_with(&p.to_lowercase()))
    }

    /// Autopick preference rank: index into `preferred_models`
    /// (prefix match), or one past the end for unlisted models.
    pub fn preference_rank(&self, model: &str) -> usize {
        let m = model.to_lowercase();
        self.preferred_models
            .iter()
            .position(|p| m.starts_with(&p.to_lowercase()))
            .unwrap_or(self.preferred_models.len())
    }

    /// Request timeout for this attempt. Explicit-model requests
    /// default 120s; autopick defaults 25s on ollama entries (slow
    /// local pick cascades to cloud) and 120s elsewhere.
    pub fn request_timeout(&self) -> std::time::Duration {
        let secs = if self.explicit_model {
            self.explicit_timeout_secs.unwrap_or(120)
        } else if self.protocol == "ollama" {
            self.timeout_secs.unwrap_or(25)
        } else {
            self.timeout_secs.unwrap_or(120)
        };
        std::time::Duration::from_secs(secs)
    }

    /// Resolve `base_url`, substituting `{account_id}` if configured (e.g. Cloudflare Workers AI).
    pub fn resolved_base_url(&self) -> String {
        if self.base_url.contains("{account_id}") {
            let acct = self
                .account_id
                .clone()
                .or_else(|| {
                    self.account_id_env
                        .as_ref()
                        .and_then(|v| std::env::var(v).ok())
                })
                .unwrap_or_default();
            return self.base_url.replace("{account_id}", acct.trim());
        }
        self.base_url.clone()
    }

    /// Return all candidate API keys configured for this entry (from literals and env vars).
    pub fn resolved_keys(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();

        // 1. Literal api_keys list
        for (idx, k) in self.api_keys.iter().enumerate() {
            if !k.is_empty() {
                let alias = self
                    .key_aliases
                    .get(k)
                    .or_else(|| self.key_aliases.get(&format!("key_{}", idx)))
                    .cloned()
                    .unwrap_or_else(|| format!("{}_key{}", self.name, idx + 1));
                out.push((k.clone(), alias));
            }
        }

        // 2. Single literal api_key
        if let Some(ref k) = self.api_key {
            if !k.is_empty() && !out.iter().any(|(existing, _)| existing == k) {
                let alias = self
                    .key_aliases
                    .get(k)
                    .cloned()
                    .unwrap_or_else(|| format!("{}_key", self.name));
                out.push((k.clone(), alias));
            }
        }

        // 3. Multiple env vars
        for var in &self.api_key_envs {
            if let Ok(val) = std::env::var(var) {
                if !val.is_empty() && !out.iter().any(|(existing, _)| existing == &val) {
                    out.push((val, var.clone()));
                }
            }
        }

        // 4. Single env var
        if let Some(ref var) = self.api_key_env {
            if let Ok(val) = std::env::var(var) {
                if !val.is_empty() && !out.iter().any(|(existing, _)| existing == &val) {
                    out.push((val, var.clone()));
                }
            }
        }

        out
    }

    /// Whether this entry has usable credentials (or is local Ollama).
    pub fn is_configured(&self) -> bool {
        if self.protocol == "ollama" {
            return true;
        }
        if self.base_url.contains("{account_id}") {
            let acct = self
                .account_id
                .clone()
                .or_else(|| {
                    self.account_id_env
                        .as_ref()
                        .and_then(|v| std::env::var(v).ok())
                })
                .unwrap_or_default();
            if acct.trim().is_empty() {
                return false;
            }
        }
        !self.resolved_keys().is_empty()
    }
}

fn default_context_window() -> usize {
    128000
}
fn default_priority() -> u32 {
    100
}

pub fn default_config_path() -> PathBuf {
    if let Some(appdata) = dirs::config_dir() {
        appdata.join("harness").join("providers.toml")
    } else if let Some(home) = dirs::home_dir() {
        home.join(".config").join("harness").join("providers.toml")
    } else {
        PathBuf::from("providers.toml")
    }
}

pub fn load_router_config(custom_path: Option<&Path>) -> Result<RouterConfig> {
    let path = match custom_path {
        Some(p) => p.to_path_buf(),
        None => {
            let local_harness = PathBuf::from(".harness").join("providers.toml");
            let local = PathBuf::from("providers.toml");
            let default_p = default_config_path();
            if local_harness.exists() {
                local_harness
            } else if local.exists() {
                local
            } else if default_p.exists() {
                default_p
            } else {
                return Ok(generate_sample_config());
            }
        }
    };

    if !path.exists() {
        return Ok(generate_sample_config());
    }

    let content = std::fs::read_to_string(&path)
        .with_context(|| format!("Failed to read provider config from {:?}", path))?;
    let mut config: RouterConfig =
        toml::from_str(&content).with_context(|| format!("Failed to parse TOML in {:?}", path))?;
    // Per-provider origin: which providers have a `[quotas.<provider>]`
    // section in this file. Providers the file does not mention keep the
    // compiled defaults (serde would otherwise drop them entirely when
    // `[quotas]` is present but partial — the field default only applies
    // when the whole table is absent).
    let file_quota_providers: HashSet<String> = toml::from_str::<toml::Value>(&content)
        .ok()
        .and_then(|v| v.get("quotas").cloned())
        .and_then(|q| q.as_table().cloned())
        .map(|t| t.keys().map(|k| k.to_lowercase()).collect())
        .unwrap_or_default();
    config.quotas_from_file = file_quota_providers;
    for (prov, cap) in default_quota_caps() {
        config.quotas.entry(prov).or_insert(cap);
    }

    Ok(config)
}

/// Zero-hardcoded-model sample config: every entry negotiates its model live from the provider.
pub fn generate_sample_config() -> RouterConfig {
    RouterConfig {
        routing: RoutingConfig::default(),
        quotas: default_quota_caps(),
        quotas_from_file: HashSet::new(),
        local_classifier: Some(LocalClassifierConfig {
            enabled: true,
            base_url: default_ollama_url(),
            model: String::new(),
            purpose: "intent_routing".to_string(),
        }),
        pool: vec![
            PoolEntry {
                name: "local-ollama".to_string(),
                provider: None,
                api_key: None,
                api_keys: Vec::new(),
                api_key_envs: Vec::new(),
                key_aliases: HashMap::new(),
                extra_headers: HashMap::new(),
                account_id: None,
                account_id_env: None,
                protocol: "ollama".to_string(),
                base_url: default_ollama_url(),
                api_key_env: None,
                model: String::new(),
                context_window: 32768,
                supports_tools: true,
                tool_capable_models: Vec::new(),
                preferred_models: Vec::new(),
                explicit_only_models: Vec::new(),
                timeout_secs: None,
                explicit_timeout_secs: None,
                explicit_model: false,
                priority: 5,
                capabilities: Vec::new(),
                embed_model: String::new(),
                rerank_model: String::new(),
                capability_tier: None,
                max_concurrent: None,
                max_concurrent_per_key: None,
                model_tiers: Vec::new(), lanes: Vec::new(),
            },
            PoolEntry {
                name: "gemini".to_string(),
                provider: None,
                api_key: None,
                api_keys: Vec::new(),
                api_key_envs: Vec::new(),
                key_aliases: HashMap::new(),
                extra_headers: HashMap::new(),
                account_id: None,
                account_id_env: None,
                protocol: "gemini".to_string(),
                base_url: "https://generativelanguage.googleapis.com/v1beta".to_string(),
                api_key_env: Some("GEMINI_API_KEY".to_string()),
                model: String::new(),
                context_window: 1_000_000,
                supports_tools: true,
                tool_capable_models: Vec::new(),
                preferred_models: Vec::new(),
                explicit_only_models: Vec::new(),
                timeout_secs: None,
                explicit_timeout_secs: None,
                explicit_model: false,
                priority: 10,
                capabilities: Vec::new(),
                embed_model: String::new(),
                rerank_model: String::new(),
                capability_tier: None,
                max_concurrent: None,
                max_concurrent_per_key: None,
                model_tiers: Vec::new(), lanes: Vec::new(),
            },
            PoolEntry {
                name: "openrouter".to_string(),
                provider: None,
                api_key: None,
                api_keys: Vec::new(),
                api_key_envs: Vec::new(),
                key_aliases: HashMap::new(),
                extra_headers: HashMap::new(),
                account_id: None,
                account_id_env: None,
                protocol: "openai".to_string(),
                base_url: "https://openrouter.ai/api/v1".to_string(),
                api_key_env: Some("OPENROUTER_API_KEY".to_string()),
                model: String::new(),
                context_window: 131_072,
                supports_tools: true,
                tool_capable_models: Vec::new(),
                preferred_models: Vec::new(),
                explicit_only_models: Vec::new(),
                timeout_secs: None,
                explicit_timeout_secs: None,
                explicit_model: false,
                priority: 20,
                capabilities: Vec::new(),
                embed_model: String::new(),
                rerank_model: String::new(),
                capability_tier: None,
                max_concurrent: None,
                max_concurrent_per_key: None,
                model_tiers: Vec::new(), lanes: Vec::new(),
            },
            PoolEntry {
                name: "groq".to_string(),
                provider: None,
                api_key: None,
                api_keys: Vec::new(),
                api_key_envs: Vec::new(),
                key_aliases: HashMap::new(),
                extra_headers: HashMap::new(),
                account_id: None,
                account_id_env: None,
                protocol: "openai".to_string(),
                base_url: "https://api.groq.com/openai/v1".to_string(),
                api_key_env: Some("GROQ_API_KEY".to_string()),
                model: String::new(),
                context_window: 131_072,
                supports_tools: true,
                tool_capable_models: Vec::new(),
                preferred_models: Vec::new(),
                explicit_only_models: Vec::new(),
                timeout_secs: None,
                explicit_timeout_secs: None,
                explicit_model: false,
                priority: 30,
                capabilities: Vec::new(),
                embed_model: String::new(),
                rerank_model: String::new(),
                capability_tier: None,
                max_concurrent: None,
                max_concurrent_per_key: None,
                model_tiers: Vec::new(), lanes: Vec::new(),
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shipped sample config must pin no model name anywhere: every pool
    /// entry and the local classifier negotiate live from the provider's
    /// current model list (empty model), so a provider retiring a model can
    /// never strand a fresh install on a dead name.
    #[test]
    fn sample_config_pins_no_model_names() {
        let config = generate_sample_config();
        assert!(!config.pool.is_empty());
        for entry in &config.pool {
            assert!(
                entry.model.is_empty(),
                "pool entry '{}' pins model '{}'",
                entry.name,
                entry.model
            );
        }
        let classifier = config.local_classifier.expect("sample classifier");
        assert!(classifier.model.is_empty());
    }

    #[test]
    fn test_autopick_config_fields_parse() {
        let toml_src = r#"
[[pool]]
name = "local-ollama"
protocol = "ollama"
base_url = "http://flyusa-32.example.ts.net:11434"
preferred_models = ["lfm2", "liquid-lfm", "llama3.1:8b"]
explicit_only_models = ["phi4-mini"]
timeout_secs = 25
explicit_timeout_secs = 120
"#;
        let cfg: RouterConfig = toml::from_str(toml_src).unwrap();
        let e = &cfg.pool[0];
        assert_eq!(
            e.preferred_models,
            vec!["lfm2", "liquid-lfm", "llama3.1:8b"]
        );
        assert_eq!(e.explicit_only_models, vec!["phi4-mini"]);
        assert_eq!(e.timeout_secs, Some(25));
        assert_eq!(e.explicit_timeout_secs, Some(120));
        assert!(e.is_explicit_only("phi4-mini:latest"));
        assert!(!e.is_explicit_only("lfm2:latest"));
        assert_eq!(e.preference_rank("lfm2:latest"), 0);
        assert_eq!(e.preference_rank("liquid-lfm:latest"), 1);
        assert_eq!(e.preference_rank("llama3.1:8b"), 2);
        assert!(e.preference_rank("unlisted:latest") > 2);
    }

    #[test]
    fn test_slice0_config_defaults_and_overrides() {
        let cfg: RouterConfig = toml::from_str(
            r#"
[routing.concurrency]
global = 3
per_entry = 2
per_key = 1
queue_timeout_secs = 9

[[pool]]
name = "cloud"
protocol = "openai"
base_url = "https://example.invalid/v1"
capability_tier = "standard"
max_concurrent = 7
max_concurrent_per_key = 3

[[pool.model_tiers]]
prefix = "example-strong-"
tier = "strong"

[[pool]]
name = "local-ollama"
protocol = "ollama"
base_url = "http://127.0.0.1:11434"
"#,
        )
        .unwrap();
        assert_eq!(cfg.routing.concurrency.global, 3);
        assert_eq!(
            cfg.pool[0].capability_tier_for_model("example-strong-1"),
            CapabilityTier::Strong
        );
        assert_eq!(
            cfg.pool[0].capability_tier_for_model("other"),
            CapabilityTier::Standard
        );
        assert_eq!(cfg.pool[0].effective_max_concurrent(&cfg.routing), 7);
        assert_eq!(
            cfg.pool[0].effective_max_concurrent_per_key(&cfg.routing),
            3
        );
        assert_eq!(
            cfg.pool[1].capability_tier_for_model("llama3.1:8b"),
            CapabilityTier::Weak
        );
        assert_eq!(cfg.pool[1].effective_max_concurrent(&cfg.routing), 1);

        let defaults: RouterConfig = toml::from_str("").unwrap();
        assert_eq!(defaults.routing.concurrency.global, 16);
        assert_eq!(defaults.routing.concurrency.per_entry, 4);
        assert_eq!(defaults.routing.concurrency.per_key, 2);
        assert_eq!(defaults.routing.concurrency.queue_timeout_secs, 120);
    }

    /// The shipped sample config must pin no model name anywhere: every pool
    /// entry and the local classifier negotiate live from the provider's
    /// current model list (empty model), so a provider retiring a model can
    /// never strand a fresh install on a dead name.

    #[test]
    fn test_request_timeout_defaults() {
        let mut e = generate_sample_config().pool.remove(0); // ollama
                                                             // Autopick local: 25s default so a slow pick cascades to cloud.
        assert_eq!(e.request_timeout(), std::time::Duration::from_secs(25));
        // Explicit local model: 120s default (phi4-mini reasoning).
        e.explicit_model = true;
        assert_eq!(e.request_timeout(), std::time::Duration::from_secs(120));
        // Configured values win.
        e.timeout_secs = Some(10);
        e.explicit_timeout_secs = Some(300);
        assert_eq!(e.request_timeout(), std::time::Duration::from_secs(300));
        e.explicit_model = false;
        assert_eq!(e.request_timeout(), std::time::Duration::from_secs(10));
    }

    #[test]
    fn provider_family_derivation_and_explicit_override() {
        let mut e = generate_sample_config().pool.remove(0); // local-ollama / ollama
        assert_eq!(e.provider_family(), "ollama");
        e.name = "gemini-7".to_string();
        e.protocol = "gemini".to_string();
        assert_eq!(e.provider_family(), "gemini");
        e.name = "nvidia-qwen".to_string();
        e.protocol = "openai".to_string();
        assert_eq!(e.provider_family(), "nvidia");
        e.name = "cohere".to_string();
        assert_eq!(e.provider_family(), "cohere");
        e.name = "cloudflare-workers".to_string();
        assert_eq!(e.provider_family(), "cloudflare");
        // Explicit provider wins over every derivation, canonicalized.
        e.provider = Some("  Acme-AI ".to_string());
        assert_eq!(e.provider_family(), "acme-ai");
        // Blank explicit provider derives as if absent.
        e.provider = Some("   ".to_string());
        assert_eq!(e.provider_family(), "cloudflare");
    }

    #[test]
    fn matches_pin_by_entry_name_or_family() {
        let mut e = generate_sample_config().pool.remove(1); // gemini
        e.name = "gemini-2".to_string();
        assert!(e.matches_pin("gemini-2"));
        assert!(e.matches_pin("GEMINI-2"));
        assert!(e.matches_pin("gemini"));
        assert!(e.matches_pin(" Gemini "));
        assert!(!e.matches_pin("gemini-3"));
        assert!(!e.matches_pin("groq"));
        assert!(!e.matches_pin(""));
    }

    #[test]
    fn provider_config_field_parses_and_families_order_by_priority() {
        let cfg: RouterConfig = toml::from_str(
            r#"
[[pool]]
name = "gemini-2"
protocol = "gemini"
base_url = "https://example.invalid"
priority = 12

[[pool]]
name = "nvidia-qwen"
protocol = "openai"
base_url = "https://example.invalid"
priority = 5

[[pool]]
name = "gemini"
protocol = "gemini"
base_url = "https://example.invalid"
priority = 10

[[pool]]
name = "acme-one"
provider = "acme"
protocol = "openai"
base_url = "https://example.invalid"
priority = 5
"#,
        )
        .unwrap();
        assert_eq!(cfg.pool[3].provider.as_deref(), Some("acme"));
        // nvidia/acme tie at priority 5 -> name order; gemini best is 10.
        assert_eq!(cfg.provider_families(), vec!["acme", "nvidia", "gemini"]);
        let gemini: Vec<&str> = cfg
            .family_entries("gemini")
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        assert_eq!(gemini, vec!["gemini", "gemini-2"]);
    }

    #[test]
    fn test_lane_serving() {
        let mut e = generate_sample_config().pool.remove(0);
        assert!(e.serves_lane("root") && e.serves_lane("child"));
        assert!(!e.lane_explicit("child"));
        e.lanes = vec!["child".to_string()];
        assert!(e.serves_lane("child") && e.lane_explicit("child"));
        assert!(!e.serves_lane("root"));
    }
}
