use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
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
    #[serde(skip)]
    pub quotas_from_file: bool,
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
    #[serde(default = "default_true")]
    pub ollama_first: bool,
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
            archive_enabled: true,
            archive_path: String::new(),
            archive_tier: default_archive_tier(),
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
    pub protocol: String, // "openai" | "anthropic" | "gemini" | "ollama" | "cloudflare"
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
    #[serde(default = "default_priority")]
    pub priority: u32,
}

impl PoolEntry {
    /// Resolve `base_url`, substituting `{account_id}` if configured (e.g. Cloudflare Workers AI).
    pub fn resolved_base_url(&self) -> String {
        if self.base_url.contains("{account_id}") {
            let acct = self
                .account_id
                .clone()
                .or_else(|| self.account_id_env.as_ref().and_then(|v| std::env::var(v).ok()))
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
                .or_else(|| self.account_id_env.as_ref().and_then(|v| std::env::var(v).ok()))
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
    let mut config: RouterConfig = toml::from_str(&content)
        .with_context(|| format!("Failed to parse TOML in {:?}", path))?;
    config.quotas_from_file = content.contains("[quotas");

    Ok(config)
}

/// Zero-hardcoded-model sample config: every entry negotiates its model live from the provider.
pub fn generate_sample_config() -> RouterConfig {
    RouterConfig {
        routing: RoutingConfig::default(),
        quotas: default_quota_caps(),
        quotas_from_file: false,
        local_classifier: Some(LocalClassifierConfig {
            enabled: true,
            base_url: default_ollama_url(),
            model: String::new(),
            purpose: "intent_routing".to_string(),
        }),
        pool: vec![
            PoolEntry {
                name: "local-ollama".to_string(),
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
                priority: 5,
            },
            PoolEntry {
                name: "gemini".to_string(),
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
                priority: 10,
            },
            PoolEntry {
                name: "openrouter".to_string(),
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
                priority: 20,
            },
            PoolEntry {
                name: "groq".to_string(),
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
                priority: 30,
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
}
