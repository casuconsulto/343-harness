use crate::capabilities::supports_image;
use crate::config::PoolEntry;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tracing::{debug, warn};

/// Pricing metadata resolved by the negotiator for a model.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelPricing {
    pub input_cost_per_m: Option<f64>,
    pub output_cost_per_m: Option<f64>,
    pub pricing_source: String, // "advertised" | "table" | "local_free" | "unknown"
}

impl ModelPricing {
    pub fn compute_cost(&self, prompt_tokens: u64, completion_tokens: u64) -> Option<f64> {
        if self.pricing_source == "local_free" {
            return Some(0.0);
        }
        if self.input_cost_per_m.is_none() && self.output_cost_per_m.is_none() {
            return None;
        }
        let in_m = self.input_cost_per_m.unwrap_or(0.0);
        let out_m = self.output_cost_per_m.unwrap_or(0.0);
        Some(
            (prompt_tokens as f64 / 1_000_000.0) * in_m
                + (completion_tokens as f64 / 1_000_000.0) * out_m,
        )
    }
}

/// A single model discovered live from a provider endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NegotiatedModel {
    pub id: String,
    pub provider: String,
    pub protocol: String,
    /// Advertised or estimated USD cost per 1M input tokens (`None` if unknown).
    pub input_cost_per_m: Option<f64>,
    /// Advertised or estimated USD cost per 1M output tokens (`None` if unknown).
    pub output_cost_per_m: Option<f64>,
    pub context_length: Option<usize>,
    pub supports_tools: bool,
    /// Known vision-capable: provider-advertised (`architecture.modality`
    /// on OpenRouter) where the wire says so, else the capability table.
    pub supports_vision: bool,
    pub pricing_source: String, // "advertised" | "table" | "local_free" | "unknown"
}

impl NegotiatedModel {
    /// Combined rough cost score for sorting cheapest-first (per 1M tokens blended).
    pub fn sort_cost(&self) -> f64 {
        match (self.input_cost_per_m, self.output_cost_per_m) {
            (Some(i), Some(o)) => i + o * 3.0,
            (Some(i), None) => i * 4.0,
            (None, Some(o)) => o * 4.0,
            (None, None) => {
                if self.id.ends_with(":free") || self.protocol == "ollama" {
                    0.0
                } else {
                    10.0 // Unknown paid model ranks after known cheap/free models
                }
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OllamaLiveness {
    pub up: bool,
    pub base_url: String,
    pub models: Vec<String>,
    pub checked_at_unix: i64,
}

struct CachedProviderModels {
    fetched_at: Instant,
    models: Vec<NegotiatedModel>,
}

struct CachedLiveness {
    checked_at: Instant,
    status: OllamaLiveness,
}

/// Discovers live models from providers, caches them with a TTL, and selects the
/// cheapest capable model when a request or config omits an explicit model name.
pub struct ModelNegotiator {
    cache: HashMap<String, CachedProviderModels>,
    ollama_liveness: HashMap<String, CachedLiveness>,
    model_ttl: Duration,
    liveness_up_ttl: Duration,
    liveness_down_ttl: Duration,
}

impl Default for ModelNegotiator {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelNegotiator {
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
            ollama_liveness: HashMap::new(),
            model_ttl: Duration::from_secs(15 * 60),
            liveness_up_ttl: Duration::from_secs(60),
            liveness_down_ttl: Duration::from_secs(30),
        }
    }

    /// Cached fast liveness probe against an Ollama endpoint (`/api/tags`, 2s connect timeout).
    pub async fn check_ollama_liveness(&mut self, base_url: &str) -> OllamaLiveness {
        let normalized = normalize_ollama_base(base_url);
        if let Some(cached) = self.ollama_liveness.get(&normalized) {
            let ttl = if cached.status.up {
                self.liveness_up_ttl
            } else {
                self.liveness_down_ttl
            };
            if cached.checked_at.elapsed() < ttl {
                return cached.status.clone();
            }
        }

        let probe_client = Client::builder()
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap_or_default();

        let tags_url = format!("{}/api/tags", normalized);
        let now_unix = chrono::Utc::now().timestamp();

        let status = match probe_client.get(&tags_url).send().await {
            Ok(resp) if resp.status().is_success() => {
                let mut models = Vec::new();
                if let Ok(json) = resp.json::<Value>().await {
                    if let Some(arr) = json.get("models").and_then(|v| v.as_array()) {
                        for m in arr {
                            if let Some(name) = m.get("name").and_then(|n| n.as_str()) {
                                if !is_excluded_non_chat_model(name) {
                                    models.push(name.to_string());
                                }
                            }
                        }
                    }
                }
                OllamaLiveness {
                    up: true,
                    base_url: normalized.clone(),
                    models,
                    checked_at_unix: now_unix,
                }
            }
            Ok(resp) => {
                debug!("Ollama probe {} returned HTTP {}", tags_url, resp.status());
                OllamaLiveness {
                    up: false,
                    base_url: normalized.clone(),
                    models: Vec::new(),
                    checked_at_unix: now_unix,
                }
            }
            Err(e) => {
                debug!("Ollama probe {} unreachable: {}", tags_url, e);
                OllamaLiveness {
                    up: false,
                    base_url: normalized.clone(),
                    models: Vec::new(),
                    checked_at_unix: now_unix,
                }
            }
        };

        self.ollama_liveness.insert(
            normalized,
            CachedLiveness {
                checked_at: Instant::now(),
                status: status.clone(),
            },
        );
        status
    }

    /// Returns cached or freshly negotiated models for a single pool entry.
    pub async fn models_for_entry(
        &mut self,
        client: &Client,
        entry: &PoolEntry,
    ) -> Vec<NegotiatedModel> {
        if let Some(cached) = self.cache.get(&entry.name) {
            if cached.fetched_at.elapsed() < self.model_ttl {
                return cached.models.clone();
            }
        }

        let fetch_started = Instant::now();
        let models = match entry.protocol.as_str() {
            "ollama" => self.fetch_ollama_models(entry).await,
            "gemini" => fetch_gemini_models_standalone(client, entry).await,
            "anthropic" => Vec::new(),
            _ => fetch_openai_models_standalone(client, entry).await,
        };
        if models.is_empty() {
            warn!(
                "[negotiate] entry={} protocol={} models=0 dur_ms={} (fetch failed or empty; not cached)",
                entry.name,
                entry.protocol,
                fetch_started.elapsed().as_millis()
            );
        } else {
            tracing::info!(
                "[negotiate] entry={} protocol={} models={} dur_ms={}",
                entry.name,
                entry.protocol,
                models.len(),
                fetch_started.elapsed().as_millis()
            );
        }

        if !models.is_empty() {
            self.cache.insert(
                entry.name.clone(),
                CachedProviderModels {
                    fetched_at: Instant::now(),
                    models: models.clone(),
                },
            );
        }
        models
    }

    /// Negotiates the cheapest capable model for `entry` and carries its pricing through.
    /// If `entry.model` is explicitly non-empty and not `"auto"`, returns it with its cached or table pricing.
    pub async fn resolve_model_with_pricing(
        &mut self,
        client: &Client,
        entry: &PoolEntry,
        requires_tools: bool,
        requires_image: bool,
    ) -> Option<(String, ModelPricing)> {
        let configured = entry.model.trim();
        if !configured.is_empty() && !configured.eq_ignore_ascii_case("auto") {
            // Pinned model: it is the only model this entry can serve, so
            // an image request it cannot do means the entry cannot serve
            // this request at all — return None and let the router move on.
            if requires_image {
                let capable = self
                    .cached_supports_vision(&entry.name, configured)
                    .unwrap_or_else(|| supports_image(configured));
                if !capable {
                    return None;
                }
            }
            let pricing = self.pricing_for_cached_model(&entry.name, &entry.protocol, configured);
            return Some((configured.to_string(), pricing));
        }

        let models = self.models_for_entry(client, entry).await;
        let picked = select_autopick(models, entry, requires_tools, requires_image)?;
        debug!(
            "[negotiator] Selected model '{}' for entry '{}' (pricing_source={})",
            picked.id, entry.name, picked.pricing_source
        );
        Some((
            picked.id.clone(),
            ModelPricing {
                input_cost_per_m: picked.input_cost_per_m,
                output_cost_per_m: picked.output_cost_per_m,
                pricing_source: picked.pricing_source.clone(),
            },
        ))
    }

    /// Look up a cached model's vision flag (no network call): `Some` when
    /// this entry's negotiated list already contains the model id,
    /// `None` when the cache has nothing to say — callers fall back to
    /// the capability table then.
    pub fn cached_supports_vision(&self, entry_name: &str, model_id: &str) -> Option<bool> {
        self.cache.get(entry_name).and_then(|cached| {
            cached
                .models
                .iter()
                .find(|m| m.id == model_id)
                .map(|m| m.supports_vision)
        })
    }

    /// Look up pricing for `model_id` in the already-populated in-memory cache (no network call),
    /// falling back to the provider pricing table.
    pub fn pricing_for_cached_model(
        &self,
        entry_name: &str,
        protocol: &str,
        model_id: &str,
    ) -> ModelPricing {
        if protocol == "ollama" {
            return ModelPricing {
                input_cost_per_m: Some(0.0),
                output_cost_per_m: Some(0.0),
                pricing_source: "local_free".to_string(),
            };
        }
        if let Some(cached) = self.cache.get(entry_name) {
            // Exact match first, then the `~`-canonicalised id: a provider
            // may echo `~x` where `/v1/models` advertised `x` (or vice
            // versa), and that must not silently drop advertised pricing
            // to the table fallback. See `ledger::canonical_model_id`.
            let canonical = crate::ledger::canonical_model_id(model_id);
            if let Some(found) = cached
                .models
                .iter()
                .find(|m| m.id == model_id || m.id == canonical)
            {
                return ModelPricing {
                    input_cost_per_m: found.input_cost_per_m,
                    output_cost_per_m: found.output_cost_per_m,
                    pricing_source: found.pricing_source.clone(),
                };
            }
        }
        let (in_c, out_c, src) = pricing_for_provider_model(protocol, model_id);
        ModelPricing {
            input_cost_per_m: in_c,
            output_cost_per_m: out_c,
            pricing_source: src.to_string(),
        }
    }

    /// Negotiates the cheapest capable model for `entry`.
    /// If `entry.model` is explicitly non-empty and not `"auto"`, returns it directly.
    pub async fn resolve_model_for_entry(
        &mut self,
        client: &Client,
        entry: &PoolEntry,
        requires_tools: bool,
        requires_image: bool,
    ) -> Option<String> {
        self.resolve_model_with_pricing(client, entry, requires_tools, requires_image)
            .await
            .map(|(m, _)| m)
    }

    /// Aggregates live negotiated models across all configured pool entries for `GET /v1/models`
    /// using parallel per-provider fetches (4s timeout each) so slow providers never stall the list.
    pub async fn list_all_models(
        &mut self,
        client: &Client,
        pool: &[PoolEntry],
    ) -> Vec<NegotiatedModel> {
        let mut all = Vec::new();
        let mut to_fetch = Vec::new();

        for entry in pool {
            if let Some(cached) = self.cache.get(&entry.name) {
                if cached.fetched_at.elapsed() < self.model_ttl {
                    all.extend(cached.models.clone());
                    continue;
                }
            }
            if entry.protocol == "ollama" {
                let models = self.fetch_ollama_models(entry).await;
                if !models.is_empty() {
                    self.cache.insert(
                        entry.name.clone(),
                        CachedProviderModels {
                            fetched_at: Instant::now(),
                            models: models.clone(),
                        },
                    );
                    all.extend(models);
                }
            } else if entry.is_configured() {
                to_fetch.push(entry.clone());
            }
        }

        if !to_fetch.is_empty() {
            let mut join_set = tokio::task::JoinSet::new();
            for entry in to_fetch {
                let c = client.clone();
                join_set.spawn(async move {
                    let models = match entry.protocol.as_str() {
                        "gemini" => fetch_gemini_models_standalone(&c, &entry).await,
                        "anthropic" => Vec::new(),
                        _ => fetch_openai_models_standalone(&c, &entry).await,
                    };
                    (entry, models)
                });
            }

            while let Some(res) = join_set.join_next().await {
                if let Ok((entry, mut models)) = res {
                    if !models.is_empty() {
                        self.cache.insert(
                            entry.name.clone(),
                            CachedProviderModels {
                                fetched_at: Instant::now(),
                                models: models.clone(),
                            },
                        );
                    } else if !entry.model.trim().is_empty() && entry.model != "auto" {
                        let (in_c, out_c, src) =
                            pricing_for_provider_model(&entry.protocol, &entry.model);
                        models.push(NegotiatedModel {
                            id: entry.model.clone(),
                            provider: entry.name.clone(),
                            protocol: entry.protocol.clone(),
                            input_cost_per_m: in_c,
                            output_cost_per_m: out_c,
                            context_length: Some(entry.context_window),
                            supports_tools: entry.supports_tools,
                            supports_vision: supports_image(&entry.model),
                            pricing_source: src.to_string(),
                        });
                    }
                    all.extend(models);
                }
            }
        }

        all.sort_by(|a, b| {
            a.sort_cost()
                .partial_cmp(&b.sort_cost())
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.provider.cmp(&b.provider))
        });
        all
    }

    async fn fetch_ollama_models(&mut self, entry: &PoolEntry) -> Vec<NegotiatedModel> {
        let live = self.check_ollama_liveness(&entry.base_url).await;
        if !live.up {
            return Vec::new();
        }
        live.models
            .into_iter()
            .map(|id| {
                let vision = supports_image(&id);
                // Per-model tool capability: entry config override or
                // seeded family table, never entry-blanket true.
                let tools = entry.model_supports_tools(&id);
                NegotiatedModel {
                    id,
                    provider: entry.name.clone(),
                    protocol: "ollama".to_string(),
                    input_cost_per_m: Some(0.0),
                    output_cost_per_m: Some(0.0),
                    context_length: Some(entry.context_window),
                    supports_tools: tools,
                    supports_vision: vision,
                    pricing_source: "local_free".to_string(),
                }
            })
            .collect()
    }
}

/// Autopick one model from an entry's negotiated list.
///
/// Filters, in order: explicit-only models are never autopicked;
/// tool requests only land on tool-capable models (none capable ->
/// `None`, entry skipped, never a non-tool model); image requests
/// only on vision-capable models. Survivors sort by the entry's
/// `preferred_models` rank, then cost, then context length. The
/// sort is stable, so unlisted equal-cost models keep discovery
/// (`/api/tags`) order. Explicitly requested/pinned models never
/// reach here — `resolve_model_with_pricing` returns them first.
pub fn select_autopick(
    models: Vec<NegotiatedModel>,
    entry: &PoolEntry,
    requires_tools: bool,
    requires_image: bool,
) -> Option<NegotiatedModel> {
    let mut models: Vec<NegotiatedModel> = models
        .into_iter()
        .filter(|m| !entry.is_explicit_only(&m.id))
        .filter(|m| !requires_tools || m.supports_tools)
        .filter(|m| !requires_image || m.supports_vision)
        .collect();
    models.sort_by(|a, b| {
        entry
            .preference_rank(&a.id)
            .cmp(&entry.preference_rank(&b.id))
            .then_with(|| {
                a.sort_cost()
                    .partial_cmp(&b.sort_cost())
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| {
                b.context_length
                    .unwrap_or(0)
                    .cmp(&a.context_length.unwrap_or(0))
            })
    });
    models.into_iter().next()
}

async fn fetch_gemini_models_standalone(
    client: &Client,
    entry: &PoolEntry,
) -> Vec<NegotiatedModel> {
    let keys = entry.resolved_keys();
    let Some((key, _)) = keys.first() else {
        return Vec::new();
    };

    let base = entry.base_url.trim_end_matches('/');
    let url = format!("{}/models?key={}", base, key);

    let fut = async {
        let resp = match client
            .get(&url)
            .timeout(Duration::from_secs(4))
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                warn!("Gemini /models returned HTTP {}", r.status());
                return Vec::new();
            }
            Err(e) => {
                debug!("Gemini /models error: {}", e);
                return Vec::new();
            }
        };

        let Ok(json) = resp.json::<Value>().await else {
            return Vec::new();
        };

        let mut out = Vec::new();
        if let Some(arr) = json.get("models").and_then(|v| v.as_array()) {
            for m in arr {
                let methods = m
                    .get("supportedGenerationMethods")
                    .and_then(|v| v.as_array());
                let supports_gen = methods
                    .map(|ms| ms.iter().any(|x| x.as_str() == Some("generateContent")))
                    .unwrap_or(false);
                if !supports_gen {
                    continue;
                }

                let raw_name = m.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let id = raw_name.strip_prefix("models/").unwrap_or(raw_name);
                if id.is_empty() || is_excluded_non_chat_model(id) {
                    continue;
                }

                let ctx = m
                    .get("inputTokenLimit")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize);
                let (in_c, out_c, src) = pricing_for_provider_model("gemini", id);

                out.push(NegotiatedModel {
                    id: id.to_string(),
                    provider: entry.name.clone(),
                    protocol: "gemini".to_string(),
                    input_cost_per_m: in_c,
                    output_cost_per_m: out_c,
                    context_length: ctx,
                    supports_tools: true,
                    supports_vision: supports_image(id),
                    pricing_source: src.to_string(),
                });
            }
        }
        out
    };

    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .unwrap_or_default()
}

async fn fetch_openai_models_standalone(
    client: &Client,
    entry: &PoolEntry,
) -> Vec<NegotiatedModel> {
    let keys = entry.resolved_keys();
    let api_key = keys.first().map(|(k, _)| k.as_str());

    let base = entry.resolved_base_url();
    let trimmed = base.trim_end_matches('/');
    let url = if trimmed.ends_with("/chat/completions") {
        trimmed.replace("/chat/completions", "/models")
    } else if trimmed.ends_with("/models") {
        trimmed.to_string()
    } else {
        format!("{}/models", trimmed)
    };

    let fut = async {
        let mut req = client.get(&url).timeout(Duration::from_secs(4));
        if let Some(k) = api_key {
            req = req.header("Authorization", format!("Bearer {}", k));
        }
        for (h, v) in &entry.extra_headers {
            req = req.header(h, v);
        }

        let resp = match req.send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                debug!("{} /models returned HTTP {}", entry.name, r.status());
                return Vec::new();
            }
            Err(e) => {
                debug!("{} /models error: {}", entry.name, e);
                return Vec::new();
            }
        };

        let Ok(json) = resp.json::<Value>().await else {
            return Vec::new();
        };

        let mut out = Vec::new();
        if let Some(arr) = json.get("data").and_then(|v| v.as_array()) {
            for m in arr {
                let id = m.get("id").and_then(|v| v.as_str()).unwrap_or("");
                if id.is_empty() || is_excluded_non_chat_model(id) {
                    continue;
                }

                // OpenRouter advertises `pricing.prompt` and `pricing.completion` in USD per token
                // Note: OpenRouter uses "-1" as a sentinel for dynamic/router pricing; treat < 0.0 as unknown.
                let (in_c, out_c, src) = if let Some(pricing) = m.get("pricing") {
                    let p = pricing
                        .get("prompt")
                        .and_then(parse_f64_flexible)
                        .filter(|&v| v >= 0.0)
                        .map(|per_tok| per_tok * 1_000_000.0);
                    let c = pricing
                        .get("completion")
                        .and_then(parse_f64_flexible)
                        .filter(|&v| v >= 0.0)
                        .map(|per_tok| per_tok * 1_000_000.0);
                    if p.is_some() || c.is_some() {
                        (p, c, "advertised")
                    } else {
                        pricing_for_provider_model(&entry.protocol, id)
                    }
                } else {
                    pricing_for_provider_model(&entry.protocol, id)
                };

                let ctx = m
                    .get("context_length")
                    .or_else(|| m.get("context_window"))
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize);

                // Skip tiny context models (< 4096) when context is advertised
                if let Some(c) = ctx {
                    if c < 4096 {
                        continue;
                    }
                }

                let supports_tools = m
                    .get("supported_parameters")
                    .and_then(|v| v.as_array())
                    .map(|params| params.iter().any(|p| p.as_str() == Some("tools")))
                    .unwrap_or(entry.supports_tools);

                // OpenRouter advertises `architecture.modality` ("text->text",
                // "text+image->text", ...): the live wire wins when present,
                // the capability table is the fallback for providers that
                // do not advertise it (groq, plain OpenAI lists).
                let supports_vision = m
                    .get("architecture")
                    .and_then(|a| a.get("modality"))
                    .and_then(|v| v.as_str())
                    .map(|modality| modality.contains("image"))
                    .unwrap_or_else(|| supports_image(id));

                out.push(NegotiatedModel {
                    id: id.to_string(),
                    provider: entry.name.clone(),
                    protocol: entry.protocol.clone(),
                    input_cost_per_m: in_c,
                    output_cost_per_m: out_c,
                    context_length: ctx,
                    supports_tools,
                    supports_vision,
                    pricing_source: src.to_string(),
                });
            }
        }
        out
    };

    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .unwrap_or_default()
}

pub fn normalize_ollama_base(base_url: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    let stripped = trimmed
        .strip_suffix("/v1")
        .or_else(|| trimmed.strip_suffix("/api/chat"))
        .or_else(|| trimmed.strip_suffix("/api/generate"))
        .unwrap_or(trimmed);
    if stripped.starts_with("http://") || stripped.starts_with("https://") {
        stripped.to_string()
    } else {
        format!("http://{}", stripped)
    }
}

fn parse_f64_flexible(v: &Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok()))
}

/// Filter out non-chat / non-text models (TTS, Whisper, embeddings, image-gen, moderation, etc.).
pub fn is_excluded_non_chat_model(id: &str) -> bool {
    let s = id.to_lowercase();
    const EXCLUDE: &[&str] = &[
        "tts",
        "whisper",
        "embed",
        "embedding",
        "image",
        "imagen",
        "guard",
        "moderation",
        "audio",
        "lyria",
        "veo",
        "aqa",
        "nano-banana",
        "transcribe",
        "speech",
        "rerank",
        "vision-preview",
        "robotics",
        "computer-use",
        "deep-research",
    ];
    EXCLUDE.iter().any(|kw| s.contains(kw))
}

/// Provider pricing table fallback when `/models` does not advertise pricing.
fn pricing_for_provider_model(
    protocol: &str,
    model: &str,
) -> (Option<f64>, Option<f64>, &'static str) {
    let m = model.to_lowercase();
    if protocol == "ollama" {
        return (Some(0.0), Some(0.0), "local_free");
    }
    if m.ends_with(":free") {
        return (Some(0.0), Some(0.0), "advertised");
    }
    if protocol == "gemini" || m.contains("gemini") {
        if m.contains("flash-lite") {
            return (Some(0.10), Some(0.40), "table");
        }
        if m.contains("flash") {
            return (Some(0.15), Some(0.60), "table");
        }
        if m.contains("pro") {
            return (Some(1.25), Some(5.00), "table");
        }
    }
    if m.contains("llama-3.1-8b") || m.contains("8b-instant") {
        return (Some(0.05), Some(0.08), "table");
    }
    if m.contains("llama-3.3-70b") {
        return (Some(0.59), Some(0.79), "table");
    }
    if m.contains("codestral") {
        return (Some(0.30), Some(0.90), "table");
    }
    if m.contains("mistral-small") {
        return (Some(0.10), Some(0.30), "table");
    }
    (None, None, "unknown")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::generate_sample_config;

    fn model(id: &str, tools: bool) -> NegotiatedModel {
        NegotiatedModel {
            id: id.to_string(),
            provider: "local-ollama".to_string(),
            protocol: "ollama".to_string(),
            input_cost_per_m: Some(0.0),
            output_cost_per_m: Some(0.0),
            context_length: Some(32768),
            supports_tools: tools,
            supports_vision: false,
            pricing_source: "local_free".to_string(),
        }
    }

    fn local_entry() -> PoolEntry {
        let mut e = generate_sample_config().pool.remove(0);
        e.preferred_models = vec![
            "lfm2".to_string(),
            "liquid-lfm".to_string(),
            "llama3.1:8b".to_string(),
        ];
        e.explicit_only_models = vec!["phi4-mini".to_string()];
        e
    }

    /// /api/tags order on the lenovo, dec 16 2026.
    fn lenovo_models() -> Vec<NegotiatedModel> {
        vec![
            model("lfm2:latest", false),
            model("phi4-mini:latest", true),
            model("liquid-lfm:latest", true),
            model("llama3.1:8b", true),
        ]
    }

    #[test]
    fn test_autopick_completion_preferred_order() {
        let e = local_entry();
        let picked = select_autopick(lenovo_models(), &e, false, false).unwrap();
        assert_eq!(picked.id, "lfm2:latest");
    }

    #[test]
    fn test_autopick_tool_preferred_order_skips_explicit_only() {
        // phi4-mini is first tool-capable in tags order and must never
        // be autopicked; liquid-lfm outranks llama3.1:8b (timed probe
        // dec 16: tool call 2.4s vs 11.8s).
        let e = local_entry();
        let picked = select_autopick(lenovo_models(), &e, true, false).unwrap();
        assert_eq!(picked.id, "liquid-lfm:latest");
    }

    #[test]
    fn test_autopick_never_explicit_only_even_when_alone() {
        let e = local_entry();
        let only_phi = vec![model("phi4-mini:latest", true)];
        assert!(select_autopick(only_phi.clone(), &e, false, false).is_none());
        assert!(select_autopick(only_phi, &e, true, false).is_none());
    }

    #[test]
    fn test_autopick_unlisted_after_listed_stable() {
        let e = local_entry();
        let models = vec![
            model("some-new-model:latest", false),
            model("llama3.1:8b", true),
            model("another-unlisted:latest", false),
        ];
        // Listed model wins over unlisted regardless of tags order.
        assert_eq!(
            select_autopick(models.clone(), &e, false, false)
                .unwrap()
                .id,
            "llama3.1:8b"
        );
        // Among unlisted, original order is kept (stable).
        let unlisted = vec![models[0].clone(), models[2].clone()];
        assert_eq!(
            select_autopick(unlisted, &e, false, false).unwrap().id,
            "some-new-model:latest"
        );
    }

    #[test]
    fn test_autopick_no_tool_capable_returns_none() {
        // Entry cannot serve a tool request: None -> router skips to
        // cloud, never a non-tool model.
        let e = local_entry();
        let models = vec![model("lfm2:latest", false)];
        assert!(select_autopick(models, &e, true, false).is_none());
    }

    #[tokio::test]
    async fn test_explicit_only_model_still_routes_when_named() {
        // Pinned/named model bypasses autopick filters entirely.
        let mut e = local_entry();
        e.model = "phi4-mini:latest".to_string();
        let mut neg = ModelNegotiator::new();
        let client = Client::new();
        let (picked, _) = neg
            .resolve_model_with_pricing(&client, &e, true, false)
            .await
            .unwrap();
        assert_eq!(picked, "phi4-mini:latest");
    }

    #[test]
    fn test_excluded_models_filter() {
        assert!(is_excluded_non_chat_model("gemini-2.5-flash-preview-tts"));
        assert!(is_excluded_non_chat_model("whisper-large-v3"));
        assert!(is_excluded_non_chat_model("text-embedding-004"));
        assert!(is_excluded_non_chat_model("gemini-3.1-flash-image"));
        assert!(!is_excluded_non_chat_model("gemini-3.8-flash"));
        assert!(!is_excluded_non_chat_model(
            "meta-llama/llama-3.3-70b-instruct:free"
        ));
    }
}
