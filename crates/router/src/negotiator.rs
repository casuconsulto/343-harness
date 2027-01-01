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
    pub pricing_source: String, // "advertised" | "local_free" | "unknown"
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
    /// Provider-advertised USD cost per 1M input tokens (`None` if unknown).
    pub input_cost_per_m: Option<f64>,
    /// Provider-advertised USD cost per 1M output tokens (`None` if unknown).
    pub output_cost_per_m: Option<f64>,
    pub context_length: Option<usize>,
    pub supports_tools: bool,
    /// Known vision-capable: provider-advertised (`architecture.modality`
    /// on OpenRouter) where the wire says so, else the capability table.
    pub supports_vision: bool,
    pub pricing_source: String, // "advertised" | "local_free" | "unknown"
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
                    // No advertised price: rank after every model whose cost is
                    // actually known, however expensive. Selection among
                    // unknown-priced models falls to `unknown_cost_rank`, an
                    // ordering heuristic only -- it never invents a price.
                    f64::MAX / 4.0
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
            "anthropic" => fetch_anthropic_models_standalone(client, entry).await,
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
    /// If `entry.model` is explicitly non-empty and not `"auto"`, returns it with its cached advertised pricing, if any.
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
    /// Pricing is never guessed from the model name: a cache miss is `unknown`
    /// (except local Ollama, which is free by construction).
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
        let (in_c, out_c, src) = fallback_pricing(protocol, model_id);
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
                        "anthropic" => fetch_anthropic_models_standalone(&c, &entry).await,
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
                            fallback_pricing(&entry.protocol, &entry.model);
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
                .then_with(|| {
                    unknown_cost_rank(&a.id)
                        .partial_cmp(&unknown_cost_rank(&b.id))
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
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
                unknown_cost_rank(&a.id)
                    .partial_cmp(&unknown_cost_rank(&b.id))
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
        parse_gemini_models(&json, entry)
    };

    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .unwrap_or_default()
}

/// Parse a Gemini `GET /models` payload. Gemini does not advertise pricing in
/// its model list, so every model here carries `pricing_source = "unknown"`
/// with `None` costs -- never a guessed price from the model name.
fn parse_gemini_models(json: &Value, entry: &PoolEntry) -> Vec<NegotiatedModel> {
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
            let (in_c, out_c, src) = fallback_pricing("gemini", id);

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
}

async fn fetch_anthropic_models_standalone(
    client: &Client,
    entry: &PoolEntry,
) -> Vec<NegotiatedModel> {
    let keys = entry.resolved_keys();
    let Some((key, _)) = keys.first() else {
        return Vec::new();
    };

    let base = entry.base_url.trim_end_matches('/');
    let base = base.strip_suffix("/messages").unwrap_or(base);
    let url = format!("{}/models", base);

    let fut = async {
        let resp = match client
            .get(&url)
            .timeout(Duration::from_secs(4))
            .header("x-api-key", key.as_str())
            .header("anthropic-version", "2023-06-01")
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                debug!("Anthropic /models returned HTTP {}", r.status());
                return Vec::new();
            }
            Err(e) => {
                debug!("Anthropic /models error: {}", e);
                return Vec::new();
            }
        };

        let Ok(json) = resp.json::<Value>().await else {
            return Vec::new();
        };
        parse_anthropic_models(&json, entry)
    };

    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .unwrap_or_default()
}

/// Parse an Anthropic `GET /models` payload (`data[].id`, optionally
/// `max_input_tokens`). Anthropic does not advertise pricing in its model
/// list, so pricing is honestly `unknown`.
fn parse_anthropic_models(json: &Value, entry: &PoolEntry) -> Vec<NegotiatedModel> {
    let mut out = Vec::new();
    if let Some(arr) = json.get("data").and_then(|v| v.as_array()) {
        for m in arr {
            let id = m.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if id.is_empty() || is_excluded_non_chat_model(id) {
                continue;
            }
            let ctx = m
                .get("max_input_tokens")
                .or_else(|| m.get("context_length"))
                .and_then(|v| v.as_u64())
                .map(|n| n as usize);
            let (in_c, out_c, src) = fallback_pricing("anthropic", id);
            out.push(NegotiatedModel {
                id: id.to_string(),
                provider: entry.name.clone(),
                protocol: "anthropic".to_string(),
                input_cost_per_m: in_c,
                output_cost_per_m: out_c,
                context_length: ctx,
                supports_tools: entry.supports_tools,
                supports_vision: supports_image(id),
                pricing_source: src.to_string(),
            });
        }
    }
    out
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
        parse_openai_models(&json, entry)
    };

    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .unwrap_or_default()
}

/// Parse an OpenAI-compatible `GET /models` payload (`data[].id`), carrying
/// provider-advertised pricing through when the payload includes it.
fn parse_openai_models(json: &Value, entry: &PoolEntry) -> Vec<NegotiatedModel> {
    let mut out = Vec::new();
    if let Some(arr) = json.get("data").and_then(|v| v.as_array()) {
        for m in arr {
            let id = m.get("id").and_then(|v| v.as_str()).unwrap_or("");
            if id.is_empty() || is_excluded_non_chat_model(id) {
                continue;
            }

            let (in_c, out_c, src) = match advertised_pricing(m) {
                Some((p, c)) => (p, c, "advertised"),
                None => fallback_pricing(&entry.protocol, id),
            };

            let ctx = m
                .get("context_length")
                .or_else(|| m.get("context_window"))
                .and_then(|v| v.as_u64())
                .map(|n| n as usize);

            // Skip tiny context models (< 4096) when context is advertised:
            // below the capability floor for chat routing.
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

            // OpenRouter advertises `architecture.modality`
            // ("text->text", "text+image->text", ...): live wire wins
            // when present, capability table is the fallback.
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
}

/// Extract provider-advertised pricing from one model-list entry, as USD per
/// 1M tokens. Recognized shapes, and only these (units must be unambiguous):
///
/// - `pricing.prompt` / `pricing.completion`: USD per token (OpenRouter).
///   `"-1"` is OpenRouter's dynamic/router sentinel and means unknown.
/// - `pricing.input_per_million` / `pricing.output_per_million`, or the same
///   keys at the top level of the entry: USD per 1M tokens, as named.
///
/// Returns `None` when the provider advertised no usable price; the caller
/// then records pricing as unknown rather than guessing.
fn advertised_pricing(m: &Value) -> Option<(Option<f64>, Option<f64>)> {
    let non_negative = |v: Option<&Value>| {
        v.and_then(parse_f64_flexible).filter(|&x| x >= 0.0)
    };

    if let Some(pricing) = m.get("pricing") {
        let per_token_in = non_negative(pricing.get("prompt")).map(|v| v * 1_000_000.0);
        let per_token_out = non_negative(pricing.get("completion")).map(|v| v * 1_000_000.0);
        if per_token_in.is_some() || per_token_out.is_some() {
            return Some((per_token_in, per_token_out));
        }
        let per_m_in = non_negative(pricing.get("input_per_million"));
        let per_m_out = non_negative(pricing.get("output_per_million"));
        if per_m_in.is_some() || per_m_out.is_some() {
            return Some((per_m_in, per_m_out));
        }
    }

    let top_in = non_negative(m.get("input_per_million"));
    let top_out = non_negative(m.get("output_per_million"));
    if top_in.is_some() || top_out.is_some() {
        return Some((top_in, top_out));
    }

    None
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

/// Pricing when the provider's model list advertised none.
///
/// Only two facts are knowable without a price list, and neither is a guess
/// from a model-family name: local Ollama costs nothing (`local_free`), and
/// an id ending in `:free` is the provider's own free-tier marker in the
/// advertised id itself (`advertised` zero). Everything else is honestly
/// `unknown` with `None` costs -- an explicit config pin still works, it
/// just carries unknown pricing until the provider advertises some.
fn fallback_pricing(protocol: &str, model: &str) -> (Option<f64>, Option<f64>, &'static str) {
    if protocol == "ollama" {
        return (Some(0.0), Some(0.0), "local_free");
    }
    if model.to_lowercase().ends_with(":free") {
        return (Some(0.0), Some(0.0), "advertised");
    }
    (None, None, "unknown")
}

/// Relative ordering rank for models with no advertised price. Lower sorts
/// first. This is *not* pricing and is never recorded as a cost: it only
/// breaks ties among unknown-priced models, using generic signals in the
/// advertised id itself -- an explicit parameter size (`8b` before `70b`)
/// and plain-English tier words (`lite`/`mini`/`small`/`flash` before
/// `pro`/`large`/`max`). No model or family names are matched.
fn unknown_cost_rank(id: &str) -> f64 {
    let s = id.to_lowercase();
    let mut rank = 0.0;

    // Explicit parameter size, e.g. the `8` in `vendor/model-8b` or the
    // `1.7` in `vendor/model-1.7b`: smaller models are generally cheaper.
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'b' {
                // `b` must end the size token, not start a word like `8bit`.
                let after_ok = i + 1 >= bytes.len() || !bytes[i + 1].is_ascii_alphabetic();
                if after_ok {
                    if let Ok(size_b) = s[start..i].parse::<f64>() {
                        if size_b > 0.0 {
                            rank += size_b.ln();
                        }
                    }
                }
            }
        } else {
            i += 1;
        }
    }

    for token in s.split(|c: char| !c.is_ascii_alphanumeric()) {
        rank += match token {
            "lite" | "mini" | "nano" | "small" | "flash" | "instant" | "fast" => -1.0,
            "large" | "pro" | "max" | "ultra" | "heavy" => 1.0,
            _ => 0.0,
        };
    }

    rank
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn entry(protocol: &str) -> PoolEntry {
        PoolEntry {
            name: "test-provider".to_string(),
            protocol: protocol.to_string(),
            base_url: "https://example.invalid/v1".to_string(),
            api_key: None,
            api_keys: Vec::new(),
            api_key_env: None,
            api_key_envs: Vec::new(),
            key_aliases: HashMap::new(),
            extra_headers: HashMap::new(),
            account_id: None,
            account_id_env: None,
            model: String::new(),
            context_window: 131_072,
            supports_tools: true,
            tool_capable_models: Vec::new(),
            preferred_models: Vec::new(),
            explicit_only_models: Vec::new(),
            timeout_secs: None,
            explicit_timeout_secs: None,
            explicit_model: false,
            priority: 100,
            capabilities: Vec::new(),
            embed_model: String::new(),
            rerank_model: String::new(),
        }
    }

    fn model(id: &str, in_c: Option<f64>, out_c: Option<f64>, tools: bool) -> NegotiatedModel {
        NegotiatedModel {
            id: id.to_string(),
            provider: "test-provider".to_string(),
            protocol: "openai".to_string(),
            input_cost_per_m: in_c,
            output_cost_per_m: out_c,
            context_length: Some(131_072),
            supports_tools: tools,
            supports_vision: false,
            pricing_source: if in_c.is_some() || out_c.is_some() {
                "advertised".to_string()
            } else {
                "unknown".to_string()
            },
        }
    }

    #[test]
    fn test_excluded_models_filter() {
        assert!(is_excluded_non_chat_model("acme-chat-tts-x"));
        assert!(is_excluded_non_chat_model("acme-transcribe-x"));
        assert!(is_excluded_non_chat_model("acme-embedding-x"));
        assert!(is_excluded_non_chat_model("acme-image-x"));
        assert!(!is_excluded_non_chat_model("acme-chat-x"));
        assert!(!is_excluded_non_chat_model("vendor/acme-chat-x:free"));
    }

    #[test]
    fn advertised_pricing_per_token_and_sentinel() {
        // Per-token strings (OpenRouter shape) convert to per-1M USD.
        let m = json!({"id": "vendor/acme-x", "pricing": {"prompt": "0.0000005", "completion": "0.0000015"}});
        let (i, o) = advertised_pricing(&m).unwrap();
        assert!((i.unwrap() - 0.5).abs() < 1e-9);
        assert!((o.unwrap() - 1.5).abs() < 1e-9);

        // "-1" is the dynamic/router sentinel: unknown, not a price.
        let m = json!({"id": "vendor/acme-router", "pricing": {"prompt": "-1", "completion": "-1"}});
        assert_eq!(advertised_pricing(&m), None);

        // Explicit per-million keys are taken as named.
        let m = json!({"id": "vendor/acme-y", "pricing": {"input_per_million": 0.25, "output_per_million": 1.0}});
        assert_eq!(advertised_pricing(&m), Some((Some(0.25), Some(1.0))));

        // No pricing object at all: unknown.
        let m = json!({"id": "vendor/acme-z"});
        assert_eq!(advertised_pricing(&m), None);
    }

    #[test]
    fn fallback_pricing_never_guesses_from_name() {
        assert_eq!(
            fallback_pricing("openai", "vendor/acme-chat-x"),
            (None, None, "unknown")
        );
        assert_eq!(
            fallback_pricing("openai", "vendor/acme-chat-x:free"),
            (Some(0.0), Some(0.0), "advertised")
        );
        assert_eq!(
            fallback_pricing("ollama", "acme-local-x"),
            (Some(0.0), Some(0.0), "local_free")
        );
    }

    #[test]
    fn unknown_priced_models_rank_after_priced_ones() {
        let pricey = model("vendor/acme-pricey", Some(50.0), Some(50.0), true);
        let unknown = model("vendor/acme-lite", None, None, true);
        assert!(pricey.sort_cost() < unknown.sort_cost());
        // Capability floor + advertised cost beat an unknown-priced "lite".
        let picked = select_autopick(vec![unknown, pricey], &entry("openai"), false, false).unwrap();
        assert_eq!(picked.id, "vendor/acme-pricey");
    }

    #[test]
    fn autopick_respects_tool_floor_and_advertised_cost() {
        let cheap_no_tools = model("vendor/acme-cheap", Some(0.01), Some(0.01), false);
        let mid_tools = model("vendor/acme-mid", Some(0.10), Some(0.10), true);
        let picked = select_autopick(vec![cheap_no_tools.clone(), mid_tools], &entry("openai"), true, false).unwrap();
        assert_eq!(picked.id, "vendor/acme-mid");
        // Lineage autopick semantics: no tool-capable model -> None,
        // entry skipped, never a non-tool model.
        assert!(select_autopick(vec![cheap_no_tools], &entry("openai"), true, false).is_none());
    }

    #[test]
    fn unknown_cost_rank_orders_by_size_and_tier_words() {
        assert!(unknown_cost_rank("vendor/acme-8b") < unknown_cost_rank("vendor/acme-70b"));
        assert!(unknown_cost_rank("vendor/acme-1.7b") < unknown_cost_rank("vendor/acme-8b"));
        assert!(unknown_cost_rank("acme-flash-x") < unknown_cost_rank("acme-pro-x"));
        assert!(unknown_cost_rank("acme-mini-x") < unknown_cost_rank("acme-large-x"));
        // `8bit` is a quantization tag, not an 8B parameter size.
        assert_eq!(unknown_cost_rank("vendor/acme-8bit"), 0.0);
        // Among unknown-priced models the smaller/tier-lower id is picked.
        let big = model("vendor/acme-70b", None, None, true);
        let small = model("vendor/acme-8b", None, None, true);
        assert_eq!(select_autopick(vec![big, small], &entry("openai"), false, false).unwrap().id, "vendor/acme-8b");
    }

    #[test]
    fn parse_openai_models_carries_advertised_pricing() {
        let json = json!({"data": [
            {"id": "vendor/acme-priced", "context_length": 131072,
             "pricing": {"prompt": "0.0000002", "completion": "0.0000006"},
             "supported_parameters": ["tools"]},
            {"id": "vendor/acme-unpriced", "context_length": 131072},
            {"id": "vendor/acme-tiny", "context_length": 2048},
            {"id": "vendor/acme-embedding-x", "context_length": 131072}
        ]});
        let models = parse_openai_models(&json, &entry("openai"));
        assert_eq!(models.len(), 2);
        assert_eq!(models[0].pricing_source, "advertised");
        assert!((models[0].input_cost_per_m.unwrap() - 0.2).abs() < 1e-9);
        assert!(models[0].supports_tools);
        assert_eq!(models[1].pricing_source, "unknown");
        assert_eq!(models[1].input_cost_per_m, None);
    }

    #[test]
    fn parse_gemini_models_unknown_pricing() {
        let json = json!({"models": [
            {"name": "models/acme-chat-x", "inputTokenLimit": 1000000,
             "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/acme-embed-x", "inputTokenLimit": 2048,
             "supportedGenerationMethods": ["embedContent"]}
        ]});
        let models = parse_gemini_models(&json, &entry("gemini"));
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, "acme-chat-x");
        assert_eq!(models[0].pricing_source, "unknown");
        assert_eq!(models[0].input_cost_per_m, None);
        assert_eq!(models[0].context_length, Some(1_000_000));
    }

    #[test]
    fn parse_anthropic_models_unknown_pricing() {
        let json = json!({"data": [
            {"id": "acme-chat-x", "max_input_tokens": 200000},
            {"id": "acme-image-x", "max_input_tokens": 200000}
        ]});
        let models = parse_anthropic_models(&json, &entry("anthropic"));
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, "acme-chat-x");
        assert_eq!(models[0].pricing_source, "unknown");
        assert_eq!(models[0].context_length, Some(200_000));
    }

    use crate::config::generate_sample_config;

    fn local_model(id: &str, tools: bool) -> NegotiatedModel {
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
            local_model("lfm2:latest", false),
            local_model("phi4-mini:latest", true),
            local_model("liquid-lfm:latest", true),
            local_model("llama3.1:8b", true),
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
        let only_phi = vec![local_model("phi4-mini:latest", true)];
        assert!(select_autopick(only_phi.clone(), &e, false, false).is_none());
        assert!(select_autopick(only_phi, &e, true, false).is_none());
    }

    #[test]
    fn test_autopick_unlisted_after_listed_stable() {
        let e = local_entry();
        let models = vec![
            local_model("some-new-model:latest", false),
            local_model("llama3.1:8b", true),
            local_model("another-unlisted:latest", false),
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
        let models = vec![local_model("lfm2:latest", false)];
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
    fn test_excluded_models_filter_real_ids() {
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
