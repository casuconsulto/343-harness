use crate::capabilities::supports_image;
use crate::config::PoolEntry;
use async_trait::async_trait;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock};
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

#[derive(Debug, Clone)]
pub struct ResolvedModel {
    pub id: String,
    pub pricing: ModelPricing,
    pub context_length: Option<usize>,
    pub supports_tools: bool,
    pub supports_vision: bool,
    pub stale_metadata: bool,
    pub detail: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ModelListResult {
    pub models: Vec<NegotiatedModel>,
    pub stale: bool,
    pub detail: Option<String>,
}

#[async_trait]
pub trait ModelFetcher: Send + Sync {
    async fn fetch_models(&self, client: &Client, entry: &PoolEntry) -> Vec<NegotiatedModel>;
    async fn check_ollama_liveness(&self, base_url: &str) -> OllamaLiveness;
}

pub struct ProductionModelFetcher;

#[async_trait]
impl ModelFetcher for ProductionModelFetcher {
    async fn fetch_models(&self, client: &Client, entry: &PoolEntry) -> Vec<NegotiatedModel> {
        match entry.protocol.as_str() {
            "ollama" => {
                let live = probe_ollama_liveness(&entry.base_url).await;
                ollama_models_from_liveness(entry, &live)
            }
            "gemini" => fetch_gemini_models_standalone(client, entry).await,
            "anthropic" => fetch_anthropic_models_standalone(client, entry).await,
            "openai" => fetch_openai_models_standalone(client, entry).await,
            // Unknown protocols must not silently use the OpenAI fetcher.
            _ => Vec::new(),
        }
    }

    async fn check_ollama_liveness(&self, base_url: &str) -> OllamaLiveness {
        probe_ollama_liveness(base_url).await
    }
}

fn ollama_models_from_liveness(entry: &PoolEntry, live: &OllamaLiveness) -> Vec<NegotiatedModel> {
    if !live.up {
        return Vec::new();
    }
    live.models
        .iter()
        .map(|id| NegotiatedModel {
            id: id.clone(),
            provider: entry.name.clone(),
            protocol: "ollama".to_string(),
            input_cost_per_m: Some(0.0),
            output_cost_per_m: Some(0.0),
            context_length: Some(entry.context_window),
            supports_tools: entry.model_supports_tools(id),
            supports_vision: supports_image(id),
            pricing_source: "local_free".to_string(),
        })
        .collect()
}

async fn probe_ollama_liveness(base_url: &str) -> OllamaLiveness {
    let normalized = normalize_ollama_base(base_url);
    let probe_client = Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap_or_default();
    let tags_url = format!("{}/api/tags", normalized);
    let now_unix = chrono::Utc::now().timestamp();
    match probe_client.get(&tags_url).send().await {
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
                base_url: normalized,
                models,
                checked_at_unix: now_unix,
            }
        }
        Ok(resp) => {
            debug!("Ollama probe {} returned HTTP {}", tags_url, resp.status());
            OllamaLiveness {
                up: false,
                base_url: normalized,
                models: Vec::new(),
                checked_at_unix: now_unix,
            }
        }
        Err(e) => {
            debug!("Ollama probe {} unreachable: {}", tags_url, e);
            OllamaLiveness {
                up: false,
                base_url: normalized,
                models: Vec::new(),
                checked_at_unix: now_unix,
            }
        }
    }
}

#[derive(Clone)]
struct CachedProviderModels {
    fetched_at: Instant,
    models: Vec<NegotiatedModel>,
}

#[derive(Clone)]
struct CachedLiveness {
    checked_at: Instant,
    status: OllamaLiveness,
}

/// Discovers live models from providers, caches them with a TTL, and selects the
/// cheapest capable model when a request or config omits an explicit model name.
///
/// Cloneable and `&self` throughout: cache reads use `RwLock`, refresh is
/// singleflight per entry, and different entries refresh in parallel.
#[derive(Clone)]
pub struct ModelNegotiator {
    cache: Arc<RwLock<HashMap<String, CachedProviderModels>>>,
    /// Short negative cache: a failed/empty refresh is shared with
    /// concurrent waiters (and briefly with later callers) instead of
    /// every waiter serially re-fetching against a failing entry.
    failure_cache: Arc<RwLock<HashMap<String, Instant>>>,
    ollama_liveness: Arc<RwLock<HashMap<String, CachedLiveness>>>,
    refresh_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    liveness_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    fetcher: Arc<dyn ModelFetcher>,
    model_ttl: Duration,
    stale_ttl: Duration,
    liveness_up_ttl: Duration,
    liveness_down_ttl: Duration,
    failure_ttl: Duration,
}

impl Default for ModelNegotiator {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelNegotiator {
    pub fn new() -> Self {
        Self::with_fetcher(Arc::new(ProductionModelFetcher))
    }

    pub fn with_fetcher(fetcher: Arc<dyn ModelFetcher>) -> Self {
        Self {
            cache: Arc::new(RwLock::new(HashMap::new())),
            failure_cache: Arc::new(RwLock::new(HashMap::new())),
            ollama_liveness: Arc::new(RwLock::new(HashMap::new())),
            refresh_locks: Arc::new(Mutex::new(HashMap::new())),
            liveness_locks: Arc::new(Mutex::new(HashMap::new())),
            fetcher,
            model_ttl: Duration::from_secs(15 * 60),
            stale_ttl: Duration::from_secs(60 * 60),
            liveness_up_ttl: Duration::from_secs(60),
            liveness_down_ttl: Duration::from_secs(30),
            failure_ttl: Duration::from_secs(5),
        }
    }

    async fn lock_for(locks: &Mutex<HashMap<String, Arc<Mutex<()>>>>, key: &str) -> Arc<Mutex<()>> {
        let mut guard = locks.lock().await;
        guard
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Cached fast liveness probe against an Ollama endpoint.
    pub async fn check_ollama_liveness(&self, base_url: &str) -> OllamaLiveness {
        let normalized = normalize_ollama_base(base_url);
        if let Some(status) = self.cached_liveness(&normalized).await {
            return status;
        }
        let lock = Self::lock_for(&self.liveness_locks, &normalized).await;
        let _guard = lock.lock().await;
        if let Some(status) = self.cached_liveness(&normalized).await {
            return status;
        }
        let status = self.fetcher.check_ollama_liveness(&normalized).await;
        self.ollama_liveness.write().await.insert(
            normalized,
            CachedLiveness {
                checked_at: Instant::now(),
                status: status.clone(),
            },
        );
        status
    }

    async fn cached_liveness(&self, normalized: &str) -> Option<OllamaLiveness> {
        let cache = self.ollama_liveness.read().await;
        let cached = cache.get(normalized)?;
        let ttl = if cached.status.up {
            self.liveness_up_ttl
        } else {
            self.liveness_down_ttl
        };
        if cached.checked_at.elapsed() < ttl {
            Some(cached.status.clone())
        } else {
            None
        }
    }

    pub async fn models_for_entry(
        &self,
        client: &Client,
        entry: &PoolEntry,
    ) -> Vec<NegotiatedModel> {
        self.models_for_entry_with_status(client, entry)
            .await
            .models
    }

    pub async fn models_for_entry_with_status(
        &self,
        client: &Client,
        entry: &PoolEntry,
    ) -> ModelListResult {
        if let Some(cached) = self.fresh_cached_models(&entry.name).await {
            return ModelListResult {
                models: cached,
                stale: false,
                detail: None,
            };
        }

        if let Some(shared) = self.shared_failure_result(entry).await {
            return shared;
        }

        let lock = Self::lock_for(&self.refresh_locks, &entry.name).await;
        let _guard = lock.lock().await;
        if let Some(cached) = self.fresh_cached_models(&entry.name).await {
            return ModelListResult {
                models: cached,
                stale: false,
                detail: None,
            };
        }
        // The leader may have just failed while we queued on the lock:
        // share that failure instead of re-fetching serially.
        if let Some(shared) = self.shared_failure_result(entry).await {
            return shared;
        }

        let fetch_started = Instant::now();
        let models = if entry.protocol == "ollama" {
            self.fetch_ollama_models(entry).await
        } else {
            self.fetcher.fetch_models(client, entry).await
        };
        if models.is_empty() {
            warn!(
                "[negotiate] entry={} protocol={} models=0 dur_ms={} (fetch failed or empty; not cached)",
                entry.name,
                entry.protocol,
                fetch_started.elapsed().as_millis()
            );
            self.failure_cache
                .write()
                .await
                .insert(entry.name.clone(), Instant::now());
            if let Some(stale) = self.stale_cached_models(&entry.name).await {
                return ModelListResult {
                    models: stale,
                    stale: true,
                    detail: Some(format!(
                        "using stale model metadata for entry '{}' after refresh returned no models",
                        entry.name
                    )),
                };
            }
            return ModelListResult {
                models: Vec::new(),
                stale: false,
                detail: Some(format!(
                    "model negotiation returned no models for entry '{}'",
                    entry.name
                )),
            };
        }

        tracing::info!(
            "[negotiate] entry={} protocol={} models={} dur_ms={}",
            entry.name,
            entry.protocol,
            models.len(),
            fetch_started.elapsed().as_millis()
        );
        self.failure_cache.write().await.remove(&entry.name);
        self.cache.write().await.insert(
            entry.name.clone(),
            CachedProviderModels {
                fetched_at: Instant::now(),
                models: models.clone(),
            },
        );
        ModelListResult {
            models,
            stale: false,
            detail: None,
        }
    }

    /// If a refresh for this entry failed within `failure_ttl`, return
    /// the shared result (stale models when available, else empty)
    /// without fetching again.
    async fn shared_failure_result(&self, entry: &PoolEntry) -> Option<ModelListResult> {
        let failed_at = {
            let cache = self.failure_cache.read().await;
            *cache.get(&entry.name)?
        };
        if failed_at.elapsed() >= self.failure_ttl {
            return None;
        }
        if let Some(stale) = self.stale_cached_models(&entry.name).await {
            return Some(ModelListResult {
                models: stale,
                stale: true,
                detail: Some(format!(
                    "using stale model metadata for entry '{}' after refresh returned no models (shared failure)",
                    entry.name
                )),
            });
        }
        Some(ModelListResult {
            models: Vec::new(),
            stale: false,
            detail: Some(format!(
                "model negotiation returned no models for entry '{}' (shared failure)",
                entry.name
            )),
        })
    }

    async fn fresh_cached_models(&self, entry_name: &str) -> Option<Vec<NegotiatedModel>> {
        let cache = self.cache.read().await;
        let cached = cache.get(entry_name)?;
        if cached.fetched_at.elapsed() < self.model_ttl {
            Some(cached.models.clone())
        } else {
            None
        }
    }

    async fn stale_cached_models(&self, entry_name: &str) -> Option<Vec<NegotiatedModel>> {
        let cache = self.cache.read().await;
        let cached = cache.get(entry_name)?;
        if cached.fetched_at.elapsed() < self.stale_ttl && !cached.models.is_empty() {
            Some(cached.models.clone())
        } else {
            None
        }
    }

    /// Resolve a model for an entry, carrying pricing and capability
    /// metadata. A config-pinned model bypasses autopick filters except
    /// the vision check the old router applied.
    ///
    /// Compatibility wrapper: assumes a cost cap may be present, so
    /// unknown pricing populates the model cache. Callers that know
    /// whether the request carries a cap should use
    /// `resolve_model_with_cost_cap` / `resolve_pinned_model` so
    /// uncapped requests do not pay a pricing fetch (M8).
    pub async fn resolve_model(
        &self,
        client: &Client,
        entry: &PoolEntry,
        requires_tools: bool,
        requires_image: bool,
    ) -> Option<ResolvedModel> {
        self.resolve_model_with_cost_cap(client, entry, requires_tools, requires_image, true)
            .await
    }

    pub async fn resolve_model_with_cost_cap(
        &self,
        client: &Client,
        entry: &PoolEntry,
        requires_tools: bool,
        requires_image: bool,
        cost_cap_present: bool,
    ) -> Option<ResolvedModel> {
        let configured = entry.model.trim();
        if !configured.is_empty() && !configured.eq_ignore_ascii_case("auto") {
            if requires_image {
                let capable = self
                    .cached_supports_vision(&entry.name, configured)
                    .await
                    .unwrap_or_else(|| supports_image(configured));
                if !capable {
                    return None;
                }
            }
            let mut cached = self.cached_model(&entry.name, configured).await;
            let mut stale_metadata = self
                .cached_model_age(&entry.name, configured)
                .await
                .map(|age| age >= self.model_ttl)
                .unwrap_or(false);
            let mut pricing = self
                .pricing_for_cached_model(&entry.name, &entry.protocol, configured)
                .await;
            if pricing.input_cost_per_m.is_none() && cost_cap_present && entry.protocol != "ollama"
            {
                // Config-pinned model with unknown pricing under a
                // cost cap: populate the model cache once so the
                // request can price it instead of rejecting every
                // candidate (slice-1 budget caps hit this
                // immediately). Uncapped requests skip the fetch
                // (M8).
                let list = self.models_for_entry_with_status(client, entry).await;
                stale_metadata = list.stale;
                cached = self.cached_model(&entry.name, configured).await;
                pricing = self
                    .pricing_for_cached_model(&entry.name, &entry.protocol, configured)
                    .await;
            }
            return Some(ResolvedModel {
                id: configured.to_string(),
                pricing,
                context_length: cached
                    .as_ref()
                    .and_then(|m| m.context_length)
                    .or(Some(entry.context_window)),
                supports_tools: cached
                    .as_ref()
                    .map(|m| m.supports_tools)
                    .unwrap_or_else(|| entry.model_supports_tools(configured)),
                supports_vision: cached
                    .as_ref()
                    .map(|m| m.supports_vision)
                    .unwrap_or_else(|| supports_image(configured)),
                stale_metadata,
                detail: None,
            });
        }

        let list = self.models_for_entry_with_status(client, entry).await;
        let picked = select_autopick(list.models, entry, requires_tools, requires_image)?;
        debug!(
            "[negotiator] Selected model '{}' for entry '{}' (pricing_source={})",
            picked.id, entry.name, picked.pricing_source
        );
        Some(ResolvedModel {
            id: picked.id.clone(),
            pricing: ModelPricing {
                input_cost_per_m: picked.input_cost_per_m,
                output_cost_per_m: picked.output_cost_per_m,
                pricing_source: picked.pricing_source.clone(),
            },
            context_length: picked.context_length.or(Some(entry.context_window)),
            supports_tools: picked.supports_tools,
            supports_vision: picked.supports_vision,
            stale_metadata: list.stale,
            detail: list.detail,
        })
    }

    pub async fn resolve_model_with_pricing(
        &self,
        client: &Client,
        entry: &PoolEntry,
        requires_tools: bool,
        requires_image: bool,
    ) -> Option<(String, ModelPricing)> {
        self.resolve_model(client, entry, requires_tools, requires_image)
            .await
            .map(|resolved| (resolved.id, resolved.pricing))
    }

    /// Resolve a caller-pinned model (M8): the pinned path used to
    /// synthesize pricing from cache without ever populating
    /// the cache, so pinned + cold cache + cost cap rejected every
    /// candidate. With a cap present and pricing unknown, populate
    /// once (singleflight via models_for_entry_with_status); without
    /// a cap, never fetch just for pricing.
    pub async fn resolve_pinned_model(
        &self,
        client: &Client,
        entry: &PoolEntry,
        pinned_model: &str,
        requires_tools: bool,
        requires_image: bool,
        cost_cap_present: bool,
    ) -> Option<ResolvedModel> {
        let pinned_model = pinned_model.trim();
        if pinned_model.is_empty() {
            return None;
        }
        let _ = requires_tools; // pinned bypasses autopick filters
        if requires_image {
            let capable = self
                .cached_supports_vision(&entry.name, pinned_model)
                .await
                .unwrap_or_else(|| supports_image(pinned_model));
            if !capable {
                return None;
            }
        }
        let mut cached = self.cached_model(&entry.name, pinned_model).await;
        let mut stale_metadata = self
            .cached_model_age(&entry.name, pinned_model)
            .await
            .map(|age| age >= self.model_ttl)
            .unwrap_or(false);
        let mut pricing = self
            .pricing_for_cached_model(&entry.name, &entry.protocol, pinned_model)
            .await;
        if pricing.input_cost_per_m.is_none() && cost_cap_present && entry.protocol != "ollama" {
            let list = self.models_for_entry_with_status(client, entry).await;
            stale_metadata = list.stale;
            if let Some(found) = list.models.iter().find(|m| m.id == pinned_model) {
                cached = Some(found.clone());
            } else {
                cached = self.cached_model(&entry.name, pinned_model).await;
            }
            pricing = self
                .pricing_for_cached_model(&entry.name, &entry.protocol, pinned_model)
                .await;
        }
        Some(ResolvedModel {
            id: pinned_model.to_string(),
            pricing,
            context_length: cached
                .as_ref()
                .and_then(|m| m.context_length)
                .or(Some(entry.context_window)),
            supports_tools: cached
                .as_ref()
                .map(|m| m.supports_tools)
                .unwrap_or_else(|| entry.model_supports_tools(pinned_model)),
            supports_vision: cached
                .as_ref()
                .map(|m| m.supports_vision)
                .unwrap_or_else(|| supports_image(pinned_model)),
            stale_metadata,
            detail: None,
        })
    }

    async fn cached_model_age(&self, entry_name: &str, model_id: &str) -> Option<Duration> {
        let cache = self.cache.read().await;
        let cached = cache.get(entry_name)?;
        if cached.models.iter().any(|m| m.id == model_id) {
            Some(cached.fetched_at.elapsed())
        } else {
            None
        }
    }

    /// Cached model metadata, honoring the stale TTL (M8): entries
    /// older than `stale_ttl` are treated as absent so pricing /
    /// context / tool metadata cannot freeze forever.
    async fn cached_model(&self, entry_name: &str, model_id: &str) -> Option<NegotiatedModel> {
        let cache = self.cache.read().await;
        let cached = cache.get(entry_name)?;
        if cached.fetched_at.elapsed() >= self.stale_ttl {
            return None;
        }
        cached.models.iter().find(|m| m.id == model_id).cloned()
    }

    pub async fn cached_supports_vision(&self, entry_name: &str, model_id: &str) -> Option<bool> {
        self.cached_model(entry_name, model_id)
            .await
            .map(|m| m.supports_vision)
    }

    pub async fn pricing_for_cached_model(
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
        let canonical = crate::ledger::canonical_model_id(model_id);
        let cached = {
            let cache = self.cache.read().await;
            cache.get(entry_name).and_then(|cached| {
                if cached.fetched_at.elapsed() >= self.stale_ttl {
                    return None;
                }
                cached
                    .models
                    .iter()
                    .find(|m| m.id == model_id || m.id == canonical)
                    .cloned()
            })
        };
        if let Some(found) = cached {
            return ModelPricing {
                input_cost_per_m: found.input_cost_per_m,
                output_cost_per_m: found.output_cost_per_m,
                pricing_source: found.pricing_source.clone(),
            };
        }
        let (in_c, out_c, src) = fallback_pricing(protocol, model_id);
        ModelPricing {
            input_cost_per_m: in_c,
            output_cost_per_m: out_c,
            pricing_source: src.to_string(),
        }
    }

    pub async fn resolve_model_for_entry(
        &self,
        client: &Client,
        entry: &PoolEntry,
        requires_tools: bool,
        requires_image: bool,
    ) -> Option<String> {
        self.resolve_model(client, entry, requires_tools, requires_image)
            .await
            .map(|resolved| resolved.id)
    }

    /// Aggregates negotiated models across configured entries. Entries
    /// refresh in parallel; same-entry refreshes are singleflight.
    pub async fn list_all_models(
        &self,
        client: &Client,
        pool: &[PoolEntry],
    ) -> Vec<NegotiatedModel> {
        let mut join_set = tokio::task::JoinSet::new();
        for entry in pool {
            if entry.protocol != "ollama" && !entry.is_configured() {
                continue;
            }
            let negotiator = self.clone();
            let client = client.clone();
            let entry = entry.clone();
            join_set.spawn(async move {
                let mut models = negotiator.models_for_entry(&client, &entry).await;
                if models.is_empty()
                    && !entry.model.trim().is_empty()
                    && !entry.model.eq_ignore_ascii_case("auto")
                {
                    let (in_c, out_c, src) = fallback_pricing(&entry.protocol, &entry.model);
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
                models
            });
        }

        let mut all = Vec::new();
        while let Some(res) = join_set.join_next().await {
            if let Ok(models) = res {
                all.extend(models);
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
                .then_with(|| a.id.cmp(&b.id))
        });
        all
    }

    async fn fetch_ollama_models(&self, entry: &PoolEntry) -> Vec<NegotiatedModel> {
        let live = self.check_ollama_liveness(&entry.base_url).await;
        ollama_models_from_liveness(entry, &live)
    }

    #[cfg(test)]
    async fn seed_cache_for_test(
        &self,
        entry_name: &str,
        models: Vec<NegotiatedModel>,
        age: Duration,
    ) {
        self.cache.write().await.insert(
            entry_name.to_string(),
            CachedProviderModels {
                fetched_at: Instant::now() - age,
                models,
            },
        );
    }
}

/// Autopick one model from an entry's negotiated list.
///
/// Filters, in order: explicit-only models are never autopicked;
/// tool requests only land on tool-capable models (none capable ->
/// `None`, entry skipped, never a non-tool model); image requests
/// only on vision-capable models. Survivors sort by the entry's
/// `preferred_models` rank, then advertised cost (cheapest available
/// first; unknown-priced models after every priced one, ordered among
/// themselves by `unknown_cost_rank` size/tier signals), then context
/// length. The sort is stable, so unlisted equal-cost models keep discovery
/// (`/api/tags`) order. Explicitly requested/pinned models never
/// reach here — `resolve_model_with_pricing` returns them first.
pub(crate) fn select_autopick(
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

/// Build the Gemini model-list request with the key in the
/// `x-goog-api-key` header (same as the adapter), never in the URL:
/// reqwest error display includes the full URL, so a `?key=` query
/// param would write the live key to the journal on any DNS/TLS
/// failure during model refresh.
fn build_gemini_models_request(client: &Client, entry: &PoolEntry) -> Option<reqwest::Request> {
    let keys = entry.resolved_keys();
    let (key, _) = keys.first()?;
    let base = entry.base_url.trim_end_matches('/');
    let url = format!("{}/models", base);
    client
        .get(&url)
        .header("x-goog-api-key", key)
        .timeout(Duration::from_secs(4))
        .build()
        .ok()
}

async fn fetch_gemini_models_standalone(
    client: &Client,
    entry: &PoolEntry,
) -> Vec<NegotiatedModel> {
    let Some(request) = build_gemini_models_request(client, entry) else {
        return Vec::new();
    };

    let fut = async {
        let resp = match client.execute(request).await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                warn!("Gemini /models returned HTTP {}", r.status());
                return Vec::new();
            }
            Err(e) => {
                // without_url: belt and braces so no URL (and therefore
                // no key material, should one ever ride in it) is logged.
                debug!("Gemini /models error: {}", e.without_url());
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
/// with `None` costs -- never a guessed price from the model name. Among
/// unknown-priced models, autopick ordering falls to `unknown_cost_rank`
/// (size/tier signals in the advertised id); no model is pinned.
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
                debug!("Anthropic /models error: {}", e.without_url());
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
    let non_negative = |v: Option<&Value>| v.and_then(parse_f64_flexible).filter(|&x| x >= 0.0);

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
        let neg = ModelNegotiator::new();
        let client = Client::new();
        let (picked, _) = neg
            .resolve_model_with_pricing(&client, &e, true, false)
            .await
            .unwrap();
        assert_eq!(picked, "phi4-mini:latest");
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

    fn priced_model(
        id: &str,
        in_c: Option<f64>,
        out_c: Option<f64>,
        tools: bool,
    ) -> NegotiatedModel {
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
    fn advertised_pricing_per_token_and_sentinel() {
        use serde_json::json;
        // Per-token strings (OpenRouter shape) convert to per-1M USD.
        let m = json!({"id": "vendor/acme-x", "pricing": {"prompt": "0.0000005", "completion": "0.0000015"}});
        let (i, o) = advertised_pricing(&m).unwrap();
        assert!((i.unwrap() - 0.5).abs() < 1e-9);
        assert!((o.unwrap() - 1.5).abs() < 1e-9);

        // "-1" is the dynamic/router sentinel: unknown, not a price.
        let m =
            json!({"id": "vendor/acme-router", "pricing": {"prompt": "-1", "completion": "-1"}});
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
        // Gemini pricing is unknown (oz dec 21): no flash/pro table rows.
        assert_eq!(
            fallback_pricing("gemini", "acme-flash-x"),
            (None, None, "unknown")
        );
        assert_eq!(
            fallback_pricing("gemini", "acme-pro-x"),
            (None, None, "unknown")
        );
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
        let e = cloud_entry("entry-a");
        let pricey = priced_model("vendor/acme-pricey", Some(50.0), Some(50.0), true);
        let unknown = priced_model("vendor/acme-lite", None, None, true);
        assert!(pricey.sort_cost() < unknown.sort_cost());
        // Cheapest available advertised price beats an unknown-priced "lite".
        let picked = select_autopick(vec![unknown, pricey], &e, false, false).unwrap();
        assert_eq!(picked.id, "vendor/acme-pricey");
    }

    #[test]
    fn autopick_cheapest_advertised_and_tool_floor() {
        let e = cloud_entry("entry-a");
        let cheap_no_tools = priced_model("vendor/acme-cheap", Some(0.01), Some(0.01), false);
        let mid_tools = priced_model("vendor/acme-mid", Some(0.10), Some(0.10), true);
        // No tool requirement: cheapest advertised wins.
        let picked = select_autopick(
            vec![mid_tools.clone(), cheap_no_tools.clone()],
            &e,
            false,
            false,
        )
        .unwrap();
        assert_eq!(picked.id, "vendor/acme-cheap");
        // Tool floor: a non-tool model never serves a tool request.
        let picked = select_autopick(vec![cheap_no_tools, mid_tools], &e, true, false).unwrap();
        assert_eq!(picked.id, "vendor/acme-mid");
    }

    #[test]
    fn unknown_cost_rank_orders_by_size_and_tier_words() {
        assert!(unknown_cost_rank("vendor/acme-8b") < unknown_cost_rank("vendor/acme-70b"));
        assert!(unknown_cost_rank("vendor/acme-1.7b") < unknown_cost_rank("vendor/acme-8b"));
        assert!(unknown_cost_rank("acme-flash-lite-x") < unknown_cost_rank("acme-flash-x"));
        assert!(unknown_cost_rank("acme-flash-x") < unknown_cost_rank("acme-pro-x"));
        assert!(unknown_cost_rank("acme-mini-x") < unknown_cost_rank("acme-large-x"));
        // `8bit` is a quantization tag, not an 8B parameter size.
        assert_eq!(unknown_cost_rank("vendor/acme-8bit"), 0.0);
        // Among unknown-priced models (the Gemini shape) the tier-lower id
        // is picked with no pin: flash-lite before flash before pro.
        let e = cloud_entry("gemini");
        let models = vec![
            priced_model("acme-pro-x", None, None, true),
            priced_model("acme-flash-x", None, None, true),
            priced_model("acme-flash-lite-x", None, None, true),
        ];
        assert_eq!(
            select_autopick(models, &e, false, false).unwrap().id,
            "acme-flash-lite-x"
        );
    }

    #[test]
    fn parse_openai_models_carries_advertised_pricing() {
        use serde_json::json;
        let json = json!({"data": [
            {"id": "vendor/acme-priced", "context_length": 131072,
             "pricing": {"prompt": "0.0000002", "completion": "0.0000006"},
             "supported_parameters": ["tools"]},
            {"id": "vendor/acme-unpriced", "context_length": 131072},
            {"id": "vendor/acme-tiny", "context_length": 2048},
            {"id": "vendor/acme-embedding-x", "context_length": 131072}
        ]});
        let models = parse_openai_models(&json, &cloud_entry("entry-a"));
        assert_eq!(models.len(), 2);
        assert_eq!(models[0].pricing_source, "advertised");
        assert!((models[0].input_cost_per_m.unwrap() - 0.2).abs() < 1e-9);
        assert!(models[0].supports_tools);
        assert_eq!(models[1].pricing_source, "unknown");
        assert_eq!(models[1].input_cost_per_m, None);
    }

    #[test]
    fn parse_gemini_models_unknown_pricing() {
        use serde_json::json;
        let json = json!({"models": [
            {"name": "models/acme-flash-x", "inputTokenLimit": 1000000,
             "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/acme-embed-x", "inputTokenLimit": 2048,
             "supportedGenerationMethods": ["embedContent"]}
        ]});
        let mut entry = cloud_entry("gemini");
        entry.protocol = "gemini".to_string();
        let models = parse_gemini_models(&json, &entry);
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, "acme-flash-x");
        assert_eq!(models[0].pricing_source, "unknown");
        assert_eq!(models[0].input_cost_per_m, None);
        assert_eq!(models[0].output_cost_per_m, None);
        assert_eq!(models[0].context_length, Some(1_000_000));
    }

    #[test]
    fn parse_anthropic_models_unknown_pricing() {
        use serde_json::json;
        let json = json!({"data": [
            {"id": "acme-chat-x", "max_input_tokens": 200000},
            {"id": "acme-image-x", "max_input_tokens": 200000}
        ]});
        let mut entry = cloud_entry("anthropic");
        entry.protocol = "anthropic".to_string();
        let models = parse_anthropic_models(&json, &entry);
        assert_eq!(models.len(), 1);
        assert_eq!(models[0].id, "acme-chat-x");
        assert_eq!(models[0].pricing_source, "unknown");
        assert_eq!(models[0].context_length, Some(200_000));
    }
    struct FakeFetcher {
        calls: std::sync::atomic::AtomicUsize,
        barrier: Option<Arc<tokio::sync::Barrier>>,
        fail: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl ModelFetcher for FakeFetcher {
        async fn fetch_models(&self, _client: &Client, entry: &PoolEntry) -> Vec<NegotiatedModel> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(barrier) = &self.barrier {
                barrier.wait().await;
            }
            if self.fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Vec::new();
            }
            vec![NegotiatedModel {
                id: format!("{}-model", entry.name),
                provider: entry.name.clone(),
                protocol: entry.protocol.clone(),
                input_cost_per_m: Some(0.0),
                output_cost_per_m: Some(0.0),
                context_length: Some(128_000),
                supports_tools: true,
                supports_vision: false,
                pricing_source: "advertised".to_string(),
            }]
        }

        async fn check_ollama_liveness(&self, base_url: &str) -> OllamaLiveness {
            OllamaLiveness {
                up: true,
                base_url: normalize_ollama_base(base_url),
                models: vec!["llama3.1:8b".to_string()],
                checked_at_unix: 0,
            }
        }
    }

    fn cloud_entry(name: &str) -> PoolEntry {
        let mut e = generate_sample_config().pool.remove(2);
        e.name = name.to_string();
        e.model = String::new();
        e
    }

    #[test]
    fn gemini_models_request_sends_key_in_header_not_url() {
        let mut entry = cloud_entry("gemini");
        entry.protocol = "gemini".to_string();
        entry.base_url = "https://example.invalid/v1beta".to_string();
        entry.api_key = None;
        entry.api_keys = vec!["dummy-test-key".to_string()];
        entry.api_key_env = None;
        entry.api_key_envs = Vec::new();

        let request = build_gemini_models_request(&Client::new(), &entry).unwrap();
        let url = request.url().as_str();
        assert_eq!(url, "https://example.invalid/v1beta/models");
        assert!(
            !url.contains("dummy-test-key"),
            "key material must not ride in the request url: {url}"
        );
        assert_eq!(
            request
                .headers()
                .get("x-goog-api-key")
                .and_then(|v| v.to_str().ok()),
            Some("dummy-test-key")
        );
    }

    #[tokio::test]
    async fn test_negotiator_singleflight_same_entry() {
        let fetcher = Arc::new(FakeFetcher {
            calls: std::sync::atomic::AtomicUsize::new(0),
            barrier: Some(Arc::new(tokio::sync::Barrier::new(2))),
            fail: std::sync::atomic::AtomicBool::new(false),
        });
        let neg = ModelNegotiator::with_fetcher(fetcher.clone());
        let entry = cloud_entry("entry-a");
        let client = Client::new();
        let first = {
            let neg = neg.clone();
            let entry = entry.clone();
            let client = client.clone();
            tokio::spawn(async move { neg.models_for_entry(&client, &entry).await })
        };
        // Let the first caller enter the fetcher, then join with a second
        // caller and release the barrier from the test task. If refresh
        // were not singleflight, the second caller would fetch too.
        tokio::task::yield_now().await;
        let second = {
            let neg = neg.clone();
            let entry = entry.clone();
            let client = client.clone();
            tokio::spawn(async move { neg.models_for_entry(&client, &entry).await })
        };
        tokio::task::yield_now().await;
        fetcher.barrier.as_ref().unwrap().wait().await;
        assert_eq!(first.await.unwrap().len(), 1);
        assert_eq!(second.await.unwrap().len(), 1);
        assert_eq!(fetcher.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_negotiator_parallel_different_entries() {
        let fetcher = Arc::new(FakeFetcher {
            calls: std::sync::atomic::AtomicUsize::new(0),
            barrier: Some(Arc::new(tokio::sync::Barrier::new(2))),
            fail: std::sync::atomic::AtomicBool::new(false),
        });
        let neg = ModelNegotiator::with_fetcher(fetcher.clone());
        let client = Client::new();
        let a = {
            let neg = neg.clone();
            let client = client.clone();
            tokio::spawn(
                async move { neg.models_for_entry(&client, &cloud_entry("entry-a")).await },
            )
        };
        let b = {
            let neg = neg.clone();
            let client = client.clone();
            tokio::spawn(
                async move { neg.models_for_entry(&client, &cloud_entry("entry-b")).await },
            )
        };
        // Both fetches must arrive at the barrier; a global refresh lock
        // would deadlock here.
        let (ra, rb) = tokio::time::timeout(Duration::from_secs(5), async {
            (a.await.unwrap(), b.await.unwrap())
        })
        .await
        .unwrap();
        assert_eq!(ra[0].provider, "entry-a");
        assert_eq!(rb[0].provider, "entry-b");
        assert_eq!(fetcher.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn test_negotiator_stale_if_error() {
        let fetcher = Arc::new(FakeFetcher {
            calls: std::sync::atomic::AtomicUsize::new(0),
            barrier: None,
            fail: std::sync::atomic::AtomicBool::new(true),
        });
        let neg = ModelNegotiator::with_fetcher(fetcher);
        let entry = cloud_entry("entry-a");
        neg.seed_cache_for_test(
            "entry-a",
            vec![NegotiatedModel {
                id: "cached-model".to_string(),
                provider: "entry-a".to_string(),
                protocol: "openai".to_string(),
                input_cost_per_m: Some(0.0),
                output_cost_per_m: Some(0.0),
                context_length: Some(128_000),
                supports_tools: true,
                supports_vision: false,
                pricing_source: "advertised".to_string(),
            }],
            Duration::from_secs(20 * 60),
        )
        .await;
        let result = neg
            .models_for_entry_with_status(&Client::new(), &entry)
            .await;
        assert!(result.stale);
        assert_eq!(result.models[0].id, "cached-model");
        assert!(result.detail.unwrap().contains("stale model metadata"));
    }

    #[tokio::test]
    async fn test_negotiator_singleflight_shares_failure() {
        let fetcher = Arc::new(FakeFetcher {
            calls: std::sync::atomic::AtomicUsize::new(0),
            barrier: Some(Arc::new(tokio::sync::Barrier::new(2))),
            fail: std::sync::atomic::AtomicBool::new(true),
        });
        let neg = ModelNegotiator::with_fetcher(fetcher.clone());
        let entry = cloud_entry("entry-a");
        let client = Client::new();
        let first = {
            let neg = neg.clone();
            let entry = entry.clone();
            let client = client.clone();
            tokio::spawn(async move { neg.models_for_entry_with_status(&client, &entry).await })
        };
        tokio::task::yield_now().await;
        let second = {
            let neg = neg.clone();
            let entry = entry.clone();
            let client = client.clone();
            tokio::spawn(async move { neg.models_for_entry_with_status(&client, &entry).await })
        };
        tokio::task::yield_now().await;
        fetcher.barrier.as_ref().unwrap().wait().await;
        let first = first.await.unwrap();
        let second = second.await.unwrap();
        assert!(first.models.is_empty());
        assert!(second.models.is_empty());
        assert_eq!(
            fetcher.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "concurrent waiters must share one failed fetch, not re-fetch serially"
        );
        // A later caller inside the negative-cache window also shares it.
        let third = neg.models_for_entry_with_status(&client, &entry).await;
        assert!(third.models.is_empty());
        assert_eq!(fetcher.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn pinned_model_pricing_populates_only_under_cost_cap() {
        // M8: pinned + cold cache + cap populates pricing; without
        // a cap there is no pricing fetch at all.
        let fetcher = Arc::new(FakeFetcher {
            calls: std::sync::atomic::AtomicUsize::new(0),
            barrier: None,
            fail: std::sync::atomic::AtomicBool::new(false),
        });
        let neg = ModelNegotiator::with_fetcher(fetcher.clone());
        let entry = cloud_entry("entry-a");
        let client = Client::new();

        let uncapped = neg
            .resolve_pinned_model(&client, &entry, "entry-a-model", true, false, false)
            .await
            .unwrap();
        assert_eq!(fetcher.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(uncapped.pricing.input_cost_per_m.is_none());

        let capped = neg
            .resolve_pinned_model(&client, &entry, "entry-a-model", true, false, true)
            .await
            .unwrap();
        assert_eq!(fetcher.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(capped.pricing.input_cost_per_m, Some(0.0));
        assert_eq!(capped.context_length, Some(128_000));
    }

    #[tokio::test]
    async fn config_pinned_pricing_fetch_gated_on_cost_cap() {
        let fetcher = Arc::new(FakeFetcher {
            calls: std::sync::atomic::AtomicUsize::new(0),
            barrier: None,
            fail: std::sync::atomic::AtomicBool::new(false),
        });
        let neg = ModelNegotiator::with_fetcher(fetcher.clone());
        let mut entry = cloud_entry("entry-a");
        entry.model = "entry-a-model".to_string();
        let client = Client::new();
        let uncapped = neg
            .resolve_model_with_cost_cap(&client, &entry, true, false, false)
            .await
            .unwrap();
        assert_eq!(fetcher.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(uncapped.pricing.input_cost_per_m.is_none());
        let capped = neg
            .resolve_model_with_cost_cap(&client, &entry, true, false, true)
            .await
            .unwrap();
        assert_eq!(fetcher.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(capped.pricing.input_cost_per_m, Some(0.0));
    }

    #[tokio::test]
    async fn cached_pricing_and_metadata_honor_stale_ttl() {
        // M8: metadata older than stale_ttl is absent, not frozen.
        let neg = ModelNegotiator::new();
        let model = NegotiatedModel {
            id: "mystery-model".to_string(),
            provider: "entry-a".to_string(),
            protocol: "openai".to_string(),
            input_cost_per_m: Some(3.0),
            output_cost_per_m: Some(4.0),
            context_length: Some(64_000),
            supports_tools: true,
            supports_vision: true,
            pricing_source: "advertised".to_string(),
        };
        // Within stale TTL (past fresh TTL): still served.
        neg.seed_cache_for_test("entry-a", vec![model.clone()], Duration::from_secs(30 * 60))
            .await;
        let pricing = neg
            .pricing_for_cached_model("entry-a", "openai", "mystery-model")
            .await;
        assert_eq!(pricing.input_cost_per_m, Some(3.0));
        assert_eq!(
            neg.cached_supports_vision("entry-a", "mystery-model").await,
            Some(true)
        );
        // Past stale TTL: pricing is unknown again (advertised-only,
        // never a name table) and vision metadata is gone.
        neg.seed_cache_for_test("entry-a", vec![model], Duration::from_secs(61 * 60))
            .await;
        let pricing = neg
            .pricing_for_cached_model("entry-a", "openai", "mystery-model")
            .await;
        assert!(pricing.input_cost_per_m.is_none(), "{pricing:?}");
        assert_eq!(
            neg.cached_supports_vision("entry-a", "mystery-model").await,
            None
        );
    }
}
