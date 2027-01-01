use crate::adapters::anthropic::AnthropicAdapter;
use crate::adapters::gemini::GeminiAdapter;
use crate::adapters::ollama::OllamaAdapter;
use crate::adapters::openai::OpenAIAdapter;
use crate::adapters::{CompletionResponse, ProviderAdapter, RateLimitSnapshot, ToolDefinition};
use crate::capabilities::{messages_require_image, protocol_sends_images, supports_image};
use crate::capability::{
    default_embed_model, default_rerank_model, dialect_for, CapabilityDialect, CohereAdapter,
    EmbedAdapter, EmbedRequest, EmbedResponse, GeminiEmbedAdapter, OllamaEmbedAdapter,
    OpenAiEmbedAdapter, RerankAdapter, RerankRequest, RerankResponse,
};
use crate::compactor::compact_session_if_needed;
use crate::config::{PoolEntry, RouterConfig};
use crate::error::ErrorAction;
use crate::health::{load_router_state, save_router_state, RouterState};
use crate::ledger::{estimate_tokens, Ledger, ProviderReportedQuota};
use crate::negotiator::{ModelNegotiator, ModelPricing, NegotiatedModel, OllamaLiveness};
use crate::ollama::OllamaRouter;
use agy_session::models::{
    CanonicalMessage, CanonicalSession, PlanState, ProviderEvent, SessionSource,
};
use anyhow::{anyhow, Result};
use chrono::Utc;
use reqwest::Client;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

/// Result of a stateless HTTP chat completion request routed through the pool.
#[derive(Debug, Clone)]
pub struct RoutedCompletion {
    pub response: CompletionResponse,
    pub provider_entry: String,
    pub model: String,
    pub served_model: Option<String>,
    pub key_alias: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
}

#[derive(Debug, Clone)]
pub struct RoutedEmbed {
    pub response: EmbedResponse,
    pub provider_entry: String,
    pub key_alias: String,
}

#[derive(Debug, Clone)]
pub struct RoutedRerank {
    pub response: RerankResponse,
    pub provider_entry: String,
    pub key_alias: String,
}

pub struct PoolRouter {
    pub config: RouterConfig,
    pub state: RouterState,
    pub ledger: Ledger,
    pub negotiator: ModelNegotiator,
    pub last_rate_limits: HashMap<String, RateLimitSnapshot>,
    /// Cached OpenRouter `GET /api/v1/key` result (60s TTL), for `/quota`.
    openrouter_key_cache: Option<(Instant, ProviderReportedQuota)>,
    client: Client,
    openai_adapter: Arc<OpenAIAdapter>,
    anthropic_adapter: Arc<AnthropicAdapter>,
    gemini_adapter: Arc<GeminiAdapter>,
    ollama_adapter: Arc<OllamaAdapter>,
    pub ollama: Option<OllamaRouter>,
    pub pinned_entry: Option<String>,
}

/// Local-first resolution: per-request override > per-caller config >
/// global `ollama_first` (default true, oz dec 16 2026).
pub fn resolve_local_first(
    config: &RouterConfig,
    client_name: &str,
    request_override: Option<bool>,
) -> bool {
    request_override
        .or_else(|| config.routing.caller_local_first.get(client_name).copied())
        .unwrap_or(config.routing.ollama_first)
}

/// Sort tier for an entry under local-first routing: local+up leads
/// when local-first, local is fallback-only when cloud-first, cloud
/// sits in the middle tier either way. Priority breaks ties.
pub fn entry_tier(entry: &PoolEntry, local_first: bool, ollama_up: Option<bool>) -> u32 {
    if entry.protocol == "ollama" {
        if local_first && ollama_up == Some(true) {
            0
        } else if local_first {
            1
        } else {
            2
        }
    } else {
        1
    }
}

impl PoolRouter {
    pub fn new(config: RouterConfig) -> Self {
        let state = load_router_state(None);
        let ledger = Ledger::load(None);
        ledger.seed_quotas_from_config(&config.quotas, &config.quotas_from_file);
        let client = Client::builder()
            .connect_timeout(std::time::Duration::from_secs(8))
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .unwrap_or_default();

        let ollama = config.local_classifier.clone().map(OllamaRouter::new);

        Self {
            config,
            state,
            ledger,
            negotiator: ModelNegotiator::new(),
            last_rate_limits: HashMap::new(),
            openrouter_key_cache: None,
            client,
            openai_adapter: Arc::new(OpenAIAdapter),
            anthropic_adapter: Arc::new(AnthropicAdapter),
            gemini_adapter: Arc::new(GeminiAdapter),
            ollama_adapter: Arc::new(OllamaAdapter),
            ollama,
            pinned_entry: None,
        }
    }

    /// Probe Ollama liveness using the cached negotiator probe.
    pub async fn ollama_liveness(&mut self) -> Option<OllamaLiveness> {
        let ollama_url = self
            .config
            .pool
            .iter()
            .find(|e| e.protocol == "ollama")
            .map(|e| e.base_url.clone())
            .or_else(|| {
                self.config
                    .local_classifier
                    .as_ref()
                    .map(|c| c.base_url.clone())
            })?;
        Some(self.negotiator.check_ollama_liveness(&ollama_url).await)
    }

    /// List all negotiated models across reachable configured providers.
    pub async fn list_models(&mut self) -> Vec<NegotiatedModel> {
        let pool = self.config.pool.clone();
        self.negotiator.list_all_models(&self.client, &pool).await
    }

    /// Provider-reported quota snapshots from the last successful adapter
    /// response per pool entry, keyed by lowercase entry name, for `/quota`.
    /// This is the map `handle_quota` is supposed to pass to
    /// `quota_statuses_with_reported` — the empty-map call site was the
    /// partial-build gap: the snapshots were collected in `last_rate_limits`
    /// and never surfaced.
    pub fn reported_quotas(&self) -> HashMap<String, ProviderReportedQuota> {
        self.last_rate_limits
            .iter()
            .map(|(entry, snap)| (entry.to_lowercase(), ProviderReportedQuota::from(snap)))
            .collect()
    }

    /// Fetch OpenRouter's key endpoint (`GET /api/v1/key`) for the real
    /// free-model daily counter, cached 60s. Returns `None` when there is
    /// no openrouter entry, no key, or the fetch fails — `/quota` then
    /// simply omits it. Never blocks `/quota` long: 4s timeout, and the
    /// cached value is served while a refresh is not due.
    pub async fn refresh_openrouter_key_quota(&mut self) -> Option<ProviderReportedQuota> {
        if let Some((at, cached)) = &self.openrouter_key_cache {
            if at.elapsed() < Duration::from_secs(60) {
                return Some(cached.clone());
            }
        }
        let entry = self
            .config
            .pool
            .iter()
            .find(|e| e.name == "openrouter")
            .or_else(|| {
                self.config
                    .pool
                    .iter()
                    .find(|e| e.base_url.contains("openrouter.ai"))
            })?;
        let (key, _) = entry.resolved_keys().into_iter().next()?;
        let resp = self
            .client
            .get("https://openrouter.ai/api/v1/key")
            .bearer_auth(key)
            .timeout(Duration::from_secs(4))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let json: Value = resp.json().await.ok()?;
        let quota = parse_openrouter_key_quota(&json)?;
        self.openrouter_key_cache = Some((Instant::now(), quota.clone()));
        Some(quota)
    }

    /// Return `(provider_name, is_configured)` pairs for quota status reporting.
    pub fn provider_readiness(&self) -> Vec<(String, bool)> {
        self.config
            .pool
            .iter()
            .map(|e| (e.name.clone(), e.is_configured()))
            .collect()
    }

    /// Resolve local-first for a caller: per-request override >
    /// per-caller config > global `ollama_first` (default true).
    pub fn resolve_local_first(&self, client_name: &str, request_override: Option<bool>) -> bool {
        resolve_local_first(&self.config, client_name, request_override)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn select_candidate(
        &self,
        force_entry: Option<&str>,
        requires_tools: bool,
        requires_image: bool,
        tried: &HashSet<String>,
        ollama_up: Option<bool>,
        local_first: bool,
    ) -> Result<&PoolEntry> {
        let now = Utc::now().timestamp() as u64;

        if let Some(target) = force_entry.or(self.pinned_entry.as_deref()) {
            if !tried.contains(target) {
                if let Some(entry) = self.config.pool.iter().find(|e| e.name == target) {
                    return Ok(entry);
                }
                return Err(anyhow!(
                    "Requested provider entry '{}' not found in pool",
                    target
                ));
            }
        }

        let mut available: Vec<&PoolEntry> = self
            .config
            .pool
            .iter()
            .filter(|entry| {
                if tried.contains(&entry.name) {
                    return false;
                }
                if requires_tools {
                    if !entry.supports_tools {
                        return false;
                    }
                    // A pinned model must itself be tool-capable; an
                    // auto entry is filtered again at negotiation
                    // (per-model supports_tools), and skipped there if
                    // no tool-capable model exists on it.
                    let pinned = entry.model.trim();
                    if !pinned.is_empty()
                        && !pinned.eq_ignore_ascii_case("auto")
                        && !entry.model_supports_tools(pinned)
                    {
                        return false;
                    }
                }
                if requires_image {
                    // The adapter must emit image parts at all, and a
                    // pinned model must be known vision-capable. Auto
                    // entries are filtered again at negotiation time
                    // (cheapest vision-capable model, or the entry is
                    // skipped); an entry with no vision model never
                    // serves an image request.
                    if !protocol_sends_images(&entry.protocol) {
                        return false;
                    }
                    let pinned = entry.model.trim();
                    if !pinned.is_empty() && !pinned.eq_ignore_ascii_case("auto") {
                        let capable = self
                            .negotiator
                            .cached_supports_vision(&entry.name, pinned)
                            .unwrap_or_else(|| supports_image(pinned));
                        if !capable {
                            return false;
                        }
                    }
                }
                if entry.protocol == "ollama" {
                    if ollama_up == Some(false) {
                        return false;
                    }
                } else if !entry.is_configured() {
                    return false;
                }
                // Check router cooldown AND SQLite ledger quota/pause state
                self.state.is_available(&entry.name, now)
                    && self.ledger.available_for_rotation(&entry.name)
            })
            .collect();

        if available.is_empty() {
            return Err(anyhow!(
                "All provider entries are exhausted, in cooldown, paused, or missing API keys"
            ));
        }

        // Local-first within the caller class (oz, dec 16 2026): when
        // local-first resolves true and ollama is confirmed up, ollama
        // entries lead; when overridden cloud-first, ollama entries are
        // fallback only (after every cloud entry). Otherwise priority.
        available.sort_by_key(|e| (entry_tier(e, local_first, ollama_up), e.priority));

        Ok(available[0])
    }

    /// Execute an agentic session turn (used by CLI interactive mode).
    pub async fn complete(
        &mut self,
        session: &mut CanonicalSession,
        tools: &[ToolDefinition],
        force_entry: Option<&str>,
    ) -> Result<(CompletionResponse, String)> {
        let routed = self
            .complete_with_meta(session, tools, force_entry, None, "cli", "local", None)
            .await?;
        Ok((routed.response, routed.provider_entry))
    }

    /// Stateless OpenAI-compatible chat completion for `harness serve`.
    #[allow(clippy::too_many_arguments)]
    pub async fn chat_completion(
        &mut self,
        messages: Vec<CanonicalMessage>,
        system_prompt: String,
        requested_model: Option<&str>,
        tools: &[ToolDefinition],
        client_name: &str,
        user_name: &str,
        local_first_override: Option<bool>,
    ) -> Result<RoutedCompletion> {
        // Computed before `messages` moves into the session below.
        let requires_image = messages_require_image(&messages);

        let mut session = CanonicalSession {
            session_id: format!("http_{}", Utc::now().timestamp_millis()),
            source: SessionSource::Native,
            workspace_root: PathBuf::from("."),
            created_at: Utc::now().to_rfc3339(),
            updated_at: Utc::now().to_rfc3339(),
            system_prompt,
            active_skills: Vec::new(),
            plan_state: PlanState::default(),
            messages,
            provider_events: Vec::new(),
        };

        // An image-bearing request may only be pinned to a provider that
        // can serve it: a requested model that is not known vision-capable
        // must not pin the route — it falls through to capability-aware
        // selection below instead of failing or dropping the image.

        // If caller explicitly passed a provider/model or a known model ID, try matching provider first
        let mut force_entry: Option<String> = None;
        let mut model_override: Option<String> = None;

        if let Some(req_m) = requested_model {
            let trimmed = req_m.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("auto") {
                // Check if caller named a pool entry directly (e.g. "openrouter" or "openrouter/model")
                if self.config.pool.iter().any(|e| e.name == trimmed) {
                    force_entry = Some(trimmed.to_string());
                } else {
                    model_override = Some(trimmed.to_string());
                    // Check if any cached negotiated model matches this ID
                    let all_models = self.list_models().await;
                    if let Some(found) = all_models
                        .iter()
                        .find(|m| m.id == trimmed && (!requires_image || m.supports_vision))
                    {
                        force_entry = Some(found.provider.clone());
                    }
                }
            }
        }

        self.complete_with_meta(
            &mut session,
            tools,
            force_entry.as_deref(),
            model_override.as_deref(),
            client_name,
            user_name,
            local_first_override,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn complete_with_meta(
        &mut self,
        session: &mut CanonicalSession,
        tools: &[ToolDefinition],
        force_entry: Option<&str>,
        model_override: Option<&str>,
        client_name: &str,
        user_name: &str,
        local_first_override: Option<bool>,
    ) -> Result<RoutedCompletion> {
        let local_first = self.resolve_local_first(client_name, local_first_override);
        let mut tried_entries = HashSet::new();
        let mut force_entry = force_entry;
        let mut model_override = model_override;

        // Image requests route only to vision-capable models. A requested
        // model (or forced entry pinning a text-only model) that is not
        // known vision-capable is dropped here, so selection below falls
        // back to a known-capable model instead of failing or dropping
        // the image. The served-model echo in the response shows the
        // substitution to the caller.
        let requires_image = messages_require_image(&session.messages);
        if requires_image {
            if let Some(m) = model_override {
                if !supports_image(m) {
                    warn!(
                        "[router] requested model '{}' is not known vision-capable; falling back to a vision-capable model for this image request",
                        m
                    );
                    model_override = None;
                }
            }
            if let Some(fe) = force_entry {
                if let Some(e) = self.config.pool.iter().find(|e| e.name == fe) {
                    let pinned = e.model.trim();
                    if !pinned.is_empty()
                        && !pinned.eq_ignore_ascii_case("auto")
                        && !supports_image(pinned)
                    {
                        warn!(
                            "[router] forced entry '{}' pins text-only model '{}'; unpinning for this image request",
                            fe, pinned
                        );
                        force_entry = None;
                    }
                }
            }
        }

        // Check Ollama liveness once per request (cached 30s-60s)
        let ollama_up = if self.config.pool.iter().any(|e| e.protocol == "ollama") {
            self.ollama_liveness().await.map(|l| l.up)
        } else {
            None
        };

        // Estimate input tokens upfront for fallback accounting
        let est_input_text: String = session
            .messages
            .iter()
            .map(|m| m.content.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let est_in_tokens =
            estimate_tokens(&session.system_prompt) + estimate_tokens(&est_input_text);

        loop {
            let mut candidate = match self.select_candidate(
                if tried_entries.is_empty() {
                    force_entry
                } else {
                    None
                },
                !tools.is_empty(),
                requires_image,
                &tried_entries,
                ollama_up,
                local_first,
            ) {
                Ok(c) => c.clone(),
                Err(e) => {
                    return Err(anyhow!(
                        "Inference failed across all available pool entries: {}",
                        e
                    ));
                }
            };

            tried_entries.insert(candidate.name.clone());

            // 1. Resolve model dynamically if not explicitly pinned, carrying negotiated pricing through
            let requested_model_opt: Option<String> = model_override
                .map(|s| s.trim())
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"))
                .map(|s| s.to_string())
                .or_else(|| {
                    let cfg_m = candidate.model.trim();
                    if !cfg_m.is_empty() && !cfg_m.eq_ignore_ascii_case("auto") {
                        Some(cfg_m.to_string())
                    } else {
                        None
                    }
                });

            if let Some(m_ov) = model_override {
                if tried_entries.len() == 1 {
                    candidate.model = m_ov.to_string();
                }
            }
            // Explicit = caller named this model (first attempt) or
            // config pins it. Drives the longer explicit timeout and
            // bypasses autopick filters (explicit-only models are
            // reachable this way, by design).
            candidate.explicit_model = (model_override.is_some() && tried_entries.len() == 1) || {
                let cfg_m = candidate.model.trim();
                !cfg_m.is_empty() && !cfg_m.eq_ignore_ascii_case("auto")
            };
            let carried_pricing: ModelPricing = if candidate.model.trim().is_empty()
                || candidate.model.eq_ignore_ascii_case("auto")
            {
                match self
                    .negotiator
                    .resolve_model_with_pricing(
                        &self.client,
                        &candidate,
                        !tools.is_empty(),
                        requires_image,
                    )
                    .await
                {
                    Some((resolved, pricing)) => {
                        candidate.model = resolved;
                        pricing
                    }
                    None => {
                        warn!(
                            "[router] Could not negotiate any eligible model for '{}'; skipping.",
                            candidate.name
                        );
                        continue;
                    }
                }
            } else {
                self.negotiator.pricing_for_cached_model(
                    &candidate.name,
                    &candidate.protocol,
                    &candidate.model,
                )
            };

            // 2. Check & compact session if needed for this candidate's context window
            compact_session_if_needed(
                session,
                candidate.context_window,
                &self.config.routing,
                self.ollama.as_ref(),
            )
            .await;

            let keys = candidate.resolved_keys();
            let keys_to_try: Vec<(Option<String>, String)> = if keys.is_empty() {
                vec![(None, "local".to_string())]
            } else {
                keys.into_iter().map(|(k, a)| (Some(k), a)).collect()
            };

            let adapter: Arc<dyn ProviderAdapter> = match candidate.protocol.as_str() {
                "anthropic" => self.anthropic_adapter.clone(),
                "gemini" => self.gemini_adapter.clone(),
                "ollama" => self.ollama_adapter.clone(),
                _ => self.openai_adapter.clone(), // openai, groq, mistral, openrouter, cloudflare, cerebras, cohere, nvidia
            };

            let mut all_keys_rate_limited = true;
            let mut image_rejected = false;

            for (api_key_opt, key_alias) in &keys_to_try {
                if self.state.is_key_cooling_down(&candidate.name, key_alias) {
                    debug!(
                        "[router] Key '{}' for entry '{}' is currently cooling down. Trying next key.",
                        key_alias, candidate.name
                    );
                    continue;
                }

                all_keys_rate_limited = false;

                info!(
                    "Routing turn to entry '{}' (protocol: {}, model: {}, key: {})",
                    candidate.name, candidate.protocol, candidate.model, key_alias
                );

                let call_started = Instant::now();
                let res = adapter
                    .complete(
                        &self.client,
                        &candidate,
                        api_key_opt.as_deref(),
                        session,
                        tools,
                    )
                    .await;
                let call_dur_ms = call_started.elapsed().as_millis() as i64;
                match &res {
                    Ok(r) => info!(
                        "[provider] entry={} protocol={} model={} key={} outcome=ok dur_ms={} in_tokens={:?} out_tokens={:?}",
                        candidate.name, candidate.protocol, candidate.model, key_alias,
                        call_dur_ms, r.input_tokens, r.output_tokens
                    ),
                    Err(e) => warn!(
                        "[provider] entry={} protocol={} model={} key={} outcome=error dur_ms={} error={}",
                        candidate.name, candidate.protocol, candidate.model, key_alias,
                        call_dur_ms, e
                    ),
                }

                match res {
                    Ok(response) => {
                        self.state.record_success(&candidate.name);
                        self.state.record_key_success(&candidate.name, key_alias);
                        let _ = save_router_state(&self.state, None);

                        if let Some(ref rl) = response.rate_limit {
                            self.last_rate_limits
                                .insert(candidate.name.clone(), rl.clone());
                        }

                        let in_tokens = response
                            .input_tokens
                            .map(|v| v as u64)
                            .unwrap_or(est_in_tokens);
                        let out_tokens = response
                            .output_tokens
                            .map(|v| v as u64)
                            .unwrap_or_else(|| estimate_tokens(&response.content));

                        let served_model = response.served_model.clone();
                        let effective_pricing = match served_model.as_deref() {
                            Some(srv) if srv != candidate.model => {
                                self.negotiator.pricing_for_cached_model(
                                    &candidate.name,
                                    &candidate.protocol,
                                    srv,
                                )
                            }
                            _ => carried_pricing.clone(),
                        };

                        let (cost_override, pricing_source) = if candidate.protocol == "ollama" {
                            (Some(0.0), "local_free".to_string())
                        } else {
                            (
                                effective_pricing.compute_cost(in_tokens, out_tokens),
                                effective_pricing.pricing_source.clone(),
                            )
                        };

                        self.ledger.record_full(
                            client_name,
                            user_name,
                            &candidate.name,
                            &candidate.model,
                            requested_model_opt.as_deref(),
                            served_model.as_deref(),
                            key_alias,
                            in_tokens,
                            out_tokens,
                            cost_override,
                            &pricing_source,
                            "success",
                            if client_name == "cli" {
                                "agent_step"
                            } else {
                                "http_chat"
                            },
                            Some(call_dur_ms),
                            None,
                        );

                        session.provider_events.push(ProviderEvent {
                            timestamp: Utc::now().to_rfc3339(),
                            entry_name: candidate.name.clone(),
                            model: candidate.model.clone(),
                            event_kind: "selected".to_string(),
                            detail: format!(
                                "Success (key: {}, served: {}, in_tokens: {}, out_tokens: {})",
                                key_alias,
                                served_model.as_deref().unwrap_or(&candidate.model),
                                in_tokens,
                                out_tokens
                            ),
                        });

                        return Ok(RoutedCompletion {
                            response,
                            provider_entry: candidate.name,
                            model: candidate.model,
                            served_model,
                            key_alias: key_alias.clone(),
                            prompt_tokens: in_tokens,
                            completion_tokens: out_tokens,
                        });
                    }
                    Err(err) => {
                        let action = err.classify(
                            self.config.routing.default_cooldown_secs,
                            self.config.routing.rate_limit_cooldown_secs,
                        );

                        match action {
                            ErrorAction::Failover {
                                cooldown_secs,
                                is_quota,
                                event_kind,
                                detail,
                            } => {
                                warn!(
                                    "[router] Entry '{}' with key '{}' hit failover error ({}) -> cooling down key for {}s",
                                    candidate.name, key_alias, detail, cooldown_secs
                                );

                                self.state.record_key_failure(
                                    &candidate.name,
                                    key_alias,
                                    cooldown_secs,
                                    &detail,
                                    None,
                                );
                                let _ = save_router_state(&self.state, None);

                                let status_str = if is_quota {
                                    "rate_limit_429"
                                } else {
                                    "error_failover"
                                };

                                self.ledger.record_full(
                                    client_name,
                                    user_name,
                                    &candidate.name,
                                    &candidate.model,
                                    requested_model_opt.as_deref(),
                                    None,
                                    key_alias,
                                    0,
                                    0,
                                    Some(0.0),
                                    "unknown",
                                    status_str,
                                    if client_name == "cli" {
                                        "agent_step"
                                    } else {
                                        "http_chat"
                                    },
                                    Some(call_dur_ms),
                                    Some(&detail),
                                );

                                session.provider_events.push(ProviderEvent {
                                    timestamp: Utc::now().to_rfc3339(),
                                    entry_name: candidate.name.clone(),
                                    model: candidate.model.clone(),
                                    event_kind,
                                    detail: format!("Key '{}' failed: {}", key_alias, detail),
                                });

                                // Rotate to next key for this candidate!
                                continue;
                            }
                            ErrorAction::FatalClientError { detail } => {
                                warn!(
                                    "[router] Entry '{}' returned bad request error: {}",
                                    candidate.name, detail
                                );
                                self.ledger.record_full(
                                    client_name,
                                    user_name,
                                    &candidate.name,
                                    &candidate.model,
                                    requested_model_opt.as_deref(),
                                    None,
                                    key_alias,
                                    0,
                                    0,
                                    Some(0.0),
                                    "unknown",
                                    "client_error_400",
                                    if client_name == "cli" {
                                        "agent_step"
                                    } else {
                                        "http_chat"
                                    },
                                    Some(call_dur_ms),
                                    Some(&detail),
                                );
                                if requires_image {
                                    // A provider rejecting an image part
                                    // (text-only model, bad inlineData,
                                    // ...) must not kill the request:
                                    // fail over to the next vision-capable
                                    // entry. The tail below records the
                                    // failure and the loop retries.
                                    warn!(
                                        "[router] image request rejected by '{}' (400); failing over to next vision-capable entry",
                                        candidate.name
                                    );
                                    image_rejected = true;
                                    break;
                                }
                                return Err(anyhow!("Provider rejected request: {}", detail));
                            }
                        }
                    }
                }
            }

            if all_keys_rate_limited {
                warn!(
                    "[router] All keys for entry '{}' are currently cooling down. Failing over to next pool entry.",
                    candidate.name
                );
            }

            let now = Utc::now().timestamp() as u64;
            let cd = self.config.routing.rate_limit_cooldown_secs;
            let fail_detail = if image_rejected {
                "Provider rejected image request (400)"
            } else {
                "All keys exhausted or rate limited"
            };
            self.state
                .record_failure(&candidate.name, None, fail_detail, cd, now);
            let _ = save_router_state(&self.state, None);
            self.ledger.trigger_cooldown(
                &candidate.name,
                cd,
                if image_rejected {
                    "Provider rejected image request (400)"
                } else {
                    "All keys exhausted or failed"
                },
            );
        }
    }
    /// Capability candidates in priority order: opted-in entries,
    /// configured, not cooling down, ledger-available. `provider`
    /// forces an entry (exact name, or group prefix: "gemini"
    /// matches gemini, gemini-2, ... for key-pool rotation).
    /// `model_pin`: entry must be able to serve exactly this model
    /// (its embed/rerank pin or adapter default) — never substitute.
    fn capability_candidates(
        &self,
        cap: &str,
        provider: Option<&str>,
        model_pin: Option<&str>,
        kind_model: fn(&PoolEntry) -> Option<String>,
    ) -> Vec<(PoolEntry, String)> {
        let now = Utc::now().timestamp() as u64;
        let mut out: Vec<(PoolEntry, String)> = self
            .config
            .pool
            .iter()
            .filter(|e| e.supports_capability(cap))
            .filter(|e| dialect_for(e) != CapabilityDialect::Unsupported)
            .filter(|e| match provider {
                None => true,
                Some(p) => {
                    e.name == p
                        || e.name
                            .strip_prefix(p)
                            .map(|rest| rest.starts_with('-'))
                            .unwrap_or(false)
                }
            })
            .filter(|e| e.protocol == "ollama" || e.is_configured())
            .filter(|e| {
                self.state.is_available(&e.name, now)
                    && self.ledger.available_for_rotation(&e.name)
            })
            .filter_map(|e| {
                let model = kind_model(e)?;
                if let Some(pin) = model_pin {
                    if pin != model {
                        return None;
                    }
                }
                Some((e.clone(), model))
            })
            .collect();
        out.sort_by_key(|(e, _)| e.priority);
        out
    }

    /// Route an embed request through embed-capable pool entries,
    /// key rotation + cooldown + ledger consistent with chat.
    pub async fn embed(
        &mut self,
        req: &EmbedRequest,
        provider: Option<&str>,
        client_name: &str,
        user_name: &str,
    ) -> Result<RoutedEmbed> {
        // model field naming a pool entry forces that entry.
        let (provider, model_pin) = match (provider, req.model.as_deref()) {
            (None, Some(m)) if self.config.pool.iter().any(|e| e.name == m) => (Some(m), None),
            _ => (provider, req.model.as_deref()),
        };
        let candidates = self.capability_candidates("embed", provider, model_pin, default_embed_model);
        if candidates.is_empty() {
            return Err(anyhow!(
                "no embed-capable pool entry available (capability opt-in, model pin, cooldown, or keys)"
            ));
        }
        let mut last_err = String::new();
        for (entry, model) in candidates {
            let adapter: Arc<dyn EmbedAdapter> = match dialect_for(&entry) {
                CapabilityDialect::Gemini => Arc::new(GeminiEmbedAdapter),
                CapabilityDialect::Cohere => Arc::new(CohereAdapter),
                CapabilityDialect::Ollama => Arc::new(OllamaEmbedAdapter),
                _ => Arc::new(OpenAiEmbedAdapter),
            };
            let keys = entry.resolved_keys();
            let keys_to_try: Vec<(Option<String>, String)> = if keys.is_empty() {
                vec![(None, "local".to_string())]
            } else {
                keys.into_iter().map(|(k, a)| (Some(k), a)).collect()
            };
            for (api_key, key_alias) in &keys_to_try {
                if self.state.is_key_cooling_down(&entry.name, key_alias) {
                    continue;
                }
                let started = Instant::now();
                let res = adapter.embed(&self.client, &entry, api_key.as_deref(), &model, req).await;
                let dur_ms = started.elapsed().as_millis() as i64;
                match res {
                    Ok(response) => {
                        info!("[embed] entry={} model={} key={} texts={} dims={} dur_ms={}",
                            entry.name, model, key_alias, req.texts.len(), response.dimensions, dur_ms);
                        self.state.record_success(&entry.name);
                        self.state.record_key_success(&entry.name, key_alias);
                        let _ = save_router_state(&self.state, None);
                        if let Some(rl) = &response.rate_limit {
                            self.last_rate_limits.insert(entry.name.clone(), rl.clone());
                        }
                        self.ledger.record_full(
                            client_name, user_name, &entry.name, &model,
                            req.model.as_deref(), Some(&response.model), key_alias,
                            response.input_tokens.unwrap_or(0) as u64, 0,
                            Some(0.0), "capability_embed", "success", "http_embed",
                            Some(dur_ms), None,
                        );
                        return Ok(RoutedEmbed {
                            response,
                            provider_entry: entry.name.clone(),
                            key_alias: key_alias.clone(),
                        });
                    }
                    Err(err) => {
                        warn!("[embed] entry={} model={} key={} error={}", entry.name, model, key_alias, err);
                        last_err = err.to_string();
                        match err.classify(
                            self.config.routing.default_cooldown_secs,
                            self.config.routing.rate_limit_cooldown_secs,
                        ) {
                            ErrorAction::Failover { cooldown_secs, detail, .. } => {
                                self.state.record_key_failure(&entry.name, key_alias, cooldown_secs, &detail, None);
                                let _ = save_router_state(&self.state, None);
                                self.ledger.record_full(
                                    client_name, user_name, &entry.name, &model,
                                    req.model.as_deref(), None, key_alias, 0, 0,
                                    Some(0.0), "unknown", "error_failover", "http_embed",
                                    Some(dur_ms), Some(&detail),
                                );
                                continue;
                            }
                            ErrorAction::FatalClientError { detail } => {
                                return Err(anyhow!("Provider rejected embed request: {}", detail));
                            }
                        }
                    }
                }
            }
        }
        Err(anyhow!("embed failed across embed-capable entries: {}", last_err))
    }

    /// Route a rerank request (cohere first; capability-gated).
    pub async fn rerank(
        &mut self,
        req: &RerankRequest,
        provider: Option<&str>,
        client_name: &str,
        user_name: &str,
    ) -> Result<RoutedRerank> {
        let (provider, model_pin) = match (provider, req.model.as_deref()) {
            (None, Some(m)) if self.config.pool.iter().any(|e| e.name == m) => (Some(m), None),
            _ => (provider, req.model.as_deref()),
        };
        let candidates = self.capability_candidates("rerank", provider, model_pin, default_rerank_model);
        if candidates.is_empty() {
            return Err(anyhow!(
                "no rerank-capable pool entry available (capability opt-in, model pin, cooldown, or keys)"
            ));
        }
        let mut last_err = String::new();
        for (entry, model) in candidates {
            if dialect_for(&entry) != CapabilityDialect::Cohere {
                continue;
            }
            let adapter = CohereAdapter;
            let keys = entry.resolved_keys();
            let keys_to_try: Vec<(Option<String>, String)> = if keys.is_empty() {
                vec![(None, "local".to_string())]
            } else {
                keys.into_iter().map(|(k, a)| (Some(k), a)).collect()
            };
            for (api_key, key_alias) in &keys_to_try {
                if self.state.is_key_cooling_down(&entry.name, key_alias) {
                    continue;
                }
                let started = Instant::now();
                let res = adapter.rerank(&self.client, &entry, api_key.as_deref(), &model, req).await;
                let dur_ms = started.elapsed().as_millis() as i64;
                match res {
                    Ok(response) => {
                        info!("[rerank] entry={} model={} key={} docs={} hits={} dur_ms={}",
                            entry.name, model, key_alias, req.documents.len(), response.results.len(), dur_ms);
                        self.state.record_success(&entry.name);
                        self.state.record_key_success(&entry.name, key_alias);
                        let _ = save_router_state(&self.state, None);
                        self.ledger.record_full(
                            client_name, user_name, &entry.name, &model,
                            req.model.as_deref(), Some(&response.model), key_alias,
                            0, 0, Some(0.0), "capability_rerank", "success",
                            "http_rerank", Some(dur_ms), None,
                        );
                        return Ok(RoutedRerank {
                            response,
                            provider_entry: entry.name.clone(),
                            key_alias: key_alias.clone(),
                        });
                    }
                    Err(err) => {
                        warn!("[rerank] entry={} model={} key={} error={}", entry.name, model, key_alias, err);
                        last_err = err.to_string();
                        match err.classify(
                            self.config.routing.default_cooldown_secs,
                            self.config.routing.rate_limit_cooldown_secs,
                        ) {
                            ErrorAction::Failover { cooldown_secs, detail, .. } => {
                                self.state.record_key_failure(&entry.name, key_alias, cooldown_secs, &detail, None);
                                let _ = save_router_state(&self.state, None);
                                continue;
                            }
                            ErrorAction::FatalClientError { detail } => {
                                return Err(anyhow!("Provider rejected rerank request: {}", detail));
                            }
                        }
                    }
                }
            }
        }
        Err(anyhow!("rerank failed across rerank-capable entries: {}", last_err))
    }

}

/// Parse `GET https://openrouter.ai/api/v1/key` into a reported quota.
///
/// The field that matters is `data.free_model_daily_requests`
/// (`{limit, remaining, used}` for the current UTC day): 50/day while the
/// account has bought under $10 of credits in total, 1000/day after.
/// `data.limit_remaining` is the key's optional USD credit-cap remainder.
/// Shape verified against OpenRouter's published key-endpoint docs; the
/// deprecated `data.rate_limit` object is ignored.
pub fn parse_openrouter_key_quota(json: &Value) -> Option<ProviderReportedQuota> {
    let data = json.get("data")?;
    let free = data.get("free_model_daily_requests");
    let limit = free.and_then(|f| f.get("limit")).and_then(|v| v.as_u64());
    let remaining = free
        .and_then(|f| f.get("remaining"))
        .and_then(|v| v.as_u64());
    let used = free.and_then(|f| f.get("used")).and_then(|v| v.as_u64());
    let budget_remaining = data.get("limit_remaining").and_then(|v| v.as_f64());
    if limit.is_none() && remaining.is_none() && used.is_none() && budget_remaining.is_none() {
        return None;
    }
    Some(ProviderReportedQuota {
        mechanism: "openrouter:/api/v1/key".to_string(),
        remaining_requests: remaining,
        limit_requests: limit,
        remaining_tokens: None,
        limit_tokens: None,
        reset_requests: None,
        reset_tokens: None,
        free_daily_limit: limit,
        free_daily_used: used,
        free_daily_remaining: remaining,
        budget_remaining_usd: budget_remaining,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::generate_sample_config;

    fn entry(name: &str, protocol: &str, priority: u32) -> PoolEntry {
        let mut e = generate_sample_config().pool.remove(0);
        e.name = name.to_string();
        e.protocol = protocol.to_string();
        e.priority = priority;
        e
    }

    #[test]
    fn test_routing_matrix_tiers() {
        let local = entry("local-ollama", "ollama", 5);
        let cloud = entry("gemini", "gemini", 10);
        // local-first + up: local leads every class.
        assert!(entry_tier(&local, true, Some(true)) < entry_tier(&cloud, true, Some(true)));
        // local-first + down/unknown: no boost, priority decides among
        // available (down ollama is filtered before ranking).
        assert_eq!(
            entry_tier(&local, true, Some(false)),
            entry_tier(&cloud, true, Some(false))
        );
        assert_eq!(entry_tier(&local, true, None), 1);
        // cloud-first override: local is fallback after all cloud.
        assert!(entry_tier(&local, false, Some(true)) > entry_tier(&cloud, false, Some(true)));
    }

    #[test]
    fn test_resolve_local_first_precedence() {
        let mut cfg = generate_sample_config();
        assert!(resolve_local_first(&cfg, "casu-deck", None)); // global default
        cfg.routing
            .caller_local_first
            .insert("tcpbot".into(), false);
        assert!(!resolve_local_first(&cfg, "tcpbot", None)); // per-caller
        assert!(resolve_local_first(&cfg, "tcpbot", Some(true))); // header wins
        cfg.routing.ollama_first = false;
        assert!(!resolve_local_first(&cfg, "casu-deck", None));
        assert!(resolve_local_first(&cfg, "casu-deck", Some(true)));
    }

    #[test]
    fn test_tool_capability() {
        let mut local = entry("local-ollama", "ollama", 5);
        assert!(local.model_supports_tools("llama3.1:8b"));
        assert!(!local.model_supports_tools("phi3:mini"));
        local.tool_capable_models = vec!["phi3".into()];
        assert!(local.model_supports_tools("phi3:mini")); // config override
        assert!(!local.model_supports_tools("llama3.1:8b")); // exact set
        let cloud = entry("gemini", "gemini", 10);
        assert!(cloud.model_supports_tools("anything"));
    }

    #[test]
    fn test_parse_openrouter_key_quota() {
        // Canned shape from OpenRouter's key-endpoint docs.
        let json: Value = serde_json::json!({
            "data": {
                "label": "sk-or-v1-au7...890",
                "limit": 100,
                "limit_remaining": 74.5,
                "limit_reset": "monthly",
                "is_free_tier": false,
                "usage_daily": 25.5,
                "free_model_daily_requests": { "limit": 50, "remaining": 38, "used": 12 }
            }
        });
        let q = parse_openrouter_key_quota(&json).unwrap();
        assert_eq!(q.mechanism, "openrouter:/api/v1/key");
        assert_eq!(q.free_daily_limit, Some(50));
        assert_eq!(q.free_daily_remaining, Some(38));
        assert_eq!(q.free_daily_used, Some(12));
        assert_eq!(q.limit_requests, Some(50));
        assert_eq!(q.remaining_requests, Some(38));
        assert_eq!(q.budget_remaining_usd, Some(74.5));

        assert!(parse_openrouter_key_quota(&serde_json::json!({})).is_none());
        assert!(parse_openrouter_key_quota(&serde_json::json!({"data": {}})).is_none());
        // No free-model counter but a credit cap still yields a quota.
        let q = parse_openrouter_key_quota(&serde_json::json!({"data": {"limit_remaining": 10.0}}))
            .unwrap();
        assert_eq!(q.free_daily_limit, None);
        assert_eq!(q.budget_remaining_usd, Some(10.0));
    }
}
