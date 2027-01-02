//! Provider probe suite (slice 4 spec §6.2).
//!
//! A candidate proves models / completion / tool roundtrip (with
//! opaque-field preservation) / vision-if-claimed / streaming /
//! error shapes / quota discovery through bounded, budgeted calls,
//! recorded as a serializable, redacted [`ProbeReport`] artifact.
//!
//! The suite runs against the [`ProbeBackend`] trait: production
//! uses [`AdapterProbeBackend`] (existing [`ProviderAdapter`] +
//! [`ModelFetcher`] machinery), tests use fakes. Capabilities the
//! adapter trait cannot exercise (streaming) are recorded
//! `unsupported`/`unproven`, never assumed from marketing.

use super::candidate::ProviderCandidateDefinition;
use super::quirk::detect_tool_call_opaque_drops;
use crate::adapters::{
    CompletionResponse, ProviderAdapter, ProviderRequest, RateLimitSnapshot, ToolDefinition,
};
use crate::error::ProviderError;
use crate::ledger::redact_secret_patterns;
use crate::negotiator::{ModelFetcher, NegotiatedModel};
use agy_session::models::{CanonicalMessage, ContentPart, Role};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Instant;

/// Redact + bound probe detail text before it is recorded. Reuses
/// the ledger pattern redactor (bearer/sk-/assignment shapes).
pub fn redact_probe_text(text: &str, max_chars: usize) -> String {
    redact_secret_patterns(text)
        .chars()
        .take(max_chars)
        .collect()
}

/// Why a probe completion is being made. Fakes key off this;
/// production adapters ignore it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbePurpose {
    Completion,
    ToolRoundtripFirst,
    ToolRoundtripSecond,
    Vision,
    Benchmark(String),
    ErrorShape(ErrorProbeKind),
}

/// One probe completion, owned so fakes and adapters share a shape.
#[derive(Debug, Clone)]
pub struct ProbeCompletionRequest {
    pub candidate: ProviderCandidateDefinition,
    pub model: String,
    pub system_prompt: String,
    pub messages: Vec<CanonicalMessage>,
    pub tools: Vec<ToolDefinition>,
    pub purpose: ProbePurpose,
}

/// Error-shape probes (spec §6.2.6). The auth probe uses a
/// deliberately wrong key and is preview-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorProbeKind {
    BadModel,
    OversizedContext,
    AuthFailure,
}

/// A recorded error shape: classification is evidence-based, bodies
/// redacted and bounded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorShape {
    pub kind: ErrorProbeKind,
    pub status: Option<u16>,
    /// ProviderError variant classification, e.g. "bad_request",
    /// "auth_or_billing", "rate_limit_or_quota", "context_exceeded".
    pub classification: String,
    pub message: String,
}

impl ErrorShape {
    pub fn from_provider_error(
        kind: ErrorProbeKind,
        err: &ProviderError,
        max_chars: usize,
    ) -> Self {
        let (status, classification) = match err {
            ProviderError::RateLimitOrQuota { status, .. } => {
                (Some(*status), "rate_limit_or_quota")
            }
            ProviderError::ServerFault { status, .. } => (Some(*status), "server_fault"),
            ProviderError::AuthOrBilling { status, .. } => (Some(*status), "auth_or_billing"),
            ProviderError::BadRequest { status, .. } => (Some(*status), "bad_request"),
            ProviderError::Network { .. } => (None, "network"),
            ProviderError::ContextExceeded { .. } => (None, "context_exceeded"),
            ProviderError::Other(_) => (None, "other"),
        };
        Self {
            kind,
            status,
            classification: classification.to_string(),
            message: redact_probe_text(&err.to_string(), max_chars),
        }
    }
}

/// Streaming probe outcome. `supported: false` is an honest
/// "unproven", not a failure of the whole suite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamingProbeOutcome {
    pub supported: bool,
    pub chunks: usize,
    pub saw_done: bool,
    pub assembled_chars: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mid_stream_error: Option<String>,
    pub detail: String,
}

impl StreamingProbeOutcome {
    pub fn unsupported(detail: impl Into<String>) -> Self {
        Self {
            supported: false,
            chunks: 0,
            saw_done: false,
            assembled_chars: 0,
            mid_stream_error: None,
            detail: detail.into(),
        }
    }
}

/// Where a quota number came from (spec §6.2.7: rails labeled by
/// source, per the 2026-12-10 quota audit rule).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaSource {
    ProviderReported,
    PublishedLimits,
    HarnessConfigured,
    Unknown,
}

impl QuotaSource {
    pub fn as_str(self) -> &'static str {
        match self {
            QuotaSource::ProviderReported => "provider_reported",
            QuotaSource::PublishedLimits => "published_limits",
            QuotaSource::HarnessConfigured => "harness_configured",
            QuotaSource::Unknown => "unknown",
        }
    }
}

/// Quota discovery result. Harness rails are set at or below
/// discovered limits via [`recommended_quota_rails`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaDiscovery {
    pub source: QuotaSource,
    /// e.g. "response_headers:x-ratelimit", "key_endpoint",
    /// "published_docs:2026-12-20", "none".
    pub mechanism: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RateLimitSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_request_limit: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daily_token_limit: Option<u64>,
    pub discovered_at_unix: i64,
    pub detail: String,
}

impl QuotaDiscovery {
    pub fn unknown(now_unix: i64, detail: impl Into<String>) -> Self {
        Self {
            source: QuotaSource::Unknown,
            mechanism: "none".to_string(),
            rate_limit: None,
            daily_request_limit: None,
            daily_token_limit: None,
            discovered_at_unix: now_unix,
            detail: detail.into(),
        }
    }

    pub fn from_rate_limit(snapshot: RateLimitSnapshot, now_unix: i64) -> Self {
        Self {
            source: QuotaSource::ProviderReported,
            mechanism: snapshot.mechanism.clone(),
            daily_request_limit: snapshot.limit_requests,
            daily_token_limit: snapshot.limit_tokens,
            rate_limit: Some(snapshot),
            discovered_at_unix: now_unix,
            detail: "rate-limit snapshot captured from completion response".to_string(),
        }
    }
}

/// Harness quota rails at or below discovered limits: a configured
/// rail above a discovered limit is clamped down to it; unknown
/// discovery leaves configured rails untouched (labeled as such).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaRails {
    pub daily_requests: u64,
    pub daily_tokens: u64,
    /// "provider_reported" when clamped by discovery, else
    /// "harness_configured". 0 = unlimited (existing convention).
    pub source_label: String,
}

pub fn recommended_quota_rails(
    discovery: &QuotaDiscovery,
    configured_daily_requests: u64,
    configured_daily_tokens: u64,
) -> QuotaRails {
    let clamp = |configured: u64, discovered: Option<u64>| -> (u64, bool) {
        match discovered {
            Some(limit) if limit > 0 && (configured == 0 || configured > limit) => (limit, true),
            _ => (configured, false),
        }
    };
    let (daily_requests, clamped_r) =
        clamp(configured_daily_requests, discovery.daily_request_limit);
    let (daily_tokens, clamped_t) = clamp(configured_daily_tokens, discovery.daily_token_limit);
    QuotaRails {
        daily_requests,
        daily_tokens,
        source_label: if clamped_r || clamped_t {
            discovery.source.as_str().to_string()
        } else {
            QuotaSource::HarnessConfigured.as_str().to_string()
        },
    }
}

/// The probe backend seam. Production: [`AdapterProbeBackend`].
/// Tests: fakes. `api_key` is the operator-placed value resolved
/// transiently by the caller (env lookup at the operator surface);
/// it is passed through to the adapter and never recorded.
#[async_trait]
pub trait ProbeBackend: Send + Sync {
    async fn list_models(
        &self,
        candidate: &ProviderCandidateDefinition,
    ) -> Result<Vec<NegotiatedModel>, ProviderError>;

    async fn complete(
        &self,
        request: &ProbeCompletionRequest,
        api_key: Option<&str>,
    ) -> Result<CompletionResponse, ProviderError>;

    /// Default: honestly unsupported. The existing adapter trait is
    /// non-streaming; a streaming adapter overrides this.
    async fn probe_streaming(
        &self,
        _candidate: &ProviderCandidateDefinition,
        _model: &str,
        _api_key: Option<&str>,
    ) -> Result<StreamingProbeOutcome, ProviderError> {
        Ok(StreamingProbeOutcome::unsupported(
            "adapter trait has no streaming surface; streaming unproven",
        ))
    }

    /// Default: unsupported. Adapter-backed bad-model probing is
    /// implemented in [`AdapterProbeBackend`]; oversized/auth need
    /// provider-specific handling and stay unproven until wired.
    async fn probe_error_shape(
        &self,
        _candidate: &ProviderCandidateDefinition,
        _model: &str,
        _kind: ErrorProbeKind,
        _api_key: Option<&str>,
    ) -> Result<Option<ErrorShape>, ProviderError> {
        Ok(None)
    }

    /// Default: unknown. Adapter-backed discovery derives from the
    /// completion rate-limit snapshot captured during the suite.
    async fn discover_quota(
        &self,
        _candidate: &ProviderCandidateDefinition,
        _model: &str,
        _api_key: Option<&str>,
        now_unix: i64,
    ) -> Result<QuotaDiscovery, ProviderError> {
        Ok(QuotaDiscovery::unknown(
            now_unix,
            "no quota endpoint probed",
        ))
    }
}

/// Production probe backend over the existing adapter + negotiator
/// fetcher machinery. No new wire code: completion/tool/vision go
/// through `ProviderAdapter::complete`, models through
/// `ModelFetcher::fetch_models` (config-exact candidates skip it).
pub struct AdapterProbeBackend {
    adapter: Arc<dyn ProviderAdapter>,
    client: reqwest::Client,
    model_fetcher: Option<Arc<dyn ModelFetcher>>,
}

impl AdapterProbeBackend {
    pub fn new(adapter: Arc<dyn ProviderAdapter>) -> Self {
        Self {
            adapter,
            client: reqwest::Client::new(),
            model_fetcher: None,
        }
    }

    pub fn with_model_fetcher(
        adapter: Arc<dyn ProviderAdapter>,
        model_fetcher: Arc<dyn ModelFetcher>,
    ) -> Self {
        Self {
            adapter,
            client: reqwest::Client::new(),
            model_fetcher: Some(model_fetcher),
        }
    }

    pub fn with_client(mut self, client: reqwest::Client) -> Self {
        self.client = client;
        self
    }
}

#[async_trait]
impl ProbeBackend for AdapterProbeBackend {
    async fn list_models(
        &self,
        candidate: &ProviderCandidateDefinition,
    ) -> Result<Vec<NegotiatedModel>, ProviderError> {
        // Config-exact declaration: upstream has no models endpoint
        // (cloudflare precedent); the pinned model is the list.
        if let Some(model) = candidate
            .model
            .as_deref()
            .filter(|m| !m.is_empty() && *m != "auto")
        {
            return Ok(vec![NegotiatedModel {
                id: model.to_string(),
                provider: candidate.name.clone(),
                protocol: candidate.protocol.clone(),
                input_cost_per_m: None,
                output_cost_per_m: None,
                context_length: Some(candidate.context_window),
                supports_tools: candidate.claims_tools,
                supports_vision: candidate.claims_vision,
                pricing_source: "unknown".to_string(),
            }]);
        }
        let Some(fetcher) = &self.model_fetcher else {
            return Ok(Vec::new());
        };
        let entry = candidate.to_pool_entry(None);
        Ok(fetcher.fetch_models(&self.client, &entry).await)
    }

    async fn complete(
        &self,
        request: &ProbeCompletionRequest,
        api_key: Option<&str>,
    ) -> Result<CompletionResponse, ProviderError> {
        let entry = request.candidate.to_pool_entry(None);
        let provider_request = ProviderRequest {
            system_prompt: &request.system_prompt,
            messages: &request.messages,
            tools: &request.tools,
            model: &request.model,
            temperature: None,
            max_tokens: None,
        };
        self.adapter
            .complete(&self.client, &entry, api_key, &provider_request)
            .await
    }

    async fn probe_error_shape(
        &self,
        candidate: &ProviderCandidateDefinition,
        model: &str,
        kind: ErrorProbeKind,
        api_key: Option<&str>,
    ) -> Result<Option<ErrorShape>, ProviderError> {
        match kind {
            ErrorProbeKind::BadModel => {
                // One bounded call against a model that cannot exist.
                let request = ProbeCompletionRequest {
                    candidate: candidate.clone(),
                    model: "__harness_probe_nonexistent_model__".to_string(),
                    system_prompt: String::new(),
                    messages: vec![probe_user_message("probe", "ping")],
                    tools: Vec::new(),
                    purpose: ProbePurpose::ErrorShape(kind),
                };
                match self.complete(&request, api_key).await {
                    Ok(_) => Ok(Some(ErrorShape {
                        kind,
                        status: None,
                        classification: "unexpected_success".to_string(),
                        message:
                            "nonexistent model completed; provider does not validate model ids"
                                .to_string(),
                    })),
                    Err(err) => Ok(Some(ErrorShape::from_provider_error(kind, &err, 300))),
                }
            }
            // Oversized-context probing would burn real quota to
            // prove a shape; auth probing needs a deliberately wrong
            // key in preview. Both stay unproven through the generic
            // adapter until a provider-specific backend wires them.
            ErrorProbeKind::OversizedContext | ErrorProbeKind::AuthFailure => {
                let _ = model;
                Ok(None)
            }
        }
    }
}

fn probe_user_message(id: &str, content: &str) -> CanonicalMessage {
    CanonicalMessage {
        id: id.to_string(),
        role: Role::User,
        content: content.to_string(),
        parts: Vec::new(),
        tool_calls: Vec::new(),
        tool_call_id: None,
        timestamp: String::new(),
        provider_entry: None,
    }
}

/// Probe check kinds, in suite order (spec §6.2.1–7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeKind {
    Models,
    Completion,
    ToolRoundtrip,
    Vision,
    Streaming,
    ErrorShapes,
    QuotaDiscovery,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Passed,
    Failed,
    /// Not claimed / not applicable; recorded, not assumed.
    Skipped,
    /// Claimed but not proven (vision/streaming honesty, §6.2.4).
    Unproven,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeCheck {
    pub kind: ProbeKind,
    pub status: ProbeStatus,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
    /// Bounded, redacted evidence (model ids, usage presence,
    /// error shapes, opaque-field names — never key material).
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub evidence: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeModelSummary {
    pub id: String,
    pub context_length: Option<usize>,
    pub supports_tools: bool,
    pub supports_vision: bool,
    pub pricing_source: String,
}

/// Recorded probe report artifact: serializable, redacted, bounded.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProbeReport {
    pub schema_version: u32,
    pub candidate_name: String,
    pub protocol: String,
    /// Model the completion-class probes ran against, if resolved.
    pub model: Option<String>,
    pub checks: Vec<ProbeCheck>,
    /// Bounded model list (see `ProbeLimits::max_models_listed`).
    pub models: Vec<ProbeModelSummary>,
    pub models_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<QuotaDiscovery>,
    /// Backend calls consumed; bounded by `ProbeLimits::max_calls`.
    pub calls_used: usize,
    /// Required checks (models, completion, tool roundtrip when
    /// claimed) all passed. Vision/streaming/error/quota are
    /// recorded evidence, not admission gates by themselves.
    pub passed: bool,
    pub started_at_unix: i64,
    pub finished_at_unix: i64,
}

impl ProbeReport {
    pub fn check(&self, kind: ProbeKind) -> Option<&ProbeCheck> {
        self.checks.iter().find(|c| c.kind == kind)
    }

    pub fn check_passed(&self, kind: ProbeKind) -> bool {
        self.check(kind)
            .is_some_and(|c| c.status == ProbeStatus::Passed)
    }

    /// Evidence binding (H5): a stored probe report only counts
    /// for the candidate/protocol it names, its `passed` flag
    /// must be consistent with its own required checks, and a
    /// passing report must name the model it probed. Callers
    /// resolve the artifact by id and run this before any
    /// state move rests on it.
    pub fn validate_binding(&self, candidate_name: &str, protocol: &str) -> Result<(), String> {
        if self.candidate_name != candidate_name {
            return Err(format!(
                "probe evidence is for candidate '{}', not '{candidate_name}'",
                self.candidate_name
            ));
        }
        if self.protocol != protocol {
            return Err(format!(
                "probe evidence protocol '{}' does not match candidate protocol '{protocol}'",
                self.protocol
            ));
        }
        if self.passed {
            if self.model.as_deref().is_none_or(|m| m.trim().is_empty()) {
                return Err("passing probe evidence names no model".to_string());
            }
            for kind in [ProbeKind::Models, ProbeKind::Completion] {
                if !self.check_passed(kind) {
                    return Err(format!(
                        "probe evidence claims passed but {kind:?} check did not pass"
                    ));
                }
            }
            if self.models.is_empty() {
                return Err("passing probe evidence lists no models".to_string());
            }
        }
        Ok(())
    }

    /// Context window discovered by probing (models list), for
    /// tier evidence — never the candidate's claimed window.
    pub fn discovered_context(&self) -> Option<usize> {
        let model = self.model.as_deref()?;
        self.models
            .iter()
            .find(|m| m.id == model)
            .and_then(|m| m.context_length)
    }
}

/// Bounds for one probe suite run. Every probe is a bounded,
/// budgeted call set (spec §6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeLimits {
    pub max_calls: usize,
    pub max_models_listed: usize,
    pub max_detail_chars: usize,
}

impl Default for ProbeLimits {
    fn default() -> Self {
        Self {
            max_calls: 12,
            max_models_listed: 50,
            max_detail_chars: 500,
        }
    }
}

/// Where the probe suite is running. The auth-failure error probe
/// (deliberately wrong key) is preview-only (spec §6.2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeEnvironment {
    /// Candidate probing before preview admission.
    Candidate,
    /// Preview channel; auth error probe allowed if requested.
    Preview,
}

#[derive(Debug, Clone)]
pub struct ProbeOptions {
    /// Explicit model to probe; defaults to the candidate's
    /// config-exact pin, else the first negotiated model.
    pub model: Option<String>,
    pub limits: ProbeLimits,
    pub environment: ProbeEnvironment,
    /// Request the auth-failure error probe. Honored only in
    /// `ProbeEnvironment::Preview`; otherwise recorded skipped.
    pub include_auth_error_probe: bool,
    pub now_unix: i64,
}

impl ProbeOptions {
    pub fn new(now_unix: i64) -> Self {
        Self {
            model: None,
            limits: ProbeLimits::default(),
            environment: ProbeEnvironment::Candidate,
            include_auth_error_probe: false,
            now_unix,
        }
    }
}

struct CallBudget {
    used: usize,
    max: usize,
}

impl CallBudget {
    fn take(&mut self) -> bool {
        if self.used >= self.max {
            return false;
        }
        self.used += 1;
        true
    }
}

/// Tiny 1x1 PNG data url for the vision probe.
const VISION_PROBE_IMAGE: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=";

/// Run the full probe suite against a backend. Never panics on
/// provider failure: failures are recorded checks. The only input
/// requirement is a validated candidate definition (checked here;
/// an invalid definition yields a failed models check and no calls).
pub async fn run_probe_suite(
    backend: &dyn ProbeBackend,
    candidate: &ProviderCandidateDefinition,
    api_key: Option<&str>,
    options: &ProbeOptions,
) -> ProbeReport {
    let limits = &options.limits;
    let mut budget = CallBudget {
        used: 0,
        max: limits.max_calls,
    };
    let mut checks: Vec<ProbeCheck> = Vec::new();
    let mut models: Vec<ProbeModelSummary> = Vec::new();
    let mut models_truncated = false;
    let mut quota: Option<QuotaDiscovery> = None;
    let mut captured_rate_limit: Option<RateLimitSnapshot> = None;

    let detail = |text: &str| redact_probe_text(text, limits.max_detail_chars);

    if let Err(err) = candidate.validate() {
        checks.push(ProbeCheck {
            kind: ProbeKind::Models,
            status: ProbeStatus::Failed,
            detail: detail(&format!("invalid candidate definition: {err}")),
            latency_ms: None,
            evidence: serde_json::Value::Null,
        });
        return ProbeReport {
            schema_version: 1,
            candidate_name: candidate.name.clone(),
            protocol: candidate.protocol.clone(),
            model: None,
            checks,
            models,
            models_truncated,
            quota,
            calls_used: 0,
            passed: false,
            started_at_unix: options.now_unix,
            finished_at_unix: options.now_unix,
        };
    }

    // 1. Models negotiation (or config-exact declaration).
    let mut resolved_model: Option<String> = options
        .model
        .clone()
        .or_else(|| candidate.model.clone())
        .filter(|m| !m.is_empty() && m != "auto");
    if budget.take() {
        let started = Instant::now();
        match backend.list_models(candidate).await {
            Ok(listed) => {
                models_truncated = listed.len() > limits.max_models_listed;
                if resolved_model.is_none() {
                    resolved_model = listed.first().map(|m| m.id.clone());
                }
                models = listed
                    .iter()
                    .take(limits.max_models_listed)
                    .map(|m| ProbeModelSummary {
                        id: m.id.clone(),
                        context_length: m.context_length,
                        supports_tools: m.supports_tools,
                        supports_vision: m.supports_vision,
                        pricing_source: m.pricing_source.clone(),
                    })
                    .collect();
                let config_exact = candidate
                    .model
                    .as_deref()
                    .is_some_and(|m| !m.is_empty() && m != "auto");
                checks.push(ProbeCheck {
                    kind: ProbeKind::Models,
                    status: if models.is_empty() {
                        ProbeStatus::Failed
                    } else {
                        ProbeStatus::Passed
                    },
                    detail: detail(&format!(
                        "{} model(s) {}",
                        listed.len(),
                        if config_exact {
                            "declared config-exact"
                        } else {
                            "negotiated"
                        }
                    )),
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    evidence: serde_json::json!({
                        "count": listed.len(),
                        "config_exact": config_exact,
                        "truncated": models_truncated,
                    }),
                });
            }
            Err(err) => {
                checks.push(ProbeCheck {
                    kind: ProbeKind::Models,
                    status: ProbeStatus::Failed,
                    detail: detail(&err.to_string()),
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    evidence: serde_json::Value::Null,
                });
            }
        }
    }

    let Some(model) = resolved_model.clone() else {
        // No model to probe against: remaining checks recorded
        // skipped, suite failed. Bounded and honest.
        for kind in [
            ProbeKind::Completion,
            ProbeKind::ToolRoundtrip,
            ProbeKind::Vision,
            ProbeKind::Streaming,
            ProbeKind::ErrorShapes,
            ProbeKind::QuotaDiscovery,
        ] {
            checks.push(ProbeCheck {
                kind,
                status: ProbeStatus::Skipped,
                detail: "no model resolved from negotiation or config pin".to_string(),
                latency_ms: None,
                evidence: serde_json::Value::Null,
            });
        }
        return ProbeReport {
            schema_version: 1,
            candidate_name: candidate.name.clone(),
            protocol: candidate.protocol.clone(),
            model: None,
            checks,
            models,
            models_truncated,
            quota,
            calls_used: budget.used,
            passed: false,
            started_at_unix: options.now_unix,
            finished_at_unix: options.now_unix,
        };
    };

    // 2. Minimal stateless completion.
    if budget.take() {
        let started = Instant::now();
        let request = ProbeCompletionRequest {
            candidate: candidate.clone(),
            model: model.clone(),
            system_prompt: "You are a probe. Answer briefly.".to_string(),
            messages: vec![probe_user_message(
                "probe-completion",
                "Reply with exactly: probe-ok",
            )],
            tools: Vec::new(),
            purpose: ProbePurpose::Completion,
        };
        match backend.complete(&request, api_key).await {
            Ok(response) => {
                if response.rate_limit.is_some() {
                    captured_rate_limit = response.rate_limit.clone();
                }
                checks.push(ProbeCheck {
                    kind: ProbeKind::Completion,
                    status: if response.content.trim().is_empty()
                        && response.tool_calls.is_empty()
                    {
                        ProbeStatus::Failed
                    } else {
                        ProbeStatus::Passed
                    },
                    detail: detail(&format!(
                        "completion returned {} chars",
                        response.content.chars().count()
                    )),
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    evidence: serde_json::json!({
                        "usage_reported": response.input_tokens.is_some() || response.output_tokens.is_some(),
                        "input_tokens": response.input_tokens,
                        "output_tokens": response.output_tokens,
                        "served_model": response.served_model,
                    }),
                });
            }
            Err(err) => checks.push(ProbeCheck {
                kind: ProbeKind::Completion,
                status: ProbeStatus::Failed,
                detail: detail(&err.to_string()),
                latency_ms: Some(started.elapsed().as_millis() as u64),
                evidence: serde_json::Value::Null,
            }),
        }
    }

    // 3. Tool calling roundtrip with opaque-field preservation.
    if !candidate.claims_tools {
        checks.push(ProbeCheck {
            kind: ProbeKind::ToolRoundtrip,
            status: ProbeStatus::Skipped,
            detail: "tools not claimed".to_string(),
            latency_ms: None,
            evidence: serde_json::Value::Null,
        });
    } else if budget.take() {
        let started = Instant::now();
        let tool = ToolDefinition {
            name: "probe_echo".to_string(),
            description: "Echo a value back. Probe tool.".to_string(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": { "value": { "type": "string" } },
                "required": ["value"],
                "additionalProperties": false
            }),
        };
        let first = ProbeCompletionRequest {
            candidate: candidate.clone(),
            model: model.clone(),
            system_prompt: "Use the probe_echo tool when asked.".to_string(),
            messages: vec![probe_user_message(
                "probe-tool-first",
                "Call probe_echo with value \"ping\".",
            )],
            tools: vec![tool.clone()],
            purpose: ProbePurpose::ToolRoundtripFirst,
        };
        match backend.complete(&first, api_key).await {
            Ok(response) => {
                if response.rate_limit.is_some() {
                    captured_rate_limit = response.rate_limit.clone();
                }
                let issued_calls = response.tool_calls.clone();
                if issued_calls.is_empty() {
                    checks.push(ProbeCheck {
                        kind: ProbeKind::ToolRoundtrip,
                        status: ProbeStatus::Failed,
                        detail: "no tool call emitted for forced tool prompt".to_string(),
                        latency_ms: Some(started.elapsed().as_millis() as u64),
                        evidence: serde_json::Value::Null,
                    });
                } else {
                    // Rebuild history exactly as a checkpoint resume
                    // would: serialize + deserialize the assistant
                    // turn, then verify opaque fields survived.
                    let assistant = CanonicalMessage {
                        id: "probe-tool-assistant".to_string(),
                        role: Role::Assistant,
                        content: response.content.clone(),
                        parts: Vec::new(),
                        tool_calls: issued_calls.clone(),
                        tool_call_id: None,
                        timestamp: String::new(),
                        provider_entry: None,
                    };
                    let restored: CanonicalMessage = serde_json::from_value(
                        serde_json::to_value(&assistant).unwrap_or(serde_json::Value::Null),
                    )
                    .unwrap_or_else(|_| assistant.clone());
                    let dropped =
                        detect_tool_call_opaque_drops(&issued_calls, &restored.tool_calls);
                    let mut history = vec![
                        probe_user_message(
                            "probe-tool-first",
                            "Call probe_echo with value \"ping\".",
                        ),
                        restored,
                    ];
                    for call in &issued_calls {
                        history.push(CanonicalMessage {
                            id: format!("probe-tool-result-{}", call.id),
                            role: Role::Tool,
                            content: "{\"echo\":\"ping\"}".to_string(),
                            parts: Vec::new(),
                            tool_calls: Vec::new(),
                            tool_call_id: Some(call.name.clone()),
                            timestamp: String::new(),
                            provider_entry: None,
                        });
                    }
                    if !dropped.is_empty() {
                        checks.push(ProbeCheck {
                            kind: ProbeKind::ToolRoundtrip,
                            status: ProbeStatus::Failed,
                            detail: detail(&format!(
                                "opaque provider field(s) dropped in checkpoint roundtrip: {}",
                                dropped.join(", ")
                            )),
                            latency_ms: Some(started.elapsed().as_millis() as u64),
                            evidence: serde_json::json!({ "dropped_opaque_fields": dropped }),
                        });
                    } else if budget.take() {
                        let second = ProbeCompletionRequest {
                            candidate: candidate.clone(),
                            model: model.clone(),
                            system_prompt: "Use the probe_echo tool when asked.".to_string(),
                            messages: history,
                            tools: vec![tool],
                            purpose: ProbePurpose::ToolRoundtripSecond,
                        };
                        match backend.complete(&second, api_key).await {
                            Ok(second_response) => {
                                if second_response.rate_limit.is_some() {
                                    captured_rate_limit = second_response.rate_limit.clone();
                                }
                                let opaque_fields: Vec<&str> = issued_calls
                                    .iter()
                                    .filter(|c| c.thought_signature.is_some())
                                    .map(|_| "thought_signature")
                                    .collect();
                                checks.push(ProbeCheck {
                                    kind: ProbeKind::ToolRoundtrip,
                                    status: ProbeStatus::Passed,
                                    detail: detail(&format!(
                                        "tool roundtrip ok ({} call(s), opaque fields preserved: {})",
                                        issued_calls.len(),
                                        if opaque_fields.is_empty() {
                                            "none issued".to_string()
                                        } else {
                                            opaque_fields.join(", ")
                                        }
                                    )),
                                    latency_ms: Some(started.elapsed().as_millis() as u64),
                                    evidence: serde_json::json!({
                                        "tool_calls": issued_calls.iter().map(|c| c.name.clone()).collect::<Vec<_>>(),
                                        "opaque_fields_preserved": opaque_fields,
                                    }),
                                });
                            }
                            Err(err) => checks.push(ProbeCheck {
                                kind: ProbeKind::ToolRoundtrip,
                                status: ProbeStatus::Failed,
                                detail: detail(&format!("tool result roundtrip rejected: {err}")),
                                latency_ms: Some(started.elapsed().as_millis() as u64),
                                evidence: serde_json::Value::Null,
                            }),
                        }
                    } else {
                        checks.push(ProbeCheck {
                            kind: ProbeKind::ToolRoundtrip,
                            status: ProbeStatus::Failed,
                            detail: "probe call budget exhausted before roundtrip".to_string(),
                            latency_ms: Some(started.elapsed().as_millis() as u64),
                            evidence: serde_json::Value::Null,
                        });
                    }
                }
            }
            Err(err) => checks.push(ProbeCheck {
                kind: ProbeKind::ToolRoundtrip,
                status: ProbeStatus::Failed,
                detail: detail(&err.to_string()),
                latency_ms: Some(started.elapsed().as_millis() as u64),
                evidence: serde_json::Value::Null,
            }),
        }
    }

    // 4. Vision, only if claimed. Proven or unproven, never assumed.
    if !candidate.claims_vision {
        checks.push(ProbeCheck {
            kind: ProbeKind::Vision,
            status: ProbeStatus::Skipped,
            detail: "vision not claimed".to_string(),
            latency_ms: None,
            evidence: serde_json::Value::Null,
        });
    } else if budget.take() {
        let started = Instant::now();
        let request = ProbeCompletionRequest {
            candidate: candidate.clone(),
            model: model.clone(),
            system_prompt: String::new(),
            messages: vec![CanonicalMessage {
                id: "probe-vision".to_string(),
                role: Role::User,
                content: "Describe this image in one word.".to_string(),
                parts: vec![
                    ContentPart::Text {
                        text: "Describe this image in one word.".to_string(),
                    },
                    ContentPart::ImageUrl {
                        url: VISION_PROBE_IMAGE.to_string(),
                    },
                ],
                tool_calls: Vec::new(),
                tool_call_id: None,
                timestamp: String::new(),
                provider_entry: None,
            }],
            tools: Vec::new(),
            purpose: ProbePurpose::Vision,
        };
        match backend.complete(&request, api_key).await {
            Ok(response) if !response.content.trim().is_empty() => {
                checks.push(ProbeCheck {
                    kind: ProbeKind::Vision,
                    status: ProbeStatus::Passed,
                    detail: "vision proven: image accepted and described".to_string(),
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    evidence: serde_json::json!({
                        "response_chars": response.content.chars().count()
                    }),
                });
            }
            Ok(_) => checks.push(ProbeCheck {
                kind: ProbeKind::Vision,
                status: ProbeStatus::Unproven,
                detail: "vision claimed but image probe returned no description".to_string(),
                latency_ms: Some(started.elapsed().as_millis() as u64),
                evidence: serde_json::Value::Null,
            }),
            Err(err) => checks.push(ProbeCheck {
                kind: ProbeKind::Vision,
                status: ProbeStatus::Unproven,
                detail: detail(&format!("vision claimed but unproven: {err}")),
                latency_ms: Some(started.elapsed().as_millis() as u64),
                evidence: serde_json::Value::Null,
            }),
        }
    }

    // 5. Streaming shape.
    if budget.take() {
        let started = Instant::now();
        match backend.probe_streaming(candidate, &model, api_key).await {
            Ok(outcome) => {
                let status = if !outcome.supported {
                    if candidate.claims_streaming {
                        ProbeStatus::Unproven
                    } else {
                        ProbeStatus::Unsupported
                    }
                } else if outcome.saw_done && outcome.chunks > 0 {
                    ProbeStatus::Passed
                } else {
                    ProbeStatus::Failed
                };
                checks.push(ProbeCheck {
                    kind: ProbeKind::Streaming,
                    status,
                    detail: detail(&outcome.detail),
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    evidence: serde_json::json!({
                        "chunks": outcome.chunks,
                        "saw_done": outcome.saw_done,
                        "assembled_chars": outcome.assembled_chars,
                        "mid_stream_error": outcome.mid_stream_error.as_deref().map(detail),
                    }),
                });
            }
            Err(err) => checks.push(ProbeCheck {
                kind: ProbeKind::Streaming,
                status: if candidate.claims_streaming {
                    ProbeStatus::Unproven
                } else {
                    ProbeStatus::Unsupported
                },
                detail: detail(&err.to_string()),
                latency_ms: Some(started.elapsed().as_millis() as u64),
                evidence: serde_json::Value::Null,
            }),
        }
    }

    // 6. Error shapes.
    {
        let mut shapes: Vec<ErrorShape> = Vec::new();
        let mut notes: Vec<String> = Vec::new();
        for kind in [ErrorProbeKind::BadModel, ErrorProbeKind::OversizedContext] {
            if budget.take() {
                match backend
                    .probe_error_shape(candidate, &model, kind, api_key)
                    .await
                {
                    Ok(Some(shape)) => shapes.push(shape),
                    Ok(None) => notes.push(format!("{kind:?} unsupported")),
                    Err(err) => shapes.push(ErrorShape::from_provider_error(
                        kind,
                        &err,
                        limits.max_detail_chars,
                    )),
                }
            }
        }
        if options.include_auth_error_probe {
            if options.environment != ProbeEnvironment::Preview {
                notes.push(
                    "auth error probe skipped: preview-only (deliberately wrong key)".to_string(),
                );
            } else if budget.take() {
                // Deliberately wrong key alias value, preview only.
                // It is a probe sentinel, never a real credential.
                match backend
                    .probe_error_shape(
                        candidate,
                        &model,
                        ErrorProbeKind::AuthFailure,
                        Some("__harness_probe_wrong_key__"),
                    )
                    .await
                {
                    Ok(Some(shape)) => shapes.push(shape),
                    Ok(None) => notes.push("AuthFailure unsupported".to_string()),
                    Err(err) => shapes.push(ErrorShape::from_provider_error(
                        ErrorProbeKind::AuthFailure,
                        &err,
                        limits.max_detail_chars,
                    )),
                }
            }
        }
        checks.push(ProbeCheck {
            kind: ProbeKind::ErrorShapes,
            status: if shapes.is_empty() {
                ProbeStatus::Unsupported
            } else {
                ProbeStatus::Passed
            },
            detail: detail(&format!(
                "{} error shape(s) recorded{}",
                shapes.len(),
                if notes.is_empty() {
                    String::new()
                } else {
                    format!("; {}", notes.join("; "))
                }
            )),
            latency_ms: None,
            evidence: serde_json::to_value(&shapes).unwrap_or(serde_json::Value::Null),
        });
    }

    // 7. Quota discovery.
    if budget.take() {
        match backend
            .discover_quota(candidate, &model, api_key, options.now_unix)
            .await
        {
            Ok(mut discovery) => {
                // Adapter-backed path: fall back to the rate-limit
                // snapshot captured on a completion response.
                if discovery.source == QuotaSource::Unknown {
                    if let Some(snapshot) = captured_rate_limit.take() {
                        discovery = QuotaDiscovery::from_rate_limit(snapshot, options.now_unix);
                    }
                }
                checks.push(ProbeCheck {
                    kind: ProbeKind::QuotaDiscovery,
                    status: if discovery.source == QuotaSource::Unknown {
                        ProbeStatus::Unsupported
                    } else {
                        ProbeStatus::Passed
                    },
                    detail: detail(&format!(
                        "quota source {} via {}: {}",
                        discovery.source.as_str(),
                        discovery.mechanism,
                        discovery.detail
                    )),
                    latency_ms: None,
                    evidence: serde_json::json!({
                        "source": discovery.source.as_str(),
                        "mechanism": discovery.mechanism,
                        "daily_request_limit": discovery.daily_request_limit,
                        "daily_token_limit": discovery.daily_token_limit,
                    }),
                });
                quota = Some(discovery);
            }
            Err(err) => checks.push(ProbeCheck {
                kind: ProbeKind::QuotaDiscovery,
                status: ProbeStatus::Unsupported,
                detail: detail(&err.to_string()),
                latency_ms: None,
                evidence: serde_json::Value::Null,
            }),
        }
    }

    let required_passed = [ProbeKind::Models, ProbeKind::Completion]
        .iter()
        .all(|kind| {
            checks
                .iter()
                .any(|c| c.kind == *kind && c.status == ProbeStatus::Passed)
        })
        && (!candidate.claims_tools
            || checks
                .iter()
                .any(|c| c.kind == ProbeKind::ToolRoundtrip && c.status == ProbeStatus::Passed));

    ProbeReport {
        schema_version: 1,
        candidate_name: candidate.name.clone(),
        protocol: candidate.protocol.clone(),
        model: Some(model),
        checks,
        models,
        models_truncated,
        quota,
        calls_used: budget.used,
        passed: required_passed,
        started_at_unix: options.now_unix,
        finished_at_unix: options.now_unix,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agy_session::models::ToolCall;
    use std::sync::Mutex;

    fn candidate() -> ProviderCandidateDefinition {
        ProviderCandidateDefinition {
            name: "fake-provider".to_string(),
            protocol: "openai".to_string(),
            base_url: "https://example.invalid/v1".to_string(),
            api_key_env: Some("FAKE_PROVIDER_KEY".to_string()),
            api_key_envs: Vec::new(),
            account_id_env: None,
            model: None,
            context_window: 131_072,
            claims_tools: true,
            claims_vision: true,
            claims_streaming: true,
            priority: 50,
            configured_tier: None,
        }
    }

    /// Fake provider: issues a thought_signature on tool calls and
    /// rejects the roundtrip if history lost it (gemini behavior).
    struct FakeBackend {
        calls: Mutex<usize>,
        fail_completion: bool,
        model_count: usize,
    }

    impl FakeBackend {
        fn new() -> Self {
            Self {
                calls: Mutex::new(0),
                fail_completion: false,
                model_count: 2,
            }
        }
    }

    fn completion(content: &str) -> CompletionResponse {
        CompletionResponse {
            content: content.to_string(),
            tool_calls: Vec::new(),
            input_tokens: Some(12),
            output_tokens: Some(4),
            served_model: Some("fake-1".to_string()),
            rate_limit: Some(RateLimitSnapshot {
                remaining_requests: Some(99),
                limit_requests: Some(100),
                remaining_tokens: None,
                limit_tokens: Some(1_000_000),
                reset_requests: None,
                reset_tokens: None,
                mechanism: "response_headers:x-ratelimit".to_string(),
            }),
        }
    }

    #[async_trait]
    impl ProbeBackend for FakeBackend {
        async fn list_models(
            &self,
            candidate: &ProviderCandidateDefinition,
        ) -> Result<Vec<NegotiatedModel>, ProviderError> {
            *self.calls.lock().unwrap() += 1;
            Ok((0..self.model_count)
                .map(|i| NegotiatedModel {
                    id: format!("fake-{i}"),
                    provider: candidate.name.clone(),
                    protocol: candidate.protocol.clone(),
                    input_cost_per_m: Some(0.0),
                    output_cost_per_m: Some(0.0),
                    context_length: Some(131_072),
                    supports_tools: true,
                    supports_vision: true,
                    pricing_source: "advertised".to_string(),
                })
                .collect())
        }

        async fn complete(
            &self,
            request: &ProbeCompletionRequest,
            _api_key: Option<&str>,
        ) -> Result<CompletionResponse, ProviderError> {
            *self.calls.lock().unwrap() += 1;
            if self.fail_completion {
                return Err(ProviderError::AuthOrBilling {
                    status: 401,
                    message: "bad key sk-live-1234567890abcdef".to_string(),
                });
            }
            match request.purpose {
                ProbePurpose::ToolRoundtripFirst => {
                    let mut response = completion("");
                    response.tool_calls = vec![ToolCall {
                        id: "call_1".to_string(),
                        name: "probe_echo".to_string(),
                        arguments_json: serde_json::json!({"value": "ping"}),
                        thought_signature: Some("sig-fake-123".to_string()),
                    }];
                    Ok(response)
                }
                ProbePurpose::ToolRoundtripSecond => {
                    // Gemini rule: history must echo the signature.
                    let preserved = request.messages.iter().any(|m| {
                        m.tool_calls
                            .iter()
                            .any(|c| c.thought_signature.as_deref() == Some("sig-fake-123"))
                    });
                    if !preserved {
                        return Err(ProviderError::BadRequest {
                            status: 400,
                            message: "missing a thought_signature".to_string(),
                        });
                    }
                    Ok(completion("echoed ping"))
                }
                ProbePurpose::Vision => {
                    let has_image = request.messages.iter().any(|m| {
                        m.parts
                            .iter()
                            .any(|p| matches!(p, ContentPart::ImageUrl { .. }))
                    });
                    if has_image {
                        Ok(completion("pixel"))
                    } else {
                        Ok(completion(""))
                    }
                }
                _ => Ok(completion("probe-ok")),
            }
        }

        async fn probe_streaming(
            &self,
            _candidate: &ProviderCandidateDefinition,
            _model: &str,
            _api_key: Option<&str>,
        ) -> Result<StreamingProbeOutcome, ProviderError> {
            *self.calls.lock().unwrap() += 1;
            Ok(StreamingProbeOutcome {
                supported: true,
                chunks: 3,
                saw_done: true,
                assembled_chars: 8,
                mid_stream_error: None,
                detail: "sse chunks + [DONE]".to_string(),
            })
        }

        async fn probe_error_shape(
            &self,
            _candidate: &ProviderCandidateDefinition,
            _model: &str,
            kind: ErrorProbeKind,
            api_key: Option<&str>,
        ) -> Result<Option<ErrorShape>, ProviderError> {
            *self.calls.lock().unwrap() += 1;
            let err = match kind {
                ErrorProbeKind::BadModel => ProviderError::BadRequest {
                    status: 404,
                    message: "model not found".to_string(),
                },
                ErrorProbeKind::OversizedContext => ProviderError::ContextExceeded {
                    message: "context length exceeded".to_string(),
                },
                ErrorProbeKind::AuthFailure => {
                    assert_eq!(api_key, Some("__harness_probe_wrong_key__"));
                    ProviderError::AuthOrBilling {
                        status: 401,
                        message: "invalid api key".to_string(),
                    }
                }
            };
            Ok(Some(ErrorShape::from_provider_error(kind, &err, 300)))
        }

        async fn discover_quota(
            &self,
            _candidate: &ProviderCandidateDefinition,
            _model: &str,
            _api_key: Option<&str>,
            now_unix: i64,
        ) -> Result<QuotaDiscovery, ProviderError> {
            *self.calls.lock().unwrap() += 1;
            Ok(QuotaDiscovery {
                source: QuotaSource::ProviderReported,
                mechanism: "key_endpoint".to_string(),
                rate_limit: None,
                daily_request_limit: Some(200),
                daily_token_limit: None,
                discovered_at_unix: now_unix,
                detail: "key endpoint reported limit".to_string(),
            })
        }
    }

    #[tokio::test]
    async fn probe_suite_passes_against_fake_and_report_is_redacted_serializable() {
        let backend = FakeBackend::new();
        let report = run_probe_suite(
            &backend,
            &candidate(),
            Some("operator-placed-value"),
            &ProbeOptions::new(1000),
        )
        .await;
        assert!(report.passed, "{report:?}");
        assert_eq!(report.model.as_deref(), Some("fake-0"));
        for kind in [
            ProbeKind::Models,
            ProbeKind::Completion,
            ProbeKind::ToolRoundtrip,
            ProbeKind::Vision,
            ProbeKind::Streaming,
            ProbeKind::ErrorShapes,
            ProbeKind::QuotaDiscovery,
        ] {
            assert!(
                report.check_passed(kind),
                "{kind:?}: {:?}",
                report.check(kind)
            );
        }
        // Opaque preservation recorded by field name, not value.
        let text = serde_json::to_string(&report).unwrap();
        assert!(text.contains("thought_signature"));
        assert!(
            !text.contains("sig-fake-123"),
            "signature value leaked: {text}"
        );
        assert!(!text.contains("operator-placed-value"));
        let back: ProbeReport = serde_json::from_str(&text).unwrap();
        assert_eq!(report, back);
        // Quota rails clamp to discovered limits, labeled by source.
        let rails = recommended_quota_rails(report.quota.as_ref().unwrap(), 10_000, 0);
        assert_eq!(rails.daily_requests, 200);
        assert_eq!(rails.source_label, "provider_reported");
    }

    #[tokio::test]
    async fn auth_error_probe_is_preview_only() {
        let backend = FakeBackend::new();
        let mut options = ProbeOptions::new(1000);
        options.include_auth_error_probe = true;
        // Candidate environment: skipped with reason, no auth shape.
        let report = run_probe_suite(&backend, &candidate(), None, &options).await;
        let shapes = report.check(ProbeKind::ErrorShapes).unwrap();
        assert!(shapes.detail.contains("preview-only"), "{}", shapes.detail);
        assert!(!shapes.evidence.to_string().contains("auth_failure"));

        // Preview environment: auth shape recorded.
        options.environment = ProbeEnvironment::Preview;
        let report = run_probe_suite(&backend, &candidate(), None, &options).await;
        let shapes = report.check(ProbeKind::ErrorShapes).unwrap();
        assert!(shapes.evidence.to_string().contains("auth_failure"));
        assert!(shapes.evidence.to_string().contains("auth_or_billing"));
    }

    #[tokio::test]
    async fn probe_suite_bounded_and_failure_recorded_redacted() {
        let mut backend = FakeBackend::new();
        backend.model_count = 500;
        let mut options = ProbeOptions::new(1000);
        options.limits.max_models_listed = 10;
        options.limits.max_calls = 4;
        let report = run_probe_suite(&backend, &candidate(), None, &options).await;
        assert!(report.models_truncated);
        assert_eq!(report.models.len(), 10);
        assert!(report.calls_used <= 4);

        let mut failing = FakeBackend::new();
        failing.fail_completion = true;
        let report = run_probe_suite(&failing, &candidate(), None, &ProbeOptions::new(0)).await;
        assert!(!report.passed);
        let text = serde_json::to_string(&report).unwrap();
        assert!(!text.contains("sk-live"), "secret leaked: {text}");
    }

    #[tokio::test]
    async fn unclaimed_capabilities_skipped_not_assumed() {
        let mut cand = candidate();
        cand.claims_vision = false;
        cand.claims_streaming = false;
        let backend = FakeBackend::new();
        let report = run_probe_suite(&backend, &cand, None, &ProbeOptions::new(0)).await;
        assert_eq!(
            report.check(ProbeKind::Vision).unwrap().status,
            ProbeStatus::Skipped
        );
        // Streaming probed anyway for evidence; fake supports it.
        assert!(report.check_passed(ProbeKind::Streaming));
    }

    #[tokio::test]
    async fn adapter_backend_config_exact_models_and_bad_model_shape() {
        // Fake adapter through the production backend seam.
        struct FakeAdapter;
        #[async_trait]
        impl ProviderAdapter for FakeAdapter {
            fn protocol(&self) -> &str {
                "openai"
            }
            async fn complete(
                &self,
                _client: &reqwest::Client,
                _entry: &crate::config::PoolEntry,
                _api_key: Option<&str>,
                request: &ProviderRequest<'_>,
            ) -> Result<CompletionResponse, ProviderError> {
                if request.model.starts_with("__harness_probe") {
                    return Err(ProviderError::BadRequest {
                        status: 404,
                        message: "no such model".to_string(),
                    });
                }
                Ok(completion("probe-ok"))
            }
        }
        let backend = AdapterProbeBackend::new(Arc::new(FakeAdapter));
        let mut cand = candidate();
        cand.model = Some("@cf/meta/llama-3.3-70b-instruct-fp8-fast".to_string());
        cand.claims_vision = false;
        cand.claims_streaming = false;
        let report = run_probe_suite(&backend, &cand, None, &ProbeOptions::new(0)).await;
        // Models config-exact, completion ok; tool roundtrip fails
        // honestly (fake adapter emits no tool call).
        assert!(report.check_passed(ProbeKind::Models));
        assert!(report.check_passed(ProbeKind::Completion));
        assert_eq!(
            report.check(ProbeKind::ToolRoundtrip).unwrap().status,
            ProbeStatus::Failed
        );
        assert!(!report.passed);
        // Bad-model error shape recorded through the adapter.
        let shapes = report.check(ProbeKind::ErrorShapes).unwrap();
        assert!(shapes.evidence.to_string().contains("bad_model"));
        // Quota discovered from the completion rate-limit snapshot.
        assert!(report.check_passed(ProbeKind::QuotaDiscovery));
        assert_eq!(
            report.quota.as_ref().unwrap().source,
            QuotaSource::ProviderReported
        );
        // Streaming honestly unsupported via the adapter trait.
        assert_eq!(
            report.check(ProbeKind::Streaming).unwrap().status,
            ProbeStatus::Unsupported
        );
    }
}
