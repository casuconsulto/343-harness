//! Concurrent inference supply (slice 0).
//!
//! `RouterService` is cloneable and internally synchronized. Callers own
//! their sessions; routing borrows/clones message data for one inference
//! request and never mutates the caller's session. Provider calls run
//! concurrently subject to global priority admission, per-entry/per-key
//! limits, quota reservations, health cooldowns, and capability rules.

use crate::adapters::{AdapterRegistry, CompletionResponse, ProviderRequest, ToolDefinition};
use crate::capability::{
    default_embed_model, default_rerank_model, dialect_for, CapabilityDialect, CohereAdapter,
    EmbedAdapter, EmbedRequest, EmbedResponse, GeminiEmbedAdapter, OllamaEmbedAdapter,
    OpenAiEmbedAdapter, RerankAdapter, RerankRequest, RerankResponse,
};
use crate::compactor::{compact_messages_to_target, estimate_messages_tokens, CompactionRecord};
use crate::config::{CapabilityTier, PoolEntry, RouterConfig};
use crate::error::{ErrorAction, ProviderError};
use crate::health::RouterState;
use crate::ledger::{Ledger, QuotaSnapshot};
use crate::negotiator::{ModelNegotiator, NegotiatedModel, ResolvedModel};
use crate::ollama::OllamaRouter;
use agy_session::models::{CanonicalMessage, ContentPart};
use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tracing::{info, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InferencePriority {
    Background,
    Dev,
    Interactive,
}

impl Default for InferencePriority {
    fn default() -> Self {
        InferencePriority::Dev
    }
}

impl InferencePriority {
    fn effective(self, waited: Duration) -> InferencePriority {
        match self {
            InferencePriority::Background if waited >= Duration::from_secs(180) => {
                InferencePriority::Interactive
            }
            InferencePriority::Background if waited >= Duration::from_secs(60) => {
                InferencePriority::Dev
            }
            InferencePriority::Dev if waited >= Duration::from_secs(120) => {
                InferencePriority::Interactive
            }
            other => other,
        }
    }
}

/// Cloneable cancellation signal for one inference request / agent turn.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    inner: Arc<CancelInner>,
}

#[derive(Debug, Default)]
struct CancelInner {
    cancelled: AtomicBool,
    notify: Notify,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        if !self.inner.cancelled.swap(true, Ordering::SeqCst) {
            self.inner.notify.notify_waiters();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    pub async fn cancelled(&self) {
        loop {
            if self.is_cancelled() {
                return;
            }
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}


/// Probe tiebreak scores, cached by ledger db mtime (probe store
/// lives beside/in the ledger db). Empty when no probe data.
fn probe_tiebreak_scores() -> std::collections::HashMap<String, f64> {
    use std::sync::Mutex as StdMutex;
    static CACHE: StdMutex<Option<(std::time::SystemTime, std::collections::HashMap<String, f64>)>> =
        StdMutex::new(None);
    let path = crate::ledger::default_ledger_path(None);
    let mtime = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
    let mut cache = CACHE.lock().unwrap();
    if let (Some(m), Some((cached_m, scores))) = (mtime, cache.as_ref()) {
        if m == *cached_m {
            return scores.clone();
        }
    }
    let scores = crate::probe::tiebreak_scores(&path);
    if let Some(m) = mtime {
        *cache = Some((m, scores.clone()));
    }
    scores
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RoutingConstraints {
    pub requested_model: Option<String>,
    /// Hard pin to one pool entry by name, or to a whole provider
    /// family by family name (`"gemini"`): family members rotate
    /// round-robin behind the pin, lane rules bypassed as for an
    /// entry pin. See `PoolEntry::matches_pin`.
    pub pinned_entry: Option<String>,
    pub pinned_model: Option<String>,
    #[serde(default)]
    pub allowed_entries: Vec<String>,
    #[serde(default)]
    pub denied_entries: Vec<String>,
    /// Soft ranking penalty (slice 2 §10.1
    /// prefer_distinct_entry): entries already running
    /// siblings sort after distinct entries, but remain
    /// eligible — best-effort diversity, never a hard
    /// constraint that starves the request.
    #[serde(default)]
    pub avoid_entries: Vec<String>,
    pub minimum_tier: Option<CapabilityTier>,
    pub requires_tools: bool,
    pub requires_vision: bool,
    pub minimum_context_tokens: Option<usize>,
    pub reserved_output_tokens: Option<usize>,
    pub max_estimated_cost_usd: Option<f64>,
    pub allow_unknown_cost: bool,
    pub local_first: Option<bool>,
    /// Routing lane: "root" (default) or "child" (child/routine
    /// runs). Child-only pool entries lead child, excluded root.
    #[serde(default)]
    pub lane: Option<String>,
    pub priority: InferencePriority,
    pub max_attempts: Option<usize>,
}

impl RoutingConstraints {
    fn effective_max_attempts(&self) -> usize {
        self.max_attempts
            .unwrap_or(
                if self.pinned_entry.is_some() || self.pinned_model.is_some() {
                    3
                } else {
                    12
                },
            )
            .max(1)
    }

    fn reserved_output(&self) -> usize {
        self.reserved_output_tokens.unwrap_or(4_096)
    }
}

/// What kind of turn an inference belongs to, for ledger attribution.
/// Passed explicitly by the caller (engine = agent step, stateless
/// chat = http chat) instead of inferred from the client name, which
/// misfiled web/tui agent turns as http_chat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InferenceTurnKind {
    AgentStep,
    HttpChat,
}

impl Default for InferenceTurnKind {
    fn default() -> Self {
        InferenceTurnKind::HttpChat
    }
}

impl InferenceTurnKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            InferenceTurnKind::AgentStep => "agent_step",
            InferenceTurnKind::HttpChat => "http_chat",
        }
    }
}

#[derive(Debug, Clone)]
pub struct InferenceRequest {
    pub request_id: String,
    pub task_id: Option<String>,
    pub run_id: Option<String>,
    pub client: String,
    pub turn_kind: InferenceTurnKind,
    pub user_name: String,
    pub system_prompt: String,
    pub messages: Vec<CanonicalMessage>,
    pub tools: Vec<ToolDefinition>,
    pub constraints: RoutingConstraints,
    pub temperature: Option<f64>,
    pub max_tokens: Option<usize>,
    pub deadline: Option<Instant>,
    pub cancel: CancelToken,
}

impl InferenceRequest {
    pub fn new(
        client: impl Into<String>,
        system_prompt: impl Into<String>,
        messages: Vec<CanonicalMessage>,
    ) -> Self {
        Self {
            request_id: new_request_id(),
            task_id: None,
            run_id: None,
            client: client.into(),
            turn_kind: InferenceTurnKind::default(),
            user_name: "local".to_string(),
            system_prompt: system_prompt.into(),
            messages,
            tools: Vec::new(),
            constraints: RoutingConstraints::default(),
            temperature: None,
            max_tokens: None,
            deadline: None,
            cancel: CancelToken::new(),
        }
    }

    pub fn has_images(&self) -> bool {
        self.messages.iter().any(|msg| {
            msg.parts
                .iter()
                .any(|part| matches!(part, ContentPart::ImageUrl { .. }))
        })
    }
}

fn new_request_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    format!(
        "req-{}-{}",
        Utc::now().timestamp_millis(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    Selected,
    Succeeded,
    RateLimited,
    QuotaExhausted,
    ProviderUnavailable,
    Timeout,
    Cancelled,
    ClientError,
    CapabilityMismatch,
    CostRejected,
    ConcurrencyBusy,
    ModelNegotiationFailed,
}

impl AttemptOutcome {
    /// Provider-event kind vocabulary, matching the pre-slice-0 router
    /// (`selected`, `quota_429`, `timeout_5xx`, ...) so session
    /// provider_events consumers keep working. Provider errors carry
    /// the classifier's exact kind on the attempt; this is the
    /// fallback mapping for outcomes the classifier never sees.
    pub fn event_kind(&self) -> &'static str {
        match self {
            AttemptOutcome::Selected | AttemptOutcome::Succeeded => "selected",
            AttemptOutcome::RateLimited => "quota_429",
            AttemptOutcome::QuotaExhausted => "quota_exhausted",
            AttemptOutcome::ProviderUnavailable => "timeout_5xx",
            AttemptOutcome::Timeout => "timeout_5xx",
            AttemptOutcome::Cancelled => "cancelled",
            AttemptOutcome::ClientError => "client_error_400",
            AttemptOutcome::CapabilityMismatch => "capability_mismatch",
            AttemptOutcome::CostRejected => "cost_rejected",
            AttemptOutcome::ConcurrencyBusy => "concurrency_busy",
            AttemptOutcome::ModelNegotiationFailed => "model_negotiation_failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceAttempt {
    pub attempt_index: usize,
    pub provider_entry: String,
    pub model: Option<String>,
    pub key_alias: Option<String>,
    pub started_at_ms: i64,
    pub finished_at_ms: Option<i64>,
    pub outcome: AttemptOutcome,
    /// Old provider-event kind vocabulary (see AttemptOutcome::event_kind).
    #[serde(default)]
    pub event_kind: String,
    pub detail: String,
    pub prompt_tokens: Option<usize>,
    pub completion_tokens: Option<usize>,
    pub estimated_cost_usd: Option<f64>,
    pub tier_bypassed: bool,
    pub stale_model_metadata: bool,
}

impl InferenceAttempt {
    fn new(
        attempt_index: usize,
        provider_entry: &str,
        model: Option<String>,
        key_alias: Option<String>,
        outcome: AttemptOutcome,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            attempt_index,
            provider_entry: provider_entry.to_string(),
            model,
            key_alias,
            started_at_ms: Utc::now().timestamp_millis(),
            finished_at_ms: Some(Utc::now().timestamp_millis()),
            event_kind: outcome.event_kind().to_string(),
            outcome,
            detail: detail.into(),
            prompt_tokens: None,
            completion_tokens: None,
            estimated_cost_usd: None,
            tier_bypassed: false,
            stale_model_metadata: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RoutedCompletion {
    pub request_id: String,
    pub response: CompletionResponse,
    pub provider_entry: String,
    pub model: String,
    pub served_model: Option<String>,
    pub key_alias: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub attempts: Vec<InferenceAttempt>,
    pub compaction: Option<CompactionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingError {
    pub request_id: String,
    pub message: String,
    pub attempts: Vec<InferenceAttempt>,
    pub skip_reasons: Vec<String>,
    pub cancelled: bool,
    pub timed_out: bool,
}

impl RoutingError {
    fn new(
        request_id: &str,
        message: impl Into<String>,
        attempts: Vec<InferenceAttempt>,
        skip_reasons: Vec<String>,
    ) -> Self {
        Self {
            request_id: request_id.to_string(),
            message: message.into(),
            attempts,
            skip_reasons,
            cancelled: false,
            timed_out: false,
        }
    }

    fn cancelled(
        request_id: &str,
        attempts: Vec<InferenceAttempt>,
        skip_reasons: Vec<String>,
    ) -> Self {
        Self {
            request_id: request_id.to_string(),
            message: "inference cancelled".to_string(),
            attempts,
            skip_reasons,
            cancelled: true,
            timed_out: false,
        }
    }

    fn timed_out(
        request_id: &str,
        message: impl Into<String>,
        attempts: Vec<InferenceAttempt>,
        skip_reasons: Vec<String>,
    ) -> Self {
        Self {
            request_id: request_id.to_string(),
            message: message.into(),
            attempts,
            skip_reasons,
            cancelled: false,
            timed_out: true,
        }
    }
}

impl std::fmt::Display for RoutingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)?;
        if !self.skip_reasons.is_empty() {
            write!(f, " [{}]", self.skip_reasons.join("; "))?;
        }
        Ok(())
    }
}

impl std::error::Error for RoutingError {}

/// Chat models grouped by provider family (`GET /api/models/grouped`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupedModels {
    pub v: u32,
    pub generated_at: String,
    pub sections: Vec<ProviderSection>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderSection {
    pub family: String,
    pub entry_count: usize,
    pub configured_count: usize,
    pub available_count: usize,
    /// Lanes this family serves ("root"/"child"); a child-only
    /// family labels itself so a selector pick is informed.
    pub lanes: Vec<String>,
    /// "chat" plus capability opt-ins present in the family
    /// ("embed"/"rerank"); embed/rerank models are not in `models`.
    pub capabilities: Vec<String>,
    /// ok | degraded | unavailable | not_configured
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub models: Vec<GroupedModel>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupedModel {
    pub id: String,
    pub context_length: Option<usize>,
    pub supports_tools: bool,
    pub supports_vision: bool,
    pub pricing: GroupedPricing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupedPricing {
    pub input_per_1m_usd: Option<f64>,
    pub output_per_1m_usd: Option<f64>,
    pub source: String,
}

// ---------------------------------------------------------------------------
// Global priority admission
// ---------------------------------------------------------------------------

struct AdmissionState {
    active: usize,
    next_ticket: u64,
    waiters: Vec<AdmissionWaiter>,
}

#[derive(Clone)]
struct AdmissionWaiter {
    ticket: u64,
    priority: InferencePriority,
    enqueued_at: Instant,
}

struct AdmissionGate {
    limit: usize,
    state: Mutex<AdmissionState>,
    notify: Notify,
}

struct AdmissionPermit {
    gate: Arc<AdmissionGate>,
}

/// Removes a queued waiter if the acquire future is dropped (client
/// disconnect, timeout wrapper, task abort) before it is granted or
/// returns through a cancel/deadline branch. Without this, a dropped
/// waiter stays queued forever, ages to interactive, and wedges
/// admission for every later request until restart.
struct AdmissionWaiterGuard {
    gate: Arc<AdmissionGate>,
    ticket: u64,
    armed: bool,
}

impl Drop for AdmissionWaiterGuard {
    fn drop(&mut self) {
        if self.armed {
            self.gate.remove_waiter(self.ticket);
        }
    }
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.gate.state.lock() {
            state.active = state.active.saturating_sub(1);
        }
        self.gate.notify.notify_waiters();
    }
}

impl AdmissionGate {
    fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            state: Mutex::new(AdmissionState {
                active: 0,
                next_ticket: 1,
                waiters: Vec::new(),
            }),
            notify: Notify::new(),
        }
    }

    fn active(&self) -> usize {
        self.state.lock().map(|s| s.active).unwrap_or(0)
    }

    async fn acquire(
        self: &Arc<Self>,
        priority: InferencePriority,
        enqueued_at: Instant,
        queue_deadline: Instant,
        request_deadline: Option<Instant>,
        cancel: &CancelToken,
    ) -> std::result::Result<AdmissionPermit, AdmissionError> {
        let ticket = {
            let mut state = self.state.lock().expect("admission lock poisoned");
            let ticket = state.next_ticket;
            state.next_ticket += 1;
            state.waiters.push(AdmissionWaiter {
                ticket,
                priority,
                enqueued_at,
            });
            ticket
        };
        let mut waiter_guard = AdmissionWaiterGuard {
            gate: self.clone(),
            ticket,
            armed: true,
        };

        loop {
            if cancel.is_cancelled() {
                self.remove_waiter(ticket);
                return Err(AdmissionError::Cancelled);
            }
            let now = Instant::now();
            if now >= queue_deadline {
                self.remove_waiter(ticket);
                return Err(AdmissionError::QueueTimeout);
            }
            if request_deadline.map(|d| now >= d).unwrap_or(false) {
                self.remove_waiter(ticket);
                return Err(AdmissionError::Deadline);
            }

            {
                let mut state = self.state.lock().expect("admission lock poisoned");
                if state.active < self.limit && self.is_next_locked(&state, ticket, now) {
                    state.waiters.retain(|w| w.ticket != ticket);
                    state.active += 1;
                    waiter_guard.armed = false;
                    return Ok(AdmissionPermit { gate: self.clone() });
                }
            }

            let wake_at = queue_deadline.min(request_deadline.unwrap_or(queue_deadline));
            let wait = wake_at.saturating_duration_since(Instant::now());
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            tokio::select! {
                _ = cancel.cancelled() => {
                    self.remove_waiter(ticket);
                    return Err(AdmissionError::Cancelled);
                }
                _ = tokio::time::sleep(wait.min(Duration::from_secs(1))) => {}
                _ = &mut notified => {}
            }
        }
    }

    fn is_next_locked(&self, state: &AdmissionState, ticket: u64, now: Instant) -> bool {
        let Some(me) = state.waiters.iter().find(|w| w.ticket == ticket) else {
            return false;
        };
        let my_priority = me.priority.effective(now.duration_since(me.enqueued_at));
        !state.waiters.iter().any(|other| {
            if other.ticket == ticket {
                return false;
            }
            let other_priority = other
                .priority
                .effective(now.duration_since(other.enqueued_at));
            other_priority > my_priority || (other_priority == my_priority && other.ticket < ticket)
        })
    }

    fn remove_waiter(&self, ticket: u64) {
        if let Ok(mut state) = self.state.lock() {
            state.waiters.retain(|w| w.ticket != ticket);
        }
        self.notify.notify_waiters();
    }
}

#[derive(Debug)]
enum AdmissionError {
    Cancelled,
    QueueTimeout,
    Deadline,
}

// ---------------------------------------------------------------------------
// Per-entry / per-key concurrency
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ConcurrencyState {
    entry_in_flight: HashMap<String, usize>,
    key_in_flight: HashMap<String, usize>,
    /// Monotonic selection sequence per key (not wall time):
    /// round-robin recency must rotate even when two selections
    /// land in the same millisecond. Never-selected keys read 0.
    key_last_selected_seq: HashMap<String, u64>,
    next_selection_seq: u64,
}

struct ConcurrencyTracker {
    state: Mutex<ConcurrencyState>,
    notify: Notify,
}

struct ConcurrencyPermit {
    tracker: Arc<ConcurrencyTracker>,
    entry: String,
    key_id: String,
}

impl Drop for ConcurrencyPermit {
    fn drop(&mut self) {
        if let Ok(mut state) = self.tracker.state.lock() {
            if let Some(count) = state.entry_in_flight.get_mut(&self.entry) {
                *count = count.saturating_sub(1);
            }
            if let Some(count) = state.key_in_flight.get_mut(&self.key_id) {
                *count = count.saturating_sub(1);
            }
        }
        self.tracker.notify.notify_waiters();
    }
}

impl ConcurrencyTracker {
    fn new() -> Self {
        Self {
            state: Mutex::new(ConcurrencyState::default()),
            notify: Notify::new(),
        }
    }

    fn entry_in_flight(&self, entry: &str) -> usize {
        self.state
            .lock()
            .map(|s| s.entry_in_flight.get(entry).copied().unwrap_or(0))
            .unwrap_or(0)
    }

    fn key_in_flight(&self, entry: &str, key_alias: &str) -> usize {
        let key_id = format!("{}:{}", entry, key_alias);
        self.state
            .lock()
            .map(|s| s.key_in_flight.get(&key_id).copied().unwrap_or(0))
            .unwrap_or(0)
    }

    fn key_last_selected_seq(&self, entry: &str, key_alias: &str) -> u64 {
        let key_id = format!("{}:{}", entry, key_alias);
        self.state
            .lock()
            .map(|s| s.key_last_selected_seq.get(&key_id).copied().unwrap_or(0))
            .unwrap_or(0)
    }

    fn try_acquire(
        self: &Arc<Self>,
        entry: &PoolEntry,
        key_alias: &str,
        routing: &crate::config::RoutingConfig,
    ) -> Option<ConcurrencyPermit> {
        let key_id = format!("{}:{}", entry.name, key_alias);
        let mut state = self.state.lock().ok()?;
        let entry_count = state.entry_in_flight.get(&entry.name).copied().unwrap_or(0);
        if entry_count >= entry.effective_max_concurrent(routing) {
            return None;
        }
        let key_count = state.key_in_flight.get(&key_id).copied().unwrap_or(0);
        if key_count >= entry.effective_max_concurrent_per_key(routing) {
            return None;
        }
        *state.entry_in_flight.entry(entry.name.clone()).or_insert(0) += 1;
        *state.key_in_flight.entry(key_id.clone()).or_insert(0) += 1;
        state.next_selection_seq += 1;
        let seq = state.next_selection_seq;
        state.key_last_selected_seq.insert(key_id.clone(), seq);
        Some(ConcurrencyPermit {
            tracker: self.clone(),
            entry: entry.name.clone(),
            key_id,
        })
    }

    async fn wait_for_release(&self, timeout: Duration) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let _ = tokio::time::timeout(timeout, notified).await;
    }
}

// ---------------------------------------------------------------------------
// Quota reservations
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Reservation {
    id: u64,
    provider: String,
    tokens: u64,
    /// Carried for aggregate cost accounting; per-request cost caps are
    /// enforced at candidate/reservation time.
    #[allow(dead_code)]
    estimated_cost_usd: Option<f64>,
}

struct ReservationManager {
    state: Mutex<ReservationState>,
    notify: Notify,
}

#[derive(Default)]
struct ReservationState {
    next_id: u64,
    active: Vec<Reservation>,
}

struct ReservationGuard {
    manager: Arc<ReservationManager>,
    reservation: Reservation,
}

impl Drop for ReservationGuard {
    fn drop(&mut self) {
        self.manager.release(self.reservation.id);
    }
}

impl ReservationManager {
    fn new() -> Self {
        Self {
            state: Mutex::new(ReservationState {
                next_id: 1,
                active: Vec::new(),
            }),
            notify: Notify::new(),
        }
    }

    fn release(&self, id: u64) {
        if let Ok(mut state) = self.state.lock() {
            state.active.retain(|r| r.id != id);
        }
        self.notify.notify_waiters();
    }

    async fn wait_for_release(&self, timeout: Duration) {
        let notified = self.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let _ = tokio::time::timeout(timeout, notified).await;
    }

    fn active_for(&self, provider: &str) -> (u64, u64) {
        let state = self.state.lock().expect("reservation lock poisoned");
        let mut requests = 0u64;
        let mut tokens = 0u64;
        for reservation in &state.active {
            if reservation.provider == provider {
                requests += 1;
                tokens += reservation.tokens;
            }
        }
        (requests, tokens)
    }
}

// ---------------------------------------------------------------------------
// RouterService
// ---------------------------------------------------------------------------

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

struct RouterServiceInner {
    config: RouterConfig,
    client: reqwest::Client,
    ledger: Ledger,
    negotiator: ModelNegotiator,
    adapters: AdapterRegistry,
    ollama: Option<OllamaRouter>,
    admission: Arc<AdmissionGate>,
    concurrency: Arc<ConcurrencyTracker>,
    reservations: Arc<ReservationManager>,
    stateless_pin: RwLock<Option<String>>,
    reported_quotas: RwLock<HashMap<String, crate::ledger::ProviderReportedQuota>>,
    openrouter_key_cache: RwLock<Option<(Instant, crate::ledger::ProviderReportedQuota)>>,
}

#[derive(Clone)]
pub struct RouterService {
    inner: Arc<RouterServiceInner>,
}

impl std::fmt::Debug for RouterService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouterService")
            .field("pool_entries", &self.inner.config.pool.len())
            .field("active_inferences", &self.active_inferences())
            .finish()
    }
}

pub struct RouterServiceBuilder {
    config: RouterConfig,
    ledger: Option<Ledger>,
    negotiator: Option<ModelNegotiator>,
    adapters: Option<AdapterRegistry>,
    client: Option<reqwest::Client>,
    state_json_path: Option<Option<PathBuf>>,
    read_only: bool,
}

impl RouterServiceBuilder {
    pub fn new(config: RouterConfig) -> Self {
        Self {
            config,
            ledger: None,
            negotiator: None,
            adapters: None,
            client: None,
            state_json_path: None,
            read_only: false,
        }
    }

    pub fn ledger(mut self, ledger: Ledger) -> Self {
        self.ledger = Some(ledger);
        self
    }

    pub fn negotiator(mut self, negotiator: ModelNegotiator) -> Self {
        self.negotiator = Some(negotiator);
        self
    }

    pub fn adapters(mut self, adapters: AdapterRegistry) -> Self {
        self.adapters = Some(adapters);
        self
    }

    pub fn client(mut self, client: reqwest::Client) -> Self {
        self.client = Some(client);
        self
    }

    /// Override the legacy state.json location. `None` disables import
    /// (tests); the default is the config-adjacent `state.json`.
    pub fn state_json_path(mut self, path: Option<PathBuf>) -> Self {
        self.state_json_path = Some(path);
        self
    }

    /// Read-only construction for inspection commands (`harness status`):
    /// no quota seeding, no legacy state.json import or rename. Pair with
    /// a read-only ledger for a fully non-mutating status path.
    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    pub fn build(mut self) -> Result<RouterService> {
        let adapters = self.adapters.unwrap_or_else(AdapterRegistry::production);
        normalize_protocol_aliases(&mut self.config);
        validate_config(&self.config, &adapters)?;

        let ledger = match self.ledger {
            Some(ledger) => ledger,
            None => Ledger::open(None).context("failed to open router ledger")?,
        };
        if !self.read_only {
            ledger.seed_quotas_from_config(&self.config.quotas, &self.config.quotas_from_file);
        }

        let state_path = if self.read_only {
            None
        } else {
            match self.state_json_path {
                Some(path) => path,
                None => Some(crate::health::default_state_path()),
            }
        };
        if let Some(path) = state_path {
            if let Err(err) = crate::health::import_state_json_if_present(&ledger, &path) {
                warn!(
                    "[health] legacy state import failed for {:?}: {:#}; starting with sqlite health only, file left untouched",
                    path.display(), err
                );
            }
        }

        let global_limit = self.config.routing.concurrency.global.max(1);
        let ollama = self.config.local_classifier.clone().map(OllamaRouter::new);
        Ok(RouterService {
            inner: Arc::new(RouterServiceInner {
                config: self.config,
                client: self.client.unwrap_or_else(default_http_client),
                ledger,
                negotiator: self.negotiator.unwrap_or_default(),
                adapters,
                ollama,
                admission: Arc::new(AdmissionGate::new(global_limit)),
                concurrency: Arc::new(ConcurrencyTracker::new()),
                reservations: Arc::new(ReservationManager::new()),
                stateless_pin: RwLock::new(None),
                reported_quotas: RwLock::new(HashMap::new()),
                openrouter_key_cache: RwLock::new(None),
            }),
        })
    }
}

fn default_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(120))
        .build()
        .unwrap_or_default()
}

/// Legacy protocol aliases that the parent router dispatched to the
/// OpenAI adapter. Parent `adapters/openai.rs` named the shared path:
/// "every `openai`-protocol entry — groq, openrouter, mistral, cerebras,
/// cohere, nvidia, cloudflare — because `pool.rs` dispatches any protocol
/// that is not anthropic/gemini/ollama to this adapter." Those strings in
/// existing configs therefore mean `openai`; map them with a warning
/// instead of refusing to start. True unknowns still fail validation.
const OPENAI_PROTOCOL_ALIASES: &[&str] = &[
    "groq",
    "openrouter",
    "mistral",
    "cerebras",
    "cohere",
    "nvidia",
    "cloudflare",
];

fn normalize_protocol_aliases(config: &mut RouterConfig) {
    for entry in &mut config.pool {
        let normalized = entry.protocol.trim().to_ascii_lowercase();
        let canonical = if OPENAI_PROTOCOL_ALIASES.contains(&normalized.as_str()) {
            Some("openai")
        } else if matches!(
            normalized.as_str(),
            "openai" | "anthropic" | "gemini" | "ollama"
        ) {
            Some(match normalized.as_str() {
                "openai" => "openai",
                "anthropic" => "anthropic",
                "gemini" => "gemini",
                _ => "ollama",
            })
        } else {
            None
        };
        if let Some(canonical) = canonical {
            if entry.protocol != canonical {
                warn!(
                    "[router] pool entry '{}' protocol '{}' normalized to '{}'; update providers.toml to silence this warning",
                    entry.name, entry.protocol, canonical
                );
                entry.protocol = canonical.to_string();
            }
        }
    }
}

fn validate_config(config: &RouterConfig, adapters: &AdapterRegistry) -> Result<()> {
    let concurrency = &config.routing.concurrency;
    if concurrency.global == 0 || concurrency.per_entry == 0 || concurrency.per_key == 0 {
        anyhow::bail!(
            "routing.concurrency limits must be at least 1 (global={}, per_entry={}, per_key={})",
            concurrency.global,
            concurrency.per_entry,
            concurrency.per_key
        );
    }
    for entry in &config.pool {
        if !adapters.contains(&entry.protocol) {
            anyhow::bail!(
                "pool entry '{}' uses unknown protocol '{}' (registered: {})",
                entry.name,
                entry.protocol,
                adapters.protocols().join(", ")
            );
        }
        if entry.max_concurrent == Some(0) || entry.max_concurrent_per_key == Some(0) {
            anyhow::bail!(
                "pool entry '{}' concurrency limits must be at least 1",
                entry.name
            );
        }
    }
    Ok(())
}

impl RouterService {
    pub fn builder(config: RouterConfig) -> RouterServiceBuilder {
        RouterServiceBuilder::new(config)
    }

    pub fn try_new(config: RouterConfig) -> Result<Self> {
        Self::builder(config).build()
    }

    /// Compatibility constructor. Prefer `try_new` at startup so unknown
    /// protocols fail immediately; this still fails named at first use
    /// rather than silently falling through to another adapter.
    pub fn new(mut config: RouterConfig) -> Self {
        match Self::try_new(config.clone()) {
            Ok(service) => service,
            Err(err) => {
                warn!("[router] invalid router config: {:#}", err);
                normalize_protocol_aliases(&mut config);
                // Build with validation bypassed only for construction;
                // candidate generation re-checks protocol registration.
                let ledger = Ledger::open(None).unwrap_or_else(|_| {
                    Ledger::open(Some(std::path::Path::new(":memory:"))).expect("in-memory ledger")
                });
                ledger.seed_quotas_from_config(&config.quotas, &config.quotas_from_file);
                let global_limit = config.routing.concurrency.global.max(1);
                let ollama = config.local_classifier.clone().map(OllamaRouter::new);
                RouterService {
                    inner: Arc::new(RouterServiceInner {
                        config,
                        client: default_http_client(),
                        ledger,
                        negotiator: ModelNegotiator::new(),
                        adapters: AdapterRegistry::production(),
                        ollama,
                        admission: Arc::new(AdmissionGate::new(global_limit)),
                        concurrency: Arc::new(ConcurrencyTracker::new()),
                        reservations: Arc::new(ReservationManager::new()),
                        stateless_pin: RwLock::new(None),
                        reported_quotas: RwLock::new(HashMap::new()),
                        openrouter_key_cache: RwLock::new(None),
                    }),
                }
            }
        }
    }

    pub fn config(&self) -> &RouterConfig {
        &self.inner.config
    }

    pub fn ledger(&self) -> &Ledger {
        &self.inner.ledger
    }

    pub fn negotiator(&self) -> &ModelNegotiator {
        &self.inner.negotiator
    }

    pub fn ollama_router(&self) -> Option<&OllamaRouter> {
        self.inner.ollama.as_ref()
    }

    pub fn provider_readiness(&self) -> Vec<(String, bool)> {
        self.inner
            .config
            .pool
            .iter()
            .map(|entry| (entry.name.clone(), entry.is_configured()))
            .collect()
    }

    pub fn reported_quotas(&self) -> HashMap<String, crate::ledger::ProviderReportedQuota> {
        self.inner
            .reported_quotas
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Best-effort OpenRouter key-endpoint quota, cached 60s (preserved
    /// from the old pool router for `/quota`).
    pub async fn refresh_openrouter_key_quota(
        &self,
    ) -> Option<crate::ledger::ProviderReportedQuota> {
        if let Ok(guard) = self.inner.openrouter_key_cache.read() {
            if let Some((at, cached)) = &*guard {
                if at.elapsed() < Duration::from_secs(60) {
                    return Some(cached.clone());
                }
            }
        }
        let entry = self
            .inner
            .config
            .pool
            .iter()
            .find(|e| e.name == "openrouter")
            .or_else(|| {
                self.inner
                    .config
                    .pool
                    .iter()
                    .find(|e| e.base_url.contains("openrouter.ai"))
            })?;
        let (key, _) = entry.resolved_keys().into_iter().next()?;
        let resp = self
            .inner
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
        let json: serde_json::Value = resp.json().await.ok()?;
        let quota = parse_openrouter_key_quota(&json)?;
        if let Ok(mut guard) = self.inner.openrouter_key_cache.write() {
            *guard = Some((Instant::now(), quota.clone()));
        }
        Some(quota)
    }

    pub fn active_inferences(&self) -> usize {
        self.inner.admission.active()
    }

    pub fn health_snapshot(&self) -> RouterState {
        self.inner.ledger.router_state_snapshot()
    }

    pub fn stateless_pin(&self) -> Option<String> {
        self.inner
            .stateless_pin
            .read()
            .ok()
            .and_then(|pin| pin.clone())
    }

    /// Old `/api/provider` behavior, narrowed: this sets only the
    /// stateless-chat default. Agent/dev routing takes its pin per
    /// request/session and is unaffected.
    pub fn set_stateless_pin(&self, pin: Option<String>) {
        if let Ok(mut guard) = self.inner.stateless_pin.write() {
            *guard = pin;
        }
    }

    pub async fn ollama_liveness(&self) -> Option<crate::negotiator::OllamaLiveness> {
        let url = self
            .inner
            .config
            .pool
            .iter()
            .find(|entry| entry.protocol == "ollama")
            .map(|entry| entry.base_url.clone())
            .or_else(|| {
                self.inner
                    .config
                    .local_classifier
                    .as_ref()
                    .map(|classifier| classifier.base_url.clone())
            })?;
        Some(self.inner.negotiator.check_ollama_liveness(&url).await)
    }

    pub async fn list_models(&self) -> Vec<NegotiatedModel> {
        self.inner
            .negotiator
            .list_all_models(&self.inner.client, &self.inner.config.pool)
            .await
    }

    /// Chat models grouped by provider family for the model
    /// selector (oz 2026-12-22): one section per family in
    /// pool-priority order, models deduped across the family's
    /// entries (gemini models listed once, not per account),
    /// embed/rerank-only models excluded from the chat list.
    /// A failed model fetch degrades its section with a named
    /// state; entries fetch in parallel under a per-entry timeout
    /// so one hung provider never hangs the selector.
    pub async fn grouped_models(&self) -> GroupedModels {
        let config = &self.inner.config;
        let now_unix = Utc::now().timestamp().max(0) as u64;
        // Fetch every configured entry in parallel, bounded.
        let mut join_set = tokio::task::JoinSet::new();
        for entry in &config.pool {
            if entry.protocol != "ollama" && !entry.is_configured() {
                continue;
            }
            let negotiator = self.inner.negotiator.clone();
            let client = self.inner.client.clone();
            let entry = entry.clone();
            join_set.spawn(async move {
                let fetched = tokio::time::timeout(
                    Duration::from_secs(8),
                    negotiator.models_for_entry_with_status(&client, &entry),
                )
                .await;
                let result = match fetched {
                    Ok(result) => result,
                    Err(_) => crate::negotiator::ModelListResult {
                        models: Vec::new(),
                        stale: false,
                        detail: Some(format!(
                            "model fetch timed out for entry '{}'",
                            entry.name
                        )),
                    },
                };
                (entry.name.clone(), result)
            });
        }
        let mut fetched: HashMap<String, crate::negotiator::ModelListResult> = HashMap::new();
        while let Some(joined) = join_set.join_next().await {
            if let Ok((name, result)) = joined {
                fetched.insert(name, result);
            }
        }

        let mut sections = Vec::new();
        for family in config.provider_families() {
            let entries = config.family_entries(&family);
            let configured: Vec<&&PoolEntry> = entries
                .iter()
                .filter(|e| e.protocol == "ollama" || e.is_configured())
                .collect();
            let mut available_count = 0usize;
            for entry in &entries {
                if entry.protocol != "ollama" && !entry.is_configured() {
                    continue;
                }
                if !self.inner.ledger.is_provider_available(&entry.name, now_unix) {
                    continue;
                }
                if entry.protocol == "ollama" {
                    // Ollama availability is liveness: models came
                    // back from the probe or it is down.
                    if fetched
                        .get(&entry.name)
                        .map(|r| !r.models.is_empty())
                        .unwrap_or(false)
                    {
                        available_count += 1;
                    }
                    continue;
                }
                let snapshot = self.inner.ledger.quota_snapshot(&entry.name);
                if !snapshot.paused && !snapshot.is_cooling_down(now_unix) {
                    available_count += 1;
                }
            }
            // Lanes served: an unrestricted entry serves every lane.
            let lanes: Vec<String> = if entries.iter().any(|e| e.lanes.is_empty()) {
                vec!["root".to_string(), "child".to_string()]
            } else {
                let mut lanes: Vec<String> = Vec::new();
                for entry in &entries {
                    for lane in &entry.lanes {
                        let lane = lane.to_ascii_lowercase();
                        if !lanes.contains(&lane) {
                            lanes.push(lane);
                        }
                    }
                }
                lanes.sort_by_key(|lane| match lane.as_str() {
                    "root" => 0,
                    "child" => 1,
                    _ => 2,
                });
                lanes
            };
            let mut capabilities = vec!["chat".to_string()];
            for entry in &entries {
                for cap in &entry.capabilities {
                    let cap = cap.to_ascii_lowercase();
                    if !capabilities.contains(&cap) {
                        capabilities.push(cap);
                    }
                }
            }
            // Dedupe chat models across family entries.
            let mut by_id: HashMap<String, GroupedModel> = HashMap::new();
            let mut details: Vec<String> = Vec::new();
            let mut any_fetch_ok = false;
            let mut any_fetch_failed = false;
            for entry in &entries {
                let Some(result) = fetched.get(&entry.name) else {
                    continue;
                };
                if result.detail.is_some() {
                    any_fetch_failed = true;
                    if let Some(detail) = &result.detail {
                        if !details.contains(detail) {
                            details.push(detail.clone());
                        }
                    }
                } else {
                    any_fetch_ok = true;
                }
                let mut models = result.models.clone();
                if models.is_empty()
                    && !entry.model.trim().is_empty()
                    && !entry.model.eq_ignore_ascii_case("auto")
                {
                    models.push(NegotiatedModel {
                        id: entry.model.clone(),
                        provider: entry.name.clone(),
                        protocol: entry.protocol.clone(),
                        input_cost_per_m: None,
                        output_cost_per_m: None,
                        context_length: Some(entry.context_window),
                        supports_tools: entry.supports_tools,
                        supports_vision: crate::capabilities::supports_image(&entry.model),
                        pricing_source: "unknown".to_string(),
                    });
                }
                for model in models {
                    if crate::negotiator::is_excluded_non_chat_model(&model.id)
                        || model.id == entry.embed_model
                        || model.id == entry.rerank_model
                    {
                        continue;
                    }
                    let grouped = GroupedModel {
                        id: model.id.clone(),
                        context_length: model.context_length,
                        supports_tools: model.supports_tools,
                        supports_vision: model.supports_vision,
                        pricing: GroupedPricing {
                            input_per_1m_usd: model.input_cost_per_m,
                            output_per_1m_usd: model.output_cost_per_m,
                            source: model.pricing_source.clone(),
                        },
                    };
                    match by_id.get_mut(&model.id) {
                        None => {
                            by_id.insert(model.id.clone(), grouped);
                        }
                        Some(existing) => {
                            existing.context_length = match (
                                existing.context_length,
                                grouped.context_length,
                            ) {
                                (Some(a), Some(b)) => Some(a.max(b)),
                                (a, b) => a.or(b),
                            };
                            existing.supports_tools |= grouped.supports_tools;
                            existing.supports_vision |= grouped.supports_vision;
                            // Advertised pricing beats unknown.
                            if existing.pricing.input_per_1m_usd.is_none()
                                && existing.pricing.output_per_1m_usd.is_none()
                                && (grouped.pricing.input_per_1m_usd.is_some()
                                    || grouped.pricing.output_per_1m_usd.is_some())
                            {
                                existing.pricing = grouped.pricing;
                            }
                        }
                    }
                }
            }
            let mut models: Vec<GroupedModel> = by_id.into_values().collect();
            models.sort_by(|a, b| {
                a.id.to_ascii_lowercase()
                    .cmp(&b.id.to_ascii_lowercase())
                    .then_with(|| a.id.cmp(&b.id))
            });
            let state = if configured.is_empty() {
                "not_configured"
            } else if models.is_empty() && any_fetch_failed && !any_fetch_ok {
                "unavailable"
            } else if any_fetch_failed {
                "degraded"
            } else {
                "ok"
            };
            sections.push(ProviderSection {
                family,
                entry_count: entries.len(),
                configured_count: configured.len(),
                available_count,
                lanes,
                capabilities,
                state: state.to_string(),
                detail: if details.is_empty() {
                    None
                } else {
                    Some(details.join("; "))
                },
                models,
            });
        }
        GroupedModels {
            v: 1,
            generated_at: Utc::now().to_rfc3339(),
            sections,
        }
    }

    pub fn quota_statuses(&self) -> Vec<crate::ledger::QuotaStatus> {
        let providers: Vec<(String, bool)> = self
            .inner
            .config
            .pool
            .iter()
            .map(|entry| (entry.name.clone(), entry.is_configured()))
            .collect();
        let reported = self
            .inner
            .reported_quotas
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        self.inner
            .ledger
            .quota_statuses_with_reported(&providers, &reported)
    }

    fn record_reported_quota(
        &self,
        provider: &str,
        snapshot: Option<&crate::adapters::RateLimitSnapshot>,
    ) {
        let Some(snapshot) = snapshot else {
            return;
        };
        if let Ok(mut guard) = self.inner.reported_quotas.write() {
            guard.insert(
                provider.to_lowercase(),
                crate::ledger::ProviderReportedQuota {
                    mechanism: snapshot.mechanism.clone(),
                    remaining_requests: snapshot.remaining_requests,
                    limit_requests: snapshot.limit_requests,
                    remaining_tokens: snapshot.remaining_tokens,
                    limit_tokens: snapshot.limit_tokens,
                    reset_requests: snapshot.reset_requests.clone(),
                    reset_tokens: snapshot.reset_tokens.clone(),
                    free_daily_limit: None,
                    free_daily_used: None,
                    free_daily_remaining: None,
                    budget_remaining_usd: None,
                },
            );
        }
    }

    /// Stateless chat completion used by `/v1/chat/completions`.
    /// Preserves the old served-model behavior: an entry-name model pins
    /// that entry, a known negotiated model resolves to its entry, and an
    /// unknown model is a preference with autopick failover.
    #[allow(clippy::too_many_arguments)]

    fn capability_candidates(
        &self,
        cap: &str,
        provider: Option<&str>,
        model_pin: Option<&str>,
        kind_model: fn(&PoolEntry) -> Option<String>,
    ) -> Vec<(PoolEntry, String)> {
        let now = Utc::now().timestamp().max(0) as u64;
        let mut out: Vec<(PoolEntry, String)> = self
            .inner
            .config
            .pool
            .iter()
            .filter(|e| e.supports_capability(cap))
            .filter(|e| dialect_for(e) != CapabilityDialect::Unsupported)
            .filter(|e| match provider {
                None => true,
                Some(p) => {
                    // Family pin (gemini/nvidia/…) plus the legacy
                    // name-prefix form (local -> local-ollama) this
                    // path accepted before families existed.
                    e.matches_pin(p)
                        || e.name
                            .strip_prefix(p)
                            .map(|rest| rest.starts_with('-'))
                            .unwrap_or(false)
                }
            })
            .filter(|e| e.protocol == "ollama" || e.is_configured())
            .filter(|e| {
                self.inner.ledger.is_provider_available(&e.name, now)
                    && self.inner.ledger.available_for_rotation(&e.name)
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

    /// Embed via embed-capable pool entries (oz 2026-12-21): key
    /// rotation, cooldown, ledger shared with chat. Model pin is
    /// never silently substituted.
    pub async fn embed(
        &self,
        req: &EmbedRequest,
        provider: Option<&str>,
        client_name: &str,
        user_name: &str,
    ) -> Result<RoutedEmbed> {
        let (provider, model_pin) = match (provider, req.model.as_deref()) {
            (None, Some(m))
                if self
                    .inner
                    .config
                    .pool
                    .iter()
                    .any(|e| e.name.eq_ignore_ascii_case(m) || e.matches_pin(m)) =>
            {
                (Some(m), None)
            }
            _ => (provider, req.model.as_deref()),
        };
        let candidates = self.capability_candidates("embed", provider, model_pin, default_embed_model);
        if candidates.is_empty() {
            anyhow::bail!("no embed-capable pool entry available (capability opt-in, model pin, cooldown, or keys)");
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
                if self.inner.ledger.is_key_cooling_down(&entry.name, key_alias) {
                    continue;
                }
                let started = Instant::now();
                let res = adapter.embed(&self.inner.client, &entry, api_key.as_deref(), &model, req).await;
                let dur_ms = started.elapsed().as_millis() as i64;
                match res {
                    Ok(response) => {
                        info!("[embed] entry={} model={} key={} texts={} dims={} dur_ms={}",
                            entry.name, model, key_alias, req.texts.len(), response.dimensions, dur_ms);
                        self.inner.ledger.record_provider_success(&entry.name);
                        self.inner.ledger.record_key_success(&entry.name, key_alias);
                        self.inner.ledger.record_full(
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
                            self.inner.config.routing.default_cooldown_secs,
                            self.inner.config.routing.rate_limit_cooldown_secs,
                        ) {
                            ErrorAction::Failover { cooldown_secs, detail, .. } => {
                                self.inner.ledger.record_key_failure(&entry.name, key_alias, cooldown_secs, &detail, None);
                                self.inner.ledger.record_full(
                                    client_name, user_name, &entry.name, &model,
                                    req.model.as_deref(), None, key_alias, 0, 0,
                                    Some(0.0), "unknown", "error_failover", "http_embed",
                                    Some(dur_ms), Some(&detail),
                                );
                                continue;
                            }
                            ErrorAction::FatalClientError { detail } => {
                                anyhow::bail!("Provider rejected embed request: {}", detail);
                            }
                        }
                    }
                }
            }
        }
        anyhow::bail!("embed failed across embed-capable entries: {}", last_err)
    }

    /// Rerank via rerank-capable pool entries (cohere first).
    pub async fn rerank(
        &self,
        req: &RerankRequest,
        provider: Option<&str>,
        client_name: &str,
        user_name: &str,
    ) -> Result<RoutedRerank> {
        let (provider, model_pin) = match (provider, req.model.as_deref()) {
            (None, Some(m))
                if self
                    .inner
                    .config
                    .pool
                    .iter()
                    .any(|e| e.name.eq_ignore_ascii_case(m) || e.matches_pin(m)) =>
            {
                (Some(m), None)
            }
            _ => (provider, req.model.as_deref()),
        };
        let candidates = self.capability_candidates("rerank", provider, model_pin, default_rerank_model);
        if candidates.is_empty() {
            anyhow::bail!("no rerank-capable pool entry available (capability opt-in, model pin, cooldown, or keys)");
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
                if self.inner.ledger.is_key_cooling_down(&entry.name, key_alias) {
                    continue;
                }
                let started = Instant::now();
                let res = adapter.rerank(&self.inner.client, &entry, api_key.as_deref(), &model, req).await;
                let dur_ms = started.elapsed().as_millis() as i64;
                match res {
                    Ok(response) => {
                        info!("[rerank] entry={} model={} key={} docs={} hits={} dur_ms={}",
                            entry.name, model, key_alias, req.documents.len(), response.results.len(), dur_ms);
                        self.inner.ledger.record_provider_success(&entry.name);
                        self.inner.ledger.record_key_success(&entry.name, key_alias);
                        self.inner.ledger.record_full(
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
                            self.inner.config.routing.default_cooldown_secs,
                            self.inner.config.routing.rate_limit_cooldown_secs,
                        ) {
                            ErrorAction::Failover { cooldown_secs, detail, .. } => {
                                self.inner.ledger.record_key_failure(&entry.name, key_alias, cooldown_secs, &detail, None);
                                continue;
                            }
                            ErrorAction::FatalClientError { detail } => {
                                anyhow::bail!("Provider rejected rerank request: {}", detail);
                            }
                        }
                    }
                }
            }
        }
        anyhow::bail!("rerank failed across rerank-capable entries: {}", last_err)
    }

    pub async fn complete_stateless_chat(
        &self,
        requested_model: Option<&str>,
        system_prompt: &str,
        messages: Vec<CanonicalMessage>,
        tools: Vec<ToolDefinition>,
        client_name: &str,
        user_name: &str,
        local_first: Option<bool>,
    ) -> std::result::Result<ChatCompletionOutcome, RoutingError> {
        self.complete_stateless_chat_lane(
            requested_model, system_prompt, messages, tools,
            client_name, user_name, local_first, None,
        ).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn complete_stateless_chat_lane(
        &self,
        requested_model: Option<&str>,
        system_prompt: &str,
        messages: Vec<CanonicalMessage>,
        tools: Vec<ToolDefinition>,
        client_name: &str,
        user_name: &str,
        local_first: Option<bool>,
        lane: Option<String>,
    ) -> std::result::Result<ChatCompletionOutcome, RoutingError> {
        let has_images = messages.iter().any(|msg| {
            msg.parts
                .iter()
                .any(|part| matches!(part, ContentPart::ImageUrl { .. }))
        });
        let mut constraints = RoutingConstraints {
            requires_tools: !tools.is_empty(),
            requires_vision: has_images,
            local_first,
            lane,
            priority: InferencePriority::Interactive,
            ..RoutingConstraints::default()
        };

        if let Some(model) = requested_model.map(str::trim).filter(|m| !m.is_empty()) {
            if let Some(entry) = self
                .inner
                .config
                .pool
                .iter()
                .find(|entry| entry.name.eq_ignore_ascii_case(model))
            {
                constraints.pinned_entry = Some(entry.name.clone());
            } else if self
                .inner
                .config
                .pool
                .iter()
                .any(|entry| entry.provider_family().eq_ignore_ascii_case(model))
            {
                // A requested model naming a provider family
                // ("gemini", "nvidia") pins the family: any entry
                // in it may serve, round-robin (oz 2026-12-22).
                constraints.pinned_entry = Some(model.to_ascii_lowercase());
            } else {
                // Resolve a known negotiated model to its entry, as the
                // old router did. Unknown models stay a preference.
                let known = self.list_models().await;
                if let Some(found) = known.iter().find(|m| m.id == model) {
                    if !has_images || found.supports_vision {
                        constraints.pinned_entry = Some(found.provider.clone());
                        constraints.pinned_model = Some(model.to_string());
                    }
                }
                if constraints.pinned_model.is_none() {
                    constraints.requested_model = Some(model.to_string());
                }
            }
        }
        if constraints.pinned_entry.is_none() {
            constraints.pinned_entry = self.stateless_pin();
        }

        let mut request = InferenceRequest::new(client_name, system_prompt, messages);
        request.turn_kind = InferenceTurnKind::HttpChat;
        request.tools = tools;
        request.user_name = user_name.to_string();
        request.constraints = constraints;
        let routed = self.infer(request).await?;
        Ok(ChatCompletionOutcome {
            response: routed.response,
            provider_entry: routed.provider_entry,
            model: routed.model,
            served_model: routed.served_model,
            key_alias: routed.key_alias,
            prompt_tokens: routed.prompt_tokens,
            completion_tokens: routed.completion_tokens,
            attempts: routed.attempts,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ChatCompletionOutcome {
    pub response: CompletionResponse,
    pub provider_entry: String,
    pub model: String,
    pub served_model: Option<String>,
    pub key_alias: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub attempts: Vec<InferenceAttempt>,
}

/// Parse `GET https://openrouter.ai/api/v1/key` into a reported quota.
pub fn parse_openrouter_key_quota(
    json: &serde_json::Value,
) -> Option<crate::ledger::ProviderReportedQuota> {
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
    Some(crate::ledger::ProviderReportedQuota {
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

// ---------------------------------------------------------------------------
// Candidate generation
// ---------------------------------------------------------------------------

struct Candidate {
    entry: PoolEntry,
    resolved: ResolvedModel,
    tier: CapabilityTier,
    explicit_model: bool,
    tier_bypassed: bool,
    requested_match: bool,
    estimated_input_tokens: usize,
    estimated_cost_usd: Option<f64>,
    keys: Vec<(String, Option<String>)>, // (alias, api key)
    messages: Vec<CanonicalMessage>,
    compaction: Option<CompactionRecord>,
}

struct CandidateSet {
    candidates: Vec<Candidate>,
    skip_reasons: Vec<String>,
    pre_attempts: Vec<InferenceAttempt>,
    retryable_quota: bool,
}

fn resolved_from_negotiated(
    model: NegotiatedModel,
    entry: &PoolEntry,
    stale: bool,
    detail: Option<String>,
) -> ResolvedModel {
    ResolvedModel {
        id: model.id,
        pricing: crate::negotiator::ModelPricing {
            input_cost_per_m: model.input_cost_per_m,
            output_cost_per_m: model.output_cost_per_m,
            pricing_source: model.pricing_source,
        },
        context_length: model.context_length.or(Some(entry.context_window)),
        supports_tools: model.supports_tools,
        supports_vision: model.supports_vision,
        stale_metadata: stale,
        detail,
    }
}

impl RouterService {
    fn local_first_for(&self, request: &InferenceRequest) -> bool {
        if let Some(local_first) = request.constraints.local_first {
            return local_first;
        }
        let caller_map = &self.inner.config.routing.caller_local_first;
        if let Some(local_first) = caller_map.get(&request.client) {
            return *local_first;
        }
        // Agent turns from cli/web/tui are the same caller class: a
        // `caller_local_first = { cli = ... }` entry covers all three
        // unless a surface has its own explicit entry (checked above).
        if request.turn_kind == InferenceTurnKind::AgentStep
            && matches!(request.client.as_str(), "cli" | "web" | "tui")
        {
            if let Some(local_first) = caller_map.get("cli") {
                return *local_first;
            }
        }
        self.inner.config.routing.ollama_first
    }

    async fn resolve_candidate_model(
        &self,
        entry: &PoolEntry,
        request: &InferenceRequest,
        requires_tools: bool,
        requires_vision: bool,
    ) -> std::result::Result<(ResolvedModel, bool, bool, bool), (AttemptOutcome, String)> {
        let constraints = &request.constraints;
        let config_model = entry.model.trim();
        let config_exact = !config_model.is_empty() && !config_model.eq_ignore_ascii_case("auto");

        if let Some(pinned_model) = constraints
            .pinned_model
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())
        {
            // Exact model requirement. Metadata from the negotiated list
            // when available; otherwise synthesize from config/pricing
            // table (Anthropic has no list call in this harness).
            if config_exact && config_model == pinned_model {
                let resolved = self
                    .inner
                    .negotiator
                    .resolve_model_with_cost_cap(
                        &self.inner.client,
                        entry,
                        requires_tools,
                        false,
                        constraints.max_estimated_cost_usd.is_some(),
                    )
                    .await
                    .ok_or_else(|| {
                        (
                            AttemptOutcome::ModelNegotiationFailed,
                            format!("could not resolve pinned model '{}'", pinned_model),
                        )
                    })?;
                return Ok((resolved, true, true, true));
            }
            let list = self
                .inner
                .negotiator
                .models_for_entry_with_status(&self.inner.client, entry)
                .await;
            if let Some(found) = list.models.into_iter().find(|m| m.id == pinned_model) {
                return Ok((
                    resolved_from_negotiated(found, entry, list.stale, list.detail),
                    true,
                    true,
                    true,
                ));
            }
            // M8: pinned-model pricing populates from the provider list
            // only when a cost cap makes unknown pricing fatal.
            let pricing = match self
                .inner
                .negotiator
                .resolve_pinned_model(
                    &self.inner.client,
                    entry,
                    pinned_model,
                    requires_tools,
                    requires_vision,
                    constraints.max_estimated_cost_usd.is_some(),
                )
                .await
            {
                Some(resolved) => resolved.pricing,
                None => {
                    self.inner
                        .negotiator
                        .pricing_for_cached_model(&entry.name, &entry.protocol, pinned_model)
                        .await
                }
            };
            return Ok((
                ResolvedModel {
                    id: pinned_model.to_string(),
                    pricing,
                    context_length: Some(entry.context_window),
                    supports_tools: entry.model_supports_tools(pinned_model),
                    supports_vision: crate::capabilities::supports_image(pinned_model),
                    stale_metadata: list.stale,
                    detail: list.detail,
                },
                true,
                true,
                true,
            ));
        }

        if config_exact {
            let resolved = self
                .inner
                .negotiator
                .resolve_model_with_cost_cap(
                    &self.inner.client,
                    entry,
                    requires_tools,
                    false,
                    constraints.max_estimated_cost_usd.is_some(),
                )
                .await
                .ok_or_else(|| {
                    (
                        AttemptOutcome::ModelNegotiationFailed,
                        format!("could not resolve configured model '{}'", config_model),
                    )
                })?;
            let requested_match = constraints
                .requested_model
                .as_deref()
                .map(|m| m == resolved.id)
                .unwrap_or(false);
            return Ok((resolved, true, requested_match, requested_match));
        }

        let list = self
            .inner
            .negotiator
            .models_for_entry_with_status(&self.inner.client, entry)
            .await;
        if list.models.is_empty() {
            return Err((
                AttemptOutcome::ModelNegotiationFailed,
                list.detail.unwrap_or_else(|| {
                    format!(
                        "model negotiation returned no models for entry '{}'",
                        entry.name
                    )
                }),
            ));
        }
        if let Some(requested) = constraints
            .requested_model
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty() && !m.eq_ignore_ascii_case("auto"))
        {
            if let Some(found) = list.models.iter().find(|m| m.id == requested).cloned() {
                // A requested text-only model must not swallow an image
                // request; fall through to vision autopick instead.
                if !(requires_vision && !found.supports_vision) {
                    return Ok((
                        resolved_from_negotiated(found, entry, list.stale, list.detail),
                        true,
                        true,
                        true,
                    ));
                }
            }
        }
        let picked =
            crate::negotiator::select_autopick(list.models, entry, requires_tools, requires_vision)
                .ok_or_else(|| {
                    (
                        AttemptOutcome::CapabilityMismatch,
                        format!(
                            "no autopick model on entry '{}' satisfies tools={} vision={}",
                            entry.name, requires_tools, requires_vision
                        ),
                    )
                })?;
        Ok((
            resolved_from_negotiated(picked, entry, list.stale, list.detail),
            false,
            false,
            false,
        ))
    }

    async fn generate_candidates(
        &self,
        request: &InferenceRequest,
        tried_keys: &HashSet<(String, String)>,
        failed_entries: &HashSet<String>,
    ) -> CandidateSet {
        let constraints = &request.constraints;
        let requires_tools = constraints.requires_tools || !request.tools.is_empty();
        let requires_vision = constraints.requires_vision || request.has_images();
        let reserved_output = constraints.reserved_output();
        let base_estimated_input =
            estimate_messages_tokens(&request.system_prompt, &request.messages)
                + request
                    .tools
                    .iter()
                    .map(|tool| {
                        (tool.name.len()
                            + tool.description.len()
                            + tool.parameters.to_string().len())
                            / 3
                    })
                    .sum::<usize>();
        let now_unix = Utc::now().timestamp().max(0) as u64;

        let mut skip_reasons = Vec::new();
        let mut pre_attempts = Vec::new();
        let mut retryable_quota = false;

        // Preliminary eligibility (no model fetch for ineligible entries).
        let mut preliminary: Vec<PoolEntry> = Vec::new();
        for entry in &self.inner.config.pool {
            let mut skip = |reason: String, outcome: AttemptOutcome| {
                skip_reasons.push(format!("{}: {}", entry.name, reason));
                pre_attempts.push(InferenceAttempt::new(
                    0,
                    &entry.name,
                    None,
                    None,
                    outcome,
                    reason,
                ));
            };
            if failed_entries.contains(&entry.name) {
                skip(
                    "all keys failed earlier in this request".to_string(),
                    AttemptOutcome::ProviderUnavailable,
                );
                continue;
            }
            if let Some(pin) = &constraints.pinned_entry {
                if !entry.matches_pin(pin) {
                    skip(
                        format!("not pinned entry or provider family '{}'", pin),
                        AttemptOutcome::CapabilityMismatch,
                    );
                    continue;
                }
            }
            if !constraints.allowed_entries.is_empty()
                && !constraints
                    .allowed_entries
                    .iter()
                    .any(|allowed| entry.matches_pin(allowed))
            {
                skip(
                    "not in allowed entries".to_string(),
                    AttemptOutcome::CapabilityMismatch,
                );
                continue;
            }
            if constraints
                .denied_entries
                .iter()
                .any(|denied| entry.matches_pin(denied))
            {
                skip(
                    "denied entry".to_string(),
                    AttemptOutcome::CapabilityMismatch,
                );
                continue;
            }
            {
                let lane = constraints.lane.as_deref().unwrap_or("root");
                let pinned = constraints
                    .pinned_entry
                    .as_deref()
                    .map(|pin| entry.matches_pin(pin))
                    .unwrap_or(false);
                if !pinned && !entry.serves_lane(lane) {
                    skip(
                        format!("entry does not serve lane '{}'", lane),
                        AttemptOutcome::CapabilityMismatch,
                    );
                    continue;
                }
            }
            if !self.inner.adapters.contains(&entry.protocol) {
                skip(
                    format!(
                        "unknown protocol '{}' for entry '{}' (registered: {})",
                        entry.protocol,
                        entry.name,
                        self.inner.adapters.protocols().join(", ")
                    ),
                    AttemptOutcome::CapabilityMismatch,
                );
                continue;
            }
            if !entry.is_configured() {
                skip(
                    "not configured (no credentials)".to_string(),
                    AttemptOutcome::CapabilityMismatch,
                );
                continue;
            }
            if entry.protocol == "ollama" {
                // Liveness gate for every ollama entry, config-exact
                // models included: a dead local endpoint must fail over
                // now, not after the explicit-model timeout. Cached
                // probe (30s down / 60s up), singleflight per base url.
                let live = self
                    .inner
                    .negotiator
                    .check_ollama_liveness(&entry.base_url)
                    .await;
                if !live.up {
                    skip(
                        format!("ollama endpoint {} is down", entry.base_url),
                        AttemptOutcome::ProviderUnavailable,
                    );
                    continue;
                }
            }
            if !self
                .inner
                .ledger
                .is_provider_available(&entry.name, now_unix)
            {
                let remaining = self
                    .inner
                    .ledger
                    .remaining_provider_cooldown_secs(&entry.name, now_unix);
                skip(
                    format!("provider cooling down ({}s remaining)", remaining),
                    AttemptOutcome::ProviderUnavailable,
                );
                continue;
            }
            if entry.protocol != "ollama" {
                let snapshot = self.inner.ledger.quota_snapshot(&entry.name);
                if snapshot.paused {
                    skip("quota paused".to_string(), AttemptOutcome::QuotaExhausted);
                    continue;
                }
                if snapshot.is_cooling_down(now_unix) {
                    skip(
                        "quota cooldown active".to_string(),
                        AttemptOutcome::QuotaExhausted,
                    );
                    continue;
                }
                let (active_requests, active_tokens) =
                    self.inner.reservations.active_for(&entry.name);
                let needed_tokens = (base_estimated_input + reserved_output) as u64;
                let mut quota_reason: Option<String> = None;
                let mut active_caused = false;
                if snapshot.daily_request_cap > 0
                    && snapshot.daily_requests_used + active_requests + 1
                        > snapshot.daily_request_cap
                {
                    quota_reason = Some(format!(
                        "daily request cap {} would be exceeded (used {}, active reservations {})",
                        snapshot.daily_request_cap, snapshot.daily_requests_used, active_requests
                    ));
                    active_caused = snapshot.daily_requests_used + 1 <= snapshot.daily_request_cap;
                } else if snapshot.daily_token_cap > 0
                    && snapshot.daily_tokens_used + active_tokens + needed_tokens
                        > snapshot.daily_token_cap
                {
                    quota_reason = Some(format!(
                        "daily token cap {} would be exceeded (used {}, active reservations {}, needed {})",
                        snapshot.daily_token_cap,
                        snapshot.daily_tokens_used,
                        active_tokens,
                        needed_tokens
                    ));
                    active_caused =
                        snapshot.daily_tokens_used + needed_tokens <= snapshot.daily_token_cap;
                } else if snapshot.monthly_token_cap > 0
                    && snapshot.monthly_tokens_used + active_tokens + needed_tokens
                        > snapshot.monthly_token_cap
                {
                    quota_reason = Some(format!(
                        "monthly token cap {} would be exceeded (used {}, active reservations {}, needed {})",
                        snapshot.monthly_token_cap,
                        snapshot.monthly_tokens_used,
                        active_tokens,
                        needed_tokens
                    ));
                    active_caused =
                        snapshot.monthly_tokens_used + needed_tokens <= snapshot.monthly_token_cap;
                }
                if let Some(reason) = quota_reason {
                    if active_caused {
                        retryable_quota = true;
                    }
                    skip(reason, AttemptOutcome::QuotaExhausted);
                    continue;
                }
            }
            preliminary.push(entry.clone());
        }

        // Resolve models in parallel across preliminarily eligible entries.
        let mut join_set = tokio::task::JoinSet::new();
        for entry in preliminary {
            let service = self.clone();
            let request_clone = request.clone();
            join_set.spawn(async move {
                let resolved = service
                    .resolve_candidate_model(
                        &entry,
                        &request_clone,
                        requires_tools,
                        requires_vision,
                    )
                    .await;
                (entry, resolved)
            });
        }
        let mut resolved_entries: Vec<(
            PoolEntry,
            std::result::Result<(ResolvedModel, bool, bool, bool), (AttemptOutcome, String)>,
        )> = Vec::new();
        while let Some(joined) = join_set.join_next().await {
            if let Ok(pair) = joined {
                resolved_entries.push(pair);
            }
        }
        // Deterministic processing order regardless of fetch completion.
        resolved_entries.sort_by(|a, b| a.0.name.cmp(&b.0.name));

        let mut candidates: Vec<Candidate> = Vec::new();
        let mut compaction_cache: HashMap<
            usize,
            (Vec<CanonicalMessage>, Option<CompactionRecord>, usize),
        > = HashMap::new();

        for (entry, resolved_result) in resolved_entries {
            let (resolved, explicit_model, caller_explicit_model, requested_match) =
                match resolved_result {
                    Ok(tuple) => tuple,
                    Err((outcome, reason)) => {
                        skip_reasons.push(format!("{}: {}", entry.name, reason));
                        pre_attempts.push(InferenceAttempt::new(
                            0,
                            &entry.name,
                            None,
                            None,
                            outcome,
                            reason,
                        ));
                        continue;
                    }
                };

            let tier = entry.capability_tier_for_model(&resolved.id);
            let mut tier_bypassed = false;
            if let Some(minimum) = constraints.minimum_tier {
                if tier < minimum {
                    if caller_explicit_model {
                        tier_bypassed = true;
                    } else {
                        let reason = format!(
                            "model '{}' tier {} below minimum {}",
                            resolved.id,
                            tier.as_str(),
                            minimum.as_str()
                        );
                        skip_reasons.push(format!("{}: {}", entry.name, reason));
                        let mut attempt = InferenceAttempt::new(
                            0,
                            &entry.name,
                            Some(resolved.id.clone()),
                            None,
                            AttemptOutcome::CapabilityMismatch,
                            reason,
                        );
                        attempt.stale_model_metadata = resolved.stale_metadata;
                        pre_attempts.push(attempt);
                        continue;
                    }
                }
            }
            if requires_tools && !resolved.supports_tools {
                let reason = format!("model '{}' does not support tool calls", resolved.id);
                skip_reasons.push(format!("{}: {}", entry.name, reason));
                pre_attempts.push(InferenceAttempt::new(
                    0,
                    &entry.name,
                    Some(resolved.id.clone()),
                    None,
                    AttemptOutcome::CapabilityMismatch,
                    reason,
                ));
                continue;
            }
            if requires_vision
                && (!resolved.supports_vision
                    || !crate::capabilities::protocol_sends_images(&entry.protocol))
            {
                let reason = if !crate::capabilities::protocol_sends_images(&entry.protocol) {
                    format!(
                        "protocol '{}' adapter does not send image parts",
                        entry.protocol
                    )
                } else {
                    format!("model '{}' does not support vision", resolved.id)
                };
                skip_reasons.push(format!("{}: {}", entry.name, reason));
                pre_attempts.push(InferenceAttempt::new(
                    0,
                    &entry.name,
                    Some(resolved.id.clone()),
                    None,
                    AttemptOutcome::CapabilityMismatch,
                    reason,
                ));
                continue;
            }
            let context_length = resolved.context_length.unwrap_or(entry.context_window);
            if let Some(minimum_context) = constraints.minimum_context_tokens {
                if context_length < minimum_context {
                    let reason = format!(
                        "context {} below minimum {}",
                        context_length, minimum_context
                    );
                    skip_reasons.push(format!("{}: {}", entry.name, reason));
                    pre_attempts.push(InferenceAttempt::new(
                        0,
                        &entry.name,
                        Some(resolved.id.clone()),
                        None,
                        AttemptOutcome::CapabilityMismatch,
                        reason,
                    ));
                    continue;
                }
            }

            // Context fit, with derived compaction when needed.
            let (messages, compaction, estimated_input_tokens) = if base_estimated_input
                + reserved_output
                <= context_length
            {
                (request.messages.clone(), None, base_estimated_input)
            } else if let Some(cached) = compaction_cache.get(&context_length) {
                cached.clone()
            } else {
                let target = context_length.saturating_sub(reserved_output);
                let (derived, record) = if target == 0 {
                    (request.messages.clone(), None)
                } else {
                    compact_messages_to_target(
                        request
                            .task_id
                            .as_deref()
                            .or(request.run_id.as_deref())
                            .unwrap_or(&request.request_id),
                        &request.system_prompt,
                        &request.messages,
                        context_length,
                        Some(target),
                        &self.inner.config.routing,
                        self.inner.ollama.as_ref(),
                    )
                    .await
                };
                let derived_estimate = estimate_messages_tokens(&request.system_prompt, &derived)
                    + (base_estimated_input
                        - estimate_messages_tokens(&request.system_prompt, &request.messages));
                let tuple = (derived, record, derived_estimate);
                compaction_cache.insert(context_length, tuple.clone());
                tuple
            };
            if estimated_input_tokens + reserved_output > context_length {
                let reason = format!(
                    "estimated input {} + reserved output {} exceeds context {} even after derived compaction",
                    estimated_input_tokens, reserved_output, context_length
                );
                skip_reasons.push(format!("{}: {}", entry.name, reason));
                pre_attempts.push(InferenceAttempt::new(
                    0,
                    &entry.name,
                    Some(resolved.id.clone()),
                    None,
                    AttemptOutcome::CapabilityMismatch,
                    reason,
                ));
                continue;
            }

            let estimated_cost_usd = if entry.protocol == "ollama" {
                Some(0.0)
            } else {
                resolved
                    .pricing
                    .compute_cost(estimated_input_tokens as u64, reserved_output as u64)
            };
            if let Some(max_cost) = constraints.max_estimated_cost_usd {
                match estimated_cost_usd {
                    Some(cost) if cost > max_cost => {
                        let reason =
                            format!("estimated cost ${:.6} exceeds max ${:.6}", cost, max_cost);
                        skip_reasons.push(format!("{}: {}", entry.name, reason));
                        let mut attempt = InferenceAttempt::new(
                            0,
                            &entry.name,
                            Some(resolved.id.clone()),
                            None,
                            AttemptOutcome::CostRejected,
                            reason,
                        );
                        attempt.estimated_cost_usd = Some(cost);
                        pre_attempts.push(attempt);
                        continue;
                    }
                    None if !constraints.allow_unknown_cost => {
                        let reason = format!(
                            "pricing unknown for model '{}' and max cost ${:.6} is set",
                            resolved.id, max_cost
                        );
                        skip_reasons.push(format!("{}: {}", entry.name, reason));
                        pre_attempts.push(InferenceAttempt::new(
                            0,
                            &entry.name,
                            Some(resolved.id.clone()),
                            None,
                            AttemptOutcome::CostRejected,
                            reason,
                        ));
                        continue;
                    }
                    _ => {}
                }
            }

            // Keys: configured keys, or the local no-key candidate.
            let configured_keys = entry.resolved_keys();
            let mut keys: Vec<(String, Option<String>)> = if configured_keys.is_empty() {
                vec![("local".to_string(), None)]
            } else {
                configured_keys
                    .into_iter()
                    .map(|(key, alias)| (alias, Some(key)))
                    .collect()
            };
            keys.retain(|(alias, _)| {
                !tried_keys.contains(&(entry.name.clone(), alias.clone()))
                    && !self.inner.ledger.is_key_cooling_down(&entry.name, alias)
            });
            if keys.is_empty() {
                let reason = "all keys cooling down or already tried".to_string();
                skip_reasons.push(format!("{}: {}", entry.name, reason));
                pre_attempts.push(InferenceAttempt::new(
                    0,
                    &entry.name,
                    Some(resolved.id.clone()),
                    None,
                    AttemptOutcome::ProviderUnavailable,
                    reason,
                ));
                continue;
            }

            candidates.push(Candidate {
                entry,
                resolved,
                tier,
                explicit_model,
                tier_bypassed,
                requested_match,
                estimated_input_tokens,
                estimated_cost_usd,
                keys,
                messages,
                compaction,
            });
        }

        // Deterministic ranking.
        let local_first = self.local_first_for(request);
        let concurrency = self.inner.concurrency.clone();
        // Family pin round-robin (oz 2026-12-22): the hard filter
        // above left only entries matching the pin, so when a pin
        // names a family every candidate here is a family member
        // and least-recently-selected / least-in-flight ordering
        // applies uniformly before priority — gemini accounts
        // rotate instead of the best-priority account eating every
        // request until it cools down. Cooldown/quota/paused
        // entries were already skipped in preliminary eligibility.
        let pinned_scope = constraints.pinned_entry.is_some();
        candidates.sort_by(|a, b| {
            let pin_rank = |c: &Candidate| {
                if constraints
                    .pinned_entry
                    .as_deref()
                    .map(|pin| c.entry.matches_pin(pin))
                    .unwrap_or(false)
                {
                    0
                } else {
                    1
                }
            };
            let local_rank = |c: &Candidate| {
                let is_local = c.entry.protocol == "ollama";
                if is_local == local_first {
                    0
                } else {
                    1
                }
            };
            let requested_rank = |c: &Candidate| if c.requested_match { 0 } else { 1 };
            // Soft distinct-entry penalty: after pin/local/
            // requested (explicit caller intent wins), before
            // tier/priority/cost (diversity is the point of
            // the request). Avoided entries stay candidates.
            let avoid_rank = |c: &Candidate| {
                if constraints
                    .avoid_entries
                    .iter()
                    .any(|avoid| c.entry.matches_pin(avoid))
                {
                    1
                } else {
                    0
                }
            };
            let lane_name = constraints.lane.as_deref().unwrap_or("root");
            let lane_rank = |c: &Candidate| {
                if c.entry.lane_explicit(lane_name) { 0 } else { 1 }
            };
            let cost_key = |c: &Candidate| c.estimated_cost_usd.unwrap_or(f64::INFINITY);
            let best_key_in_flight = |c: &Candidate| {
                c.keys
                    .iter()
                    .map(|(alias, _)| concurrency.key_in_flight(&c.entry.name, alias))
                    .min()
                    .unwrap_or(0)
            };
            let best_key_recency = |c: &Candidate| {
                c.keys
                    .iter()
                    .map(|(alias, _)| concurrency.key_last_selected_seq(&c.entry.name, alias))
                    .min()
                    .unwrap_or(0)
            };
            pin_rank(a)
                .cmp(&pin_rank(b))
                .then_with(|| local_rank(a).cmp(&local_rank(b)))
                .then_with(|| requested_rank(a).cmp(&requested_rank(b)))
                .then_with(|| avoid_rank(a).cmp(&avoid_rank(b)))
                .then_with(|| lane_rank(a).cmp(&lane_rank(b)))
                .then_with(|| a.tier.cmp(&b.tier))
                .then_with(|| {
                    if pinned_scope {
                        concurrency
                            .entry_in_flight(&a.entry.name)
                            .cmp(&concurrency.entry_in_flight(&b.entry.name))
                            .then_with(|| best_key_in_flight(a).cmp(&best_key_in_flight(b)))
                            .then_with(|| best_key_recency(a).cmp(&best_key_recency(b)))
                    } else {
                        std::cmp::Ordering::Equal
                    }
                })
                .then_with(|| a.entry.priority.cmp(&b.entry.priority))
                .then_with(|| {
                    cost_key(a)
                        .partial_cmp(&cost_key(b))
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| {
                    // Catalog-probe profile tiebreak (spec decision 7):
                    // reliability x staleness decay, bucketed to 0.1 so
                    // it only breaks near-ties after pin/local/requested/
                    // avoid/lane/tier/priority/cost. Never full authority.
                    let bucket = |c: &Candidate| {
                        let score = probe_tiebreak_scores()
                            .get(&c.resolved.id).copied().unwrap_or(0.0);
                        (score * 10.0) as i64
                    };
                    bucket(b).cmp(&bucket(a))
                })
                .then_with(|| {
                    concurrency
                        .entry_in_flight(&a.entry.name)
                        .cmp(&concurrency.entry_in_flight(&b.entry.name))
                })
                .then_with(|| best_key_in_flight(a).cmp(&best_key_in_flight(b)))
                .then_with(|| best_key_recency(a).cmp(&best_key_recency(b)))
                .then_with(|| a.entry.name.cmp(&b.entry.name))
        });

        CandidateSet {
            candidates,
            skip_reasons,
            pre_attempts,
            retryable_quota,
        }
    }

    fn try_reserve(
        &self,
        candidate: &Candidate,
        request: &InferenceRequest,
    ) -> std::result::Result<ReservationGuard, (AttemptOutcome, String, bool)> {
        let tokens =
            (candidate.estimated_input_tokens + request.constraints.reserved_output()) as u64;
        let manager = self.inner.reservations.clone();
        let mut state = manager.state.lock().expect("reservation lock poisoned");

        if candidate.entry.protocol != "ollama" {
            let snapshot: QuotaSnapshot = self.inner.ledger.quota_snapshot(&candidate.entry.name);
            let now_unix = Utc::now().timestamp().max(0) as u64;
            if snapshot.paused {
                return Err((
                    AttemptOutcome::QuotaExhausted,
                    "quota paused".to_string(),
                    false,
                ));
            }
            if snapshot.is_cooling_down(now_unix) {
                return Err((
                    AttemptOutcome::QuotaExhausted,
                    "quota cooldown active".to_string(),
                    false,
                ));
            }
            let (active_requests, active_tokens) = state
                .active
                .iter()
                .filter(|r| r.provider == candidate.entry.name)
                .fold((0u64, 0u64), |(req, tok), r| (req + 1, tok + r.tokens));
            if snapshot.daily_request_cap > 0
                && snapshot.daily_requests_used + active_requests + 1 > snapshot.daily_request_cap
            {
                let retryable = snapshot.daily_requests_used + 1 <= snapshot.daily_request_cap;
                return Err((
                    AttemptOutcome::QuotaExhausted,
                    format!(
                        "daily request cap {} would be exceeded (used {}, active reservations {})",
                        snapshot.daily_request_cap, snapshot.daily_requests_used, active_requests
                    ),
                    retryable,
                ));
            }
            if snapshot.daily_token_cap > 0
                && snapshot.daily_tokens_used + active_tokens + tokens > snapshot.daily_token_cap
            {
                let retryable = snapshot.daily_tokens_used + tokens <= snapshot.daily_token_cap;
                return Err((
                    AttemptOutcome::QuotaExhausted,
                    format!(
                        "daily token cap {} would be exceeded (used {}, active reservations {}, needed {})",
                        snapshot.daily_token_cap,
                        snapshot.daily_tokens_used,
                        active_tokens,
                        tokens
                    ),
                    retryable,
                ));
            }
            if snapshot.monthly_token_cap > 0
                && snapshot.monthly_tokens_used + active_tokens + tokens
                    > snapshot.monthly_token_cap
            {
                let retryable = snapshot.monthly_tokens_used + tokens <= snapshot.monthly_token_cap;
                return Err((
                    AttemptOutcome::QuotaExhausted,
                    format!(
                        "monthly token cap {} would be exceeded (used {}, active reservations {}, needed {})",
                        snapshot.monthly_token_cap,
                        snapshot.monthly_tokens_used,
                        active_tokens,
                        tokens
                    ),
                    retryable,
                ));
            }
        }
        if let Some(max_cost) = request.constraints.max_estimated_cost_usd {
            if let Some(cost) = candidate.estimated_cost_usd {
                if cost > max_cost {
                    return Err((
                        AttemptOutcome::CostRejected,
                        format!("estimated cost ${:.6} exceeds max ${:.6}", cost, max_cost),
                        false,
                    ));
                }
            }
        }

        let id = state.next_id;
        state.next_id += 1;
        let reservation = Reservation {
            id,
            provider: candidate.entry.name.clone(),
            tokens,
            estimated_cost_usd: candidate.estimated_cost_usd,
        };
        state.active.push(reservation.clone());
        drop(state);
        Ok(ReservationGuard {
            manager,
            reservation,
        })
    }
}

// ---------------------------------------------------------------------------
// Inference
// ---------------------------------------------------------------------------

enum CallOutcome {
    Success(CompletionResponse),
    ProviderError(ProviderError),
    EntryTimeout,
    Cancelled,
    Deadline,
    /// Cancel/deadline was already set before the provider future was
    /// built: nothing was sent, so no unknown-consumption charge.
    CancelledBeforeSend,
    DeadlineBeforeSend,
}

impl RouterService {
    pub async fn infer(
        &self,
        request: InferenceRequest,
    ) -> std::result::Result<RoutedCompletion, RoutingError> {
        if let Some(pin) = &request.constraints.pinned_entry {
            if !self
                .inner
                .config
                .pool
                .iter()
                .any(|entry| entry.matches_pin(pin))
            {
                return Err(RoutingError::new(
                    &request.request_id,
                    format!(
                        "pinned entry or provider family '{}' not found in pool",
                        pin
                    ),
                    Vec::new(),
                    vec![format!("{}: pinned entry/family not found", pin)],
                ));
            }
        }

        let enqueued_at = Instant::now();
        let queue_deadline = enqueued_at
            + Duration::from_secs(
                self.inner
                    .config
                    .routing
                    .concurrency
                    .queue_timeout_secs
                    .max(1),
            );
        let max_attempts = request.constraints.effective_max_attempts();
        let mut attempts: Vec<InferenceAttempt> = Vec::new();
        let mut skip_reasons: Vec<String> = Vec::new();
        let mut seen_pre_attempts: HashSet<String> = HashSet::new();
        // Busy/quota capacity attempts repeat every 250ms poll round;
        // record each distinct one once instead of hundreds of copies.
        let mut seen_capacity_attempts: HashSet<String> = HashSet::new();
        let mut tried_keys: HashSet<(String, String)> = HashSet::new();
        let mut failed_entries: HashSet<String> = HashSet::new();
        let mut provider_attempts = 0usize;
        let mut last_busy = false;

        loop {
            if request.cancel.is_cancelled() {
                return Err(RoutingError::cancelled(
                    &request.request_id,
                    attempts,
                    skip_reasons,
                ));
            }
            if request
                .deadline
                .map(|deadline| Instant::now() >= deadline)
                .unwrap_or(false)
            {
                return Err(RoutingError::timed_out(
                    &request.request_id,
                    "inference deadline exceeded before provider call",
                    attempts,
                    skip_reasons,
                ));
            }

            // Candidate generation races cancellation/deadline so a slow
            // model fetch or compaction cannot hold a cancelled request.
            let candidate_set = {
                let generation = self.generate_candidates(&request, &tried_keys, &failed_entries);
                tokio::pin!(generation);
                let deadline_sleep = async {
                    match request.deadline {
                        Some(deadline) => {
                            tokio::time::sleep(deadline.saturating_duration_since(Instant::now()))
                                .await
                        }
                        None => std::future::pending::<()>().await,
                    }
                };
                tokio::pin!(deadline_sleep);
                tokio::select! {
                    _ = request.cancel.cancelled() => {
                        return Err(RoutingError::cancelled(&request.request_id, attempts, skip_reasons));
                    }
                    _ = &mut deadline_sleep => {
                        return Err(RoutingError::timed_out(
                            &request.request_id,
                            "inference deadline exceeded during candidate generation",
                            attempts,
                            skip_reasons,
                        ));
                    }
                    set = &mut generation => set,
                }
            };

            for reason in candidate_set.skip_reasons {
                if !skip_reasons.contains(&reason) {
                    skip_reasons.push(reason);
                }
            }
            for pre_attempt in candidate_set.pre_attempts {
                let key = format!(
                    "{}|{:?}|{}",
                    pre_attempt.provider_entry, pre_attempt.outcome, pre_attempt.detail
                );
                if seen_pre_attempts.insert(key) {
                    attempts.push(pre_attempt);
                }
            }

            if candidate_set.candidates.is_empty() {
                if candidate_set.retryable_quota && Instant::now() < queue_deadline {
                    if !self.wait_for_capacity(&request, queue_deadline).await {
                        return Err(self.capacity_error(&request, attempts, skip_reasons));
                    }
                    continue;
                }
                break;
            }

            // Global admission is per provider call, not per turn.
            let admission = match self
                .inner
                .admission
                .acquire(
                    request.constraints.priority,
                    enqueued_at,
                    queue_deadline,
                    request.deadline,
                    &request.cancel,
                )
                .await
            {
                Ok(permit) => permit,
                Err(AdmissionError::Cancelled) => {
                    return Err(RoutingError::cancelled(
                        &request.request_id,
                        attempts,
                        skip_reasons,
                    ));
                }
                Err(AdmissionError::QueueTimeout) => {
                    return Err(RoutingError::timed_out(
                        &request.request_id,
                        "timed out waiting for global inference admission",
                        attempts,
                        skip_reasons,
                    ));
                }
                Err(AdmissionError::Deadline) => {
                    return Err(RoutingError::timed_out(
                        &request.request_id,
                        "inference deadline exceeded waiting for admission",
                        attempts,
                        skip_reasons,
                    ));
                }
            };

            let mut busy_any = false;
            let mut quota_retryable = false;
            let mut attempted_this_round = false;

            for candidate in &candidate_set.candidates {
                if provider_attempts >= max_attempts {
                    break;
                }
                if failed_entries.contains(&candidate.entry.name) {
                    continue;
                }
                // Key distribution: fewest in-flight, then least recently
                // selected, then alias for determinism.
                let mut keys = candidate.keys.clone();
                keys.sort_by(|a, b| {
                    self.inner
                        .concurrency
                        .key_in_flight(&candidate.entry.name, &a.0)
                        .cmp(
                            &self
                                .inner
                                .concurrency
                                .key_in_flight(&candidate.entry.name, &b.0),
                        )
                        .then_with(|| {
                            self.inner
                                .concurrency
                                .key_last_selected_seq(&candidate.entry.name, &a.0)
                                .cmp(
                                    &self
                                        .inner
                                        .concurrency
                                        .key_last_selected_seq(&candidate.entry.name, &b.0),
                                )
                        })
                        .then_with(|| a.0.cmp(&b.0))
                });

                let mut entry_failed = false;
                let mut image_rejected = false;
                for (key_alias, api_key) in &keys {
                    // Pre-dispatch gate: a cancel/deadline that landed
                    // between attempts must not dispatch another
                    // provider call or charge unknown consumption for
                    // a definite pre-send stop.
                    if request.cancel.is_cancelled() {
                        drop(admission);
                        return Err(RoutingError::cancelled(
                            &request.request_id,
                            attempts,
                            skip_reasons,
                        ));
                    }
                    if request
                        .deadline
                        .map(|deadline| Instant::now() >= deadline)
                        .unwrap_or(false)
                    {
                        drop(admission);
                        return Err(RoutingError::timed_out(
                            &request.request_id,
                            "inference deadline exceeded before provider call",
                            attempts,
                            skip_reasons,
                        ));
                    }
                    if provider_attempts >= max_attempts {
                        break;
                    }
                    if tried_keys.contains(&(candidate.entry.name.clone(), key_alias.clone())) {
                        continue;
                    }

                    let concurrency_permit = match self.inner.concurrency.try_acquire(
                        &candidate.entry,
                        key_alias,
                        &self.inner.config.routing,
                    ) {
                        Some(permit) => permit,
                        None => {
                            busy_any = true;
                            let detail = format!(
                                "entry/key concurrency limit reached for '{}' key '{}'",
                                candidate.entry.name, key_alias
                            );
                            if !skip_reasons
                                .contains(&format!("{}: {}", candidate.entry.name, detail))
                            {
                                skip_reasons.push(format!("{}: {}", candidate.entry.name, detail));
                            }
                            let dedupe_key = format!(
                                "{}|{}|{}|concurrency_busy|{}",
                                candidate.entry.name, candidate.resolved.id, key_alias, detail
                            );
                            if seen_capacity_attempts.insert(dedupe_key) {
                                attempts.push(InferenceAttempt::new(
                                    0,
                                    &candidate.entry.name,
                                    Some(candidate.resolved.id.clone()),
                                    Some(key_alias.clone()),
                                    AttemptOutcome::ConcurrencyBusy,
                                    detail,
                                ));
                            }
                            continue;
                        }
                    };

                    let reservation = match self.try_reserve(candidate, &request) {
                        Ok(guard) => guard,
                        Err((outcome, detail, retryable)) => {
                            drop(concurrency_permit);
                            if retryable {
                                quota_retryable = true;
                            }
                            if !skip_reasons
                                .contains(&format!("{}: {}", candidate.entry.name, detail))
                            {
                                skip_reasons.push(format!("{}: {}", candidate.entry.name, detail));
                            }
                            let dedupe_key = format!(
                                "{}|{}|{}|{:?}|{}",
                                candidate.entry.name,
                                candidate.resolved.id,
                                key_alias,
                                outcome,
                                detail
                            );
                            if seen_capacity_attempts.insert(dedupe_key) {
                                attempts.push(InferenceAttempt::new(
                                    0,
                                    &candidate.entry.name,
                                    Some(candidate.resolved.id.clone()),
                                    Some(key_alias.clone()),
                                    outcome,
                                    detail,
                                ));
                            }
                            continue;
                        }
                    };

                    provider_attempts += 1;
                    attempted_this_round = true;
                    tried_keys.insert((candidate.entry.name.clone(), key_alias.clone()));

                    let mut attempt = InferenceAttempt::new(
                        provider_attempts,
                        &candidate.entry.name,
                        Some(candidate.resolved.id.clone()),
                        Some(key_alias.clone()),
                        AttemptOutcome::Selected,
                        candidate
                            .resolved
                            .detail
                            .clone()
                            .unwrap_or_else(|| "selected".to_string()),
                    );
                    attempt.tier_bypassed = candidate.tier_bypassed;
                    attempt.stale_model_metadata = candidate.resolved.stale_metadata;
                    attempt.estimated_cost_usd = candidate.estimated_cost_usd;

                    let call_started = Instant::now();
                    let outcome = self
                        .execute_provider_call(&request, candidate, api_key.as_deref())
                        .await;
                    let call_duration_ms = call_started.elapsed().as_millis() as i64;
                    attempt.finished_at_ms = Some(Utc::now().timestamp_millis());

                    match outcome {
                        CallOutcome::Success(response) => {
                            attempt.outcome = AttemptOutcome::Succeeded;
                            attempt.event_kind = AttemptOutcome::Succeeded.event_kind().to_string();
                            attempt.detail = format!(
                                "success (key: {}, served: {})",
                                key_alias,
                                response
                                    .served_model
                                    .as_deref()
                                    .unwrap_or(&candidate.resolved.id)
                            );
                            if let Some(detail) = &candidate.resolved.detail {
                                attempt.detail = format!("{}; {}", attempt.detail, detail);
                            }
                            let prompt_tokens = response
                                .input_tokens
                                .map(|v| v as u64)
                                .unwrap_or(candidate.estimated_input_tokens as u64);
                            let completion_tokens = response
                                .output_tokens
                                .map(|v| v as u64)
                                .unwrap_or_else(|| (response.content.len() / 3) as u64);
                            attempt.prompt_tokens = Some(prompt_tokens as usize);
                            attempt.completion_tokens = Some(completion_tokens as usize);

                            self.inner
                                .ledger
                                .record_provider_success(&candidate.entry.name);
                            self.inner
                                .ledger
                                .record_key_success(&candidate.entry.name, key_alias);
                            self.record_reported_quota(
                                &candidate.entry.name,
                                response.rate_limit.as_ref(),
                            );

                            let served_model = response.served_model.clone();
                            let effective_pricing = match served_model.as_deref() {
                                Some(served) if served != candidate.resolved.id => {
                                    self.inner
                                        .negotiator
                                        .pricing_for_cached_model(
                                            &candidate.entry.name,
                                            &candidate.entry.protocol,
                                            served,
                                        )
                                        .await
                                }
                                _ => candidate.resolved.pricing.clone(),
                            };
                            let (cost_override, pricing_source) =
                                if candidate.entry.protocol == "ollama" {
                                    (Some(0.0), "local_free".to_string())
                                } else {
                                    (
                                        effective_pricing
                                            .compute_cost(prompt_tokens, completion_tokens),
                                        effective_pricing.pricing_source.clone(),
                                    )
                                };
                            attempt.estimated_cost_usd = cost_override;
                            self.record_ledger(
                                &request,
                                candidate,
                                key_alias,
                                prompt_tokens,
                                completion_tokens,
                                cost_override,
                                &pricing_source,
                                "success",
                                None,
                                served_model.as_deref(),
                                call_duration_ms,
                            );
                            attempts.push(attempt);
                            drop(reservation);
                            drop(concurrency_permit);
                            drop(admission);
                            return Ok(RoutedCompletion {
                                request_id: request.request_id.clone(),
                                response,
                                provider_entry: candidate.entry.name.clone(),
                                model: candidate.resolved.id.clone(),
                                served_model,
                                key_alias: key_alias.clone(),
                                prompt_tokens,
                                completion_tokens,
                                attempts,
                                compaction: candidate.compaction.clone(),
                            });
                        }
                        CallOutcome::CancelledBeforeSend => {
                            attempt.outcome = AttemptOutcome::Cancelled;
                            attempt.event_kind = AttemptOutcome::Cancelled.event_kind().to_string();
                            attempt.detail =
                                "cancelled before provider call was sent; no consumption"
                                    .to_string();
                            attempts.push(attempt);
                            drop(reservation);
                            drop(concurrency_permit);
                            drop(admission);
                            return Err(RoutingError::cancelled(
                                &request.request_id,
                                attempts,
                                skip_reasons,
                            ));
                        }
                        CallOutcome::DeadlineBeforeSend => {
                            attempt.outcome = AttemptOutcome::Timeout;
                            attempt.event_kind = AttemptOutcome::Timeout.event_kind().to_string();
                            attempt.detail =
                                "deadline exceeded before provider call was sent; no consumption"
                                    .to_string();
                            attempts.push(attempt);
                            drop(reservation);
                            drop(concurrency_permit);
                            drop(admission);
                            return Err(RoutingError::timed_out(
                                &request.request_id,
                                "inference deadline exceeded before provider call",
                                attempts,
                                skip_reasons,
                            ));
                        }
                        CallOutcome::Cancelled => {
                            attempt.outcome = AttemptOutcome::Cancelled;
                            attempt.event_kind = AttemptOutcome::Cancelled.event_kind().to_string();
                            attempt.detail =
                                "cancelled while provider call was in flight; consumption unknown"
                                    .to_string();
                            self.record_unknown_consumption(
                                &request,
                                candidate,
                                key_alias,
                                "cancelled in flight",
                                call_duration_ms,
                            );
                            attempts.push(attempt);
                            drop(reservation);
                            drop(concurrency_permit);
                            drop(admission);
                            return Err(RoutingError::cancelled(
                                &request.request_id,
                                attempts,
                                skip_reasons,
                            ));
                        }
                        CallOutcome::Deadline => {
                            attempt.outcome = AttemptOutcome::Timeout;
                            attempt.event_kind = AttemptOutcome::Timeout.event_kind().to_string();
                            attempt.detail =
                                "request deadline exceeded while provider call was in flight; consumption unknown"
                                    .to_string();
                            self.record_unknown_consumption(
                                &request,
                                candidate,
                                key_alias,
                                "deadline exceeded in flight",
                                call_duration_ms,
                            );
                            attempts.push(attempt);
                            drop(reservation);
                            drop(concurrency_permit);
                            drop(admission);
                            return Err(RoutingError::timed_out(
                                &request.request_id,
                                "inference deadline exceeded during provider call",
                                attempts,
                                skip_reasons,
                            ));
                        }
                        CallOutcome::EntryTimeout => {
                            attempt.outcome = AttemptOutcome::Timeout;
                            attempt.event_kind = AttemptOutcome::Timeout.event_kind().to_string();
                            attempt.detail =
                                "provider call timed out; consumption unknown".to_string();
                            self.record_unknown_consumption(
                                &request,
                                candidate,
                                key_alias,
                                "provider call timed out",
                                call_duration_ms,
                            );
                            let cooldown = self.inner.config.routing.default_cooldown_secs;
                            self.inner.ledger.record_key_failure(
                                &candidate.entry.name,
                                key_alias,
                                cooldown,
                                "provider call timed out",
                                None,
                            );
                            attempts.push(attempt);
                            drop(reservation);
                            drop(concurrency_permit);
                            entry_failed = true;
                            continue;
                        }
                        CallOutcome::ProviderError(err) => {
                            let action = err.classify(
                                self.inner.config.routing.default_cooldown_secs,
                                self.inner.config.routing.rate_limit_cooldown_secs,
                            );
                            match action {
                                ErrorAction::Failover {
                                    cooldown_secs,
                                    is_quota,
                                    event_kind,
                                    detail,
                                } => {
                                    attempt.outcome = if is_quota {
                                        AttemptOutcome::RateLimited
                                    } else {
                                        AttemptOutcome::ProviderUnavailable
                                    };
                                    attempt.event_kind = event_kind;
                                    attempt.detail = detail.clone();
                                    self.inner.ledger.record_key_failure(
                                        &candidate.entry.name,
                                        key_alias,
                                        cooldown_secs,
                                        &detail,
                                        None,
                                    );
                                    self.record_ledger(
                                        &request,
                                        candidate,
                                        key_alias,
                                        0,
                                        0,
                                        Some(0.0),
                                        "unknown",
                                        if is_quota {
                                            "rate_limit_429"
                                        } else {
                                            "error_failover"
                                        },
                                        Some(&detail),
                                        None,
                                        call_duration_ms,
                                    );
                                    attempts.push(attempt);
                                    drop(reservation);
                                    drop(concurrency_permit);
                                    entry_failed = true;
                                    continue;
                                }
                                ErrorAction::FatalClientError { detail } => {
                                    attempt.outcome = AttemptOutcome::ClientError;
                                    attempt.event_kind =
                                        AttemptOutcome::ClientError.event_kind().to_string();
                                    attempt.detail = detail.clone();
                                    self.record_ledger(
                                        &request,
                                        candidate,
                                        key_alias,
                                        0,
                                        0,
                                        Some(0.0),
                                        "unknown",
                                        "client_error_400",
                                        Some(&detail),
                                        None,
                                        call_duration_ms,
                                    );
                                    attempts.push(attempt);
                                    drop(reservation);
                                    drop(concurrency_permit);
                                    if request.has_images() || request.constraints.requires_vision {
                                        // Image rejection fails over to the
                                        // next vision-capable entry.
                                        image_rejected = true;
                                        entry_failed = true;
                                        break;
                                    }
                                    drop(admission);
                                    return Err(RoutingError::new(
                                        &request.request_id,
                                        format!("Provider rejected request: {}", detail),
                                        attempts,
                                        skip_reasons,
                                    ));
                                }
                            }
                        }
                    }
                }

                if entry_failed {
                    // All tried keys for this entry failed (or an image
                    // rejection): record provider health + quota cooldown
                    // as the old router did, then fail over.
                    let all_keys_tried = candidate.keys.iter().all(|(alias, _)| {
                        tried_keys.contains(&(candidate.entry.name.clone(), alias.clone()))
                    });
                    if all_keys_tried || image_rejected {
                        failed_entries.insert(candidate.entry.name.clone());
                        let cooldown = self.inner.config.routing.rate_limit_cooldown_secs;
                        let detail = if image_rejected {
                            "Provider rejected image request (400)"
                        } else {
                            "All keys exhausted or rate limited"
                        };
                        self.inner.ledger.record_provider_failure(
                            &candidate.entry.name,
                            None,
                            detail,
                            cooldown,
                            Utc::now().timestamp().max(0) as u64,
                        );
                        self.inner.ledger.trigger_cooldown(
                            &candidate.entry.name,
                            cooldown,
                            if image_rejected {
                                "Provider rejected image request (400)"
                            } else {
                                "All keys exhausted or failed"
                            },
                        );
                    }
                }
            }

            drop(admission);
            last_busy = busy_any || quota_retryable;

            if provider_attempts >= max_attempts {
                break;
            }
            if attempted_this_round {
                // Regenerate excluding tried keys / failed entries.
                continue;
            }
            if busy_any || quota_retryable {
                if Instant::now() >= queue_deadline {
                    return Err(RoutingError::timed_out(
                        &request.request_id,
                        "timed out waiting for provider concurrency/quota capacity",
                        attempts,
                        skip_reasons,
                    ));
                }
                if !self.wait_for_capacity(&request, queue_deadline).await {
                    return Err(self.capacity_error(&request, attempts, skip_reasons));
                }
                continue;
            }
            break;
        }

        if last_busy && Instant::now() >= queue_deadline {
            return Err(RoutingError::timed_out(
                &request.request_id,
                "timed out waiting for provider concurrency/quota capacity",
                attempts,
                skip_reasons,
            ));
        }
        Err(RoutingError::new(
            &request.request_id,
            if provider_attempts >= max_attempts {
                format!("inference failed: max attempts ({}) reached", max_attempts)
            } else {
                "inference failed across all eligible pool entries".to_string()
            },
            attempts,
            skip_reasons,
        ))
    }

    fn capacity_error(
        &self,
        request: &InferenceRequest,
        attempts: Vec<InferenceAttempt>,
        skip_reasons: Vec<String>,
    ) -> RoutingError {
        if request.cancel.is_cancelled() {
            RoutingError::cancelled(&request.request_id, attempts, skip_reasons)
        } else {
            RoutingError::timed_out(
                &request.request_id,
                "timed out waiting for provider concurrency/quota capacity",
                attempts,
                skip_reasons,
            )
        }
    }

    /// Wait for a concurrency permit or quota reservation to release.
    /// Returns false on cancel/deadline/queue-timeout.
    ///
    /// The poll cap matters: the busy check happens before this wait
    /// registers on `Notify`, so a permit released in between is a lost
    /// wakeup. Returning `true` on the poll tick makes the caller
    /// regenerate candidates and recheck capacity instead of sleeping
    /// the full queue window beside a free permit.
    async fn wait_for_capacity(&self, request: &InferenceRequest, queue_deadline: Instant) -> bool {
        const CAPACITY_POLL: Duration = Duration::from_millis(250);
        let wake_at = queue_deadline.min(request.deadline.unwrap_or(queue_deadline));
        let wait = wake_at.saturating_duration_since(Instant::now());
        if wait.is_zero() {
            return false;
        }
        let concurrency_wait = self.inner.concurrency.wait_for_release(wait);
        let reservation_wait = self.inner.reservations.wait_for_release(wait);
        tokio::pin!(concurrency_wait);
        tokio::pin!(reservation_wait);
        tokio::select! {
            _ = request.cancel.cancelled() => false,
            _ = tokio::time::sleep(wait.min(CAPACITY_POLL)) => Instant::now() < wake_at,
            _ = &mut concurrency_wait => Instant::now() < wake_at,
            _ = &mut reservation_wait => Instant::now() < wake_at,
        }
    }

    async fn execute_provider_call(
        &self,
        request: &InferenceRequest,
        candidate: &Candidate,
        api_key: Option<&str>,
    ) -> CallOutcome {
        // Definite pre-send stop: never build/poll the provider future
        // once cancel/deadline is set, so the caller does not charge
        // unknown consumption for a call that was never sent.
        if request.cancel.is_cancelled() {
            return CallOutcome::CancelledBeforeSend;
        }
        if request
            .deadline
            .map(|deadline| Instant::now() >= deadline)
            .unwrap_or(false)
        {
            return CallOutcome::DeadlineBeforeSend;
        }
        let adapter = match self.inner.adapters.get(&candidate.entry.protocol) {
            Some(adapter) => adapter,
            None => {
                return CallOutcome::ProviderError(ProviderError::Other(format!(
                    "unknown protocol '{}' for entry '{}'",
                    candidate.entry.protocol, candidate.entry.name
                )));
            }
        };
        let mut entry_for_call = candidate.entry.clone();
        entry_for_call.model = candidate.resolved.id.clone();
        entry_for_call.explicit_model = candidate.explicit_model;

        let timeout_secs = if candidate.explicit_model {
            entry_for_call.explicit_timeout_secs.unwrap_or(120)
        } else if entry_for_call.protocol == "ollama" {
            entry_for_call.timeout_secs.unwrap_or(25)
        } else {
            entry_for_call.timeout_secs.unwrap_or(120)
        };

        info!(
            "Routing inference {} to entry '{}' (protocol: {}, model: {})",
            request.request_id,
            candidate.entry.name,
            candidate.entry.protocol,
            candidate.resolved.id
        );

        let provider_request = ProviderRequest {
            system_prompt: &request.system_prompt,
            messages: &candidate.messages,
            tools: &request.tools,
            model: &candidate.resolved.id,
            temperature: request.temperature,
            max_tokens: request.max_tokens,
        };
        let call = adapter.complete(
            &self.inner.client,
            &entry_for_call,
            api_key,
            &provider_request,
        );
        tokio::pin!(call);
        let deadline_sleep = async {
            match request.deadline {
                Some(deadline) => {
                    tokio::time::sleep(deadline.saturating_duration_since(Instant::now())).await
                }
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(deadline_sleep);

        tokio::select! {
            _ = request.cancel.cancelled() => CallOutcome::Cancelled,
            _ = &mut deadline_sleep => CallOutcome::Deadline,
            _ = tokio::time::sleep(Duration::from_secs(timeout_secs.max(1))) => CallOutcome::EntryTimeout,
            result = &mut call => match result {
                Ok(response) => CallOutcome::Success(response),
                Err(err) => CallOutcome::ProviderError(err),
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_ledger(
        &self,
        request: &InferenceRequest,
        candidate: &Candidate,
        key_alias: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
        cost_override: Option<f64>,
        pricing_source: &str,
        status: &str,
        error: Option<&str>,
        served_model: Option<&str>,
        duration_ms: i64,
    ) {
        let requested_model = request
            .constraints
            .pinned_model
            .as_deref()
            .or(request.constraints.requested_model.as_deref())
            .or_else(|| {
                let config_model = candidate.entry.model.trim();
                if !config_model.is_empty() && !config_model.eq_ignore_ascii_case("auto") {
                    Some(config_model)
                } else {
                    None
                }
            });
        self.inner.ledger.record_full_with_ids(
            &request.client,
            &request.user_name,
            &candidate.entry.name,
            &candidate.resolved.id,
            requested_model,
            served_model,
            key_alias,
            prompt_tokens,
            completion_tokens,
            cost_override,
            pricing_source,
            status,
            request.turn_kind.as_str(),
            Some(duration_ms),
            error,
            Some(&request.request_id),
            request.task_id.as_deref(),
            request.run_id.as_deref(),
        );
    }

    fn record_unknown_consumption(
        &self,
        request: &InferenceRequest,
        candidate: &Candidate,
        key_alias: &str,
        detail: &str,
        duration_ms: i64,
    ) {
        self.record_ledger(
            request,
            candidate,
            key_alias,
            candidate.estimated_input_tokens as u64,
            request.constraints.reserved_output() as u64,
            candidate.estimated_cost_usd,
            &candidate.resolved.pricing.pricing_source,
            "unknown_consumption",
            Some(detail),
            None,
            duration_ms,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adapters::ProviderAdapter;
    use crate::config::{generate_sample_config, ModelTierRule, QuotaCapConfig};
    use crate::negotiator::{ModelFetcher, NegotiatedModel, OllamaLiveness};
    use agy_session::models::{ContentPart, Role};
    use async_trait::async_trait;
    use std::path::Path;

    #[derive(Debug, Clone)]
    struct CallRecord {
        entry: String,
        key_alias: Option<String>,
        #[allow(dead_code)]
        model: String,
        message_count: usize,
    }

    struct FakeState {
        calls: Mutex<Vec<CallRecord>>,
        barrier: Option<Arc<tokio::sync::Barrier>>,
        gate: Arc<tokio::sync::Semaphore>,
        gated_entries: HashSet<String>,
        fail_keys: HashSet<String>,
        fail_entries: HashSet<String>,
        dropped_in_flight: AtomicBool,
        cancel_on_fail: Option<CancelToken>,
    }

    impl FakeState {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                barrier: None,
                gate: Arc::new(tokio::sync::Semaphore::new(0)),
                gated_entries: HashSet::new(),
                fail_keys: HashSet::new(),
                fail_entries: HashSet::new(),
                dropped_in_flight: AtomicBool::new(false),
                cancel_on_fail: None,
            })
        }

        fn calls(&self) -> Vec<CallRecord> {
            self.calls.lock().unwrap().clone()
        }
    }

    struct DropGuard {
        state: Arc<FakeState>,
        completed: bool,
    }

    impl Drop for DropGuard {
        fn drop(&mut self) {
            if !self.completed {
                self.state.dropped_in_flight.store(true, Ordering::SeqCst);
            }
        }
    }

    struct FakeAdapter {
        protocol: String,
        state: Arc<FakeState>,
    }

    #[async_trait]
    impl ProviderAdapter for FakeAdapter {
        fn protocol(&self) -> &str {
            &self.protocol
        }

        async fn complete(
            &self,
            _client: &reqwest::Client,
            entry: &PoolEntry,
            api_key: Option<&str>,
            request: &ProviderRequest<'_>,
        ) -> std::result::Result<CompletionResponse, ProviderError> {
            let key_alias = api_key.map(|key| {
                entry
                    .key_aliases
                    .get(key)
                    .cloned()
                    .unwrap_or_else(|| key.to_string())
            });
            self.state.calls.lock().unwrap().push(CallRecord {
                entry: entry.name.clone(),
                key_alias: key_alias.clone(),
                model: request.model.to_string(),
                message_count: request.messages.len(),
            });
            let mut guard = DropGuard {
                state: self.state.clone(),
                completed: false,
            };
            if let Some(barrier) = &self.state.barrier {
                barrier.wait().await;
            }
            if self.state.gated_entries.contains(&entry.name) {
                let permit = self.state.gate.acquire().await.unwrap();
                permit.forget();
            }
            guard.completed = true;
            let fail_key = format!("{}:{}", entry.name, key_alias.as_deref().unwrap_or("local"));
            if self.state.fail_entries.contains(&entry.name)
                || self.state.fail_keys.contains(&fail_key)
            {
                if let Some(cancel) = &self.state.cancel_on_fail {
                    cancel.cancel();
                }
                return Err(ProviderError::RateLimitOrQuota {
                    status: 429,
                    retry_after: Some(60),
                    message: "fake rate limit".to_string(),
                });
            }
            Ok(CompletionResponse {
                content: format!(
                    "ok from {}:{}:{}",
                    entry.name,
                    key_alias.as_deref().unwrap_or("local"),
                    request.model
                ),
                tool_calls: Vec::new(),
                input_tokens: Some(10),
                output_tokens: Some(5),
                served_model: Some(request.model.to_string()),
                rate_limit: None,
            })
        }
    }

    struct FakeFetcher {
        models: HashMap<String, Vec<NegotiatedModel>>,
        ollama_up: bool,
    }

    #[async_trait]
    impl ModelFetcher for FakeFetcher {
        async fn fetch_models(
            &self,
            _client: &reqwest::Client,
            entry: &PoolEntry,
        ) -> Vec<NegotiatedModel> {
            if let Some(models) = self.models.get(&entry.name) {
                return models.clone();
            }
            vec![NegotiatedModel {
                id: format!("{}-model", entry.name),
                provider: entry.name.clone(),
                protocol: entry.protocol.clone(),
                input_cost_per_m: Some(1.0),
                output_cost_per_m: Some(2.0),
                context_length: Some(128_000),
                supports_tools: true,
                supports_vision: true,
                pricing_source: "advertised".to_string(),
            }]
        }

        async fn check_ollama_liveness(&self, base_url: &str) -> OllamaLiveness {
            OllamaLiveness {
                up: self.ollama_up,
                base_url: base_url.to_string(),
                models: if self.ollama_up {
                    vec!["llama3.1:8b".to_string()]
                } else {
                    Vec::new()
                },
                checked_at_unix: 0,
            }
        }
    }

    fn test_entry(name: &str, protocol: &str, priority: u32, keys: &[&str]) -> PoolEntry {
        let mut entry = generate_sample_config().pool.into_iter().next().unwrap();
        entry.name = name.to_string();
        entry.protocol = protocol.to_string();
        entry.base_url = "http://localhost".to_string();
        entry.api_key = None;
        entry.api_keys = keys.iter().map(|key| format!("{}-value", key)).collect();
        entry.api_key_env = None;
        entry.api_key_envs = Vec::new();
        entry.key_aliases = keys
            .iter()
            .map(|key| (format!("{}-value", key), key.to_string()))
            .collect();
        entry.model = String::new();
        entry.priority = priority;
        entry.capability_tier = None;
        entry.max_concurrent = None;
        entry.max_concurrent_per_key = None;
        entry.model_tiers = Vec::new();
        entry
    }

    fn test_config(pool: Vec<PoolEntry>) -> RouterConfig {
        let mut config = RouterConfig {
            routing: crate::config::RoutingConfig::default(),
            pool,
            local_classifier: None,
            quotas: HashMap::new(),
            quotas_from_file: HashSet::new(),
        };
        config.routing.ollama_first = false;
        config
    }

    fn test_service(
        config: RouterConfig,
        state: Arc<FakeState>,
        models: HashMap<String, Vec<NegotiatedModel>>,
    ) -> RouterService {
        test_service_ollama(config, state, models, true)
    }

    fn test_service_ollama(
        config: RouterConfig,
        state: Arc<FakeState>,
        models: HashMap<String, Vec<NegotiatedModel>>,
        ollama_up: bool,
    ) -> RouterService {
        let adapters = AdapterRegistry::new()
            .with_adapter(Arc::new(FakeAdapter {
                protocol: "fake".to_string(),
                state: state.clone(),
            }))
            .with_adapter(Arc::new(FakeAdapter {
                protocol: "ollama".to_string(),
                state: state.clone(),
            }))
            .with_adapter(Arc::new(FakeAdapter {
                protocol: "anthropic".to_string(),
                state,
            }));
        RouterService::builder(config)
            .ledger(Ledger::open(Some(Path::new(":memory:"))).unwrap())
            .negotiator(ModelNegotiator::with_fetcher(Arc::new(FakeFetcher {
                models,
                ollama_up,
            })))
            .adapters(adapters)
            .state_json_path(None)
            .build()
            .unwrap()
    }

    fn user_message(content: &str) -> CanonicalMessage {
        CanonicalMessage {
            id: "msg-1".to_string(),
            role: Role::User,
            content: content.to_string(),
            parts: Vec::new(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            timestamp: Utc::now().to_rfc3339(),
            provider_entry: None,
        }
    }

    fn test_request() -> InferenceRequest {
        InferenceRequest::new("test", "", vec![user_message("hi")])
    }

    async fn wait_for_calls(state: &FakeState, count: usize) {
        for _ in 0..500 {
            if state.calls().len() >= count {
                return;
            }
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        panic!(
            "timed out waiting for {} provider calls; saw {:?}",
            count,
            state.calls()
        );
    }

    #[tokio::test]
    async fn s0_01_overlap_barrier() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state).unwrap().barrier = Some(Arc::new(tokio::sync::Barrier::new(2)));
        let service = test_service(
            test_config(vec![test_entry("entry-a", "fake", 10, &["key-a", "key-b"])]),
            state.clone(),
            HashMap::new(),
        );
        let first = {
            let service = service.clone();
            tokio::spawn(async move { service.infer(test_request()).await })
        };
        let second = {
            let service = service.clone();
            tokio::spawn(async move { service.infer(test_request()).await })
        };
        let (first, second) = tokio::time::timeout(Duration::from_secs(5), async {
            (first.await.unwrap(), second.await.unwrap())
        })
        .await
        .unwrap();
        assert!(first.is_ok());
        assert!(second.is_ok());
        assert_eq!(state.calls().len(), 2);
    }

    #[tokio::test]
    async fn s0_02_no_head_of_line_block_and_s0_09_pin() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .gated_entries
            .insert("entry-a".to_string());
        let mut entry_a = test_entry("entry-a", "fake", 10, &["key-a"]);
        entry_a.max_concurrent = Some(1);
        let service = test_service(
            test_config(vec![entry_a, test_entry("entry-b", "fake", 20, &["key-b"])]),
            state.clone(),
            HashMap::new(),
        );

        let pinned = {
            let service = service.clone();
            tokio::spawn(async move {
                let mut request = test_request();
                request.constraints.pinned_entry = Some("entry-a".to_string());
                service.infer(request).await
            })
        };
        wait_for_calls(&state, 1).await;

        // Unpinned request proceeds on entry-b while entry-a is saturated.
        let unpinned = tokio::time::timeout(Duration::from_secs(5), service.infer(test_request()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(unpinned.provider_entry, "entry-b");

        state.gate.add_permits(1);
        let pinned = pinned.await.unwrap().unwrap();
        assert_eq!(pinned.provider_entry, "entry-a");
    }

    #[tokio::test]
    async fn s0_03_key_distribution() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state).unwrap().barrier = Some(Arc::new(tokio::sync::Barrier::new(4)));
        let mut entry = test_entry("entry-a", "fake", 10, &["key-a", "key-b"]);
        entry.max_concurrent = Some(4);
        entry.max_concurrent_per_key = Some(2);
        let service = test_service(test_config(vec![entry]), state.clone(), HashMap::new());

        let mut handles = Vec::new();
        for _ in 0..4 {
            let service = service.clone();
            handles.push(tokio::spawn(
                async move { service.infer(test_request()).await },
            ));
        }
        for handle in handles {
            assert!(handle.await.unwrap().is_ok());
        }
        let calls = state.calls();
        assert_eq!(calls.len(), 4);
        assert_eq!(
            calls
                .iter()
                .filter(|c| c.key_alias.as_deref() == Some("key-a"))
                .count(),
            2
        );
        assert_eq!(
            calls
                .iter()
                .filter(|c| c.key_alias.as_deref() == Some("key-b"))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn s0_04_ollama_bottleneck_cloud_proceeds() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .gated_entries
            .insert("local-ollama".to_string());
        let mut ollama = test_entry("local-ollama", "ollama", 10, &[]);
        ollama.model = "llama3.1:8b".to_string();
        // max_concurrent omitted: ollama default must be 1.
        let service = test_service(
            test_config(vec![ollama, test_entry("entry-b", "fake", 20, &["key-b"])]),
            state.clone(),
            HashMap::new(),
        );

        let first_local = {
            let service = service.clone();
            tokio::spawn(async move {
                let mut request = test_request();
                request.constraints.pinned_entry = Some("local-ollama".to_string());
                service.infer(request).await
            })
        };
        wait_for_calls(&state, 1).await;
        let second_local = {
            let service = service.clone();
            tokio::spawn(async move {
                let mut request = test_request();
                request.constraints.pinned_entry = Some("local-ollama".to_string());
                service.infer(request).await
            })
        };
        let cloud = {
            let service = service.clone();
            tokio::spawn(async move {
                let mut request = test_request();
                request.constraints.pinned_entry = Some("entry-b".to_string());
                service.infer(request).await
            })
        };
        let cloud = cloud.await.unwrap().unwrap();
        assert_eq!(cloud.provider_entry, "entry-b");
        // Second local call still has not started.
        assert_eq!(
            state
                .calls()
                .iter()
                .filter(|c| c.entry == "local-ollama")
                .count(),
            1
        );
        state.gate.add_permits(1);
        assert!(first_local.await.unwrap().is_ok());
        wait_for_calls(&state, 3).await;
        state.gate.add_permits(1);
        assert!(second_local.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn s0_05_quota_reservation_request_cap() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .gated_entries
            .insert("entry-a".to_string());
        let mut config = test_config(vec![
            test_entry("entry-a", "fake", 10, &["key-a"]),
            test_entry("entry-b", "fake", 20, &["key-b"]),
        ]);
        config.quotas.insert(
            "entry-a".to_string(),
            QuotaCapConfig {
                daily_tokens: 0,
                daily_requests: 1,
                monthly_tokens: 0,
            },
        );
        config.quotas_from_file.insert("entry-a".to_string());
        let service = test_service(config, state.clone(), HashMap::new());

        let first = {
            let service = service.clone();
            tokio::spawn(async move {
                let mut request = test_request();
                request.constraints.pinned_entry = Some("entry-a".to_string());
                service.infer(request).await
            })
        };
        wait_for_calls(&state, 1).await;

        // Active reservation blocks a second entry-a call; unpinned
        // request uses entry-b instead of oversubscribing.
        let unpinned = service.infer(test_request()).await.unwrap();
        assert_eq!(unpinned.provider_entry, "entry-b");
        assert_eq!(
            state
                .calls()
                .iter()
                .filter(|c| c.entry == "entry-a")
                .count(),
            1
        );

        let second_pinned = {
            let service = service.clone();
            tokio::spawn(async move {
                let mut request = test_request();
                request.constraints.pinned_entry = Some("entry-a".to_string());
                service.infer(request).await
            })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            state
                .calls()
                .iter()
                .filter(|c| c.entry == "entry-a")
                .count(),
            1
        );
        state.gate.add_permits(1);
        assert!(first.await.unwrap().is_ok());
        // Settlement consumed the one daily request; second pinned fails
        // honestly instead of making another provider call.
        let second = second_pinned.await.unwrap();
        assert!(second.is_err());
        assert_eq!(
            state
                .calls()
                .iter()
                .filter(|c| c.entry == "entry-a")
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn s0_05_quota_reservation_token_cap() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .gated_entries
            .insert("entry-a".to_string());
        let mut config = test_config(vec![test_entry("entry-a", "fake", 10, &["key-a"])]);
        config.quotas.insert(
            "entry-a".to_string(),
            QuotaCapConfig {
                daily_tokens: 15,
                daily_requests: 0,
                monthly_tokens: 0,
            },
        );
        config.quotas_from_file.insert("entry-a".to_string());
        let service = test_service(config, state.clone(), HashMap::new());

        let make_request = || {
            let mut request = test_request();
            request.constraints.pinned_entry = Some("entry-a".to_string());
            request.constraints.reserved_output_tokens = Some(10);
            request
        };
        let first = {
            let service = service.clone();
            tokio::spawn(async move { service.infer(make_request()).await })
        };
        wait_for_calls(&state, 1).await;
        let second = {
            let service = service.clone();
            tokio::spawn(async move { service.infer(make_request()).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(state.calls().len(), 1);
        state.gate.add_permits(1);
        assert!(first.await.unwrap().is_ok());
        assert!(second.await.unwrap().is_err());
        assert_eq!(state.calls().len(), 1);
    }

    #[tokio::test]
    async fn s0_06_key_failover_and_s0_07_entry_failover() {
        // Key failover.
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .fail_keys
            .insert("entry-a:key-a".to_string());
        let service = test_service(
            test_config(vec![test_entry("entry-a", "fake", 10, &["key-a", "key-b"])]),
            state.clone(),
            HashMap::new(),
        );
        let routed = service.infer(test_request()).await.unwrap();
        assert_eq!(routed.key_alias, "key-b");
        assert!(routed
            .attempts
            .iter()
            .any(|a| a.outcome == AttemptOutcome::RateLimited));
        assert!(routed
            .attempts
            .iter()
            .any(|a| a.outcome == AttemptOutcome::Succeeded));
        assert!(service.ledger().is_key_cooling_down("entry-a", "key-a"));
        assert_eq!(
            service
                .ledger()
                .quota_snapshot("entry-a")
                .daily_requests_used,
            2
        );

        // Entry failover.
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .fail_entries
            .insert("entry-a".to_string());
        let service = test_service(
            test_config(vec![
                test_entry("entry-a", "fake", 10, &["key-a"]),
                test_entry("entry-b", "fake", 20, &["key-b"]),
            ]),
            state,
            HashMap::new(),
        );
        let routed = service.infer(test_request()).await.unwrap();
        assert_eq!(routed.provider_entry, "entry-b");
        assert!(service
            .ledger()
            .provider_health("entry-a")
            .unwrap()
            .cooldown_until_unix
            .is_some());
    }

    #[tokio::test]
    async fn s0_08_capability_routing() {
        let model =
            |entry: &str, tools: bool, vision: bool, context: usize, pricing: Option<f64>| {
                NegotiatedModel {
                    id: format!("{}-model", entry),
                    provider: entry.to_string(),
                    protocol: "fake".to_string(),
                    input_cost_per_m: pricing,
                    output_cost_per_m: pricing,
                    context_length: Some(context),
                    supports_tools: tools,
                    supports_vision: vision,
                    pricing_source: if pricing.is_some() {
                        "advertised".to_string()
                    } else {
                        "unknown".to_string()
                    },
                }
            };
        let mut models = HashMap::new();
        models.insert(
            "tier-entry".to_string(),
            vec![model("tier-entry", true, true, 128_000, Some(1.0))],
        );
        models.insert(
            "tool-entry".to_string(),
            vec![model("tool-entry", false, true, 128_000, Some(1.0))],
        );
        models.insert(
            "vision-entry".to_string(),
            vec![model("vision-entry", true, false, 128_000, Some(1.0))],
        );
        models.insert(
            "context-entry".to_string(),
            vec![model("context-entry", true, true, 1_000, Some(1.0))],
        );
        models.insert(
            "cost-entry".to_string(),
            vec![model("cost-entry", true, true, 128_000, None)],
        );
        models.insert(
            "anthropic-entry".to_string(),
            vec![model("anthropic-entry", true, true, 128_000, Some(1.0))],
        );
        models.insert(
            "good-entry".to_string(),
            vec![model("good-entry", true, true, 128_000, Some(1.0))],
        );

        let mut tier_entry = test_entry("tier-entry", "fake", 10, &["key-a"]);
        tier_entry.capability_tier = Some(CapabilityTier::Weak);
        let service = test_service(
            test_config(vec![
                tier_entry,
                test_entry("tool-entry", "fake", 11, &["key-a"]),
                test_entry("vision-entry", "fake", 12, &["key-a"]),
                test_entry("context-entry", "fake", 13, &["key-a"]),
                test_entry("cost-entry", "fake", 14, &["key-a"]),
                test_entry("anthropic-entry", "anthropic", 15, &["key-a"]),
                test_entry("good-entry", "fake", 16, &["key-a"]),
            ]),
            FakeState::new(),
            models,
        );

        let mut message = user_message("look");
        message.parts = vec![ContentPart::ImageUrl {
            url: "data:image/png;base64,AAAA".to_string(),
        }];
        let mut request = InferenceRequest::new("test", "", vec![message]);
        request.constraints.minimum_tier = Some(CapabilityTier::Standard);
        request.constraints.requires_tools = true;
        request.constraints.requires_vision = true;
        request.constraints.minimum_context_tokens = Some(32_000);
        request.constraints.max_estimated_cost_usd = Some(1.0);
        let routed = service.infer(request).await.unwrap();
        assert_eq!(routed.provider_entry, "good-entry");
        let details: Vec<String> = routed
            .attempts
            .iter()
            .map(|a| format!("{} {}", a.provider_entry, a.detail))
            .collect();
        let joined = details.join("\n");
        assert!(
            joined.contains("tier-entry") && joined.contains("tier"),
            "{}",
            joined
        );
        assert!(
            joined.contains("tool-entry") && joined.contains("tool"),
            "{}",
            joined
        );
        assert!(
            joined.contains("vision-entry") && joined.contains("vision"),
            "{}",
            joined
        );
        assert!(
            joined.contains("context-entry") && joined.contains("context"),
            "{}",
            joined
        );
        assert!(
            joined.contains("cost-entry") && joined.contains("pricing unknown"),
            "{}",
            joined
        );
    }

    #[tokio::test]
    async fn s0_10_cancellation_releases_and_records_unknown() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .gated_entries
            .insert("entry-a".to_string());
        let mut entry = test_entry("entry-a", "fake", 10, &["key-a"]);
        entry.max_concurrent = Some(1);
        let service = test_service(test_config(vec![entry]), state.clone(), HashMap::new());

        let cancel = CancelToken::new();
        let task = {
            let service = service.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let mut request = test_request();
                request.cancel = cancel;
                request.constraints.reserved_output_tokens = Some(100);
                service.infer(request).await
            })
        };
        wait_for_calls(&state, 1).await;
        cancel.cancel();
        let err = task.await.unwrap().unwrap_err();
        assert!(err.cancelled);
        assert!(state.dropped_in_flight.load(Ordering::SeqCst));
        assert!(
            service.ledger().quota_snapshot("entry-a").daily_tokens_used >= 100,
            "unknown consumption must be recorded"
        );

        // Permit/reservation released: next call proceeds.
        state.gate.add_permits(1);
        let routed = service.infer(test_request()).await.unwrap();
        assert_eq!(routed.provider_entry, "entry-a");
    }

    #[tokio::test]
    async fn s0_11_deadline_while_waiting() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .gated_entries
            .insert("entry-a".to_string());
        let mut config = test_config(vec![test_entry("entry-a", "fake", 10, &["key-a"])]);
        config.routing.concurrency.global = 1;
        let service = test_service(config, state.clone(), HashMap::new());

        let first = {
            let service = service.clone();
            tokio::spawn(async move { service.infer(test_request()).await })
        };
        wait_for_calls(&state, 1).await;
        let mut second_request = test_request();
        second_request.deadline = Some(Instant::now() + Duration::from_millis(150));
        let err = service.infer(second_request).await.unwrap_err();
        assert!(err.timed_out, "{:?}", err);
        assert_eq!(state.calls().len(), 1);
        state.gate.add_permits(1);
        assert!(first.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn admission_priority_and_aging() {
        assert_eq!(
            InferencePriority::Background.effective(Duration::from_secs(61)),
            InferencePriority::Dev
        );
        assert_eq!(
            InferencePriority::Background.effective(Duration::from_secs(181)),
            InferencePriority::Interactive
        );
        assert_eq!(
            InferencePriority::Dev.effective(Duration::from_secs(121)),
            InferencePriority::Interactive
        );

        let gate = Arc::new(AdmissionGate::new(1));
        let cancel = CancelToken::new();
        let first = gate
            .acquire(
                InferencePriority::Dev,
                Instant::now(),
                Instant::now() + Duration::from_secs(10),
                None,
                &cancel,
            )
            .await
            .unwrap();
        let order = Arc::new(Mutex::new(Vec::new()));
        let background = {
            let gate = gate.clone();
            let order = order.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let _permit = gate
                    .acquire(
                        InferencePriority::Background,
                        Instant::now(),
                        Instant::now() + Duration::from_secs(10),
                        None,
                        &cancel,
                    )
                    .await
                    .unwrap();
                order.lock().unwrap().push("background");
                tokio::time::sleep(Duration::from_millis(20)).await;
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let interactive = {
            let gate = gate.clone();
            let order = order.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let _permit = gate
                    .acquire(
                        InferencePriority::Interactive,
                        Instant::now(),
                        Instant::now() + Duration::from_secs(10),
                        None,
                        &cancel,
                    )
                    .await
                    .unwrap();
                order.lock().unwrap().push("interactive");
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(first);
        interactive.await.unwrap();
        background.await.unwrap();
        assert_eq!(
            order.lock().unwrap().clone(),
            vec!["interactive", "background"]
        );
    }

    #[tokio::test]
    async fn unknown_protocol_fails_named() {
        let config = test_config(vec![test_entry("mystery-entry", "mystery", 10, &["key-a"])]);
        let err = RouterService::try_new(config).unwrap_err();
        let message = format!("{:#}", err);
        assert!(message.contains("mystery-entry"), "{}", message);
        assert!(message.contains("mystery"), "{}", message);
    }

    #[tokio::test]
    async fn deterministic_ranking_priority_then_cost() {
        let priced = |entry: &str, price: f64| {
            vec![NegotiatedModel {
                id: format!("{}-model", entry),
                provider: entry.to_string(),
                protocol: "fake".to_string(),
                input_cost_per_m: Some(price),
                output_cost_per_m: Some(price),
                context_length: Some(128_000),
                supports_tools: true,
                supports_vision: true,
                pricing_source: "advertised".to_string(),
            }]
        };
        let mut models = HashMap::new();
        models.insert("cheap-entry".to_string(), priced("cheap-entry", 0.1));
        models.insert("pricey-entry".to_string(), priced("pricey-entry", 10.0));

        // Same priority: cheaper wins.
        let service = test_service(
            test_config(vec![
                test_entry("pricey-entry", "fake", 10, &["key-a"]),
                test_entry("cheap-entry", "fake", 10, &["key-a"]),
            ]),
            FakeState::new(),
            models.clone(),
        );
        assert_eq!(
            service.infer(test_request()).await.unwrap().provider_entry,
            "cheap-entry"
        );

        // Higher configured priority (lower number) beats cost.
        let service = test_service(
            test_config(vec![
                test_entry("pricey-entry", "fake", 10, &["key-a"]),
                test_entry("cheap-entry", "fake", 20, &["key-a"]),
            ]),
            FakeState::new(),
            models,
        );
        assert_eq!(
            service.infer(test_request()).await.unwrap().provider_entry,
            "pricey-entry"
        );
    }

    #[tokio::test]
    async fn derived_compaction_does_not_mutate_caller_messages() {
        let mut models = HashMap::new();
        models.insert(
            "entry-a".to_string(),
            vec![NegotiatedModel {
                id: "entry-a-model".to_string(),
                provider: "entry-a".to_string(),
                protocol: "fake".to_string(),
                input_cost_per_m: Some(1.0),
                output_cost_per_m: Some(1.0),
                context_length: Some(2_000),
                supports_tools: true,
                supports_vision: false,
                pricing_source: "advertised".to_string(),
            }],
        );
        let state = FakeState::new();
        let service = test_service(
            test_config(vec![test_entry("entry-a", "fake", 10, &["key-a"])]),
            state.clone(),
            models,
        );
        let messages: Vec<CanonicalMessage> = (0..30)
            .map(|i| {
                let mut message = user_message(&"x".repeat(300));
                message.id = format!("msg-{}", i);
                message.role = if i % 2 == 0 {
                    Role::User
                } else {
                    Role::Assistant
                };
                message
            })
            .collect();
        let original = messages.clone();
        let mut request = InferenceRequest::new("test", "", messages);
        request.constraints.reserved_output_tokens = Some(100);
        let routed = service.infer(request).await.unwrap();
        assert!(routed.compaction.is_some());
        assert_eq!(original.len(), 30);
        assert!(state.calls()[0].message_count < 30);
    }

    #[tokio::test]
    async fn max_attempts_bounds_failover() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .fail_entries
            .insert("entry-a".to_string());
        Arc::get_mut(&mut state)
            .unwrap()
            .fail_entries
            .insert("entry-b".to_string());
        let service = test_service(
            test_config(vec![
                test_entry("entry-a", "fake", 10, &["key-a", "key-b"]),
                test_entry("entry-b", "fake", 20, &["key-c"]),
            ]),
            state.clone(),
            HashMap::new(),
        );
        let mut request = test_request();
        request.constraints.max_attempts = Some(2);
        let err = service.infer(request).await.unwrap_err();
        assert!(err.message.contains("max attempts"), "{}", err.message);
        assert_eq!(state.calls().len(), 2);
    }

    #[tokio::test]
    async fn stateless_pin_does_not_pin_dev_routing() {
        let service = test_service(
            test_config(vec![
                test_entry("entry-a", "fake", 20, &["key-a"]),
                test_entry("entry-b", "fake", 10, &["key-b"]),
            ]),
            FakeState::new(),
            HashMap::new(),
        );
        service.set_stateless_pin(Some("entry-a".to_string()));
        let chat = service
            .complete_stateless_chat(
                None,
                "",
                vec![user_message("hi")],
                Vec::new(),
                "test",
                "local",
                None,
            )
            .await
            .unwrap();
        assert_eq!(chat.provider_entry, "entry-a");
        // Dev/agent routing ignores the stateless pin.
        let routed = service.infer(test_request()).await.unwrap();
        assert_eq!(routed.provider_entry, "entry-b");
        // Known requested model resolves to its entry and echoes served.
        let chat = service
            .complete_stateless_chat(
                Some("entry-b-model"),
                "",
                vec![user_message("hi")],
                Vec::new(),
                "test",
                "local",
                None,
            )
            .await
            .unwrap();
        assert_eq!(chat.provider_entry, "entry-b");
        assert_eq!(chat.model, "entry-b-model");
    }

    #[tokio::test]
    async fn explicit_model_bypasses_tier_and_unknown_cost_can_be_allowed() {
        let mut entry = test_entry("entry-a", "fake", 10, &["key-a"]);
        entry.capability_tier = Some(CapabilityTier::Weak);
        entry.model = "entry-a-model".to_string();
        let mut models = HashMap::new();
        models.insert(
            "entry-a".to_string(),
            vec![NegotiatedModel {
                id: "entry-a-model".to_string(),
                provider: "entry-a".to_string(),
                protocol: "fake".to_string(),
                input_cost_per_m: None,
                output_cost_per_m: None,
                context_length: Some(128_000),
                supports_tools: true,
                supports_vision: true,
                pricing_source: "unknown".to_string(),
            }],
        );
        let service = test_service(test_config(vec![entry]), FakeState::new(), models);
        let mut request = test_request();
        // Caller-explicit model: this, not the config-exact model, is
        // what bypasses minimum_tier.
        request.constraints.pinned_model = Some("entry-a-model".to_string());
        request.constraints.minimum_tier = Some(CapabilityTier::Strong);
        request.constraints.max_estimated_cost_usd = Some(1.0);
        request.constraints.allow_unknown_cost = true;
        let routed = service.infer(request).await.unwrap();
        assert!(routed.attempts.iter().any(|a| a.tier_bypassed));
    }

    #[tokio::test]
    async fn entry_timeout_records_unknown_and_fails_over() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .gated_entries
            .insert("entry-a".to_string());
        let mut entry_a = test_entry("entry-a", "fake", 10, &["key-a"]);
        entry_a.model = "entry-a-model".to_string();
        entry_a.explicit_timeout_secs = Some(1);
        let service = test_service(
            test_config(vec![entry_a, test_entry("entry-b", "fake", 20, &["key-b"])]),
            state.clone(),
            HashMap::new(),
        );
        let mut request = test_request();
        request.constraints.reserved_output_tokens = Some(100);
        let routed = service.infer(request).await.unwrap();
        assert_eq!(routed.provider_entry, "entry-b");
        assert!(routed
            .attempts
            .iter()
            .any(|a| a.outcome == AttemptOutcome::Timeout));
        assert!(
            service.ledger().quota_snapshot("entry-a").daily_tokens_used >= 100,
            "entry timeout must record unknown consumption"
        );
        assert!(state.dropped_in_flight.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn queue_timeout_waiting_for_concurrency() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .gated_entries
            .insert("entry-a".to_string());
        let mut config = test_config(vec![test_entry("entry-a", "fake", 10, &["key-a"])]);
        config.routing.concurrency.global = 1;
        config.routing.concurrency.queue_timeout_secs = 1;
        let service = test_service(config, state.clone(), HashMap::new());
        let first = {
            let service = service.clone();
            tokio::spawn(async move { service.infer(test_request()).await })
        };
        wait_for_calls(&state, 1).await;
        let err = service.infer(test_request()).await.unwrap_err();
        assert!(err.timed_out, "{:?}", err);
        assert_eq!(state.calls().len(), 1);
        state.gate.add_permits(1);
        assert!(first.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn requested_text_model_dropped_for_image_request() {
        let mut models = HashMap::new();
        models.insert(
            "entry-a".to_string(),
            vec![
                NegotiatedModel {
                    id: "text-model".to_string(),
                    provider: "entry-a".to_string(),
                    protocol: "fake".to_string(),
                    input_cost_per_m: Some(0.1),
                    output_cost_per_m: Some(0.1),
                    context_length: Some(128_000),
                    supports_tools: true,
                    supports_vision: false,
                    pricing_source: "advertised".to_string(),
                },
                NegotiatedModel {
                    id: "vision-model".to_string(),
                    provider: "entry-a".to_string(),
                    protocol: "fake".to_string(),
                    input_cost_per_m: Some(1.0),
                    output_cost_per_m: Some(1.0),
                    context_length: Some(128_000),
                    supports_tools: true,
                    supports_vision: true,
                    pricing_source: "advertised".to_string(),
                },
            ],
        );
        let service = test_service(
            test_config(vec![test_entry("entry-a", "fake", 10, &["key-a"])]),
            FakeState::new(),
            models,
        );
        let mut message = user_message("look");
        message.parts = vec![ContentPart::ImageUrl {
            url: "data:image/png;base64,AAAA".to_string(),
        }];
        let mut request = InferenceRequest::new("test", "", vec![message]);
        request.constraints.requested_model = Some("text-model".to_string());
        let routed = service.infer(request).await.unwrap();
        assert_eq!(routed.model, "vision-model");
    }

    #[test]
    fn model_tier_rules_apply() {
        let mut entry = test_entry("entry-a", "fake", 10, &["key-a"]);
        entry.model_tiers = vec![ModelTierRule {
            prefix: "big-".to_string(),
            tier: CapabilityTier::Strong,
        }];
        assert_eq!(
            entry.capability_tier_for_model("big-model"),
            CapabilityTier::Strong
        );
        assert_eq!(
            entry.capability_tier_for_model("small-model"),
            CapabilityTier::Standard
        );
    }

    #[tokio::test]
    async fn dropped_admission_waiter_does_not_wedge_gate() {
        let gate = Arc::new(AdmissionGate::new(1));
        let cancel = CancelToken::new();
        let first = gate
            .acquire(
                InferencePriority::Dev,
                Instant::now(),
                Instant::now() + Duration::from_secs(10),
                None,
                &cancel,
            )
            .await
            .unwrap();

        // Queue a waiter, then drop its future (client disconnect).
        let queued = {
            let gate = gate.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                gate.acquire(
                    InferencePriority::Background,
                    Instant::now(),
                    Instant::now() + Duration::from_secs(60),
                    None,
                    &cancel,
                )
                .await
            })
        };
        for _ in 0..500 {
            if gate.state.lock().unwrap().waiters.len() == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(gate.state.lock().unwrap().waiters.len(), 1);
        queued.abort();
        let _ = queued.await;
        assert!(
            gate.state.lock().unwrap().waiters.is_empty(),
            "dropped waiter must be reaped by the drop guard"
        );

        drop(first);
        // Admission still works immediately; no ghost blocks the queue.
        let permit = tokio::time::timeout(
            Duration::from_secs(2),
            gate.acquire(
                InferencePriority::Dev,
                Instant::now(),
                Instant::now() + Duration::from_secs(10),
                None,
                &cancel,
            ),
        )
        .await
        .expect("admission wedged by ghost waiter")
        .unwrap();
        drop(permit);
    }

    #[tokio::test]
    async fn capacity_wait_polls_instead_of_sleeping_full_window() {
        // No release notification ever arrives (the lost-wakeup shape:
        // permit freed between busy check and wait registration). The
        // poll cap must return for a capacity recheck long before the
        // queue deadline.
        let service = test_service(
            test_config(vec![test_entry("entry-a", "fake", 10, &["key-a"])]),
            FakeState::new(),
            HashMap::new(),
        );
        let request = test_request();
        let started = Instant::now();
        let proceed = tokio::time::timeout(
            Duration::from_secs(5),
            service.wait_for_capacity(&request, Instant::now() + Duration::from_secs(60)),
        )
        .await
        .expect("capacity wait slept past the poll cap");
        assert!(proceed);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn legacy_protocol_aliases_normalize_to_openai() {
        for alias in [
            "cloudflare",
            "groq",
            "openrouter",
            "mistral",
            "cerebras",
            "cohere",
            "nvidia",
            "Cloudflare",
            " OpenAI ",
        ] {
            let config = test_config(vec![test_entry("entry-a", alias, 10, &["key-a"])]);
            let service = RouterService::builder(config)
                .ledger(Ledger::open(Some(Path::new(":memory:"))).unwrap())
                .state_json_path(None)
                .build()
                .unwrap_or_else(|err| panic!("alias {alias:?} must start: {err:#}"));
            assert_eq!(
                service.config().pool[0].protocol,
                "openai",
                "alias {alias:?}"
            );
        }
        // True unknowns still fail named.
        let config = test_config(vec![test_entry("entry-a", "mystery", 10, &["key-a"])]);
        let err = RouterService::builder(config)
            .ledger(Ledger::open(Some(Path::new(":memory:"))).unwrap())
            .state_json_path(None)
            .build()
            .unwrap_err();
        assert!(err.to_string().contains("mystery"), "{err:#}");
    }

    #[tokio::test]
    async fn dead_ollama_config_exact_model_fails_over_without_call() {
        let state = FakeState::new();
        let mut ollama = test_entry("local-ollama", "ollama", 10, &[]);
        ollama.model = "llama3.1:8b".to_string();
        let mut config = test_config(vec![ollama, test_entry("entry-b", "fake", 20, &["key-b"])]);
        config.routing.ollama_first = true;
        let service = test_service_ollama(config, state.clone(), HashMap::new(), false);

        let routed = tokio::time::timeout(Duration::from_secs(5), service.infer(test_request()))
            .await
            .expect("dead ollama must not eat the explicit-model timeout")
            .unwrap();
        assert_eq!(routed.provider_entry, "entry-b");
        assert!(
            state.calls().iter().all(|c| c.entry != "local-ollama"),
            "dead ollama must not be called: {:?}",
            state.calls()
        );
        assert!(
            routed.attempts.iter().any(|a| a.detail.contains("is down")),
            "skip reason must name ollama down: {:?}",
            routed.attempts
        );
    }

    #[tokio::test]
    async fn config_exact_model_does_not_bypass_minimum_tier() {
        let mut weak = test_entry("weak-entry", "fake", 10, &["key-a"]);
        weak.capability_tier = Some(CapabilityTier::Weak);
        weak.model = "weak-entry-model".to_string();
        let mut strong = test_entry("strong-entry", "fake", 20, &["key-b"]);
        strong.capability_tier = Some(CapabilityTier::Strong);
        let service = test_service(
            test_config(vec![weak, strong]),
            FakeState::new(),
            HashMap::new(),
        );
        let mut request = test_request();
        request.constraints.minimum_tier = Some(CapabilityTier::Strong);
        let routed = service.infer(request).await.unwrap();
        assert_eq!(routed.provider_entry, "strong-entry");
        assert!(!routed.attempts.iter().any(|a| a.tier_bypassed));
    }

    #[tokio::test]
    async fn read_only_build_does_not_import_or_rename_state_json() {
        let dir = std::env::temp_dir().join(format!(
            "harness-read-only-{}-{}",
            std::process::id(),
            Utc::now().timestamp_millis()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state.json");
        std::fs::write(
            &state_path,
            r#"{"entries":{"groq":{"cooldown_until_unix":9999999999,"consecutive_failures":2,"last_error":"old","last_status":429}},"keys":{}}"#,
        )
        .unwrap();
        let ledger = Ledger::open(Some(Path::new(":memory:"))).unwrap();
        let _service = RouterService::builder(test_config(vec![test_entry(
            "entry-a",
            "fake",
            10,
            &["key-a"],
        )]))
        .ledger(ledger.clone())
        .adapters(AdapterRegistry::new().with_adapter(Arc::new(FakeAdapter {
            protocol: "fake".to_string(),
            state: FakeState::new(),
        })))
        .state_json_path(Some(state_path.clone()))
        .read_only(true)
        .build()
        .unwrap();
        assert!(
            state_path.exists(),
            "read-only build must not rename state.json"
        );
        assert!(
            ledger.provider_health("groq").is_none(),
            "read-only build must not import health"
        );
        assert!(!ledger.legacy_state_imported());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn busy_attempts_deduped_across_capacity_polls() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .gated_entries
            .insert("entry-a".to_string());
        let mut entry = test_entry("entry-a", "fake", 10, &["key-a"]);
        entry.max_concurrent = Some(1);
        let mut config = test_config(vec![entry]);
        config.routing.concurrency.queue_timeout_secs = 1;
        let service = test_service(config, state.clone(), HashMap::new());

        let first = {
            let service = service.clone();
            tokio::spawn(async move {
                let mut request = test_request();
                request.constraints.pinned_entry = Some("entry-a".to_string());
                service.infer(request).await
            })
        };
        wait_for_calls(&state, 1).await;

        // Waits the full queue window, polling capacity every 250ms;
        // the busy attempt must be recorded once, not once per poll.
        let mut second_request = test_request();
        second_request.constraints.pinned_entry = Some("entry-a".to_string());
        let second = service.infer(second_request).await.unwrap_err();
        assert!(second.timed_out);
        let busy: Vec<_> = second
            .attempts
            .iter()
            .filter(|a| a.outcome == AttemptOutcome::ConcurrencyBusy)
            .collect();
        assert_eq!(busy.len(), 1, "busy attempts: {:?}", second.attempts);
        assert_eq!(busy[0].event_kind, "concurrency_busy");

        state.gate.add_permits(1);
        assert!(first.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn quota_attempts_deduped_across_capacity_polls() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .gated_entries
            .insert("entry-a".to_string());
        let mut config = test_config(vec![test_entry("entry-a", "fake", 10, &["key-a"])]);
        config.routing.concurrency.queue_timeout_secs = 1;
        config.quotas.insert(
            "entry-a".to_string(),
            QuotaCapConfig {
                daily_tokens: 0,
                daily_requests: 1,
                monthly_tokens: 0,
            },
        );
        config.quotas_from_file.insert("entry-a".to_string());
        let service = test_service(config, state.clone(), HashMap::new());

        let first = {
            let service = service.clone();
            tokio::spawn(async move {
                let mut request = test_request();
                request.constraints.pinned_entry = Some("entry-a".to_string());
                service.infer(request).await
            })
        };
        wait_for_calls(&state, 1).await;

        let mut second_request = test_request();
        second_request.constraints.pinned_entry = Some("entry-a".to_string());
        let second = service.infer(second_request).await.unwrap_err();
        assert!(second.timed_out);
        let quota: Vec<_> = second
            .attempts
            .iter()
            .filter(|a| a.outcome == AttemptOutcome::QuotaExhausted)
            .collect();
        assert_eq!(quota.len(), 1, "quota attempts: {:?}", second.attempts);

        state.gate.add_permits(1);
        assert!(first.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn provider_event_vocabulary_restored() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .fail_entries
            .insert("entry-a".to_string());
        let service = test_service(
            test_config(vec![
                test_entry("entry-a", "fake", 10, &["key-a"]),
                test_entry("entry-b", "fake", 20, &["key-b"]),
            ]),
            state,
            HashMap::new(),
        );
        let routed = service.infer(test_request()).await.unwrap();
        let kinds: Vec<&str> = routed
            .attempts
            .iter()
            .map(|a| a.event_kind.as_str())
            .collect();
        assert!(kinds.contains(&"quota_429"), "kinds: {kinds:?}");
        assert!(kinds.contains(&"selected"), "kinds: {kinds:?}");
        assert!(
            kinds.iter().all(|k| !k.chars().any(|c| c.is_uppercase())),
            "no Debug outcome names in event kinds: {kinds:?}"
        );
    }

    #[tokio::test]
    async fn cancel_between_attempts_does_not_dispatch_or_charge_unknown() {
        let cancel = CancelToken::new();
        let mut state = FakeState::new();
        {
            let state = Arc::get_mut(&mut state).unwrap();
            state.fail_entries.insert("entry-a".to_string());
            state.cancel_on_fail = Some(cancel.clone());
        }
        let service = test_service(
            test_config(vec![
                test_entry("entry-a", "fake", 10, &["key-a"]),
                test_entry("entry-b", "fake", 20, &["key-b"]),
            ]),
            state.clone(),
            HashMap::new(),
        );
        let mut request = test_request();
        request.cancel = cancel;
        let err = service.infer(request).await.unwrap_err();
        assert!(err.cancelled);
        // entry-b was never dispatched after the cancel landed.
        assert_eq!(state.calls().len(), 1);
        assert_eq!(state.calls()[0].entry, "entry-a");
        // Only the definite rate-limit row exists; no unknown-consumption
        // charge for the pre-send cancel.
        let stats = service.ledger().compute_stats();
        assert_eq!(stats.total_calls, 1);
    }

    #[tokio::test]
    async fn agent_turn_attribution_and_cli_local_first_cover_web_tui() {
        let mut ollama = test_entry("local-ollama", "ollama", 10, &[]);
        ollama.model = "llama3.1:8b".to_string();
        let mut config = test_config(vec![ollama, test_entry("entry-b", "fake", 20, &["key-b"])]);
        // ollama_first off globally; only the cli caller entry opts in.
        config.routing.ollama_first = false;
        config
            .routing
            .caller_local_first
            .insert("cli".to_string(), true);
        let service = test_service(config, FakeState::new(), HashMap::new());

        for client in ["web", "tui"] {
            let mut request = InferenceRequest::new(client, "", vec![user_message("hi")]);
            request.turn_kind = InferenceTurnKind::AgentStep;
            let routed = service.infer(request).await.unwrap();
            assert_eq!(
                routed.provider_entry, "local-ollama",
                "cli caller_local_first must cover {client} agent turns"
            );
        }
        let stats = service.ledger().compute_stats();
        let caller = stats.by_caller.get("local").unwrap();
        assert_eq!(
            caller.by_turn_type.get("agent_step").unwrap().total_calls,
            2,
            "web/tui agent turns must record as agent_step"
        );
        assert!(!caller.by_turn_type.contains_key("http_chat"));
        assert_eq!(caller.clients.get("web").unwrap().total_calls, 1);
        assert_eq!(caller.clients.get("tui").unwrap().total_calls, 1);
    }

    #[tokio::test]
    async fn ledger_duration_records_actual_attempt_time() {
        let mut state = FakeState::new();
        Arc::get_mut(&mut state)
            .unwrap()
            .gated_entries
            .insert("entry-a".to_string());
        let service = test_service(
            test_config(vec![test_entry("entry-a", "fake", 10, &["key-a"])]),
            state.clone(),
            HashMap::new(),
        );
        let request = test_request();
        let request_id = request.request_id.clone();
        let handle = {
            let service = service.clone();
            tokio::spawn(async move { service.infer(request).await })
        };
        wait_for_calls(&state, 1).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        state.gate.add_permits(1);
        assert!(handle.await.unwrap().is_ok());
        let duration = service
            .ledger()
            .recorded_duration_ms(&request_id)
            .expect("duration_ms must be recorded");
        assert!(duration >= 20, "duration_ms was {duration}");
    }

    #[tokio::test]
    async fn avoid_entries_soft_penalty_never_starves() {
        // Slice 2 prefer_distinct_entry: avoided entries sort
        // after distinct ones but stay eligible; an explicit
        // pin outranks the penalty.
        let state = FakeState::new();
        let service = test_service(
            test_config(vec![
                test_entry("entry-a", "fake", 10, &["key-a"]),
                test_entry("entry-b", "fake", 20, &["key-b"]),
            ]),
            state.clone(),
            HashMap::new(),
        );
        // Baseline: higher-priority entry-a wins.
        let baseline = service.infer(test_request()).await.unwrap();
        assert_eq!(baseline.provider_entry, "entry-a");
        // Avoiding entry-a spreads to entry-b.
        let mut request = test_request();
        request.constraints.avoid_entries = vec!["entry-a".to_string()];
        let spread = service.infer(request).await.unwrap();
        assert_eq!(spread.provider_entry, "entry-b");
        // Avoiding everything still routes (soft, no starvation).
        let mut request = test_request();
        request.constraints.avoid_entries =
            vec!["entry-a".to_string(), "entry-b".to_string()];
        let starved = service.infer(request).await.unwrap();
        assert_eq!(starved.provider_entry, "entry-a");
        // Explicit pin beats the penalty.
        let mut request = test_request();
        request.constraints.pinned_entry = Some("entry-a".to_string());
        request.constraints.avoid_entries = vec!["entry-a".to_string()];
        let pinned = service.infer(request).await.unwrap();
        assert_eq!(pinned.provider_entry, "entry-a");
    }

    fn family_request(pin: &str) -> InferenceRequest {
        let mut request = test_request();
        request.constraints.pinned_entry = Some(pin.to_string());
        request
    }

    #[tokio::test]
    async fn family_pin_round_robins_before_priority() {
        // oz 2026-12-22: gemini is one section; accounts rotate
        // behind it instead of best-priority eating everything.
        // Priorities differ on purpose: rotation must win.
        let state = FakeState::new();
        let service = test_service(
            test_config(vec![
                test_entry("groq", "fake", 1, &["key-g"]),
                test_entry("gemini", "fake", 10, &["key-1"]),
                test_entry("gemini-2", "fake", 20, &["key-2"]),
                test_entry("gemini-3", "fake", 30, &["key-3"]),
            ]),
            state.clone(),
            HashMap::new(),
        );
        let mut served = Vec::new();
        for _ in 0..6 {
            served.push(
                service
                    .infer(family_request("gemini"))
                    .await
                    .unwrap()
                    .provider_entry,
            );
        }
        assert_eq!(
            served,
            vec![
                "gemini", "gemini-2", "gemini-3", "gemini", "gemini-2", "gemini-3"
            ]
        );
        // An entry pin still pins exactly one account.
        let one = service.infer(family_request("gemini-2")).await.unwrap();
        assert_eq!(one.provider_entry, "gemini-2");
    }

    #[tokio::test]
    async fn explicit_provider_field_groups_family_pin() {
        let state = FakeState::new();
        let mut one = test_entry("acct-one", "fake", 10, &["key-1"]);
        one.provider = Some("acme".to_string());
        let mut two = test_entry("acct-two", "fake", 20, &["key-2"]);
        two.provider = Some("acme".to_string());
        let service = test_service(
            test_config(vec![one, two, test_entry("groq", "fake", 1, &["key-g"])]),
            state.clone(),
            HashMap::new(),
        );
        let first = service.infer(family_request("acme")).await.unwrap();
        let second = service.infer(family_request("acme")).await.unwrap();
        assert_eq!(first.provider_entry, "acct-one");
        assert_eq!(second.provider_entry, "acct-two");
    }

    #[tokio::test]
    async fn family_pin_skips_paused_entry() {
        let state = FakeState::new();
        let service = test_service(
            test_config(vec![
                test_entry("gemini", "fake", 10, &["key-1"]),
                test_entry("gemini-2", "fake", 20, &["key-2"]),
            ]),
            state.clone(),
            HashMap::new(),
        );
        service.ledger().pause("gemini");
        let served = service.infer(family_request("gemini")).await.unwrap();
        assert_eq!(served.provider_entry, "gemini-2");
        service.ledger().resume("gemini");
        // gemini-2 was just selected; least-recently-selected is
        // the resumed gemini account.
        let served = service.infer(family_request("gemini")).await.unwrap();
        assert_eq!(served.provider_entry, "gemini");
    }

    #[tokio::test]
    async fn family_pin_bypasses_lane_and_allowed_entries_match_family() {
        let state = FakeState::new();
        let mut nim = test_entry("nvidia-qwen", "fake", 10, &["key-n"]);
        nim.lanes = vec!["child".to_string()];
        let mut gem = test_entry("gemini", "fake", 5, &["key-g"]);
        gem.lanes = vec!["root".to_string()];
        let service = test_service(test_config(vec![nim, gem]), state.clone(), HashMap::new());

        // Explicit family pick bypasses lane like an entry pin.
        let mut request = family_request("nvidia");
        request.constraints.lane = Some("root".to_string());
        let served = service.infer(request).await.unwrap();
        assert_eq!(served.provider_entry, "nvidia-qwen");

        // allowed_entries naming a family admits its entries.
        let mut request = test_request();
        request.constraints.lane = Some("child".to_string());
        request.constraints.allowed_entries = vec!["nvidia".to_string()];
        let served = service.infer(request).await.unwrap();
        assert_eq!(served.provider_entry, "nvidia-qwen");

        // Auto routing lane rules unchanged: root never sees nim.
        let mut request = test_request();
        request.constraints.lane = Some("root".to_string());
        let served = service.infer(request).await.unwrap();
        assert_eq!(served.provider_entry, "gemini");
    }

    #[tokio::test]
    async fn pinned_model_never_substituted_within_family() {
        let state = {
            let mut s = FakeState::new();
            Arc::get_mut(&mut s)
                .unwrap()
                .fail_entries
                .extend(["gemini".to_string(), "gemini-2".to_string()]);
            s
        };
        let model = |entry: &str| NegotiatedModel {
            id: "shared-model".to_string(),
            provider: entry.to_string(),
            protocol: "fake".to_string(),
            input_cost_per_m: Some(1.0),
            output_cost_per_m: Some(2.0),
            context_length: Some(128_000),
            supports_tools: true,
            supports_vision: true,
            pricing_source: "advertised".to_string(),
        };
        let service = test_service(
            test_config(vec![
                test_entry("groq", "fake", 1, &["key-g"]),
                test_entry("gemini", "fake", 10, &["key-1"]),
                test_entry("gemini-2", "fake", 20, &["key-2"]),
            ]),
            state.clone(),
            HashMap::from([
                ("gemini".to_string(), vec![model("gemini")]),
                ("gemini-2".to_string(), vec![model("gemini-2")]),
            ]),
        );
        let mut request = family_request("gemini");
        request.constraints.pinned_model = Some("shared-model".to_string());
        let result = service.infer(request).await;
        assert!(result.is_err(), "family failure must not drift to groq");
        let calls = state.calls();
        assert!(!calls.is_empty());
        assert!(
            calls
                .iter()
                .all(|c| c.entry.starts_with("gemini") && c.model == "shared-model"),
            "calls: {:?}",
            calls
                .iter()
                .map(|c| (c.entry.clone(), c.model.clone()))
                .collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn unknown_family_pin_fails_named() {
        let state = FakeState::new();
        let service = test_service(
            test_config(vec![test_entry("gemini", "fake", 10, &["key-1"])]),
            state.clone(),
            HashMap::new(),
        );
        let err = service.infer(family_request("nope")).await.unwrap_err();
        assert!(
            err.message.contains("nope") && err.message.contains("family"),
            "{}",
            err.message
        );
    }

    #[tokio::test]
    async fn stateless_model_naming_family_and_family_pin_rotate() {
        // No bare "gemini" entry: the requested model names the
        // family, not an account.
        let state = FakeState::new();
        let service = test_service(
            test_config(vec![
                test_entry("groq", "fake", 1, &["key-g"]),
                test_entry("gemini-2", "fake", 10, &["key-2"]),
                test_entry("gemini-3", "fake", 20, &["key-3"]),
            ]),
            state.clone(),
            HashMap::new(),
        );
        let chat = |model: Option<&str>| {
            let service = service.clone();
            let model = model.map(|m| m.to_string());
            async move {
                service
                    .complete_stateless_chat(
                        model.as_deref(),
                        "",
                        vec![user_message("hi")],
                        Vec::new(),
                        "test",
                        "local",
                        Some(false),
                    )
                    .await
                    .unwrap()
                    .provider_entry
            }
        };
        assert_eq!(chat(Some("gemini")).await, "gemini-2");
        assert_eq!(chat(Some("gemini")).await, "gemini-3");
        // /api/provider family pin: same rotation, no model named.
        service.set_stateless_pin(Some("gemini".to_string()));
        assert_eq!(chat(None).await, "gemini-2");
        assert_eq!(chat(None).await, "gemini-3");
    }

    #[tokio::test]
    async fn grouped_models_sections_dedupe_and_degrade() {
        let state = FakeState::new();
        let model = |entry: &str, id: &str| NegotiatedModel {
            id: id.to_string(),
            provider: entry.to_string(),
            protocol: "fake".to_string(),
            input_cost_per_m: Some(1.0),
            output_cost_per_m: Some(2.0),
            context_length: Some(128_000),
            supports_tools: true,
            supports_vision: false,
            pricing_source: "advertised".to_string(),
        };
        let gemini_models = |entry: &str| {
            vec![
                model(entry, "flash-x"),
                model(entry, "pro-x"),
                model(entry, "flash-embed-x"),
            ]
        };
        let mut nim = test_entry("nvidia-qwen", "fake", 5, &["key-n"]);
        nim.lanes = vec!["child".to_string()];
        nim.capabilities = vec!["embed".to_string()];
        nim.embed_model = "nv-embed".to_string();
        let service = test_service(
            test_config(vec![
                nim,
                test_entry("gemini", "fake", 10, &["key-1"]),
                test_entry("gemini-2", "fake", 11, &["key-2"]),
                test_entry("gemini-3", "fake", 12, &["key-3"]),
                test_entry("groq", "fake", 20, &[]),
                test_entry("cohere", "fake", 30, &["key-c"]),
            ]),
            state.clone(),
            HashMap::from([
                ("gemini".to_string(), gemini_models("gemini")),
                ("gemini-2".to_string(), gemini_models("gemini-2")),
                ("gemini-3".to_string(), gemini_models("gemini-3")),
                (
                    "nvidia-qwen".to_string(),
                    vec![
                        model("nvidia-qwen", "qwen-x"),
                        model("nvidia-qwen", "nv-embed"),
                        model("nvidia-qwen", "rerank-x"),
                    ],
                ),
                ("cohere".to_string(), Vec::new()),
            ]),
        );
        let grouped = service.grouped_models().await;
        assert_eq!(grouped.v, 1);
        let families: Vec<&str> = grouped
            .sections
            .iter()
            .map(|s| s.family.as_str())
            .collect();
        assert_eq!(families, vec!["nvidia", "gemini", "groq", "cohere"]);
        let gemini = &grouped.sections[1];
        assert_eq!(gemini.entry_count, 3);
        assert_eq!(gemini.configured_count, 3);
        assert_eq!(gemini.available_count, 3);
        assert_eq!(gemini.state, "ok");
        // One section, models once, embed model excluded.
        assert_eq!(
            gemini.models.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["flash-x", "pro-x"]
        );
        assert_eq!(gemini.models[0].pricing.source, "advertised");
        let nvidia = &grouped.sections[0];
        assert_eq!(nvidia.lanes, vec!["child"]);
        assert_eq!(nvidia.capabilities, vec!["chat", "embed"]);
        assert_eq!(
            nvidia.models.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            vec!["qwen-x"]
        );
        let groq = &grouped.sections[2];
        assert_eq!(groq.state, "not_configured");
        assert_eq!(groq.configured_count, 0);
        assert!(groq.models.is_empty());
        let cohere = &grouped.sections[3];
        assert_eq!(cohere.state, "unavailable");
        assert!(cohere.detail.is_some());
        assert!(cohere.models.is_empty());
    }
}
