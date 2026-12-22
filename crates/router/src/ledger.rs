use crate::adapters::RateLimitSnapshot;
use crate::config::{default_quota_caps, family_from_entry_name, QuotaCapConfig};
use crate::health::{EntryHealth, RouterState};
use anyhow::{Context, Result};
use chrono::{Datelike, TimeZone, Utc};
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing::{debug, info};

/// Canonical form of a model id for aggregation keys: strip leading `~`s.
///
/// The `~` prefix is never added by the harness — no code in the negotiator
/// or any adapter produces it, and it appears nowhere in this repo's history.
/// The only place it is known to exist is the gigglebitch builder, which
/// strips it defensively (`builder.py`, `pick_free_models` /
/// `pick_models_by_cost`, `.lstrip("~")`) before calling the harness, on the
/// observation that some ids advertised by `/v1/models` carry a leading `~`.
/// It therefore can only arrive verbatim from a provider's `/models` listing
/// (most likely OpenRouter) or from a caller passing it through, and it
/// carries no accounting meaning: `~x` and `x` are the same model.
/// The ledger stores ids verbatim (see `record_full`); only the aggregation
/// keys canonicalise, so `~x -> y` and `x -> y` do not split into two entries
/// and a `~x` requested / `x` served pair is not counted as a substitution.

/// Pattern layer for error redaction (M3), regex-free: bearer /
/// basic authorization, URL userinfo, well-known key shapes, and
/// secret-like assignments (including quoted JSON keys like
/// `{"api_key":"…"}`). Best-effort by design; known-secret
/// verbatim replacement in `redact_error_text` is the primary
/// layer.
pub fn redact_secret_patterns(text: &str) -> String {
    let mut out = redact_url_userinfo(text);
    out = redact_authorization(&out);
    // key=value / key: value / "key":"value" assignments with
    // secret-like names (camelCase forms match the lowercased
    // text: apiKey -> apikey, accessToken -> accesstoken).
    for name in [
        "api_key",
        "api-key",
        "apikey",
        "access_token",
        "accesstoken",
        "auth_token",
        "authtoken",
        "refresh_token",
        "refreshtoken",
        "client_secret",
        "clientsecret",
        "password",
        "passwd",
        "private_key",
        "privatekey",
        "secret",
        "token",
        // Bare query params: ?key=… / &key=… / ?auth=…
        "?key",
        "&key",
        "?auth",
        "&auth",
    ] {
        out = redact_assignment(&out, name);
    }
    // Bearer <token> outside an Authorization header.
    out = redact_after_prefix_ci(&out, "bearer ", 8);
    // Well-known key shapes: prefix + long token run.
    for prefix in [
        "sk-ant-",
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "AIza",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
    ] {
        out = redact_prefixed_token(&out, prefix, 12);
    }
    out
}

fn is_token_char(c: char) -> bool {
    // '%' so percent-encoded values redact whole, not just the
    // prefix before the first escape.
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/' | '=' | '%')
}

/// Lowercased copy for case-insensitive search, or None when
/// lowercasing changes byte lengths (rare unicode) and index
/// math would misalign.
fn aligned_lower(text: &str) -> Option<String> {
    let lower = text.to_lowercase();
    if lower.len() == text.len() {
        Some(lower)
    } else {
        None
    }
}

/// `https://user:pass@host/…` — redact the password (or a long
/// bare userinfo, the token-in-url shape). The authority ends at
/// the first `/ ? #`, so an `@` in the path/query is untouched.
fn redact_url_userinfo(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find("://") {
        let authority_start = idx + 3;
        let authority_len = rest[authority_start..]
            .find(|c: char| {
                matches!(
                    c,
                    '/' | '?' | '#' | '"' | '\'' | '<' | '>' | ')' | ']' | '}'
                ) || c.is_whitespace()
            })
            .unwrap_or(rest.len() - authority_start);
        let authority = &rest[authority_start..authority_start + authority_len];
        match authority.rfind('@') {
            Some(at) if at > 0 => {
                let userinfo = &authority[..at];
                out.push_str(&rest[..authority_start]);
                match userinfo.find(':') {
                    Some(colon) if colon + 1 < userinfo.len() => {
                        out.push_str(&userinfo[..=colon]);
                        out.push_str("[redacted]");
                    }
                    Some(_) => out.push_str(userinfo),
                    None if userinfo.len() >= 8 => out.push_str("[redacted]"),
                    None => out.push_str(userinfo),
                }
                out.push_str(&authority[at..]);
                rest = &rest[authority_start + authority_len..];
            }
            _ => {
                out.push_str(&rest[..authority_start + authority_len]);
                rest = &rest[authority_start + authority_len..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// `Authorization: Basic <base64>` / `Authorization: Bearer <t>` /
/// `Authorization: <t>` — redact the credential, keep the scheme.
/// Scoped to the header name so prose like "basic authentication
/// is enabled" is untouched.
fn redact_authorization(text: &str) -> String {
    let Some(lower) = aligned_lower(text) else {
        return text.to_string();
    };
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut rest_lower = lower.as_str();
    while let Some(idx) = rest_lower.find("authorization") {
        let after_name = idx + "authorization".len();
        let tail = &rest[after_name..];
        // Optional closing quote (JSON key), whitespace, separator.
        let mut pos = 0;
        if tail.starts_with(['"', '\'']) {
            pos += 1;
        }
        pos += tail[pos..].len() - tail[pos..].trim_start().len();
        if !matches!(tail[pos..].chars().next(), Some(':' | '=')) {
            out.push_str(&rest[..after_name]);
            rest = &rest[after_name..];
            rest_lower = &rest_lower[after_name..];
            continue;
        }
        pos += 1;
        pos += tail[pos..].len() - tail[pos..].trim_start().len();
        let value_tail = &tail[pos..];
        // Optional scheme word (Basic/Bearer/…) followed by the
        // credential; without a scheme the first token is it.
        let scheme_len = value_tail
            .chars()
            .take_while(|c| c.is_ascii_alphabetic())
            .map(|c| c.len_utf8())
            .sum::<usize>();
        let after_scheme = &value_tail[scheme_len..];
        let credential_offset = if scheme_len > 0
            && after_scheme.starts_with([' ', '\t'])
            && !after_scheme.trim_start().is_empty()
        {
            scheme_len + (after_scheme.len() - after_scheme.trim_start().len())
        } else {
            0
        };
        let credential = &value_tail[credential_offset..];
        let (value_len, quote_len) = quoted_or_token_len(credential);
        if value_len >= 4 {
            let keep = after_name + pos + credential_offset + quote_len;
            out.push_str(&rest[..keep]);
            out.push_str("[redacted]");
            let consumed = keep + value_len;
            rest = &rest[consumed..];
            rest_lower = &rest_lower[consumed..];
        } else {
            out.push_str(&rest[..after_name]);
            rest = &rest[after_name..];
            rest_lower = &rest_lower[after_name..];
        }
    }
    out.push_str(rest);
    out
}

/// Length of a value at the start of `text`: a quoted string's
/// inner length (plus the opening quote length), or a bare token
/// run. Returns (value_len, opening_quote_len).
fn quoted_or_token_len(text: &str) -> (usize, usize) {
    if let Some(quote) = text.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let inner = &text[quote.len_utf8()..];
        let len = inner
            .find(|c: char| c == quote || c == '\n')
            .unwrap_or(inner.len());
        (len, quote.len_utf8())
    } else {
        (
            text.chars()
                .take_while(|c| is_token_char(*c))
                .map(|c| c.len_utf8())
                .sum(),
            0,
        )
    }
}

fn redact_assignment(text: &str, name: &str) -> String {
    let Some(lower) = aligned_lower(text) else {
        // Lowercasing changed byte lengths (rare unicode); index
        // math below assumes alignment, so skip this layer rather
        // than risk slicing mid-char. Known-secret and prefix
        // layers still ran.
        return text.to_string();
    };
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut rest_lower = lower.as_str();
    while let Some(idx) = rest_lower.find(name) {
        let after_name = idx + name.len();
        // `notatoken: x` is not a token assignment; a name glued
        // to a preceding alphanumeric is a different word. Names
        // starting with punctuation (?key) are exempt: the `?`
        // itself is the boundary.
        let glued = name
            .chars()
            .next()
            .map(|c| c.is_ascii_alphanumeric())
            .unwrap_or(false)
            && rest[..idx]
                .chars()
                .next_back()
                .map(|c| c.is_ascii_alphanumeric())
                .unwrap_or(false);
        let tail = &rest[after_name..];
        // Optional closing quote of a JSON key: {"api_key":"…"}
        let mut pos = 0;
        if tail.starts_with(['"', '\'']) {
            pos += 1;
        }
        pos += tail[pos..].len() - tail[pos..].trim_start().len();
        let mut redacted = false;
        if !glued && matches!(tail[pos..].chars().next(), Some('=' | ':')) {
            pos += 1;
            pos += tail[pos..].len() - tail[pos..].trim_start().len();
            let (value_len, quote_len) = quoted_or_token_len(&tail[pos..]);
            if value_len >= 4 {
                let keep = after_name + pos + quote_len;
                out.push_str(&rest[..keep]);
                out.push_str("[redacted]");
                let consumed = keep + value_len;
                rest = &rest[consumed..];
                rest_lower = &rest_lower[consumed..];
                redacted = true;
            }
        }
        if !redacted {
            out.push_str(&rest[..after_name]);
            rest = &rest[after_name..];
            rest_lower = &rest_lower[after_name..];
        }
    }
    out.push_str(rest);
    out
}

fn redact_after_prefix_ci(text: &str, prefix: &str, min_len: usize) -> String {
    let Some(lower) = aligned_lower(text) else {
        return text.to_string();
    };
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut rest_lower = lower.as_str();
    while let Some(idx) = rest_lower.find(prefix) {
        let value_start = idx + prefix.len();
        let value_len = rest[value_start..]
            .chars()
            .take_while(|c| is_token_char(*c))
            .map(|c| c.len_utf8())
            .sum::<usize>();
        if value_len >= min_len {
            out.push_str(&rest[..value_start]);
            out.push_str("[redacted]");
            rest = &rest[value_start + value_len..];
            rest_lower = &rest_lower[value_start + value_len..];
        } else {
            out.push_str(&rest[..value_start]);
            rest = &rest[value_start..];
            rest_lower = &rest_lower[value_start..];
        }
    }
    out.push_str(rest);
    out
}

fn redact_prefixed_token(text: &str, prefix: &str, min_tail: usize) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(idx) = rest.find(prefix) {
        let tail_start = idx + prefix.len();
        let tail_len = rest[tail_start..]
            .chars()
            .take_while(|c| is_token_char(*c))
            .map(|c| c.len_utf8())
            .sum::<usize>();
        if tail_len >= min_tail {
            out.push_str(&rest[..tail_start]);
            out.push_str("[redacted]");
            rest = &rest[tail_start + tail_len..];
        } else {
            out.push_str(&rest[..tail_start]);
            rest = &rest[tail_start..];
        }
    }
    out.push_str(rest);
    out
}

pub fn canonical_model_id(id: &str) -> &str {
    id.trim_start_matches('~')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsagePeriod {
    AllTime,
    Monthly,
    Daily,
}

impl UsagePeriod {
    pub fn parse(raw: Option<&str>) -> std::result::Result<Self, String> {
        match raw.map(|s| s.trim().to_lowercase()).as_deref() {
            None | Some("") | Some("all-time") => Ok(UsagePeriod::AllTime),
            Some("daily") => Ok(UsagePeriod::Daily),
            Some("monthly") => Ok(UsagePeriod::Monthly),
            Some(other) => Err(format!(
                "Invalid period '{}'. Accepted values: daily, monthly, all-time",
                other
            )),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            UsagePeriod::AllTime => "all-time",
            UsagePeriod::Monthly => "monthly",
            UsagePeriod::Daily => "daily",
        }
    }
}

/// Keep the most recent `last_used` timestamp. RFC3339 strings in a fixed
/// `+00:00` offset sort chronologically, so a plain string comparison is
/// the max. (The scan has no ORDER BY, so blindly overwriting would report
/// the last row scanned, not the newest call.)
fn newer_last_used(current: &Option<String>, candidate: &Option<String>) -> Option<String> {
    match (current, candidate) {
        (None, c) => c.clone(),
        (Some(cur), Some(cand)) if cand > cur => Some(cand.clone()),
        (Some(cur), _) => Some(cur.clone()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerRecord {
    pub id: i64,
    pub timestamp: i64,
    pub client: String,
    pub user: String,
    pub provider_entry: String,
    pub key_alias: String,
    pub model: String,
    pub requested_model: Option<String>,
    pub served_model: Option<String>,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub estimated_cost_usd: f64,
    pub pricing_source: String,
    pub status: String,
    pub turn_type: String,
}

/// Row-level ledger query (infra reporting, oz 2026-12-22).
/// Filters compose (AND). `family_entries` is the caller's
/// resolution of a provider family to its pool entry names —
/// `Some(vec![])` matches nothing (unknown family), `None` is no
/// family filter. `since`/`until` are unix seconds, inclusive.
/// `q` substring-matches model/client/user/entry. Newest first.
#[derive(Debug, Clone)]
pub struct LedgerQuery {
    pub limit: usize,
    pub offset: usize,
    pub provider: Option<String>,
    pub family_entries: Option<Vec<String>>,
    pub model: Option<String>,
    pub status: Option<String>,
    pub turn_type: Option<String>,
    pub client: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub q: Option<String>,
}

impl Default for LedgerQuery {
    fn default() -> Self {
        Self {
            limit: 100,
            offset: 0,
            provider: None,
            family_entries: None,
            model: None,
            status: None,
            turn_type: None,
            client: None,
            since: None,
            until: None,
            q: None,
        }
    }
}

/// One ledger row for reporting. `family` defaults to the
/// name-derived family; callers with pool config overwrite it
/// with the configured family. `error` is redacted on read.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerRow {
    pub id: i64,
    pub timestamp: i64,
    pub client: String,
    pub user: String,
    pub provider_entry: String,
    pub family: String,
    pub key_alias: String,
    pub model: String,
    pub requested_model: Option<String>,
    pub served_model: Option<String>,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub cost_usd: f64,
    pub pricing_source: String,
    pub status: String,
    pub turn_type: String,
    pub duration_ms: Option<i64>,
    pub error: Option<String>,
    pub request_id: Option<String>,
    pub task_id: Option<String>,
    pub run_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerPage {
    /// Rows matching the filters, before limit/offset.
    pub total: u64,
    pub rows: Vec<LedgerRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProviderUsageSummary {
    pub total_calls: u64,
    pub successful_calls: u64,
    pub rate_limit_429_calls: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub estimated_cost_usd: f64,
    pub key_breakdown: BTreeMap<String, KeyUsageSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KeyUsageSummary {
    pub total_calls: u64,
    pub successful_calls: u64,
    pub rate_limit_429_calls: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub estimated_cost_usd: f64,
    pub last_used: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ModelPairSummary {
    pub requested_model: String,
    pub served_model: String,
    pub provider: String,
    pub total_calls: u64,
    pub successful_calls: u64,
    pub rate_limit_429_calls: u64,
    pub errors: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub estimated_cost_usd: f64,
    pub pricing_source: String,
    pub substitutions: u64,
    pub last_used: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CallerClientSummary {
    pub total_calls: u64,
    pub successful_calls: u64,
    pub total_tokens: u64,
    pub estimated_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CallerBucketSummary {
    pub total_calls: u64,
    pub total_tokens: u64,
    pub estimated_cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CallerSummary {
    pub total_calls: u64,
    pub successful_calls: u64,
    pub rate_limit_429_calls: u64,
    pub errors: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub estimated_cost_usd: f64,
    pub last_used: Option<String>,
    pub clients: BTreeMap<String, CallerClientSummary>,
    pub by_model: BTreeMap<String, CallerBucketSummary>,
    pub by_turn_type: BTreeMap<String, CallerBucketSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LedgerStats {
    pub total_calls: u64,
    pub total_prompt_tokens: u64,
    pub total_completion_tokens: u64,
    pub total_tokens: u64,
    pub total_estimated_cost_usd: f64,
    pub calls_today: u64,
    pub tokens_today: u64,
    pub cost_today: f64,
    pub by_provider: BTreeMap<String, ProviderUsageSummary>,
    pub by_model: BTreeMap<String, ModelPairSummary>,
    pub by_caller: BTreeMap<String, CallerSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DailyProviderSummary {
    pub provider: String,
    pub requests: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub cost_usd: f64,
    pub errors: u64,
    pub token_quota: u64,
    pub request_quota: u64,
    pub pct_tokens: Option<f64>,
    pub pct_requests: Option<f64>,
    pub paused: bool,
    pub cooling_down: bool,
    pub cooldown_remaining_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonthlyProviderSummary {
    pub provider: String,
    pub requests: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderReportedQuota {
    pub mechanism: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_requests: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_requests: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reset_requests: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reset_tokens: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free_daily_limit: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free_daily_used: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub free_daily_remaining: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub budget_remaining_usd: Option<f64>,
}

impl From<&RateLimitSnapshot> for ProviderReportedQuota {
    fn from(s: &RateLimitSnapshot) -> Self {
        Self {
            mechanism: s.mechanism.clone(),
            remaining_requests: s.remaining_requests,
            limit_requests: s.limit_requests,
            remaining_tokens: s.remaining_tokens,
            limit_tokens: s.limit_tokens,
            reset_requests: s.reset_requests.clone(),
            reset_tokens: s.reset_tokens.clone(),
            free_daily_limit: None,
            free_daily_used: None,
            free_daily_remaining: None,
            budget_remaining_usd: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuotaStatus {
    pub provider: String,
    pub in_rotation: bool,
    pub ready: bool,
    pub paused: bool,
    pub cooling_down: bool,
    pub cooldown_remaining_secs: u64,
    pub exhausted: bool,
    pub daily_tokens: u64,
    pub token_quota: u64,
    pub pct_tokens: Option<f64>,
    pub daily_requests: u64,
    pub request_quota: u64,
    pub pct_requests: Option<f64>,
    pub monthly_tokens: u64,
    pub monthly_token_quota: u64,
    /// Origin of the *enforced* cap shown: `"harness_config (providers.toml)"`,
    /// `"harness_default (config.rs::default_quota_caps)"`,
    /// `"runtime (POST /quota/action set_quota)"`, `"harness_config:unlimited"`,
    /// or `"none (local)"`. Provider-reported numbers are not caps and live
    /// in `provider_reported` with their own mechanism instead.
    pub cap_source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider_reported: Option<ProviderReportedQuota>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaSnapshot {
    pub provider: String,
    pub daily_token_cap: u64,
    pub daily_request_cap: u64,
    pub monthly_token_cap: u64,
    pub daily_tokens_used: u64,
    pub daily_requests_used: u64,
    pub monthly_tokens_used: u64,
    pub paused: bool,
    pub cooldown_until_unix: Option<u64>,
}

impl QuotaSnapshot {
    pub fn is_cooling_down(&self, now_unix: u64) -> bool {
        self.cooldown_until_unix
            .map(|until| until > now_unix)
            .unwrap_or(false)
    }
}

/// SQLite-backed usage ledger & quota tracker ported from tcpbot's `TokenLedger.rb`
/// and extended for multi-client, multi-key, per-model, and per-caller tracking.
#[derive(Clone)]
pub struct Ledger {
    conn: Arc<Mutex<Connection>>,
    pub db_path: PathBuf,
    /// Providers whose caps came from `[quotas.<provider>]` in providers.toml
    /// (per-provider — a file listing only some providers must not relabel
    /// the others' compiled defaults as file-sourced).
    quotas_from_file: Arc<Mutex<HashSet<String>>>,
    /// Providers whose caps were changed at runtime via `POST /quota/action`
    /// `set_quota` (not from `providers.toml`, not from the compiled defaults).
    /// In-memory only: a restart re-seeds from config, so a stale label cannot
    /// outlive the process that set it.
    runtime_quota_overrides: Arc<Mutex<HashSet<String>>>,
    /// Known secret values (provider keys, harness token) registered
    /// by the host so error text can be redacted before it persists
    /// or replays (M3). Values are never logged or returned.
    known_secrets: Arc<Mutex<Vec<String>>>,
}

pub fn default_ledger_path(workspace: Option<&Path>) -> PathBuf {
    if let Some(ws) = workspace {
        let ws_ledger = ws.join(".harness").join("ledger.sqlite3");
        if ws_ledger.exists() {
            return ws_ledger;
        }
    }

    if let Some(appdata) = dirs::config_dir() {
        appdata.join("harness").join("ledger.sqlite3")
    } else if let Some(home) = dirs::home_dir() {
        home.join(".config").join("harness").join("ledger.sqlite3")
    } else {
        PathBuf::from("ledger.sqlite3")
    }
}

fn start_of_utc_day() -> i64 {
    let now = Utc::now();
    Utc.with_ymd_and_hms(now.year(), now.month(), now.day(), 0, 0, 0)
        .single()
        .map(|d| d.timestamp())
        .unwrap_or(0)
}

fn start_of_utc_month() -> i64 {
    let now = Utc::now();
    Utc.with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
        .single()
        .map(|d| d.timestamp())
        .unwrap_or(0)
}

const CREATE_SCHEMA_SQL: &str = "
    CREATE TABLE IF NOT EXISTS ai_usage_ledger (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp INTEGER NOT NULL,
        client TEXT NOT NULL DEFAULT 'cli',
        user TEXT NOT NULL DEFAULT 'local',
        provider TEXT NOT NULL,
        key_alias TEXT NOT NULL DEFAULT 'default',
        model TEXT NOT NULL,
        requested_model TEXT,
        served_model TEXT,
        prompt_tokens INTEGER NOT NULL DEFAULT 0,
        completion_tokens INTEGER NOT NULL DEFAULT 0,
        total_tokens INTEGER NOT NULL DEFAULT 0,
        cost_usd REAL NOT NULL DEFAULT 0.0,
        pricing_source TEXT NOT NULL DEFAULT 'unknown',
        status TEXT NOT NULL DEFAULT 'success',
        turn_type TEXT NOT NULL DEFAULT 'agent_step',
        duration_ms INTEGER,
        error TEXT,
        request_id TEXT,
        task_id TEXT,
        run_id TEXT
    );

    CREATE INDEX IF NOT EXISTS idx_ledger_ts_prov
        ON ai_usage_ledger (provider, timestamp);

    CREATE TABLE IF NOT EXISTS ai_quotas (
        provider TEXT PRIMARY KEY,
        daily_tokens INTEGER NOT NULL DEFAULT 0,
        daily_requests INTEGER NOT NULL DEFAULT 0,
        monthly_tokens INTEGER NOT NULL DEFAULT 0,
        paused INTEGER NOT NULL DEFAULT 0,
        cooldown_until INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS provider_health (
        provider_entry TEXT PRIMARY KEY,
        cooldown_until_unix INTEGER,
        consecutive_failures INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        last_status INTEGER,
        updated_at_ms INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS router_state_imports (
        marker TEXT PRIMARY KEY,
        imported_at_ms INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS key_health (
        provider_entry TEXT NOT NULL,
        key_alias TEXT NOT NULL,
        cooldown_until_unix INTEGER,
        consecutive_failures INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        last_status INTEGER,
        updated_at_ms INTEGER NOT NULL,
        PRIMARY KEY (provider_entry, key_alias)
    );
";

fn migrate_and_backfill(conn: &Connection) -> Result<()> {
    let mut existing_cols = Vec::new();
    {
        let mut stmt = conn.prepare("PRAGMA table_info(ai_usage_ledger)")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
        for col in rows.flatten() {
            existing_cols.push(col);
        }
    }

    let mut migrated_now = false;
    if !existing_cols.iter().any(|c| c == "requested_model") {
        conn.execute(
            "ALTER TABLE ai_usage_ledger ADD COLUMN requested_model TEXT",
            [],
        )?;
        migrated_now = true;
    }
    if !existing_cols.iter().any(|c| c == "served_model") {
        conn.execute(
            "ALTER TABLE ai_usage_ledger ADD COLUMN served_model TEXT",
            [],
        )?;
        migrated_now = true;
    }
    if !existing_cols.iter().any(|c| c == "pricing_source") {
        conn.execute(
            "ALTER TABLE ai_usage_ledger ADD COLUMN pricing_source TEXT NOT NULL DEFAULT 'unknown'",
            [],
        )?;
        migrated_now = true;
    }

    // dec 19 2026: duration + error, so a slow/failed provider call
    // is visible in the ledger itself, not just the journal.
    if !existing_cols.iter().any(|c| c == "duration_ms") {
        conn.execute(
            "ALTER TABLE ai_usage_ledger ADD COLUMN duration_ms INTEGER",
            [],
        )?;
    }
    if !existing_cols.iter().any(|c| c == "error") {
        conn.execute("ALTER TABLE ai_usage_ledger ADD COLUMN error TEXT", [])?;
    }

    for col in ["request_id", "task_id", "run_id"] {
        if !existing_cols.iter().any(|c| c == col) {
            conn.execute(
                &format!("ALTER TABLE ai_usage_ledger ADD COLUMN {col} TEXT"),
                [],
            )?;
        }
    }

    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_ledger_request
            ON ai_usage_ledger (request_id);
         CREATE INDEX IF NOT EXISTS idx_ledger_run
            ON ai_usage_ledger (run_id);
         CREATE INDEX IF NOT EXISTS idx_ledger_model_pair
            ON ai_usage_ledger (requested_model, served_model);
         CREATE INDEX IF NOT EXISTS idx_ledger_user
            ON ai_usage_ledger (user);",
    )?;

    // One-time historical backfill: requested_model = model (only where requested_model IS NULL
    // and model is not 'auto'/empty); served_model stays NULL; pricing_source stays 'unknown'.
    if migrated_now {
        conn.execute(
            "UPDATE ai_usage_ledger
             SET requested_model = model
             WHERE requested_model IS NULL
               AND model IS NOT NULL
               AND TRIM(model) != ''
               AND LOWER(TRIM(model)) != 'auto'",
            [],
        )?;
    }

    Ok(())
}

impl Ledger {
    pub fn open(path: Option<&Path>) -> Result<Self> {
        let target = path
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| default_ledger_path(None));

        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("Failed to create ledger directory at {:?}", parent)
                })?;
            }
        }

        let conn = Connection::open(&target)
            .with_context(|| format!("Failed to open SQLite ledger at {:?}", target))?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA synchronous = NORMAL;",
        )?;
        conn.execute_batch(CREATE_SCHEMA_SQL)
            .context("Failed to initialize SQLite ledger schema")?;
        migrate_and_backfill(&conn).context("Failed to migrate SQLite ledger schema")?;

        let ledger = Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: target,
            quotas_from_file: Arc::new(Mutex::new(HashSet::new())),
            runtime_quota_overrides: Arc::new(Mutex::new(HashSet::new())),
            known_secrets: Arc::new(Mutex::new(Vec::new())),
        };
        ledger.seed_quotas_from_config(&default_quota_caps(), &HashSet::new());
        Ok(ledger)
    }

    /// Open an existing ledger without creating, migrating, or seeding.
    /// For read-only inspection (`harness status`): a missing database is
    /// an error here; callers that want an empty view use in-memory.
    pub fn open_read_only(path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("Failed to open SQLite ledger read-only at {:?}", path))?;
        let _ = conn.execute_batch("PRAGMA busy_timeout = 5000;");
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path: path.to_path_buf(),
            quotas_from_file: Arc::new(Mutex::new(HashSet::new())),
            runtime_quota_overrides: Arc::new(Mutex::new(HashSet::new())),
            known_secrets: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Backwards-compatible loader (falls back to in-memory SQLite only if disk open fails).
    pub fn load(path: Option<&Path>) -> Self {
        match Self::open(path) {
            Ok(l) => l,
            Err(e) => {
                debug!(
                    "Failed to open SQLite ledger ({}), using in-memory fallback",
                    e
                );
                let conn = Connection::open_in_memory().expect("in-memory sqlite");
                let _ = conn.execute_batch(CREATE_SCHEMA_SQL);
                let _ = migrate_and_backfill(&conn);
                let l = Self {
                    conn: Arc::new(Mutex::new(conn)),
                    db_path: PathBuf::from(":memory:"),
                    quotas_from_file: Arc::new(Mutex::new(HashSet::new())),
                    runtime_quota_overrides: Arc::new(Mutex::new(HashSet::new())),
                    known_secrets: Arc::new(Mutex::new(Vec::new())),
                };
                l.seed_quotas_from_config(&default_quota_caps(), &HashSet::new());
                l
            }
        }
    }

    /// No-op for SQLite (writes are committed immediately). Kept for API compatibility.
    pub fn save(&self, _path: Option<&Path>) -> Result<()> {
        Ok(())
    }

    /// Seeds or updates quota caps from `RouterConfig.quotas` (single source of truth in `config.rs`).
    /// `from_config_file` names the providers whose caps came from
    /// `[quotas.<provider>]` in providers.toml; those upsert into `ai_quotas`,
    /// the rest are `INSERT OR IGNORE` so an existing live row is never
    /// clobbered by a compiled default.
    pub fn seed_quotas_from_config(
        &self,
        quotas: &HashMap<String, QuotaCapConfig>,
        from_config_file: &HashSet<String>,
    ) {
        if let Ok(mut flag) = self.quotas_from_file.lock() {
            *flag = from_config_file.clone();
        }
        if let Ok(conn) = self.conn.lock() {
            for (prov, cap) in quotas {
                let prov_lc = prov.to_lowercase();
                if from_config_file.contains(&prov_lc) {
                    // A file value is now the authority for this provider:
                    // it supersedes any earlier runtime set_quota.
                    if let Ok(mut overrides) = self.runtime_quota_overrides.lock() {
                        overrides.remove(&prov_lc);
                    }
                    let _ = conn.execute(
                        "INSERT INTO ai_quotas (provider, daily_tokens, daily_requests, monthly_tokens, paused, cooldown_until)
                         VALUES (?1, ?2, ?3, ?4, 0, 0)
                         ON CONFLICT(provider) DO UPDATE SET
                           daily_tokens = excluded.daily_tokens,
                           daily_requests = excluded.daily_requests,
                           monthly_tokens = excluded.monthly_tokens",
                        params![
                            prov_lc,
                            cap.daily_tokens as i64,
                            cap.daily_requests as i64,
                            cap.monthly_tokens as i64
                        ],
                    );
                } else {
                    let _ = conn.execute(
                        "INSERT OR IGNORE INTO ai_quotas (provider, daily_tokens, daily_requests, monthly_tokens, paused, cooldown_until)
                         VALUES (?1, ?2, ?3, ?4, 0, 0)",
                        params![
                            prov_lc,
                            cap.daily_tokens as i64,
                            cap.daily_requests as i64,
                            cap.monthly_tokens as i64
                        ],
                    );
                }
            }
        }
    }

    /// Register known secret values for error redaction (M3). The
    /// host assembles the same set it gives the kernel redactor
    /// (provider keys + harness token).
    pub fn set_known_secrets(&self, secrets: Vec<String>) {
        let mut secrets: Vec<String> = secrets
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| s.len() >= 6)
            .collect();
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        secrets.dedup();
        if let Ok(mut guard) = self.known_secrets.lock() {
            *guard = secrets;
        }
    }

    /// Redact + truncate error text for persistence, health
    /// snapshots, logs, and 502 bodies (M3): known secrets verbatim,
    /// then secret-shaped patterns, capped at 500 chars.
    /// Non-truncating redaction for persisted text (session
    /// saves): known secrets verbatim + pattern layer.
    pub fn redact_text(&self, text: &str) -> String {
        let mut out = text.to_string();
        if let Ok(secrets) = self.known_secrets.lock() {
            for secret in secrets.iter() {
                if out.contains(secret.as_str()) {
                    out = out.replace(secret.as_str(), "[redacted]");
                }
            }
        }
        redact_secret_patterns(&out)
    }

    pub fn redact_error_text(&self, text: &str) -> String {
        self.redact_text(text).chars().take(500).collect()
    }

    fn redact_opt(&self, text: Option<String>) -> Option<String> {
        text.map(|t| self.redact_error_text(&t))
    }

    /// Record an inference call with full client/user, requested/served model, and pricing_source attribution.
    #[allow(clippy::too_many_arguments)]
    pub fn record_full(
        &self,
        client: &str,
        user: &str,
        provider_entry: &str,
        model: &str,
        requested_model: Option<&str>,
        served_model: Option<&str>,
        key_alias: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
        cost_override_usd: Option<f64>,
        pricing_source: &str,
        status: &str,
        turn_type: &str,
        duration_ms: Option<i64>,
        error: Option<&str>,
    ) {
        self.record_full_with_ids(
            client,
            user,
            provider_entry,
            model,
            requested_model,
            served_model,
            key_alias,
            prompt_tokens,
            completion_tokens,
            cost_override_usd,
            pricing_source,
            status,
            turn_type,
            duration_ms,
            error,
            None,
            None,
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_full_with_ids(
        &self,
        client: &str,
        user: &str,
        provider_entry: &str,
        model: &str,
        requested_model: Option<&str>,
        served_model: Option<&str>,
        key_alias: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
        cost_override_usd: Option<f64>,
        pricing_source: &str,
        status: &str,
        turn_type: &str,
        duration_ms: Option<i64>,
        error: Option<&str>,
        request_id: Option<&str>,
        task_id: Option<&str>,
        run_id: Option<&str>,
    ) {
        let prov = provider_entry.to_lowercase();
        let now = Utc::now().timestamp();
        let total_tokens = prompt_tokens + completion_tokens;
        let pricing_target = served_model.unwrap_or(model);
        // No advertised price was carried through: record zero *with its
        // source* instead of inventing a cost from the model name. The
        // `cost_usd` column is NOT NULL, so `0.0` + `pricing_source =
        // "unknown"` is the honest representation of "price not known";
        // totals therefore understate unknown-priced usage rather than
        // fabricating a number. Local Ollama and `:free`-suffixed ids are
        // genuinely zero (see `estimate_cost`).
        let (cost, effective_pricing_source) = match cost_override_usd {
            Some(c) => (c, pricing_source),
            None if prov == "ollama" || prov.starts_with("local-ollama") => (0.0, "local_free"),
            None => match estimate_cost(pricing_target, prompt_tokens, completion_tokens) {
                Some(c) => (c, "advertised"),
                None => (
                    0.0,
                    if pricing_source == "table" {
                        "unknown"
                    } else {
                        pricing_source
                    },
                ),
            },
        };

        let req_m = requested_model
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("auto"))
            .map(|s| s.to_string());
        let srv_m = served_model
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "INSERT INTO ai_usage_ledger
                 (timestamp, client, user, provider, key_alias, model, requested_model, served_model, prompt_tokens, completion_tokens, total_tokens, cost_usd, pricing_source, status, turn_type, duration_ms, error, request_id, task_id, run_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
                params![
                    now,
                    client,
                    user,
                    prov,
                    key_alias,
                    model,
                    req_m,
                    srv_m,
                    prompt_tokens as i64,
                    completion_tokens as i64,
                    total_tokens as i64,
                    cost,
                    effective_pricing_source,
                    status,
                    turn_type,
                    duration_ms,
                    error.map(|e| self.redact_error_text(e)),
                    request_id,
                    task_id,
                    run_id
                ],
            );
        }
    }

    /// Backwards-compatible CLI record method.
    pub fn record(
        &mut self,
        provider_entry: &str,
        model: &str,
        key_alias: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
        status: &str,
        turn_type: &str,
    ) {
        self.record_full(
            "cli",
            "local",
            provider_entry,
            model,
            Some(model),
            None,
            key_alias,
            prompt_tokens,
            completion_tokens,
            None,
            "unknown",
            status,
            turn_type,
            None,
            None,
        );
    }

    pub fn router_state_snapshot(&self) -> RouterState {
        let mut state = RouterState::default();
        let Ok(conn) = self.conn.lock() else {
            return state;
        };
        if let Ok(mut stmt) = conn.prepare(
            "SELECT provider_entry, cooldown_until_unix, consecutive_failures, last_error, last_status FROM provider_health",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    EntryHealth {
                        cooldown_until_unix: r.get::<_, Option<i64>>(1)?.map(|v| v.max(0) as u64),
                        consecutive_failures: r.get::<_, i64>(2)?.max(0) as u32,
                        last_error: r.get(3)?,
                        last_status: r.get::<_, Option<i64>>(4)?.map(|v| v.clamp(0, u16::MAX as i64) as u16),
                    },
                ))
            }) {
                for (entry, mut health) in rows.flatten() {
                    health.last_error = self.redact_opt(health.last_error);
                    state.entries.insert(entry, health);
                }
            }
        }
        if let Ok(mut stmt) = conn.prepare(
            "SELECT provider_entry, key_alias, cooldown_until_unix, consecutive_failures, last_error, last_status FROM key_health",
        ) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    format!("{}:{}", r.get::<_, String>(0)?, r.get::<_, String>(1)?),
                    EntryHealth {
                        cooldown_until_unix: r.get::<_, Option<i64>>(2)?.map(|v| v.max(0) as u64),
                        consecutive_failures: r.get::<_, i64>(3)?.max(0) as u32,
                        last_error: r.get(4)?,
                        last_status: r.get::<_, Option<i64>>(5)?.map(|v| v.clamp(0, u16::MAX as i64) as u16),
                    },
                ))
            }) {
                for (key, mut health) in rows.flatten() {
                    health.last_error = self.redact_opt(health.last_error);
                    state.keys.insert(key, health);
                }
            }
        }
        state
    }

    /// Whether the legacy state.json import already landed in this
    /// ledger. The marker, not the rename, is the once-only record: a
    /// failed rename must not cause a re-import that clobbers newer
    /// sqlite health on the next boot.
    pub fn legacy_state_imported(&self) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.query_row(
            "SELECT COUNT(*) FROM router_state_imports WHERE marker = ?1",
            params![crate::health::LEGACY_STATE_IMPORT_MARKER],
            |r| r.get::<_, i64>(0),
        )
        .map(|count| count > 0)
        .unwrap_or(false)
    }

    pub fn import_router_state(&self, state: &RouterState) -> Result<()> {
        self.import_router_state_once(state).map(|_| ())
    }

    /// Import legacy health and record the marker in the same
    /// transaction. Returns `false` without touching health rows when
    /// the marker already exists.
    pub fn import_router_state_once(&self, state: &RouterState) -> Result<bool> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("ledger lock poisoned"))?;
        let tx = conn.transaction()?;
        let now_ms = Utc::now().timestamp_millis();
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO router_state_imports (marker, imported_at_ms) VALUES (?1, ?2)",
            params![crate::health::LEGACY_STATE_IMPORT_MARKER, now_ms],
        )?;
        if inserted == 0 {
            tx.commit()?;
            return Ok(false);
        }
        for (entry, health) in &state.entries {
            tx.execute(
                "INSERT INTO provider_health
                 (provider_entry, cooldown_until_unix, consecutive_failures, last_error, last_status, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(provider_entry) DO UPDATE SET
                   cooldown_until_unix = excluded.cooldown_until_unix,
                   consecutive_failures = excluded.consecutive_failures,
                   last_error = excluded.last_error,
                   last_status = excluded.last_status,
                   updated_at_ms = excluded.updated_at_ms",
                params![
                    entry,
                    health.cooldown_until_unix.map(|v| v as i64),
                    health.consecutive_failures as i64,
                    self.redact_opt(health.last_error.clone()),
                    health.last_status.map(|v| v as i64),
                    now_ms
                ],
            )?;
        }
        for (key_id, health) in &state.keys {
            let Some((entry, alias)) = key_id.split_once(':') else {
                return Err(anyhow::anyhow!(
                    "invalid key health id '{}': expected entry:alias",
                    key_id
                ));
            };
            tx.execute(
                "INSERT INTO key_health
                 (provider_entry, key_alias, cooldown_until_unix, consecutive_failures, last_error, last_status, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(provider_entry, key_alias) DO UPDATE SET
                   cooldown_until_unix = excluded.cooldown_until_unix,
                   consecutive_failures = excluded.consecutive_failures,
                   last_error = excluded.last_error,
                   last_status = excluded.last_status,
                   updated_at_ms = excluded.updated_at_ms",
                params![
                    entry,
                    alias,
                    health.cooldown_until_unix.map(|v| v as i64),
                    health.consecutive_failures as i64,
                    self.redact_opt(health.last_error.clone()),
                    health.last_status.map(|v| v as i64),
                    now_ms
                ],
            )?;
        }
        tx.commit()?;
        Ok(true)
    }

    pub fn provider_health(&self, provider_entry: &str) -> Option<EntryHealth> {
        let conn = self.conn.lock().ok()?;
        let health = conn.query_row(
            "SELECT cooldown_until_unix, consecutive_failures, last_error, last_status FROM provider_health WHERE provider_entry = ?1",
            params![provider_entry],
            |r| {
                Ok(EntryHealth {
                    cooldown_until_unix: r.get::<_, Option<i64>>(0)?.map(|v| v.max(0) as u64),
                    consecutive_failures: r.get::<_, i64>(1)?.max(0) as u32,
                    last_error: r.get(2)?,
                    last_status: r.get::<_, Option<i64>>(3)?.map(|v| v.clamp(0, u16::MAX as i64) as u16),
                })
            },
        )
        .ok();
        health.map(|mut h| {
            h.last_error = self.redact_opt(h.last_error);
            h
        })
    }

    pub fn is_provider_available(&self, provider_entry: &str, now_unix: u64) -> bool {
        self.provider_health(provider_entry)
            .and_then(|h| h.cooldown_until_unix)
            .map(|until| now_unix >= until)
            .unwrap_or(true)
    }

    pub fn remaining_provider_cooldown_secs(&self, provider_entry: &str, now_unix: u64) -> u64 {
        self.provider_health(provider_entry)
            .and_then(|h| h.cooldown_until_unix)
            .filter(|until| *until > now_unix)
            .map(|until| until - now_unix)
            .unwrap_or(0)
    }

    pub fn is_key_cooling_down(&self, provider_entry: &str, key_alias: &str) -> bool {
        let now = Utc::now().timestamp().max(0) as u64;
        self.key_cooldown_until(provider_entry, key_alias)
            .map(|until| now < until)
            .unwrap_or(false)
    }

    pub fn key_cooldown_until(&self, provider_entry: &str, key_alias: &str) -> Option<u64> {
        let conn = self.conn.lock().ok()?;
        conn.query_row(
            "SELECT cooldown_until_unix FROM key_health WHERE provider_entry = ?1 AND key_alias = ?2",
            params![provider_entry, key_alias],
            |r| r.get::<_, Option<i64>>(0),
        )
        .ok()
        .flatten()
        .map(|v| v.max(0) as u64)
    }

    pub fn record_provider_success(&self, provider_entry: &str) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "INSERT INTO provider_health
                 (provider_entry, cooldown_until_unix, consecutive_failures, last_error, last_status, updated_at_ms)
                 VALUES (?1, NULL, 0, NULL, 200, ?2)
                 ON CONFLICT(provider_entry) DO UPDATE SET
                   cooldown_until_unix = NULL,
                   consecutive_failures = 0,
                   last_error = NULL,
                   last_status = 200,
                   updated_at_ms = excluded.updated_at_ms",
                params![provider_entry, Utc::now().timestamp_millis()],
            );
        }
    }

    pub fn record_provider_failure(
        &self,
        provider_entry: &str,
        status: Option<u16>,
        error: &str,
        cooldown_secs: u64,
        now_unix: u64,
    ) {
        if let Ok(conn) = self.conn.lock() {
            let failures: i64 = conn
                .query_row(
                    "SELECT consecutive_failures FROM provider_health WHERE provider_entry = ?1",
                    params![provider_entry],
                    |r| r.get(0),
                )
                .unwrap_or(0)
                + 1;
            let multiplier = 2u64.pow((failures.max(1) as u32).min(5));
            let total_cooldown = cooldown_secs.saturating_mul(multiplier);
            let until = now_unix.saturating_add(total_cooldown);
            let _ = conn.execute(
                "INSERT INTO provider_health
                 (provider_entry, cooldown_until_unix, consecutive_failures, last_error, last_status, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(provider_entry) DO UPDATE SET
                   cooldown_until_unix = excluded.cooldown_until_unix,
                   consecutive_failures = excluded.consecutive_failures,
                   last_error = excluded.last_error,
                   last_status = excluded.last_status,
                   updated_at_ms = excluded.updated_at_ms",
                params![
                    provider_entry,
                    until as i64,
                    failures,
                    self.redact_error_text(error),
                    status.map(|v| v as i64),
                    Utc::now().timestamp_millis()
                ],
            );
            info!(
                "[health] Entry '{}' cooled down for {}s (failures: {}, status: {:?})",
                provider_entry, total_cooldown, failures, status
            );
        }
    }

    pub fn record_key_success(&self, provider_entry: &str, key_alias: &str) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "INSERT INTO key_health
                 (provider_entry, key_alias, cooldown_until_unix, consecutive_failures, last_error, last_status, updated_at_ms)
                 VALUES (?1, ?2, NULL, 0, NULL, 200, ?3)
                 ON CONFLICT(provider_entry, key_alias) DO UPDATE SET
                   cooldown_until_unix = NULL,
                   consecutive_failures = 0,
                   last_error = NULL,
                   last_status = 200,
                   updated_at_ms = excluded.updated_at_ms",
                params![provider_entry, key_alias, Utc::now().timestamp_millis()],
            );
        }
    }

    pub fn record_key_failure(
        &self,
        provider_entry: &str,
        key_alias: &str,
        cooldown_secs: u64,
        error: &str,
        status: Option<u16>,
    ) {
        if let Ok(conn) = self.conn.lock() {
            let failures: i64 = conn
                .query_row(
                    "SELECT consecutive_failures FROM key_health WHERE provider_entry = ?1 AND key_alias = ?2",
                    params![provider_entry, key_alias],
                    |r| r.get(0),
                )
                .unwrap_or(0)
                + 1;
            let exponent = ((failures.max(1) as u32).min(5)).saturating_sub(1);
            let effective_cooldown = cooldown_secs.saturating_mul(1u64 << exponent);
            let until = (Utc::now().timestamp().max(0) as u64).saturating_add(effective_cooldown);
            let _ = conn.execute(
                "INSERT INTO key_health
                 (provider_entry, key_alias, cooldown_until_unix, consecutive_failures, last_error, last_status, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(provider_entry, key_alias) DO UPDATE SET
                   cooldown_until_unix = excluded.cooldown_until_unix,
                   consecutive_failures = excluded.consecutive_failures,
                   last_error = excluded.last_error,
                   last_status = excluded.last_status,
                   updated_at_ms = excluded.updated_at_ms",
                params![
                    provider_entry,
                    key_alias,
                    until as i64,
                    failures,
                    self.redact_error_text(error),
                    status.map(|v| v as i64),
                    Utc::now().timestamp_millis()
                ],
            );
            info!(
                "[health] Key '{}' ({}) cooled down for {}s (failures: {})",
                key_alias, provider_entry, effective_cooldown, failures
            );
        }
    }

    /// Recorded attempt duration for one inference request, if a
    /// ledger row exists for it. `None` also when the row predates
    /// duration recording.
    pub fn recorded_duration_ms(&self, request_id: &str) -> Option<i64> {
        let conn = self.conn.lock().ok()?;
        conn.query_row(
            "SELECT duration_ms FROM ai_usage_ledger WHERE request_id = ?1 ORDER BY id DESC LIMIT 1",
            params![request_id],
            |r| r.get::<_, Option<i64>>(0),
        )
        .ok()
        .flatten()
    }

    /// Row-level ledger query for infra reporting: composed
    /// filters, newest first, limit capped at 500. Error text is
    /// redacted through the ledger redactor on read, so rows
    /// written before a secret was registered still report clean.
    pub fn query_rows(&self, query: &LedgerQuery) -> LedgerPage {
        use rusqlite::types::Value;
        let empty = LedgerPage {
            total: 0,
            rows: Vec::new(),
        };
        let mut conditions: Vec<String> = Vec::new();
        let mut params: Vec<Value> = Vec::new();
        let push_text = |conditions: &mut Vec<String>,
                             params: &mut Vec<Value>,
                             clause: &str,
                             value: &str| {
            conditions.push(clause.to_string());
            params.push(Value::Text(value.to_string()));
        };
        if let Some(provider) = query.provider.as_deref().filter(|s| !s.trim().is_empty()) {
            push_text(
                &mut conditions,
                &mut params,
                "provider = ? COLLATE NOCASE",
                provider.trim(),
            );
        }
        if let Some(entries) = &query.family_entries {
            if entries.is_empty() {
                conditions.push("1 = 0".to_string());
            } else {
                let marks = vec!["?"; entries.len()].join(", ");
                conditions.push(format!("provider COLLATE NOCASE IN ({marks})"));
                for entry in entries {
                    params.push(Value::Text(entry.clone()));
                }
            }
        }
        if let Some(model) = query.model.as_deref().filter(|s| !s.trim().is_empty()) {
            conditions.push(
                "(model = ? OR requested_model = ? OR served_model = ?)".to_string(),
            );
            for _ in 0..3 {
                params.push(Value::Text(model.trim().to_string()));
            }
        }
        if let Some(status) = query.status.as_deref().filter(|s| !s.trim().is_empty()) {
            push_text(
                &mut conditions,
                &mut params,
                "status = ? COLLATE NOCASE",
                status.trim(),
            );
        }
        if let Some(turn_type) = query
            .turn_type
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            push_text(
                &mut conditions,
                &mut params,
                "turn_type = ? COLLATE NOCASE",
                turn_type.trim(),
            );
        }
        if let Some(client) = query.client.as_deref().filter(|s| !s.trim().is_empty()) {
            push_text(
                &mut conditions,
                &mut params,
                "client = ? COLLATE NOCASE",
                client.trim(),
            );
        }
        if let Some(since) = query.since {
            conditions.push("timestamp >= ?".to_string());
            params.push(Value::Integer(since));
        }
        if let Some(until) = query.until {
            conditions.push("timestamp <= ?".to_string());
            params.push(Value::Integer(until));
        }
        if let Some(q) = query.q.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let escaped = q
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            let pattern = format!("%{escaped}%");
            conditions.push(
                "(model COLLATE NOCASE LIKE ? ESCAPE '\\' \
                  OR requested_model COLLATE NOCASE LIKE ? ESCAPE '\\' \
                  OR served_model COLLATE NOCASE LIKE ? ESCAPE '\\' \
                  OR client COLLATE NOCASE LIKE ? ESCAPE '\\' \
                  OR user COLLATE NOCASE LIKE ? ESCAPE '\\' \
                  OR provider COLLATE NOCASE LIKE ? ESCAPE '\\')"
                    .to_string(),
            );
            for _ in 0..6 {
                params.push(Value::Text(pattern.clone()));
            }
        }
        let where_clause = if conditions.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conditions.join(" AND "))
        };
        let Ok(conn) = self.conn.lock() else {
            return empty;
        };
        let total: u64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM ai_usage_ledger{where_clause}"),
                rusqlite::params_from_iter(params.iter()),
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as u64)
            .unwrap_or(0);
        let limit = query.limit.clamp(1, 500) as i64;
        let offset = query.offset.min(i64::MAX as usize) as i64;
        let mut page_params = params.clone();
        page_params.push(Value::Integer(limit));
        page_params.push(Value::Integer(offset));
        let sql = format!(
            "SELECT id, timestamp, client, user, provider, key_alias, model, \
                    requested_model, served_model, prompt_tokens, completion_tokens, \
                    total_tokens, cost_usd, pricing_source, status, turn_type, \
                    duration_ms, error, request_id, task_id, run_id \
             FROM ai_usage_ledger{where_clause} \
             ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?"
        );
        let Ok(mut stmt) = conn.prepare(&sql) else {
            return LedgerPage {
                total,
                rows: Vec::new(),
            };
        };
        let rows = stmt.query_map(rusqlite::params_from_iter(page_params.iter()), |r| {
            let provider_entry: String = r.get(4)?;
            Ok(LedgerRow {
                id: r.get(0)?,
                timestamp: r.get(1)?,
                client: r.get(2)?,
                user: r.get(3)?,
                family: family_from_entry_name(&provider_entry),
                provider_entry,
                key_alias: r.get(5)?,
                model: r.get(6)?,
                requested_model: r.get(7)?,
                served_model: r.get(8)?,
                prompt_tokens: r.get::<_, i64>(9)?.max(0) as u64,
                completion_tokens: r.get::<_, i64>(10)?.max(0) as u64,
                total_tokens: r.get::<_, i64>(11)?.max(0) as u64,
                cost_usd: r.get(12)?,
                pricing_source: r.get(13)?,
                status: r.get(14)?,
                turn_type: r.get(15)?,
                duration_ms: r.get(16)?,
                error: r.get(17)?,
                request_id: r.get(18)?,
                task_id: r.get(19)?,
                run_id: r.get(20)?,
            })
        });
        let mut out: Vec<LedgerRow> = match rows {
            Ok(iter) => iter.flatten().collect(),
            Err(_) => Vec::new(),
        };
        for row in &mut out {
            row.error = self.redact_opt(row.error.take());
        }
        LedgerPage { total, rows: out }
    }

    pub fn quota_snapshot(&self, provider: &str) -> QuotaSnapshot {
        let prov = provider.to_lowercase();
        let mut snapshot = QuotaSnapshot {
            provider: prov.clone(),
            daily_token_cap: 0,
            daily_request_cap: 0,
            monthly_token_cap: 0,
            daily_tokens_used: 0,
            daily_requests_used: 0,
            monthly_tokens_used: 0,
            paused: false,
            cooldown_until_unix: None,
        };
        let Ok(conn) = self.conn.lock() else {
            return snapshot;
        };
        if let Ok((daily_tokens, daily_requests, monthly_tokens, paused, cooldown_until)) = conn.query_row(
            "SELECT daily_tokens, daily_requests, monthly_tokens, paused, cooldown_until FROM ai_quotas WHERE provider = ?1",
            params![prov],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?, r.get::<_, i64>(4)?)),
        ) {
            snapshot.daily_token_cap = daily_tokens.max(0) as u64;
            snapshot.daily_request_cap = daily_requests.max(0) as u64;
            snapshot.monthly_token_cap = monthly_tokens.max(0) as u64;
            snapshot.paused = paused == 1;
            if cooldown_until > 0 {
                snapshot.cooldown_until_unix = Some(cooldown_until as u64);
            }
        }
        if let Ok(health_until) = conn.query_row(
            "SELECT cooldown_until_unix FROM provider_health WHERE provider_entry = ?1",
            params![provider],
            |r| r.get::<_, Option<i64>>(0),
        ) {
            if let Some(until) = health_until.filter(|v| *v > 0).map(|v| v as u64) {
                snapshot.cooldown_until_unix = Some(
                    snapshot
                        .cooldown_until_unix
                        .map(|existing| existing.max(until))
                        .unwrap_or(until),
                );
            }
        }
        let day_start = start_of_utc_day();
        let month_start = start_of_utc_month();
        if let Ok((requests, tokens)) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(total_tokens), 0) FROM ai_usage_ledger WHERE provider = ?1 AND timestamp >= ?2",
            params![prov, day_start],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        ) {
            snapshot.daily_requests_used = requests.max(0) as u64;
            snapshot.daily_tokens_used = tokens.max(0) as u64;
        }
        if let Ok(tokens) = conn.query_row(
            "SELECT COALESCE(SUM(total_tokens), 0) FROM ai_usage_ledger WHERE provider = ?1 AND timestamp >= ?2",
            params![prov, month_start],
            |r| r.get::<_, i64>(0),
        ) {
            snapshot.monthly_tokens_used = tokens.max(0) as u64;
        }
        snapshot
    }

    /// Check whether a provider is eligible for rotation based on pause, cooldown, daily/monthly quotas.
    pub fn available_for_rotation(&self, provider: &str) -> bool {
        let prov = provider.to_lowercase();
        if prov == "ollama" || prov.starts_with("local-ollama") {
            return true;
        }
        let snapshot = self.quota_snapshot(provider);
        if snapshot.paused || snapshot.is_cooling_down(Utc::now().timestamp().max(0) as u64) {
            return false;
        }
        if snapshot.daily_token_cap > 0 && snapshot.daily_tokens_used >= snapshot.daily_token_cap {
            return false;
        }
        if snapshot.daily_request_cap > 0
            && snapshot.daily_requests_used >= snapshot.daily_request_cap
        {
            return false;
        }
        if snapshot.monthly_token_cap > 0
            && snapshot.monthly_tokens_used >= snapshot.monthly_token_cap
        {
            return false;
        }
        true
    }

    pub fn trigger_cooldown(&self, provider: &str, seconds: u64, reason: &str) {
        let prov = provider.to_lowercase();
        let until = Utc::now().timestamp() + seconds as i64;
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "INSERT INTO ai_quotas (provider, cooldown_until) VALUES (?1, ?2)
                 ON CONFLICT(provider) DO UPDATE SET cooldown_until = excluded.cooldown_until",
                params![prov, until],
            );
            info!(
                "[ledger] Provider '{}' entered cooldown for {}s ({})",
                prov, seconds, reason
            );
        }
    }

    pub fn reset_cooldown(&self, provider: &str) {
        let prov = provider.to_lowercase();
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "UPDATE ai_quotas SET cooldown_until = 0 WHERE provider = ?1",
                params![prov],
            );
            let _ = conn.execute(
                "UPDATE provider_health SET cooldown_until_unix = NULL, updated_at_ms = ?2 WHERE provider_entry = ?1",
                params![provider, Utc::now().timestamp_millis()],
            );
        }
    }

    pub fn pause(&self, provider: &str) {
        let prov = provider.to_lowercase();
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "INSERT INTO ai_quotas (provider, paused) VALUES (?1, 1)
                 ON CONFLICT(provider) DO UPDATE SET paused = 1",
                params![prov],
            );
        }
    }

    pub fn resume(&self, provider: &str) {
        let prov = provider.to_lowercase();
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "UPDATE ai_quotas SET paused = 0, cooldown_until = 0 WHERE provider = ?1",
                params![prov],
            );
            let _ = conn.execute(
                "UPDATE provider_health SET cooldown_until_unix = NULL, updated_at_ms = ?2 WHERE provider_entry = ?1",
                params![provider, Utc::now().timestamp_millis()],
            );
        }
    }

    pub fn set_quota(&self, provider: &str, quota_type: &str, limit: u64) -> bool {
        let prov = provider.to_lowercase();
        let col = match quota_type.to_lowercase().as_str() {
            "tokens" | "daily_tokens" => "daily_tokens",
            "requests" | "daily_requests" => "daily_requests",
            "monthly" | "monthly_tokens" => "monthly_tokens",
            _ => return false,
        };
        let sql = format!(
            "INSERT INTO ai_quotas (provider, {col}) VALUES (?1, ?2)
             ON CONFLICT(provider) DO UPDATE SET {col} = excluded.{col}"
        );
        if let Ok(conn) = self.conn.lock() {
            let ok = conn.execute(&sql, params![prov, limit as i64]).is_ok();
            if ok {
                if let Ok(mut overrides) = self.runtime_quota_overrides.lock() {
                    overrides.insert(prov);
                }
            }
            ok
        } else {
            false
        }
    }

    pub fn daily_summary(&self, provider_filter: Option<&str>) -> Vec<DailyProviderSummary> {
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let day_start = start_of_utc_day();
        let now = Utc::now().timestamp();

        let sql = if provider_filter.is_some() {
            "SELECT provider, COUNT(*), COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0),
                    COALESCE(SUM(total_tokens), 0), COALESCE(SUM(cost_usd), 0.0),
                    SUM(CASE WHEN status != 'success' THEN 1 ELSE 0 END)
             FROM ai_usage_ledger WHERE timestamp >= ?1 AND provider = ?2
             GROUP BY provider ORDER BY SUM(total_tokens) DESC"
        } else {
            "SELECT provider, COUNT(*), COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0),
                    COALESCE(SUM(total_tokens), 0), COALESCE(SUM(cost_usd), 0.0),
                    SUM(CASE WHEN status != 'success' THEN 1 ELSE 0 END)
             FROM ai_usage_ledger WHERE timestamp >= ?1
             GROUP BY provider ORDER BY SUM(total_tokens) DESC"
        };

        let mut stmt = match conn.prepare(sql) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows: Vec<(String, i64, i64, i64, i64, f64, i64)> = if let Some(p) = provider_filter {
            stmt.query_map(params![day_start, p.to_lowercase()], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })
            .ok()
            .map(|it| it.flatten().collect())
            .unwrap_or_default()
        } else {
            stmt.query_map(params![day_start], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })
            .ok()
            .map(|it| it.flatten().collect())
            .unwrap_or_default()
        };

        rows.into_iter()
            .map(|(prov, reqs, p_tok, c_tok, t_tok, cost, errs)| {
                let (tok_q, req_q, paused, cd_until): (i64, i64, i64, i64) = conn
                    .query_row(
                        "SELECT daily_tokens, daily_requests, paused, cooldown_until FROM ai_quotas WHERE provider = ?1",
                        params![prov],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .unwrap_or((0, 0, 0, 0));

                let health_cd_until: i64 = conn
                    .query_row(
                        "SELECT cooldown_until_unix FROM provider_health WHERE provider_entry = ?1",
                        params![prov],
                        |r| r.get::<_, Option<i64>>(0),
                    )
                    .ok()
                    .flatten()
                    .unwrap_or(0);
                let cd_until = cd_until.max(health_cd_until);
                let pct_tokens = if tok_q > 0 {
                    Some(((t_tok as f64 / tok_q as f64) * 1000.0).round() / 10.0)
                } else {
                    None
                };
                let pct_requests = if req_q > 0 {
                    Some(((reqs as f64 / req_q as f64) * 1000.0).round() / 10.0)
                } else {
                    None
                };
                let cooling_down = cd_until > now;
                let cooldown_remaining_secs = if cooling_down { (cd_until - now) as u64 } else { 0 };

                DailyProviderSummary {
                    provider: prov,
                    requests: reqs.max(0) as u64,
                    prompt_tokens: p_tok.max(0) as u64,
                    completion_tokens: c_tok.max(0) as u64,
                    total_tokens: t_tok.max(0) as u64,
                    cost_usd: cost,
                    errors: errs.max(0) as u64,
                    token_quota: tok_q.max(0) as u64,
                    request_quota: req_q.max(0) as u64,
                    pct_tokens,
                    pct_requests,
                    paused: paused == 1,
                    cooling_down,
                    cooldown_remaining_secs,
                }
            })
            .collect()
    }

    pub fn monthly_summary(&self) -> Vec<MonthlyProviderSummary> {
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let month_start = start_of_utc_month();

        let mut stmt = match conn.prepare(
            "SELECT provider, COUNT(*), COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0),
                    COALESCE(SUM(total_tokens), 0), COALESCE(SUM(cost_usd), 0.0)
             FROM ai_usage_ledger WHERE timestamp >= ?1
             GROUP BY provider ORDER BY SUM(total_tokens) DESC",
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        stmt.query_map(params![month_start], |r| {
            Ok(MonthlyProviderSummary {
                provider: r.get(0)?,
                requests: r.get::<_, i64>(1)?.max(0) as u64,
                prompt_tokens: r.get::<_, i64>(2)?.max(0) as u64,
                completion_tokens: r.get::<_, i64>(3)?.max(0) as u64,
                total_tokens: r.get::<_, i64>(4)?.max(0) as u64,
                cost_usd: r.get(5)?,
            })
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default()
    }

    pub fn quota_statuses(&self, providers: &[(String, bool)]) -> Vec<QuotaStatus> {
        self.quota_statuses_with_reported(providers, &HashMap::new())
    }

    pub fn quota_statuses_with_reported(
        &self,
        providers: &[(String, bool)],
        reported: &HashMap<String, ProviderReportedQuota>,
    ) -> Vec<QuotaStatus> {
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };
        let now = Utc::now().timestamp();
        let day_start = start_of_utc_day();
        let month_start = start_of_utc_month();

        providers
            .iter()
            .map(|(prov_name, ready)| {
                let prov = prov_name.to_lowercase();
                let from_file = self
                    .quotas_from_file
                    .lock()
                    .map(|g| g.contains(&prov))
                    .unwrap_or(false);
                let q_row: Option<(i64, i64, i64, i64, i64)> = conn
                    .query_row(
                        "SELECT daily_tokens, daily_requests, monthly_tokens, paused, cooldown_until FROM ai_quotas WHERE provider = ?1",
                        params![prov],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )
                    .ok();
                let has_db_row = q_row.is_some();
                let (tok_q, req_q, month_q, paused, quota_cd_until) =
                    q_row.unwrap_or((0, 0, 0, 0, 0));
                let health_cd_until: i64 = conn
                    .query_row(
                        "SELECT cooldown_until_unix FROM provider_health WHERE provider_entry = ?1",
                        params![prov_name],
                        |r| r.get::<_, Option<i64>>(0),
                    )
                    .ok()
                    .flatten()
                    .unwrap_or(0);
                let cd_until = quota_cd_until.max(health_cd_until);

                let (daily_reqs, daily_toks): (i64, i64) = conn
                    .query_row(
                        "SELECT COUNT(*), COALESCE(SUM(total_tokens), 0) FROM ai_usage_ledger WHERE provider = ?1 AND timestamp >= ?2",
                        params![prov, day_start],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap_or((0, 0));

                let monthly_toks: i64 = conn
                    .query_row(
                        "SELECT COALESCE(SUM(total_tokens), 0) FROM ai_usage_ledger WHERE provider = ?1 AND timestamp >= ?2",
                        params![prov, month_start],
                        |r| r.get(0),
                    )
                    .unwrap_or(0);

                let is_paused = paused == 1;
                let cooling_down = cd_until > now;
                let cooldown_remaining_secs = if cooling_down { (cd_until - now) as u64 } else { 0 };

                let pct_tokens = if tok_q > 0 {
                    Some(((daily_toks as f64 / tok_q as f64) * 1000.0).round() / 10.0)
                } else {
                    None
                };
                let pct_requests = if req_q > 0 {
                    Some(((daily_reqs as f64 / req_q as f64) * 1000.0).round() / 10.0)
                } else {
                    None
                };

                let exhausted = (tok_q > 0 && daily_toks >= tok_q)
                    || (req_q > 0 && daily_reqs >= req_q)
                    || (month_q > 0 && monthly_toks >= month_q);

                let in_rotation = !is_paused && !cooling_down && !exhausted && *ready;

                let prov_reported = reported.get(&prov).or_else(|| reported.get(prov_name)).cloned();
                // `cap_source` names the origin of the *enforced* cap only.
                // Provider-reported numbers (rate-limit headers, OpenRouter
                // /api/v1/key) are not enforced by the harness — they ride
                // alongside in `provider_reported` with their own mechanism —
                // so they must not be folded into this string. The old
                // `provider_reported:<mech>+harness_config` form conflated
                // the two and is dropped.
                let runtime_overrides = self
                    .runtime_quota_overrides
                    .lock()
                    .map(|g| g.contains(&prov))
                    .unwrap_or(false);
                let cap_source = if prov == "ollama" || prov.starts_with("local-ollama") {
                    "none (local)".to_string()
                } else if runtime_overrides {
                    "runtime (POST /quota/action set_quota)".to_string()
                } else if !has_db_row || (tok_q == 0 && req_q == 0 && month_q == 0) {
                    "harness_config:unlimited".to_string()
                } else if from_file {
                    "harness_config (providers.toml)".to_string()
                } else {
                    "harness_default (config.rs::default_quota_caps)".to_string()
                };

                QuotaStatus {
                    provider: prov_name.clone(),
                    in_rotation,
                    ready: *ready,
                    paused: is_paused,
                    cooling_down,
                    cooldown_remaining_secs,
                    exhausted,
                    daily_tokens: daily_toks.max(0) as u64,
                    token_quota: tok_q.max(0) as u64,
                    pct_tokens,
                    daily_requests: daily_reqs.max(0) as u64,
                    request_quota: req_q.max(0) as u64,
                    pct_requests,
                    monthly_tokens: monthly_toks.max(0) as u64,
                    monthly_token_quota: month_q.max(0) as u64,
                    cap_source,
                    provider_reported: prov_reported,
                }
            })
            .collect()
    }

    pub fn compute_stats(&self) -> LedgerStats {
        self.compute_stats_for_period(UsagePeriod::AllTime)
    }

    pub fn compute_stats_for_period(&self, period: UsagePeriod) -> LedgerStats {
        let mut stats = LedgerStats::default();
        let conn = match self.conn.lock() {
            Ok(c) => c,
            Err(_) => return stats,
        };
        let day_start = start_of_utc_day();
        let month_start = start_of_utc_month();
        let scope_cutoff = match period {
            UsagePeriod::AllTime => i64::MIN,
            UsagePeriod::Monthly => month_start,
            UsagePeriod::Daily => day_start,
        };

        let mut stmt = match conn.prepare(
            "SELECT timestamp, client, user, provider, key_alias, model, requested_model, served_model,
                    prompt_tokens, completion_tokens, total_tokens, cost_usd, pricing_source, status, turn_type
             FROM ai_usage_ledger",
        ) {
            Ok(s) => s,
            Err(_) => return stats,
        };

        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, i64>(8)?.max(0) as u64,
                r.get::<_, i64>(9)?.max(0) as u64,
                r.get::<_, i64>(10)?.max(0) as u64,
                r.get::<_, f64>(11)?,
                r.get::<_, String>(12)?,
                r.get::<_, String>(13)?,
                r.get::<_, String>(14)?,
            ))
        });

        if let Ok(iter) = rows {
            for (
                ts,
                client,
                user,
                provider,
                key_alias,
                _model,
                requested_model_opt,
                served_model_opt,
                p_tok,
                c_tok,
                t_tok,
                cost,
                pricing_source,
                status,
                turn_type,
            ) in iter.flatten()
            {
                // Totals always preserve all-time + today fields (`calls_today`, `cost_today`, etc.)
                stats.total_calls += 1;
                stats.total_prompt_tokens += p_tok;
                stats.total_completion_tokens += c_tok;
                stats.total_tokens += t_tok;
                stats.total_estimated_cost_usd += cost;

                if ts >= day_start {
                    stats.calls_today += 1;
                    stats.tokens_today += t_tok;
                    stats.cost_today += cost;
                }

                // Scope `by_*` maps by `?period=`
                if ts < scope_cutoff {
                    continue;
                }

                let is_success = status == "success";
                let is_429 = status.contains("429") || status.contains("rate_limit");
                let ts_rfc = Utc.timestamp_opt(ts, 0).single().map(|d| d.to_rfc3339());

                // 1. by_provider (with key_breakdown)
                let prov = stats.by_provider.entry(provider.clone()).or_default();
                prov.total_calls += 1;
                if is_success {
                    prov.successful_calls += 1;
                } else if is_429 {
                    prov.rate_limit_429_calls += 1;
                }
                prov.prompt_tokens += p_tok;
                prov.completion_tokens += c_tok;
                prov.total_tokens += t_tok;
                prov.estimated_cost_usd += cost;

                let key_sum = prov.key_breakdown.entry(key_alias).or_default();
                key_sum.total_calls += 1;
                if is_success {
                    key_sum.successful_calls += 1;
                } else if is_429 {
                    key_sum.rate_limit_429_calls += 1;
                }
                key_sum.prompt_tokens += p_tok;
                key_sum.completion_tokens += c_tok;
                key_sum.total_tokens += t_tok;
                key_sum.estimated_cost_usd += cost;
                key_sum.last_used = newer_last_used(&key_sum.last_used, &ts_rfc);

                // 2. by_model ("<requested> -> <served>")
                // Labels are canonicalised (leading `~` stripped) so the
                // same model never splits a pair; the DB keeps ids verbatim.
                let req_label = canonical_model_id(
                    requested_model_opt
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("auto"),
                )
                .to_string();
                let srv_label = canonical_model_id(
                    served_model_opt
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("unknown"),
                )
                .to_string();
                let pair_key = format!("{} -> {}", req_label, srv_label);
                let is_sub = requested_model_opt.is_some()
                    && served_model_opt.is_some()
                    && req_label != srv_label;

                let pair = stats
                    .by_model
                    .entry(pair_key)
                    .or_insert_with(|| ModelPairSummary {
                        requested_model: req_label.clone(),
                        served_model: srv_label.clone(),
                        provider: provider.clone(),
                        pricing_source: pricing_source.clone(),
                        ..Default::default()
                    });
                pair.provider = provider;
                pair.total_calls += 1;
                if is_success {
                    pair.successful_calls += 1;
                } else {
                    pair.errors += 1;
                    if is_429 {
                        pair.rate_limit_429_calls += 1;
                    }
                }
                pair.prompt_tokens += p_tok;
                pair.completion_tokens += c_tok;
                pair.total_tokens += t_tok;
                pair.estimated_cost_usd += cost;
                if is_sub {
                    pair.substitutions += 1;
                }
                if pair.pricing_source != pricing_source {
                    pair.pricing_source = "mixed".to_string();
                }
                pair.last_used = newer_last_used(&pair.last_used, &ts_rfc);

                // 3. by_caller (keyed by user)
                let caller = stats.by_caller.entry(user).or_default();
                caller.total_calls += 1;
                if is_success {
                    caller.successful_calls += 1;
                } else {
                    caller.errors += 1;
                    if is_429 {
                        caller.rate_limit_429_calls += 1;
                    }
                }
                caller.prompt_tokens += p_tok;
                caller.completion_tokens += c_tok;
                caller.total_tokens += t_tok;
                caller.estimated_cost_usd += cost;
                caller.last_used = newer_last_used(&caller.last_used, &ts_rfc);

                let cli = caller.clients.entry(client).or_default();
                cli.total_calls += 1;
                if is_success {
                    cli.successful_calls += 1;
                }
                cli.total_tokens += t_tok;
                cli.estimated_cost_usd += cost;

                let cm = caller.by_model.entry(srv_label).or_default();
                cm.total_calls += 1;
                cm.total_tokens += t_tok;
                cm.estimated_cost_usd += cost;

                let tt = caller.by_turn_type.entry(turn_type).or_default();
                tt.total_calls += 1;
                tt.total_tokens += t_tok;
                tt.estimated_cost_usd += cost;
            }
        }

        stats
    }
}

/// Estimates token count from text using standard 3.8 chars/token ratio (ported from tcpbot).
pub fn estimate_tokens(text: &str) -> u64 {
    if text.is_empty() {
        return 0;
    }
    ((text.len() as f64) / 3.8).ceil() as u64
}

pub fn mask_key(key: &str) -> String {
    if key.len() <= 8 {
        return "****".to_string();
    }
    format!("{}...{}", &key[..4], &key[key.len() - 4..])
}

/// Cost knowable from the model id alone, without advertised pricing.
///
/// Only a `:free` suffix -- the provider's own free-tier marker in the
/// advertised id -- proves a zero price. Anything else returns `None`:
/// pricing must come from the provider's advertised model list (carried
/// through negotiation), never from a model-family substring table, which
/// rots the moment a provider renames or reprices a model. Callers record
/// `None` as zero with `pricing_source = "unknown"`.
pub fn estimate_cost(model: &str, _in_tokens: u64, _out_tokens: u64) -> Option<f64> {
    if model.to_lowercase().ends_with(":free") {
        Some(0.0)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sqlite_ledger_and_quotas() {
        let mut ledger = Ledger::open(Some(Path::new(":memory:"))).unwrap();
        assert!(ledger.available_for_rotation("groq"));
        ledger.set_quota("groq", "daily_requests", 2);
        ledger.record("groq", "test-model", "k1", 100, 50, "success", "test");
        assert!(ledger.available_for_rotation("groq"));
        ledger.record("groq", "test-model", "k1", 100, 50, "success", "test");
        assert!(!ledger.available_for_rotation("groq"));

        ledger.pause("openrouter");
        assert!(!ledger.available_for_rotation("openrouter"));
        ledger.resume("openrouter");
        assert!(ledger.available_for_rotation("openrouter"));

        let summary = ledger.daily_summary(Some("groq"));
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].requests, 2);
        assert_eq!(summary[0].total_tokens, 300);
    }

    #[test]
    fn test_backfill_on_legacy_table() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE ai_usage_ledger (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                client TEXT NOT NULL DEFAULT 'cli',
                user TEXT NOT NULL DEFAULT 'local',
                provider TEXT NOT NULL,
                key_alias TEXT NOT NULL DEFAULT 'default',
                model TEXT NOT NULL,
                prompt_tokens INTEGER NOT NULL DEFAULT 0,
                completion_tokens INTEGER NOT NULL DEFAULT 0,
                total_tokens INTEGER NOT NULL DEFAULT 0,
                cost_usd REAL NOT NULL DEFAULT 0.0,
                status TEXT NOT NULL DEFAULT 'success',
                turn_type TEXT NOT NULL DEFAULT 'agent_step'
            );
            CREATE TABLE ai_quotas (
                provider TEXT PRIMARY KEY,
                daily_tokens INTEGER NOT NULL DEFAULT 0,
                daily_requests INTEGER NOT NULL DEFAULT 0,
                monthly_tokens INTEGER NOT NULL DEFAULT 0,
                paused INTEGER NOT NULL DEFAULT 0,
                cooldown_until INTEGER NOT NULL DEFAULT 0
            );",
        )
        .unwrap();
        let now = Utc::now().timestamp();
        conn.execute(
            "INSERT INTO ai_usage_ledger (timestamp, provider, model, prompt_tokens, completion_tokens, total_tokens, cost_usd)
             VALUES (?1, 'openrouter', 'vendor/acme-free-x:free', 100, 50, 150, 0.0)",
            params![now],
        )
        .unwrap();

        migrate_and_backfill(&conn).unwrap();

        let (req, srv, psrc): (Option<String>, Option<String>, String) = conn
            .query_row(
                "SELECT requested_model, served_model, pricing_source FROM ai_usage_ledger WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(req.as_deref(), Some("vendor/acme-free-x:free"));
        assert_eq!(srv, None);
        assert_eq!(psrc, "unknown");
    }

    #[test]
    fn test_by_model_by_caller_and_period_scoping() {
        let ledger = Ledger::open(Some(Path::new(":memory:"))).unwrap();
        // 1. Substitution: requested free model, served paid model
        ledger.record_full(
            "gigglebitch-builder",
            "discord:729398719027478638",
            "openrouter",
            "vendor/acme-paid-x",
            Some("vendor/acme-free-x:free"),
            Some("vendor/acme-paid-x"),
            "primary_openrouter",
            5591,
            129,
            Some(0.0006107),
            "advertised",
            "success",
            "agent_step",
            None,
            None,
        );
        // 2. Second turn type for same user
        ledger.record_full(
            "http",
            "discord:729398719027478638",
            "openrouter",
            "vendor/acme-paid-x",
            Some("vendor/acme-paid-x"),
            Some("vendor/acme-paid-x"),
            "primary_openrouter",
            100,
            20,
            Some(0.0001),
            "advertised",
            "success",
            "http_chat",
            None,
            None,
        );
        // 3. Auto request
        ledger.record_full(
            "http",
            "anonymous",
            "local-ollama",
            "acme-local-x:latest",
            None,
            Some("acme-local-x:latest"),
            "local",
            10,
            5,
            Some(0.0),
            "local_free",
            "success",
            "http_chat",
            None,
            None,
        );

        let stats = ledger.compute_stats_for_period(UsagePeriod::AllTime);
        let pair = stats
            .by_model
            .get("vendor/acme-free-x:free -> vendor/acme-paid-x")
            .unwrap();
        assert_eq!(pair.substitutions, 1);
        assert_eq!(pair.pricing_source, "advertised");

        let auto_pair = stats.by_model.get("auto -> acme-local-x:latest").unwrap();
        assert_eq!(auto_pair.substitutions, 0);

        let caller = stats.by_caller.get("discord:729398719027478638").unwrap();
        assert_eq!(caller.total_calls, 2);
        assert_eq!(
            caller.by_turn_type.get("agent_step").unwrap().total_calls,
            1
        );
        assert_eq!(caller.by_turn_type.get("http_chat").unwrap().total_calls, 1);
        assert_eq!(
            caller
                .by_model
                .get("vendor/acme-paid-x")
                .unwrap()
                .total_calls,
            2
        );

        // Sum of by_model costs == sum of by_caller costs == totals
        let sum_model: f64 = stats.by_model.values().map(|v| v.estimated_cost_usd).sum();
        let sum_caller: f64 = stats.by_caller.values().map(|v| v.estimated_cost_usd).sum();
        assert!((sum_model - stats.total_estimated_cost_usd).abs() < 1e-12);
        assert!((sum_caller - stats.total_estimated_cost_usd).abs() < 1e-12);

        assert!(UsagePeriod::parse(Some("bogus")).is_err());
        assert_eq!(UsagePeriod::parse(None).unwrap(), UsagePeriod::AllTime);
    }

    #[test]
    fn test_tilde_prefix_canonicalised_in_pair_key() {
        // `~x` requested / `x` served is the same model, not a substitution,
        // and must not split the pair from a plain `x -> x` row.
        let ledger = Ledger::open(Some(Path::new(":memory:"))).unwrap();
        ledger.record_full(
            "http",
            "anonymous",
            "openrouter",
            "model-a",
            Some("~model-a"),
            Some("model-a"),
            "k1",
            100,
            50,
            Some(0.0001),
            "advertised",
            "success",
            "http_chat",
            None,
            None,
        );
        ledger.record_full(
            "http",
            "anonymous",
            "openrouter",
            "model-b",
            Some("model-a"),
            Some("model-b"),
            "k1",
            100,
            50,
            Some(0.0002),
            "advertised",
            "success",
            "http_chat",
            None,
            None,
        );

        let stats = ledger.compute_stats_for_period(UsagePeriod::AllTime);
        assert!(
            !stats.by_model.keys().any(|k| k.starts_with('~')),
            "no pair key may carry a leading ~: {:?}",
            stats.by_model.keys().collect::<Vec<_>>()
        );
        let same = stats.by_model.get("model-a -> model-a").unwrap();
        assert_eq!(same.substitutions, 0);
        assert_eq!(same.total_calls, 1);
        let sub = stats.by_model.get("model-a -> model-b").unwrap();
        assert_eq!(sub.substitutions, 1);
        // The DB itself keeps ids verbatim; only the key canonicalises.
        let stored_req: String = ledger
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT requested_model FROM ai_usage_ledger WHERE served_model = 'model-a'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(stored_req, "~model-a");
    }

    #[test]
    fn test_period_scoping_excludes_old_rows_from_by_views() {
        let ledger = Ledger::open(Some(Path::new(":memory:"))).unwrap();
        // One row last month, one row today, inserted directly so the
        // timestamp is controlled (record_full always stamps now).
        let now = Utc::now().timestamp();
        let last_month = start_of_utc_month() - 86_400;
        {
            let conn = ledger.conn.lock().unwrap();
            // Deliberately insert the old row *after* the new one: the scan
            // has no ORDER BY, so `last_used` must be the max timestamp,
            // not the last row scanned.
            for (ts, model) in [(now, "new-model"), (last_month, "old-model")] {
                conn.execute(
                    "INSERT INTO ai_usage_ledger
                     (timestamp, client, user, provider, key_alias, model, requested_model, served_model,
                      prompt_tokens, completion_tokens, total_tokens, cost_usd, pricing_source, status, turn_type)
                     VALUES (?1, 'http', 'anonymous', 'groq', 'k1', ?2, ?2, ?2, 100, 50, 150, 0.001, 'table', 'success', 'http_chat')",
                    params![ts, model],
                )
                .unwrap();
            }
        }

        let daily = ledger.compute_stats_for_period(UsagePeriod::Daily);
        assert_eq!(daily.total_calls, 2, "totals stay all-time by design");
        assert_eq!(daily.by_provider.len(), 1);
        assert_eq!(daily.by_provider["groq"].total_calls, 1);
        assert!(daily.by_model.contains_key("new-model -> new-model"));
        assert!(!daily.by_model.contains_key("old-model -> old-model"));

        let monthly = ledger.compute_stats_for_period(UsagePeriod::Monthly);
        assert_eq!(monthly.by_provider["groq"].total_calls, 1);
        assert!(!monthly.by_model.contains_key("old-model -> old-model"));

        let all = ledger.compute_stats_for_period(UsagePeriod::AllTime);
        assert_eq!(all.by_provider["groq"].total_calls, 2);
        assert_eq!(all.by_model.len(), 2);
        // last_used is the newest call even though the old row was scanned last.
        let now_rfc = Utc.timestamp_opt(now, 0).single().map(|d| d.to_rfc3339());
        assert_eq!(all.by_caller["anonymous"].last_used, now_rfc);
        assert_eq!(all.by_model["new-model -> new-model"].last_used, now_rfc);
        // Scoped views reconcile with the totals they scope.
        let sum_daily: f64 = daily.by_model.values().map(|v| v.estimated_cost_usd).sum();
        assert!((sum_daily - 0.001).abs() < 1e-12);
    }

    #[test]
    fn test_migration_on_file_copy_preserves_totals() {
        // Build a legacy-schema ledger file (no new columns), snapshot its
        // totals with raw SQL, then open it through Ledger::open (which
        // migrates + backfills) and assert nothing moved.
        let dir = std::env::temp_dir().join("harness-accounting-migration-test");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("legacy.sqlite3");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(dir.join("legacy.sqlite3-wal"));
        let _ = std::fs::remove_file(dir.join("legacy.sqlite3-shm"));

        let now = Utc::now().timestamp();
        let (calls_before, tokens_before, cost_before) = {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE ai_usage_ledger (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp INTEGER NOT NULL,
                    client TEXT NOT NULL DEFAULT 'cli',
                    user TEXT NOT NULL DEFAULT 'local',
                    provider TEXT NOT NULL,
                    key_alias TEXT NOT NULL DEFAULT 'default',
                    model TEXT NOT NULL,
                    prompt_tokens INTEGER NOT NULL DEFAULT 0,
                    completion_tokens INTEGER NOT NULL DEFAULT 0,
                    total_tokens INTEGER NOT NULL DEFAULT 0,
                    cost_usd REAL NOT NULL DEFAULT 0.0,
                    status TEXT NOT NULL DEFAULT 'success',
                    turn_type TEXT NOT NULL DEFAULT 'agent_step'
                );
                CREATE TABLE ai_quotas (
                    provider TEXT PRIMARY KEY,
                    daily_tokens INTEGER NOT NULL DEFAULT 0,
                    daily_requests INTEGER NOT NULL DEFAULT 0,
                    monthly_tokens INTEGER NOT NULL DEFAULT 0,
                    paused INTEGER NOT NULL DEFAULT 0,
                    cooldown_until INTEGER NOT NULL DEFAULT 0
                );",
            )
            .unwrap();
            for (i, (model, toks, cost)) in [
                ("vendor/acme-free-x:free", 150i64, 0.0f64),
                ("vendor/acme-paid-x", 5720, 0.0006107),
                ("acme-chat-x", 300, 0.0002),
            ]
            .iter()
            .enumerate()
            {
                conn.execute(
                    "INSERT INTO ai_usage_ledger
                     (timestamp, provider, model, prompt_tokens, completion_tokens, total_tokens, cost_usd)
                     VALUES (?1, 'openrouter', ?2, 100, ?3, ?3, ?4)",
                    params![now - (i as i64) * 60, model, toks - 100, cost],
                )
                .unwrap();
            }
            conn.query_row(
                "SELECT COUNT(*), COALESCE(SUM(total_tokens), 0), COALESCE(SUM(cost_usd), 0.0)
                 FROM ai_usage_ledger",
                [],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, f64>(2)?,
                    ))
                },
            )
            .unwrap()
        };

        let ledger = Ledger::open(Some(&path)).unwrap();
        let stats = ledger.compute_stats();
        assert_eq!(stats.total_calls as i64, calls_before);
        assert_eq!(stats.total_tokens as i64, tokens_before);
        assert!((stats.total_estimated_cost_usd - cost_before).abs() < 1e-12);

        // Backfill: requested = model, served NULL, pricing unknown.
        let rows: Vec<(String, Option<String>, String)> = ledger
            .conn
            .lock()
            .unwrap()
            .prepare(
                "SELECT requested_model, served_model, pricing_source FROM ai_usage_ledger ORDER BY id",
            )
            .unwrap()
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, String>(2)?))
            })
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(rows.len(), 3);
        for (model, (req, srv, psrc)) in [
            "vendor/acme-free-x:free",
            "vendor/acme-paid-x",
            "acme-chat-x",
        ]
        .iter()
        .zip(rows.iter())
        {
            assert_eq!(req.as_str(), *model);
            assert_eq!(srv, &None);
            assert_eq!(psrc, "unknown");
        }

        // Re-opening is a no-op: the migration must be idempotent.
        drop(ledger);
        let ledger2 = Ledger::open(Some(&path)).unwrap();
        assert_eq!(ledger2.compute_stats().total_calls as i64, calls_before);
        drop(ledger2);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(dir.join("legacy.sqlite3-wal"));
        let _ = std::fs::remove_file(dir.join("legacy.sqlite3-shm"));
    }

    #[test]
    fn test_quota_cap_source_labels_origin() {
        let ledger = Ledger::open(Some(Path::new(":memory:"))).unwrap();
        // Defaults are seeded on open: groq has caps from
        // config.rs::default_quota_caps.
        let statuses = ledger.quota_statuses(&[("groq".to_string(), true)]);
        assert_eq!(statuses.len(), 1);
        assert_eq!(
            statuses[0].cap_source,
            "harness_default (config.rs::default_quota_caps)"
        );
        assert_eq!(statuses[0].request_quota, 14_400);
        assert!(statuses[0].provider_reported.is_none());

        // A runtime set_quota relabels the cap as runtime-set.
        ledger.set_quota("groq", "daily_requests", 5);
        let statuses = ledger.quota_statuses(&[("groq".to_string(), true)]);
        assert_eq!(
            statuses[0].cap_source,
            "runtime (POST /quota/action set_quota)"
        );
        assert_eq!(statuses[0].request_quota, 5);

        // Local ollama has no cap at all.
        let statuses = ledger.quota_statuses(&[("ollama".to_string(), true)]);
        assert_eq!(statuses[0].cap_source, "none (local)");

        // A provider-reported snapshot rides alongside, never as the cap.
        let mut reported = HashMap::new();
        reported.insert(
            "groq".to_string(),
            ProviderReportedQuota {
                mechanism: "response_headers:x-ratelimit".to_string(),
                remaining_requests: Some(100),
                limit_requests: Some(14_400),
                remaining_tokens: None,
                limit_tokens: None,
                reset_requests: None,
                reset_tokens: None,
                free_daily_limit: None,
                free_daily_used: None,
                free_daily_remaining: None,
                budget_remaining_usd: None,
            },
        );
        let statuses =
            ledger.quota_statuses_with_reported(&[("groq".to_string(), true)], &reported);
        assert_eq!(
            statuses[0].cap_source,
            "runtime (POST /quota/action set_quota)"
        );
        assert_eq!(
            statuses[0].provider_reported.as_ref().unwrap().mechanism,
            "response_headers:x-ratelimit"
        );

        // Per-provider origin: a file that lists only groq must not
        // relabel openrouter's compiled default as file-sourced.
        let mut caps = HashMap::new();
        caps.insert(
            "groq".to_string(),
            QuotaCapConfig {
                daily_tokens: 100,
                daily_requests: 10,
                monthly_tokens: 0,
            },
        );
        let mut from_file = HashSet::new();
        from_file.insert("groq".to_string());
        ledger.seed_quotas_from_config(&caps, &from_file);
        let statuses =
            ledger.quota_statuses(&[("groq".to_string(), true), ("openrouter".to_string(), true)]);
        assert_eq!(statuses[0].cap_source, "harness_config (providers.toml)");
        assert_eq!(statuses[0].request_quota, 10);
        assert_eq!(
            statuses[1].cap_source,
            "harness_default (config.rs::default_quota_caps)"
        );
        assert_eq!(statuses[1].request_quota, 200);
    }
    #[test]
    fn test_health_persistence_import_and_concurrent_updates() {
        let dir = std::env::temp_dir().join(format!(
            "harness-ledger-health-{}-{}",
            std::process::id(),
            Utc::now().timestamp_millis()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("ledger.sqlite3");
        let state_path = dir.join("state.json");
        std::fs::write(
            &state_path,
            r#"{"entries":{"groq":{"cooldown_until_unix":9999999999,"consecutive_failures":2,"last_error":"old","last_status":429}},"keys":{"groq:key-a":{"cooldown_until_unix":9999999999,"consecutive_failures":1,"last_error":"old","last_status":429}}}"#,
        )
        .unwrap();

        {
            let ledger = Ledger::open(Some(&db)).unwrap();
            let migrated =
                crate::health::import_state_json_if_present(&ledger, &state_path).unwrap();
            assert!(migrated.is_some());
            assert!(!state_path.exists());
            assert!(migrated.unwrap().exists());
            assert_eq!(
                ledger.provider_health("groq").unwrap().consecutive_failures,
                2
            );
            assert!(ledger.is_key_cooling_down("groq", "key-a"));

            // Concurrent failure updates must not lose increments.
            let mut handles = Vec::new();
            for _ in 0..16 {
                let clone = ledger.clone();
                handles.push(std::thread::spawn(move || {
                    clone.record_key_failure("groq", "key-b", 1, "boom", Some(500));
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
            let snapshot = ledger.router_state_snapshot();
            assert_eq!(snapshot.keys["groq:key-b"].consecutive_failures, 16);

            ledger.record_full_with_ids(
                "test",
                "local",
                "groq",
                "model",
                Some("model"),
                Some("model"),
                "key-a",
                10,
                5,
                Some(0.0),
                "unknown",
                "success",
                "http_chat",
                Some(1),
                None,
                Some("req-1"),
                Some("task-1"),
                Some("run-1"),
            );
        }

        let reopened = Ledger::open(Some(&db)).unwrap();
        assert_eq!(
            reopened
                .provider_health("groq")
                .unwrap()
                .consecutive_failures,
            2
        );
        let conn = reopened.conn.lock().unwrap();
        let ids: (Option<String>, Option<String>, Option<String>) = conn
            .query_row(
                "SELECT request_id, task_id, run_id FROM ai_usage_ledger WHERE request_id = 'req-1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            ids,
            (
                Some("req-1".to_string()),
                Some("task-1".to_string()),
                Some("run-1".to_string())
            )
        );
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn secret_shaped_errors_do_not_persist_or_replay() {
        // M3: known secret + pattern shapes redacted at record time
        // in the ledger error column and health last_error, and on
        // snapshot/provider_health replay.
        let ledger = Ledger::open(Some(std::path::Path::new(":memory:"))).unwrap();
        let known = "known-secret-value-12345";
        ledger.set_known_secrets(vec![known.to_string()]);
        let raw = format!(
            "401 unauthorized: key {known} rejected; Authorization: Bearer abcdefgh12345678; api_key=zzz999888777"
        );
        ledger.record_full(
            "cli",
            "local",
            "groq",
            "m",
            Some("m"),
            None,
            "key-a",
            0,
            0,
            Some(0.0),
            "unknown",
            "error",
            "chat",
            Some(1),
            Some(&raw),
        );
        ledger.record_provider_failure("groq", Some(401), &raw, 60, 1_700_000_000);
        ledger.record_key_failure("groq", "key-a", 60, &raw, Some(401));

        let conn = ledger.conn.lock().unwrap();
        let stored: String = conn
            .query_row(
                "SELECT error FROM ai_usage_ledger ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        drop(conn);
        for secret in [known, "abcdefgh12345678", "zzz999888777"] {
            assert!(
                !stored.contains(secret),
                "ledger error leaked {secret}: {stored}"
            );
        }
        assert!(stored.contains("[redacted]"));

        let health = ledger.provider_health("groq").unwrap();
        let last_error = health.last_error.unwrap();
        assert!(!last_error.contains(known), "{last_error}");

        let snapshot = ledger.router_state_snapshot();
        let snap_error = snapshot.entries["groq"].last_error.clone().unwrap();
        assert!(!snap_error.contains(known), "{snap_error}");
        let key_error = snapshot.keys["groq:key-a"].last_error.clone().unwrap();
        assert!(!key_error.contains(known), "{key_error}");

        // 502/warn path uses the same funnel, capped.
        let long = format!("{} {}", known, "x".repeat(2000));
        let redacted = ledger.redact_error_text(&long);
        assert!(!redacted.contains(known));
        assert!(redacted.chars().count() <= 500);
    }

    #[test]
    fn redact_secret_patterns_json_basic_userinfo_query() {
        // Re-review M3 gaps, dummy secrets only.
        let dummy = "dummy-secret-value-123456";
        for raw in [
            format!(r#"{{"api_key":"{dummy}"}}"#),
            format!(r#"{{"apiKey": "{dummy}"}}"#),
            format!(r#"{{"accessToken":"{dummy}","other":"visible"}}"#),
            format!(r#"{{"token":"{dummy}"}}"#),
            format!(r#"{{"password":"{dummy}"}}"#),
            format!("Authorization: Basic {dummy}"),
            format!("authorization:basic {dummy}"),
            format!(r#"{{"Authorization":"Basic {dummy}"}}"#),
            format!("GET https://user:{dummy}@example.test/path failed"),
            format!("https://{dummy}@example.test/repo.git"),
            format!("https://example.test/v1?key={dummy}&page=2"),
            format!("https://example.test/v1?page=2&key={dummy}"),
            format!("https://example.test/v1?auth={dummy}"),
        ] {
            let out = redact_secret_patterns(&raw);
            assert!(!out.contains(dummy), "{raw} -> {out}");
            assert!(out.contains("[redacted]"), "{raw} -> {out}");
        }
        // Structure survives: keys, scheme, host, other params.
        let out = redact_secret_patterns(&format!(
            r#"{{"api_key":"{dummy}","model":"visible-model"}} Authorization: Basic {dummy} https://user:{dummy}@example.test/p?key={dummy}&page=2"#
        ));
        assert!(out.contains(r#""api_key":"[redacted]""#), "{out}");
        assert!(out.contains("visible-model"), "{out}");
        assert!(out.contains("Authorization: Basic [redacted]"), "{out}");
        assert!(
            out.contains("https://user:[redacted]@example.test/p"),
            "{out}"
        );
        assert!(out.contains("page=2"), "{out}");
    }

    #[test]
    fn redact_secret_patterns_benign_controls_stay() {
        for raw in [
            r#"{"name":"visible-value","model":"some-model"}"#,
            "basic authentication is enabled for this endpoint",
            "https://example.test/path?query=visible&page=2",
            "https://example.test/users/someone@example.test",
            "monkey=banana tokenizer: enabled secretary: visible",
            "the token count is 12345 tokens",
        ] {
            let out = redact_secret_patterns(raw);
            assert_eq!(out, raw, "benign text changed");
        }
    }

    #[test]
    fn redact_secret_patterns_shapes() {
        let out = redact_secret_patterns(
            "sk-abcdefgh12345678 ghp_abcdefgh1234567890 token: abcdefgh1234 normal words stay",
        );
        assert!(!out.contains("abcdefgh12345678"), "{out}");
        assert!(!out.contains("abcdefgh1234567890"), "{out}");
        assert!(!out.contains("abcdefgh1234"), "{out}");
        assert!(out.contains("normal words stay"), "{out}");
    }

    #[test]
    fn test_estimate_cost_only_knows_free_suffix() {
        assert_eq!(estimate_cost("vendor/acme-x:free", 100, 50), Some(0.0));
        // No family-name guessing: an unpriced model is unknown, not a table row.
        assert_eq!(estimate_cost("vendor/acme-paid-x", 100, 50), None);
        assert_eq!(estimate_cost("acme-local-x", 100, 50), None);
        assert_eq!(estimate_cost("acme-flash-x", 100, 50), None);
    }

    #[test]
    fn test_unknown_pricing_recorded_as_zero_with_source() {
        let ledger = Ledger::open(Some(Path::new(":memory:"))).unwrap();
        // Unknown-priced cloud call (the Gemini shape): zero cost, source
        // stays "unknown" instead of a fabricated table cost.
        ledger.record_full(
            "http",
            "anonymous",
            "gemini",
            "acme-flash-x",
            None,
            Some("acme-flash-x"),
            "k1",
            1000,
            500,
            None,
            "unknown",
            "success",
            "http_chat",
            None,
            None,
        );
        // Local call: genuinely zero, source "local_free".
        ledger.record_full(
            "http",
            "anonymous",
            "local-ollama",
            "acme-local-x:latest",
            None,
            Some("acme-local-x:latest"),
            "local",
            1000,
            500,
            None,
            "unknown",
            "success",
            "http_chat",
            None,
            None,
        );
        // Free-suffix call: genuinely zero, source "advertised".
        ledger.record_full(
            "http",
            "anonymous",
            "test-provider",
            "vendor/acme-x:free",
            None,
            Some("vendor/acme-x:free"),
            "k1",
            1000,
            500,
            None,
            "unknown",
            "success",
            "http_chat",
            None,
            None,
        );

        let conn = ledger.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT model, cost_usd, pricing_source FROM ai_usage_ledger ORDER BY id")
            .unwrap();
        let rows: Vec<(String, f64, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(
            rows,
            vec![
                ("acme-flash-x".to_string(), 0.0, "unknown".to_string()),
                (
                    "acme-local-x:latest".to_string(),
                    0.0,
                    "local_free".to_string()
                ),
                (
                    "vendor/acme-x:free".to_string(),
                    0.0,
                    "advertised".to_string()
                ),
            ]
        );
    }

    #[test]
    fn query_rows_filters_paging_and_redaction() {
        let ledger = Ledger::open(Some(Path::new(":memory:"))).unwrap();
        ledger.set_known_secrets(vec!["supersecretvalue123".to_string()]);
        {
            let conn = ledger.conn.lock().unwrap();
            let rows = [
                (1000, "web", "oz", "gemini", "gemini_key", "flash-x", "success", "agent_step", None),
                (2000, "http", "anon", "gemini-2", "gemini-2_key", "flash-x", "error_failover", "http_chat",
                 Some("boom supersecretvalue123 Bearer abcdefghijklmnop")),
                (3000, "web", "oz", "nvidia-qwen", "nvidia_key", "qwen-x", "success", "agent_step", None),
                (4000, "cli", "oz", "groq", "groq_key", "llama-x", "success", "http_chat", None),
            ];
            for (ts, client, user, provider, key, model, status, turn, error) in rows {
                conn.execute(
                    "INSERT INTO ai_usage_ledger (timestamp, client, user, provider, key_alias, model, requested_model, served_model, prompt_tokens, completion_tokens, total_tokens, cost_usd, pricing_source, status, turn_type, duration_ms, error, request_id, task_id, run_id) VALUES (?1,?2,?3,?4,?5,?6,?6,?6,10,5,15,0.01,'advertised',?7,?8,100,?9,'req-1','task-1','run-1')",
                    params![ts, client, user, provider, key, model, status, turn, error],
                )
                .unwrap();
            }
        }
        // Newest first, total before paging.
        let page = ledger.query_rows(&LedgerQuery::default());
        assert_eq!(page.total, 4);
        assert_eq!(
            page.rows.iter().map(|r| r.timestamp).collect::<Vec<_>>(),
            vec![4000, 3000, 2000, 1000]
        );
        assert_eq!(page.rows[2].family, "gemini");
        assert_eq!(page.rows[2].provider_entry, "gemini-2");
        assert_eq!(page.rows[2].key_alias, "gemini-2_key");
        assert_eq!(page.rows[2].request_id.as_deref(), Some("req-1"));
        // Error redacted on read (row was inserted raw).
        let error = page.rows[2].error.clone().unwrap();
        assert!(!error.contains("supersecretvalue123"), "{error}");
        assert!(!error.contains("abcdefghijklmnop"), "{error}");
        assert!(error.contains("[redacted]"), "{error}");
        // Paging.
        let page = ledger.query_rows(&LedgerQuery {
            limit: 2,
            offset: 2,
            ..LedgerQuery::default()
        });
        assert_eq!(page.total, 4);
        assert_eq!(
            page.rows.iter().map(|r| r.timestamp).collect::<Vec<_>>(),
            vec![2000, 1000]
        );
        // Provider / family entries / empty family.
        let q = |query: LedgerQuery| ledger.query_rows(&query).total;
        assert_eq!(q(LedgerQuery { provider: Some("gemini-2".into()), ..Default::default() }), 1);
        assert_eq!(q(LedgerQuery {
            family_entries: Some(vec!["gemini".into(), "gemini-2".into()]),
            ..Default::default()
        }), 2);
        assert_eq!(q(LedgerQuery { family_entries: Some(vec![]), ..Default::default() }), 0);
        // Model / status / turn_type / client.
        assert_eq!(q(LedgerQuery { model: Some("flash-x".into()), ..Default::default() }), 2);
        assert_eq!(q(LedgerQuery { status: Some("error_failover".into()), ..Default::default() }), 1);
        assert_eq!(q(LedgerQuery { turn_type: Some("http_chat".into()), ..Default::default() }), 2);
        assert_eq!(q(LedgerQuery { client: Some("web".into()), ..Default::default() }), 2);
        // Since/until inclusive.
        assert_eq!(q(LedgerQuery { since: Some(2000), until: Some(3000), ..Default::default() }), 2);
        assert_eq!(q(LedgerQuery { since: Some(4001), ..Default::default() }), 0);
        // q substring across model/client/user/entry, case-insensitive,
        // LIKE wildcards escaped.
        assert_eq!(q(LedgerQuery { q: Some("QWEN".into()), ..Default::default() }), 1);
        assert_eq!(q(LedgerQuery { q: Some("oz".into()), ..Default::default() }), 3);
        assert_eq!(q(LedgerQuery { q: Some("gemini".into()), ..Default::default() }), 2);
        assert_eq!(q(LedgerQuery { q: Some("%".into()), ..Default::default() }), 0);
        // Filters compose.
        assert_eq!(q(LedgerQuery {
            family_entries: Some(vec!["gemini".into(), "gemini-2".into()]),
            status: Some("success".into()),
            ..Default::default()
        }), 1);
    }
}
