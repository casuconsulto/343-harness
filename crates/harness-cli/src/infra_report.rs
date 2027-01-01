//! Infra reporting extension (oz 2026-12-22): the adapter between
//! the router/ledger and the casu infra panel. Router core stays
//! infra-agnostic; this module assembles the versioned report and
//! the row-level ledger view and serves them authenticated.
//!
//! Read-only reporting: no quota actions, no pause/resume, no
//! config writes through this surface. No secrets in any payload
//! (key aliases only, never key material, env values, or base
//! urls). Auth is the same bearer check as every `/api/*` route;
//! view sessions are operator-only here (views_api::classify), the
//! panel fetches server-side with the operator token.

use crate::server::{check_auth, error_body, AppState};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{Datelike, NaiveDate, TimeZone, Utc};
use router::ledger::{LedgerQuery, UsagePeriod};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;

/// Effective lanes for display: an unrestricted entry serves all.
fn effective_lanes(entry: &router::PoolEntry) -> Vec<String> {
    if entry.lanes.is_empty() {
        vec!["root".to_string(), "child".to_string()]
    } else {
        entry
            .lanes
            .iter()
            .map(|lane| lane.to_ascii_lowercase())
            .collect()
    }
}

fn effective_capabilities(entry: &router::PoolEntry) -> Vec<String> {
    let mut caps = vec!["chat".to_string()];
    for cap in &entry.capabilities {
        let cap = cap.to_ascii_lowercase();
        if !caps.contains(&cap) {
            caps.push(cap);
        }
    }
    caps
}

/// `GET /api/infra/report` body: provider families with per-entry
/// state, usage totals + breakdowns, quotas, and health.
pub(crate) async fn build_report(state: &AppState) -> Value {
    let router = &state.router;
    let config = router.config();
    let now_unix = Utc::now().timestamp().max(0) as u64;
    let readiness = router.provider_readiness();
    let reported = router.reported_quotas();
    let quotas = router
        .ledger()
        .quota_statuses_with_reported(&readiness, &reported);

    let providers: Vec<Value> = config
        .provider_families()
        .iter()
        .map(|family| {
            let entries: Vec<Value> = config
                .family_entries(family)
                .iter()
                .map(|entry| {
                    let quota = quotas.iter().find(|q| q.provider == entry.name);
                    let health_remaining = router
                        .ledger()
                        .remaining_provider_cooldown_secs(&entry.name, now_unix);
                    let cooldown_remaining = quota
                        .map(|q| q.cooldown_remaining_secs)
                        .unwrap_or(0)
                        .max(health_remaining);
                    json!({
                        "name": entry.name,
                        "protocol": entry.protocol,
                        "priority": entry.priority,
                        "configured": entry.is_configured(),
                        "lanes": effective_lanes(entry),
                        "capabilities": effective_capabilities(entry),
                        "model_pin": if entry.model.trim().is_empty()
                            || entry.model.eq_ignore_ascii_case("auto") {
                            Value::Null
                        } else {
                            json!(entry.model)
                        },
                        "in_rotation": quota.map(|q| q.in_rotation).unwrap_or(false),
                        "paused": quota.map(|q| q.paused).unwrap_or(false),
                        "cooling_down": cooldown_remaining > 0
                            || quota.map(|q| q.cooling_down).unwrap_or(false),
                        "cooldown_remaining_secs": cooldown_remaining,
                    })
                })
                .collect();
            json!({ "family": family, "entries": entries })
        })
        .collect();

    let stats = router
        .ledger()
        .compute_stats_for_period(UsagePeriod::AllTime);
    // By-family rollup of the per-entry usage (entries no longer in
    // the pool fall back to name derivation).
    let entry_family: HashMap<String, String> = config
        .pool
        .iter()
        .map(|entry| (entry.name.to_ascii_lowercase(), entry.provider_family()))
        .collect();
    let mut by_family: HashMap<String, Value> = HashMap::new();
    for (entry_name, usage) in &stats.by_provider {
        let family = entry_family
            .get(&entry_name.to_ascii_lowercase())
            .cloned()
            .unwrap_or_else(|| router::family_from_entry_name(entry_name));
        let slot = by_family.entry(family).or_insert_with(|| {
            json!({
                "total_calls": 0, "successful_calls": 0,
                "prompt_tokens": 0, "completion_tokens": 0,
                "total_tokens": 0, "estimated_cost_usd": 0.0,
            })
        });
        for (key, value) in [
            ("total_calls", usage.total_calls as f64),
            ("successful_calls", usage.successful_calls as f64),
            ("prompt_tokens", usage.prompt_tokens as f64),
            ("completion_tokens", usage.completion_tokens as f64),
            ("total_tokens", usage.total_tokens as f64),
            ("estimated_cost_usd", usage.estimated_cost_usd),
        ] {
            slot[key] = json!(slot[key].as_f64().unwrap_or(0.0) + value);
        }
        // Counts/tokens stay integers in the payload.
        for key in [
            "total_calls",
            "successful_calls",
            "prompt_tokens",
            "completion_tokens",
            "total_tokens",
        ] {
            slot[key] = json!(slot[key].as_f64().unwrap_or(0.0) as u64);
        }
    }

    json!({
        "v": 1,
        "generated_at": Utc::now().to_rfc3339(),
        "service": "343-harness",
        "providers": providers,
        "usage": {
            "period": "all-time",
            "totals": {
                "total_calls": stats.total_calls,
                "total_prompt_tokens": stats.total_prompt_tokens,
                "total_completion_tokens": stats.total_completion_tokens,
                "total_tokens": stats.total_tokens,
                "total_estimated_cost_usd": stats.total_estimated_cost_usd,
                "calls_today": stats.calls_today,
                "tokens_today": stats.tokens_today,
                "cost_today_usd": stats.cost_today,
            },
            "by_provider": stats.by_provider,
            "by_family": by_family,
            "by_model": stats.by_model,
        },
        "quotas": quotas,
        "health": {
            "active_inferences": router.active_inferences(),
            "ollama_first": config.routing.ollama_first,
            "ollama": router.ollama_liveness().await,
        },
    })
}

pub(crate) async fn handle_infra_report(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    Json(build_report(&state).await).into_response()
}

#[derive(Debug, Deserialize)]
pub(crate) struct LedgerParams {
    #[serde(default)]
    pub limit: Option<String>,
    #[serde(default)]
    pub offset: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub family: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub turn_type: Option<String>,
    #[serde(default)]
    pub client: Option<String>,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub until: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
}

/// Parse a since/until bound: unix seconds, RFC3339, or a
/// `YYYY-MM-DD` date (UTC; `until` dates cover the whole day).
fn parse_time_bound(raw: &str, is_until: bool) -> Result<i64, String> {
    let raw = raw.trim();
    if let Ok(unix) = raw.parse::<i64>() {
        return Ok(unix);
    }
    if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(raw) {
        return Ok(parsed.timestamp());
    }
    if let Ok(date) = NaiveDate::parse_from_str(raw, "%Y-%m-%d") {
        let start = Utc
            .with_ymd_and_hms(date.year(), date.month(), date.day(), 0, 0, 0)
            .single()
            .map(|d| d.timestamp())
            .ok_or_else(|| format!("invalid date '{raw}'"))?;
        return Ok(if is_until { start + 86_399 } else { start });
    }
    Err(format!(
        "invalid time bound '{raw}': use unix seconds, RFC3339, or YYYY-MM-DD"
    ))
}

/// Translate query params into a ledger query. Limit defaults to
/// 100 and caps at 500; malformed numbers/times are named errors,
/// never silent defaults. The family filter resolves to the
/// family's current pool entries (unknown family matches nothing).
pub(crate) fn parse_ledger_params(
    params: &LedgerParams,
    config: &router::RouterConfig,
) -> Result<(LedgerQuery, usize, usize), String> {
    let limit = match params
        .limit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => 100,
        Some(raw) => {
            let parsed: usize = raw
                .parse()
                .map_err(|_| format!("invalid limit '{raw}': use a positive integer"))?;
            if parsed == 0 {
                return Err("invalid limit '0': use a positive integer".to_string());
            }
            parsed.min(500)
        }
    };
    let offset = match params
        .offset
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => 0,
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| format!("invalid offset '{raw}': use a non-negative integer"))?,
    };
    let text = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
    };
    let family_entries = text(&params.family).map(|family| {
        config
            .family_entries(&family)
            .iter()
            .map(|entry| entry.name.clone())
            .collect::<Vec<String>>()
    });
    let since = match text(&params.since) {
        Some(raw) => Some(parse_time_bound(&raw, false)?),
        None => None,
    };
    let until = match text(&params.until) {
        Some(raw) => Some(parse_time_bound(&raw, true)?),
        None => None,
    };
    Ok((
        LedgerQuery {
            limit,
            offset,
            provider: text(&params.provider),
            family_entries,
            model: text(&params.model),
            status: text(&params.status),
            turn_type: text(&params.turn_type),
            client: text(&params.client),
            since,
            until,
            q: text(&params.q),
        },
        limit,
        offset,
    ))
}

pub(crate) async fn handle_infra_ledger(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<LedgerParams>,
) -> Response {
    if let Err(resp) = check_auth(&headers, &state.api_token) {
        return resp;
    }
    let config = state.router.config();
    let (query, limit, offset) = match parse_ledger_params(&params, config) {
        Ok(parsed) => parsed,
        Err(message) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(error_body("invalid_ledger_query", message)),
            )
                .into_response();
        }
    };
    let mut page = state.router.ledger().query_rows(&query);
    // Configured family wins over the ledger's name derivation.
    let entry_family: HashMap<String, String> = config
        .pool
        .iter()
        .map(|entry| (entry.name.to_ascii_lowercase(), entry.provider_family()))
        .collect();
    for row in &mut page.rows {
        if let Some(family) = entry_family.get(&row.provider_entry.to_ascii_lowercase()) {
            row.family = family.clone();
        }
    }
    Json(json!({
        "v": 1,
        "generated_at": Utc::now().to_rfc3339(),
        "total": page.total,
        "limit": limit,
        "offset": offset,
        "rows": page.rows,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> router::RouterConfig {
        let mut config = router::config::generate_sample_config();
        let mut second = config.pool[1].clone(); // gemini
        second.name = "gemini-2".to_string();
        config.pool.push(second);
        config
    }

    fn params() -> LedgerParams {
        LedgerParams {
            limit: None,
            offset: None,
            provider: None,
            family: None,
            model: None,
            status: None,
            turn_type: None,
            client: None,
            since: None,
            until: None,
            q: None,
        }
    }

    #[test]
    fn ledger_params_defaults_cap_and_family_resolution() {
        let config = config();
        let (query, limit, offset) = parse_ledger_params(&params(), &config).unwrap();
        assert_eq!((limit, offset), (100, 0));
        assert_eq!(query.limit, 100);
        assert!(query.family_entries.is_none());

        let mut p = params();
        p.limit = Some("9999".to_string());
        p.offset = Some("50".to_string());
        p.family = Some("gemini".to_string());
        let (query, limit, offset) = parse_ledger_params(&p, &config).unwrap();
        assert_eq!((limit, offset), (500, 50));
        let mut entries = query.family_entries.unwrap();
        entries.sort();
        assert_eq!(entries, vec!["gemini", "gemini-2"]);

        // Unknown family resolves to no entries (matches nothing),
        // not an error and not "no filter".
        let mut p = params();
        p.family = Some("nope".to_string());
        let (query, _, _) = parse_ledger_params(&p, &config).unwrap();
        assert_eq!(query.family_entries, Some(Vec::new()));
    }

    #[test]
    fn ledger_params_reject_malformed_numbers_and_times() {
        let config = config();
        for (field, value) in [
            ("limit", "abc"),
            ("limit", "0"),
            ("limit", "-5"),
            ("offset", "-1"),
            ("since", "yesterday-ish"),
            ("until", "2026-13-40"),
        ] {
            let mut p = params();
            match field {
                "limit" => p.limit = Some(value.to_string()),
                "offset" => p.offset = Some(value.to_string()),
                "since" => p.since = Some(value.to_string()),
                _ => p.until = Some(value.to_string()),
            }
            assert!(
                parse_ledger_params(&p, &config).is_err(),
                "{field}={value} must be a named error"
            );
        }
    }

    #[test]
    fn time_bounds_accept_unix_rfc3339_and_dates() {
        assert_eq!(parse_time_bound("1700000000", false).unwrap(), 1700000000);
        assert_eq!(
            parse_time_bound("2026-12-22T00:00:00Z", false).unwrap(),
            parse_time_bound("2026-12-22", false).unwrap()
        );
        // Date-only until covers the whole UTC day.
        assert_eq!(
            parse_time_bound("2026-12-22", true).unwrap()
                - parse_time_bound("2026-12-22", false).unwrap(),
            86_399
        );
    }
}
