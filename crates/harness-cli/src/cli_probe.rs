//! `harness probe` — catalog probe runner + read surfaces.
//! Spec harness-catalog-probe (oz seq 2027-01-02). Runner is a
//! client of RouterService in-process: pinned family+model,
//! max_attempts=1 (no failover substitution), Background priority
//! (yields to real traffic at admission), client=catalog-probe for
//! ledger attribution. Serial, paced per pool entry, cooldown
//! revisit, daily quota hard stop, checkpoint = landed result rows.

use agy_session::models::{CanonicalMessage, ContentPart, Role};
use clap::Subcommand;
use router::probe::{
    catalog_hash, classify_error, deep_prompts_for, is_refusal, prompt_set, score_answer,
    CatalogModel, ProbePrompt, ProbeResult, ProbeStore, DEFAULT_DAILY_QUOTA_PER_ENTRY,
    DEFAULT_PACE_MS_PER_ENTRY, DEFAULT_REVISIT_BACKOFF_SECS, DEEP_TRIES,
};
use router::service::{InferencePriority, InferenceRequest, RoutingConstraints};
use router::RouterService;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

#[derive(Subcommand, Debug)]
pub enum ProbeCommands {
    /// Run/resume a tiered catalog sweep (paced, quota-guarded)
    Run {
        #[arg(long)] resume: Option<String>,
        #[arg(long, default_value_t = DEFAULT_PACE_MS_PER_ENTRY)] pace_ms: u64,
        #[arg(long, default_value_t = DEFAULT_DAILY_QUOTA_PER_ENTRY)] daily_quota: i64,
        #[arg(long, default_value_t = DEFAULT_REVISIT_BACKOFF_SECS)] revisit_backoff_secs: i64,
        #[arg(long)] limit: Option<usize>,
        #[arg(long)] liveness_only: bool,
    },
    /// Latest run status + counts (json)
    Status,
    /// Per-model profiles (json)
    Report {
        #[arg(long, default_value_t = 200)] limit: usize,
    },
    /// List tags, or add an impression tag by hand
    Tags {
        #[arg(long)] model: Option<String>,
        #[arg(long)] add: Option<String>,
        #[arg(long, default_value = "impression")] axis: String,
        #[arg(long, default_value = "oz")] source: String,
        #[arg(long, default_value = "")] evidence: String,
        #[arg(long)] include_superseded: bool,
    },
}

fn store() -> anyhow::Result<ProbeStore> {
    Ok(ProbeStore::open(&router::ledger::default_ledger_path(None))?)
}

fn now() -> i64 { chrono::Utc::now().timestamp() }

fn day_start() -> i64 {
    use chrono::Timelike;
    let n = chrono::Utc::now();
    n.timestamp() - (n.hour() as i64 * 3600 + n.minute() as i64 * 60 + n.second() as i64)
}

pub async fn run_probe(cmd: ProbeCommands, config: router::RouterConfig) -> anyhow::Result<()> {
    match cmd {
        ProbeCommands::Status => {
            let s = store()?;
            let run = s.latest_run()?;
            let counts = match &run {
                Some(r) => s.counts(r["id"].as_str().unwrap_or(""))?,
                None => json!({"catalog":0,"answered":0,"deep_profiled":0,"dead_after_revisit":0}),
            };
            println!("{}", serde_json::to_string_pretty(&json!({
                "state": if run.is_some() {"ok"} else {"empty"},
                "run": run, "counts": counts,
                "quota": {"daily_per_entry": DEFAULT_DAILY_QUOTA_PER_ENTRY,
                          "note": "per-entry guard; family budget = per-entry x entry_count"},
            }))?);
        }
        ProbeCommands::Report { limit } => {
            let s = store()?;
            println!("{}", serde_json::to_string_pretty(&json!({
                "profiles": s.report(limit)?, "tags": s.list_tags(None, false)?,
            }))?);
        }
        ProbeCommands::Tags { model, add, axis, source, evidence, include_superseded } => {
            let s = store()?;
            if let Some(tag) = add {
                let model = model.clone().ok_or_else(|| anyhow::anyhow!("--add needs --model"))?;
                anyhow::ensure!(source == "oz" || source == "tacitus",
                    "hand tags are impression provenance: source oz|tacitus");
                let id = s.add_tag(&model, &tag, &axis, &source, &evidence, None, now())?;
                println!("{}", json!({"added": id, "model": model, "tag": tag, "source": source}));
            } else {
                println!("{}", serde_json::to_string_pretty(
                    &s.list_tags(model.as_deref(), include_superseded)?)?);
            }
        }
        ProbeCommands::Run { resume, pace_ms, daily_quota, revisit_backoff_secs, limit, liveness_only } => {
            sweep(config, resume, pace_ms, daily_quota, revisit_backoff_secs, limit, liveness_only).await?;
        }
    }
    Ok(())
}

struct Runner {
    router: RouterService,
    store: ProbeStore,
    run_id: String,
    pace_ms: u64,
    daily_quota: i64,
    last_call: HashMap<String, Instant>,
    quota_stopped: HashSet<String>,
    done: HashSet<String>,
}

impl Runner {
    async fn pace(&mut self, family: &str, entry_count: usize) {
        let interval = Duration::from_millis(self.pace_ms / entry_count.max(1) as u64);
        if let Some(last) = self.last_call.get(family) {
            let elapsed = last.elapsed();
            if elapsed < interval {
                tokio::time::sleep(interval - elapsed).await;
            }
        }
        self.last_call.insert(family.to_string(), Instant::now());
    }

    fn quota_ok(&mut self, m: &CatalogModel) -> bool {
        if self.quota_stopped.contains(&m.family) { return false; }
        let budget = self.daily_quota * m.entry_count.max(1) as i64;
        let used = self.store.quota_used_family(&m.family, day_start()).unwrap_or(0);
        if used >= budget {
            self.quota_stopped.insert(m.family.clone());
            tracing::warn!(family = %m.family, used, budget, "probe quota guard hard stop");
            return false;
        }
        true
    }

    async fn attempt(&mut self, m: &CatalogModel, prompt: &ProbePrompt, try_no: i64) -> bool {
        let key = format!("{}|{}|{}|{}", m.family, m.model, prompt.id, try_no);
        if self.done.contains(&key) { return true; }
        if !self.quota_ok(m) { return false; }
        self.pace(&m.family, m.entry_count).await;

        let mut parts = vec![ContentPart::Text { text: prompt.user.clone() }];
        if let Some(img) = &prompt.image_data_url {
            parts.push(ContentPart::ImageUrl { url: img.clone() });
        }
        let msg = CanonicalMessage {
            id: format!("probe-{}-{}", prompt.id, try_no),
            role: Role::User,
            content: prompt.user.clone(),
            parts,
            tool_calls: Vec::new(),
            tool_call_id: None,
            timestamp: chrono::Utc::now().to_rfc3339(),
            provider_entry: None,
        };
        let mut req = InferenceRequest::new("catalog-probe", prompt.system.to_string(), vec![msg]);
        req.user_name = "catalog-probe".to_string();
        req.tools = prompt.tools.clone();
        req.temperature = Some(0.0);
        req.max_tokens = Some(prompt.max_tokens);
        req.deadline = Some(Instant::now() + Duration::from_secs(90));
        req.constraints = RoutingConstraints {
            pinned_entry: Some(m.family.clone()),
            pinned_model: Some(m.model.clone()),
            requested_model: Some(m.model.clone()),
            requires_tools: !prompt.tools.is_empty(),
            requires_vision: prompt.image_data_url.is_some(),
            priority: InferencePriority::Background,
            max_attempts: Some(1),
            ..RoutingConstraints::default()
        };

        let started = Instant::now();
        let outcome = self.router.infer(req).await;
        let latency = started.elapsed().as_millis() as i64;
        let result = match outcome {
            Ok(routed) => {
                let served = routed.served_model.clone().unwrap_or_else(|| routed.model.clone());
                let substituted = served != m.model;
                let answer = routed.response.content.clone();
                let tool_calls: Vec<serde_json::Value> = routed.response.tool_calls.iter()
                    .map(|tc| json!({"name": tc.name, "arguments": tc.arguments_json}))
                    .collect();
                let (score, detail) = score_answer(prompt.id, &answer, &tool_calls);
                let error_class = if substituted { "substituted" }
                    else if is_refusal(&answer) { "refusal" }
                    else if answer.trim().is_empty() && tool_calls.is_empty() { "malformed" }
                    else { "ok" };
                ProbeResult {
                    run_id: self.run_id.clone(), requested_model: m.model.clone(),
                    served_model: Some(served), substituted,
                    pool_entry: Some(routed.provider_entry.clone()),
                    provider_family: m.family.clone(), prompt_id: prompt.id.to_string(),
                    try_no, latency_ms: Some(latency), ttft_ms: None,
                    prompt_tokens: Some(routed.prompt_tokens as i64),
                    completion_tokens: Some(routed.completion_tokens as i64),
                    cost_usd: routed.attempts.iter().filter_map(|a| a.estimated_cost_usd).next(),
                    error_class: error_class.to_string(),
                    score: Some(score), answer_text: answer, detail, created_at: now(),
                }
            }
            Err(e) => {
                let entry = e.attempts.iter().rev()
                    .find(|a| !a.provider_entry.is_empty())
                    .map(|a| a.provider_entry.clone());
                ProbeResult {
                    run_id: self.run_id.clone(), requested_model: m.model.clone(),
                    served_model: None, substituted: false, pool_entry: entry,
                    provider_family: m.family.clone(), prompt_id: prompt.id.to_string(),
                    try_no, latency_ms: Some(latency), ttft_ms: None,
                    prompt_tokens: None, completion_tokens: None, cost_usd: None,
                    error_class: classify_error(&e.message, e.timed_out).to_string(),
                    score: None, answer_text: String::new(),
                    detail: e.message.chars().take(300).collect(), created_at: now(),
                }
            }
        };
        let ok = result.error_class == "ok";
        if let Err(e) = self.store.insert_result(&result) {
            tracing::error!(error = %e, "probe result insert failed");
        }
        self.done.insert(key);
        ok
    }
}

async fn sweep(
    config: router::RouterConfig,
    resume: Option<String>,
    pace_ms: u64,
    daily_quota: i64,
    revisit_backoff_secs: i64,
    limit: Option<usize>,
    liveness_only: bool,
) -> anyhow::Result<()> {
    let store = store()?;
    let router = RouterService::try_new(config)?;
    let grouped = router.grouped_models().await;
    let mut catalog: Vec<CatalogModel> = Vec::new();
    for section in &grouped.sections {
        for model in &section.models {
            catalog.push(CatalogModel {
                family: section.family.clone(),
                entry_count: section.entry_count.max(1),
                model: model.id.clone(),
                context_length: model.context_length,
                supports_tools: model.supports_tools,
                supports_vision: model.supports_vision,
            });
        }
    }
    catalog.sort_by(|a, b| a.family.cmp(&b.family).then(a.model.cmp(&b.model)));
    catalog.dedup_by(|a, b| a.family == b.family && a.model == b.model);
    if let Some(limit) = limit { catalog.truncate(limit); }
    anyhow::ensure!(!catalog.is_empty(), "empty catalog from grouped models");

    let run_id = match resume {
        Some(id) => id,
        None => {
            let id = format!("probe-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S"));
            store.create_run(&id, &catalog_hash(&catalog), catalog.len(), &json!({
                "pace_ms_per_entry": pace_ms, "daily_quota_per_entry": daily_quota,
                "revisit_backoff_secs": revisit_backoff_secs, "liveness_only": liveness_only,
                "thresholds": "tacitus inference",
            }), now())?;
            id
        }
    };
    store.seed_catalog_tags(&catalog, now())?;
    let done = store.done_keys(&run_id)?;
    let mut runner = Runner {
        router, store, run_id: run_id.clone(), pace_ms, daily_quota,
        last_call: HashMap::new(), quota_stopped: HashSet::new(), done,
    };
    let prompts = prompt_set();
    let liveness = prompts.iter().find(|p| p.id == "liveness").unwrap().clone();

    // phase 1: liveness for all
    let mut answered: Vec<CatalogModel> = Vec::new();
    let mut failed: Vec<(CatalogModel, i64)> = Vec::new();
    for m in &catalog {
        let key = format!("{}|{}|liveness|1", m.family, m.model);
        if runner.done.contains(&key) {
            // resume: answered set rebuilt from store counts below
            continue;
        }
        if runner.attempt(m, &liveness, 1).await {
            answered.push(m.clone());
        } else if !runner.quota_stopped.contains(&m.family) {
            failed.push((m.clone(), now()));
        }
        checkpoint(&runner, "liveness");
    }
    // resume path: rebuild answered/failed from stored rows
    if answered.is_empty() && failed.is_empty() {
        let counts = runner.store.counts(&run_id)?;
        tracing::info!(?counts, "probe resume: liveness already landed");
        for m in &catalog {
            let rows = runner.store.answer(&run_id, &m.model, "liveness")?;
            if rows.iter().any(|r| r["error_class"] == "ok") {
                answered.push(m.clone());
            } else if rows.len() < 2 {
                failed.push((m.clone(), 0));
            }
        }
    }

    // phase 2: one cooldown revisit, separated in time
    for (m, failed_at) in &failed {
        let wait = revisit_backoff_secs - (now() - failed_at);
        if wait > 0 && *failed_at > 0 {
            tracing::info!(family = %m.family, model = %m.model, wait, "probe revisit backoff");
            tokio::time::sleep(Duration::from_secs(wait.min(3600) as u64)).await;
        }
        if runner.attempt(m, &liveness, 2).await {
            answered.push(m.clone());
        }
        checkpoint(&runner, "revisit");
    }

    // phase 3: deep a/b on responders only
    if !liveness_only {
        for m in &answered {
            for prompt in deep_prompts_for(m) {
                for try_no in 1..=DEEP_TRIES {
                    runner.attempt(m, &prompt, try_no).await;
                }
            }
            checkpoint(&runner, "deep");
        }
    }

    runner.store.recompute_profiles(now())?;
    runner.store.derive_tags(&run_id, now())?;
    let status = if runner.quota_stopped.is_empty() { "complete" } else { "quota-stopped" };
    checkpoint(&runner, status);
    runner.store.set_run_status(&run_id, status, &json!({
        "quota_stopped_families": runner.quota_stopped.iter().collect::<Vec<_>>(),
    }), now())?;
    println!("{}", serde_json::to_string_pretty(&json!({
        "run_id": run_id, "status": status, "counts": runner.store.counts(&run_id)?,
    }))?);
    Ok(())
}

fn checkpoint(runner: &Runner, phase: &str) {
    let counts = runner.store.counts(&runner.run_id).unwrap_or(json!({}));
    let _ = runner.store.set_run_status(&runner.run_id,
        if phase == "complete" || phase == "quota-stopped" { phase } else { "running" },
        &json!({"phase": phase, "counts": counts,
                "quota_stopped_families": runner.quota_stopped.iter().collect::<Vec<_>>()}),
        now());
}
