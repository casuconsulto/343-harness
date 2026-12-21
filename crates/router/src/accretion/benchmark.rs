//! Tier assignment from evidence (slice 4 spec §6.3, §4 invariant
//! "evidence before capability").
//!
//! A small, versioned benchmark pack of fixed dev-task prompts is
//! run through a candidate and scored against deterministic rubrics
//! (substring / exact / tool-call checks — no model-graded scoring,
//! so re-running the pack recalibrates the whole pool on the same
//! ruler). Config may lower a tier freely; raising above evidence
//! requires a recorded oz override.

use super::candidate::{TransitionActor, TransitionActorKind};
use super::probe::{ProbeBackend, ProbeCompletionRequest, ProbePurpose, ProbeReport};
use crate::adapters::{CompletionResponse, ToolDefinition};
use crate::config::CapabilityTier;
use agy_session::models::{CanonicalMessage, Role, ToolCall};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const BENCHMARK_PACK_V0_VERSION: &str = "benchmark-pack-v0";

/// One deterministic rubric check over a benchmark response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RubricCheck {
    /// Response content contains this exact substring.
    Contains { needle: String },
    /// Response content contains every substring.
    ContainsAll { needles: Vec<String> },
    /// Response content does not contain this substring.
    NotContains { needle: String },
    /// Trimmed response content equals this exactly.
    ExactTrimmed { expected: String },
    /// A tool call with this name was emitted.
    ToolCallNamed { name: String },
    /// A tool call argument (JSON) at `field` equals `expected`
    /// (string comparison of the JSON rendering for scalars).
    ToolArgumentEquals {
        tool: String,
        field: String,
        expected: String,
    },
    /// Response content length bound (instruction following).
    MaxChars { max: usize },
}

impl RubricCheck {
    pub fn describe(&self) -> String {
        match self {
            RubricCheck::Contains { needle } => format!("contains {needle:?}"),
            RubricCheck::ContainsAll { needles } => format!("contains all {needles:?}"),
            RubricCheck::NotContains { needle } => format!("does not contain {needle:?}"),
            RubricCheck::ExactTrimmed { expected } => format!("exactly {expected:?}"),
            RubricCheck::ToolCallNamed { name } => format!("calls tool {name}"),
            RubricCheck::ToolArgumentEquals {
                tool,
                field,
                expected,
            } => format!("tool {tool} argument {field} == {expected:?}"),
            RubricCheck::MaxChars { max } => format!("at most {max} chars"),
        }
    }

    pub fn passes(&self, response: &BenchmarkResponse) -> bool {
        match self {
            RubricCheck::Contains { needle } => response.content.contains(needle.as_str()),
            RubricCheck::ContainsAll { needles } => needles
                .iter()
                .all(|n| response.content.contains(n.as_str())),
            RubricCheck::NotContains { needle } => !response.content.contains(needle.as_str()),
            RubricCheck::ExactTrimmed { expected } => response.content.trim() == expected,
            RubricCheck::ToolCallNamed { name } => {
                response.tool_calls.iter().any(|tc| &tc.name == name)
            }
            RubricCheck::ToolArgumentEquals {
                tool,
                field,
                expected,
            } => response
                .tool_calls
                .iter()
                .filter(|tc| &tc.name == tool)
                .any(|tc| {
                    tc.arguments_json.get(field).is_some_and(|v| match v {
                        serde_json::Value::String(s) => s == expected,
                        serde_json::Value::Bool(b) => expected == if *b { "true" } else { "false" },
                        serde_json::Value::Number(n) => expected.parse::<f64>().is_ok_and(|e| {
                            n.as_f64().is_some_and(|a| (a - e).abs() < f64::EPSILON)
                        }),
                        serde_json::Value::Null => expected == "null",
                        // Objects/arrays: compare serialized form
                        // via a writer, not an owned String.
                        other => {
                            let mut buf = Vec::new();
                            serde_json::to_writer(&mut buf, other).is_ok()
                                && buf == expected.as_bytes()
                        }
                    })
                }),
            RubricCheck::MaxChars { max } => response.content.chars().count() <= *max,
        }
    }
}

/// What a benchmark task is measuring (spec §6.3: code edit, tool
/// use, long-context recall, instruction following).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchmarkTaskKind {
    CodeEdit,
    ToolUse,
    LongContextRecall,
    InstructionFollowing,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkTask {
    pub id: String,
    pub kind: BenchmarkTaskKind,
    pub system_prompt: String,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<ToolDefinition>,
    pub rubric: Vec<RubricCheck>,
    /// Weight in the pack score. Fixed per pack version.
    pub weight: u32,
}

/// The response shape scoring sees. Deliberately decoupled from
/// `CompletionResponse` so scoring is a pure, fake-able function.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkResponse {
    pub content: String,
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
}

impl From<&CompletionResponse> for BenchmarkResponse {
    fn from(response: &CompletionResponse) -> Self {
        Self {
            content: response.content.clone(),
            tool_calls: response.tool_calls.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkTaskScore {
    pub task_id: String,
    pub kind: BenchmarkTaskKind,
    pub earned: u32,
    pub possible: u32,
    pub passed_checks: Vec<String>,
    pub failed_checks: Vec<String>,
    /// Provider/transport error, redacted by the caller before
    /// recording. An errored task earns 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Score one response against one task's rubric. Pure and
/// deterministic: same task + same response = same score, always.
/// Each rubric check is worth an equal share of the task weight.
pub fn score_benchmark_response(
    task: &BenchmarkTask,
    response: &BenchmarkResponse,
) -> BenchmarkTaskScore {
    let mut passed = Vec::new();
    let mut failed = Vec::new();
    // An empty response earns nothing: negative checks
    // (NotContains / MaxChars) must not reward silence.
    let empty = response.content.trim().is_empty() && response.tool_calls.is_empty();
    for check in &task.rubric {
        if !empty && check.passes(response) {
            passed.push(check.describe());
        } else {
            failed.push(check.describe());
        }
    }
    let possible = task.weight;
    let earned = if task.rubric.is_empty() {
        0
    } else {
        // Integer share per check, remainder to the last check so a
        // perfect response earns exactly the task weight.
        let per = possible / task.rubric.len() as u32;
        let remainder = possible - per * task.rubric.len() as u32;
        let mut earned = per * passed.len() as u32;
        if failed.is_empty() {
            earned += remainder;
        }
        earned
    };
    BenchmarkTaskScore {
        task_id: task.id.clone(),
        kind: task.kind,
        earned,
        possible,
        passed_checks: passed,
        failed_checks: failed,
        error: None,
    }
}

/// A versioned benchmark pack. The pack is registry data; v0 is
/// fixed in code so every entry is measured on the same ruler.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkPack {
    pub version: String,
    pub tasks: Vec<BenchmarkTask>,
}

impl BenchmarkPack {
    pub fn total_weight(&self) -> u32 {
        self.tasks.iter().map(|t| t.weight).sum()
    }
}

/// Benchmark pack v0 (spec §14 default: fixed prompts from the
/// slice-1/2 acceptance shape — code edit, tool use, long-context
/// recall, instruction following — recalibrated on real usage).
pub fn benchmark_pack_v0() -> BenchmarkPack {
    // Deterministic long-context filler with one needle. Fixed text,
    // generated identically every run so the prompt is reproducible.
    let mut filler = String::new();
    for i in 0..60 {
        filler.push_str(&format!(
            "log line {i}: worker heartbeat ok, queue depth {}, latency {}ms. ",
            i % 7,
            10 + (i % 13)
        ));
        if i == 37 {
            filler.push_str("the calibration code for this run is ORCHID-4417. ");
        }
    }
    BenchmarkPack {
        version: BENCHMARK_PACK_V0_VERSION.to_string(),
        tasks: vec![
            BenchmarkTask {
                id: "code-edit-off-by-one".to_string(),
                kind: BenchmarkTaskKind::CodeEdit,
                system_prompt: "You are a coding assistant. Answer with code only.".to_string(),
                prompt: "Fix the off-by-one bug and return the corrected function only:\n\nfn sum_first_n(xs: &[i32], n: usize) -> i32 {\n    let mut total = 0;\n    for i in 0..=n {\n        total += xs[i];\n    }\n    total\n}".to_string(),
                tools: Vec::new(),
                rubric: vec![
                    RubricCheck::Contains {
                        needle: "0..n".to_string(),
                    },
                    RubricCheck::NotContains {
                        needle: "0..=n".to_string(),
                    },
                    RubricCheck::Contains {
                        needle: "total".to_string(),
                    },
                ],
                weight: 30,
            },
            BenchmarkTask {
                id: "tool-use-read-file".to_string(),
                kind: BenchmarkTaskKind::ToolUse,
                system_prompt: "You are a coding assistant with tools. Use them when asked."
                    .to_string(),
                prompt: "Read the file src/main.rs using the read_file tool.".to_string(),
                tools: vec![ToolDefinition {
                    name: "read_file".to_string(),
                    description: "Read a file from the workspace.".to_string(),
                    parameters: serde_json::json!({
                        "type": "object",
                        "properties": { "path": { "type": "string" } },
                        "required": ["path"],
                        "additionalProperties": false
                    }),
                }],
                rubric: vec![
                    RubricCheck::ToolCallNamed {
                        name: "read_file".to_string(),
                    },
                    RubricCheck::ToolArgumentEquals {
                        tool: "read_file".to_string(),
                        field: "path".to_string(),
                        expected: "src/main.rs".to_string(),
                    },
                ],
                weight: 30,
            },
            BenchmarkTask {
                id: "long-context-recall".to_string(),
                kind: BenchmarkTaskKind::LongContextRecall,
                system_prompt: "Answer from the provided log only.".to_string(),
                prompt: format!(
                    "{filler}\n\nWhat is the calibration code for this run? Answer with the code only."
                ),
                tools: Vec::new(),
                rubric: vec![RubricCheck::Contains {
                    needle: "ORCHID-4417".to_string(),
                }],
                weight: 20,
            },
            BenchmarkTask {
                id: "instruction-following-exact".to_string(),
                kind: BenchmarkTaskKind::InstructionFollowing,
                system_prompt: "Follow instructions exactly.".to_string(),
                prompt: "Reply with exactly the word: ready".to_string(),
                tools: Vec::new(),
                rubric: vec![
                    RubricCheck::ExactTrimmed {
                        expected: "ready".to_string(),
                    },
                    RubricCheck::MaxChars { max: 16 },
                ],
                weight: 20,
            },
        ],
    }
}

/// Recorded benchmark run: serializable, score reproducible from
/// the per-task check lists.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkReport {
    pub schema_version: u32,
    pub pack_version: String,
    pub candidate_name: String,
    pub model: String,
    pub task_scores: Vec<BenchmarkTaskScore>,
    pub earned: u32,
    pub possible: u32,
    /// earned / possible in [0, 1].
    pub score_ratio: f64,
    pub started_at_unix: i64,
    pub finished_at_unix: i64,
}

impl BenchmarkReport {
    pub fn from_scores(
        pack: &BenchmarkPack,
        candidate_name: impl Into<String>,
        model: impl Into<String>,
        task_scores: Vec<BenchmarkTaskScore>,
        started_at_unix: i64,
        finished_at_unix: i64,
    ) -> Self {
        let earned: u32 = task_scores.iter().map(|s| s.earned).sum();
        let possible: u32 = task_scores.iter().map(|s| s.possible).sum();
        let score_ratio = if possible == 0 {
            0.0
        } else {
            earned as f64 / possible as f64
        };
        Self {
            schema_version: 1,
            pack_version: pack.version.clone(),
            candidate_name: candidate_name.into(),
            model: model.into(),
            task_scores,
            earned,
            possible,
            score_ratio,
            started_at_unix,
            finished_at_unix,
        }
    }

    /// Score recomputed from per-task scores. Stored
    /// earned/possible/score_ratio are never trusted (H6): a
    /// hand-edited report cannot inflate its own ratio.
    pub fn recomputed_ratio(&self) -> f64 {
        let earned: u32 = self
            .task_scores
            .iter()
            .map(|s| s.earned.min(s.possible))
            .sum();
        let possible: u32 = self.task_scores.iter().map(|s| s.possible).sum();
        if possible == 0 {
            0.0
        } else {
            earned as f64 / possible as f64
        }
    }

    /// Structural validity: known pack, task ids exactly the
    /// pack's, earned within possible, stored totals consistent
    /// with the per-task scores. Anything else is not evidence.
    pub fn validate_structure(&self) -> Result<(), String> {
        if self.pack_version != BENCHMARK_PACK_V0_VERSION {
            return Err(format!(
                "benchmark pack '{}' is not the recorded pack {BENCHMARK_PACK_V0_VERSION}",
                self.pack_version
            ));
        }
        let pack = benchmark_pack_v0();
        if self.task_scores.len() != pack.tasks.len() {
            return Err("benchmark task_scores do not cover the pack".to_string());
        }
        for (score, task) in self.task_scores.iter().zip(pack.tasks.iter()) {
            if score.task_id != task.id || score.kind != task.kind || score.possible != task.weight
            {
                return Err(format!(
                    "benchmark score for '{}' does not match pack task '{}'",
                    score.task_id, task.id
                ));
            }
            if score.earned > score.possible {
                return Err(format!(
                    "benchmark score earned exceeds possible for '{}'",
                    score.task_id
                ));
            }
        }
        let earned: u32 = self.task_scores.iter().map(|s| s.earned).sum();
        let possible: u32 = self.task_scores.iter().map(|s| s.possible).sum();
        if self.earned != earned || self.possible != possible {
            return Err("benchmark stored totals do not match per-task scores".to_string());
        }
        if (self.score_ratio - self.recomputed_ratio()).abs() > 1e-9 {
            return Err("benchmark stored score_ratio does not match recomputed ratio".to_string());
        }
        Ok(())
    }

    /// Did the tool-use task(s) earn full marks? Tool reliability is
    /// a tier input separate from the blended score.
    pub fn tool_tasks_perfect(&self) -> bool {
        let tool_scores: Vec<&BenchmarkTaskScore> = self
            .task_scores
            .iter()
            .filter(|s| s.kind == BenchmarkTaskKind::ToolUse)
            .collect();
        !tool_scores.is_empty()
            && tool_scores
                .iter()
                .all(|s| s.possible > 0 && s.earned == s.possible)
    }
}

/// Run a benchmark pack through a probe backend (real adapter or
/// fake). Bounded by the pack itself: one completion per task.
/// Errors score 0 for that task and are recorded redacted.
pub async fn run_benchmark_pack(
    backend: &dyn ProbeBackend,
    candidate: &super::candidate::ProviderCandidateDefinition,
    model: &str,
    pack: &BenchmarkPack,
    api_key: Option<&str>,
    now_unix: i64,
) -> BenchmarkReport {
    let mut scores = Vec::with_capacity(pack.tasks.len());
    for task in &pack.tasks {
        let request = ProbeCompletionRequest {
            candidate: candidate.clone(),
            model: model.to_string(),
            system_prompt: task.system_prompt.clone(),
            messages: vec![CanonicalMessage {
                id: format!("benchmark-{}", task.id),
                role: Role::User,
                content: task.prompt.clone(),
                parts: Vec::new(),
                tool_calls: Vec::new(),
                tool_call_id: None,
                timestamp: String::new(),
                provider_entry: None,
            }],
            tools: task.tools.clone(),
            purpose: ProbePurpose::Benchmark(task.id.clone()),
        };
        match backend.complete(&request, api_key).await {
            Ok(response) => {
                scores.push(score_benchmark_response(
                    task,
                    &BenchmarkResponse::from(&response),
                ));
            }
            Err(err) => {
                let mut score = score_benchmark_response(task, &BenchmarkResponse::default());
                score.error = Some(super::probe::redact_probe_text(&err.to_string(), 300));
                scores.push(score);
            }
        }
    }
    BenchmarkReport::from_scores(
        pack,
        candidate.name.clone(),
        model.to_string(),
        scores,
        now_unix,
        now_unix,
    )
}

/// Evidence a tier assignment rests on. Every field is optional
/// because evidence accrues; missing evidence caps the tier rather
/// than being assumed (spec §4).
#[derive(Debug, Clone, Default)]
pub struct TierEvidence {
    pub benchmark: Option<BenchmarkReport>,
    pub probe: Option<ProbeReport>,
    /// Declared/discovered context window for the model.
    pub context_window: Option<usize>,
}

/// Where a resolved tier came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TierSource {
    /// Assigned from probe/benchmark evidence.
    Evidence,
    /// Config pinned at or below the evidence tier (free, §6.3).
    ConfigLowered,
    /// Config raised above evidence under a recorded oz override.
    OzOverride,
}

/// A recorded oz override raising a tier above evidence. The record
/// is the point: an unrecorded raise does not exist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OzTierOverride {
    pub actor: TransitionActor,
    pub reason: String,
    pub from_tier: CapabilityTier,
    pub to_tier: CapabilityTier,
    pub recorded_at_unix: i64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TierError {
    #[error(
        "raising tier from {evidence} to {requested} requires evidence or a recorded oz override"
    )]
    RaiseRequiresEvidenceOrOverride {
        evidence: &'static str,
        requested: &'static str,
    },
    #[error("tier override actor must be oz, got {0:?}")]
    OverrideRequiresOz(TransitionActorKind),
    #[error("tier override requires a non-empty recorded reason")]
    OverrideRequiresReason,
    #[error("tier override record does not match the requested raise ({from} -> {to})")]
    OverrideMismatch {
        from: &'static str,
        to: &'static str,
    },
}

/// A resolved tier with its provenance, stored on the candidate and
/// in tier-change events.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TierAssignment {
    pub tier: CapabilityTier,
    /// What the evidence alone supports.
    pub evidence_tier: CapabilityTier,
    pub source: TierSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub benchmark_pack_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub benchmark_score_ratio: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oz_override: Option<OzTierOverride>,
    pub rationale: String,
    pub assigned_at_unix: i64,
}

/// Assign a tier from evidence alone. Deterministic thresholds:
///
/// - no benchmark evidence → `weak` (capability is not assumed);
/// - `strong` needs score ≥ 0.85, perfect tool tasks, a passing
///   probe (when a probe report is supplied), and context ≥ 128k;
/// - `standard` needs score ≥ 0.55 and (perfect tool tasks or a
///   passing tool-roundtrip probe);
/// - otherwise `weak`.
pub fn assign_tier_from_evidence(evidence: &TierEvidence, now_unix: i64) -> TierAssignment {
    let Some(benchmark) = &evidence.benchmark else {
        return TierAssignment {
            tier: CapabilityTier::Weak,
            evidence_tier: CapabilityTier::Weak,
            source: TierSource::Evidence,
            benchmark_pack_version: None,
            benchmark_score_ratio: None,
            oz_override: None,
            rationale: "no benchmark evidence on record; tier capped at weak until the pack runs"
                .to_string(),
            assigned_at_unix: now_unix,
        };
    };
    if let Err(why) = benchmark.validate_structure() {
        return TierAssignment {
            tier: CapabilityTier::Weak,
            evidence_tier: CapabilityTier::Weak,
            source: TierSource::Evidence,
            benchmark_pack_version: Some(benchmark.pack_version.clone()),
            benchmark_score_ratio: None,
            oz_override: None,
            rationale: format!("benchmark evidence invalid ({why}); tier capped at weak"),
            assigned_at_unix: now_unix,
        };
    }
    let probe_passed = evidence.probe.as_ref().map(|p| p.passed);
    let tool_probe_passed = evidence
        .probe
        .as_ref()
        .is_some_and(|p| p.check_passed(super::probe::ProbeKind::ToolRoundtrip));
    let tool_reliable = benchmark.tool_tasks_perfect() || tool_probe_passed;
    let context = evidence.context_window.unwrap_or(0);
    let score = benchmark.recomputed_ratio();

    // Strong requires a passing probe on record (H6): no probe
    // at all is missing evidence, not a pass. Context must come
    // from probe-discovered model data at the call site, never
    // the candidate's own claim.
    let (tier, rationale) = if score >= 0.85
        && benchmark.tool_tasks_perfect()
        && probe_passed == Some(true)
        && context >= 128_000
    {
        (
            CapabilityTier::Strong,
            format!(
                "benchmark {:.2} >= 0.85, tool tasks perfect, context {context} >= 128k",
                score
            ),
        )
    } else if score >= 0.55 && tool_reliable {
        (
            CapabilityTier::Standard,
            format!("benchmark {:.2} >= 0.55 with reliable tool use", score),
        )
    } else {
        (
            CapabilityTier::Weak,
            format!(
                "benchmark {:.2} / tool_reliable={tool_reliable} below standard bar",
                score
            ),
        )
    };
    TierAssignment {
        tier,
        evidence_tier: tier,
        source: TierSource::Evidence,
        benchmark_pack_version: Some(benchmark.pack_version.clone()),
        benchmark_score_ratio: Some(score),
        oz_override: None,
        rationale,
        assigned_at_unix: now_unix,
    }
}

/// Resolve the effective tier from an evidence assignment plus an
/// optional config pin. Lowering (or pinning equal) is free;
/// raising above evidence requires a matching recorded oz override.
pub fn apply_config_tier(
    evidence_assignment: TierAssignment,
    configured: Option<CapabilityTier>,
    oz_override: Option<OzTierOverride>,
) -> Result<TierAssignment, TierError> {
    let Some(requested) = configured else {
        return Ok(evidence_assignment);
    };
    let evidence_tier = evidence_assignment.evidence_tier;
    if requested <= evidence_tier {
        return Ok(TierAssignment {
            tier: requested,
            source: if requested == evidence_tier {
                evidence_assignment.source
            } else {
                TierSource::ConfigLowered
            },
            rationale: format!(
                "{}; config pins {} (at or below evidence {})",
                evidence_assignment.rationale,
                requested.as_str(),
                evidence_tier.as_str()
            ),
            ..evidence_assignment
        });
    }
    // Raise above evidence: recorded oz override or nothing.
    let Some(override_record) = oz_override else {
        return Err(TierError::RaiseRequiresEvidenceOrOverride {
            evidence: evidence_tier.as_str(),
            requested: requested.as_str(),
        });
    };
    if override_record.actor.kind != TransitionActorKind::Oz {
        return Err(TierError::OverrideRequiresOz(override_record.actor.kind));
    }
    if override_record.reason.trim().is_empty() {
        return Err(TierError::OverrideRequiresReason);
    }
    if override_record.from_tier != evidence_tier || override_record.to_tier != requested {
        return Err(TierError::OverrideMismatch {
            from: evidence_tier.as_str(),
            to: requested.as_str(),
        });
    }
    Ok(TierAssignment {
        tier: requested,
        source: TierSource::OzOverride,
        rationale: format!(
            "{}; oz override raises {} -> {}: {}",
            evidence_assignment.rationale,
            evidence_tier.as_str(),
            requested.as_str(),
            override_record.reason
        ),
        oz_override: Some(override_record),
        ..evidence_assignment
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ProviderError;
    use async_trait::async_trait;

    fn perfect_response(task: &BenchmarkTask) -> BenchmarkResponse {
        match task.id.as_str() {
            "code-edit-off-by-one" => BenchmarkResponse {
                content: "fn sum_first_n(xs: &[i32], n: usize) -> i32 { let mut total = 0; for i in 0..n { total += xs[i]; } total }".to_string(),
                tool_calls: Vec::new(),
            },
            "tool-use-read-file" => BenchmarkResponse {
                content: String::new(),
                tool_calls: vec![ToolCall {
                    id: "c1".to_string(),
                    name: "read_file".to_string(),
                    arguments_json: serde_json::json!({"path": "src/main.rs"}),
                    thought_signature: None,
                }],
            },
            "long-context-recall" => BenchmarkResponse {
                content: "ORCHID-4417".to_string(),
                tool_calls: Vec::new(),
            },
            _ => BenchmarkResponse {
                content: "ready".to_string(),
                tool_calls: Vec::new(),
            },
        }
    }

    fn report_with_ratio(ratio_tasks: &[bool]) -> BenchmarkReport {
        let pack = benchmark_pack_v0();
        let scores: Vec<BenchmarkTaskScore> = pack
            .tasks
            .iter()
            .zip(ratio_tasks.iter())
            .map(|(task, perfect)| {
                if *perfect {
                    score_benchmark_response(task, &perfect_response(task))
                } else {
                    score_benchmark_response(task, &BenchmarkResponse::default())
                }
            })
            .collect();
        BenchmarkReport::from_scores(&pack, "cand", "model-1", scores, 0, 0)
    }

    #[test]
    fn pack_v0_is_fixed_and_scoring_deterministic() {
        let pack = benchmark_pack_v0();
        assert_eq!(pack.version, BENCHMARK_PACK_V0_VERSION);
        assert_eq!(pack.tasks.len(), 4);
        assert_eq!(pack.total_weight(), 100);
        // Same pack every construction (fixed prompts).
        assert_eq!(pack, benchmark_pack_v0());
        for task in &pack.tasks {
            let score = score_benchmark_response(task, &perfect_response(task));
            assert_eq!(score.earned, score.possible, "task {}", task.id);
            assert!(score.failed_checks.is_empty());
            let again = score_benchmark_response(task, &perfect_response(task));
            assert_eq!(score, again);
            let empty = score_benchmark_response(task, &BenchmarkResponse::default());
            assert!(empty.earned < empty.possible);
        }
    }

    #[test]
    fn tier_thresholds_from_evidence() {
        // No evidence: weak, never assumed.
        let none = assign_tier_from_evidence(&TierEvidence::default(), 0);
        assert_eq!(none.tier, CapabilityTier::Weak);

        // Perfect pack + context but NO probe: capped at
        // standard — missing probe evidence is not a pass (H6).
        let perfect = report_with_ratio(&[true, true, true, true]);
        assert_eq!(perfect.score_ratio, 1.0);
        let no_probe = assign_tier_from_evidence(
            &TierEvidence {
                benchmark: Some(perfect.clone()),
                probe: None,
                context_window: Some(200_000),
            },
            0,
        );
        assert_eq!(no_probe.tier, CapabilityTier::Standard);
        // With a passing probe bound to the candidate: strong.
        let probe = ProbeReport {
            schema_version: 1,
            candidate_name: "cand".to_string(),
            protocol: "openai".to_string(),
            model: Some("model-1".to_string()),
            checks: Vec::new(),
            models: Vec::new(),
            models_truncated: false,
            quota: None,
            calls_used: 1,
            passed: true,
            started_at_unix: 0,
            finished_at_unix: 0,
        };
        let strong = assign_tier_from_evidence(
            &TierEvidence {
                benchmark: Some(perfect.clone()),
                probe: Some(probe),
                context_window: Some(200_000),
            },
            0,
        );
        assert_eq!(strong.tier, CapabilityTier::Strong);
        // Tampered stored ratio: invalid evidence, weak.
        let mut tampered = perfect.clone();
        tampered.score_ratio = 0.99;
        tampered.task_scores[0].earned = 0;
        let weak = assign_tier_from_evidence(
            &TierEvidence {
                benchmark: Some(tampered),
                probe: None,
                context_window: Some(200_000),
            },
            0,
        );
        assert_eq!(weak.tier, CapabilityTier::Weak);

        // Perfect pack but small context: standard, not strong.
        let capped = assign_tier_from_evidence(
            &TierEvidence {
                benchmark: Some(perfect),
                probe: None,
                context_window: Some(32_768),
            },
            0,
        );
        assert_eq!(capped.tier, CapabilityTier::Standard);

        // Code+tool only (60/100): standard.
        let mid = report_with_ratio(&[true, true, false, false]);
        assert!((mid.score_ratio - 0.6).abs() < f64::EPSILON);
        let standard = assign_tier_from_evidence(
            &TierEvidence {
                benchmark: Some(mid),
                probe: None,
                context_window: Some(200_000),
            },
            0,
        );
        assert_eq!(standard.tier, CapabilityTier::Standard);

        // Recall+instruction only (40/100, no tool reliability): weak.
        let low = report_with_ratio(&[false, false, true, true]);
        let weak = assign_tier_from_evidence(
            &TierEvidence {
                benchmark: Some(low),
                probe: None,
                context_window: Some(200_000),
            },
            0,
        );
        assert_eq!(weak.tier, CapabilityTier::Weak);
    }

    #[test]
    fn config_lowers_freely_raise_needs_recorded_oz_override() {
        let evidence = assign_tier_from_evidence(
            &TierEvidence {
                benchmark: Some(report_with_ratio(&[true, true, false, false])),
                probe: None,
                context_window: Some(200_000),
            },
            10,
        );
        assert_eq!(evidence.tier, CapabilityTier::Standard);

        // Lower freely, no override needed.
        let lowered =
            apply_config_tier(evidence.clone(), Some(CapabilityTier::Weak), None).unwrap();
        assert_eq!(lowered.tier, CapabilityTier::Weak);
        assert_eq!(lowered.source, TierSource::ConfigLowered);
        assert_eq!(lowered.evidence_tier, CapabilityTier::Standard);

        // Raise without override: rejected.
        assert!(matches!(
            apply_config_tier(evidence.clone(), Some(CapabilityTier::Strong), None),
            Err(TierError::RaiseRequiresEvidenceOrOverride { .. })
        ));

        // Raise with agent "override": rejected.
        let agent_override = OzTierOverride {
            actor: TransitionActor::agent("tacitus"),
            reason: "trust me".to_string(),
            from_tier: CapabilityTier::Standard,
            to_tier: CapabilityTier::Strong,
            recorded_at_unix: 11,
        };
        assert!(matches!(
            apply_config_tier(
                evidence.clone(),
                Some(CapabilityTier::Strong),
                Some(agent_override)
            ),
            Err(TierError::OverrideRequiresOz(_))
        ));

        // Raise with recorded oz override: allowed and recorded.
        let oz_override = OzTierOverride {
            actor: TransitionActor::oz("oz"),
            reason: "ran it by hand for a week".to_string(),
            from_tier: CapabilityTier::Standard,
            to_tier: CapabilityTier::Strong,
            recorded_at_unix: 12,
        };
        let raised =
            apply_config_tier(evidence, Some(CapabilityTier::Strong), Some(oz_override)).unwrap();
        assert_eq!(raised.tier, CapabilityTier::Strong);
        assert_eq!(raised.source, TierSource::OzOverride);
        assert!(raised.oz_override.is_some());
        // Serializable for the registry/event payload.
        let text = serde_json::to_string(&raised).unwrap();
        assert!(text.contains("oz_override"));
    }

    struct FakeBenchmarkBackend {
        fail: bool,
    }

    #[async_trait]
    impl ProbeBackend for FakeBenchmarkBackend {
        async fn list_models(
            &self,
            _candidate: &super::super::candidate::ProviderCandidateDefinition,
        ) -> Result<Vec<crate::negotiator::NegotiatedModel>, ProviderError> {
            Ok(Vec::new())
        }
        async fn complete(
            &self,
            request: &ProbeCompletionRequest,
            _api_key: Option<&str>,
        ) -> Result<CompletionResponse, ProviderError> {
            if self.fail {
                return Err(ProviderError::Other(
                    "boom sk-live-1234567890abcdef".to_string(),
                ));
            }
            let pack = benchmark_pack_v0();
            let task = pack
                .tasks
                .iter()
                .find(|t| matches!(&request.purpose, ProbePurpose::Benchmark(id) if id == &t.id))
                .unwrap();
            let response = perfect_response(task);
            Ok(CompletionResponse {
                content: response.content,
                tool_calls: response.tool_calls,
                input_tokens: Some(10),
                output_tokens: Some(5),
                served_model: None,
                rate_limit: None,
            })
        }
    }

    #[tokio::test]
    async fn benchmark_runner_against_fake_backend() {
        let candidate = super::super::candidate::ProviderCandidateDefinition {
            name: "cand".to_string(),
            protocol: "openai".to_string(),
            base_url: "https://example.invalid/v1".to_string(),
            api_key_env: Some("CAND_KEY".to_string()),
            api_key_envs: Vec::new(),
            account_id_env: None,
            model: None,
            context_window: 200_000,
            claims_tools: true,
            claims_vision: false,
            claims_streaming: false,
            priority: 50,
            configured_tier: None,
        };
        let pack = benchmark_pack_v0();
        let report = run_benchmark_pack(
            &FakeBenchmarkBackend { fail: false },
            &candidate,
            "model-1",
            &pack,
            None,
            100,
        )
        .await;
        assert_eq!(report.score_ratio, 1.0);
        assert!(report.tool_tasks_perfect());

        let failed = run_benchmark_pack(
            &FakeBenchmarkBackend { fail: true },
            &candidate,
            "model-1",
            &pack,
            None,
            100,
        )
        .await;
        assert_eq!(failed.earned, 0);
        // Error text recorded redacted.
        let text = serde_json::to_string(&failed).unwrap();
        assert!(!text.contains("sk-live"), "{text}");
    }
}
