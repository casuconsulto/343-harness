//! Degradation policy (slice 4 spec §9): capability, not
//! availability.
//!
//! Routing already enforces tier floors (`RoutingConstraints::
//! minimum_tier`) with structured skip reasons. This module defines
//! what happens *at* the floor: an escalation ladder — retry same
//! tier → reroute across entries → wait for cooldown/quota reset
//! within wall budget → reshape the task → park `needs_attention`
//! naming the missing capability. Dropping below the task's tier
//! floor is not a rung. Oz may lower a floor per task, recorded in
//! the degraded label; nothing else may.

use crate::adapters::ToolDefinition;
use crate::config::CapabilityTier;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Ladder rungs, in order (spec §9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "step", rename_all = "snake_case")]
pub enum DegradationStep {
    /// Retry at the same tier (transient failure).
    RetrySameTier,
    /// Reroute across entries at or above the floor.
    Reroute,
    /// Wait for a cooldown/quota reset, within wall budget.
    WaitForReset { wait_secs: u64 },
    /// Reshape: split, narrow scope, add context pack, tighten
    /// tool subset, weak-model shaping when the floor permits.
    Reshape,
    /// Park `needs_attention`, naming the missing capability.
    ParkNeedsAttention { missing_capability: String },
}

impl DegradationStep {
    pub fn as_str(&self) -> &'static str {
        match self {
            DegradationStep::RetrySameTier => "retry_same_tier",
            DegradationStep::Reroute => "reroute",
            DegradationStep::WaitForReset { .. } => "wait_for_reset",
            DegradationStep::Reshape => "reshape",
            DegradationStep::ParkNeedsAttention { .. } => "park_needs_attention",
        }
    }
}

/// Degradation policy bounds. Defaults: 2 same-tier retries, 3
/// reroutes, wait up to 15 minutes inside the wall budget, reshape
/// allowed once before parking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegradationPolicy {
    pub max_retries_same_tier: u32,
    pub max_reroutes: u32,
    pub max_wait_secs: u64,
    pub allow_reshape: bool,
}

impl Default for DegradationPolicy {
    fn default() -> Self {
        Self {
            max_retries_same_tier: 2,
            max_reroutes: 3,
            max_wait_secs: 900,
            allow_reshape: true,
        }
    }
}

/// Snapshot of supply + ladder progress the policy decides from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DegradationContext {
    /// The task's tier floor. Supply below this is not supply.
    pub floor: CapabilityTier,
    /// Best tier currently available (after health/quota/cooldown
    /// filtering), if any entry is available at all.
    pub best_available_tier: Option<CapabilityTier>,
    pub retries_same_tier_done: u32,
    pub reroutes_done: u32,
    pub waits_done: u32,
    pub reshaped_already: bool,
    /// Seconds until the earliest at-or-above-floor entry leaves
    /// cooldown / quota resets, if known.
    pub reset_in_secs: Option<u64>,
    /// Remaining wall budget for the run.
    pub wall_budget_remaining_secs: u64,
}

/// One ladder decision. `tier_to_use` is set for steps that run
/// inference (retry/reroute/reshape) and is *never* below the
/// floor — enforced by construction and asserted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegradationDecision {
    pub step: DegradationStep,
    pub tier_to_use: Option<CapabilityTier>,
    pub floor: CapabilityTier,
    /// Weak-model shaping to apply when running at weak tier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shaping: Option<WeakModelShapingProfile>,
    pub rationale: String,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DegradationError {
    #[error(
        "tier {tier} is below floor {floor}; dropping below the floor is not a degradation rung"
    )]
    BelowFloor {
        tier: &'static str,
        floor: &'static str,
    },
}

/// The floor invariant as a checkable function. Callers that pick a
/// tier by any other route run it through here; the ladder asserts
/// it internally on every decision that names a tier.
pub fn ensure_tier_meets_floor(
    tier: CapabilityTier,
    floor: CapabilityTier,
) -> Result<CapabilityTier, DegradationError> {
    assert!(
        tier >= floor,
        "tier {} below floor {}: dropping below the floor is not a degradation rung",
        tier.as_str(),
        floor.as_str()
    );
    Ok(tier)
}

/// Non-asserting form for validation surfaces (labels, config).
pub fn check_tier_meets_floor(
    tier: CapabilityTier,
    floor: CapabilityTier,
) -> Result<CapabilityTier, DegradationError> {
    if tier < floor {
        return Err(DegradationError::BelowFloor {
            tier: tier.as_str(),
            floor: floor.as_str(),
        });
    }
    Ok(tier)
}

impl DegradationPolicy {
    /// Decide the next ladder rung. Deterministic in the context.
    ///
    /// Order: if at-or-above-floor supply exists, retry → reroute →
    /// reshape (weak supply at the floor gets shaping). If only
    /// below-floor supply exists, wait for a reset within budget →
    /// reshape only when reshaping can run at/above the floor →
    /// park naming the missing tier. Below-floor supply is never
    /// selected, at any rung.
    pub fn decide(&self, context: &DegradationContext) -> DegradationDecision {
        let floor = context.floor;
        let usable = context.best_available_tier.filter(|tier| *tier >= floor);

        if let Some(tier) = usable {
            let tier = ensure_tier_meets_floor(tier, floor)
                .expect("usable tier filtered at or above floor");
            if context.retries_same_tier_done < self.max_retries_same_tier {
                return DegradationDecision {
                    step: DegradationStep::RetrySameTier,
                    tier_to_use: Some(tier),
                    floor,
                    shaping: shaping_for_tier(tier),
                    rationale: format!(
                        "supply at {} meets floor {}; retry same tier ({}/{})",
                        tier.as_str(),
                        floor.as_str(),
                        context.retries_same_tier_done + 1,
                        self.max_retries_same_tier
                    ),
                };
            }
            if context.reroutes_done < self.max_reroutes {
                return DegradationDecision {
                    step: DegradationStep::Reroute,
                    tier_to_use: Some(tier),
                    floor,
                    shaping: shaping_for_tier(tier),
                    rationale: format!(
                        "reroute across entries at or above floor {} ({}/{})",
                        floor.as_str(),
                        context.reroutes_done + 1,
                        self.max_reroutes
                    ),
                };
            }
            if self.allow_reshape && !context.reshaped_already {
                return DegradationDecision {
                    step: DegradationStep::Reshape,
                    tier_to_use: Some(tier),
                    floor,
                    shaping: shaping_for_tier(tier),
                    rationale: format!(
                        "reshape task for {} supply at floor {} (split/narrow/tighten)",
                        tier.as_str(),
                        floor.as_str()
                    ),
                };
            }
            return DegradationDecision {
                step: DegradationStep::ParkNeedsAttention {
                    missing_capability: format!(
                        "working {}-tier supply (retries/reroutes/reshape exhausted)",
                        floor.as_str()
                    ),
                },
                tier_to_use: None,
                floor,
                shaping: None,
                rationale: "ladder exhausted with supply present but failing".to_string(),
            };
        }

        // No at-or-above-floor supply. Below-floor supply, if any,
        // is not a rung.
        if let Some(reset_in) = context.reset_in_secs {
            if context.waits_done == 0
                && reset_in <= self.max_wait_secs
                && reset_in <= context.wall_budget_remaining_secs
            {
                return DegradationDecision {
                    step: DegradationStep::WaitForReset {
                        wait_secs: reset_in,
                    },
                    tier_to_use: None,
                    floor,
                    shaping: None,
                    rationale: format!(
                        "only below-floor supply now; {}-tier reset in {reset_in}s within wall budget",
                        floor.as_str()
                    ),
                };
            }
        }
        let missing = match context.best_available_tier {
            Some(tier) => format!(
                "{}-tier capability (best available is {}, below floor)",
                floor.as_str(),
                tier.as_str()
            ),
            None => format!("{}-tier capability (no supply available)", floor.as_str()),
        };
        DegradationDecision {
            step: DegradationStep::ParkNeedsAttention {
                missing_capability: missing,
            },
            tier_to_use: None,
            floor,
            shaping: None,
            rationale:
                "never below floor: park honestly instead of pretending weak supply did strong work"
                    .to_string(),
        }
    }
}

/// Weak-model shaping (spec §9): when only weak supply is available
/// and the task floor permits it, the harness narrows — smaller
/// steps, explicit checklists, restricted tool set, stricter
/// verification (required, not proposed), shorter context with pack
/// provenance. Weak models get more harness, not more trust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeakModelShapingProfile {
    /// Smaller steps: max tokens of work per agent step.
    pub max_step_tokens: usize,
    pub explicit_checklist_required: bool,
    /// Tool subset bound: at most this many tools offered.
    pub max_tools: usize,
    /// Verification is required, not proposed.
    pub verification_required: bool,
    /// Stricter verification: every step verified, not just final.
    pub verify_every_step: bool,
    /// Shorter context, assembled from provenance-carrying packs.
    pub max_context_tokens: usize,
    pub context_pack_provenance_required: bool,
}

impl Default for WeakModelShapingProfile {
    fn default() -> Self {
        Self {
            max_step_tokens: 2_000,
            explicit_checklist_required: true,
            max_tools: 6,
            verification_required: true,
            verify_every_step: true,
            max_context_tokens: 16_000,
            context_pack_provenance_required: true,
        }
    }
}

/// Shaping applies exactly when running at weak tier. Standard and
/// strong supply run unshaped.
pub fn shaping_for_tier(tier: CapabilityTier) -> Option<WeakModelShapingProfile> {
    match tier {
        CapabilityTier::Weak => Some(WeakModelShapingProfile::default()),
        CapabilityTier::Standard | CapabilityTier::Strong => None,
    }
}

/// Restrict a tool set to the shaping profile's subset bound.
/// `priority_names` (task-declared essentials) are kept first, in
/// declared order; remaining slots fill in original order.
pub fn shape_tool_subset(
    tools: &[ToolDefinition],
    profile: &WeakModelShapingProfile,
    priority_names: &[&str],
) -> Vec<ToolDefinition> {
    let mut selected: Vec<ToolDefinition> = Vec::new();
    for name in priority_names {
        if selected.len() >= profile.max_tools {
            break;
        }
        if let Some(tool) = tools.iter().find(|t| &t.name == name) {
            if !selected.iter().any(|t| t.name == tool.name) {
                selected.push(tool.clone());
            }
        }
    }
    for tool in tools {
        if selected.len() >= profile.max_tools {
            break;
        }
        if !selected.iter().any(|t| t.name == tool.name) {
            selected.push(tool.clone());
        }
    }
    selected
}

/// Honest completion label for a run that completed under
/// degradation (spec §9): `degraded: {tier_used, floor, reshaped}`
/// in the handoff. `succeeded_verified` under a lowered floor says
/// so — `floor_lowered_by_oz` + `original_floor` record it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegradedLabel {
    pub tier_used: CapabilityTier,
    /// Effective floor the run ran under.
    pub floor: CapabilityTier,
    pub reshaped: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub floor_lowered_by_oz: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_floor: Option<CapabilityTier>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps_taken: Vec<String>,
}

impl DegradedLabel {
    /// Construct a label, refusing a tier below the effective floor.
    /// A lowered floor must be recorded as oz's doing with the
    /// original floor named; there is no silent quality cliff.
    pub fn new(
        tier_used: CapabilityTier,
        floor: CapabilityTier,
        reshaped: bool,
    ) -> Result<Self, DegradationError> {
        check_tier_meets_floor(tier_used, floor)?;
        Ok(Self {
            tier_used,
            floor,
            reshaped,
            floor_lowered_by_oz: false,
            original_floor: None,
            steps_taken: Vec::new(),
        })
    }

    pub fn with_oz_lowered_floor(
        tier_used: CapabilityTier,
        original_floor: CapabilityTier,
        lowered_floor: CapabilityTier,
        reshaped: bool,
    ) -> Result<Self, DegradationError> {
        check_tier_meets_floor(tier_used, lowered_floor)?;
        Ok(Self {
            tier_used,
            floor: lowered_floor,
            reshaped,
            floor_lowered_by_oz: lowered_floor < original_floor,
            original_floor: Some(original_floor),
            steps_taken: Vec::new(),
        })
    }

    pub fn with_steps(mut self, steps: Vec<DegradationStep>) -> Self {
        self.steps_taken = steps.iter().map(|s| s.as_str().to_string()).collect();
        self
    }
}

/// One real-task verification outcome feeding capability accounting
/// (spec §9, §6.3: pass rates feed tier evidence).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationRecord {
    pub entry_name: String,
    pub model: String,
    pub tier_at_time: CapabilityTier,
    pub passed: bool,
    pub recorded_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

/// Tier drift assessment from pass-rate evidence. Drift down is
/// recorded and reversible: recovery in the same evidence window
/// restores the tier up to (never above) the evidence ceiling.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TierDriftAssessment {
    pub entry_name: String,
    pub model: String,
    pub current_tier: CapabilityTier,
    /// Tier the pass-rate evidence supports, capped at the
    /// benchmark-evidence ceiling.
    pub suggested_tier: CapabilityTier,
    pub pass_rate: Option<f64>,
    pub samples: usize,
    pub drifted_down: bool,
    /// Drift is always reversible by later evidence.
    pub reversible: bool,
    pub rationale: String,
}

/// Pass-rate accounting over verification records.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CapabilityAccounting {
    pub records: Vec<VerificationRecord>,
}

/// Minimum samples before pass rate moves a tier, and the window of
/// most-recent records assessed (so recovery is visible).
pub const DRIFT_MIN_SAMPLES: usize = 8;
pub const DRIFT_WINDOW: usize = 20;
/// Below this pass rate, drift down one tier; below the lower bar,
/// drift to weak. At/above the recovery bar, restore to ceiling.
pub const DRIFT_DOWN_PASS_RATE: f64 = 0.6;
pub const DRIFT_TO_WEAK_PASS_RATE: f64 = 0.35;
pub const DRIFT_RECOVERY_PASS_RATE: f64 = 0.8;

impl CapabilityAccounting {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&mut self, record: VerificationRecord) {
        self.records.push(record);
    }

    fn recent(&self, entry_name: &str, model: &str) -> Vec<&VerificationRecord> {
        let mut matching: Vec<&VerificationRecord> = self
            .records
            .iter()
            .filter(|r| r.entry_name == entry_name && r.model == model)
            .collect();
        matching.sort_by_key(|r| r.recorded_at_unix);
        if matching.len() > DRIFT_WINDOW {
            matching.split_off(matching.len() - DRIFT_WINDOW)
        } else {
            matching
        }
    }

    /// Verification pass rate over the recent window, if any records.
    pub fn pass_rate(&self, entry_name: &str, model: &str) -> Option<(f64, usize)> {
        let recent = self.recent(entry_name, model);
        if recent.is_empty() {
            return None;
        }
        let passed = recent.iter().filter(|r| r.passed).count();
        Some((passed as f64 / recent.len() as f64, recent.len()))
    }

    /// Assess drift for one entry/model. `evidence_ceiling` is the
    /// benchmark-evidence tier: pass rates can pull a tier down
    /// from it and restore it, never raise above it (raising needs
    /// benchmark evidence or oz override, §6.3).
    pub fn assess_drift(
        &self,
        entry_name: &str,
        model: &str,
        current_tier: CapabilityTier,
        evidence_ceiling: CapabilityTier,
    ) -> TierDriftAssessment {
        let (pass_rate, samples) = match self.pass_rate(entry_name, model) {
            Some((rate, n)) => (Some(rate), n),
            None => (None, 0),
        };
        let base = TierDriftAssessment {
            entry_name: entry_name.to_string(),
            model: model.to_string(),
            current_tier,
            suggested_tier: current_tier,
            pass_rate,
            samples,
            drifted_down: false,
            reversible: true,
            rationale: String::new(),
        };
        let Some(rate) = pass_rate else {
            return TierDriftAssessment {
                rationale: "no verification records; tier unchanged".to_string(),
                ..base
            };
        };
        if samples < DRIFT_MIN_SAMPLES {
            return TierDriftAssessment {
                rationale: format!(
                    "{samples} sample(s) below minimum {DRIFT_MIN_SAMPLES}; tier unchanged"
                ),
                ..base
            };
        }
        let suggested = if rate < DRIFT_TO_WEAK_PASS_RATE {
            CapabilityTier::Weak
        } else if rate < DRIFT_DOWN_PASS_RATE {
            // One tier down from the evidence ceiling.
            match evidence_ceiling {
                CapabilityTier::Strong => CapabilityTier::Standard,
                CapabilityTier::Standard | CapabilityTier::Weak => CapabilityTier::Weak,
            }
        } else if rate >= DRIFT_RECOVERY_PASS_RATE {
            evidence_ceiling
        } else {
            current_tier.min(evidence_ceiling)
        };
        let suggested = suggested.min(evidence_ceiling);
        TierDriftAssessment {
            drifted_down: suggested < current_tier,
            rationale: format!(
                "pass rate {rate:.2} over {samples} recent verifications; evidence ceiling {}",
                evidence_ceiling.as_str()
            ),
            suggested_tier: suggested,
            ..base
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(floor: CapabilityTier, best: Option<CapabilityTier>) -> DegradationContext {
        DegradationContext {
            floor,
            best_available_tier: best,
            retries_same_tier_done: 0,
            reroutes_done: 0,
            waits_done: 0,
            reshaped_already: false,
            reset_in_secs: None,
            wall_budget_remaining_secs: 3600,
        }
    }

    #[test]
    fn ladder_order_retry_reroute_reshape_park() {
        let policy = DegradationPolicy::default();
        let mut ctx = context(CapabilityTier::Standard, Some(CapabilityTier::Standard));
        assert_eq!(policy.decide(&ctx).step, DegradationStep::RetrySameTier);
        ctx.retries_same_tier_done = policy.max_retries_same_tier;
        assert_eq!(policy.decide(&ctx).step, DegradationStep::Reroute);
        ctx.reroutes_done = policy.max_reroutes;
        assert_eq!(policy.decide(&ctx).step, DegradationStep::Reshape);
        ctx.reshaped_already = true;
        assert!(matches!(
            policy.decide(&ctx).step,
            DegradationStep::ParkNeedsAttention { .. }
        ));
    }

    #[test]
    fn never_below_floor_exhaustive() {
        let policy = DegradationPolicy::default();
        let tiers = [
            CapabilityTier::Weak,
            CapabilityTier::Standard,
            CapabilityTier::Strong,
        ];
        for floor in tiers {
            for best in [None, Some(tiers[0]), Some(tiers[1]), Some(tiers[2])] {
                for retries in [0, 2, 99] {
                    for reroutes in [0, 3, 99] {
                        for reshaped in [false, true] {
                            for reset in [None, Some(60), Some(99_999)] {
                                let mut ctx = context(floor, best);
                                ctx.retries_same_tier_done = retries;
                                ctx.reroutes_done = reroutes;
                                ctx.reshaped_already = reshaped;
                                ctx.reset_in_secs = reset;
                                let decision = policy.decide(&ctx);
                                if let Some(tier) = decision.tier_to_use {
                                    assert!(
                                        tier >= floor,
                                        "decision used {tier:?} below floor {floor:?}: {decision:?}"
                                    );
                                }
                                // Below-floor-only supply never runs:
                                // wait or park, nothing else.
                                if best.is_some_and(|b| b < floor) || best.is_none() {
                                    assert!(matches!(
                                        decision.step,
                                        DegradationStep::WaitForReset { .. }
                                            | DegradationStep::ParkNeedsAttention { .. }
                                    ));
                                    assert!(decision.tier_to_use.is_none());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    #[should_panic(expected = "below floor")]
    fn ensure_tier_meets_floor_asserts() {
        let _ = ensure_tier_meets_floor(CapabilityTier::Weak, CapabilityTier::Strong);
    }

    #[test]
    fn wait_only_within_budget_then_park_naming_capability() {
        let policy = DegradationPolicy::default();
        let mut ctx = context(CapabilityTier::Strong, Some(CapabilityTier::Weak));
        ctx.reset_in_secs = Some(300);
        assert_eq!(
            policy.decide(&ctx).step,
            DegradationStep::WaitForReset { wait_secs: 300 }
        );
        // Reset beyond wall budget: park, naming the missing tier.
        ctx.wall_budget_remaining_secs = 60;
        match policy.decide(&ctx).step {
            DegradationStep::ParkNeedsAttention { missing_capability } => {
                assert!(
                    missing_capability.contains("strong"),
                    "{missing_capability}"
                );
                assert!(missing_capability.contains("weak"), "{missing_capability}");
            }
            other => panic!("expected park, got {other:?}"),
        }
        // Already waited: park rather than wait forever.
        ctx.wall_budget_remaining_secs = 3600;
        ctx.waits_done = 1;
        assert!(matches!(
            policy.decide(&ctx).step,
            DegradationStep::ParkNeedsAttention { .. }
        ));
    }

    #[test]
    fn weak_shaping_profile_and_tool_subset() {
        assert!(shaping_for_tier(CapabilityTier::Standard).is_none());
        let profile = shaping_for_tier(CapabilityTier::Weak).unwrap();
        assert!(profile.verification_required);
        assert!(profile.verify_every_step);
        assert!(profile.explicit_checklist_required);
        assert!(profile.context_pack_provenance_required);
        assert!(profile.max_context_tokens <= 16_000);
        assert!(profile.max_step_tokens <= 2_000);

        let tools: Vec<ToolDefinition> = (0..10)
            .map(|i| ToolDefinition {
                name: format!("tool_{i}"),
                description: String::new(),
                parameters: serde_json::json!({}),
            })
            .collect();
        let subset = shape_tool_subset(&tools, &profile, &["tool_9", "tool_3"]);
        assert_eq!(subset.len(), profile.max_tools);
        assert_eq!(subset[0].name, "tool_9");
        assert_eq!(subset[1].name, "tool_3");

        // Weak supply at a weak floor carries shaping in the decision.
        let policy = DegradationPolicy::default();
        let decision = policy.decide(&context(CapabilityTier::Weak, Some(CapabilityTier::Weak)));
        assert!(decision.shaping.is_some());
        assert_eq!(decision.tier_to_use, Some(CapabilityTier::Weak));
    }

    #[test]
    fn degraded_label_honest_and_floor_checked() {
        let label = DegradedLabel::new(CapabilityTier::Weak, CapabilityTier::Weak, true)
            .unwrap()
            .with_steps(vec![
                DegradationStep::RetrySameTier,
                DegradationStep::Reshape,
            ]);
        let text = serde_json::to_string(&label).unwrap();
        assert!(text.contains("\"tier_used\":\"weak\""));
        assert!(text.contains("\"reshaped\":true"));
        // Below floor without a recorded oz lowering: refused.
        assert!(DegradedLabel::new(CapabilityTier::Weak, CapabilityTier::Standard, false).is_err());
        // Oz-lowered floor says so.
        let lowered = DegradedLabel::with_oz_lowered_floor(
            CapabilityTier::Weak,
            CapabilityTier::Standard,
            CapabilityTier::Weak,
            true,
        )
        .unwrap();
        assert!(lowered.floor_lowered_by_oz);
        assert_eq!(lowered.original_floor, Some(CapabilityTier::Standard));
        let text = serde_json::to_string(&lowered).unwrap();
        assert!(text.contains("floor_lowered_by_oz"));
    }

    fn record(passed: bool, at: i64) -> VerificationRecord {
        VerificationRecord {
            entry_name: "entry-a".to_string(),
            model: "model-1".to_string(),
            tier_at_time: CapabilityTier::Strong,
            passed,
            recorded_at_unix: at,
            task_id: None,
        }
    }

    #[test]
    fn capability_accounting_drift_down_and_reversible() {
        let mut accounting = CapabilityAccounting::new();
        // Too few samples: no drift.
        for i in 0..4 {
            accounting.record(record(false, i));
        }
        let assessment = accounting.assess_drift(
            "entry-a",
            "model-1",
            CapabilityTier::Strong,
            CapabilityTier::Strong,
        );
        assert_eq!(assessment.suggested_tier, CapabilityTier::Strong);
        assert!(!assessment.drifted_down);

        // Sustained failures: drift down (to weak below the low bar).
        for i in 4..14 {
            accounting.record(record(false, i));
        }
        let assessment = accounting.assess_drift(
            "entry-a",
            "model-1",
            CapabilityTier::Strong,
            CapabilityTier::Strong,
        );
        assert_eq!(assessment.suggested_tier, CapabilityTier::Weak);
        assert!(assessment.drifted_down);
        assert!(assessment.reversible);
        assert_eq!(assessment.pass_rate, Some(0.0));

        // Recovery: recent window fills with passes, tier restores
        // to the evidence ceiling — reversible from evidence.
        for i in 14..40 {
            accounting.record(record(true, i));
        }
        let assessment = accounting.assess_drift(
            "entry-a",
            "model-1",
            CapabilityTier::Weak,
            CapabilityTier::Strong,
        );
        assert_eq!(assessment.suggested_tier, CapabilityTier::Strong);
        assert!(!assessment.drifted_down);

        // Pass rates never raise above the evidence ceiling.
        let capped = accounting.assess_drift(
            "entry-a",
            "model-1",
            CapabilityTier::Standard,
            CapabilityTier::Standard,
        );
        assert_eq!(capped.suggested_tier, CapabilityTier::Standard);
    }
}
