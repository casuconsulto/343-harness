//! Provider-quirk registry (slice 4 spec §6.4).
//!
//! The `thought_signature` lesson, generalized: adapters preserve
//! opaque provider fields through tool roundtrips, checkpoints, and
//! resume unless a recorded quirk entry proves a field safe to
//! drop. Quirks are registry artifacts — provider, field/shape,
//! observed failure, redacted recorded fixture, fix commit — and
//! contract tests replay the fixtures so a production failure stays
//! reproducible after the fix lands. A new quirk becomes a fixture
//! before it becomes a fix.

use super::candidate::{looks_like_secret_value, reject_literal_secret_fields};
use crate::adapters::gemini::{assistant_parts, parse_candidate_parts, sanitize_gemini_schema};
use agy_session::models::{CanonicalMessage, Role, ToolCall};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuirkKind {
    /// Opaque field on a tool call/part that must roundtrip verbatim
    /// (gemini `thoughtSignature`).
    OpaqueToolField,
    /// Request-shape sanitization the provider demands (gemini
    /// Schema-proto subset: no `additionalProperties`, no type
    /// arrays).
    SchemaSanitization,
    /// Any other recorded provider shape deviation.
    Other,
}

/// A redacted recorded exchange + expected replay outcome.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuirkFixture {
    pub name: String,
    pub provider: String,
    pub kind: QuirkKind,
    pub observed_failure: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_commit: Option<String>,
    /// Redacted recorded exchange (request/response fragments).
    pub exchange: serde_json::Value,
    /// Expected replay outcome, checked by the replay functions.
    pub expected: serde_json::Value,
}

impl QuirkFixture {
    pub fn from_json(text: &str) -> Result<Self, QuirkError> {
        let fixture: QuirkFixture =
            serde_json::from_str(text).map_err(|e| QuirkError::InvalidFixture(e.to_string()))?;
        fixture.validate()?;
        Ok(fixture)
    }

    /// Fixtures are recorded artifacts: no literal secret fields,
    /// no secret-shaped values. Opaque signature placeholders are
    /// redacted stand-ins (`sig-redacted-…`), never real signatures.
    pub fn validate(&self) -> Result<(), QuirkError> {
        if self.name.trim().is_empty() || self.provider.trim().is_empty() {
            return Err(QuirkError::InvalidFixture(
                "fixture name and provider are required".to_string(),
            ));
        }
        reject_literal_secret_fields(&self.exchange)
            .map_err(|e| QuirkError::InvalidFixture(e.to_string()))?;
        reject_literal_secret_fields(&self.expected)
            .map_err(|e| QuirkError::InvalidFixture(e.to_string()))?;
        Ok(())
    }
}

/// One quirk registry entry (spec §11 `quirk_fixtures` row shape).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuirkEntry {
    pub id: String,
    pub provider: String,
    pub protocol: String,
    pub kind: QuirkKind,
    /// Field or shape at issue, e.g. "thoughtSignature" or
    /// "functionDeclarations[].parameters".
    pub field_or_shape: String,
    pub observed_failure: String,
    pub fixture: QuirkFixture,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_commit: Option<String>,
    pub recorded_at_unix: i64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum QuirkError {
    #[error("invalid quirk fixture: {0}")]
    InvalidFixture(String),
    #[error("duplicate quirk entry id '{0}'")]
    DuplicateId(String),
}

/// In-memory quirk registry. The kernel persists entries; this type
/// is the validation + replay surface.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct QuirkRegistry {
    pub entries: Vec<QuirkEntry>,
}

impl QuirkRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, entry: QuirkEntry) -> Result<(), QuirkError> {
        entry.fixture.validate()?;
        if self.entries.iter().any(|e| e.id == entry.id) {
            return Err(QuirkError::DuplicateId(entry.id));
        }
        self.entries.push(entry);
        Ok(())
    }

    pub fn for_provider(&self, provider: &str) -> Vec<&QuirkEntry> {
        self.entries
            .iter()
            .filter(|e| e.provider == provider)
            .collect()
    }

    /// Replay every fixture in the registry; returns one outcome
    /// per entry. Contract tests assert all pass.
    pub fn replay_all(&self) -> Vec<QuirkReplayOutcome> {
        self.entries.iter().map(replay_quirk_entry).collect()
    }
}

/// The two recorded gemini quirks, loaded from the fixture files in
/// `crates/router/fixtures/` (redacted recorded exchanges).
pub fn gemini_thought_signature_fixture() -> QuirkFixture {
    QuirkFixture::from_json(include_str!("../../fixtures/gemini_thought_signature.json"))
        .expect("builtin thought_signature fixture is valid")
}

pub fn gemini_schema_sanitization_fixture() -> QuirkFixture {
    QuirkFixture::from_json(include_str!(
        "../../fixtures/gemini_schema_sanitization.json"
    ))
    .expect("builtin schema sanitization fixture is valid")
}

/// Registry seeded with the known production quirks.
pub fn builtin_quirk_registry() -> QuirkRegistry {
    let mut registry = QuirkRegistry::new();
    let signature = gemini_thought_signature_fixture();
    registry
        .register(QuirkEntry {
            id: "gemini-thought-signature".to_string(),
            provider: "gemini".to_string(),
            protocol: "gemini".to_string(),
            kind: QuirkKind::OpaqueToolField,
            field_or_shape: "thoughtSignature".to_string(),
            observed_failure: signature.observed_failure.clone(),
            fix_commit: signature.fix_commit.clone(),
            fixture: signature,
            recorded_at_unix: 0,
        })
        .expect("builtin entry registers");
    let schema = gemini_schema_sanitization_fixture();
    registry
        .register(QuirkEntry {
            id: "gemini-schema-sanitization".to_string(),
            provider: "gemini".to_string(),
            protocol: "gemini".to_string(),
            kind: QuirkKind::SchemaSanitization,
            field_or_shape: "functionDeclarations[].parameters".to_string(),
            observed_failure: schema.observed_failure.clone(),
            fix_commit: schema.fix_commit.clone(),
            fixture: schema,
            recorded_at_unix: 0,
        })
        .expect("builtin entry registers");
    registry
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuirkReplayOutcome {
    pub entry_id: String,
    pub fixture_name: String,
    pub passed: bool,
    pub detail: String,
    /// Opaque fields present before replay and missing after.
    pub dropped_opaque_fields: Vec<String>,
}

/// Replay one entry's fixture against the real adapter code paths.
pub fn replay_quirk_entry(entry: &QuirkEntry) -> QuirkReplayOutcome {
    match entry.kind {
        QuirkKind::OpaqueToolField => {
            replay_thought_signature_fixture(&entry.fixture).with_entry_id(&entry.id)
        }
        QuirkKind::SchemaSanitization => {
            replay_schema_sanitization_fixture(&entry.fixture).with_entry_id(&entry.id)
        }
        QuirkKind::Other => QuirkReplayOutcome {
            entry_id: entry.id.clone(),
            fixture_name: entry.fixture.name.clone(),
            passed: false,
            detail: "no replay implementation for kind=other; fixture recorded only".to_string(),
            dropped_opaque_fields: Vec::new(),
        },
    }
}

impl QuirkReplayOutcome {
    fn with_entry_id(mut self, entry_id: &str) -> Self {
        self.entry_id = entry_id.to_string();
        self
    }
}

/// Replay the gemini thought_signature fixture: parse the recorded
/// response parts through the adapter, checkpoint-roundtrip the
/// tool calls (serde), rebuild the assistant parts, and verify
/// every signature survived verbatim as the part-level sibling.
pub fn replay_thought_signature_fixture(fixture: &QuirkFixture) -> QuirkReplayOutcome {
    let fail = |detail: String, dropped: Vec<String>| QuirkReplayOutcome {
        entry_id: String::new(),
        fixture_name: fixture.name.clone(),
        passed: false,
        detail,
        dropped_opaque_fields: dropped,
    };
    let Some(parts) = fixture
        .exchange
        .get("response_parts")
        .and_then(|p| p.as_array())
    else {
        return fail(
            "fixture exchange missing response_parts array".to_string(),
            Vec::new(),
        );
    };
    // Empty fixture proves nothing: no parts, no expected
    // calls, or an expected call without a signature all fail
    // by name instead of replaying green vacuously.
    if parts.is_empty() {
        return fail(
            "fixture exchange response_parts is empty; an empty fixture proves nothing".to_string(),
            Vec::new(),
        );
    }
    let (_content, tool_calls) = parse_candidate_parts(parts);
    let expected_calls = fixture
        .expected
        .get("tool_calls")
        .and_then(|c| c.as_array())
        .cloned()
        .unwrap_or_default();
    if expected_calls.is_empty()
        || expected_calls.iter().any(|c| {
            c.get("thought_signature")
                .and_then(|v| v.as_str())
                .is_none_or(|sig| sig.trim().is_empty())
        })
    {
        return fail(
            "fixture expected.tool_calls missing/empty or carries no thought_signature; replay would pass vacuously"
                .to_string(),
            Vec::new(),
        );
    }
    if tool_calls.len() != expected_calls.len() {
        return fail(
            format!(
                "parsed {} tool call(s), fixture expects {}",
                tool_calls.len(),
                expected_calls.len()
            ),
            Vec::new(),
        );
    }
    for (call, expected) in tool_calls.iter().zip(expected_calls.iter()) {
        let expected_name = expected.get("name").and_then(|n| n.as_str()).unwrap_or("");
        let expected_sig = expected
            .get("thought_signature")
            .and_then(|s| s.as_str())
            .unwrap_or("");
        if call.name != expected_name || call.thought_signature.as_deref() != Some(expected_sig) {
            return fail(
                format!(
                    "tool call {} signature mismatch: got {:?}, fixture expects {:?}",
                    call.name, call.thought_signature, expected_sig
                ),
                vec!["thought_signature".to_string()],
            );
        }
    }
    // Checkpoint roundtrip: serialize + deserialize, then detect drops.
    let restored: Vec<ToolCall> = serde_json::from_value(
        serde_json::to_value(&tool_calls).unwrap_or(serde_json::Value::Null),
    )
    .unwrap_or_default();
    let dropped = detect_tool_call_opaque_drops(&tool_calls, &restored);
    if !dropped.is_empty() {
        return fail(
            format!(
                "opaque field(s) dropped in checkpoint roundtrip: {}",
                dropped.join(", ")
            ),
            dropped,
        );
    }
    // Rebuild: signatures echo as part-level siblings.
    let assistant = CanonicalMessage {
        id: "quirk-replay".to_string(),
        role: Role::Assistant,
        content: String::new(),
        parts: Vec::new(),
        tool_calls: restored,
        tool_call_id: None,
        timestamp: String::new(),
        provider_entry: None,
    };
    let rebuilt = assistant_parts(&assistant);
    let rebuilt_sigs: Vec<&str> = rebuilt
        .iter()
        .filter_map(|p| p.get("thoughtSignature").and_then(|s| s.as_str()))
        .collect();
    let expected_sigs: Vec<&str> = expected_calls
        .iter()
        .filter_map(|c| c.get("thought_signature").and_then(|s| s.as_str()))
        .collect();
    if rebuilt_sigs != expected_sigs {
        return fail(
            format!(
                "rebuilt parts carry signatures {rebuilt_sigs:?}, fixture expects {expected_sigs:?}"
            ),
            vec!["thoughtSignature".to_string()],
        );
    }
    QuirkReplayOutcome {
        entry_id: String::new(),
        fixture_name: fixture.name.clone(),
        passed: true,
        detail: format!(
            "thought_signature roundtrip preserved for {} tool call(s)",
            tool_calls.len()
        ),
        dropped_opaque_fields: Vec::new(),
    }
}

/// Replay the gemini schema-sanitization fixture: sanitize the
/// recorded input schema through the adapter and verify no
/// `additionalProperties` and no type arrays survive anywhere,
/// nullable folds landed, and required lists are preserved.
pub fn replay_schema_sanitization_fixture(fixture: &QuirkFixture) -> QuirkReplayOutcome {
    let fail = |detail: String| QuirkReplayOutcome {
        entry_id: String::new(),
        fixture_name: fixture.name.clone(),
        passed: false,
        detail,
        dropped_opaque_fields: Vec::new(),
    };
    let Some(input) = fixture.exchange.get("input_schema") else {
        return fail("fixture exchange missing input_schema".to_string());
    };
    // Missing/false expectations fail by name: the checks
    // below are conditional on these flags, so an empty
    // expected would pass any input vacuously.
    for flag in [
        "no_additional_properties_anywhere",
        "no_type_arrays_anywhere",
    ] {
        if fixture.expected.get(flag).and_then(|v| v.as_bool()) != Some(true) {
            return fail(format!(
                "fixture expected.{flag} missing or not true; schema replay would pass vacuously"
            ));
        }
    }
    let sanitized = sanitize_gemini_schema(input);
    let text = sanitized.to_string();
    if fixture
        .expected
        .get("no_additional_properties_anywhere")
        .and_then(|v| v.as_bool())
        == Some(true)
        && text.contains("additionalProperties")
    {
        return fail(format!(
            "additionalProperties survived sanitization: {text}"
        ));
    }
    if fixture
        .expected
        .get("no_type_arrays_anywhere")
        .and_then(|v| v.as_bool())
        == Some(true)
        && contains_type_array(&sanitized)
    {
        return fail(format!("type array survived sanitization: {text}"));
    }
    if let Some(paths) = fixture
        .expected
        .get("nullable_folded")
        .and_then(|v| v.as_array())
    {
        for path in paths.iter().filter_map(|p| p.as_str()) {
            let node = lookup_path(&sanitized, path);
            let folded = node.is_some_and(|n| {
                n.get("nullable").and_then(|v| v.as_bool()) == Some(true)
                    && n.get("type").is_some_and(|t| t.is_string())
            });
            if !folded {
                return fail(format!(
                    "nullable type array at {path} not folded to type+nullable: {text}"
                ));
            }
        }
    }
    if let Some(required) = fixture.expected.get("required_preserved") {
        if sanitized.get("required") != Some(required) {
            return fail(format!(
                "required list not preserved: got {:?}, fixture expects {required}",
                sanitized.get("required")
            ));
        }
    }
    QuirkReplayOutcome {
        entry_id: String::new(),
        fixture_name: fixture.name.clone(),
        passed: true,
        detail: "schema sanitization replay clean (no additionalProperties, no type arrays, nullable folded)".to_string(),
        dropped_opaque_fields: Vec::new(),
    }
}

fn contains_type_array(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            map.get("type").is_some_and(|t| t.is_array()) || map.values().any(contains_type_array)
        }
        serde_json::Value::Array(items) => items.iter().any(contains_type_array),
        _ => false,
    }
}

fn lookup_path<'a>(value: &'a serde_json::Value, path: &str) -> Option<&'a serde_json::Value> {
    let mut current = value;
    for segment in path.split('.') {
        current = current.get(segment)?;
    }
    Some(current)
}

/// Opaque fields on tool calls that must roundtrip. Today that is
/// `thought_signature`; the list is the registry of known opaque
/// fields, extended as quirks are recorded.
pub const OPAQUE_TOOL_CALL_FIELDS: &[&str] = &["thought_signature"];

/// Detect opaque-field drops between issued tool calls and a
/// rebuilt/restored copy. Returns `"<call name>.<field>"` entries
/// for every opaque value present before and missing/changed after.
/// This is the contract-test primitive: dropping an opaque field
/// fails loudly instead of 400ing in production.
pub fn detect_tool_call_opaque_drops(before: &[ToolCall], after: &[ToolCall]) -> Vec<String> {
    let mut dropped = Vec::new();
    for issued in before {
        // Match by id only: a different call carrying the same
        // name+signature must not mask the drop of the issued
        // call. A missing/empty id is a drop.
        let restored = if issued.id.trim().is_empty() {
            None
        } else {
            after.iter().find(|c| c.id == issued.id)
        };
        if let Some(signature) = &issued.thought_signature {
            let preserved = restored
                .is_some_and(|c| c.thought_signature.as_deref() == Some(signature.as_str()));
            if !preserved {
                dropped.push(format!("{}.thought_signature", issued.name));
            }
        }
    }
    dropped
}

/// Generic opaque-field drop detection over JSON values: for each
/// dotted path, a value present in `before` must be present and
/// equal in `after`.
pub fn detect_opaque_field_drops(
    before: &serde_json::Value,
    after: &serde_json::Value,
    paths: &[&str],
) -> Vec<String> {
    let mut dropped = Vec::new();
    for path in paths {
        if let Some(original) = lookup_path(before, path) {
            if lookup_path(after, path) != Some(original) {
                dropped.push((*path).to_string());
            }
        }
    }
    dropped
}

/// Is a value safe to store in a fixture? Secret-shaped values are
/// not; redacted placeholders are.
pub fn fixture_value_is_redacted(value: &str) -> bool {
    !looks_like_secret_value(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_fixtures_replay_green() {
        let registry = builtin_quirk_registry();
        assert_eq!(registry.entries.len(), 2);
        let outcomes = registry.replay_all();
        for outcome in &outcomes {
            assert!(outcome.passed, "{}: {}", outcome.entry_id, outcome.detail);
            assert!(outcome.dropped_opaque_fields.is_empty());
        }
        assert_eq!(registry.for_provider("gemini").len(), 2);
    }

    #[test]
    fn thought_signature_fixture_replay() {
        let fixture = gemini_thought_signature_fixture();
        let outcome = replay_thought_signature_fixture(&fixture);
        assert!(outcome.passed, "{}", outcome.detail);
    }

    #[test]
    fn schema_sanitization_fixture_replay() {
        let fixture = gemini_schema_sanitization_fixture();
        let outcome = replay_schema_sanitization_fixture(&fixture);
        assert!(outcome.passed, "{}", outcome.detail);
        // The fixture really carries the offending shapes.
        let input = fixture.exchange.get("input_schema").unwrap().to_string();
        assert!(input.contains("additionalProperties"));
        assert!(
            input.contains("[\"number\",\"null\"]") || input.contains("[\"number\", \"null\"]")
        );
    }

    #[test]
    fn opaque_drop_detection_catches_dropped_signature() {
        let issued = vec![ToolCall {
            id: "call_gem_1".to_string(),
            name: "update_focus".to_string(),
            arguments_json: serde_json::json!({"focus": "ship it"}),
            thought_signature: Some("sig-redacted-fixture-1".to_string()),
        }];
        // Faithful copy: no drops.
        assert!(detect_tool_call_opaque_drops(&issued, &issued).is_empty());
        // Dropped signature (the production bug): detected by name.
        let mut dropped_copy = issued.clone();
        dropped_copy[0].thought_signature = None;
        assert_eq!(
            detect_tool_call_opaque_drops(&issued, &dropped_copy),
            vec!["update_focus.thought_signature"]
        );
        // Missing call entirely: also a drop.
        assert_eq!(
            detect_tool_call_opaque_drops(&issued, &[]),
            vec!["update_focus.thought_signature"]
        );
        // Generic JSON path version.
        let before = serde_json::json!({"parts": [{"thoughtSignature": "sig-x"}]});
        let after = serde_json::json!({"parts": [{}]});
        assert_eq!(
            detect_opaque_field_drops(&before, &after, &["parts"]),
            vec!["parts"]
        );
        assert!(detect_opaque_field_drops(&before, &before, &["parts"]).is_empty());
    }

    #[test]
    fn fixture_with_secret_shaped_value_rejected() {
        let bad = r#"{
            "name": "bad", "provider": "x", "kind": "other",
            "observed_failure": "oops",
            "exchange": {"api_key": "whatever"},
            "expected": {}
        }"#;
        assert!(QuirkFixture::from_json(bad).is_err());
        let bad_value = r#"{
            "name": "bad", "provider": "x", "kind": "other",
            "observed_failure": "oops",
            "exchange": {"note": "sk-live-1234567890abcdef1234567890"},
            "expected": {}
        }"#;
        assert!(QuirkFixture::from_json(bad_value).is_err());
        assert!(fixture_value_is_redacted("sig-redacted-fixture-1"));
    }

    #[test]
    fn registry_rejects_duplicate_ids_and_serializes() {
        let mut registry = builtin_quirk_registry();
        let duplicate = registry.entries[0].clone();
        assert!(matches!(
            registry.register(duplicate),
            Err(QuirkError::DuplicateId(_))
        ));
        let text = serde_json::to_string(&registry).unwrap();
        let back: QuirkRegistry = serde_json::from_str(&text).unwrap();
        assert_eq!(registry, back);
    }
}
