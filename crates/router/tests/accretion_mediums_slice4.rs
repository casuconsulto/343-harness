//! Slice 4 review mediums, router side (lane C, tests only):
//! secret validator and quirk-fixture replay.
//!
//! Positives pin behavior that already holds. Each known gap
//! is an ignored desired-behavior test for the fixing lane to
//! un-ignore as it lands; `cargo test -- --ignored` shows
//! which gaps are still open. Nothing here edits router code.

use agy_session::models::ToolCall;
use router::accretion::candidate::{looks_like_secret_value, parse_candidate_definition_json};
use router::accretion::quirk::{
    builtin_quirk_registry, detect_tool_call_opaque_drops, replay_schema_sanitization_fixture,
    replay_thought_signature_fixture, QuirkFixture, QuirkKind,
};
use serde_json::json;

fn fixture(
    kind: QuirkKind,
    exchange: serde_json::Value,
    expected: serde_json::Value,
) -> QuirkFixture {
    QuirkFixture {
        name: "test-fixture".to_string(),
        provider: "gemini".to_string(),
        kind,
        observed_failure: "recorded failure".to_string(),
        fix_commit: None,
        exchange,
        expected,
    }
}

// ---- positives -------------------------------------------------

#[test]
fn builtin_quirk_fixtures_replay_green() {
    let registry = builtin_quirk_registry();
    assert_eq!(registry.entries.len(), 2);
    for outcome in registry.replay_all() {
        assert!(outcome.passed, "{}: {}", outcome.entry_id, outcome.detail);
    }
}

#[test]
fn secret_value_shape_catches_keys_not_env_names() {
    assert!(looks_like_secret_value("sk-proj-abcdefghijklmnop"));
    assert!(looks_like_secret_value("ghp_abcdefghijklmnop"));
    assert!(!looks_like_secret_value("GEMINI_API_KEY"));
    assert!(!looks_like_secret_value("cerebras"));
}

fn candidate_with_base_url(base_url: &str) -> Result<(), String> {
    let definition = json!({
        "name": "cerebras",
        "protocol": "openai",
        "base_url": base_url,
        "api_key_env": "CEREBRAS_API_KEY"
    });
    parse_candidate_definition_json(&definition.to_string())
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[test]
fn base_url_rejects_query_secret() {
    assert!(candidate_with_base_url("https://example.invalid/v1?api_key=abc123").is_err());
    candidate_with_base_url("https://example.invalid/v1").unwrap();
}

// ---- medium: quirk replay can pass vacuously -------------------

/// Medium: thought-signature replay passes with zero expected
/// and zero parsed calls — an empty fixture proves nothing.
/// Desired: empty exchange/expected fails replay by name.
#[test]
#[ignore = "medium: thought-signature replay passes vacuously on empty fixture"]
fn thought_signature_replay_rejects_empty_fixture() {
    let outcome = replay_thought_signature_fixture(&fixture(
        QuirkKind::OpaqueToolField,
        json!({ "response_parts": [] }),
        json!({}),
    ));
    assert!(
        !outcome.passed,
        "empty fixture replayed green: {}",
        outcome.detail
    );
}

/// Medium: schema-sanitization checks are conditional on
/// expected flags; an empty expected passes any input.
/// Desired: missing expectations fail replay by name.
#[test]
#[ignore = "medium: schema replay passes vacuously with empty expected"]
fn schema_replay_rejects_empty_expected() {
    let outcome = replay_schema_sanitization_fixture(&fixture(
        QuirkKind::SchemaSanitization,
        json!({ "input_schema": { "type": "object", "additionalProperties": false } }),
        json!({}),
    ));
    assert!(
        !outcome.passed,
        "empty expected replayed green: {}",
        outcome.detail
    );
}

/// Medium: opaque-drop matching is by id **or name**, so a
/// different call carrying the same name+signature masks the
/// drop of the issued call. Desired: match by id; a missing
/// id is a drop even if the name survives.
#[test]
#[ignore = "medium: opaque-drop detection matches by name, masking drops"]
fn opaque_drop_detection_matches_by_id_not_name() {
    let issued = vec![ToolCall {
        id: "call-1".to_string(),
        name: "read_file".to_string(),
        arguments_json: json!({}),
        thought_signature: Some("sig-redacted-1".to_string()),
    }];
    let rebuilt = vec![ToolCall {
        id: "call-999".to_string(),
        name: "read_file".to_string(),
        arguments_json: json!({}),
        thought_signature: Some("sig-redacted-1".to_string()),
    }];
    assert_eq!(
        detect_tool_call_opaque_drops(&issued, &rebuilt),
        vec!["read_file.thought_signature".to_string()]
    );
}

// ---- medium: secret validator gaps ------------------------------

/// Medium: urls are exempt from the long-token check, so a
/// secret riding as a path segment (or percent-encoded query
/// key) passes base_url validation. Desired: parse/decode the
/// url and reject secret-shaped segments and encoded keys.
#[test]
#[ignore = "medium: secret in base_url path segment / encoded query key / fragment passes"]
fn base_url_rejects_path_segment_secret_encoded_key_and_fragment() {
    let token = "Ab3dEf6hIj9kLm2nOp5qRs8tUv0wXy4zA7bC";
    assert!(
        candidate_with_base_url(&format!("https://example.invalid/v1/{token}")).is_err(),
        "path-segment secret accepted"
    );
    assert!(
        candidate_with_base_url("https://example.invalid/v1?%61pi_key=abc123").is_err(),
        "percent-encoded api_key query accepted"
    );
    assert!(
        candidate_with_base_url("https://example.invalid/v1#access_token=abc123").is_err(),
        "fragment access_token accepted"
    );
}
