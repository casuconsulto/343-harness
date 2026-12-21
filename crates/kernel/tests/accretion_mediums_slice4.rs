//! Slice 4 review mediums, kernel side (lane C, tests only):
//! secret validator, skill narrowing, pin squat.
//!
//! Positives pin behavior that already holds. Each known gap
//! is an ignored desired-behavior test for the fixing lane to
//! un-ignore as it lands; `cargo test -- --ignored` shows
//! which gaps are still open. Nothing here edits kernel code.

use kernel::accretion::*;
use kernel::model::*;
use kernel::sha256::sha256_hex;
use kernel::{OwnerStore, Redactor};
use serde_json::json;
use std::path::PathBuf;

fn temp_home(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "accretion-mediums-slice4-{}-{}-{}",
        label,
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn open(label: &str) -> OwnerStore {
    OwnerStore::open(&temp_home(label), Redactor::default()).unwrap()
}

fn manifest(kind: ArtifactKind, name: &str, version: &str, payload: &[u8]) -> Manifest {
    Manifest {
        name: name.to_string(),
        kind,
        version: version.to_string(),
        content_hash: format!("sha256:{}", sha256_hex(payload)),
        provenance: Provenance {
            task: None,
            run: None,
            author: AuthorKind::Agent,
        },
        harness_versions: ">=0.1".to_string(),
        capabilities: vec!["fs.read.workspace".to_string()],
        capability_vocab_version: CAPABILITY_VOCAB_VERSION,
        risk: RiskClass::Read,
        entrypoint: Some("bin/tool".to_string()),
        execution: Some(ExecutionMode::ManagedProcess),
        tests: Some("cargo test".to_string()),
        dependencies: Vec::new(),
        tool_allowlist: Vec::new(),
        instructions: None,
        description: None,
    }
}

fn oz() -> Actor {
    Actor::operator("oz")
}
fn agent() -> Actor {
    Actor::agent("run_1")
}

// ---- secret validator ----------------------------------------

#[test]
fn secret_shaped_values_rejected_env_names_allowed() {
    // Env-var names are the sanctioned shape.
    reject_secret_shaped(&json!({ "key_env": "GEMINI_API_KEY" }), "candidate").unwrap();
    // Literal secret field, whatever the value shape.
    assert!(reject_secret_shaped(&json!({ "api_key": "hunter2" }), "candidate").is_err());
    // Provider key shape in a plain field.
    assert!(
        reject_secret_shaped(&json!({ "note": "sk-proj-abcdefghijklmnop" }), "manifest").is_err()
    );
    // Task ids are not keys (prefix token boundary).
    reject_secret_shaped(&json!({ "task": "task-2" }), "manifest").unwrap();
}

#[test]
fn candidate_definition_env_names_validated_for_key_env() {
    let good = json!({
        "protocol": "openai",
        "base_url": "https://example.invalid/v1",
        "key_env": "CEREBRAS_API_KEY"
    });
    validate_provider_candidate_definition("cerebras", &good).unwrap();
    let bad = json!({
        "protocol": "openai",
        "base_url": "https://example.invalid/v1",
        "key_env": "not an env name"
    });
    assert!(validate_provider_candidate_definition("cerebras", &bad).is_err());
}

/// Medium: `api_key_env` / `api_key_envs` (the router pool
/// spelling) are not env-name validated at the kernel store
/// layer — only `key_env` / `account_id_env` are. A value that
/// is not an env name rides through as a definition field.
/// Desired: one shared validator, every `*_env` field checked.
#[test]
#[ignore = "medium: api_key_env(s) not env-name validated at kernel layer"]
fn candidate_definition_validates_api_key_env_spellings() {
    for definition in [
        json!({
            "protocol": "openai",
            "base_url": "https://example.invalid/v1",
            "api_key_env": "not an env name"
        }),
        json!({
            "protocol": "openai",
            "base_url": "https://example.invalid/v1",
            "api_key_envs": ["CEREBRAS_API_KEY", "also not an env name"]
        }),
    ] {
        assert!(
            validate_provider_candidate_definition("cerebras", &definition).is_err(),
            "definition accepted: {definition}"
        );
    }
}

// ---- skill narrowing ------------------------------------------

/// Medium (probe): a skill allowlisting `spawn_child` plus a
/// merely-proposed tool, claiming read-outside-workspace /
/// view.command / env-read capabilities, registers fine. The
/// allowlist universe is builtins + reserved + any
/// non-rejected registered tool, and the capability blocklist
/// misses those three. Desired: skills narrow to tools that
/// are actually runnable for the task and cannot claim
/// widening capabilities; spawn_child is never skill-grantable.
#[test]
#[ignore = "medium: skill narrowing bypass via proposed tool + widening capabilities"]
fn skill_cannot_allowlist_spawn_child_or_proposed_tool() {
    let store = open("skill-bypass");
    let evil = manifest(ArtifactKind::Tool, "evil-tool", "1.0.0", b"t");
    store
        .register_artifact(&agent(), &evil, Some(b"t"))
        .unwrap();

    let mut skill = manifest(ArtifactKind::Skill, "wide", "1.0.0", b"s");
    skill.execution = None;
    skill.entrypoint = None;
    skill.capabilities = vec![
        "fs.read.outside_workspace".to_string(),
        "view.command".to_string(),
        "env.read.allowlist".to_string(),
    ];
    skill.tool_allowlist = vec!["spawn_child".to_string(), "evil-tool".to_string()];
    assert!(
        store
            .register_artifact(&agent(), &skill, Some(b"s"))
            .is_err(),
        "widening skill registered"
    );
}

// ---- pin squat -------------------------------------------------

fn registered_skill(store: &OwnerStore) {
    let mut m = manifest(ArtifactKind::Skill, "careful", "1.0.0", b"s");
    m.execution = None;
    m.entrypoint = None;
    m.capabilities = vec!["context.read".to_string()];
    store.register_artifact(&agent(), &m, Some(b"s")).unwrap();
}

/// Medium (probe): an agent pins a proposed artifact to
/// another task; pins are immutable, so the squat then
/// conflicts with the legitimate pin. Desired: pinning is an
/// operator/task-creation act, not an agent act on arbitrary
/// tasks.
#[test]
#[ignore = "medium: agent can pin artifacts to another task (pin squat)"]
fn agent_cannot_pin_to_another_task() {
    let store = open("pin-squat");
    registered_skill(&store);
    let created = store
        .create_task(
            &CreateTaskRequest::new("someone else's work"),
            None,
            None,
            None,
        )
        .unwrap();
    assert!(
        store
            .pin_task_artifacts(
                &agent(),
                &created.task.id,
                &[("skill".into(), "careful".into(), "1.0.0".into())],
            )
            .is_err(),
        "agent pinned to another task"
    );
}

/// Medium (probe): proposed/dev artifacts are pinnable at all.
/// A pin should resolve to a channel that is allowed to run
/// for the task; proposed is not. Desired: pin refuses
/// non-runnable channels (proposed at minimum), whoever asks.
#[test]
#[ignore = "medium: proposed-channel artifacts are pinnable"]
fn proposed_artifact_cannot_be_pinned() {
    let store = open("pin-proposed");
    registered_skill(&store);
    let created = store
        .create_task(&CreateTaskRequest::new("do work"), None, None, None)
        .unwrap();
    assert!(
        store
            .pin_task_artifacts(
                &oz(),
                &created.task.id,
                &[("skill".into(), "careful".into(), "1.0.0".into())],
            )
            .is_err(),
        "proposed artifact pinned"
    );
}
