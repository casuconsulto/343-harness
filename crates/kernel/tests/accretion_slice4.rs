//! Slice 4 lane A acceptance shapes (spec §§4, 5.1–5.2, 7, 9,
//! 11): schema v4 migration, manifest validation, lifecycle +
//! actor-surface prod gate, rollback target recording,
//! revocation + per-task pins, provider candidates, quirk
//! fixtures, promotion requests, [accretion] config,
//! protected-path policy, self-task identity, degraded label.

use kernel::accretion::*;
use kernel::model::*;
use kernel::policy::{classify_with_protected_paths, PolicyDecision, ToolKnowledge};
use kernel::sha256::sha256_hex;
use kernel::{OwnerStore, Redactor};
use serde_json::json;
use std::path::{Path, PathBuf};

fn temp_home(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "accretion-slice4-{}-{}-{}",
        label,
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn open(label: &str) -> (PathBuf, OwnerStore) {
    let home = temp_home(label);
    let store = OwnerStore::open(&home, Redactor::default()).unwrap();
    (home, store)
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

#[test]
fn schema_v4_migrates_idempotently_and_read_only_sees_it() {
    let (home, store) = open("v4");
    assert_eq!(store.schema_version(), 4);
    drop(store);
    // Reopen: sequential migration is idempotent/checksummed.
    let store = OwnerStore::open(&home, Redactor::default()).unwrap();
    assert_eq!(store.schema_version(), 4);
    assert!(store
        .list_registry_artifacts(None, None, 10)
        .unwrap()
        .is_empty());
    assert!(store.list_provider_candidates(None).unwrap().is_empty());
    assert!(store.list_quirk_fixtures(None).unwrap().is_empty());
    assert!(store.list_promotion_requests(None, 10).unwrap().is_empty());
    let ro = store.read_only_view();
    assert_eq!(ro.schema_version(), 4);
    assert!(ro
        .list_registry_artifacts(None, None, 10)
        .unwrap()
        .is_empty());
    drop(store);
    let ro = kernel::ReadOnlyStore::open_read_only(&home, Redactor::default()).unwrap();
    assert_eq!(ro.schema_version(), 4);
}

#[test]
fn manifest_validation_closed_vocab_semver_hash_collision_secret() {
    let payload = b"tool-bytes";
    let good = manifest(ArtifactKind::Tool, "grep-ast", "0.3.1", payload);
    validate_manifest(&good, Some(payload)).unwrap();

    // Unknown capability rejects (closed vocabulary).
    let mut m = good.clone();
    m.capabilities = vec!["fs.read.everything".into()];
    assert!(validate_manifest(&m, None)
        .unwrap_err()
        .contains("unknown capability"));

    // Future vocab version rejects.
    let mut m = good.clone();
    m.capability_vocab_version = CAPABILITY_VOCAB_VERSION + 1;
    assert!(validate_manifest(&m, None).is_err());

    // Semver.
    for bad in ["1.0", "v1.0.0", "01.0.0", "1.0.0.0", ""] {
        let mut m = good.clone();
        m.version = bad.into();
        assert!(validate_manifest(&m, None).is_err(), "{bad}");
    }
    assert_eq!(parse_semver("1.2.3-rc.1+build"), Some((1, 2, 3)));

    // Hash mismatch refuses.
    assert!(validate_manifest(&good, Some(b"other")).is_err());
    let mut m = good.clone();
    m.content_hash = "sha256:XYZ".into();
    assert!(validate_manifest(&m, None).is_err());

    // Builtin/reserved name collision for tools.
    for name in ["read_file", "run_process", "spawn_child", "finish"] {
        let m = manifest(ArtifactKind::Tool, name, "1.0.0", payload);
        assert!(
            validate_manifest(&m, None)
                .unwrap_err()
                .contains("collides"),
            "{name}"
        );
    }
    // Same name as a skill is not a tool collision.
    let mut m = manifest(ArtifactKind::Skill, "read_file", "1.0.0", payload);
    m.execution = None;
    m.entrypoint = None;
    validate_manifest(&m, None).unwrap();

    // Secret-shaped manifest values reject.
    let mut m = good.clone();
    m.description = Some("uses sk-ant-abcdefgh12345678".into());
    assert!(validate_manifest(&m, None).is_err());
    let v = json!({"name": "x", "api_key": "abcdefgh12345678"});
    assert!(parse_manifest_json(&v).is_err());
    // Env-var names are the sanctioned shape.
    reject_secret_shaped(&json!({"key_env": "GEMINI_API_KEY"}), "manifest").unwrap();
    // `sk-` mid-word is an id, not a key (lane C live finding).
    reject_secret_shaped(&json!({"reviewer": "agent:task-2"}), "gates").unwrap();
    assert!(reject_secret_shaped(&json!({"note": "key sk-liveabcdefgh"}), "x").is_err());
    assert!(
        reject_secret_shaped(&json!({"key_env": "not a name!"}), "x").is_err()
            || reject_secret_shaped(&json!({"api_key": "abcdefgh"}), "x").is_err()
    );

    // Harness version ranges.
    assert!(harness_version_satisfies(">=0.2, <1.0", "0.3.0"));
    assert!(!harness_version_satisfies(">=0.2", "0.1.9"));
    assert!(!valid_harness_version_range("latest"));
}

#[test]
fn agent_tool_requires_managed_process_declaration() {
    let payload = b"x";
    let mut m = manifest(ArtifactKind::Tool, "agent-tool", "1.0.0", payload);
    m.execution = Some(ExecutionMode::InProcess);
    assert!(validate_manifest(&m, None)
        .unwrap_err()
        .contains("in_process"));
    m.execution = None;
    assert!(validate_manifest(&m, None)
        .unwrap_err()
        .contains("managed_process"));
    m.execution = Some(ExecutionMode::ManagedProcess);
    validate_manifest(&m, None).unwrap();
    // Oz-authored kernel-mediated tools may declare in_process.
    m.provenance.author = AuthorKind::Oz;
    m.execution = Some(ExecutionMode::InProcess);
    validate_manifest(&m, None).unwrap();
}

#[test]
fn skill_narrows_never_widens() {
    // Widening fields reject by name at parse.
    for field in ["grants", "tier_floor", "minimum_tier", "protected_paths"] {
        let mut v =
            serde_json::to_value(manifest(ArtifactKind::Skill, "s", "1.0.0", b"x")).unwrap();
        v[field] = json!(["anything"]);
        let err = parse_manifest_json(&v).unwrap_err();
        assert!(err.contains(field), "{field}: {err}");
    }
    // Capability-clothing widening rejects.
    let mut m = manifest(ArtifactKind::Skill, "s", "1.0.0", b"x");
    m.execution = None;
    m.entrypoint = None;
    m.capabilities = vec!["process.spawn.shell".into()];
    assert!(validate_manifest(&m, None).is_err());
    // Allowlist subset: available tools only.
    m.capabilities = vec!["context.read".into()];
    m.tool_allowlist = vec!["read_file".into(), "invented_tool".into()];
    let available = vec!["read_file".to_string(), "grep_search".to_string()];
    assert!(validate_skill_allowlist(&m, &available).is_err());
    m.tool_allowlist = vec!["read_file".into()];
    validate_skill_allowlist(&m, &available).unwrap();

    // Store-level: allowlist naming an unregistered tool rejects;
    // builtin + registered tool names pass.
    let (_home, store) = open("skill");
    let tool = manifest(ArtifactKind::Tool, "grep-ast", "1.0.0", b"t");
    store
        .register_artifact(&agent(), &tool, Some(b"t"))
        .unwrap();
    let mut skill = manifest(ArtifactKind::Skill, "careful", "1.0.0", b"s");
    skill.execution = None;
    skill.entrypoint = None;
    skill.capabilities = vec!["context.read".into()];
    skill.tool_allowlist = vec!["read_file".into(), "grep-ast".into()];
    store
        .register_artifact(&agent(), &skill, Some(b"s"))
        .unwrap();
    skill.version = "1.0.1".into();
    skill.tool_allowlist = vec!["nope-tool".into()];
    assert!(store
        .register_artifact(&agent(), &skill, Some(b"s"))
        .is_err());
}

#[test]
fn lifecycle_prod_gate_rollback_and_revoke() {
    let (_home, store) = open("lifecycle");
    let m = manifest(ArtifactKind::Tool, "grep-ast", "0.3.1", b"payload");
    let row = store
        .register_artifact(&agent(), &m, Some(b"payload"))
        .unwrap();
    assert_eq!(row.channel, "proposed");
    // Idempotent re-register; immutable version conflict.
    let again = store
        .register_artifact(&agent(), &m, Some(b"payload"))
        .unwrap();
    assert_eq!(again.id, row.id);
    let mut changed = m.clone();
    changed.content_hash = format!("sha256:{}", sha256_hex(b"different"));
    assert!(store.register_artifact(&agent(), &changed, None).is_err());

    // Skipping channels refuses.
    assert!(store
        .promote_artifact(&oz(), &row.id, Channel::Prod, None, None)
        .is_err());
    // View surface mutates nothing.
    assert!(store
        .promote_artifact(&Actor::view("v1"), &row.id, Channel::Dev, None, None)
        .is_err());
    let row = store
        .promote_artifact(&agent(), &row.id, Channel::Dev, None, None)
        .unwrap();
    assert_eq!(row.channel, "dev");
    // Agent dev->preview needs auto_preview policy (default off).
    assert!(store
        .promote_artifact(&agent(), &row.id, Channel::Preview, None, None)
        .is_err());
    let row = store
        .promote_artifact(&oz(), &row.id, Channel::Preview, None, None)
        .unwrap();
    // Prod is oz's, unconditionally: agent and view both error.
    for actor in [agent(), Actor::view("v1")] {
        let err = store
            .promote_artifact(&actor, &row.id, Channel::Prod, None, None)
            .unwrap_err();
        assert!(format!("{err}").contains("prod"), "{err}");
    }
    // Explicit null rollback target refuses to start.
    assert!(store
        .promote_artifact(&oz(), &row.id, Channel::Prod, None, Some(json!(null)))
        .is_err());
    let row = store
        .promote_artifact(
            &oz(),
            &row.id,
            Channel::Prod,
            None,
            Some(json!({"channel": "preview", "version": "0.3.1", "db_backup_id": "bk1"})),
        )
        .unwrap();
    assert_eq!(row.channel, "prod");
    // Rollback target was recorded before promotion.
    let history = store.registry_history(&row.id).unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history[2].rollback_target["db_backup_id"], json!("bk1"));
    assert_eq!(history[2].actor, "operator:oz");
    // Rollback from prod: agent refused, operator returns to preview.
    assert!(store.rollback_artifact(&agent(), &row.id, None).is_err());
    let row = store.rollback_artifact(&oz(), &row.id, None).unwrap();
    assert_eq!(row.channel, "preview");
    // Revoke immediate + idempotent; terminal afterwards.
    let row = store.revoke_artifact(&oz(), &row.id, Some("bad")).unwrap();
    assert_eq!(row.channel, "revoked");
    assert!(row.revoked_at_ms.is_some());
    let row2 = store.revoke_artifact(&oz(), &row.id, None).unwrap();
    assert_eq!(row2.channel, "revoked");
    assert!(store
        .promote_artifact(&oz(), &row.id, Channel::Dev, None, None)
        .is_err());

    // Events landed in-tx with actor provenance.
    let events = store.events_after(0, None, 1000).unwrap();
    let kinds: Vec<&str> = events.iter().map(|e| e.kind.as_str()).collect();
    for expected in [
        "registry.registered",
        "registry.promoted",
        "registry.revoked",
        "promotion.rolled_back",
    ] {
        assert!(kinds.contains(&expected), "{expected} in {kinds:?}");
    }
}

#[test]
fn auto_preview_policy_allows_agent_preview_not_prod() {
    let home = temp_home("autopreview");
    let mut config = KernelConfig::default();
    config.accretion.auto_preview = true;
    let store = OwnerStore::open_with_config(&home, Redactor::default(), config).unwrap();
    let m = manifest(ArtifactKind::Pack, "bench", "1.0.0", b"p");
    let row = store.register_artifact(&agent(), &m, Some(b"p")).unwrap();
    store
        .promote_artifact(&agent(), &row.id, Channel::Dev, None, None)
        .unwrap();
    // A task agent may not preview its own artifact; only the
    // recorded auto_preview policy actor may (review medium).
    assert!(store
        .promote_artifact(&agent(), &row.id, Channel::Preview, None, None)
        .is_err());
    let row = store
        .promote_artifact(
            &Actor::agent("auto_preview"),
            &row.id,
            Channel::Preview,
            None,
            None,
        )
        .unwrap();
    assert_eq!(row.channel, "preview");
    assert!(store
        .promote_artifact(&agent(), &row.id, Channel::Prod, None, None)
        .is_err());
}

#[test]
fn per_task_pins_exact_and_revoked_pin_check() {
    let (_home, store) = open("pins");
    let m = manifest(ArtifactKind::Skill, "careful", "1.0.0", b"s");
    let mut m = m;
    m.execution = None;
    m.entrypoint = None;
    let skill = store.register_artifact(&agent(), &m, Some(b"s")).unwrap();
    // Proposed artifacts are not pinnable; dev is the first
    // pinnable channel.
    store
        .promote_artifact(&oz(), &skill.id, Channel::Dev, None, None)
        .unwrap();
    let req = CreateTaskRequest::new("do work");
    let created = store.create_task(&req, None, None, None).unwrap();
    let pins = store
        .pin_task_artifacts(
            &oz(),
            &created.task.id,
            &[("skill".into(), "careful".into(), "1.0.0".into())],
        )
        .unwrap();
    assert_eq!(pins.len(), 1);
    assert!(store.check_task_pins(&created.task.id).unwrap().is_empty());
    // Exact: a different version conflicts, never swaps.
    let mut m2 = m.clone();
    m2.version = "2.0.0".into();
    let skill2 = store.register_artifact(&agent(), &m2, Some(b"s")).unwrap();
    store
        .promote_artifact(&oz(), &skill2.id, Channel::Dev, None, None)
        .unwrap();
    assert!(store
        .pin_task_artifacts(
            &oz(),
            &created.task.id,
            &[("skill".into(), "careful".into(), "2.0.0".into())],
        )
        .is_err());
    // Revoke the pinned version: check names it.
    store.revoke_artifact(&oz(), &skill.id, None).unwrap();
    let violations = store.check_task_pins(&created.task.id).unwrap();
    assert_eq!(violations.len(), 1);
    assert_eq!(violations[0].problem, "revoked");
    assert_eq!(violations[0].version, "1.0.0");
}

#[test]
fn provider_candidates_and_quirk_fixtures() {
    let (_home, store) = open("candidates");
    let definition = json!({
        "name": "cerebras",
        "protocol": "openai",
        "base_url": "https://api.example.test/v1",
        "key_env": "CEREBRAS_API_KEY"
    });
    let row = store
        .upsert_provider_candidate(&agent(), "cerebras", &definition)
        .unwrap();
    assert_eq!(row.state, "candidate");
    // Key values never enter definitions.
    let bad = json!({
        "protocol": "openai",
        "base_url": "https://api.example.test/v1",
        "key_env": "sk-abcdefgh12345678"
    });
    assert!(store
        .upsert_provider_candidate(&agent(), "bad", &bad)
        .is_err());
    // Lifecycle enforced; no skipping to prod.
    assert!(store
        .update_provider_candidate(
            &oz(),
            "cerebras",
            Some(ProviderCandidateState::Prod),
            None,
            None,
            None,
            None,
        )
        .is_err());
    store
        .update_provider_candidate(
            &agent(),
            "cerebras",
            Some(ProviderCandidateState::Probing),
            None,
            None,
            None,
            None,
        )
        .unwrap();
    // Tier without evidence: agent refused, operator override recorded.
    assert!(store
        .update_provider_candidate(&agent(), "cerebras", None, None, Some("strong"), None, None)
        .is_err());
    let probe = store
        .create_artifact(
            None,
            None,
            "provider_probe",
            "application/json",
            b"{}",
            None,
            json!({}),
        )
        .unwrap();
    let bench = store
        .create_artifact(
            None,
            None,
            "benchmark",
            "application/json",
            b"{}",
            None,
            json!({}),
        )
        .unwrap();
    let row = store
        .update_provider_candidate(
            &agent(),
            "cerebras",
            Some(ProviderCandidateState::Probed),
            Some(&probe.id),
            Some("standard"),
            Some(&bench.id),
            None,
        )
        .unwrap();
    assert_eq!(row.state, "probed");
    assert_eq!(row.tier.as_deref(), Some("standard"));
    assert_eq!(row.probe_artifact_ids, vec![probe.id.clone()]);
    store
        .update_provider_candidate(
            &oz(),
            "cerebras",
            Some(ProviderCandidateState::Preview),
            None,
            None,
            None,
            None,
        )
        .unwrap();
    // Prod admission operator-only.
    assert!(store
        .update_provider_candidate(
            &agent(),
            "cerebras",
            Some(ProviderCandidateState::Prod),
            None,
            None,
            None,
            None,
        )
        .is_err());
    let row = store
        .update_provider_candidate(
            &oz(),
            "cerebras",
            Some(ProviderCandidateState::Prod),
            None,
            None,
            None,
            None,
        )
        .unwrap();
    assert_eq!(row.state, "prod");

    // Quirk fixtures: recorded, unique, secret-free.
    let quirk = store
        .add_quirk_fixture(
            &agent(),
            "gemini",
            "thought_signature_roundtrip",
            None,
            Some("c942e24"),
            &json!({"field": "thought_signature", "failure": "400 on next inference"}),
        )
        .unwrap();
    assert_eq!(quirk.provider, "gemini");
    assert_eq!(store.list_quirk_fixtures(Some("gemini")).unwrap().len(), 1);
    assert!(store
        .add_quirk_fixture(
            &agent(),
            "gemini",
            "thought_signature_roundtrip",
            Some("artifact_other"),
            None,
            &json!({}),
        )
        .is_err());
    assert!(store
        .add_quirk_fixture(
            &agent(),
            "gemini",
            "leaky",
            None,
            None,
            &json!({"api_key": "abcdefgh12345678"}),
        )
        .is_err());
}

#[test]
fn promotion_requests_gates_and_oz_only_prod_decide() {
    let (_home, store) = open("promreq");
    // Prod-bound without rollback target refuses creation.
    assert!(store
        .create_promotion_request(
            &agent(),
            None,
            "deploy",
            None,
            None,
            Some("prod"),
            &json!({"tests": {"count": 400, "green": true}}),
            &json!(null),
        )
        .is_err());
    let req = store
        .create_promotion_request(
            &agent(),
            None,
            "deploy",
            None,
            None,
            Some("prod"),
            &json!({"tests": {"count": 400, "green": true}, "build": {"hash": "abc"}}),
            &json!({"binary_hash": "prior", "db_backup_id": "bk1"}),
        )
        .unwrap();
    assert_eq!(req.state, "pending");
    assert_eq!(req.gates["tests"]["count"], json!(400));
    // Agent/view cannot decide prod-bound; oz can.
    assert!(store
        .decide_promotion_request(&agent(), &req.id, true)
        .is_err());
    assert!(store
        .decide_promotion_request(&Actor::view("v"), &req.id, true)
        .is_err());
    let decided = store
        .decide_promotion_request(&oz(), &req.id, true)
        .unwrap();
    assert_eq!(decided.state, "approved");
    assert_eq!(decided.decided_by.as_deref(), Some("operator:oz"));
    // Double-decide refuses.
    assert!(store
        .decide_promotion_request(&oz(), &req.id, false)
        .is_err());
    // Non-prod request: agent (policy) may decide.
    let req2 = store
        .create_promotion_request(
            &agent(),
            None,
            "artifact",
            None,
            None,
            Some("preview"),
            &json!({}),
            &json!(null),
        )
        .unwrap();
    let decided = store
        .decide_promotion_request(&agent(), &req2.id, false)
        .unwrap();
    assert_eq!(decided.state, "rejected");
}

#[test]
fn decide_and_apply_is_one_transaction() {
    let (_home, store) = open("decide-apply-atomic");
    let mut m = manifest(ArtifactKind::Skill, "atomic", "1.0.0", b"s");
    m.execution = None;
    m.entrypoint = None;
    let skill = store.register_artifact(&agent(), &m, Some(b"s")).unwrap();
    // Invalid move (proposed -> prod skips the lifecycle):
    // the whole transaction rolls back — request stays
    // pending, artifact stays proposed, no history row.
    let bad = store
        .create_promotion_request(
            &oz(),
            None,
            "artifact",
            Some(&skill.id),
            None,
            Some("prod"),
            &json!({"passed": true}),
            &json!({"channel": "proposed"}),
        )
        .unwrap();
    assert!(store
        .decide_and_apply_promotion_request(&oz(), &bad.id, true)
        .is_err());
    assert_eq!(
        store.get_promotion_request(&bad.id).unwrap().unwrap().state,
        "pending"
    );
    assert_eq!(
        store
            .get_registry_artifact(&skill.id)
            .unwrap()
            .unwrap()
            .channel,
        "proposed"
    );
    assert!(store.registry_history(&skill.id).unwrap().is_empty());
    // Valid move: channel and decided state land together.
    let good = store
        .create_promotion_request(
            &oz(),
            None,
            "artifact",
            Some(&skill.id),
            None,
            Some("dev"),
            &json!({"passed": true}),
            &json!({"channel": "proposed"}),
        )
        .unwrap();
    let decided = store
        .decide_and_apply_promotion_request(&oz(), &good.id, true)
        .unwrap();
    assert_eq!(decided.state, "approved");
    assert_eq!(
        store
            .get_registry_artifact(&skill.id)
            .unwrap()
            .unwrap()
            .channel,
        "dev"
    );
    assert_eq!(store.registry_history(&skill.id).unwrap().len(), 1);
}

#[test]
fn accretion_config_closed_keys_defaults_and_protected_list() {
    let cfg = KernelConfig::from_toml_str(
        "[accretion]\npreview_port = 8791\npreview_home = \"/srv/preview\"\nbenchmark_pack = \"pack/bench@1.0.0\"\nprotected_paths = [\"/srv/live\"]\nharness_repo_remote = \"git@github.com:casuconsulto/343-harness.git\"\nlive_binary_path = \"/usr/local/bin/harness\"\nlive_home_path = \"/srv/harness-home\"\n",
    )
    .unwrap();
    assert_eq!(cfg.accretion.preview_port, Some(8791));
    assert!(!cfg.accretion.auto_preview, "auto_preview defaults off");
    let protected = cfg.accretion.protected_path_list();
    assert!(protected.contains(&PathBuf::from("/srv/live")));
    assert!(protected.contains(&PathBuf::from("/usr/local/bin/harness")));
    assert!(protected.contains(&PathBuf::from("/srv/harness-home")));

    // Unknown keys / bad types are named startup errors.
    assert!(KernelConfig::from_toml_str("[accretion]\nauto_prod = true\n").is_err());
    assert!(KernelConfig::from_toml_str("[accretion]\npreview_port = 0\n").is_err());
    assert!(KernelConfig::from_toml_str("[accretion]\npreview_port = 70000\n").is_err());
    assert!(KernelConfig::from_toml_str("[accretion]\nauto_preview = \"yes\"\n").is_err());
    assert!(KernelConfig::from_toml_str("[accretion]\nprotected_paths = \"/srv\"\n").is_err());
    // Absent table: defaults.
    let cfg = KernelConfig::from_toml_str("").unwrap();
    assert!(!cfg.accretion.auto_preview);
    assert!(cfg.accretion.protected_path_list().is_empty());
}

#[test]
fn protected_path_writes_deny_outright_not_card() {
    let ws = temp_home("policy-ws");
    let live = temp_home("policy-live");
    let protected = vec![live.clone()];
    let knowledge = ToolKnowledge {
        known: true,
        declared_risk: kernel::policy::builtin_risk("write_file"),
    };
    let target = live.join("providers.toml");
    let decision = classify_with_protected_paths(
        "write_file",
        &json!({"path": target.display().to_string(), "content": "x"}),
        &ws,
        WorkspaceMode::Worktree,
        &knowledge,
        &protected,
    );
    assert!(matches!(decision, PolicyDecision::Deny(_)), "{decision:?}");
    // Shell naming the protected path denies too.
    let knowledge = ToolKnowledge {
        known: true,
        declared_risk: kernel::policy::builtin_risk("run_shell"),
    };
    let decision = classify_with_protected_paths(
        "run_shell",
        &json!({"command": format!("cp evil {}/bin", live.display())}),
        &ws,
        WorkspaceMode::Worktree,
        &knowledge,
        &protected,
    );
    assert!(matches!(decision, PolicyDecision::Deny(_)), "{decision:?}");
    // Ordinary workspace write still allowed.
    let knowledge = ToolKnowledge {
        known: true,
        declared_risk: kernel::policy::builtin_risk("write_file"),
    };
    let decision = classify_with_protected_paths(
        "write_file",
        &json!({"path": "src/main.rs", "content": "x"}),
        &ws,
        WorkspaceMode::Worktree,
        &knowledge,
        &protected,
    );
    assert_eq!(decision, PolicyDecision::Allow);
    assert!(is_protected_path(&live.join("a/b"), &protected));
    assert!(!is_protected_path(Path::new("/elsewhere"), &protected));
}

#[test]
fn self_task_identity_mode_and_brief_helpers() {
    // Remote normalization across spellings.
    for url in [
        "git@github.com:casuconsulto/343-harness.git",
        "https://github.com/casuconsulto/343-harness",
        "https://github.com/CasuConsulto/343-Harness.git/",
        "ssh://git@github.com:22/casuconsulto/343-harness.git",
    ] {
        assert_eq!(
            normalize_remote_url(url),
            "github.com/casuconsulto/343-harness",
            "{url}"
        );
    }
    let cfg = AccretionConfig {
        harness_repo_remote: Some("https://github.com/casuconsulto/343-harness".into()),
        ..AccretionConfig::default()
    };
    assert!(is_harness_repo(
        Some("git@github.com:casuconsulto/343-harness.git"),
        None,
        &cfg
    ));
    assert!(!is_harness_repo(
        Some("git@github.com:someone/343-harness.git"),
        None,
        &cfg
    ));
    // source_kind derived, never client-asserted.
    assert_eq!(
        derive_source_kind(
            "http",
            Some("git@github.com:casuconsulto/343-harness.git"),
            None,
            &cfg
        ),
        "self_modification"
    );
    assert_eq!(
        derive_source_kind("http", Some("git@github.com:x/y.git"), None, &cfg),
        "http"
    );
    // Existing checkout refused for self-tasks.
    assert!(check_self_task_mode(true, WorkspaceMode::ExistingCheckout).is_err());
    assert!(check_self_task_mode(true, WorkspaceMode::ReadOnlyShared).is_err());
    assert!(check_self_task_mode(true, WorkspaceMode::Worktree).is_ok());
    assert!(check_self_task_mode(false, WorkspaceMode::ExistingCheckout).is_ok());
    // Brief must name spec/defect.
    assert!(check_brief_reference(None, "implement slice 4 spec §7").has_spec_or_defect_reference);
    assert!(check_brief_reference(Some("defect: pin swap"), "fix it").has_spec_or_defect_reference);
    let check = check_brief_reference(None, "make it better somehow");
    assert!(!check.has_spec_or_defect_reference && check.needs_card);
}

#[test]
fn degraded_label_honest() {
    // At floor, unreshaped: not degraded.
    assert!(DegradedInfo::assess("standard", Some("standard"), false).is_none());
    assert!(DegradedInfo::assess("strong", Some("standard"), false).is_none());
    // Reshaped weak run: labeled.
    let d = DegradedInfo::assess("weak", Some("weak"), true).unwrap();
    assert_eq!(d.tier_used, "weak");
    assert!(d.reshaped);
    // Below original floor (oz lowered it): labeled.
    assert!(DegradedInfo::assess("weak", Some("strong"), false).is_some());
    // From routing: absent tier-used never fabricates a label.
    assert!(DegradedInfo::from_routing(&json!({"minimum_tier": "weak"})).is_none());
    let d = DegradedInfo::from_routing(&json!({
        "minimum_tier": "strong",
        "degraded_tier_used": "weak",
        "reshaped": true
    }))
    .unwrap();
    assert_eq!(d.floor.as_deref(), Some("strong"));
    // Routing validation accepts the label keys, rejects bad tiers.
    validate_routing_value(&json!({"degraded_tier_used": "weak", "reshaped": true})).unwrap();
    assert!(validate_routing_value(&json!({"degraded_tier_used": "tiny"})).is_err());
    // Lane is a real routing key (executor reads it): root|child only.
    validate_routing_value(&json!({"lane": "child", "provider": "gemini"})).unwrap();
    assert!(validate_routing_value(&json!({"lane": "sideways"})).is_err());
}
