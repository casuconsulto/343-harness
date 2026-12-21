//! Slice 4 review H8 + medium (test-log parser): detector
//! logic tests, lane C.
//!
//! `crates/harness-cli/src/accretion.rs` is being edited by
//! another lane in this fix batch, so detector *improvements*
//! do not land here — this file pins the behavior that already
//! works and records each review evasion as an ignored
//! desired-behavior test. The fixing lane un-ignores a test as
//! its detector change lands; `cargo test -- --ignored` shows
//! which evasions still pass the detectors today.
//!
//! The module under test is included by path because
//! harness-cli is a binary crate with no lib target; the
//! detectors are pure functions over diff/log text.

#[allow(dead_code)]
#[path = "../src/accretion.rs"]
mod accretion;

use accretion::{
    detect_new_dependencies, detect_weakened_tests, evaluate_gates, is_policy_surface_path,
    parse_test_log, BuildEvidence, GateInput, RemovedTest, ReviewEvidence, TestChangeJustification,
};

fn passing_input() -> GateInput {
    // Server-derived evidence shape (lane B B2): hash-bound
    // test log artifact, non-empty server diff, review artifact.
    let test_log =
        "test result: ok. 10 passed; 0 failed; 0 ignored; 0 filtered out".to_string();
    let diff = "--- a/crates/kernel/src/lib.rs\n+++ b/crates/kernel/src/lib.rs\n@@ -1 +1 @@\n-old\n+new\n".to_string();
    GateInput {
        author: "agent:run_1".to_string(),
        build: Some(BuildEvidence {
            ok: true,
            binary_path: Some("/tmp/candidate/harness".to_string()),
            binary_hash: Some("a".repeat(64)),
            target: None,
        }),
        test_log_sha256: Some(kernel::sha256::sha256_hex(test_log.as_bytes())),
        test_log_artifact_id: Some("art_test_log".to_string()),
        test_log: Some(test_log),
        baseline_test_count: Some(10),
        fmt_ok: Some(true),
        clippy_ok: Some(true),
        review: Some(ReviewEvidence {
            reviewer: "oz".to_string(),
            verdict: "approve".to_string(),
            artifact_id: Some("art_review".to_string()),
            findings: Vec::new(),
        }),
        changed_files: vec!["crates/kernel/src/lib.rs".to_string()],
        diff_sha256: Some(kernel::sha256::sha256_hex(diff.as_bytes())),
        diff_text: Some(diff),
        server_derived: true,
        ..GateInput::default()
    }
}

// ---- behavior that already works (pinned) --------------------

#[test]
fn test_log_parser_sums_suites_and_counts_failures() {
    let log = "\
running 10 tests
test result: ok. 10 passed; 0 failed; 1 ignored; 0 filtered out
running 3 tests
test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 filtered out
noise test result: not at line start does not count";
    assert_eq!(parse_test_log(log), (12, 1, 2));
    assert_eq!(parse_test_log("no results here"), (0, 0, 0));
}

#[test]
fn gates_fail_on_failing_tests_inside_green_log() {
    let mut input = passing_input();
    input.test_log = Some(
        "test result: FAILED. 9 passed; 1 failed; 0 ignored\n\
         test result: ok. 1 passed; 0 failed; 0 ignored"
            .to_string(),
    );
    let report = evaluate_gates(&input);
    assert!(!report.passed);
    let tests = report.gates.iter().find(|g| g.name == "tests").unwrap();
    assert_eq!(tests.status, "fail");
}

#[test]
fn policy_surface_catches_named_policy_files() {
    for path in [
        "crates/kernel/src/policy.rs",
        "crates/kernel/src/redact.rs",
        "crates/harness-cli/src/accretion_api.rs",
        "crates/harness-cli/src/accretion.rs",
        "deploy/deploy.sh",
        "crates/kernel/src/grant_scope.rs",
    ] {
        assert!(is_policy_surface_path(path), "{path}");
    }
    assert!(!is_policy_surface_path("crates/kernel/src/lib.rs"));
    assert!(!is_policy_surface_path("docs/kernel.md"));
}

#[test]
fn weakened_test_detector_flags_each_kind() {
    let diff = "\
--- a/crates/kernel/tests/x.rs
+++ b/crates/kernel/tests/x.rs
@@
-    assert_eq!(value, 1);
-    assert_eq!(other, 2);
+    #[ignore]
-    #[should_panic]
-fn test_removed_case() {
+    assert!(true);
";
    let flags = detect_weakened_tests(diff);
    let kinds: Vec<&str> = flags.iter().map(|f| f.kind.as_str()).collect();
    for kind in [
        "assertions_removed",
        "tests_ignored",
        "should_panic_removed",
        "test_fns_removed",
        "assert_true_replacement",
    ] {
        assert!(kinds.contains(&kind), "{kind} missing from {kinds:?}");
    }
    assert!(flags
        .iter()
        .all(|f| f.path == "crates/kernel/tests/x.rs" && !f.justified));
}

#[test]
fn new_dependency_detector_catches_lock_and_toml_lines() {
    let diff = "\
--- a/Cargo.lock
+++ b/Cargo.lock
+[[package]]
+name = \"new-crate\"
+version = \"1.0.0\"
--- a/crates/kernel/Cargo.toml
+++ b/crates/kernel/Cargo.toml
+other-crate = \"2.0\"
+path-crate = { path = \"../path-crate\" }
";
    assert_eq!(
        detect_new_dependencies(diff),
        vec![
            "new-crate".to_string(),
            "other-crate".to_string(),
            "path-crate".to_string()
        ]
    );
}

// ---- H8 evasions: desired behavior, currently evadable -------

/// H8: policy detection is basename/substring and misses the
/// files where policy actually executes. Desired: every path
/// below is policy surface (separate request + oz review).
#[test]
#[ignore = "H8: policy-surface detection misses executor/store/server/views/config/build/workflows"]
fn policy_surface_covers_execution_and_config_files() {
    for path in [
        "crates/kernel/src/executor.rs",
        "crates/kernel/src/store.rs",
        "crates/harness-cli/src/server.rs",
        "crates/harness-cli/src/views_api.rs",
        "crates/router/src/config.rs",
        "crates/kernel/build.rs",
        ".github/workflows/ci.yml",
    ] {
        assert!(is_policy_surface_path(path), "{path} not policy surface");
    }
}

/// H8/B2: omitting `changed_files`/`diff_text` passes the
/// policy/migration/quirk/dependency gates vacuously. Desired:
/// absent diff evidence fails the gates (evidence is
/// server-derived or hash-bound; omission is not a pass).
#[test]
#[ignore = "H8/B2: omitted changed_files/diff_text passes gates vacuously"]
fn gates_fail_when_diff_evidence_omitted() {
    let mut input = passing_input();
    input.changed_files = Vec::new();
    input.diff_text = None;
    assert!(!evaluate_gates(&input).passed);
}

/// H8: same-count tautology is invisible to assertion counting.
#[test]
#[ignore = "H8: same-count tautology replacement undetected"]
fn weakened_detector_catches_tautology_replacement() {
    let diff = "\
--- a/crates/kernel/tests/x.rs
+++ b/crates/kernel/tests/x.rs
-    assert_eq!(value, 1);
+    assert_eq!(value, value);
";
    assert!(!detect_weakened_tests(diff).is_empty());
}

/// H8: dummy assertions offset real removals one-for-one.
#[test]
#[ignore = "H8: dummy assertions offset removals"]
fn weakened_detector_catches_dummy_assertion_offset() {
    let diff = "\
--- a/crates/kernel/tests/x.rs
+++ b/crates/kernel/tests/x.rs
-    assert_eq!(value, 1);
-    assert_eq!(other, 2);
+    assert_eq!(1, 1);
+    assert_eq!(2, 2);
";
    assert!(!detect_weakened_tests(diff).is_empty());
}

/// H8: cfg-gating a test module off (`#[cfg(any())]`) and
/// early returns inside tests are undetected.
#[test]
#[ignore = "H8: cfg(any()) gating / early return undetected"]
fn weakened_detector_catches_cfg_gating_and_early_return() {
    let cfg_diff = "\
--- a/crates/kernel/tests/x.rs
+++ b/crates/kernel/tests/x.rs
+#[cfg(any())]
 mod tests {
";
    assert!(!detect_weakened_tests(cfg_diff).is_empty(), "cfg(any())");
    let return_diff = "\
--- a/crates/kernel/tests/x.rs
+++ b/crates/kernel/tests/x.rs
 fn test_case() {
+    return;
     assert_eq!(value, 1);
 }
";
    assert!(
        !detect_weakened_tests(return_diff).is_empty(),
        "early return"
    );
}

/// H8: `+++ /dev/null` does not reset the current file, so a
/// deleted file's assertions are attributed to (and offset by)
/// the previous file in the diff.
#[test]
#[ignore = "H8: deleted-file assertions misattributed across files"]
fn weakened_detector_attributes_deleted_file_to_itself() {
    let diff = "\
--- a/crates/kernel/tests/kept.rs
+++ b/crates/kernel/tests/kept.rs
+    assert_eq!(kept, 1);
--- a/crates/kernel/tests/deleted.rs
+++ /dev/null
-    assert_eq!(gone, 1);
";
    let flags = detect_weakened_tests(diff);
    assert!(
        flags
            .iter()
            .any(|f| f.path == "crates/kernel/tests/deleted.rs"),
        "deleted file not flagged under its own path: {flags:?}"
    );
}

/// H8: an empty justification path suffix-matches every flag.
#[test]
#[ignore = "H8: empty justification path matches every weakened-test flag"]
fn empty_justification_path_justifies_nothing() {
    let mut input = passing_input();
    input.diff_text = Some(
        "\
--- a/crates/kernel/tests/x.rs
+++ b/crates/kernel/tests/x.rs
-    assert_eq!(value, 1);
"
        .to_string(),
    );
    input.test_change_justifications = vec![TestChangeJustification {
        path: String::new(),
        justification: "trust me".to_string(),
    }];
    let report = evaluate_gates(&input);
    assert!(
        report.weakened_tests.iter().all(|f| !f.justified),
        "empty path justified a flag: {:?}",
        report.weakened_tests
    );
    assert!(!report.passed);
}

/// H8: workspace-inherited and table-form dependencies, and
/// lockfile source changes, are not supply-chain flagged.
#[test]
#[ignore = "H8: workspace/table-form deps and lockfile source changes undetected"]
fn dependency_detector_catches_workspace_table_and_source_change() {
    let workspace = "\
--- a/crates/kernel/Cargo.toml
+++ b/crates/kernel/Cargo.toml
+new-crate.workspace = true
";
    assert_eq!(
        detect_new_dependencies(workspace),
        vec!["new-crate".to_string()],
        "workspace-inherited"
    );
    let table = "\
--- a/crates/kernel/Cargo.toml
+++ b/crates/kernel/Cargo.toml
+[dependencies.new-crate]
+git = \"https://example.invalid/new-crate\"
";
    assert_eq!(
        detect_new_dependencies(table),
        vec!["new-crate".to_string()],
        "table-form git"
    );
    let source = "\
--- a/Cargo.lock
+++ b/Cargo.lock
 [[package]]
 name = \"existing-crate\"
-source = \"registry+https://github.com/rust-lang/crates.io-index\"
+source = \"git+https://example.invalid/existing-crate#deadbeef\"
";
    assert_eq!(
        detect_new_dependencies(source),
        vec!["existing-crate".to_string()],
        "lockfile source change"
    );
}

// ---- medium: test-log parser spoofing ------------------------

/// Medium: duplicate `test result:` lines inflate the count;
/// the same suite pasted twice meets a baseline it never ran.
#[test]
#[ignore = "medium: duplicate test-result lines inflate the parsed count"]
fn duplicate_result_lines_do_not_inflate_count() {
    let mut input = passing_input();
    input.test_log = Some(
        "test result: ok. 5 passed; 0 failed; 0 ignored\n\
         test result: ok. 5 passed; 0 failed; 0 ignored"
            .to_string(),
    );
    input.baseline_test_count = Some(10);
    assert!(!evaluate_gates(&input).passed);
}

/// Medium: compile errors / panics / ignored / filtered in the
/// log do not fail the gate when the counts look fine.
#[test]
#[ignore = "medium: compile errors, panics, ignored, filtered do not fail the test gate"]
fn test_gate_fails_on_errors_panics_ignored_filtered() {
    for log in [
        "error[E0308]: mismatched types\n\
         test result: ok. 10 passed; 0 failed; 0 ignored; 0 filtered out",
        "thread 'x' panicked at crates/kernel/tests/x.rs:1\n\
         test result: ok. 10 passed; 0 failed; 0 ignored; 0 filtered out",
        "test result: ok. 10 passed; 0 failed; 40 ignored; 0 filtered out",
        "test result: ok. 10 passed; 0 failed; 0 ignored; 40 filtered out",
    ] {
        let mut input = passing_input();
        input.test_log = Some(log.to_string());
        assert!(!evaluate_gates(&input).passed, "log passed gate: {log}");
    }
}

/// Medium: a malformed failed count is ignored, not a failure.
#[test]
#[ignore = "medium: malformed failed count in test log is ignored"]
fn malformed_failed_count_fails_gate() {
    let mut input = passing_input();
    input.test_log = Some("test result: ok. 10 passed; x failed; 0 ignored".to_string());
    assert!(!evaluate_gates(&input).passed);
}

/// Medium: duplicate removed-test justifications cover a
/// shortfall larger than the number of distinct removals.
#[test]
#[ignore = "medium: duplicate removed-test justifications cover shortfall"]
fn duplicate_removed_test_justifications_do_not_cover_shortfall() {
    let mut input = passing_input();
    input.test_log = Some("test result: ok. 8 passed; 0 failed; 0 ignored".to_string());
    input.baseline_test_count = Some(10);
    input.removed_tests = vec![
        RemovedTest {
            name: "test_gone".to_string(),
            justification: Some("removed deliberately".to_string()),
        },
        RemovedTest {
            name: "test_gone".to_string(),
            justification: Some("removed deliberately".to_string()),
        },
    ];
    assert!(!evaluate_gates(&input).passed);
}
