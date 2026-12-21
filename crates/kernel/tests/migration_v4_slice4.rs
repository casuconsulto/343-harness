//! Slice 4 review fix-now 9: in-repo migration v4-path tests.
//!
//! The behavior was probe-verified with real binaries in the
//! slice-4 review (v3 home -> [1,2,3,4], base binary refuses a
//! v4 home, checksum tamper re-adopts or refuses, slice-3-only
//! renumber, partial-v4 adoption) but none of it was pinned by
//! a test in the repo. These tests construct each historical
//! DB shape by surgery on a fresh v4 store and reopen through
//! the real `OwnerStore::open` migration path.
//!
//! Downgrade note: an actual old binary cannot run inside this
//! suite, so the downgrade test records a future schema
//! version (5) and asserts this binary refuses read-write and
//! read-only without touching the DB — the same recorded-
//! version guard an older binary hits against a v4 DB.

use kernel::{OwnerStore, ReadOnlyStore, Redactor};
use std::path::{Path, PathBuf};

fn temp_home(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "migration-v4-slice4-{}-{}-{}",
        label,
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Fresh v4 store, closed, ready for shape surgery.
fn fresh_closed(label: &str) -> PathBuf {
    let home = temp_home(label);
    let store = OwnerStore::open(&home, Redactor::default()).unwrap();
    assert_eq!(store.schema_version(), 4);
    drop(store);
    home
}

fn sql(home: &Path, statement: &str) {
    let conn = rusqlite::Connection::open(home.join("kernel.sqlite3")).unwrap();
    conn.execute_batch(statement).unwrap();
}

fn versions(home: &Path) -> Vec<i64> {
    let conn = rusqlite::Connection::open(home.join("kernel.sqlite3")).unwrap();
    let mut stmt = conn
        .prepare("SELECT version FROM schema_migrations ORDER BY version")
        .unwrap();
    let rows = stmt.query_map([], |r| r.get::<_, i64>(0)).unwrap();
    rows.collect::<Result<_, _>>().unwrap()
}

fn checksum(home: &Path, version: i64) -> Option<String> {
    let conn = rusqlite::Connection::open(home.join("kernel.sqlite3")).unwrap();
    conn.query_row(
        "SELECT checksum FROM schema_migrations WHERE version = ?1",
        [version],
        |r| r.get::<_, String>(0),
    )
    .ok()
}

fn table_exists(home: &Path, table: &str) -> bool {
    let conn = rusqlite::Connection::open(home.join("kernel.sqlite3")).unwrap();
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
        [table],
        |r| r.get::<_, bool>(0),
    )
    .unwrap()
}

fn scalar_i64(home: &Path, query: &str) -> i64 {
    let conn = rusqlite::Connection::open(home.join("kernel.sqlite3")).unwrap();
    conn.query_row(query, [], |r| r.get::<_, i64>(0)).unwrap()
}

fn insert_task(home: &Path, id: &str, prompt: &str) {
    sql(
        home,
        &format!(
            "INSERT INTO tasks(id, prompt, status, source_kind, workspace_mode,
                               routing_json, budget_json, verification_json,
                               created_at_ms, updated_at_ms)
             VALUES('{id}', '{prompt}', 'queued', 'test', 'worktree',
                    '{{}}', '{{}}', '[]', 1000, 1000)"
        ),
    );
}

const DROP_V4_TABLES: &str = "
DROP TABLE task_artifact_pins;
DROP TABLE promotion_requests;
DROP TABLE quirk_fixtures;
DROP TABLE provider_candidates;
DROP TABLE registry_promotions;
DROP TABLE registry_artifacts;
";

const V4_TABLES: &[&str] = &[
    "registry_artifacts",
    "registry_promotions",
    "provider_candidates",
    "quirk_fixtures",
    "promotion_requests",
    "task_artifact_pins",
];

fn schema_events(store: &OwnerStore, kind: &str) -> Vec<serde_json::Value> {
    store
        .events_after(0, None, 1000)
        .unwrap()
        .into_iter()
        .filter(|e| e.kind == kind)
        .map(|e| e.payload)
        .collect()
}

#[test]
fn v3_to_v4_migrates_task_survives_reopen_idempotent() {
    let home = fresh_closed("v3-to-v4");
    insert_task(&home, "task-v3", "written before v4 existed");
    // Roll the DB back to the exact v3 recorded shape: v4
    // tables gone, v4 migration row gone, v1..v3 untouched.
    sql(
        &home,
        &format!("{DROP_V4_TABLES} DELETE FROM schema_migrations WHERE version = 4;"),
    );
    assert_eq!(versions(&home), vec![1, 2, 3]);
    assert!(!table_exists(&home, "registry_artifacts"));

    let store = OwnerStore::open(&home, Redactor::default()).unwrap();
    assert_eq!(store.schema_version(), 4);
    assert_eq!(versions(&home), vec![1, 2, 3, 4]);
    for table in V4_TABLES {
        assert!(table_exists(&home, table), "{table} missing after v4");
    }
    // Pre-v4 data survives; v4 tables start empty.
    let task = store.get_task("task-v3").unwrap().expect("task survived");
    assert_eq!(task.prompt, "written before v4 existed");
    assert!(store
        .list_registry_artifacts(None, None, 10)
        .unwrap()
        .is_empty());
    // The fresh-store setup already emitted one v3->v4 event;
    // the surgery + reopen must add exactly one more.
    let migrated: Vec<_> = schema_events(&store, "schema.migrated")
        .into_iter()
        .filter(|p| p["to_version"] == 4)
        .collect();
    assert_eq!(migrated.len(), 2, "{migrated:?}");
    assert_eq!(migrated[1]["from_version"], 3);
    assert_eq!(migrated[1]["adopted_existing_objects"], false);
    drop(store);

    // Reopen is idempotent: no further v4 migration event, no
    // checksum churn.
    let recorded = checksum(&home, 4).unwrap();
    let store = OwnerStore::open(&home, Redactor::default()).unwrap();
    assert_eq!(store.schema_version(), 4);
    assert_eq!(checksum(&home, 4).as_deref(), Some(recorded.as_str()));
    let migrated: Vec<_> = schema_events(&store, "schema.migrated")
        .into_iter()
        .filter(|p| p["to_version"] == 4)
        .collect();
    assert_eq!(migrated.len(), 2, "reopen re-migrated: {migrated:?}");
}

#[test]
fn v4_checksum_tamper_intact_schema_readopts_with_event() {
    let home = fresh_closed("v4-tamper-intact");
    let original = checksum(&home, 4).unwrap();
    sql(
        &home,
        "UPDATE schema_migrations SET checksum = 'deadbeef' WHERE version = 4",
    );

    let store = OwnerStore::open(&home, Redactor::default()).unwrap();
    assert_eq!(store.schema_version(), 4);
    // Recorded checksum restored to the literal's, tamper
    // recorded as an event, never silently swallowed.
    assert_eq!(checksum(&home, 4).as_deref(), Some(original.as_str()));
    let updates: Vec<_> = schema_events(&store, "schema.checksum_updated")
        .into_iter()
        .filter(|p| p["version"] == 4)
        .collect();
    assert_eq!(updates.len(), 1, "{updates:?}");
    assert_eq!(updates[0]["previous_checksum"], "deadbeef");
    assert_eq!(updates[0]["checksum"], original);
}

#[test]
fn v4_checksum_tamper_damaged_schema_refuses_untouched() {
    let home = fresh_closed("v4-tamper-damaged");
    sql(
        &home,
        "UPDATE schema_migrations SET checksum = 'deadbeef' WHERE version = 4;
         DROP TABLE task_artifact_pins;",
    );

    let err = OwnerStore::open(&home, Redactor::default())
        .err()
        .expect("tampered checksum + damaged v4 schema must refuse");
    let message = format!("{err:#}");
    assert!(message.contains("migration 4"), "{message}");
    assert!(message.contains("does not verify"), "{message}");

    // Refusal is not a half-adoption: recorded shape is exactly
    // as found, and a second open refuses the same way.
    assert_eq!(versions(&home), vec![1, 2, 3, 4]);
    assert_eq!(checksum(&home, 4).as_deref(), Some("deadbeef"));
    assert!(!table_exists(&home, "task_artifact_pins"));
    assert!(OwnerStore::open(&home, Redactor::default()).is_err());
    assert_eq!(checksum(&home, 4).as_deref(), Some("deadbeef"));
}

#[test]
fn downgrade_future_schema_refuses_read_write_and_read_only() {
    let home = fresh_closed("downgrade");
    insert_task(&home, "task-future", "do not touch");
    sql(
        &home,
        "INSERT INTO schema_migrations(version, applied_at_ms, checksum)
         VALUES(5, 0, 'future')",
    );

    let err = OwnerStore::open(&home, Redactor::default())
        .err()
        .expect("newer schema must refuse read-write open");
    let message = format!("{err:#}");
    assert!(message.contains("newer"), "{message}");
    assert!(message.contains("downgraded binary"), "{message}");
    assert!(ReadOnlyStore::open_read_only(&home, Redactor::default()).is_err());

    // The refused opens changed nothing.
    assert_eq!(versions(&home), vec![1, 2, 3, 4, 5]);
    assert_eq!(checksum(&home, 5).as_deref(), Some("future"));
    assert_eq!(
        scalar_i64(&home, "SELECT COUNT(*) FROM tasks WHERE id = 'task-future'"),
        1
    );
    for table in V4_TABLES {
        assert!(table_exists(&home, table), "{table} lost on refused open");
    }
}

#[test]
fn slice3_only_renumber_lands_sequential_v1_to_v4() {
    // Slice 3 shipped the view registry as schema v2. A DB that
    // only ever ran slice 3 records version 2 with the view
    // registry checksum, has view tables, and has no slice-2
    // tree/budget objects and no v4 tables.
    let home = fresh_closed("slice3-renumber");
    let views_checksum = checksum(&home, 3).unwrap();
    insert_task(&home, "task-slice3", "from the slice-3-only era");
    sql(
        &home,
        &format!(
            "{DROP_V4_TABLES}
             DROP TABLE budget_reservations;
             DROP INDEX idx_tasks_root;
             DROP INDEX idx_tasks_parent;
             DROP INDEX idx_tasks_parent_run;
             DROP INDEX idx_grants_inherited_from;
             ALTER TABLE tasks DROP COLUMN parent_task_id;
             ALTER TABLE tasks DROP COLUMN parent_run_id;
             ALTER TABLE tasks DROP COLUMN root_task_id;
             ALTER TABLE tasks DROP COLUMN depth;
             ALTER TABLE tasks DROP COLUMN spawn_seq;
             ALTER TABLE tasks DROP COLUMN role;
             ALTER TABLE tasks DROP COLUMN brief_artifact_id;
             ALTER TABLE tasks DROP COLUMN budget_allocation_json;
             ALTER TABLE tasks DROP COLUMN child_policy;
             ALTER TABLE tasks DROP COLUMN integration_status;
             ALTER TABLE grants DROP COLUMN inherited_from_grant_id;
             UPDATE schema_migrations SET checksum = '{views_checksum}' WHERE version = 2;
             DELETE FROM schema_migrations WHERE version IN (3, 4);"
        ),
    );
    assert_eq!(versions(&home), vec![1, 2]);
    assert!(table_exists(&home, "views"));
    assert!(!table_exists(&home, "budget_reservations"));

    let store = OwnerStore::open(&home, Redactor::default()).unwrap();
    assert_eq!(store.schema_version(), 4);
    assert_eq!(versions(&home), vec![1, 2, 3, 4]);
    // Views record renumbered to v3 with its original checksum;
    // v2 now records the tree/budget migration.
    assert_eq!(checksum(&home, 3).as_deref(), Some(views_checksum.as_str()));
    assert_ne!(checksum(&home, 2).as_deref(), Some(views_checksum.as_str()));
    // Slice-2 objects applied and backfilled for the old task.
    assert!(table_exists(&home, "budget_reservations"));
    assert_eq!(
        scalar_i64(
            &home,
            "SELECT COUNT(*) FROM budget_reservations WHERE task_id = 'task-slice3'"
        ),
        1
    );
    let task = store
        .get_task("task-slice3")
        .unwrap()
        .expect("task survived");
    assert_eq!(task.prompt, "from the slice-3-only era");
    assert_eq!(task.root_task_id, "task-slice3");
    // View registry and v4 registry both present at the end.
    assert!(table_exists(&home, "views"));
    for table in V4_TABLES {
        assert!(table_exists(&home, table), "{table} missing after renumber");
    }
    let renumbered: Vec<_> = schema_events(&store, "schema.migrated")
        .into_iter()
        .filter(|p| p["renumbered_views_v2_to_v3"] == true)
        .collect();
    assert_eq!(renumbered.len(), 1, "{renumbered:?}");
}

#[test]
fn partial_v4_verified_objects_adopted_data_preserved() {
    // Interrupted apply under another binary: v4 objects and
    // data exist, the migration row does not. Verified objects
    // are adopted with the adoption recorded, data intact.
    let home = fresh_closed("partial-v4-adopt");
    sql(
        &home,
        "INSERT INTO registry_artifacts(id, kind, name, version, content_hash,
                                        manifest_json, channel, author, risk,
                                        created_at_ms, updated_at_ms)
         VALUES('art-1', 'tool', 'grep-ast', '0.1.0', 'sha256:abc',
                '{}', 'dev', 'agent:run_1', 'read', 1000, 1000);
         DELETE FROM schema_migrations WHERE version = 4;",
    );
    assert_eq!(versions(&home), vec![1, 2, 3]);

    let store = OwnerStore::open(&home, Redactor::default()).unwrap();
    assert_eq!(store.schema_version(), 4);
    assert_eq!(versions(&home), vec![1, 2, 3, 4]);
    assert_eq!(
        scalar_i64(
            &home,
            "SELECT COUNT(*) FROM registry_artifacts WHERE id = 'art-1'"
        ),
        1
    );
    // Exactly one adoption event (the fresh-store setup event
    // has adopted_existing_objects=false).
    let adopted: Vec<_> = schema_events(&store, "schema.migrated")
        .into_iter()
        .filter(|p| p["to_version"] == 4 && p["adopted_existing_objects"] == true)
        .collect();
    assert_eq!(adopted.len(), 1, "{adopted:?}");
}

#[test]
fn partial_v4_wrong_shape_refuses_without_adoption() {
    // Missing v4 table, no migration row: refuse, and do not
    // record v4 as applied on the way out.
    let home = fresh_closed("partial-v4-missing-table");
    sql(
        &home,
        "DROP TABLE task_artifact_pins;
         DELETE FROM schema_migrations WHERE version = 4;",
    );
    let err = OwnerStore::open(&home, Redactor::default())
        .err()
        .expect("partial v4 with a missing table must refuse");
    let message = format!("{err:#}");
    assert!(message.contains("accretion registry objects"), "{message}");
    assert!(message.contains("do not verify"), "{message}");
    assert_eq!(versions(&home), vec![1, 2, 3]);

    // Wrong-shaped registry_artifacts (the table whose presence
    // triggers verification), no migration row: refuse.
    let home = fresh_closed("partial-v4-wrong-shape");
    sql(
        &home,
        "DROP TABLE registry_artifacts;
         CREATE TABLE registry_artifacts(id TEXT PRIMARY KEY);
         DELETE FROM schema_migrations WHERE version = 4;",
    );
    let err = OwnerStore::open(&home, Redactor::default())
        .err()
        .expect("wrong-shaped v4 table must refuse adoption");
    let message = format!("{err:#}");
    assert!(message.contains("do not verify"), "{message}");
    assert_eq!(versions(&home), vec![1, 2, 3]);
}

/// Known residual from the slice-4 review (mediums, migration
/// coverage): partial-v4 verification only triggers when
/// `registry_artifacts` exists. A partial shape where that one
/// table is absent but another v4 table is wrong-shaped is
/// adopted via `CREATE TABLE IF NOT EXISTS` without verifying
/// the wrong-shaped table. Desired: verify every v4 object
/// whenever any v4 object (or a missing v4 row over a v3 DB
/// with v4 debris) is present. Un-ignore when the store lane
/// widens the trigger; run with `-- --ignored` to check.
#[test]
#[ignore = "slice4 review residual: partial-v4 verify trigger is registry_artifacts-only"]
fn partial_v4_wrong_shape_without_registry_artifacts_refuses() {
    let home = fresh_closed("partial-v4-no-registry-table");
    sql(
        &home,
        "DROP TABLE registry_artifacts;
         DROP TABLE promotion_requests;
         CREATE TABLE promotion_requests(id TEXT PRIMARY KEY, state TEXT,
                                         created_at_ms INTEGER);
         DELETE FROM schema_migrations WHERE version = 4;",
    );
    assert!(
        OwnerStore::open(&home, Redactor::default()).is_err(),
        "wrong-shaped promotion_requests must not be adopted unverified"
    );
    assert_eq!(versions(&home), vec![1, 2, 3]);
}
