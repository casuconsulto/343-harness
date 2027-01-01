use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RouterState {
    pub entries: HashMap<String, EntryHealth>,
    #[serde(default)]
    pub keys: HashMap<String, EntryHealth>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EntryHealth {
    pub cooldown_until_unix: Option<u64>,
    pub consecutive_failures: u32,
    pub last_error: Option<String>,
    pub last_status: Option<u16>,
}

pub fn default_state_path() -> PathBuf {
    if let Some(appdata) = dirs::config_dir() {
        appdata.join("harness").join("state.json")
    } else if let Some(home) = dirs::home_dir() {
        home.join(".config").join("harness").join("state.json")
    } else {
        PathBuf::from("state.json")
    }
}

pub fn load_router_state(path: Option<&Path>) -> RouterState {
    let target = path
        .map(|p| p.to_path_buf())
        .unwrap_or_else(default_state_path);
    if !target.exists() {
        return RouterState::default();
    }

    match std::fs::read_to_string(&target) {
        Ok(content) => serde_json::from_str(&content).unwrap_or_default(),
        Err(e) => {
            debug!("Failed to read router state from {:?}: {}", target, e);
            RouterState::default()
        }
    }
}

pub fn save_router_state(state: &RouterState, path: Option<&Path>) -> Result<()> {
    let target = path
        .map(|p| p.to_path_buf())
        .unwrap_or_else(default_state_path);
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create state directory at {:?}", parent))?;
    }

    let json = serde_json::to_string_pretty(state)?;
    std::fs::write(&target, json)
        .with_context(|| format!("Failed to write state file at {:?}", target))?;
    Ok(())
}

impl RouterState {
    pub fn is_key_cooling_down(&self, entry_name: &str, key_alias: &str) -> bool {
        let key_id = format!("{}:{}", entry_name, key_alias);
        if let Some(h) = self.keys.get(&key_id) {
            let now = chrono::Utc::now().timestamp() as u64;
            if let Some(until) = h.cooldown_until_unix {
                return now < until;
            }
        }
        false
    }

    pub fn record_key_failure(
        &mut self,
        entry_name: &str,
        key_alias: &str,
        cooldown_secs: u64,
        error: &str,
        status: Option<u16>,
    ) {
        let key_id = format!("{}:{}", entry_name, key_alias);
        let h = self.keys.entry(key_id).or_default();
        h.consecutive_failures += 1;
        let now = chrono::Utc::now().timestamp() as u64;
        let effective_cooldown = cooldown_secs * (1 << (h.consecutive_failures.min(5) - 1));
        h.cooldown_until_unix = Some(now + effective_cooldown);
        h.last_error = Some(error.to_string());
        h.last_status = status;
        info!(
            "[health] Key '{}' ({}) cooled down for {}s (failures: {})",
            key_alias, entry_name, effective_cooldown, h.consecutive_failures
        );
    }

    pub fn record_key_success(&mut self, entry_name: &str, key_alias: &str) {
        let key_id = format!("{}:{}", entry_name, key_alias);
        if let Some(h) = self.keys.get_mut(&key_id) {
            h.consecutive_failures = 0;
            h.cooldown_until_unix = None;
            h.last_error = None;
        }
    }

    pub fn is_available(&self, entry_name: &str, now_unix: u64) -> bool {
        if let Some(health) = self.entries.get(entry_name) {
            if let Some(until) = health.cooldown_until_unix {
                return now_unix >= until;
            }
        }
        true
    }

    pub fn remaining_cooldown_secs(&self, entry_name: &str, now_unix: u64) -> u64 {
        if let Some(health) = self.entries.get(entry_name) {
            if let Some(until) = health.cooldown_until_unix {
                if until > now_unix {
                    return until - now_unix;
                }
            }
        }
        0
    }

    pub fn record_success(&mut self, entry_name: &str) {
        let health = self.entries.entry(entry_name.to_string()).or_default();
        health.consecutive_failures = 0;
        health.cooldown_until_unix = None;
        health.last_error = None;
        health.last_status = Some(200);
    }

    pub fn record_failure(
        &mut self,
        entry_name: &str,
        status: Option<u16>,
        err: &str,
        cooldown_secs: u64,
        now_unix: u64,
    ) {
        let health = self.entries.entry(entry_name.to_string()).or_default();
        health.consecutive_failures += 1;
        health.last_error = Some(err.to_string());
        health.last_status = status;

        let multiplier = 2u64.pow(health.consecutive_failures.min(5));
        let total_cooldown = cooldown_secs.saturating_mul(multiplier);
        health.cooldown_until_unix = Some(now_unix + total_cooldown);

        info!(
            "Entry '{}' cooled down for {}s (failures: {}, status: {:?})",
            entry_name, total_cooldown, health.consecutive_failures, status
        );
    }
}

/// Marker recorded in sqlite (`router_state_imports`) in the same
/// transaction as the legacy health import. The marker is the
/// once-only record; the file rename is only cleanup.
pub const LEGACY_STATE_IMPORT_MARKER: &str = "legacy_state_json_v1";

fn migrated_path(path: &Path) -> PathBuf {
    let stamp = chrono::Utc::now().format("%Y%m%d%H%M%S");
    let mut migrated = path.with_file_name(format!("state.json.migrated-{}", stamp));
    if migrated.exists() {
        migrated = path.with_file_name(format!(
            "state.json.migrated-{}-{}",
            stamp,
            chrono::Utc::now().timestamp_millis()
        ));
    }
    migrated
}

/// One-time slice-0 migration: import legacy `state.json` health into
/// the sqlite ledger exactly once (marker + import in one transaction),
/// then rename the json file aside as cleanup.
///
/// - Parse/import failure before the marker lands: file untouched,
///   error returned, a later boot may retry.
/// - Rename failure after the marker lands: import stays landed, the
///   file stays put, and the next boot sees the marker and does not
///   re-import (so stale json can never clobber newer sqlite health).
/// - Marker already present: never re-import; best-effort rename of
///   the leftover file, failure only logged.
pub fn import_state_json_if_present(
    ledger: &crate::ledger::Ledger,
    path: &Path,
) -> Result<Option<PathBuf>> {
    if !path.exists() {
        return Ok(None);
    }
    if ledger.legacy_state_imported() {
        let migrated = migrated_path(path);
        match std::fs::rename(path, &migrated) {
            Ok(()) => {
                info!(
                    "[health] Legacy router state already imported; renamed leftover {:?} to {:?}",
                    path, migrated
                );
                return Ok(Some(migrated));
            }
            Err(err) => {
                warn!(
                    "[health] Legacy router state already imported; could not rename leftover {:?}: {}",
                    path, err
                );
                return Ok(None);
            }
        }
    }
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read legacy router state from {:?}", path))?;
    let state: RouterState = serde_json::from_str(&content)
        .with_context(|| format!("Failed to parse legacy router state from {:?}", path))?;
    let imported = ledger
        .import_router_state_once(&state)
        .with_context(|| format!("Failed to import legacy router state from {:?}", path))?;
    if !imported {
        // Lost a race with another process; marker is authoritative.
        return Ok(None);
    }

    let migrated = migrated_path(path);
    match std::fs::rename(path, &migrated) {
        Ok(()) => {
            info!(
                "[health] Imported legacy router state from {:?}; renamed to {:?}",
                path, migrated
            );
            Ok(Some(migrated))
        }
        Err(err) => {
            // Import + marker already committed. Do not report failure
            // as "file untouched" and do not let the next boot
            // re-import: the marker prevents that.
            warn!(
                "[health] Imported legacy router state from {:?} but rename to {:?} failed: {}; marker recorded, will not re-import",
                path, migrated, err
            );
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_failure_leaves_state_json_untouched() {
        let dir = std::env::temp_dir().join(format!(
            "harness-health-import-fail-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_millis()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        std::fs::write(&path, "{not json").unwrap();
        let ledger = crate::ledger::Ledger::open(Some(std::path::Path::new(":memory:"))).unwrap();
        let result = import_state_json_if_present(&ledger, &path);
        assert!(result.is_err());
        assert!(path.exists(), "failed import must leave file untouched");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{not json");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn import_marker_prevents_reimport_clobbering_newer_health() {
        let dir = std::env::temp_dir().join(format!(
            "harness-health-marker-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_millis()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let stale = r#"{"entries":{"groq":{"cooldown_until_unix":9999999999,"consecutive_failures":2,"last_error":"old","last_status":429}},"keys":{}}"#;
        std::fs::write(&path, stale).unwrap();
        let ledger = crate::ledger::Ledger::open(Some(std::path::Path::new(":memory:"))).unwrap();
        import_state_json_if_present(&ledger, &path).unwrap();
        assert!(ledger.legacy_state_imported());
        assert_eq!(
            ledger.provider_health("groq").unwrap().consecutive_failures,
            2
        );

        // Newer sqlite health lands after import.
        ledger.record_provider_success("groq");
        assert_eq!(
            ledger.provider_health("groq").unwrap().consecutive_failures,
            0
        );

        // The stale file reappears (rename had failed, or it was
        // restored): marker must stop it clobbering newer state.
        std::fs::write(&path, stale).unwrap();
        import_state_json_if_present(&ledger, &path).unwrap();
        assert_eq!(
            ledger.provider_health("groq").unwrap().consecutive_failures,
            0,
            "re-import must not clobber newer sqlite health"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
