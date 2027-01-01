use crate::models::CanonicalSession;
use anyhow::{Context, Result};
use std::fs::{create_dir_all, File};
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};

pub fn session_file_path(workspace_root: &Path, session_id: &str) -> PathBuf {
    workspace_root
        .join(".harness")
        .join("sessions")
        .join(format!("{}.json", session_id))
}

pub fn save_session(session: &CanonicalSession) -> Result<PathBuf> {
    let path = session_file_path(&session.workspace_root, &session.session_id);
    if let Some(parent) = path.parent() {
        create_dir_all(parent)
            .with_context(|| format!("Failed to create session dir at {:?}", parent))?;
    }

    let file = File::create(&path)
        .with_context(|| format!("Failed to create session file at {:?}", path))?;
    let writer = BufWriter::new(file);
    serde_json::to_writer_pretty(writer, session)
        .with_context(|| format!("Failed to write session json to {:?}", path))?;

    Ok(path)
}

/// Save with caller-supplied redaction over the serialized
/// session (known secrets + patterns). In-memory session is
/// unchanged; only the persisted copy is redacted.
pub fn save_session_redacted(
    session: &CanonicalSession,
    redact: &dyn Fn(&str) -> String,
) -> Result<PathBuf> {
    let path = session_file_path(&session.workspace_root, &session.session_id);
    if let Some(parent) = path.parent() {
        create_dir_all(parent)
            .with_context(|| format!("Failed to create session dir at {:?}", parent))?;
    }
    let text = serde_json::to_string_pretty(session)
        .with_context(|| format!("Failed to serialize session json for {:?}", path))?;
    std::fs::write(&path, redact(&text))
        .with_context(|| format!("Failed to write session json to {:?}", path))?;
    Ok(path)
}

pub fn load_session(workspace_root: &Path, session_id_or_path: &str) -> Result<CanonicalSession> {
    let candidate = PathBuf::from(session_id_or_path);
    let path = if candidate.is_file() {
        candidate
    } else {
        session_file_path(workspace_root, session_id_or_path)
    };

    let file =
        File::open(&path).with_context(|| format!("Failed to open session file at {:?}", path))?;
    let reader = BufReader::new(file);
    let session: CanonicalSession = serde_json::from_reader(reader)
        .with_context(|| format!("Failed to parse session json from {:?}", path))?;

    Ok(session)
}
