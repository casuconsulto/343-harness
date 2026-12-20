use crate::models::{
    CanonicalMessage, CanonicalSession, PlanState, Role, SessionSource, ToolCall,
};
use crate::rules::load_system_rules;
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

pub fn import_agy_session(
    session_id_or_path: &str,
    workspace_root: &Path,
) -> Result<CanonicalSession> {
    // 1. Locate session folder
    let brain_dir = resolve_brain_dir(session_id_or_path)?;
    let session_id = brain_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(session_id_or_path)
        .to_string();

    info!("Importing agy session {} from {:?}", session_id, brain_dir);

    // 2. Locate transcript.jsonl & transcript_full.jsonl
    let logs_dir = brain_dir.join(".system_generated").join("logs");
    let transcript_compact_path = logs_dir.join("transcript.jsonl");
    let transcript_full_path = logs_dir.join("transcript_full.jsonl");

    let transcript_path = if transcript_full_path.exists() {
        transcript_full_path
    } else if transcript_compact_path.exists() {
        transcript_compact_path
    } else {
        return Err(anyhow!(
            "No transcript.jsonl found in {:?}",
            logs_dir
        ));
    };

    let file = File::open(&transcript_path)
        .with_context(|| format!("Failed to open transcript at {:?}", transcript_path))?;
    let reader = BufReader::new(file);

    let mut messages: Vec<CanonicalMessage> = Vec::new();
    let mut created_at = Utc::now().to_rfc3339();
    let mut updated_at = Utc::now().to_rfc3339();
    let mut pending_tool_calls: HashMap<String, String> = HashMap::new(); // tool_id -> tool_name

    for line_res in reader.lines() {
        let line = match line_res {
            Ok(l) => l,
            Err(_) => continue,
        };
        let line_trimmed = line.trim();
        if line_trimmed.is_empty() {
            continue;
        }

        let val: Value = match serde_json::from_str(line_trimmed) {
            Ok(v) => v,
            Err(e) => {
                debug!("Skipping malformed json line: {}", e);
                continue;
            }
        };

        let step_index = val.get("step_index").and_then(|v| v.as_u64()).unwrap_or(0);
        let source = val.get("source").and_then(|v| v.as_str()).unwrap_or("");
        let msg_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
        let timestamp = val
            .get("created_at")
            .and_then(|v| v.as_str())
            .unwrap_or(&created_at)
            .to_string();

        updated_at = timestamp.clone();
        if messages.is_empty() {
            created_at = timestamp.clone();
        }

        let content_str = val
            .get("content")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let model = val
            .get("model")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        if source == "USER_EXPLICIT" || msg_type == "USER_INPUT" {
            // Flush any pending tool calls before user input
            synthesize_interrupted_tools(&mut pending_tool_calls, &mut messages, &timestamp);

            let clean_content = clean_user_input(&content_str);
            messages.push(CanonicalMessage {
                id: format!("msg_{}", step_index),
                role: Role::User,
                content: clean_content,
                parts: Vec::new(),
                tool_calls: Vec::new(),
                tool_call_id: None,
                timestamp,
                provider_entry: None,
            });
        } else if msg_type == "PLANNER_RESPONSE" || source == "MODEL" {
            // Check for tool calls
            let mut calls = Vec::new();
            if let Some(tool_calls_arr) = val.get("tool_calls").and_then(|v| v.as_array()) {
                for (i, tc) in tool_calls_arr.iter().enumerate() {
                    let name = tc.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
                    let raw_args = tc.get("args").cloned().unwrap_or(Value::Null);
                    let args = parse_nested_json_arg(raw_args);
                    let call_id = format!("call_{}_{}", step_index, i);
                    pending_tool_calls.insert(call_id.clone(), name.to_string());
                    calls.push(ToolCall {
                        id: call_id,
                        name: name.to_string(),
                        arguments_json: args,
                        thought_signature: None,
                    });
                }
            }

            if !content_str.is_empty() || !calls.is_empty() {
                messages.push(CanonicalMessage {
                    id: format!("msg_{}", step_index),
                    role: Role::Assistant,
                    content: content_str,
                    parts: Vec::new(),
                    tool_calls: calls,
                    tool_call_id: None,
                    timestamp,
                    provider_entry: model,
                });
            }
        } else if msg_type == "TOOL_OUTPUT" || msg_type == "GENERIC" || source == "ENVIRONMENT" {
            // Tool result turn
            let matched_call_id = if let Some(first_key) = pending_tool_calls.keys().next().cloned() {
                pending_tool_calls.remove(&first_key);
                Some(first_key)
            } else {
                None
            };

            // If we found a tool result step
            if !content_str.is_empty() || matched_call_id.is_some() {
                messages.push(CanonicalMessage {
                    id: format!("msg_{}", step_index),
                    role: Role::Tool,
                    content: content_str,
                    parts: Vec::new(),
                    tool_calls: Vec::new(),
                    tool_call_id: matched_call_id.or_else(|| Some(format!("call_{}", step_index))),
                    timestamp,
                    provider_entry: None,
                });
            }
        }
    }

    // Synthesize tool results for any remaining orphaned tool calls
    synthesize_interrupted_tools(&mut pending_tool_calls, &mut messages, &updated_at);

    // Collect artifacts in brain dir
    let mut artifact_paths = Vec::new();
    collect_artifacts(&brain_dir, &mut artifact_paths);

    // Plan state extraction
    let summary = messages
        .iter()
        .find(|m| m.role == Role::User)
        .map(|m| m.content.lines().next().unwrap_or("").to_string());

    let (system_prompt, active_skills) = load_system_rules(workspace_root);

    Ok(CanonicalSession {
        session_id,
        source: SessionSource::AgyImport {
            original_path: Some(brain_dir.to_string_lossy().to_string()),
        },
        workspace_root: workspace_root.to_path_buf(),
        created_at,
        updated_at,
        system_prompt,
        active_skills,
        plan_state: PlanState {
            summary,
            checklist: Vec::new(),
            touched_files: Vec::new(),
            artifact_paths,
        },
        messages,
        provider_events: Vec::new(),
    })
}

fn resolve_brain_dir(session_id_or_path: &str) -> Result<PathBuf> {
    let direct = PathBuf::from(session_id_or_path);
    if direct.is_dir() {
        return Ok(direct);
    }

    if let Some(home) = dirs::home_dir() {
        let brain_candidate = home
            .join(".gemini")
            .join("antigravity")
            .join("brain")
            .join(session_id_or_path);
        if brain_candidate.is_dir() {
            return Ok(brain_candidate);
        }
    }

    Err(anyhow!(
        "Could not find agy session directory for '{}'",
        session_id_or_path
    ))
}

fn synthesize_interrupted_tools(
    pending: &mut HashMap<String, String>,
    messages: &mut Vec<CanonicalMessage>,
    timestamp: &str,
) {
    let ids: Vec<(String, String)> = pending.drain().collect();
    for (id, name) in ids {
        debug!("Synthesizing interrupted tool result for {} ({})", id, name);
        messages.push(CanonicalMessage {
            id: format!("synth_{}", id),
            role: Role::Tool,
            content: serde_json::json!({
                "status": "interrupted",
                "tool": name,
                "note": "imported from agy without tool execution output"
            })
            .to_string(),
            parts: Vec::new(),
            tool_calls: Vec::new(),
            tool_call_id: Some(id),
            timestamp: timestamp.to_string(),
            provider_entry: None,
        });
    }
}

fn parse_nested_json_arg(val: Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut new_map = serde_json::Map::new();
            for (k, v) in map {
                if let Value::String(s) = &v {
                    if let Ok(nested) = serde_json::from_str::<Value>(s) {
                        new_map.insert(k, nested);
                        continue;
                    }
                }
                new_map.insert(k, v);
            }
            Value::Object(new_map)
        }
        Value::String(s) => serde_json::from_str(&s).unwrap_or(Value::String(s)),
        other => other,
    }
}

fn clean_user_input(content: &str) -> String {
    let mut s = content;
    if let Some(start) = s.find("<USER_REQUEST>") {
        if let Some(end) = s.find("</USER_REQUEST>") {
            s = &s[start + "<USER_REQUEST>".len()..end];
        }
    }
    s.trim().to_string()
}

fn collect_artifacts(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                    if ext == "md" || ext == "json" || ext == "diff" || ext == "patch" {
                        out.push(path);
                    }
                }
            }
        }
    }
}
