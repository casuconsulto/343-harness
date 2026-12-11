use agy_session::models::{CanonicalMessage, Role, SessionSource};
use agy_session::{import_agy_session, save_session, load_session};
use std::fs::{create_dir_all, File};
use std::io::Write;

#[test]
fn test_import_with_interrupted_tool_repair() {
    let temp_dir = std::env::temp_dir().join(format!("test_agy_{}", uuid::Uuid::new_v4()));
    let brain_dir = temp_dir.join("brain").join("test-sess-1");
    let logs_dir = brain_dir.join(".system_generated").join("logs");
    create_dir_all(&logs_dir).unwrap();

    let transcript_content = r#"{"step_index":0,"source":"USER_EXPLICIT","type":"USER_INPUT","status":"DONE","created_at":"2026-11-30T00:00:00Z","content":"<USER_REQUEST>\nfix the bug in main.rs\n</USER_REQUEST>"}
{"step_index":1,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":"2026-11-30T00:00:01Z","model":"acme-chat-x","content":"I will inspect the file","tool_calls":[{"name":"read_file","args":{"Path":"src/main.rs"}}]}
"#;

    let transcript_path = logs_dir.join("transcript.jsonl");
    let mut f = File::create(&transcript_path).unwrap();
    f.write_all(transcript_content.as_bytes()).unwrap();

    let ws_dir = temp_dir.join("workspace");
    create_dir_all(&ws_dir).unwrap();

    let session = import_agy_session(brain_dir.to_str().unwrap(), &ws_dir).unwrap();

    assert_eq!(session.session_id, "test-sess-1");
    assert_eq!(session.messages.len(), 3); // User, Assistant, Synthesized Tool!

    let last_msg = &session.messages[2];
    assert_eq!(last_msg.role, Role::Tool);
    assert_eq!(last_msg.tool_call_id, Some("call_1_0".to_string()));
    assert!(last_msg.content.contains("interrupted"));

    // Save and load
    let saved_path = save_session(&session).unwrap();
    assert!(saved_path.exists());

    let loaded = load_session(&ws_dir, "test-sess-1").unwrap();
    assert_eq!(loaded.messages.len(), 3);

    // Clean up
    let _ = std::fs::remove_dir_all(&temp_dir);
}
