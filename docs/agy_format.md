# Antigravity (`agy`) Format & Discovery on Windows

Empirically documented on Windows 11 for Google Antigravity (`agy`).

## 1. Directory Structure

### Global State (`%USERPROFILE%\.gemini\antigravity`)
* **`conversations/<conversation_id>.db`**: SQLite database storing internal conversation events and state. Accompanied by `.db-wal` and `.db-shm` journals.
* **`conversation_summaries.db`**: SQLite database summarizing conversations, titles, timestamps, and workspace associations.
* **`brain/<conversation_id>/`**:
  * Root level: user and agent markdown artifacts, scratch files, and intermediate outputs.
  * `.system_generated/logs/transcript.jsonl`: Compact line-delimited JSON stream of interaction steps. Truncated fields (such as long file contents) are marked with `"truncated_fields": ["content"]`.
  * `.system_generated/logs/transcript_full.jsonl`: Full, non-truncated JSON Lines stream matching `transcript.jsonl` line-for-line.
  * `.system_generated/steps/<step_index>/output.txt`: Raw stdout/stderr outputs for tool executions at specific steps.
* **`builtin/skills/<skill_name>/SKILL.md`**: Built-in agent skills with YAML frontmatter.

### Global Configuration & Rules (`%USERPROFILE%\.gemini`)
* `GEMINI.md`: Global user rules, personality, or custom instructions.
* `config/mcp_config.json`: Global MCP server configurations.

### Workspace-Level State
* `<workspace>/AGENTS.md`: Workspace-specific rules, architectural patterns, and project conventions.
* `<workspace>/.agents/mcp_config.json` or `.gemini/mcp_config.json`: Workspace MCP server overrides.
* `<workspace>/task_plan.md`, `findings.md`, `progress.md`: Standard markdown coordination artifacts.

---

## 2. Transcript JSON Lines Schema (`transcript.jsonl` / `transcript_full.jsonl`)

Each line is a single UTF-8 JSON object representing a conversation turn:

```json
{
  "step_index": 1,
  "source": "MODEL",
  "type": "PLANNER_RESPONSE",
  "status": "DONE",
  "created_at": "2026-11-30T01:24:39Z",
  "model": "acme-chat-x",
  "input_tokens": 13752,
  "cache_read_tokens": 0,
  "output_tokens": 119,
  "content": "Optional thought or response text",
  "tool_calls": [
    {
      "name": "read_file",
      "args": {
        "Path": "\"g:\\\\My Drive\\\\...\\\\file.txt\""
      }
    }
  ],
  "truncated_fields": ["content"]
}
```

### Turn Types & Role Mapping
1. `"type": "USER_INPUT"` / `"source": "USER_EXPLICIT"`:
   * Maps to `Role::User`.
   * May contain `<USER_REQUEST>`, `<ADDITIONAL_METADATA>`, or `<USER_SETTINGS_CHANGE>` tags.
2. `"type": "PLANNER_RESPONSE"` / `"source": "MODEL"`:
   * Maps to `Role::Assistant`.
   * May contain thoughts, direct text in `content`, and one or more `tool_calls`.
3. `"type": "GENERIC"` or tool result steps:
   * Maps to `Role::Tool` / `tool_output`.
   * Corresponds to the tool call executed in the preceding assistant step.

### Parsing Edge Cases
* **Escaped String vs Object in `args`**: Some tool arguments in `transcript.jsonl` have escaped JSON strings (e.g. `"\"path\""` or serialized JSON). Parsers must inspect `Value::String` and attempt secondary JSON deserialization, falling back to raw string.
* **Truncation Fallback**: When `truncated_fields` contains `"content"`, the importer checks the identical line index in `transcript_full.jsonl` or `.system_generated/steps/<step_index>/output.txt`.
* **Orphaned / Unpaired Tool Calls**: If a session was abruptly terminated in the GUI, a assistant turn with `tool_calls` may not have a corresponding tool result. Canonical import must inject a synthetic tool response (`status: interrupted`) to satisfy strict API provider validators.
