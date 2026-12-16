# caller-class routing contract (dec 16 2026)

oz decisions dec 16 2026: local-first routing unless otherwise
configured; casu-deck may use local models as a decision/classifier
model rather than a full llm, unless the local model can tool-call.
the decision model is just 343-harness routing to a chosen local
model — no separate decision-model component or service.

## request contract

`POST /v1/chat/completions` (openai-compatible), headers:

- `x-harness-client: <caller>` — accounting caller label
  (e.g. `casu-deck`, `tcpbot`). local-model ledger rows are
  zero-cost with this label.
- `x-harness-user: <user>` — accounting user label.
- `x-harness-class: decision|chat|tool` — caller class. body field
  `harness_class` is the fallback; header wins; absent/invalid =
  `chat`. casu-deck prompt dispatch defaults to `decision`.
- `x-harness-routing: local-first|cloud-first` — per-request
  override. precedence: header > `[routing.caller_local_first]`
  per-caller config > global `ollama_first` (default true).

## class semantics

- `decision`: classifier-style prompting. local-first; on a local
  entry the configured `[routing] decision_model` is pinned unless
  the caller named a model. local down = cloud fallback.
- `chat`: ordinary completion, local-first unless overridden.
  cloud-first override demotes local to fallback-only.
- `tool`: requires tool calls. only tool-capable models eligible:
  per-model capability from pool `tool_capable_models` override, else
  seeded family table for ollama entries, entry `supports_tools` for
  cloud. local serves only if a tool-capable local model is up and
  negotiates; otherwise cloud. unknown local models are never
  assumed tool-capable.

## local leg

local-ollama is oz's laptop ollama over tailscale (magicdns name,
renumber-proof). liveness: `/api/tags` probe, 2s connect timeout,
cached 60s up / 30s down. down = entry skipped, cloud cascade
unaffected. up = live pool entry, not a special case.

providers.toml (box config, gitignored):

```toml
[routing]
ollama_first = true
decision_model = "<local model id>"   # optional
[routing.caller_local_first]
# tcpbot = false   # example per-caller cloud-first

[[pool]]
name = "local-ollama"
protocol = "ollama"
base_url = "http://<lenovo-magicdns>:11434"
model = ""
context_window = 32768
supports_tools = true
# tool_capable_models = ["llama3.1", "qwen2.5"]  # optional override
priority = 5

[local_classifier]
enabled = true
base_url = "http://<lenovo-magicdns>:11434"
model = ""
purpose = "intent_routing"
```
