# local-first routing contract (dec 16 2026)

oz decisions dec 16 2026: local-first routing unless otherwise
configured. decision model parked for down the line (16:32 cst):
casu-deck auto-picks a cloud model, or calls 343-harness and lets
harness autopick as it already does. no caller-class axis
(decision/chat/tool) is built; when unparked, decision class =
harness routing to a chosen local model, no separate component.

## request contract

`POST /v1/chat/completions` (openai-compatible), headers:

- `x-harness-client: <caller>` — accounting caller label
  (e.g. `casu-deck`, `tcpbot`). local-model ledger rows are
  zero-cost with this label.
- `x-harness-user: <user>` — accounting user label.
- `x-harness-routing: local-first|cloud-first` — per-request
  override. precedence: header > `[routing.caller_local_first]`
  per-caller config > global `ollama_first` (default true).
  cloud-first demotes local to fallback-only.

## tool guard

requests carrying tools only land on tool-capable models:
per-model capability from pool `tool_capable_models` override, else
seeded family table for ollama entries, entry `supports_tools` for
cloud. unknown local models are never assumed tool-capable; a local
entry with no tool-capable model negotiated is skipped to cloud.

## local autopick order + timeout (dec 16 2026, oz tap 17:16 cst)

local autopick is ranked, not `/api/tags` order. pool entry fields:

- `preferred_models = [...]` — autopick preference order (id
  prefixes). eligible models sort by rank before cost; unlisted
  rank after listed, stable. live order: `lfm2` (plain completion,
  0.9s warm), `liquid-lfm`, `llama3.1:8b` — tool order by timed
  probe dec 16: liquid-lfm tool call 2.4s vs llama3.1:8b 11.8s
  (generation ~12.5 vs ~4 tok/s). tool requests filter to
  tool-capable first, so lfm2 never serves tools.
- `explicit_only_models = ["phi4-mini"]` — never autopicked
  (completion or tool); reachable only when the caller names the
  model or config pins it. cpu reasoning model, >120s completions.
- `timeout_secs` — autopick request timeout, default 25 on
  ollama entries. total deadline across `/api/chat` +
  `/api/generate` fallback; timeout is a failover error, pool
  cascades to cloud at 25s instead of 120s. no generate retry
  after a timeout.
- `explicit_timeout_secs` — explicit-model timeout, default 120.
  naming phi4-mini deliberately gets reasoning time.

no tool-capable model on an entry = entry skipped for tool
requests (never a non-tool model).

## local leg

local-ollama is oz's laptop ollama over tailscale (magicdns name,
renumber-proof). liveness: `/api/tags` probe, 2s connect timeout,
cached 60s up / 30s down. down = entry skipped, cloud cascade
unaffected. up = live pool entry, not a special case.

providers.toml (box config, gitignored):

```toml
[routing]
ollama_first = true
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
preferred_models = ["lfm2", "liquid-lfm", "llama3.1:8b"]
explicit_only_models = ["phi4-mini"]
timeout_secs = 25
explicit_timeout_secs = 120
priority = 5

[local_classifier]
enabled = true
base_url = "http://<lenovo-magicdns>:11434"
model = ""
purpose = "intent_routing"
```
