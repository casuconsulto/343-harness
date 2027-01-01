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

## concurrent router (slice 0, dec 19 2026)

routing is a cloneable `RouterService`; there is no global router lock
across turns or provider calls. provider calls run concurrently under
global priority admission (interactive > dev > background, with aging),
per-entry and per-key limits, and quota reservations that include
active reservations. a busy or quota-reserved candidate never blocks a
request that another candidate can serve.

config additions (all optional, backwards-compatible defaults):

```toml
[routing.concurrency]
global = 16
per_entry = 4
per_key = 2
queue_timeout_secs = 120

[[pool]]
name = "example"
protocol = "openai" # openai | anthropic | gemini | ollama
capability_tier = "standard" # weak | standard | strong
max_concurrent = 4
max_concurrent_per_key = 2

[[pool.model_tiers]]
prefix = "big-"
tier = "strong"
```

- ollama entries default to `capability_tier = "weak"` and
  `max_concurrent = 1`; cloud entries default to standard tier.
- legacy openai-compatible protocol aliases (`groq`, `openrouter`,
  `mistral`, `cerebras`, `cohere`, `nvidia`, `cloudflare`, any case)
  are normalized to `openai` at startup with a warning, matching the
  parent router's dispatch. true unknown protocols still fail at
  startup naming the entry and protocol; there is no silent fallthrough
  for anything else. new configs should set `protocol = "openai"`.
- provider/key health lives in the sqlite ledger db
  (`provider_health` / `key_health`). a legacy `state.json` is imported
  exactly once at startup — marker and import land in one transaction —
  and renamed to `state.json.migrated-<timestamp>` as cleanup. if the
  rename fails, the marker still prevents re-import from clobbering
  newer sqlite health. `harness status` is read-only and never imports.
- provider pins are per request/session. `POST /api/provider` now sets
  only the stateless `/v1/chat/completions` default and says so in its
  response (`scope: "stateless_chat"`); agent turns take an optional
  per-turn `provider`, and cli/tui `/provider` is local to that session.

## pricing population + error redaction (slice-1 review M3/M8)

- pinned-model pricing: a caller-pinned or config-pinned model
  with unknown pricing populates the negotiator model cache
  once when the request carries a cost cap, so capped requests
  price the model instead of rejecting every candidate. without
  a cap there is no pricing-only fetch. cached pricing/context/
  tool metadata honor the stale TTL (60m): older entries are
  treated as absent, never frozen forever.
- provider error text is redacted (known secrets + secret-shaped
  patterns) and capped at record time in the ledger error
  column and provider/key health `last_error`, on snapshot
  replay, in logs, and in 502 bodies. an auth error echoing the
  presented key does not persist or replay.
