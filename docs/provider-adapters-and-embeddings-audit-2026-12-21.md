# provider adapters audit + embeddings capability design

provenance: oz 2026-12-21 16:20 cst — "see if we could benefit from
making adapters for different providers... embeddings is a cloud
inference thing and should be handled by the cloud inference harness."
audit + spec only; no implementation authorized by this document.

## current state (verified in code 2026-12-21)

- adapters: `crates/router/src/adapters/{gemini,openai,anthropic,ollama}.rs`
  behind one trait, `ProviderAdapter::complete(client, entry, api_key,
  session, tools) -> CompletionResponse`. chat-only. no embed, no
  rerank, no batch, no structured-output request field.
- core model: `CanonicalSession` (system prompt, messages with content
  parts, provider_events) + `ToolDefinition`. `CompletionResponse` is
  content + tool_calls + token counts + served_model + rate_limit.
  there is no core concept for: output schema, reasoning effort,
  cache hints, grounding, logprobs, temperature/max_tokens per request
  (adapters pick their own), embeddings, rerank scores.
- pool: `PoolEntry { name, protocol, base_url, api_key_env(s),
  extra_headers, account_id, model pin, context_window, supports_tools,
  tool_capable_models, preferred/explicit_only_models, timeouts,
  priority }`, protocol ∈ openai|anthropic|gemini|ollama|cloudflare.
  cloudflare rides the openai adapter with `{account_id}` templating.
- capabilities: `capabilities.rs` seeded modality table (image routed,
  audio extension point, tool_calls) — data, wire signal wins
  (openrouter architecture.modality). this is the pattern new
  capabilities should follow.
- pool live 2026-12-21: local-ollama, gemini ×9 keys (gemini-3..9
  added that day, dead 401 replaced), openrouter, groq, nvidia nim
  (40 rpm rate-limit free tier, no credits/daily cap), cloudflare,
  cohere. 15 entries, 736 models negotiated.

## per-provider unreachable features + benefit

benefit rated for oz workloads: agent runs (harness), casu rag
embeddings/retrieval, background batch-ish work (timings, sweeps).

### cohere — highest-value gap
- rerank: `POST api.cohere.com/v2/rerank`, rerank-v5.0-pro/fast,
  query+documents → relevance scores. no openai-compatible equivalent;
  unreachable today. benefit: **high** for casu rag — cross-encoder
  rerank of top-k is the standard precision step after embedding
  retrieval, and casu rag currently ranks by cosine + status/rationale
  weights only. trial limit ~10 req/min is enough for interactive
  search; not for bulk re-ranking.
- embed: `POST /v2/embed`, embed-v5.0-pro/fast, input_type
  search_document/search_query, output_dimension 256–2048, up to 96
  texts/call. benefit: **medium-high** — third contestant for the
  embedding a/b (casu kb/rag-embedding-ab.md), and unlike nvidia it
  answers today.
- chat extras (citations/grounding in command models): low.

### nvidia nim
- embed catalog models exist but do not answer on oz's key
  (2026-12-21 probes: four 404, nemotron-3.5-embed-8b degraded 400,
  nemotron-3.5-embed-1b timeout; retrieval-host shape also 404).
  benefit if/when live: **high** (40 rpm, no daily cap — a steady
  lane vs gemini quota buckets). activation gate stands.
- rerank models in catalog (nv-rerankqa family): same deployment
  doubt; probe before designing around. benefit medium.
- reasoning controls per model family (chat template kwargs,
  reasoning budget): medium for agent runs — nemotron default pin
  already answers ~1s; autopick timeouts came from model choice, not
  missing knobs.

### gemini (native adapter exists)
- already handled: thought_signature roundtrip, multimodal parts.
- unreachable: context caching (explicit cachedContents — agent runs
  re-send large system/tool context every step; root context hit
  263k tokens in slice 2+3 demo), google search grounding, native
  structured output (responseSchema), batch api (50% price, 24h —
  timings/sweeps), taskType on embeddings (casu rag currently sends
  no taskType; RETRIEVAL_DOCUMENT/QUERY is free quality).
- benefit: caching **high** for agent runs, structured output
  **medium**, batch **medium**, grounding low-medium.

### groq (openai adapter)
- reasoning_effort + reasoning_format (parsed/hidden/raw): medium —
  fast lane is groq's point; effort control keeps it fast.
- structured outputs strict json_schema (few models): medium.
- batch api 50% off, paid plans only: low (free tier).
- automatic prompt caching: already happens server-side, nothing to
  build; ledger could record cached tokens. low.
- no embeddings endpoint. logprobs unsupported upstream.

### openrouter (openai adapter)
- routing prefs (`provider.order/ignore`, data policy, quantizations),
  model fallback arrays, transforms: medium — free-model churn is
  real; prefs are how you stop landing on a bad host.
- usage accounting in response (`usage.include`): low-medium, ledger
  accuracy.
- embeddings endpoint exists for some models: low-medium, a/b fodder.

### cloudflare workers ai (openai adapter + account templating)
- embeddings models (@cf/baai/bge-*, embeddings endpoint shape differs
  from openai /embeddings): medium as a/b contestant, free neurons
  allowance.
- rerank model (@cf/baai/bge-reranker-base): medium, second rerank
  source behind cohere.
- everything else: openai shape is sufficient. dedicated adapter not
  justified; capability endpoints only.

### ollama (native adapter exists)
- embeddings `/api/embed` local: medium — offline/private lane, and
  lfm2-oz eval already local; a local embedder is the only
  zero-egress option for sensitive corpora.
- structured output `format` schema, think toggle: low-medium.

### anthropic (adapter exists, no pool entry currently)
- prompt caching cache_control, extended thinking budget, batch:
  high *if* a key ever lands; no entry today, do not build ahead.

## ranked recommendations

1. **embeddings capability in harness** (design below). moves casu
   rag off its private gemini path, one key pool/rotation/ledger for
   all inference, enables a/b + cohere/cloudflare/ollama contestants.
2. **rerank capability** (cohere first, cloudflare second) as sibling
   of embeddings — same adapter-boundary shape, casu rag client.
   biggest retrieval-quality lever available.
3. **core request options**: structured output schema + reasoning
   effort as core concepts, adapters translate or declare unsupported
   (capability table). unlocks gemini/groq/openrouter dialects without
   provider shapes in core.
4. **gemini context caching** for agent runs (adapter-internal,
   core hint = cacheable prefix boundary).
5. **openrouter routing prefs** via pool-entry config passthrough
   (config, not core).
6. batch apis: defer until a workload is actually batch-shaped and
   paid; free tiers exclude or throttle them anyway.
7. per-provider chat adapters beyond current four: **not justified**.
   nvidia/groq/cohere/cloudflare chat is fine through openai adapter;
   their value is in capability endpoints (embed/rerank), not chat
   dialects.

## embeddings capability design

### core contract
```rust
pub enum EmbedRole { Document, Query }
pub struct EmbedRequest {
    pub texts: Vec<String>,
    pub role: EmbedRole,
    pub dimensions: Option<usize>,   // adapter clamps/declares
    pub model: Option<String>,       // explicit pin, else negotiate
}
pub struct EmbedResponse {
    pub vectors: Vec<Vec<f32>>,
    pub model: String,               // served model, always recorded
    pub dimensions: usize,
    pub input_tokens: Option<usize>,
    pub rate_limit: Option<RateLimitSnapshot>,
}
#[async_trait]
pub trait EmbedAdapter: Send + Sync {
    async fn embed(&self, client, entry, api_key, req)
        -> Result<EmbedResponse, ProviderError>;
}
```
core worries: texts, role, dimensions, ordering guarantee (vectors
in request order), partial failure semantics (all-or-error per call;
slicing/partial-progress stays client-side, as casu rag does today).
adapters translate role: gemini taskType RETRIEVAL_DOCUMENT/QUERY,
cohere input_type search_document/search_query, nvidia input_type
passage/query, openai-shape: no role field (documented lossy).

### adapters
- gemini: batchEmbedContents 25/batch (proven shape from casu rag),
  outputDimensionality, key rotation across gemini-3..9 entries is a
  pool concern, not adapter.
- openai-compatible embed: POST {base}/embeddings — nvidia (gated),
  openrouter. groq: none, declare unsupported.
- cohere: POST /v2/embed (96/call), own adapter file, protocol
  "cohere" for embed/rerank while chat stays openai protocol — a pool
  entry gains `capabilities: [chat, embed, rerank]` instead of
  protocol implying everything.
- cloudflare: workers-ai embed shape behind account templating.
- ollama: POST /api/embed.

### pool/config
- `PoolEntry.capabilities: Vec<Capability>` (chat default for
  back-compat; embed/rerank opt-in per entry), embed model pin
  `embed_model`, rerank model pin likewise. negotiator lists embed
  models separately; capability table seeds known embed/rerank
  families, wire wins.
- routing: embed requests route only to embed-capable entries,
  priority + quota ledger shared with chat (same keys, same 429
  cooldowns — nvidia 40rpm is shared across chat+embed).
- http surface: `POST /v1/embeddings` (openai-shaped request/response
  plus `role` extension field) and `POST /v1/rerank`, so casu rag —
  and anything else — is a plain client. auth same as existing
  harness api.

### casu rag migration (no flag day)
1. harness ships embed endpoint, gemini adapter first, verified
   against casu rag's current vectors (same model/dims → cosine
   parity check on a sample).
2. casu rag `defaultEmbedder` gains harness-client mode
   (`CASU_EMBED_HARNESS_URL`), pool-file direct path stays as
   fallback. partial-progress/rotation semantics unchanged client-side.
3. shadow: hourly reindex embeds via harness, compare counts/status
   vs direct for a week; flip default; keep fallback one release.
4. a/b spec (casu kb/rag-embedding-ab.md) then runs *through* the
   harness: challenger = another pool entry, blind judging unchanged.
   nvidia activation gate unchanged — endpoint must answer
   passage+query twice, hours apart, before it is a contestant.
5. rerank: casu rag search gains optional rerank stage calling
   harness /v1/rerank (cohere), measured under same blind protocol
   before default-on.

### risks / non-goals
- vector-space identity: index metadata must record served model +
  dimensions per index (a/b spec already requires); harness must
  never silently substitute a different embed model mid-index —
  explicit pin or fail.
- no fusion ranking, no chunking changes, no local-lane mandate.
- keys stay in harness env/pool; casu rag stops holding gemini keys
  once migrated (pool file retired after shadow period).
