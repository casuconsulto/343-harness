# views — shell + base chat (slice 3 frontend)

only shell + base conversational component ship (§9.3). terminal /
office / editor are generated proof instances in `../fixtures/*.lines`,
never embedded, never pre-registered.

```
views/
  shell/   shell.html/.js/.css — authenticated shell
  chat/    chat.html/.js/.css + manifest.json — base bundle, registry shape
  shared/  fold.js (pure fold + presence), vocabulary.js (catalog,
           intents, component-lines generation format)
  tests/   node --test views/tests/*.test.js
```

## how shell and chat communicate

the frame is `sandbox="allow-scripts"` (opaque origin) holding a
blob document the shell fetched from
`/views/{view_id}/bundle?format=html` with the session token
(a frame navigation could not carry the credential; tokens
never ride in urls). it never fetches, never holds a token,
never touches storage. the shell holds the operator token (memory
only) and the minted view session, owns the snapshot+SSE fold, and
bridges by postMessage, authenticated by `event.source` identity:

shell → frame

- `harness.state` — full snapshot (fold `toSnapshot`), presence,
  `read_only`/`preview`/`demo` flags, shell-stored `view_state`,
  and `model_sections` (+ state/detail) for the model selector:
  the shell fetches `GET /api/models/grouped` with the view
  session (read capability) and passes provider-family sections
  down; a fetch failure degrades the selector by name
- `harness.event` — one kernel event; frame folds it with the same
  `fold.js`; a seq gap makes the frame ask for state
- `harness.patch` — fetched bundle html + seq + pending approval ids
- `harness.command_result` — intent outcome, incl. refusals

frame → shell

- `harness.ready`, `harness.heartbeat` (seq + rendered approval ids;
  shell watchdog labels a silent frame frozen, offers reload-to-pin)
- `harness.intent` — typed intent (§6.8) with idempotency key
  (sent as the `Idempotency-Key` header; command bodies are
  closed shapes); the shell maps it to the command api with the
  view session token, registry intents (describe/propose/pin/
  rollback/promote=pin) with the operator token. waive is
  `/api/tasks/{task}/processes/{process}/waive` (task_id
  required, shell derives it from its fold as fallback).
  `task.create` may carry `provider` (family) + `model` from the
  model selector; the shell maps the pair to
  `routing: {provider, model}` on `POST /api/tasks` (absent =
  auto pool routing; a model without its family is refused by
  vocabulary validation).
  `attachment.add` and riding attachments are refused by name
  (`attachments_unsupported` — no attachment route in
  contract v1), never silently dropped.
  preview frames: all mutating intents inert. replay: refused.
- `harness.view_state` — shell persists to its own origin
  localStorage keyed `harness.view_state.<view_id>` (§7)
- `harness.patch_applied` / `harness.patch_rejected` — chat applies
  structure/skin patches in place (draft, approval selections,
  scroll, fold untouched) and acks with approval ids; rejection
  makes the shell swap the frame document and re-send the retained
  fold. either path reports seq continuity + approval identity.

## serving (integrated)

- `GET /views`, `/views/{view_id}`, `/views/shell` serve the
  embedded shell document; `/views/shell/*`, `/views/chat/*`,
  `/views/shared/*` serve the embedded asset files under a
  strict csp (secret-free; view sessions are refused). bundle
  and versioned paths under a reserved name (`chat`/`shell`/
  `shared`) delegate to the registry handlers.
- `GET /views/{view_id}/bundle[?version=N]` bundle json;
  `?format=html` the entry document. the shipped chat bundle
  is a single self-contained `index.html` (chat css/js +
  shared fold/vocabulary inlined, asset refs stripped);
  manifest/components derive from `chat/manifest.json` +
  structure lines, narrowed to the kernel manifest shape.
- `POST /api/views/{id}/session` -> `{token, session_id,
  view_id, version, capabilities, operator, expires_at_ms,
  contract_version}`; `GET /api/views/snapshot[?seq=N]` (seq =
  replay fold to exactly N); `GET
  /api/events/stream?after_seq=N&token=<view session>` (SSE,
  query token on sse routes only); `GET
  /api/events?after_seq=N&until_seq=M` whole range (N, M].
- commands as mapped in `shell.js` `intentToRequest`
- csp per §6.5; bundles contain no external urls/fonts (test-enforced)

## local demo (no daemon)

serve `crates/harness-cli/ui/` as document root, open
`/views/shell/shell.html?demo=1` — labeled sample snapshot, intents
logged in the shell, never sent. `?seq=N` is replay (read-only
banner, commands refused). static export downloads a standalone
html (snapshot + inlined bundle) that renders with no daemon.

tests: `node --test crates/harness-cli/ui/views/tests/*.test.js`
