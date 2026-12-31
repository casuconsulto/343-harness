# 343-harness js sdk

typed bun/javascript client over the harness http api. shape
settled by oz 2026-12-31: sdk over http, `casu harness` verb on
top; js plugin host inside rust eventually.

```js
import { createHarnessClient } from "@casuconsulto/343-harness-sdk";
const harness = createHarnessClient(); // HARNESS_URL / HARNESS_TOKEN env
const models = await harness.models();          // envelope
const hits = await harness.archive.searchTag("casu", { kind: "proper_noun" });
const window = await harness.archive.readWindow(hits.data.hits[0].window_id);
```

every call returns `{ state, source, fetched_at, data }` with
state `ok | empty | partial` (partial names its reason);
unavailable throws `HarnessError` kind `unavailable`, distinct
from empty. surface verified against
`crates/harness-cli/src/server.rs`: health, models, chat,
embeddings, rerank, usage, quota(+action), sessions, agent
turn/approve/cancel, archive windows/window/search/reconcile/
forget. no tasks/runs endpoints exist. embeddings/rerank are
served by the deployed harness-accounting-finish lineage, not
yet by main's server.rs (2026-12-31); those methods 404
against a main-built harness until capability endpoints land.
