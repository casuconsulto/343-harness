import { test, expect, beforeAll, afterAll } from "bun:test";
import { createHarnessClient, HarnessError } from "../src/index.js";

// fixture server mirroring server.rs shapes (verified 2026-12-31).
let server, client, lastAuth;
beforeAll(() => {
  server = Bun.serve({
    port: 0,
    fetch(req) {
      const url = new URL(req.url);
      lastAuth = req.headers.get("authorization");
      const json = (body, status = 200, headers = {}) =>
        new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
      if (url.pathname === "/health") return json({ status: "ok", service: "343-harness", providers: [] });
      if (url.pathname === "/v1/models") return json({ object: "list", data: [{ id: "m1", owned_by: "gemini" }] });
      if (url.pathname === "/v1/chat/completions")
        return json({ model: "m1", choices: [{ message: { role: "assistant", content: "hi" } }] },
          200, { "x-harness-provider": "gemini", "x-harness-model": "m1" });
      if (url.pathname === "/usage") return json({ period: "all-time", totals: { total_calls: 3 } });
      if (url.pathname === "/quota") return json({ quotas: [] });
      if (url.pathname === "/api/archive/windows")
        return json({ state: "partial", source: "fixture archive", fetched_at: "2026-12-31T00:00:00Z",
          data: { windows: [{ window_id: "w1" }], partial_reason: "metadata only" } });
      if (url.pathname === "/api/archive/window") {
        if (url.searchParams.get("window_id") === "w1")
          return json({ state: "ok", source: "fixture archive", fetched_at: "2026-12-31T00:00:00Z",
            data: { window_id: "w1", messages_json: "[]" } });
        return json({ state: "empty", source: "fixture archive", fetched_at: "2026-12-31T00:00:00Z",
          data: { error: "no archived window 'nope'" } }, 404);
      }
      if (url.pathname === "/api/archive/search")
        return json({ state: "empty", source: "fixture archive", fetched_at: "2026-12-31T00:00:00Z",
          data: { hits: [], layer: "tag-exact" } });
      if (url.pathname === "/api/archive/reconcile")
        return json({ state: "ok", source: "fixture archive", fetched_at: "2026-12-31T00:00:00Z",
          data: { session_id: "s1", windows: 1, messages: 4, bytes: 100 } });
      if (url.pathname === "/api/archive/forget")
        return json({ state: "ok", source: "fixture archive", fetched_at: "2026-12-31T00:00:00Z",
          data: { removed: { windows: 1, chunks: 2, tags: 3 }, note: "local only" } });
      return json({ error: "not found" }, 404);
    },
  });
  client = createHarnessClient({ baseUrl: `http://127.0.0.1:${server.port}`, token: "sekret" });
});
afterAll(() => server.stop(true));

test("health envelope names source and freshness", async () => {
  const r = await client.health();
  expect(r.state).toBe("ok");
  expect(r.source).toContain("343-harness at http://127.0.0.1:");
  expect(r.fetched_at).toBeTruthy();
});

test("models ok, quota empty is distinct from unavailable", async () => {
  expect((await client.models()).state).toBe("ok");
  const q = await client.quota();
  expect(q.state).toBe("empty");
  expect(q.data).toEqual([]);
});

test("chat carries provider headers and bearer token", async () => {
  const r = await client.chat({ messages: [{ role: "user", content: "hi" }] });
  expect(r.provider).toBe("gemini");
  expect(r.served_model).toBe("m1");
  expect(lastAuth).toBe("Bearer sekret");
});

test("archive list is partial with reason, search empty, read ok/empty", async () => {
  const list = await client.archive.listWindows("s1");
  expect(list.state).toBe("partial");
  expect(list.data.partial_reason).toContain("metadata");
  expect((await client.archive.searchTag("x")).state).toBe("empty");
  expect((await client.archive.readWindow("w1")).state).toBe("ok");
  const missing = await client.archive.readWindow("nope");
  expect(missing.state).toBe("empty");
  expect((await client.archive.reconcile("s1")).data.windows).toBe(1);
  expect((await client.archive.forget("x")).data.removed.windows).toBe(1);
});

test("unreachable harness throws unavailable, not empty", async () => {
  const dead = createHarnessClient({ baseUrl: "http://127.0.0.1:1", timeoutMs: 2000 });
  await expect(dead.health()).rejects.toMatchObject({ kind: "unavailable" });
});

test("http error throws with status", async () => {
  const c = createHarnessClient({
    baseUrl: `http://127.0.0.1:${server.port}`,
    fetchImpl: async () => new Response(JSON.stringify({ error: { message: "bad key" } }), { status: 401 }),
  });
  await expect(c.models()).rejects.toMatchObject({ kind: "http", status: 401 });
});

test("503 archive-disabled is unavailable kind", async () => {
  const c = createHarnessClient({
    baseUrl: "http://fixture",
    fetchImpl: async () => new Response(JSON.stringify(
      { state: "unavailable", source: "fixture", data: { error: "archive disabled" } }), { status: 503 }),
  });
  await expect(c.archive.searchTag("x")).rejects.toMatchObject({ kind: "unavailable", status: 503 });
});
