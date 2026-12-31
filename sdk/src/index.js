// typed client for the 343-harness http api (bun/javascript).
//
// every call resolves to an envelope, never bare data:
//   { state: "ok"|"empty"|"partial", source, fetched_at, data }
// empty (searched, nothing there), partial (metadata-only or
// truncated surface, reason named), and unavailable (thrown
// HarnessError, kind "unavailable") are three distinct answers.
// http errors throw HarnessError kind "http" with status + body.
//
// surface verified against crates/harness-cli/src/server.rs
// 2026-12-31: /health /v1/models /v1/chat/completions
// /v1/embeddings /v1/rerank /usage /quota /quota/action
// /api/sessions /api/agent/turn|approve|cancel and
// /api/archive/windows|window|search|reconcile|forget.
// there are no tasks/runs endpoints; not invented.
// note (2026-12-31 cherry-pick onto main): /v1/embeddings and
// /v1/rerank exist on the deployed harness-accounting-finish
// lineage, not yet on main's server.rs; those two methods
// throw http 404 against a main-built harness until the
// capability endpoints land on main.

export class HarnessError extends Error {
  constructor(kind, message, { status = null, body = null, source = null } = {}) {
    super(message);
    this.name = "HarnessError";
    this.kind = kind; // "unavailable" | "http" | "bad-request"
    this.status = status;
    this.body = body;
    this.source = source;
  }
}

const trimSlash = (s) => String(s).replace(/\/+$/, "");

export function createHarnessClient({
  baseUrl = process.env.HARNESS_URL || "http://127.0.0.1:8085",
  token = process.env.HARNESS_TOKEN || null,
  clientName = "js-sdk",
  user = null,
  fetchImpl = globalThis.fetch,
  timeoutMs = 180_000,
} = {}) {
  const base = trimSlash(baseUrl);
  const source = `343-harness at ${base}`;

  async function request(path, { method = "GET", body = null, headers = {} } = {}) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    let resp;
    try {
      resp = await fetchImpl(`${base}${path}`, {
        method,
        signal: ctrl.signal,
        headers: {
          ...(body ? { "content-type": "application/json" } : {}),
          ...(token ? { authorization: `Bearer ${token}` } : {}),
          "x-harness-client": clientName,
          ...(user ? { "x-harness-user": user } : {}),
          ...headers,
        },
        ...(body ? { body: JSON.stringify(body) } : {}),
      });
    } catch (e) {
      throw new HarnessError("unavailable",
        `harness unavailable at ${base}${path}: ${e.name === "AbortError" ? `timeout after ${timeoutMs}ms` : e.message}`,
        { source });
    } finally {
      clearTimeout(timer);
    }
    const text = await resp.text();
    let parsed = null;
    try { parsed = text ? JSON.parse(text) : null; } catch { /* non-json body kept raw */ }
    if (resp.status === 503) {
      throw new HarnessError("unavailable",
        parsed?.data?.error || parsed?.error || `harness surface unavailable (${path})`,
        { status: 503, body: parsed ?? text, source: parsed?.source || source });
    }
    if (!resp.ok) {
      throw new HarnessError(resp.status === 400 ? "bad-request" : "http",
        parsed?.error?.message || parsed?.error || `http ${resp.status} on ${path}`,
        { status: resp.status, body: parsed ?? text, source });
    }
    return { parsed, headers: resp.headers };
  }

  const envelope = (state, data, extra = {}) => ({
    state, source, fetched_at: new Date().toISOString(), data, ...extra,
  });

  // archive endpoints already return the envelope server-side;
  // pass it through, filling source/freshness if absent.
  const passEnvelope = (parsed) => ({
    state: parsed.state || "ok",
    source: parsed.source || source,
    fetched_at: parsed.fetched_at || new Date().toISOString(),
    data: parsed.data,
  });

  return {
    baseUrl: base,

    async health() {
      const { parsed } = await request("/health");
      return envelope(parsed?.status === "ok" ? "ok" : "partial", parsed);
    },

    async models() {
      const { parsed } = await request("/v1/models");
      const data = parsed?.data ?? [];
      return envelope(data.length ? "ok" : "empty", data);
    },

    async chat({ model = null, messages, tools = null, routing = null, user: bodyUser = null } = {}) {
      if (!Array.isArray(messages) || !messages.length)
        throw new HarnessError("bad-request", "chat requires a non-empty messages array", { source });
      const { parsed, headers } = await request("/v1/chat/completions", {
        method: "POST",
        body: { ...(model ? { model } : {}), messages,
                ...(tools ? { tools } : {}), ...(bodyUser ? { user: bodyUser } : {}) },
        headers: routing ? { "x-harness-routing": routing } : {},
      });
      return envelope("ok", parsed, {
        provider: headers.get("x-harness-provider") || null,
        served_model: headers.get("x-harness-model") || parsed?.model || null,
      });
    },

    async embeddings({ input, model = null, role = null } = {}) {
      const { parsed } = await request("/v1/embeddings", {
        method: "POST", body: { input, ...(model ? { model } : {}), ...(role ? { role } : {}) },
      });
      return envelope(parsed?.data?.length ? "ok" : "empty", parsed);
    },

    async rerank({ query, documents, model = null } = {}) {
      const { parsed } = await request("/v1/rerank", {
        method: "POST", body: { query, documents, ...(model ? { model } : {}) },
      });
      return envelope(parsed?.results?.length ? "ok" : "empty", parsed);
    },

    async usage({ period = null, provider = null } = {}) {
      const q = new URLSearchParams();
      if (period) q.set("period", period);
      if (provider) q.set("provider", provider);
      const { parsed } = await request(`/usage${q.size ? `?${q}` : ""}`);
      return envelope("ok", parsed);
    },

    async quota() {
      const { parsed } = await request("/quota");
      return envelope(parsed?.quotas?.length ? "ok" : "empty", parsed?.quotas ?? []);
    },

    async quotaAction({ provider, action, quotaType = null, limit = null } = {}) {
      const { parsed } = await request("/quota/action", {
        method: "POST",
        body: { provider, action, ...(quotaType ? { quota_type: quotaType } : {}),
                ...(limit != null ? { limit } : {}) },
      });
      return envelope(parsed?.ok ? "ok" : "partial", parsed);
    },

    async sessions({ workspace = null } = {}) {
      const q = workspace ? `?workspace=${encodeURIComponent(workspace)}` : "";
      const { parsed } = await request(`/api/sessions${q}`);
      return envelope(parsed?.sessions?.length ? "ok" : "empty", parsed);
    },

    // approvals surface that exists: agent turn control.
    // (no tasks/runs endpoints on this branch.)
    async agentTurn({ sessionId, prompt } = {}) {
      const { parsed } = await request("/api/agent/turn", {
        method: "POST", body: { session_id: sessionId, prompt },
      });
      return envelope("ok", parsed);
    },
    async agentApprove({ turnId, decision } = {}) {
      const { parsed } = await request("/api/agent/approve", {
        method: "POST", body: { turn_id: turnId, decision },
      });
      return envelope(parsed?.ok ? "ok" : "partial", parsed);
    },
    async agentCancel({ turnId } = {}) {
      const { parsed } = await request("/api/agent/cancel", {
        method: "POST", body: { turn_id: turnId },
      });
      return envelope(parsed?.ok ? "ok" : "partial", parsed);
    },

    archive: {
      async listWindows(sessionId) {
        const { parsed } = await request(
          `/api/archive/windows?session_id=${encodeURIComponent(sessionId)}`);
        return passEnvelope(parsed);
      },
      async readWindow(windowId) {
        try {
          const { parsed } = await request(
            `/api/archive/window?window_id=${encodeURIComponent(windowId)}`);
          return passEnvelope(parsed);
        } catch (e) {
          // 404 here is a searched-and-empty answer, not a failure.
          if (e instanceof HarnessError && e.status === 404 && e.body?.state === "empty")
            return passEnvelope(e.body);
          throw e;
        }
      },
      async searchTag(value, { kind = null } = {}) {
        const q = new URLSearchParams({ value });
        if (kind) q.set("kind", kind);
        const { parsed } = await request(`/api/archive/search?${q}`);
        return passEnvelope(parsed);
      },
      async reconcile(sessionId) {
        const { parsed } = await request(
          `/api/archive/reconcile?session_id=${encodeURIComponent(sessionId)}`);
        return passEnvelope(parsed);
      },
      async forget(needle) {
        const { parsed } = await request("/api/archive/forget", {
          method: "POST", body: { needle },
        });
        return passEnvelope(parsed);
      },
    },
  };
}

export default createHarnessClient;
