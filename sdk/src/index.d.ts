// types for the 343-harness js client sdk.

export type EnvelopeState = "ok" | "empty" | "partial";

export interface Envelope<T> {
  state: EnvelopeState;
  source: string;
  fetched_at: string;
  data: T;
}

export class HarnessError extends Error {
  kind: "unavailable" | "http" | "bad-request";
  status: number | null;
  body: unknown;
  source: string | null;
}

export interface HarnessClientOptions {
  baseUrl?: string;
  token?: string | null;
  clientName?: string;
  user?: string | null;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

export interface ModelEntry {
  id: string;
  object: "model";
  created: number;
  owned_by: string;
  protocol: string;
  context_length: number | null;
  supports_tools: boolean;
  supports_vision: boolean;
  pricing: { input_per_1m_usd: number | null; output_per_1m_usd: number | null; source: string };
}

export interface ChatMessage { role: string; content: unknown; [k: string]: unknown }

export interface ArchiveWindowMeta {
  window_id: string; session_id: string; rotated_at: string;
  tier: "public" | "internal" | "private"; summary: string;
  turn_start: number; turn_end: number; message_count: number;
  byte_len: number; chunk_count: number; drill_down: string;
}

export interface ArchiveWindow extends Omit<ArchiveWindowMeta, "drill_down"> {
  messages_json: string;
}

export interface ArchiveChunkHit {
  window_id: string; pair_id: string; sub_index: number;
  turn_start: number; turn_end: number;
  tier: "public" | "internal" | "private";
  drill_down: string; text: string;
}

export interface HarnessClient {
  baseUrl: string;
  health(): Promise<Envelope<Record<string, unknown>>>;
  models(): Promise<Envelope<ModelEntry[]>>;
  chat(opts: { model?: string; messages: ChatMessage[]; tools?: unknown[];
               routing?: "local-first" | "cloud-first"; user?: string }):
    Promise<Envelope<Record<string, unknown>> & { provider: string | null; served_model: string | null }>;
  embeddings(opts: { input: string | string[]; model?: string; role?: "document" | "query" }):
    Promise<Envelope<Record<string, unknown>>>;
  rerank(opts: { query: string; documents: string[]; model?: string }):
    Promise<Envelope<Record<string, unknown>>>;
  usage(opts?: { period?: "daily" | "monthly" | "all-time"; provider?: string }):
    Promise<Envelope<Record<string, unknown>>>;
  quota(): Promise<Envelope<unknown[]>>;
  quotaAction(opts: { provider: string; action: "pause" | "resume" | "reset" | "set_quota";
                      quotaType?: string; limit?: number }):
    Promise<Envelope<Record<string, unknown>>>;
  sessions(opts?: { workspace?: string }): Promise<Envelope<Record<string, unknown>>>;
  agentTurn(opts: { sessionId: string; prompt: string }): Promise<Envelope<Record<string, unknown>>>;
  agentApprove(opts: { turnId: string; decision: "approve" | "always" | "deny" }):
    Promise<Envelope<Record<string, unknown>>>;
  agentCancel(opts: { turnId: string }): Promise<Envelope<Record<string, unknown>>>;
  archive: {
    listWindows(sessionId: string):
      Promise<Envelope<{ windows: ArchiveWindowMeta[]; partial_reason: string }>>;
    readWindow(windowId: string): Promise<Envelope<ArchiveWindow | { error: string }>>;
    searchTag(value: string, opts?: { kind?: string }):
      Promise<Envelope<{ hits: ArchiveChunkHit[]; layer: string }>>;
    reconcile(sessionId: string):
      Promise<Envelope<{ session_id: string; windows: number; messages: number; bytes: number }>>;
    forget(needle: string):
      Promise<Envelope<{ removed: { windows: number; chunks: number; tags: number }; note: string }>>;
  };
}

export function createHarnessClient(opts?: HarnessClientOptions): HarnessClient;
export default createHarnessClient;
