import { BackendError, BackendNotConfiguredError } from "../errors.js";
import type { KeyedBackendConfig } from "../config.js";
import type { BackendHit, BackendType } from "../types.js";

export type Env = Readonly<Record<string, string | undefined>>;

export type FetchFn = (input: string | URL, init?: RequestInit) => Promise<Response>;

/** What a backend may need from its surroundings. Everything is injectable so tests never touch the network. */
export interface BackendDeps {
  /** Environment consulted for API keys. Defaults to `process.env`. */
  env?: Env;
  /** HTTP implementation. Defaults to the global `fetch`. */
  fetchFn?: FetchFn;
  /** Overrides the backend's `timeout_ms`. */
  timeoutMs?: number;
}

export interface JsonRequest {
  /** Human-readable backend name for error messages. */
  backend: string;
  method: "GET" | "POST";
  headers?: Record<string, string>;
  body?: string;
  timeoutMs: number;
}

// A search response larger than this is not something we asked for.
const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

function defaultFetchFn(): FetchFn {
  const candidate = (globalThis as { fetch?: FetchFn }).fetch;
  if (!candidate) {
    throw new BackendNotConfiguredError("this Node.js runtime has no global fetch; Node.js 20 or newer is required");
  }
  return candidate;
}

async function readTextBounded(response: Response, maxBytes: number): Promise<string> {
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new RangeError("response too large");
  }
  const reader = response.body?.getReader();
  if (!reader) {
    return "";
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new RangeError("response too large");
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/**
 * Performs one JSON request against an official HTTP API.
 *
 * Fail-closed by construction: redirects are never followed (credentials must not travel
 * to another host), the response is size-bounded, the call is time-bounded, and every
 * failure surfaces as a `BackendError` that carries neither credentials nor the query.
 */
export async function fetchJson(url: URL, request: JsonRequest, deps: BackendDeps): Promise<unknown> {
  const fetchFn = deps.fetchFn ?? defaultFetchFn();
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, request.timeoutMs);

  let response: Response;
  try {
    response = await fetchFn(url, {
      method: request.method,
      headers: { accept: "application/json", ...request.headers },
      body: request.body,
      redirect: "error",
      signal: controller.signal,
    });
  } catch (err) {
    if (timedOut) {
      throw new BackendError(`${request.backend} request timed out after ${request.timeoutMs} ms`, undefined, { cause: err });
    }
    throw new BackendError(`${request.backend} request failed: ${err instanceof Error ? err.message : String(err)}`, undefined, {
      cause: err,
    });
  } finally {
    clearTimeout(timer);
  }

  if (!response.ok) {
    throw new BackendError(`${request.backend} responded with HTTP ${response.status}`, response.status);
  }

  let text: string;
  try {
    text = await readTextBounded(response, MAX_RESPONSE_BYTES);
  } catch (err) {
    if (err instanceof RangeError) {
      throw new BackendError(`${request.backend} response exceeded ${MAX_RESPONSE_BYTES} bytes`, response.status, { cause: err });
    }
    throw new BackendError(`${request.backend} response could not be read`, response.status, { cause: err });
  }

  try {
    return JSON.parse(text);
  } catch (err) {
    throw new BackendError(`${request.backend} returned a response that is not valid JSON`, response.status, { cause: err });
  }
}

/** Reads the backend's API key from the named environment variable, or from configuration as a fallback. */
export function resolveApiKey(config: KeyedBackendConfig, backend: BackendType, deps: BackendDeps): string {
  const env = deps.env ?? process.env;
  const key = env[config.apiKeyEnv] ?? config.apiKey;
  if (!key || key.trim().length === 0) {
    throw new BackendNotConfiguredError(
      `${backend} backend has no API key: set ${config.apiKeyEnv} in the environment (or backends.${backend}.api_key)`,
    );
  }
  return key;
}

export function asRecord(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

export function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

export function asString(value: unknown): string {
  return typeof value === "string" ? value : "";
}

export function isHttpUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return (url.protocol === "http:" || url.protocol === "https:") && url.username.length === 0 && url.password.length === 0;
  } catch {
    return false;
  }
}

/**
 * Turns raw vendor items into hits: the mapper returns null for anything unusable,
 * non-http(s) and repeated URLs are dropped, and at most `limit` hits remain.
 */
export function collectHits(
  items: readonly unknown[],
  limit: number,
  map: (item: Record<string, unknown>) => BackendHit | null,
): BackendHit[] {
  const hits: BackendHit[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    if (hits.length >= limit) {
      break;
    }
    const hit = map(asRecord(item));
    if (!hit || seen.has(hit.url) || !isHttpUrl(hit.url)) {
      continue;
    }
    seen.add(hit.url);
    hits.push(hit);
  }
  return hits;
}
