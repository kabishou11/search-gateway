import assert from "node:assert/strict";
import type { AuditSink } from "../src/audit/types.js";
import { MemoryAuditSink } from "../src/audit/sinks.js";
import { parseConfig, type GatewayConfig } from "../src/config.js";
import type { PageFetchOutcome, PageFetcher } from "../src/fetch/pageFetcher.js";
import { createGateway, type Gateway } from "../src/pipeline.js";
import type {
  BackendHit,
  BackendQuery,
  BackendType,
  FetchOutcome,
  FetchedPage,
  SearchBackend,
  SearchOutcome,
} from "../src/types.js";

export const FIXED_TIME = new Date("2026-11-30T12:00:00.000Z");

/** A clock that never moves, so timestamps in assertions are deterministic. */
export const fixedNow = (): Date => new Date(FIXED_TIME.getTime());

/** A backend that records every query it receives and returns canned hits. */
export class FakeBackend implements SearchBackend {
  readonly calls: BackendQuery[] = [];

  constructor(
    private readonly hits: BackendHit[] | ((query: BackendQuery) => BackendHit[]),
    readonly type: BackendType = "local",
  ) {}

  async search(query: BackendQuery): Promise<BackendHit[]> {
    this.calls.push(query);
    return typeof this.hits === "function" ? this.hits(query) : this.hits;
  }
}

/** A backend that always fails, standing in for an unreachable vendor. */
export class ThrowingBackend implements SearchBackend {
  constructor(
    private readonly error: Error,
    readonly type: BackendType = "local",
  ) {}

  async search(): Promise<BackendHit[]> {
    throw this.error;
  }
}

/** A page fetcher that records every URL and returns a canned outcome. */
export class FakeFetcher implements PageFetcher {
  readonly calls: string[] = [];

  constructor(private readonly outcome: PageFetchOutcome | ((url: string) => PageFetchOutcome)) {}

  async fetch(url: string): Promise<PageFetchOutcome> {
    this.calls.push(url);
    return typeof this.outcome === "function" ? this.outcome(url) : this.outcome;
  }
}

export const DEFAULT_PAGE_URL = "https://docs.example.org/guide";

export function page(overrides: Partial<FetchedPage> = {}): FetchedPage {
  return {
    url: DEFAULT_PAGE_URL,
    status: 200,
    contentType: "text/html",
    text: "Guide body.",
    untrusted: true,
    fetchedAt: FIXED_TIME.toISOString(),
    contentHash: "a".repeat(64),
    truncated: false,
    ...overrides,
  };
}

export function fetched(overrides: Partial<FetchedPage> = {}): PageFetchOutcome {
  return { ok: true, page: page(overrides) };
}

export function hit(overrides: Partial<BackendHit> = {}): BackendHit {
  return {
    url: DEFAULT_PAGE_URL,
    title: "Guide",
    snippet: "A short summary of the guide.",
    ...overrides,
  };
}

/** Builds a valid configuration from a partial camelCase object; omitted keys take defaults. */
export function makeConfig(patch: Record<string, unknown> = {}): GatewayConfig {
  return parseConfig({
    backends: { local: { indexPath: "./local-index.example.json" } },
    ...patch,
  });
}

export interface Harness<F extends PageFetcher | null = FakeFetcher> {
  gateway: Gateway;
  sink: AuditSink;
  backend: SearchBackend;
  fetcher: F;
}

export interface HarnessOptions<F extends PageFetcher | null = FakeFetcher> {
  config?: GatewayConfig;
  backend?: SearchBackend;
  /** `null` disables page fetches for every request. */
  fetcher?: F;
  sink?: AuditSink;
  now?: () => Date;
}

export function makeGateway<F extends PageFetcher | null = FakeFetcher>(options: HarnessOptions<F> = {}): Harness<F> {
  const sink = options.sink ?? new MemoryAuditSink();
  const backend = options.backend ?? new FakeBackend([]);
  const fetcher = (options.fetcher === undefined ? new FakeFetcher(fetched()) : options.fetcher) as F;
  const gateway = createGateway({
    config: options.config ?? makeConfig({ fetch: { enabled: true } }),
    backends: { [backend.type]: backend },
    auditSink: sink,
    fetcher: fetcher ?? undefined,
    now: options.now ?? fixedNow,
    idFactory: () => "req-1",
  });
  return { gateway, sink, backend, fetcher };
}

/** Asserts a successful outcome and narrows the variable to its success shape. */
export function assertOk<T extends SearchOutcome | FetchOutcome>(
  outcome: T,
): asserts outcome is Extract<T, { ok: true }> {
  if (!outcome.ok) {
    assert.fail(`expected success, got ${outcome.error.code}: ${outcome.error.message}`);
  }
}

/** Asserts a failed outcome with the given code and narrows the variable to its failure shape. */
export function assertFailed<T extends SearchOutcome | FetchOutcome>(
  outcome: T,
  code: string,
): asserts outcome is Extract<T, { ok: false }> {
  if (outcome.ok) {
    assert.fail(`expected a ${code} failure, but the call succeeded`);
  }
  assert.equal(outcome.error.code, code);
}

export class FailingSink implements AuditSink {
  async write(): Promise<void> {
    throw new Error("sink unavailable");
  }
}
