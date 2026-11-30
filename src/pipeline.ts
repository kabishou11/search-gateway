import { randomUUID } from "node:crypto";
import { Auditor } from "./audit/auditor.js";
import { createAuditSink } from "./audit/sinks.js";
import type { AuditInput, AuditQuery, AuditSink } from "./audit/types.js";
import type { BackendDeps } from "./backends/http.js";
import { createBackend } from "./backends/registry.js";
import type { GatewayConfig } from "./config.js";
import {
  AuditError,
  BackendError,
  BackendNotConfiguredError,
  FetchError,
  GatewayError,
  InternalError,
  PolicyDenialError,
  RedactionError,
  RequestError,
  SsrfError,
} from "./errors.js";
import type { PageFetchFailureCode, PageFetcher, PageFetchOutcome } from "./fetch/pageFetcher.js";
import { snippetHash } from "./hashing.js";
import { PolicyEngine } from "./policy/engine.js";
import { Redactor } from "./redaction/redactor.js";
import { BACKEND_TYPES, isBackendType } from "./types.js";
import type {
  BackendHit,
  BackendType,
  Citation,
  FetchOutcome,
  FetchRequest,
  FetchStatusCode,
  FetchStatus,
  GatewayFailure,
  PolicyDecision,
  PolicyDenialSummary,
  PolicyRuleRef,
  RedactionOutcome,
  SearchBackend,
  SearchOutcome,
  SearchRequest,
  SearchResponse,
  SearchResult,
} from "./types.js";

export interface GatewayOptions {
  config: GatewayConfig;
  /** Backends supplied by the embedder. A configured backend missing here is built from configuration. */
  backends?: Partial<Record<BackendType, SearchBackend>>;
  /** A customer-specified sink. Defaults to the configured `audit.sink`. */
  auditSink?: AuditSink;
  /** The bounded page fetcher. Without one, no page is ever fetched. */
  fetcher?: PageFetcher;
  /** Environment and HTTP implementation for backends built from configuration. */
  deps?: BackendDeps;
  now?: () => Date;
  idFactory?: () => string;
}

export interface Gateway {
  readonly config: GatewayConfig;
  /** Backend types that a search may select, configured or injected. */
  backendTypes(): BackendType[];
  search(request: SearchRequest): Promise<SearchOutcome>;
  fetch(request: FetchRequest): Promise<FetchOutcome>;
}

/** What is known about a request at the moment it fails; becomes its audit record. */
interface FailureContext {
  event: AuditInput["event"];
  decision: AuditInput["decision"];
  code: string;
  backend?: BackendType;
  rule?: { list: PolicyRuleRef["list"]; index: number };
  query?: AuditQuery;
}

// Page-fetch failures that map one to one onto the status a caller sees.
const DIRECT_STATUSES: ReadonlyMap<PageFetchFailureCode, FetchStatusCode> = new Map([
  ["robots_disallowed", "robots_disallowed"],
  ["too_large", "too_large"],
  ["unsupported_content_type", "unsupported_content_type"],
  ["http_error", "http_error"],
  ["too_many_redirects", "too_many_redirects"],
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function validateSearchRequest(
  request: SearchRequest,
  search: GatewayConfig["search"],
): { query: string; backend: BackendType; limit: number; fetch: boolean | undefined } {
  if (!isPlainObject(request)) {
    throw new RequestError("request must be an object");
  }
  if (typeof request.query !== "string") {
    throw new RequestError("query must be a string");
  }
  if (request.query.trim().length === 0) {
    throw new RequestError("query must not be empty");
  }
  const limit = request.limit ?? search.limit;
  if (typeof limit !== "number" || !Number.isInteger(limit) || limit < 1 || limit > search.maxLimit) {
    throw new RequestError(`limit must be an integer from 1 to ${search.maxLimit}`);
  }
  if (request.backend !== undefined && !isBackendType(request.backend)) {
    throw new RequestError(`unknown backend "${String(request.backend)}"`);
  }
  if (request.fetch !== undefined && typeof request.fetch !== "boolean") {
    throw new RequestError("fetch must be a boolean");
  }
  return { query: request.query, backend: request.backend ?? search.backend, limit, fetch: request.fetch };
}

function toGatewayError(err: unknown): GatewayError {
  if (err instanceof GatewayError) {
    return err;
  }
  // Internal details stay internal: the caller gets a stable code and a fixed message.
  return new InternalError();
}

function failureOf(id: string, error: GatewayError): GatewayFailure {
  const failure: GatewayFailure = { ok: false, id, error: { code: error.code, message: error.message } };
  if (error instanceof PolicyDenialError) {
    failure.policy = error.decision;
  }
  if ((error instanceof FetchError || error instanceof SsrfError) && error.status) {
    failure.fetch = error.status;
  }
  return failure;
}

/** Maps a page-fetch failure onto the status a caller sees for that result. */
function toFetchStatus(outcome: Extract<PageFetchOutcome, { ok: false }>): FetchStatus {
  const status: FetchStatusCode =
    outcome.code === "ssrf_blocked" || outcome.code === "policy_denied"
      ? "blocked"
      : (DIRECT_STATUSES.get(outcome.code) ?? "failed");
  const result: FetchStatus = { status };
  if (outcome.detail) {
    result.detail = outcome.detail;
  }
  if (outcome.httpStatus !== undefined) {
    result.httpStatus = outcome.httpStatus;
  }
  return result;
}

function fetchFailure(outcome: Extract<PageFetchOutcome, { ok: false }>): GatewayError {
  const status = toFetchStatus(outcome);
  return outcome.code === "ssrf_blocked" ? new SsrfError(`Blocked: ${outcome.detail}`, status) : new FetchError(status);
}

function mergeCounts(...sources: ReadonlyArray<Record<string, number>>): Record<string, number> {
  const merged: Record<string, number> = {};
  for (const source of sources) {
    for (const [kind, count] of Object.entries(source)) {
      merged[kind] = (merged[kind] ?? 0) + count;
    }
  }
  return merged;
}

function sameRule(left: PolicyRuleRef | undefined, right: PolicyRuleRef | undefined): boolean {
  if (!left || !right) {
    return left === right;
  }
  return left.list === right.list && left.index === right.index && left.pattern === right.pattern;
}

/** A page fetch that raises is reported as a failure, never propagated into a search. */
async function fetchPage(fetcher: PageFetcher, url: string): Promise<PageFetchOutcome> {
  try {
    return await fetcher.fetch(url);
  } catch (err) {
    return { ok: false, code: "transport_error", detail: `page fetch raised: ${err instanceof Error ? err.message : String(err)}` };
  }
}

class GatewayImpl implements Gateway {
  private readonly policy: PolicyEngine;
  private readonly redactor: Redactor;
  private readonly auditor: Auditor;
  private readonly injected: Partial<Record<BackendType, SearchBackend>>;
  private readonly built: Partial<Record<BackendType, SearchBackend>> = {};
  private readonly fetcher: PageFetcher | undefined;
  private readonly now: () => Date;
  private readonly newId: () => string;

  constructor(
    readonly config: GatewayConfig,
    private readonly options: GatewayOptions,
  ) {
    this.policy = new PolicyEngine(config.policy);
    this.redactor = new Redactor(config.redaction.patterns);
    this.now = options.now ?? ((): Date => new Date());
    this.newId = options.idFactory ?? randomUUID;
    this.auditor = new Auditor(
      options.auditSink ?? createAuditSink(config.audit, { fetchFn: options.deps?.fetchFn }),
      this.redactor,
      this.now,
      this.newId,
    );
    this.injected = { ...options.backends };
    this.fetcher = options.fetcher;
  }

  backendTypes(): BackendType[] {
    return BACKEND_TYPES.filter((type) => this.config.backends[type] !== undefined || this.injected[type] !== undefined);
  }

  private backendFor(type: BackendType): SearchBackend {
    const existing = this.injected[type] ?? this.built[type];
    if (existing) {
      return existing;
    }
    const backendConfig = this.config.backends[type];
    if (backendConfig === undefined) {
      throw new BackendNotConfiguredError(`backend "${type}" is not configured`);
    }
    const created = createBackend(type, backendConfig, this.options.deps ?? {});
    this.built[type] = created;
    return created;
  }

  /** Records a denial in the failure context and produces the error that carries it. */
  private denied(decision: PolicyDecision, context: FailureContext): PolicyDenialError {
    context.decision = "deny";
    context.code = decision.reason;
    if (decision.rule) {
      context.rule = { list: decision.rule.list, index: decision.rule.index };
    }
    return new PolicyDenialError(decision);
  }

  private durationSince(started: Date): number {
    return Math.max(0, this.now().getTime() - started.getTime());
  }

  /** A failed request is audited too, under the same rules as a successful one. */
  private async auditFailure(context: FailureContext, started: Date, error: GatewayError): Promise<void> {
    if (error instanceof AuditError) {
      return; // nothing can be recorded; the request has already failed closed
    }
    try {
      await this.auditor.record({ ...context, durationMs: this.durationSince(started) });
    } catch {
      // Best effort: the caller is told about the original failure, not about this one.
    }
  }

  private redactResultText(text: string): RedactionOutcome {
    return this.redactor.redact(text, { collapseWhitespace: false });
  }

  async search(request: SearchRequest): Promise<SearchOutcome> {
    const started = this.now();
    const id = this.newId();
    const context: FailureContext = { event: "search", decision: "deny", code: "invalid_request" };
    const redactResults = this.config.redaction.results;

    try {
      const validated = validateSearchRequest(request, this.config.search);
      context.backend = validated.backend;

      // 1. Policy: which backend may be used, and whether the query may leave at all.
      const backendDecision = this.policy.checkBackend(validated.backend);
      if (backendDecision.decision === "deny") {
        throw this.denied(backendDecision, context);
      }
      const queryDecision = this.policy.checkQuery(validated.query);
      if (queryDecision.decision === "deny") {
        throw this.denied(queryDecision, context);
      }
      context.decision = "allow";
      context.code = "allowed";

      // 2. Minimization: from here on, only the redacted form of the query exists.
      let minimized: RedactionOutcome;
      try {
        minimized = this.redactor.redact(validated.query);
      } catch (err) {
        throw new RedactionError("the query could not be minimized and was not sent", { cause: err });
      }
      if (minimized.searchableChars === 0) {
        throw new RedactionError("nothing searchable remains after minimization; the query was not sent");
      }
      context.query = {
        redacted: minimized.text,
        redactions: minimized.counts,
        originalLength: validated.query.length,
      };

      // 3. Backend: the only place the minimized query leaves the process.
      const backend = this.backendFor(validated.backend);
      let hits: BackendHit[];
      try {
        hits = await backend.search({ query: minimized.text, limit: validated.limit });
      } catch (err) {
        if (err instanceof GatewayError) {
          throw err;
        }
        throw new BackendError(`${validated.backend} backend failed: ${err instanceof Error ? err.message : String(err)}`, undefined, {
          cause: err,
        });
      }

      // 4. Result policy: hits on denied domains are dropped before anyone sees them.
      const allowed: BackendHit[] = [];
      const denials: PolicyDenialSummary[] = [];
      let deniedCount = 0;
      for (const hit of hits) {
        const verdict = this.policy.checkUrl(hit.url);
        if (verdict.decision === "allow") {
          allowed.push(hit);
          continue;
        }
        deniedCount += 1;
        const summary = denials.find((entry) => entry.reason === verdict.reason && sameRule(entry.rule, verdict.rule));
        if (summary) {
          summary.count += 1;
        } else {
          denials.push(verdict.rule ? { reason: verdict.reason, rule: verdict.rule, count: 1 } : { reason: verdict.reason, count: 1 });
        }
      }

      // 5. Bounded fetch, optional result-side redaction, citations.
      const fetcher = this.fetcher;
      const wantFetch = (validated.fetch ?? this.config.fetch.enabled) && fetcher !== undefined;
      const retrievedAt = started.toISOString();
      const results: SearchResult[] = [];
      let attempted = 0;
      let fetched = 0;
      let skipped = 0;
      let failed = 0;

      for (const [index, hit] of allowed.entries()) {
        let title = hit.title;
        let snippet = hit.snippet;
        let redactions: Record<string, number> = {};
        if (redactResults) {
          const titleOutcome = this.redactResultText(title);
          const snippetOutcome = this.redactResultText(snippet);
          title = titleOutcome.text;
          snippet = snippetOutcome.text;
          redactions = mergeCounts(titleOutcome.counts, snippetOutcome.counts);
        }

        const result: SearchResult = {
          rank: index + 1,
          title,
          url: hit.url,
          snippet,
          backend: validated.backend,
          untrusted: true,
          citation: { url: hit.url, fetchedAt: retrievedAt, contentHash: snippetHash(title, snippet), hashOf: "snippet", untrusted: true },
          fetch: { status: "not_requested" },
        };
        if (hit.engine !== undefined) {
          result.engine = hit.engine;
        }

        if (wantFetch && fetcher) {
          if (attempted >= this.config.fetch.maxPages) {
            skipped += 1;
            result.fetch = { status: "skipped" };
          } else {
            attempted += 1;
            const outcome = await fetchPage(fetcher, hit.url);
            if (outcome.ok) {
              const finalPolicy = this.policy.checkUrl(outcome.page.url);
              if (finalPolicy.decision === "deny") {
                failed += 1;
                result.fetch = { status: "blocked", detail: `Blocked by policy: ${finalPolicy.reason}` };
              } else {
                fetched += 1;
                let pageText = outcome.page.text;
                if (redactResults) {
                  const pageOutcome = this.redactResultText(pageText);
                  pageText = pageOutcome.text;
                  redactions = mergeCounts(redactions, pageOutcome.counts);
                }
                result.content = pageText;
                result.citation = {
                  url: outcome.page.url,
                  fetchedAt: outcome.page.fetchedAt,
                  contentHash: outcome.page.contentHash,
                  hashOf: "page",
                  untrusted: true,
                };
                result.fetch = { status: "fetched" };
              }
            } else {
              failed += 1;
              result.fetch = toFetchStatus(outcome);
            }
          }
        }
        if (redactResults && Object.keys(redactions).length > 0) {
          result.redactions = redactions;
        }
        results.push(result);
      }

      const response: SearchResponse = {
        ok: true,
        id,
        query: { text: minimized.text, redacted: minimized.redacted, redactions: minimized.counts },
        backend: validated.backend,
        policy: queryDecision,
        results,
        citations: results.map((result) => result.citation),
        denied: denials,
        fetch: { requested: wantFetch, fetched, skipped, failed },
        startedAt: retrievedAt,
        finishedAt: this.now().toISOString(),
      };

      // 6. Audit before answering: a search that cannot be recorded is not returned.
      await this.auditor.record({
        event: "search",
        decision: "allow",
        code: "allowed",
        backend: validated.backend,
        query: context.query,
        results: { returned: results.length, denied: deniedCount },
        fetch: { attempted, fetched },
        citationHashes: response.citations.map((citation) => citation.contentHash),
        durationMs: this.durationSince(started),
      });
      return response;
    } catch (err) {
      const error = toGatewayError(err);
      // A denial keeps its specific policy reason in the audit trail.
      if (!(error instanceof PolicyDenialError)) {
        context.code = error.code;
      }
      await this.auditFailure(context, started, error);
      return failureOf(id, error);
    }
  }

  async fetch(request: FetchRequest): Promise<FetchOutcome> {
    const started = this.now();
    const id = this.newId();
    const context: FailureContext = { event: "fetch", decision: "deny", code: "invalid_request" };

    try {
      if (!isPlainObject(request) || typeof request.url !== "string" || request.url.trim().length === 0) {
        throw new RequestError("url must be a non-empty string");
      }

      const decision = this.policy.checkUrl(request.url);
      if (decision.decision === "deny") {
        throw this.denied(decision, context);
      }
      context.decision = "allow";
      context.code = "ok";

      const fetcher = this.fetcher;
      if (!fetcher) {
        throw new FetchError({ status: "failed", detail: "page fetching is not available in this deployment" });
      }
      const outcome = await fetchPage(fetcher, request.url);
      if (!outcome.ok) {
        throw fetchFailure(outcome);
      }
      const finalPolicy = this.policy.checkUrl(outcome.page.url);
      if (finalPolicy.decision === "deny") {
        throw this.denied(finalPolicy, context);
      }

      const page = this.config.redaction.results
        ? { ...outcome.page, text: this.redactResultText(outcome.page.text).text }
        : outcome.page;
      const citation: Citation = {
        url: page.url,
        fetchedAt: page.fetchedAt,
        contentHash: page.contentHash,
        hashOf: "page",
        untrusted: true,
      };
      await this.auditor.record({
        event: "fetch",
        decision: "allow",
        code: "ok",
        fetch: { attempted: 1, fetched: 1 },
        citationHashes: [citation.contentHash],
        durationMs: this.durationSince(started),
      });
      return { ok: true, id, policy: decision, page, citation };
    } catch (err) {
      const error = toGatewayError(err);
      if (!(error instanceof PolicyDenialError)) {
        context.code = error.code;
      }
      await this.auditFailure(context, started, error);
      return failureOf(id, error);
    }
  }
}

/** Creates the gateway. Nothing here performs I/O; backends, the fetcher and the sink are wired by the caller or built lazily. */
export function createGateway(options: GatewayOptions): Gateway {
  return new GatewayImpl(options.config, options);
}
