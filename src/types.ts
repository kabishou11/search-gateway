/**
 * Core data model of the gateway.
 *
 * Two invariants run through this file:
 *   - anything that originated outside the process (snippets, page text) is typed `untrusted: true`,
 *     so it cannot be mistaken for trusted context by a type-aware caller;
 *   - citations always carry a URL, a fetch time and a content hash.
 */

export const BACKEND_TYPES = ["searxng", "brave", "kagi", "tavily", "local"] as const;
export type BackendType = (typeof BACKEND_TYPES)[number];

export function isBackendType(value: unknown): value is BackendType {
  return typeof value === "string" && (BACKEND_TYPES as readonly string[]).includes(value);
}

/** A search as submitted by the caller. `query` is raw and may hold sensitive material. */
export interface SearchRequest {
  query: string;
  backend?: BackendType;
  limit?: number;
  /** Overrides `fetch.enabled` for this request only. */
  fetch?: boolean;
}

export interface FetchRequest {
  url: string;
}

/** What a backend receives: the minimized query only, never the original. */
export interface BackendQuery {
  query: string;
  limit: number;
}

export interface BackendCallContext {
  signal?: AbortSignal;
}

export interface BackendHit {
  url: string;
  title: string;
  snippet: string;
  /** Engine that produced the hit, when the backend reports one (SearXNG). */
  engine?: string;
}

export interface SearchBackend {
  readonly type: BackendType;
  search(query: BackendQuery, context?: BackendCallContext): Promise<BackendHit[]>;
}

export type PolicySubject = "query" | "url" | "backend";

export type PolicyReason =
  | "allowed"
  | "query_empty"
  | "query_too_long"
  | "query_term_denied"
  | "query_domain_denied"
  | "query_domain_not_allowed"
  | "backend_denied"
  | "backend_not_allowed"
  | "url_domain_denied"
  | "url_domain_not_allowed"
  | "url_invalid"
  | "default_deny";

export type PolicyRuleList = "domains.allow" | "domains.deny" | "sources.allow" | "sources.deny" | "query.deny_terms";

/**
 * Points at the configuration rule that produced a decision.
 *
 * `pattern` is the rule as written for domain and source lists. It is left out for
 * denied query terms, whose pattern is the very term the gateway has just refused to
 * repeat.
 */
export interface PolicyRuleRef {
  list: PolicyRuleList;
  index: number;
  pattern?: string;
}

export interface PolicyDecision {
  decision: "allow" | "deny";
  subject: PolicySubject;
  reason: PolicyReason;
  rule?: PolicyRuleRef;
}

export interface RedactionOutcome {
  text: string;
  redacted: boolean;
  /** Number of replacements per kind. */
  counts: Record<string, number>;
  total: number;
  /** Letters and digits that remain after redaction; zero means nothing searchable is left. */
  searchableChars: number;
}

export type CitationHashKind = "page" | "snippet";

export interface Citation {
  url: string;
  /** ISO 8601 time the page was fetched (or, for unfetched results, retrieved by the backend). */
  fetchedAt: string;
  /** SHA-256, hex. Covers the response body for `page`, or `title + "\n" + snippet` for `snippet`. */
  contentHash: string;
  hashOf: CitationHashKind;
  untrusted: true;
}

export interface FetchedPage {
  /** Final URL after redirects. */
  url: string;
  status: number;
  contentType: string;
  /** Extracted text, bounded by `fetch.max_text_chars`. */
  text: string;
  untrusted: true;
  fetchedAt: string;
  /** SHA-256 of the response body bytes, after content decoding and before text extraction. */
  contentHash: string;
  truncated: boolean;
}

export type FetchStatusCode =
  | "fetched"
  | "not_requested"
  | "skipped"
  | "blocked"
  | "robots_disallowed"
  | "too_large"
  | "unsupported_content_type"
  | "http_error"
  | "too_many_redirects"
  | "failed";

export interface FetchStatus {
  status: FetchStatusCode;
  detail?: string;
  httpStatus?: number;
}

export interface SearchResult {
  rank: number;
  title: string;
  url: string;
  snippet: string;
  backend: BackendType;
  engine?: string;
  untrusted: true;
  citation: Citation;
  fetch: FetchStatus;
  /** Page text, present only when the page was fetched. */
  content?: string;
  /** Replacements made by result-side redaction, present only when it ran. */
  redactions?: Record<string, number>;
}

export interface PolicyDenialSummary {
  reason: PolicyReason;
  rule?: PolicyRuleRef;
  count: number;
}

export interface SearchResponse {
  ok: true;
  id: string;
  /** The minimized query that was actually sent. */
  query: {
    text: string;
    redacted: boolean;
    redactions: Record<string, number>;
  };
  backend: BackendType;
  policy: PolicyDecision;
  results: SearchResult[];
  citations: Citation[];
  denied: PolicyDenialSummary[];
  fetch: {
    requested: boolean;
    fetched: number;
    skipped: number;
    failed: number;
  };
  startedAt: string;
  finishedAt: string;
}

export interface FetchResponse {
  ok: true;
  id: string;
  policy: PolicyDecision;
  page: FetchedPage;
  citation: Citation;
}

export type GatewayErrorCode =
  | "invalid_request"
  | "invalid_config"
  | "policy_denied"
  | "redaction_failed"
  | "backend_not_configured"
  | "backend_error"
  | "ssrf_blocked"
  | "fetch_failed"
  | "audit_write_failed"
  | "internal_error";

export interface GatewayFailure {
  ok: false;
  id: string;
  error: {
    code: GatewayErrorCode;
    message: string;
  };
  policy?: PolicyDecision;
  fetch?: FetchStatus;
}

export type SearchOutcome = SearchResponse | GatewayFailure;
export type FetchOutcome = FetchResponse | GatewayFailure;
