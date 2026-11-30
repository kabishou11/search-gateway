import type { BackendType, PolicyRuleList } from "../types.js";

/** The minimized query as it was allowed to leave the process. The original is never recorded. */
export interface AuditQuery {
  redacted: string;
  redactions: Record<string, number>;
  originalLength: number;
}

/**
 * One audit record.
 *
 * Everything in a record is either configuration material or metadata. A record holds
 * the minimized query only when that query was actually sent, rule references by list
 * and index rather than by text, and citation hashes rather than URLs, because a result
 * URL can give away what a search was about.
 */
export interface AuditRecord {
  v: 1;
  id: string;
  /** ISO 8601. */
  time: string;
  event: "search" | "fetch";
  decision: "allow" | "deny";
  /** The policy reason, the error code, or "ok". */
  code: string;
  rule?: { list: PolicyRuleList; index: number };
  backend?: BackendType;
  query?: AuditQuery;
  results?: { returned: number; denied: number };
  fetch?: { attempted: number; fetched: number };
  citationHashes?: string[];
  durationMs: number;
}

export type AuditInput = Omit<AuditRecord, "v" | "id" | "time">;

/** Where audit records go. Implemented by the gateway for `none`, `file` and `http`, or by the embedder. */
export interface AuditSink {
  write(record: AuditRecord): Promise<void> | void;
}
