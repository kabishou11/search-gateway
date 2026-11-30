import type { PolicyConfig } from "../config.js";
import type { BackendType, PolicyDecision, PolicyReason, PolicyRuleRef, PolicySubject } from "../types.js";
import { findDomainMatch, isValidDomainRule, matchesDomain } from "./domains.js";

export { isValidDomainRule, matchesDomain };

interface DomainTarget {
  host: string;
  /** True when the query names the domain on purpose (`site:` or a URL) rather than in passing. */
  explicit: boolean;
}

const SITE_OPERATOR = /\bsite:([^\s]+)/gi;
const URL_TOKEN = /\bhttps?:\/\/[^\s<>"']+/gi;
// Host-shaped words such as `sharepoint.corp.example`. Lookarounds keep email domains out.
const BARE_HOST = /(?<![@\w.-])(?:[a-z0-9-]+\.)+[a-z]{2,63}(?![\w-])/gi;
// The domain of an email is a non-explicit target: held against the deny list only.
const EMAIL_HOST = /\b[A-Za-z0-9._%+'-]+@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})/gi;
const TRAILING_PUNCTUATION = /[.,;:!?)\]'"]+$/;

/** Parses an http(s) URL, or returns null for anything else. */
export function parseHttpUrl(target: string): URL | null {
  let url: URL;
  try {
    url = new URL(target.trim());
  } catch {
    return null;
  }
  return url.protocol === "http:" || url.protocol === "https:" ? url : null;
}

/**
 * Extracts the hostnames a query refers to.
 *
 * Explicit targets (`site:docs.example.org`, a full URL) are held against both the
 * deny list and the allow list. Host-shaped words that merely appear in the text, and
 * the domain of an email address, are only held against the deny list, so that
 * `index.html` or `bob@gmail.com` does not fail an allow-list policy.
 */
export function extractDomainTargets(query: string): DomainTarget[] {
  const targets: DomainTarget[] = [];
  const seenExplicit = new Set<string>();

  const add = (host: string, explicit: boolean): void => {
    const normalized = host.toLowerCase().replace(/\.+$/, "");
    if (normalized.length === 0) {
      return;
    }
    if (explicit) {
      if (seenExplicit.has(normalized)) {
        return;
      }
      seenExplicit.add(normalized);
    }
    targets.push({ host: normalized, explicit });
  };

  for (const match of query.matchAll(SITE_OPERATOR)) {
    const value = (match[1] ?? "").replace(TRAILING_PUNCTUATION, "");
    const url = parseHttpUrl(`https://${value}`);
    if (url) {
      add(url.hostname, true);
    }
  }

  for (const match of query.matchAll(URL_TOKEN)) {
    const url = parseHttpUrl((match[0] ?? "").replace(TRAILING_PUNCTUATION, ""));
    if (url) {
      add(url.hostname, true);
    }
  }

  for (const match of query.matchAll(BARE_HOST)) {
    add(match[0] ?? "", false);
  }

  for (const match of query.matchAll(EMAIL_HOST)) {
    add(match[1] ?? "", false);
  }

  return targets;
}

function allow(subject: PolicySubject): PolicyDecision {
  return { decision: "allow", subject, reason: "allowed" };
}

function deny(subject: PolicySubject, reason: PolicyReason, rule?: PolicyRuleRef): PolicyDecision {
  return rule ? { decision: "deny", subject, reason, rule } : { decision: "deny", subject, reason };
}

function ruleAt(list: PolicyRuleRef["list"], index: number, pattern: string | undefined): PolicyRuleRef | undefined {
  return pattern === undefined ? undefined : { list, index, pattern };
}

/**
 * Evaluates the policy pack. Every method is pure and returns a structured decision.
 * Decisions carry rule references from the configuration, never text from the query.
 */
export class PolicyEngine {
  private readonly denyTerms: readonly string[];

  constructor(readonly policy: PolicyConfig) {
    this.denyTerms = policy.query.denyTerms.map((term) => term.toLowerCase());
  }

  checkBackend(type: BackendType): PolicyDecision {
    const { allow: allowed, deny: denied } = this.policy.sources;
    const denyIndex = denied.indexOf(type);
    if (denyIndex >= 0) {
      return deny("backend", "backend_denied", ruleAt("sources.deny", denyIndex, type));
    }
    if (allowed.length > 0 && !allowed.includes(type)) {
      return deny("backend", "backend_not_allowed");
    }
    return allow("backend");
  }

  checkQuery(query: string): PolicyDecision {
    const trimmed = query.trim();
    if (trimmed.length === 0) {
      return deny("query", "query_empty");
    }
    if (query.length > this.policy.query.maxLength) {
      return deny("query", "query_too_long");
    }

    const lowered = trimmed.toLowerCase();
    for (const [index, term] of this.denyTerms.entries()) {
      if (lowered.includes(term)) {
        // By list and index only: the rule's pattern is the refused term itself.
        return deny("query", "query_term_denied", { list: "query.deny_terms", index });
      }
    }

    const { allow: allowed, deny: denied } = this.policy.domains;
    let explicitTarget = false;
    for (const target of extractDomainTargets(trimmed)) {
      if (target.explicit) {
        explicitTarget = true;
      }
      const denyIndex = findDomainMatch(target.host, denied);
      if (denyIndex >= 0) {
        return deny("query", "query_domain_denied", ruleAt("domains.deny", denyIndex, denied[denyIndex]));
      }
      if (target.explicit && allowed.length > 0 && findDomainMatch(target.host, allowed) < 0) {
        return deny("query", "query_domain_not_allowed");
      }
    }

    if (!explicitTarget && this.policy.default === "deny") {
      return deny("query", "default_deny");
    }
    return allow("query");
  }

  checkUrl(target: string): PolicyDecision {
    const url = parseHttpUrl(target);
    if (!url) {
      return deny("url", "url_invalid");
    }
    const { allow: allowed, deny: denied } = this.policy.domains;
    const denyIndex = findDomainMatch(url.hostname, denied);
    if (denyIndex >= 0) {
      return deny("url", "url_domain_denied", ruleAt("domains.deny", denyIndex, denied[denyIndex]));
    }
    if (allowed.length > 0 && findDomainMatch(url.hostname, allowed) < 0) {
      return deny("url", "url_domain_not_allowed");
    }
    return allow("url");
  }
}
