import { domainToASCII } from "node:url";

// A bare domain: optional "*." prefix, then dot-separated labels of letters, digits and hyphens.
const DOMAIN_RULE = /^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function asciiForm(rule: string): string {
  const bare = rule.trim().replace(/^\*\./, "");
  const ascii = domainToASCII(bare);
  return /^[a-z0-9.-]+$/i.test(ascii) ? ascii.toLowerCase() : bare.toLowerCase();
}

/** Lower-cases a hostname and drops any trailing dot. */
export function normalizeHost(host: string): string {
  return host.trim().toLowerCase().replace(/\.+$/, "");
}

/** True for values such as `example.org` or `*.example.org`; false for URLs, paths, ports or empty text. */
export function isValidDomainRule(rule: string): boolean {
  const trimmed = rule.trim();
  if (trimmed.length === 0 || trimmed.length > 255) {
    return false;
  }
  return DOMAIN_RULE.test(asciiForm(trimmed));
}

export function normalizeDomainRule(rule: string): string {
  return normalizeHost(asciiForm(rule));
}

/** True when `host` is the rule's domain itself or one of its subdomains. */
export function matchesDomain(host: string, rule: string): boolean {
  const candidate = normalizeHost(host);
  const domain = normalizeDomainRule(rule);
  if (candidate.length === 0 || domain.length === 0) {
    return false;
  }
  return candidate === domain || candidate.endsWith(`.${domain}`);
}

/** Index of the first rule that matches `host`, or -1. */
export function findDomainMatch(host: string, rules: readonly string[]): number {
  return rules.findIndex((rule) => matchesDomain(host, rule));
}
