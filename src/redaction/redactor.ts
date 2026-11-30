import { ConfigError } from "../errors.js";
import type { RedactionOutcome } from "../types.js";

/**
 * An operator-supplied rule for internal identifiers (ticket keys, employee numbers,
 * project codes, internal hostnames). Every custom rule is reported under the kind
 * `internal_id`; its label is what the placeholder says.
 */
export interface RedactionPattern {
  label: string;
  pattern: string;
  /** Extra RegExp flags. `g` is always added; only `i m s u v` are accepted. */
  flags?: string;
}

// While the rules run, replacements are written with private sentinels so that no later
// rule can match inside an earlier replacement. The sentinels become "[KIND]" at the end.
const OPEN = "\u27E6";
const CLOSE = "\u27E7";
const SENTINEL = new RegExp(`${OPEN}([A-Z0-9_]+)${CLOSE}`, "g");

const ALLOWED_FLAGS = /^[imsuv]*$/;

type Counts = Record<string, number>;

interface Rule {
  /** Key under which replacements are counted. */
  kind: string;
  /** Text shown inside the placeholder. */
  label: string;
  regex: RegExp;
  /** Lets a rule keep a syntactic match that fails a semantic check (for example a Luhn test). */
  keep?: (match: string) => boolean;
}

function hasLetter(text: string): boolean {
  return /\p{L}/u.test(text);
}

function hasDigit(text: string): boolean {
  return /\p{Nd}/u.test(text);
}

/** A credential value: long enough to be a real secret and not a plain word. */
function isCredentialValue(value: string): boolean {
  return hasLetter(value) && hasDigit(value);
}

/**
 * Heuristic for a bare key or token: long, mixing letters and digits, with most
 * characters distinct. Structured text (URLs, versions, paths) is excluded up front.
 */
function isOpaqueToken(token: string): boolean {
  if (token.length < 24) {
    return false;
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(token) || /^www\./i.test(token) || /^[a-z0-9-]+(?:\.[a-z0-9-]+)+\//i.test(token)) {
    return false;
  }
  if ((token.match(/\./g)?.length ?? 0) >= 2 || (token.match(/\//g)?.length ?? 0) >= 2) {
    return false;
  }
  if (token.includes(":") || token.includes("@")) {
    return false;
  }
  return hasLetter(token) && hasDigit(token) && new Set(token).size / token.length >= 0.6;
}

function luhnValid(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = (digits.charCodeAt(i) ?? 48) - 48;
    if (double) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    double = !double;
  }
  return sum % 10 === 0;
}

const BUILTIN_RULES: readonly Rule[] = [
  {
    kind: "email",
    label: "EMAIL",
    regex: /[A-Za-z0-9._%+'-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}/g,
  },
  {
    // `name=value` / `name: value` where the name ends in a credential word.
    kind: "secret",
    label: "SECRET",
    regex: /\b["']?[\w.-]{0,24}(?:key|token|secret|password|passwd|pwd|credentials?)\b["']?\s*[:=]\s*["']?[^\s"',;}{\])]{4,}["']?/gi,
  },
  {
    kind: "secret",
    label: "SECRET",
    regex: /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{16,}/g,
    keep: (match) => isCredentialValue(match.split(/\s+/)[1] ?? ""),
  },
  {
    // Well-known key prefixes of common vendors.
    kind: "secret",
    label: "SECRET",
    regex:
      /\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}|glpat-[A-Za-z0-9_-]{20,}|shpat_[A-Za-z0-9]{32}|npm_[A-Za-z0-9]{36}|tvly-[A-Za-z0-9_-]{16,})/g,
  },
  {
    // Signed tokens: three base64url sections.
    kind: "secret",
    label: "SECRET",
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  },
  {
    // Long hexadecimal strings (API keys, but also checksums; over-redacting is the safe side).
    kind: "secret",
    label: "SECRET",
    regex: /\b[0-9a-f]{32,}\b/gi,
  },
  {
    kind: "secret",
    label: "SECRET",
    regex: /\S{24,}/g,
    keep: isOpaqueToken,
  },
  {
    // Only numbers written with a leading country code; anything looser catches dates and versions.
    kind: "phone",
    label: "PHONE",
    regex: /(?<![\w+])\+\d{1,3}(?:[ .-]?\(?\d{1,4}\)?){2,5}(?!\d)/g,
  },
  {
    kind: "national_id",
    label: "NATIONAL_ID",
    regex: /(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])/g,
  },
  {
    kind: "payment_card",
    label: "PAYMENT_CARD",
    regex: /\b\d(?:[ -]?\d){12,18}\b/g,
    keep: (match) => luhnValid(match.replace(/\D/g, "")),
  },
  {
    // Private and link-local network addresses identify infrastructure inside an organization.
    kind: "internal_ip",
    label: "INTERNAL_IP",
    regex:
      /\b(?:(?:10|127)\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})\b/g,
  },
];

export function sanitizeLabel(label: string): string {
  return label.toUpperCase().replace(/[^A-Z0-9]+/g, "_").replace(/^_+|_+$/g, "");
}

/** Validates operator-supplied rules and returns them in normal form. */
export function normalizeRedactionPatterns(patterns: ReadonlyArray<RedactionPattern>): Required<RedactionPattern>[] {
  return patterns.map((entry, index) => {
    const label = sanitizeLabel(entry.label ?? "");
    const pattern = entry.pattern ?? "";
    const flags = entry.flags ?? "";
    if (label.length === 0) {
      throw new ConfigError(`redaction.patterns[${index}]: label must contain a letter or digit`);
    }
    if (pattern.length === 0) {
      throw new ConfigError(`redaction.patterns[${index}]: pattern must not be empty`);
    }
    if (!ALLOWED_FLAGS.test(flags)) {
      throw new ConfigError(`redaction.patterns[${index}]: unsupported flags "${flags}" (allowed: i m s u v)`);
    }
    try {
      new RegExp(pattern, flags.includes("g") ? flags : `${flags}g`);
    } catch (err) {
      throw new ConfigError(`redaction.patterns[${index}]: pattern does not compile: ${(err as Error).message}`, {
        cause: err,
      });
    }
    return { label, pattern, flags };
  });
}

function compileCustomRule(pattern: Required<RedactionPattern>): Rule {
  return {
    kind: "internal_id",
    label: pattern.label,
    regex: new RegExp(pattern.pattern, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`),
  };
}

export interface RedactOptions {
  /** Collapse runs of whitespace and trim. Off for page text, where line breaks carry meaning. */
  collapseWhitespace?: boolean;
}

/**
 * Minimizes text before it leaves the process. Redaction is conservative: when in
 * doubt, a token is replaced. The outcome reports what was removed and how much
 * searchable text remains, so the caller can refuse to send an empty request.
 */
export class Redactor {
  private readonly rules: readonly Rule[];

  constructor(patterns: ReadonlyArray<RedactionPattern> = []) {
    this.rules = [...BUILTIN_RULES, ...normalizeRedactionPatterns(patterns).map(compileCustomRule)];
  }

  redact(text: string, options: RedactOptions = {}): RedactionOutcome {
    const counts: Counts = {};
    let output = text;
    // Each call uses its own RegExp instances. A shared /g lastIndex is not safe
    // if two requests redact at the same time, and a missed replacement would leak.
    for (const rule of this.rules) {
      const regex = new RegExp(rule.regex.source, rule.regex.flags);
      output = output.replace(regex, (match) => {
        if (rule.keep && !rule.keep(match)) {
          return match;
        }
        counts[rule.kind] = (counts[rule.kind] ?? 0) + 1;
        return `${OPEN}${rule.label}${CLOSE}`;
      });
    }
    if (options.collapseWhitespace ?? true) {
      output = output.replace(/\s+/g, " ").trim();
    }
    const sentinel = new RegExp(SENTINEL.source, SENTINEL.flags);
    const searchableChars = output.replace(sentinel, "").replace(/[^\p{L}\p{N}]/gu, "").length;
    const finalText = output.replace(new RegExp(SENTINEL.source, SENTINEL.flags), (_match, label: string) => `[${label}]`);
    const total = Object.values(counts).reduce((sum, n) => sum + n, 0);
    return { text: finalText, redacted: total > 0, counts, total, searchableChars };
  }
}
