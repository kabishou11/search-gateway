import { lookup } from "node:dns/promises";
import { sha256Hex } from "../hashing.js";
import type { FetchedPage } from "../types.js";
import { htmlToText, plainToText } from "./html.js";
import { HostRateLimiter, RateLimitError } from "./rateLimit.js";
import { parseRobots } from "./robots.js";
import { SsrfGuard, type Resolver } from "./ssrf.js";
import { BodyTooLargeError, TransportTimeoutError, createNodeTransport, type Transport, type TransportResponse } from "./transport.js";

export type { Transport, TransportResponse };

export type PageFetchFailureCode =
  | "ssrf_blocked"
  | "policy_denied"
  | "robots_disallowed"
  | "rate_limited"
  | "too_large"
  | "unsupported_content_type"
  | "http_error"
  | "too_many_redirects"
  | "transport_error";

/** Destination check used for operator domain policy on every hop, including redirects. */
export type DestinationCheck = { ok: true } | { ok: false; detail: string };

export type PageFetchOutcome =
  | { ok: true; page: FetchedPage }
  | { ok: false; code: PageFetchFailureCode; detail: string; httpStatus?: number };

export interface PageFetcher {
  /** Fetches one page through every safeguard, or explains why it did not. Never throws. */
  fetch(url: string): Promise<PageFetchOutcome>;
}

export interface FetchLimits {
  timeoutMs: number;
  maxBytes: number;
  maxRedirects: number;
  maxTextChars: number;
  robotsCacheMs: number;
}

export interface PageFetcherOptions {
  guard: SsrfGuard;
  transport: Transport;
  rateLimiter: HostRateLimiter;
  limits: FetchLimits;
  userAgent: string;
  /** How long a robots.txt that could not be retrieved is remembered before trying again. */
  robotsFailureTtlMs?: number;
  now?: () => Date;
  /** Applied to every hop, including redirects, before any request is made to that URL. */
  allowUrl?: (url: string) => DestinationCheck;
}

export interface FetcherConfig {
  timeoutMs: number;
  maxBytes: number;
  maxRedirects: number;
  maxTextChars: number;
  robotsCacheMs: number;
  rateLimit: { intervalMs: number; burst: number; maxWaitMs: number };
  userAgent: string;
}

// robots.txt files beyond this size are cut off by every major crawler; this gateway refuses instead.
const ROBOTS_MAX_BYTES = 64 * 1024;
const DEFAULT_ROBOTS_FAILURE_TTL_MS = 60_000;
const MARKUP_TYPES = new Set(["text/html", "application/xhtml+xml"]);

type Headers = TransportResponse["headers"];

function headerValue(headers: Headers, name: string): string {
  const value = headers[name];
  if (value === undefined) {
    return "";
  }
  return Array.isArray(value) ? (value[0] ?? "") : value;
}

function failure(code: PageFetchFailureCode, detail: string, httpStatus?: number): PageFetchOutcome {
  return httpStatus === undefined ? { ok: false, code, detail } : { ok: false, code, detail, httpStatus };
}

function mediaTypeOf(contentType: string): string {
  return contentType.split(";")[0]?.trim().toLowerCase() ?? "";
}

/** Text types this gateway renders. Everything else (binaries, archives, media) is refused, not passed through. */
function isTextual(mediaType: string): boolean {
  return mediaType.startsWith("text/") || MARKUP_TYPES.has(mediaType);
}

function charsetOf(contentType: string): string | undefined {
  return /charset\s*=\s*"?([A-Za-z0-9._-]+)"?/i.exec(contentType)?.[1];
}

function decodeText(body: Buffer, contentType: string): string {
  const charset = charsetOf(contentType);
  if (!charset || /^utf-?8$/i.test(charset)) {
    return body.toString("utf8");
  }
  try {
    return new TextDecoder(charset).decode(body);
  } catch {
    return body.toString("utf8");
  }
}

interface RobotsDecision {
  allowed: boolean;
  /** True when robots.txt could not be consulted and the fetch is refused because of that. */
  failed: boolean;
  crawlDelaySeconds?: number;
}

interface CachedRobots {
  decision: RobotsDecision;
  loadedAt: number;
}

/**
 * Consults robots.txt once per origin and remembers the answer. A file that cannot be
 * retrieved counts as "nothing may be fetched", the conservative reading, and is
 * remembered only briefly so a transient failure does not linger.
 */
export class RobotsStore {
  private readonly cache = new Map<string, Promise<CachedRobots>>();

  constructor(
    private readonly options: {
      load: (robotsUrl: URL, addresses: readonly { address: string; family: 4 | 6 }[]) => Promise<TransportResponse>;
      userAgent: string;
      ttlMs: number;
      failureTtlMs: number;
      now: () => Date;
    },
  ) {}

  /** `addresses` must be the validated addresses for the URL's host, which robots.txt shares. */
  async check(url: URL, addresses: readonly { address: string; family: 4 | 6 }[]): Promise<RobotsDecision> {
    const origin = url.origin;
    const existing = this.cache.get(origin);
    if (existing) {
      // A load that was refused by the rate limiter left a rejected promise behind; start over in that case.
      const cached = await existing.then(
        (value) => value,
        () => undefined,
      );
      if (cached) {
        const ttl = cached.decision.failed ? this.options.failureTtlMs : this.options.ttlMs;
        if (this.options.now().getTime() - cached.loadedAt < ttl) {
          return cached.decision;
        }
      }
      this.cache.delete(origin);
    }

    const pending = this.load(origin, url, addresses);
    this.cache.set(origin, pending);
    return (await pending).decision;
  }

  private async load(
    origin: string,
    url: URL,
    addresses: readonly { address: string; family: 4 | 6 }[],
  ): Promise<CachedRobots> {
    const done = (decision: RobotsDecision): CachedRobots => ({ decision, loadedAt: this.options.now().getTime() });
    try {
      const response = await this.options.load(new URL("/robots.txt", origin), addresses);
      if (response.status >= 200 && response.status < 300) {
        const rules = parseRobots(decodeText(response.body, headerValue(response.headers, "content-type")), this.options.userAgent);
        if (!rules.allows(url)) {
          return done({ allowed: false, failed: false });
        }
        return done(
          rules.crawlDelaySeconds === undefined
            ? { allowed: true, failed: false }
            : { allowed: true, failed: false, crawlDelaySeconds: rules.crawlDelaySeconds },
        );
      }
      if (response.status === 404 || response.status === 410) {
        // The site publishes no robots.txt: nothing is disallowed.
        return done({ allowed: true, failed: false });
      }
      // 401, 403, 429 and every other failure: the file could not be read, so nothing is fetched.
      return done({ allowed: false, failed: true });
    } catch (err) {
      if (err instanceof RateLimitError) {
        // The caller reports a rate-limit refusal as such; it is not a statement about robots.txt.
        throw err;
      }
      return done({ allowed: false, failed: true });
    }
  }
}

type Exchange = { ok: true; response: TransportResponse } | { ok: false; outcome: PageFetchOutcome };

/**
 * The bounded page fetcher. Order matters and is deliberate: destination check, rate
 * limit, robots.txt, transfer, and the same again for every redirect hop, so a redirect
 * can never reach a destination that would have been refused as a direct URL.
 */
export function createPageFetcher(options: PageFetcherOptions): PageFetcher {
  const now = options.now ?? ((): Date => new Date());
  const userAgent = options.userAgent;

  const robots = new RobotsStore({
    userAgent,
    ttlMs: options.limits.robotsCacheMs,
    failureTtlMs: options.robotsFailureTtlMs ?? DEFAULT_ROBOTS_FAILURE_TTL_MS,
    now,
    // Fetching robots.txt is an outbound request like any other, so it takes its turn.
    load: async (robotsUrl, addresses) => {
      await options.rateLimiter.acquire(robotsUrl.hostname);
      return options.transport(robotsUrl, addresses, {
        method: "GET",
        headers: { accept: "text/plain", "user-agent": userAgent },
        maxBytes: ROBOTS_MAX_BYTES,
        timeoutMs: options.limits.timeoutMs,
      });
    },
  });

  const exchange = async (url: URL, addresses: readonly { address: string; family: 4 | 6 }[]): Promise<Exchange> => {
    try {
      const response = await options.transport(url, addresses, {
        method: "GET",
        headers: { accept: "text/html,application/xhtml+xml,text/plain;q=0.9", "user-agent": userAgent },
        maxBytes: options.limits.maxBytes,
        timeoutMs: options.limits.timeoutMs,
      });
      return { ok: true, response };
    } catch (err) {
      if (err instanceof BodyTooLargeError) {
        return { ok: false, outcome: failure("too_large", err.message) };
      }
      const detail =
        err instanceof TransportTimeoutError
          ? err.message
          : `connection failed: ${err instanceof Error ? err.message : String(err)}`;
      return { ok: false, outcome: failure("transport_error", detail) };
    }
  };

  return {
    async fetch(target: string): Promise<PageFetchOutcome> {
      let current = target;
      let redirects = 0;

      for (;;) {
        const check = await options.guard.check(current);
        if (!check.ok) {
          return failure("ssrf_blocked", check.detail);
        }
        const url = check.url;
        const policy = options.allowUrl?.(url.toString());
        if (policy && !policy.ok) {
          return failure("policy_denied", policy.detail);
        }

        try {
          const decision = await robots.check(url, check.addresses);
          if (!decision.allowed) {
            return failure(
              "robots_disallowed",
              decision.failed ? "robots.txt could not be retrieved, so the fetch is refused" : "disallowed by robots.txt",
            );
          }
          // One token per outbound request: the page itself. A crawl-delay widens the spacing for this host.
          await options.rateLimiter.acquire(url.hostname, {
            minIntervalMs: decision.crawlDelaySeconds === undefined ? 0 : decision.crawlDelaySeconds * 1000,
          });
        } catch (err) {
          if (err instanceof RateLimitError) {
            return failure("rate_limited", err.message);
          }
          throw err;
        }

        const result = await exchange(url, check.addresses);
        if (!result.ok) {
          return result.outcome;
        }
        const { response } = result;

        if (response.status >= 300 && response.status < 400) {
          const location = headerValue(response.headers, "location");
          if (location.length === 0) {
            return failure("http_error", `HTTP ${response.status} without a Location header`, response.status);
          }
          if (redirects >= options.limits.maxRedirects) {
            return failure("too_many_redirects", `more than ${options.limits.maxRedirects} redirects`, response.status);
          }
          let next: URL;
          try {
            next = new URL(location, url);
          } catch {
            return failure("http_error", "redirect target is not a valid URL", response.status);
          }
          if (next.protocol !== "http:" && next.protocol !== "https:") {
            return failure(
              "ssrf_blocked",
              `redirect target uses the refused scheme "${next.protocol.replace(/:$/, "")}"`,
              response.status,
            );
          }
          current = next.toString();
          redirects += 1;
          continue;
        }

        if (response.status < 200 || response.status >= 300) {
          return failure("http_error", `HTTP ${response.status}`, response.status);
        }

        const contentType = headerValue(response.headers, "content-type");
        const mediaType = mediaTypeOf(contentType);
        if (!isTextual(mediaType)) {
          return failure("unsupported_content_type", `"${mediaType || "unknown"}" is not a text type this gateway renders`);
        }

        // The transport caps the body; the cap is applied again so it holds whatever transport is plugged in.
        if (response.body.length > options.limits.maxBytes) {
          return failure("too_large", `response body exceeded the ${options.limits.maxBytes} byte limit`);
        }

        const source = decodeText(response.body, contentType);
        const extracted = MARKUP_TYPES.has(mediaType) ? htmlToText(source, Number.MAX_SAFE_INTEGER) : plainToText(source, Number.MAX_SAFE_INTEGER);
        const maxChars = options.limits.maxTextChars;
        const text = extracted.slice(0, maxChars);
        const page: FetchedPage = {
          url: url.toString(),
          status: response.status,
          contentType: mediaType,
          text,
          untrusted: true,
          fetchedAt: now().toISOString(),
          contentHash: sha256Hex(response.body),
          truncated: extracted.length > text.length,
        };
        return { ok: true, page };
      }
    },
  };
}

export interface BuildFetcherDeps {
  resolve?: Resolver;
  transport?: Transport;
  now?: () => Date;
  allowUrl?: (url: string) => DestinationCheck;
}

/** Wires the production fetcher from configuration. Every dependency stays injectable. */
export function buildPageFetcher(config: FetcherConfig, deps: BuildFetcherDeps = {}): PageFetcher {
  const now = deps.now ?? ((): Date => new Date());
  const resolve: Resolver =
    deps.resolve ??
    (async (hostname) => {
      const entries = await lookup(hostname, { all: true, verbatim: true });
      return entries.map((entry) => ({ address: entry.address, family: entry.family as 4 | 6 }));
    });

  return createPageFetcher({
    guard: new SsrfGuard({ resolve }),
    transport: deps.transport ?? createNodeTransport(),
    rateLimiter: new HostRateLimiter({ ...config.rateLimit, now: () => now().getTime() }),
    limits: {
      timeoutMs: config.timeoutMs,
      maxBytes: config.maxBytes,
      maxRedirects: config.maxRedirects,
      maxTextChars: config.maxTextChars,
      robotsCacheMs: config.robotsCacheMs,
    },
    userAgent: config.userAgent,
    now,
    allowUrl: deps.allowUrl,
  });
}
