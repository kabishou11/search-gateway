import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import { Readable } from "node:stream";
import { brotliCompressSync, deflateSync, gzipSync } from "node:zlib";
import { describe, it } from "node:test";
import { htmlToText } from "../src/fetch/html.js";
import { createPageFetcher, type FetchLimits, type PageFetchOutcome, type Transport } from "../src/fetch/pageFetcher.js";
import { HostRateLimiter } from "../src/fetch/rateLimit.js";
import { parseRobots } from "../src/fetch/robots.js";
import { SsrfGuard } from "../src/fetch/ssrf.js";
import type { ResolvedAddress } from "../src/fetch/ssrf.js";
import { createNodeTransport, decodeBody, readLimited } from "../src/fetch/transport.js";

const NOW = new Date("2026-11-30T12:00:00.000Z");
const PAGE_HTML = "<html><head><title>Guide</title></head><body><p>Hello world</p></body></html>";

interface ScriptedResponse {
  status: number;
  headers?: Record<string, string>;
  body?: Buffer | string;
}

interface Script {
  robots?: { status: number; body: string } | "error";
  pages?: Record<string, ScriptedResponse>;
  defaultPage?: ScriptedResponse;
}

interface HarnessOptions {
  script?: Script;
  limits?: Partial<FetchLimits>;
  rateLimit?: { intervalMs: number; burst: number; maxWaitMs: number };
  allowUrl?: (url: string) => { ok: true } | { ok: false; detail: string };
}

function makeHarness(options: HarnessOptions = {}) {
  const script = options.script ?? {};
  const calls: string[] = [];
  const transport: Transport = async (url) => {
    calls.push(url.toString());
    if (url.pathname === "/robots.txt") {
      if (script.robots === "error") {
        throw new Error("connection reset");
      }
      return {
        status: script.robots?.status ?? 200,
        headers: { "content-type": "text/plain" },
        body: Buffer.from(script.robots?.body ?? ""),
      };
    }
    const page: ScriptedResponse =
      script.pages?.[url.pathname] ??
      script.defaultPage ?? { status: 200, headers: { "content-type": "text/html" }, body: PAGE_HTML };
    return {
      status: page.status,
      headers: page.headers ?? {},
      body: typeof page.body === "string" ? Buffer.from(page.body) : (page.body ?? Buffer.from("")),
    };
  };

  let clock = NOW.getTime();
  const slept: number[] = [];
  const limiter = new HostRateLimiter({
    intervalMs: options.rateLimit?.intervalMs ?? 1000,
    burst: options.rateLimit?.burst ?? 1000,
    maxWaitMs: options.rateLimit?.maxWaitMs ?? 5000,
    now: () => clock,
    sleep: async (ms) => {
      slept.push(ms);
      clock += ms;
    },
  });
  const fetcher = createPageFetcher({
    guard: new SsrfGuard({ resolve: async () => [{ address: "93.184.216.34", family: 4 }] }),
    transport,
    rateLimiter: limiter,
    limits: {
      timeoutMs: 5000,
      maxBytes: 4096,
      maxRedirects: 3,
      maxTextChars: 1000,
      robotsCacheMs: 60_000,
      ...options.limits,
    },
    userAgent: "search-gateway-test",
    now: () => new Date(clock),
    allowUrl: options.allowUrl,
  });
  return { fetcher, calls, slept, limiter };
}

function expectFailure(outcome: PageFetchOutcome, code: string): Extract<PageFetchOutcome, { ok: false }> {
  if (outcome.ok) {
    assert.fail(`expected ${code}, but the fetch succeeded`);
  }
  assert.equal(outcome.code, code);
  return outcome;
}

const ALLOW = "User-agent: *\nAllow: /\n";

describe("bounded page fetch", () => {
  it("never requests a page that robots.txt disallows", async () => {
    const { fetcher, calls } = makeHarness({
      script: { robots: { status: 200, body: "User-agent: *\nDisallow: /private\n" } },
    });

    const outcome = await fetcher.fetch("https://docs.example.org/private/x");

    expectFailure(outcome, "robots_disallowed");
    assert.deepEqual(calls, ["https://docs.example.org/robots.txt"]);
  });

  it("treats a missing robots.txt as unrestricted", async () => {
    const { fetcher } = makeHarness({ script: { robots: { status: 404, body: "" } } });

    const outcome = await fetcher.fetch("https://docs.example.org/guide");

    assert.equal(outcome.ok, true);
  });

  it("fails closed when robots.txt cannot be retrieved", async () => {
    for (const robots of [{ status: 503, body: "" }, { status: 401, body: "" }, { status: 403, body: "" }, "error"] as const) {
      const { fetcher, calls } = makeHarness({ script: { robots } });

      const outcome = await fetcher.fetch("https://docs.example.org/guide");

      expectFailure(outcome, "robots_disallowed");
      assert.equal(calls.length, 1, "the page itself must not be requested");
    }
  });

  it("caches robots.txt per host", async () => {
    const { fetcher, calls } = makeHarness();

    await fetcher.fetch("https://docs.example.org/a");
    await fetcher.fetch("https://docs.example.org/b");

    assert.equal(calls.filter((url) => url.endsWith("/robots.txt")).length, 1);
  });

  it("refuses a body larger than max_bytes", async () => {
    const { fetcher, calls } = makeHarness({
      script: { defaultPage: { status: 200, headers: { "content-type": "text/html" }, body: Buffer.alloc(5000, 0x61) } },
      limits: { maxBytes: 1024 },
    });

    const outcome = await fetcher.fetch("https://docs.example.org/big");

    expectFailure(outcome, "too_large");
    assert.equal(calls.length, 2);
  });

  it("refuses content types it cannot render as text", async () => {
    const { fetcher } = makeHarness({
      script: {
        pages: {
          "/doc.pdf": { status: 200, headers: { "content-type": "application/pdf" }, body: "%PDF-1.4" },
          "/data.bin": { status: 200, headers: { "content-type": "application/octet-stream" }, body: Buffer.from([0, 1, 2]) },
        },
      },
    });

    expectFailure(await fetcher.fetch("https://docs.example.org/doc.pdf"), "unsupported_content_type");
    expectFailure(await fetcher.fetch("https://docs.example.org/data.bin"), "unsupported_content_type");
  });

  it("accepts plain text and XHTML as text", async () => {
    const { fetcher } = makeHarness({
      script: {
        pages: {
          "/notes.txt": { status: 200, headers: { "content-type": "text/plain; charset=utf-8" }, body: "plain notes" },
          "/page.xhtml": { status: 200, headers: { "content-type": "application/xhtml+xml" }, body: "<p>x</p>" },
        },
      },
    });

    const notes = await fetcher.fetch("https://docs.example.org/notes.txt");
    const page = await fetcher.fetch("https://docs.example.org/page.xhtml");

    assert.equal(notes.ok && notes.page.text, "plain notes");
    assert.equal(page.ok && page.page.text, "x");
  });

  it("reports HTTP errors without exposing the body", async () => {
    const { fetcher } = makeHarness({
      script: { defaultPage: { status: 404, headers: { "content-type": "text/html" }, body: "secret body" } },
    });

    const outcome = expectFailure(await fetcher.fetch("https://docs.example.org/missing"), "http_error");

    assert.equal(outcome.httpStatus, 404);
    assert.ok(!outcome.detail.includes("secret body"));
  });

  it("refuses a redirect that lands on a denied domain before requesting it", async () => {
    const { fetcher, calls } = makeHarness({
      script: {
        pages: {
          "/old": { status: 301, headers: { location: "https://pastebin.com/secret" }, body: "" },
          "/secret": { status: 200, headers: { "content-type": "text/html" }, body: PAGE_HTML },
        },
      },
      allowUrl: (url) =>
        new URL(url).hostname === "pastebin.com"
          ? { ok: false, detail: "Blocked by policy: url_domain_denied" }
          : { ok: true },
    });

    const outcome = await fetcher.fetch("https://docs.example.org/old");

    expectFailure(outcome, "policy_denied");
    assert.ok(calls.every((url) => new URL(url).hostname !== "pastebin.com"), "the denied host was requested");
  });

  it("follows redirects within the limit and records the final URL", async () => {
    const { fetcher, calls } = makeHarness({
      script: {
        pages: {
          "/old": { status: 301, headers: { location: "/new" }, body: "" },
          "/new": { status: 200, headers: { "content-type": "text/html" }, body: PAGE_HTML },
        },
      },
    });

    const outcome = await fetcher.fetch("https://docs.example.org/old");

    assert.equal(outcome.ok, true);
    assert.equal(outcome.ok && outcome.page.url, "https://docs.example.org/new");
    assert.deepEqual(
      calls.map((url) => new URL(url).pathname),
      ["/robots.txt", "/old", "/new"],
    );
  });

  it("stops after max_redirects hops", async () => {
    const { fetcher, calls } = makeHarness({
      script: {
        defaultPage: { status: 302, headers: { location: "/loop" }, body: "" },
      },
      limits: { maxRedirects: 2 },
    });

    const outcome = await fetcher.fetch("https://docs.example.org/start");

    expectFailure(outcome, "too_many_redirects");
    assert.equal(calls.filter((url) => !url.endsWith("/robots.txt")).length, 3);
  });

  it("turns a failed page transfer into a structured error", async () => {
    const transport: Transport = async (url) => {
      if (url.pathname === "/robots.txt") {
        return { status: 200, headers: { "content-type": "text/plain" }, body: Buffer.from(ALLOW) };
      }
      throw new Error("socket hang up");
    };
    const fetcher = createPageFetcher({
      guard: new SsrfGuard({ resolve: async () => [{ address: "93.184.216.34", family: 4 }] }),
      transport,
      rateLimiter: new HostRateLimiter({ intervalMs: 1000, burst: 10, maxWaitMs: 5000 }),
      limits: { timeoutMs: 5000, maxBytes: 4096, maxRedirects: 3, maxTextChars: 1000, robotsCacheMs: 60_000 },
      userAgent: "search-gateway-test",
      now: () => NOW,
    });

    const outcome = await fetcher.fetch("https://docs.example.org/guide");

    expectFailure(outcome, "transport_error");
  });

  it("applies the crawl-delay from robots.txt", async () => {
    const { fetcher, calls } = makeHarness({
      script: { robots: { status: 200, body: "User-agent: *\nAllow: /\nCrawl-delay: 10\n" } },
      rateLimit: { intervalMs: 1000, burst: 5, maxWaitMs: 3000 },
    });

    const first = await fetcher.fetch("https://docs.example.org/a");
    const second = await fetcher.fetch("https://docs.example.org/b");

    assert.equal(first.ok, true);
    expectFailure(second, "rate_limited");
    assert.equal(calls.filter((url) => !url.endsWith("/robots.txt")).length, 1);
  });

  it("spaces outbound requests per host at the configured rate", async () => {
    const { fetcher, calls, slept } = makeHarness({ rateLimit: { intervalMs: 1000, burst: 2, maxWaitMs: 5000 } });

    const first = await fetcher.fetch("https://docs.example.org/a");
    const second = await fetcher.fetch("https://docs.example.org/b");

    assert.equal(first.ok, true);
    assert.equal(second.ok, true);
    // First visit: robots.txt and the page use the burst. Second: robots.txt is cached, so one request waits one interval.
    assert.equal(calls.length, 3);
    assert.deepEqual(slept, [1000]);
  });
});

describe("fetched page model", () => {
  it("carries the untrusted flag, the fetch time and the SHA-256 of the body", async () => {
    const { fetcher } = makeHarness({ script: { robots: { status: 200, body: ALLOW } } });

    const outcome = await fetcher.fetch("https://docs.example.org/guide");

    assert.equal(outcome.ok, true);
    if (!outcome.ok) return;
    assert.deepEqual(outcome.page, {
      url: "https://docs.example.org/guide",
      status: 200,
      contentType: "text/html",
      text: "Hello world",
      untrusted: true,
      fetchedAt: NOW.toISOString(),
      contentHash: createHash("sha256").update(PAGE_HTML).digest("hex"),
      truncated: false,
    });
  });

  it("marks the text as truncated when it exceeds max_text_chars", async () => {
    const { fetcher } = makeHarness({
      limits: { maxTextChars: 10 },
      script: { defaultPage: { status: 200, headers: { "content-type": "text/plain" }, body: "0123456789abcdef" } },
    });

    const outcome = await fetcher.fetch("https://docs.example.org/long.txt");

    assert.equal(outcome.ok, true);
    if (!outcome.ok) return;
    assert.equal(outcome.page.text.length, 10);
    assert.equal(outcome.page.truncated, true);
    assert.equal(
      outcome.page.contentHash,
      createHash("sha256").update("0123456789abcdef").digest("hex"),
      "the hash covers the full body, not the truncated text",
    );
  });
});

describe("robots.txt matching", () => {
  const agent = "search-gateway-test";
  const check = (text: string, path: string): boolean => parseRobots(text, agent).allows(new URL(`https://x.example${path}`));

  it("allows everything when nothing matches", () => {
    assert.equal(check("User-agent: *\nDisallow: /private\n", "/public"), true);
    assert.equal(check("", "/anything"), true);
  });

  it("matches path prefixes, as the protocol defines, not directory names", () => {
    const text = "User-agent: *\nDisallow: /private\n";
    assert.equal(check(text, "/private"), false);
    assert.equal(check(text, "/private/x"), false);
    assert.equal(check(text, "/privateering"), false);
    assert.equal(check("User-agent: *\nDisallow: /private/\n", "/privateering"), true);
  });

  it("supports wildcards and the end-of-path marker", () => {
    const text = "User-agent: *\nDisallow: /*.pdf$\n";
    assert.equal(check(text, "/docs/report.pdf"), false);
    assert.equal(check(text, "/docs/report.pdfx"), true);
  });

  it("lets the longest matching rule win", () => {
    const text = "User-agent: *\nDisallow: /private\nAllow: /private/public\n";
    assert.equal(check(text, "/private/public/x"), true);
    assert.equal(check(text, "/private/secret"), false);
  });

  it("prefers allow when allow and disallow tie", () => {
    assert.equal(check("User-agent: *\nDisallow: /same\nAllow: /same\n", "/same"), true);
  });

  it("matches against the query string as well as the path", () => {
    assert.equal(check("User-agent: *\nDisallow: /*?print=\n", "/doc?print=yes"), false);
  });

  it("ignores comments and blank lines", () => {
    assert.equal(check("# rules\n\nUser-agent: * # everyone\nDisallow: /p # private\n", "/p/x"), false);
  });

  it("honors a group that names our user agent over the generic group", () => {
    const text = "User-agent: search-gateway-test\nDisallow: /\n\nUser-agent: *\nAllow: /\n";
    assert.equal(parseRobots(text, agent).allows(new URL("https://x.example/")), false);
    assert.equal(parseRobots(text, "other-bot").allows(new URL("https://x.example/")), true);
  });

  it("reads crawl-delay", () => {
    assert.equal(parseRobots("User-agent: *\nCrawl-delay: 7\n", agent).crawlDelaySeconds, 7);
    assert.equal(parseRobots("User-agent: *\n", agent).crawlDelaySeconds, undefined);
  });
});

describe("per-host rate limiting", () => {
  function makeRateLimiter(maxWaitMs = 5000) {
    let clock = 0;
    const slept: number[] = [];
    const limiter = new HostRateLimiter({
      intervalMs: 1000,
      burst: 2,
      maxWaitMs,
      now: () => clock,
      sleep: async (ms) => {
        slept.push(ms);
        clock += ms;
      },
    });
    return { limiter, slept };
  }

  it("lets a burst through, then spaces requests by the interval", async () => {
    const { limiter, slept } = makeRateLimiter();

    await limiter.acquire("a.example");
    await limiter.acquire("a.example");
    await limiter.acquire("a.example");

    assert.deepEqual(slept, [1000]);
  });

  it("tracks hosts independently", async () => {
    const { limiter, slept } = makeRateLimiter();

    await limiter.acquire("a.example");
    await limiter.acquire("b.example");

    assert.deepEqual(slept, []);
  });

  it("refuses instead of waiting longer than max_wait_ms", async () => {
    const { limiter } = makeRateLimiter(500);

    await limiter.acquire("a.example");
    await limiter.acquire("a.example");

    await assert.rejects(limiter.acquire("a.example"), (err: unknown) => err instanceof Error && err.name === "RateLimitError");
  });

  it("widens the interval when a crawl-delay requires it", async () => {
    const { limiter, slept } = makeRateLimiter();

    await limiter.acquire("a.example", { minIntervalMs: 6000 });
    await assert.rejects(limiter.acquire("a.example", { minIntervalMs: 6000 }));

    assert.deepEqual(slept, []);
  });
});

describe("html to text", () => {
  it("drops scripts, styles and comments, decodes entities and keeps readable text", () => {
    const html =
      "<html><head><style>p{color:red}</style><script>var x = 1;</script></head>" +
      "<body><!-- hidden --><h1>Title &amp; more</h1><p>First&#32;paragraph&nbsp;here.</p><p>A &lt;b&gt; tag &#169; &#x2713;</p></body></html>";

    const text = htmlToText(html, 1000);

    assert.equal(text, "Title & more\nFirst paragraph here.\nA <b> tag © ✓");
  });

  it("collapses whitespace and drops blank lines", () => {
    assert.equal(htmlToText("<p>one</p>\n\n\n   <p>two   three</p>", 1000), "one\ntwo three");
  });

  it("truncates to the limit", () => {
    assert.equal(htmlToText("<p>abcdefgh</p>", 3), "abc");
  });

  it("treats everything after an unterminated script tag as script, not page text", () => {
    assert.equal(htmlToText("<script>".repeat(20_000) + "tail", 1000), "");
    assert.equal(htmlToText("<p>a</p>" + "<b broken".repeat(20_000), 1000), "a");
  });
});

describe("transport helpers", () => {
  it("reads a stream up to the byte limit and refuses beyond it", async () => {
    const exact = await readLimited(Readable.from([Buffer.alloc(60), Buffer.alloc(40)]), 100);
    assert.equal(exact.length, 100);

    await assert.rejects(
      readLimited(Readable.from([Buffer.alloc(60), Buffer.alloc(60)]), 100),
      (err: unknown) => err instanceof Error && "code" in err && err.code === "ERR_BODY_TOO_LARGE",
    );
  });

  it("decompresses gzip, deflate and brotli bodies", () => {
    const body = Buffer.from("compressible text ".repeat(50));

    assert.deepEqual(decodeBody(gzipSync(body), "gzip"), body);
    assert.deepEqual(decodeBody(deflateSync(body), "deflate"), body);
    assert.deepEqual(decodeBody(brotliCompressSync(body), "br"), body);
    assert.deepEqual(decodeBody(body, undefined), body);
    assert.deepEqual(decodeBody(body, "identity"), body);
  });

  it("fails closed on an unknown content encoding", () => {
    assert.throws(() => decodeBody(Buffer.from("x"), "zstd"), /content-encoding/i);
  });
});

describe("node transport wiring", () => {
  function fakeRequestFactory(body: Buffer) {
    const seen: Array<{ url: string; options: Record<string, unknown>; headers: Record<string, string> }> = [];
    const request = ((url: URL, options: Record<string, unknown>, callback: (res: Readable & { statusCode?: number; headers?: Record<string, string> }) => void) => {
      seen.push({ url: url.toString(), options, headers: options.headers as Record<string, string> });
      const req = new EventEmitter() as EventEmitter & { end: () => void; destroy: () => void; setTimeout: () => void };
      req.setTimeout = () => undefined;
      req.destroy = () => undefined;
      req.end = () => {
        const res = Readable.from([body]) as Readable & { statusCode?: number; headers?: Record<string, string> };
        res.statusCode = 200;
        res.headers = { "content-type": "text/plain" };
        callback(res);
      };
      return req;
    }) as unknown as typeof import("node:https").request;
    return { request, seen };
  }

  it("pins the connection to the validated address and announces its user agent", async () => {
    const { request, seen } = fakeRequestFactory(Buffer.from("ok"));
    const transport = createNodeTransport({ request: () => request });
    const pinned: ResolvedAddress[] = [{ address: "93.184.216.34", family: 4 }];

    const response = await transport(new URL("https://docs.example.org/x"), pinned, {
      method: "GET",
      headers: { "user-agent": "search-gateway-test", accept: "text/html" },
      maxBytes: 100,
      timeoutMs: 1234,
    });

    assert.equal(response.status, 200);
    assert.equal(response.body.toString(), "ok");
    const call = seen[0];
    assert.ok(call);
    const lookup = call.options.lookup as unknown as (
      hostname: string,
      options: object,
      cb: (err: Error | null, address: string, family: number) => void,
    ) => void;
    lookup("docs.example.org", {}, (_err, address, family) => {
      assert.equal(address, "93.184.216.34");
      assert.equal(family, 4);
    });
    assert.equal(call.url, "https://docs.example.org/x");
    // The host comes from the URL (Host header, SNI, certificate check); only the address is pinned.
    assert.equal(call.options.hostname, undefined);
    assert.equal(call.options.timeout, 1234);
    assert.equal(call.headers["user-agent"], "search-gateway-test");
    assert.equal(call.headers.accept, "text/html");
  });
});
