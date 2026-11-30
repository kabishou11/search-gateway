import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createPageFetcher, type Transport } from "../src/fetch/pageFetcher.js";
import { HostRateLimiter } from "../src/fetch/rateLimit.js";
import { SsrfGuard, createPinnedLookup, isPublicAddress } from "../src/fetch/ssrf.js";
import type { ResolvedAddress, Resolver } from "../src/fetch/ssrf.js";

const PUBLIC: ResolvedAddress[] = [{ address: "93.184.216.34", family: 4 }];

function makeFetcher(options: { resolve?: Resolver; transport?: Transport } = {}) {
  const calls: string[] = [];
  const transport: Transport =
    options.transport ??
    (async (url) => {
      calls.push(url.toString());
      if (url.pathname === "/robots.txt") {
        return {
          status: 200,
          headers: { "content-type": "text/plain" },
          body: Buffer.from("User-agent: *\nAllow: /\n"),
        };
      }
      return {
        status: 200,
        headers: { "content-type": "text/html" },
        body: Buffer.from("<html><body><p>ok</p></body></html>"),
      };
    });
  const fetcher = createPageFetcher({
    guard: new SsrfGuard({ resolve: options.resolve ?? (async () => PUBLIC) }),
    transport,
    rateLimiter: new HostRateLimiter({ intervalMs: 1000, burst: 1000, maxWaitMs: 5000 }),
    limits: { timeoutMs: 5000, maxBytes: 4096, maxRedirects: 3, maxTextChars: 1000, robotsCacheMs: 60_000 },
    userAgent: "search-gateway-test",
    now: () => new Date("2026-11-30T12:00:00.000Z"),
  });
  return { fetcher, calls };
}

const BLOCKED_TARGETS = [
  "http://127.0.0.1/",
  "http://127.0.0.1:8080/admin",
  "http://10.0.0.1/",
  "http://169.254.169.254/latest/meta-data/",
  "http://192.168.1.1/router",
  "http://172.16.0.1/",
  "http://172.31.255.254/",
  "http://100.64.0.1/",
  "http://0.0.0.0/",
  "http://[::1]/",
  "http://[::]/",
  "http://[::ffff:127.0.0.1]/",
  "http://[::ffff:169.254.169.254]/",
  "http://[fc00::1]/",
  "http://[fd12:3456:789a::1]/",
  "http://[fe80::1]/",
  "http://localhost/",
  "http://LOCALHOST:3000/",
  "http://api.localhost/",
  "http://localhost./",
  "http://2130706433/",
  "http://0x7f.0.0.1/",
  "http://0177.0.0.1/",
  "http://127.1/",
  "file:///etc/passwd",
  "ftp://example.org/x",
  "gopher://example.org/_GET",
  "data:text/plain,hi",
  "javascript:alert(1)",
  "http://user:pass@example.org/",
  "http://intranetsvc/",
  "http://printer.local/",
  "http://db.internal/",
];

describe("F. SSRF protection", () => {
  for (const target of BLOCKED_TARGETS) {
    it(`refuses ${target} before any connection is made`, async () => {
      const { fetcher, calls } = makeFetcher();

      const outcome = await fetcher.fetch(target);

      if (outcome.ok) {
        assert.fail(`expected ${target} to be refused`);
      }
      assert.equal(outcome.code, "ssrf_blocked");
      assert.ok(outcome.detail.length > 0);
      assert.deepEqual(calls, []);
    });
  }

  it("refuses a hostname that resolves to a private address", async () => {
    const resolve: Resolver = async () => [{ address: "10.1.2.3", family: 4 }];
    const { fetcher, calls } = makeFetcher({ resolve });

    const outcome = await fetcher.fetch("http://public-looking.example.org/");

    assert.equal(outcome.ok, false);
    assert.deepEqual(calls, []);
  });

  it("refuses a hostname whose answer mixes public and private addresses", async () => {
    const resolve: Resolver = async () => [
      { address: "93.184.216.34", family: 4 },
      { address: "192.168.0.5", family: 4 },
    ];
    const { fetcher, calls } = makeFetcher({ resolve });

    const outcome = await fetcher.fetch("http://mixed.example.org/");

    assert.equal(outcome.ok, false);
    assert.deepEqual(calls, []);
  });

  it("refuses a hostname that cannot be resolved", async () => {
    const resolve: Resolver = async () => {
      throw new Error("ENOTFOUND");
    };
    const { fetcher, calls } = makeFetcher({ resolve });

    const outcome = await fetcher.fetch("http://does-not-exist.example.org/");

    assert.equal(outcome.ok, false);
    assert.deepEqual(calls, []);
  });

  it("refuses a redirect that lands on a link-local address", async () => {
    const calls: string[] = [];
    const transport: Transport = async (url) => {
      calls.push(url.toString());
      if (url.pathname === "/robots.txt") {
        return {
          status: 200,
          headers: { "content-type": "text/plain" },
          body: Buffer.from("User-agent: *\nAllow: /\n"),
        };
      }
      return {
        status: 302,
        headers: { location: "http://169.254.169.254/latest/meta-data/" },
        body: Buffer.from(""),
      };
    };
    const { fetcher } = makeFetcher({ transport });

    const outcome = await fetcher.fetch("https://docs.example.org/start");

    if (outcome.ok) {
      assert.fail("expected the redirect to be refused");
    }
    assert.equal(outcome.code, "ssrf_blocked");
    assert.deepEqual(
      calls.filter((url) => new URL(url).pathname !== "/robots.txt"),
      ["https://docs.example.org/start"],
      "a connection was attempted against the redirect target",
    );
  });

  it("allows a public hostname that resolves to public addresses", async () => {
    const { fetcher, calls } = makeFetcher();

    const outcome = await fetcher.fetch("https://docs.example.org/guide");

    assert.equal(outcome.ok, true);
    assert.deepEqual(
      calls.map((url) => new URL(url).pathname),
      ["/robots.txt", "/guide"],
    );
  });
});

describe("address classification", () => {
  const privateOrSpecial = [
    "127.0.0.1",
    "10.0.0.1",
    "169.254.169.254",
    "192.168.0.1",
    "172.16.0.1",
    "172.31.255.1",
    "100.64.0.1",
    "0.0.0.0",
    "0.1.2.3",
    "224.0.0.1",
    "255.255.255.255",
    "198.18.0.1",
    "192.0.2.1",
    "198.51.100.1",
    "203.0.113.5",
    "::1",
    "::",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "fc00::1",
    "fd00::1",
    "fe80::1",
    "ff02::1",
    "2001:db8::1",
    "64:ff9b::7f00:1",
    "2002:7f00:1::",
    "not-an-ip",
  ];
  const publicAddresses = ["8.8.8.8", "1.1.1.1", "93.184.216.34", "172.32.0.1", "100.128.0.1", "::ffff:8.8.8.8", "2606:4700::1111", "2001:4860:4860::8888"];

  for (const address of privateOrSpecial) {
    it(`treats ${address} as non-public`, () => {
      assert.equal(isPublicAddress(address), false);
    });
  }

  for (const address of publicAddresses) {
    it(`treats ${address} as public`, () => {
      assert.equal(isPublicAddress(address), true);
    });
  }
});

describe("pinned lookup", () => {
  const pinned: ResolvedAddress[] = [
    { address: "93.184.216.34", family: 4 },
    { address: "2606:4700::1111", family: 6 },
  ];

  it("answers with the pre-validated address instead of resolving again", () => {
    const lookup = createPinnedLookup(pinned);
    lookup("docs.example.org", {}, (_err, address, family) => {
      assert.equal(address, "93.184.216.34");
      assert.equal(family, 4);
    });
  });

  it("supports the all-addresses form", () => {
    const lookup = createPinnedLookup(pinned);
    lookup("docs.example.org", { all: true }, (err, addresses) => {
      assert.equal(err, null);
      assert.deepEqual(addresses, pinned);
    });
  });

  it("refuses to connect when there is no validated address", () => {
    const lookup = createPinnedLookup([]);
    lookup("docs.example.org", {}, (err) => {
      assert.ok(err instanceof Error);
      assert.equal((err as Error & { code?: string }).code, "ERR_SSRF_BLOCKED");
    });
  });
});
