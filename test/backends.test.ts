import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, it } from "node:test";
import { createBackend } from "../src/backends/registry.js";
import { BackendError, ConfigError } from "../src/errors.js";

interface RecordedCall {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
  /** Value of `init.redirect` passed to fetch. */
  redirect?: string;
}

function mockFetch(handler: (url: URL) => { status?: number; body?: unknown } | Promise<{ status?: number; body?: unknown }>) {
  const calls: RecordedCall[] = [];
  const fetchFn: typeof fetch = async (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    const headers = new Headers(init?.headers);
    let body: unknown;
    if (typeof init?.body === "string") {
      try {
        body = JSON.parse(init.body);
      } catch {
        body = init.body;
      }
    }
    calls.push({
      url: url.toString(),
      method: init?.method ?? "GET",
      headers: Object.fromEntries([...headers.entries()].map(([name, value]) => [name.toLowerCase(), value])),
      body,
      redirect: init?.redirect,
    });
    const response = await handler(url);
    return new Response(JSON.stringify(response.body ?? {}), {
      status: response.status ?? 200,
      headers: { "content-type": "application/json" },
    });
  };
  return { calls, fetchFn };
}

const tempDirs: string[] = [];
afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

async function writeIndex(documents: unknown): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "search-gateway-index-"));
  tempDirs.push(dir);
  const path = join(dir, "index.json");
  await writeFile(path, JSON.stringify(documents));
  return path;
}

async function capture<T>(promise: Promise<T>): Promise<{ error: unknown; value: T }> {
  try {
    return { error: undefined, value: await promise };
  } catch (error) {
    return { error, value: undefined as T };
  }
}

describe("SearXNG adapter", () => {
  const config = { baseUrl: "http://searx.internal.example", engines: ["wikipedia", "openalex"] };

  it("queries the operator's instance through its JSON API with the engine allowlist", async () => {
    const { calls, fetchFn } = mockFetch(() => ({ body: { results: [] } }));
    const backend = createBackend("searxng", config, { fetchFn });

    await backend.search({ query: "caching guide", limit: 5 });

    assert.equal(
      calls[0]?.url,
      "http://searx.internal.example/search?q=caching+guide&format=json&engines=wikipedia%2Copenalex&categories=general&language=en",
    );
    assert.equal(calls[0]?.redirect, "error");
  });

  it("keeps only results produced by allow-listed engines", async () => {
    const { fetchFn } = mockFetch(() => ({
      body: {
        results: [
          { url: "https://en.wikipedia.org/wiki/Cache", title: "Cache", content: "wiki", engines: ["wikipedia"], engine: "wikipedia" },
          { url: "https://a.example/x", title: "x", content: "y", engines: ["wikipedia", "openalex"], engine: "wikipedia" },
          { url: "https://b.example/z", title: "z", content: "w", engines: ["somethingelse"], engine: "somethingelse" },
          { url: "https://c.example/n", title: "n", content: "o" },
        ],
        unresponsive_engines: ["wikipedia"],
      },
    }));
    const backend = createBackend("searxng", config, { fetchFn });

    const hits = await backend.search({ query: "caching guide", limit: 10 });

    assert.deepEqual(
      hits.map((hit) => hit.url),
      ["https://en.wikipedia.org/wiki/Cache", "https://a.example/x"],
    );
    assert.equal(hits[0]?.engine, "wikipedia");
  });

  it("fails closed when the instance has not enabled the JSON format", async () => {
    const { fetchFn } = mockFetch(() => ({ status: 403 }));
    const backend = createBackend("searxng", config, { fetchFn });

    const { error } = await capture(backend.search({ query: "caching guide", limit: 5 }));

    assert.ok(error instanceof BackendError);
    assert.match(error.message, /json/i);
  });

  it("requires a base URL and a non-empty engine allowlist", () => {
    assert.throws(() => createBackend("searxng", { engines: ["wikipedia"] }, {}), ConfigError);
    assert.throws(() => createBackend("searxng", { baseUrl: "http://searx.internal.example" }, {}), ConfigError);
    assert.throws(() => createBackend("searxng", { baseUrl: "http://searx.internal.example", engines: [] }, {}), ConfigError);
    assert.throws(() => createBackend("searxng", { ...config, baseUrl: "ftp://searx.internal.example" }, {}), ConfigError);
  });

  it("refuses engines that scrape search-engine result pages", () => {
    for (const engine of ["google", "www.google.com", "bing", "news.google", "baidu", "yandex", "duckduckgo"]) {
      assert.throws(
        () => createBackend("searxng", { baseUrl: "http://searx.internal.example", engines: ["wikipedia", engine] }, {}),
        (err: unknown) => err instanceof ConfigError && /search-engine result page/i.test(err.message),
        engine,
      );
    }
  });

  it("fails closed on a response that is not JSON", async () => {
    const fetchFn: typeof fetch = async () => new Response("<html>not json</html>", { status: 200 });
    const backend = createBackend("searxng", config, { fetchFn });

    const { error } = await capture(backend.search({ query: "caching guide", limit: 5 }));

    assert.ok(error instanceof BackendError);
  });
});

describe("Brave Search adapter", () => {
  const braveResponse = {
    web: { results: [{ title: "Cache", url: "https://a.example/cache", description: "a cache" }] },
    query: { original: "caching guide" },
  };

  it("calls the official endpoint with the subscription token read from the environment", async () => {
    const { calls, fetchFn } = mockFetch(() => ({ body: braveResponse }));
    const backend = createBackend("brave", { apiKeyEnv: "BRAVE_API_KEY" }, { env: { BRAVE_API_KEY: "bsk-test-token" }, fetchFn });

    const hits = await backend.search({ query: "caching guide", limit: 3 });

    assert.equal(calls[0]?.url, "https://api.search.brave.com/res/v1/web/search?q=caching+guide&count=3");
    assert.equal(calls[0]?.headers["x-subscription-token"], "bsk-test-token");
    assert.deepEqual(hits, [{ url: "https://a.example/cache", title: "Cache", snippet: "a cache" }]);
  });

  it("accepts a literal key from configuration", async () => {
    const { calls, fetchFn } = mockFetch(() => ({ body: braveResponse }));
    const backend = createBackend("brave", { apiKey: "bsk-literal" }, { env: {}, fetchFn });

    await backend.search({ query: "caching guide", limit: 3 });

    assert.equal(calls[0]?.headers["x-subscription-token"], "bsk-literal");
  });

  it("caps the page size at the documented maximum", async () => {
    const { calls, fetchFn } = mockFetch(() => ({ body: braveResponse }));
    const backend = createBackend("brave", { apiKey: "k" }, { env: {}, fetchFn });

    await backend.search({ query: "caching guide", limit: 50 });

    assert.match(calls[0]?.url ?? "", /count=20$/);
  });

  it("drops result URLs that embed credentials", async () => {
    const { fetchFn } = mockFetch(() => ({
      body: {
        web: {
          results: [
            { title: "Secret", url: "https://user:pass@a.example/cache", description: "no" },
            { title: "Cache", url: "https://a.example/cache", description: "a cache" },
          ],
        },
      },
    }));
    const backend = createBackend("brave", { apiKey: "k" }, { env: {}, fetchFn });

    const hits = await backend.search({ query: "caching guide", limit: 3 });

    assert.deepEqual(hits, [{ url: "https://a.example/cache", title: "Cache", snippet: "a cache" }]);
  });

  it("fails closed when no API key is available", () => {
    assert.throws(
      () => createBackend("brave", { apiKeyEnv: "BRAVE_API_KEY" }, { env: {} }),
      (err: unknown) => err instanceof ConfigError && /BRAVE_API_KEY/.test(err.message),
    );
  });

  it("reports an unauthorized response without exposing the key", async () => {
    const { fetchFn } = mockFetch(() => ({ status: 401 }));
    const backend = createBackend("brave", { apiKey: "bsk-secret-value" }, { env: {}, fetchFn });

    const { error } = await capture(backend.search({ query: "caching guide", limit: 3 }));

    assert.ok(error instanceof BackendError);
    assert.equal(error.status, 401);
    assert.ok(!error.message.includes("bsk-secret-value"));
  });
});

describe("Kagi adapter", () => {
  it("posts the query to the official endpoint with a bearer token", async () => {
    const { calls, fetchFn } = mockFetch(() => ({
      body: {
        meta: { id: "abc", node: "eu", ms: 120 },
        data: { search: [{ url: "https://a.example/cache", title: "Cache", snippet: "a cache" }], image: [] },
      },
    }));
    const backend = createBackend("kagi", { apiKeyEnv: "KAGI_API_KEY" }, { env: { KAGI_API_KEY: "kagi-test" }, fetchFn });

    const hits = await backend.search({ query: "caching guide", limit: 3 });

    assert.equal(calls[0]?.url, "https://kagi.com/api/v1/search");
    assert.equal(calls[0]?.method, "POST");
    assert.equal(calls[0]?.headers.authorization, "Bearer kagi-test");
    assert.deepEqual(calls[0]?.body, { query: "caching guide", limit: 3 });
    assert.deepEqual(hits, [{ url: "https://a.example/cache", title: "Cache", snippet: "a cache" }]);
  });

  it("also reads the older results[].t response shape", async () => {
    const { fetchFn } = mockFetch(() => ({
      body: { meta: { api_balance: 900 }, results: [{ t: "Cache", url: "https://a.example/cache", snippet: "a cache" }] },
    }));
    const backend = createBackend("kagi", { apiKey: "kagi-test" }, { env: {}, fetchFn });

    const hits = await backend.search({ query: "caching guide", limit: 3 });

    assert.deepEqual(hits, [{ url: "https://a.example/cache", title: "Cache", snippet: "a cache" }]);
  });

  it("fails closed when no API key is available", () => {
    assert.throws(() => createBackend("kagi", {}, { env: {} }), ConfigError);
  });
});

describe("local index adapter", () => {
  const index = {
    documents: [
      {
        url: "https://docs.example.org/caching",
        title: "Caching guide",
        text: "How to configure caching for the reverse proxy.",
        keywords: ["cache", "nginx"],
      },
      { url: "https://docs.example.org/logging", title: "Logging", text: "Configure log rotation.", keywords: ["logs"] },
      {
        url: "https://docs.example.org/proxy",
        title: "Reverse proxy caching",
        text: "Caching in front of a reverse proxy.",
        keywords: ["proxy"],
      },
    ],
  };

  it("ranks documents from the file-backed index and returns the best matches", async () => {
    const backend = createBackend("local", { indexPath: await writeIndex(index) }, {});

    const hits = await backend.search({ query: "caching nginx", limit: 2 });

    assert.deepEqual(
      hits.map((hit) => hit.url),
      ["https://docs.example.org/caching", "https://docs.example.org/proxy"],
    );
    assert.ok((hits[0]?.snippet.length ?? 0) > 0);
    assert.equal(hits[0]?.title, "Caching guide");
    assert.match(hits[0]?.snippet ?? "", /How to configure caching/);
  });

  it("returns nothing when no term matches", async () => {
    const backend = createBackend("local", { indexPath: await writeIndex(index) }, {});

    assert.deepEqual(await backend.search({ query: "kerberos", limit: 5 }), []);
  });

  it("accepts a bare array as the index format", async () => {
    const backend = createBackend(
      "local",
      { indexPath: await writeIndex([{ url: "https://docs.example.org/a", title: "A", text: "kerberos setup" }]) },
      {},
    );

    const hits = await backend.search({ query: "kerberos", limit: 5 });

    assert.equal(hits[0]?.url, "https://docs.example.org/a");
  });

  it("fails closed when the index file is missing or malformed", async () => {
    const malformedPath = await writeIndex("{not json");
    assert.throws(() => createBackend("local", { indexPath: "/nonexistent/index.json" }, {}), ConfigError);
    assert.throws(() => createBackend("local", { indexPath: malformedPath }, {}), (err: unknown) => err instanceof ConfigError);
  });

  it("rejects an entry without a URL", async () => {
    const indexPath = await writeIndex([{ title: "A" }]);
    assert.throws(() => createBackend("local", { indexPath }, {}), ConfigError);
  });

  it("rejects an entry whose URL embeds credentials or is not http(s)", async () => {
    for (const url of ["https://user:pass@docs.example.org/a", "file:///etc/passwd", "javascript:alert(1)"]) {
      const indexPath = await writeIndex([{ url, title: "A", text: "caching" }]);
      assert.throws(() => createBackend("local", { indexPath }, {}), ConfigError);
    }
  });
});

describe("official API adapters share their failure handling", () => {
  it("turn a network failure into a BackendError", async () => {
    const fetchFn: typeof fetch = async () => {
      throw new TypeError("fetch failed");
    };
    const backend = createBackend("brave", { apiKey: "k" }, { env: {}, fetchFn });

    const { error } = await capture(backend.search({ query: "caching guide", limit: 3 }));

    assert.ok(error instanceof BackendError);
  });

  it("time out instead of hanging", async () => {
    const fetchFn: typeof fetch = (_input, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(init.signal?.reason));
      });
    const backend = createBackend("kagi", { apiKey: "k" }, { env: {}, fetchFn, timeoutMs: 20 });

    const { error } = await capture(backend.search({ query: "caching guide", limit: 3 }));

    assert.ok(error instanceof BackendError);
    assert.match(error.message, /timed out/);
  });

  it("never follow redirects with credentials attached", async () => {
    const { calls, fetchFn } = mockFetch(() => ({ status: 302 }));
    const brave = createBackend("brave", { apiKey: "k" }, { env: {}, fetchFn });
    const kagi = createBackend("kagi", { apiKey: "k" }, { env: {}, fetchFn });
    const tavily = createBackend("tavily", { apiKey: "k", trainingOptOutConfirmed: true }, { env: {}, fetchFn });

    await capture(brave.search({ query: "a", limit: 1 }));
    await capture(kagi.search({ query: "a", limit: 1 }));
    await capture(tavily.search({ query: "a", limit: 1 }));

    assert.deepEqual(
      calls.map((call) => call.redirect),
      ["error", "error", "error"],
    );
  });
});
