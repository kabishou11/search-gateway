import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createBackend } from "../src/backends/registry.js";
import { parseConfig, parseConfigYaml } from "../src/config.js";
import { ConfigError } from "../src/errors.js";
import { createGateway } from "../src/pipeline.js";

function mockFetch() {
  const calls: Array<{ url: string; body: Record<string, unknown>; headers: Record<string, string> }> = [];
  const fetchFn: typeof fetch = async (input, init) => {
    const headers = new Headers(init?.headers);
    calls.push({
      url: new URL(input instanceof Request ? input.url : String(input)).toString(),
      body: JSON.parse(String(init?.body)) as Record<string, unknown>,
      headers: Object.fromEntries([...headers.entries()].map(([name, value]) => [name.toLowerCase(), value])),
    });
    return new Response(
      JSON.stringify({ results: [{ title: "Cache", url: "https://a.example/cache", content: "a cache", score: 0.9 }] }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };
  return { calls, fetchFn };
}

const MINIMAL = { backends: { tavily: { apiKeyEnv: "TAVILY_API_KEY" } }, search: { backend: "tavily" as const } };
const QUERY = { query: "caching guide", limit: 5 };
const TRAINING_OPT_IN = /train|improve|feedback|log|personaliz/i;

describe("G. Tavily defaults", () => {
  it("does not opt in to the use of queries for training by default", () => {
    const config = parseConfig(MINIMAL);

    assert.equal(config.backends.tavily?.trainingOptOutConfirmed, false);
  });

  it("keeps the flag off when the configuration does not mention it", () => {
    const config = parseConfigYaml(
      ["backends:", "  tavily:", "    api_key_env: TAVILY_API_KEY", "search:", "  backend: tavily"].join("\n"),
    );

    assert.equal(config.backends.tavily?.trainingOptOutConfirmed, false);
  });

  it("rejects anything but an explicit boolean for the flag", () => {
    assert.throws(
      () => parseConfig({ ...MINIMAL, backends: { tavily: { trainingOptOutConfirmed: "yes" } } }),
      (err: unknown) => err instanceof ConfigError,
    );
  });

  it("refuses to send any query while the default stands", async () => {
    const { calls, fetchFn } = mockFetch();
    const backend = createBackend("tavily", { apiKeyEnv: "TAVILY_API_KEY" }, { env: { TAVILY_API_KEY: "tvly-test" }, fetchFn });

    await assert.rejects(backend.search(QUERY), (err: unknown) => err instanceof ConfigError && /training/i.test(err.message));

    assert.equal(calls.length, 0);
  });

  it("can be constructed without an API key while closed, and still sends nothing", async () => {
    const { calls, fetchFn } = mockFetch();
    const backend = createBackend("tavily", { apiKeyEnv: "TAVILY_API_KEY" }, { env: {}, fetchFn });

    await assert.rejects(backend.search(QUERY), (err: unknown) => err instanceof ConfigError && /training/i.test(err.message));

    assert.equal(calls.length, 0);
  });

  it("still needs an API key once the operator has confirmed the contractual opt-out", () => {
    assert.throws(
      () => createBackend("tavily", { apiKeyEnv: "TAVILY_API_KEY", trainingOptOutConfirmed: true }, { env: {} }),
      (err: unknown) => err instanceof ConfigError && /TAVILY_API_KEY/.test(err.message),
    );
  });

  it("sends no request field that would enable training or query-derived extras after opt-in", async () => {
    const { calls, fetchFn } = mockFetch();
    const backend = createBackend(
      "tavily",
      { apiKeyEnv: "TAVILY_API_KEY", trainingOptOutConfirmed: true },
      { env: { TAVILY_API_KEY: "tvly-test" }, fetchFn },
    );

    const hits = await backend.search(QUERY);

    assert.equal(calls.length, 1);
    assert.equal(calls[0]?.url, "https://api.tavily.com/search");
    assert.equal(calls[0]?.headers.authorization, "Bearer tvly-test");
    const body = calls[0]?.body ?? {};
    for (const [key, value] of Object.entries(body)) {
      if (TRAINING_OPT_IN.test(key)) {
        assert.ok(value === false || value === 0 || value === null, `${key} is enabled: ${String(value)}`);
      }
    }
    assert.equal(body.include_answer, false);
    assert.equal(body.include_raw_content, false);
    assert.equal(body.include_images, false);
    assert.equal(body.auto_parameters, false);
    assert.equal(body.query, "caching guide");
    assert.equal(body.max_results, 5);
    assert.deepEqual(hits, [{ url: "https://a.example/cache", title: "Cache", snippet: "a cache" }]);
  });

  it("keeps the default fail-closed through the whole search pipeline", async () => {
    const { calls, fetchFn } = mockFetch();
    const gateway = createGateway({
      config: parseConfig(MINIMAL),
      deps: { env: { TAVILY_API_KEY: "tvly-test" }, fetchFn },
      auditSink: { write: () => undefined },
    });

    const res = await gateway.search({ query: "caching guide" });

    assert.equal(res.ok, false);
    assert.equal(res.ok ? "" : res.error.code, "backend_not_configured");
    assert.equal(calls.length, 0);
  });
});
