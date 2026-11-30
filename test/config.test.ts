import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, it } from "node:test";
import { createBackend } from "../src/backends/registry.js";
import { loadConfigFile, parseConfig, parseConfigYaml } from "../src/config.js";
import { ConfigError } from "../src/errors.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const LOCAL_ONLY = { backends: { local: { indexPath: "./index.json" } } };

const tempDirs: string[] = [];
afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

function configError(raw: unknown): ConfigError {
  try {
    parseConfig(raw);
  } catch (err) {
    assert.ok(err instanceof ConfigError, `expected a ConfigError, got ${String(err)}`);
    return err;
  }
  return assert.fail("expected the configuration to be rejected");
}

describe("configuration", () => {
  it("loads the shipped example without any API keys in the environment", async () => {
    const config = await loadConfigFile(join(ROOT, "config.example.yaml"));

    assert.equal(config.search.backend, "local");
    assert.ok(config.backends.local?.indexPath.endsWith("local-index.example.json"));
    assert.ok(existsSync(config.backends.local?.indexPath ?? ""), "the example index is missing");
    assert.equal(config.fetch.enabled, true);
    assert.equal(config.audit.sink, "none");
    assert.equal(config.redaction.results, false);
  });

  it("applies safe defaults", () => {
    const config = parseConfig(LOCAL_ONLY);

    assert.equal(config.policy.default, "allow");
    assert.deepEqual(config.policy.domains, { allow: [], deny: [] });
    assert.deepEqual(config.policy.sources, { allow: [], deny: [] });
    assert.deepEqual(config.policy.query, { denyTerms: [], maxLength: 500 });
    assert.deepEqual(config.search, { backend: "local", limit: 10, maxLimit: 50 });
    assert.deepEqual(config.redaction.patterns, []);
    assert.deepEqual(config.fetch, {
      enabled: true,
      maxPages: 3,
      timeoutMs: 10_000,
      maxBytes: 1_048_576,
      maxRedirects: 3,
      maxTextChars: 20_000,
      robotsCacheMs: 3_600_000,
      rateLimit: { intervalMs: 1000, burst: 2, maxWaitMs: 5000 },
      userAgent: "search-gateway/0.1.0",
    });
    assert.deepEqual(config.audit, { sink: "none" });
  });

  it("infers the default backend when exactly one is configured", () => {
    assert.equal(parseConfig({ backends: { kagi: { apiKeyEnv: "KAGI_API_KEY" } } }).search.backend, "kagi");
  });

  it("requires an explicit choice when several backends are configured", () => {
    const err = configError({
      backends: { local: { indexPath: "./index.json" }, kagi: { apiKeyEnv: "KAGI_API_KEY" } },
    });
    assert.match(err.message, /search\.backend/);
  });

  it("fails closed when the selected backend is not configured", () => {
    const err = configError({ ...LOCAL_ONLY, search: { backend: "brave" } });
    assert.match(err.message, /brave/);
  });

  it("rejects a configuration with no backend at all", () => {
    assert.throws(() => parseConfig({}), ConfigError);
  });

  it("rejects unknown keys, unknown backends and out-of-range values", () => {
    const rejected = [
      { ...LOCAL_ONLY, policyy: {} },
      { ...LOCAL_ONLY, policy: { domains: { alow: ["example.org"] } } },
      { backends: { google: {} } },
      { ...LOCAL_ONLY, search: { limit: 0 } },
      { ...LOCAL_ONLY, search: { limit: 51 } },
      { ...LOCAL_ONLY, fetch: { maxPages: -1 } },
      { ...LOCAL_ONLY, fetch: { maxBytes: 0 } },
      { ...LOCAL_ONLY, fetch: { rateLimit: { burst: 0 } } },
      { ...LOCAL_ONLY, audit: { sink: "syslog" } },
      { ...LOCAL_ONLY, policy: { default: "maybe" } },
      { ...LOCAL_ONLY, policy: { sources: { allow: ["google"] } } },
    ];
    for (const raw of rejected) {
      assert.ok(configError(raw) instanceof ConfigError);
    }
  });

  it("rejects redaction patterns that do not compile", () => {
    const err = configError({ ...LOCAL_ONLY, redaction: { patterns: [{ label: "X", pattern: "(" }] } });
    assert.match(err.message, /pattern/);
  });

  it("rejects malformed domain rules", () => {
    const err = configError({ ...LOCAL_ONLY, policy: { domains: { deny: ["https://example.org/page"] } } });
    assert.match(err.message, /domain/);
  });

  it("accepts YAML with snake_case keys", () => {
    const config = parseConfigYaml(
      [
        "policy:",
        "  domains:",
        "    deny:",
        "      - corp.example",
        "backends:",
        "  local:",
        "    index_path: ./index.json",
        "fetch:",
        "  enabled: false",
        "audit:",
        "  sink: file",
        "  file:",
        "    path: ./audit.jsonl",
      ].join("\n"),
    );

    assert.deepEqual(config.policy.domains.deny, ["corp.example"]);
    assert.equal(config.fetch.enabled, false);
    assert.equal(config.audit.sink, "file");
  });

  it("resolves relative paths against the configuration file", async () => {
    const dir = await mkdtemp(join(tmpdir(), "search-gateway-config-"));
    tempDirs.push(dir);
    const path = join(dir, "config.yaml");
    await writeFile(
      path,
      ["backends:", "  local:", "    index_path: ./index.json", "audit:", "  sink: file", "  file:", "    path: ./logs/audit.jsonl"].join("\n"),
    );

    const config = await loadConfigFile(path);

    assert.equal(config.backends.local?.indexPath, join(dir, "index.json"));
    assert.deepEqual(config.audit, { sink: "file", file: { path: join(dir, "logs", "audit.jsonl") } });
  });

  it("reports a missing configuration file as a configuration error", async () => {
    await assert.rejects(loadConfigFile("/nonexistent/config.yaml"), ConfigError);
  });
});

describe("backend configuration", () => {
  it("fails closed when a selected API backend has no key", () => {
    assert.throws(() => createBackend("brave", {}, { env: {} }), ConfigError);
    assert.throws(() => createBackend("kagi", {}, { env: {} }), ConfigError);
    assert.throws(() => createBackend("tavily", { trainingOptOutConfirmed: true }, { env: {} }), ConfigError);
    assert.throws(() => createBackend("local", { indexPath: "./missing-index.json" }, {}), ConfigError);
    assert.throws(() => createBackend("searxng", {}, {}), ConfigError);
  });

  it("reads a key from the named environment variable", () => {
    const fetchFn: typeof fetch = async () => new Response("{}", { status: 200 });
    const brave = createBackend("brave", {}, { env: { BRAVE_API_KEY: "k" }, fetchFn });
    const kagi = createBackend("kagi", {}, { env: { KAGI_API_KEY: "k" }, fetchFn });

    assert.equal(brave.type, "brave");
    assert.equal(kagi.type, "kagi");
  });
});
