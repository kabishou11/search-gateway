import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, it } from "node:test";
import type { AuditSink } from "../src/audit/types.js";
import { FileAuditSink, MemoryAuditSink } from "../src/audit/sinks.js";
import { buildPageFetcher, type Transport } from "../src/fetch/pageFetcher.js";
import {
  FIXED_TIME,
  FakeBackend,
  FailingSink,
  FakeFetcher,
  ThrowingBackend,
  assertFailed,
  assertOk,
  fetched,
  hit,
  makeConfig,
  makeGateway,
} from "./helpers.js";

const tempDirs: string[] = [];

async function tempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "search-gateway-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

const EMAIL = "alice.wu@corp.example.com";
const API_KEY = "sk-live-9f3bQ7xLm2Rt8Vz4Hd6Yc1Nb0Ga5Es3Pr7Uw";
const INTERNAL_ID = "ACME-4471";
const SENSITIVE = [EMAIL, API_KEY, INTERNAL_ID];
const SENSITIVE_QUERY = `reach ${EMAIL} with key ${API_KEY} about ticket ${INTERNAL_ID}`;
const REDACTED_QUERY = "reach [EMAIL] with key [SECRET] about ticket [INTERNAL_ID]";
const GUIDE_URL = "https://docs.example.org/guide";
const OTHER_URL = "https://docs.example.org/other";
const DENIED_URL = "https://wiki.corp.example/page";

const sensitiveConfig = () =>
  makeConfig({ redaction: { patterns: [{ label: "INTERNAL_ID", pattern: "\\bACME-\\d{3,}\\b" }] } });

function expectNoSensitiveMaterial(serialized: string): void {
  for (const value of SENSITIVE) {
    assert.ok(!serialized.includes(value), `raw value leaked: ${value}`);
  }
}

describe("search pipeline", () => {
  describe("A. policy allow", () => {
    it("a permitted query proceeds to the backend and its results come back", async () => {
      const config = makeConfig({ policy: { domains: { allow: ["docs.example.org"] } } });
      const backend = new FakeBackend([hit({ title: "Caching guide" })]);
      const { gateway } = makeGateway({ config, backend, fetcher: null });

      const res = await gateway.search({ query: "site:docs.example.org caching guide" });

      assertOk(res);
      assert.equal(backend.calls.length, 1);
      assert.equal(backend.calls[0]?.query, "site:docs.example.org caching guide");
      assert.equal(res.policy.decision, "allow");
      assert.equal(res.backend, "local");
      assert.equal(res.results.length, 1);
      assert.equal(res.results[0]?.url, GUIDE_URL);
      assert.equal(res.results[0]?.untrusted, true);
    });
  });

  describe("B. policy deny", () => {
    it("a query for a denied domain is blocked with a structured denial and the backend is never called", async () => {
      const config = makeConfig({ policy: { domains: { deny: ["pastebin.com"] } } });
      const backend = new FakeBackend([hit()]);
      const { gateway } = makeGateway({ config, backend, fetcher: null });

      const res = await gateway.search({ query: "site:pastebin.com leaked credentials" });

      assertFailed(res, "policy_denied");
      const failed = res;
      assert.deepEqual(failed.policy, {
        decision: "deny",
        subject: "query",
        reason: "query_domain_denied",
        rule: { list: "domains.deny", index: 0, pattern: "pastebin.com" },
      });
      assert.equal(backend.calls.length, 0);
    });

    it("a denied term in the query is blocked and the backend is never called", async () => {
      const config = makeConfig({ policy: { query: { denyTerms: ["project phoenix"] } } });
      const backend = new FakeBackend([hit()]);
      const { gateway } = makeGateway({ config, backend, fetcher: null });

      const res = await gateway.search({ query: "budget for project phoenix" });

      assertFailed(res, "policy_denied");
      const failed = res;
      assert.equal(failed.policy?.reason, "query_term_denied");
      assert.ok(!JSON.stringify(res).includes("project phoenix"), "the denial echoes the denied term");
      assert.equal(backend.calls.length, 0);
    });

    it("a backend outside the source allow list is blocked and the backend is never called", async () => {
      const config = makeConfig({
        policy: { sources: { allow: ["brave"] } },
        backends: { local: { indexPath: "./x.json" }, brave: { apiKeyEnv: "BRAVE_API_KEY" } },
        search: { backend: "local" },
      });
      const backend = new FakeBackend([hit()]);
      const { gateway } = makeGateway({ config, backend, fetcher: null });

      const res = await gateway.search({ query: "caching guide" });

      assertFailed(res, "policy_denied");
      const failed = res;
      assert.equal(failed.policy?.reason, "backend_not_allowed");
      assert.equal(backend.calls.length, 0);
    });

    it("results whose URL is on a denied domain are dropped and reported as denials", async () => {
      const config = makeConfig({ policy: { domains: { deny: ["corp.example"] } } });
      const backend = new FakeBackend([
        hit({ url: GUIDE_URL }),
        hit({ url: DENIED_URL, title: "Internal wiki" }),
        hit({ url: OTHER_URL, title: "Other" }),
      ]);
      const fetcher = new FakeFetcher(fetched());
      const { gateway } = makeGateway({ config, backend, fetcher });

      const res = await gateway.search({ query: "project phoenix" });

      assertOk(res);
      assert.deepEqual(
        res.results.map((result) => result.url),
        [GUIDE_URL, OTHER_URL],
      );
      assert.deepEqual(res.denied, [
        {
          reason: "url_domain_denied",
          rule: { list: "domains.deny", index: 0, pattern: "corp.example" },
          count: 1,
        },
      ]);
      assert.ok(!JSON.stringify(res).includes(DENIED_URL), "a denied result URL reached the caller");
      assert.deepEqual(fetcher.calls, [GUIDE_URL, OTHER_URL]);
    });

    it("denials are audited without any query text", async () => {
      const sink = new MemoryAuditSink();
      const config = makeConfig({ policy: { domains: { deny: ["corp.example"] } } });
      const { gateway } = makeGateway({ config, sink, fetcher: null });

      await gateway.search({ query: "site:wiki.corp.example project phoenix budget" });

      assert.equal(sink.records.length, 1);
      const record = sink.records[0];
      assert.ok(record);
      assert.equal(record.decision, "deny");
      assert.equal(record.code, "query_domain_denied");
      assert.equal(record.query, undefined);
      assert.ok(!JSON.stringify(record).includes("phoenix"));
    });
  });

  describe("C. query redaction", () => {
    it("the backend receives only the minimized query", async () => {
      const backend = new FakeBackend([hit()]);
      const { gateway } = makeGateway({ config: sensitiveConfig(), backend, fetcher: null });

      const res = await gateway.search({ query: SENSITIVE_QUERY });

      assertOk(res);
      assert.equal(backend.calls.length, 1);
      const sent = backend.calls[0];
      assert.ok(sent);
      assert.equal(sent.query, REDACTED_QUERY);
      expectNoSensitiveMaterial(JSON.stringify(sent));
      assert.deepEqual(Object.keys(sent).sort(), ["limit", "query"]);
      assert.equal(res.query.text, REDACTED_QUERY);
      assert.equal(res.query.redacted, true);
      assert.deepEqual(res.query.redactions, { email: 1, secret: 1, internal_id: 1 });
    });

    it("fail closed: a query that is nothing but sensitive material is not sent", async () => {
      const backend = new FakeBackend([hit()]);
      const { gateway } = makeGateway({ config: sensitiveConfig(), backend, fetcher: null });

      const res = await gateway.search({ query: `${EMAIL} ${API_KEY}` });

      assertFailed(res, "redaction_failed");
      assert.equal(backend.calls.length, 0);
      expectNoSensitiveMaterial(JSON.stringify(res));
    });
  });

  describe("D. audit hygiene", () => {
    it("the audit record holds the redacted query and metadata, never the raw values", async () => {
      const sink = new MemoryAuditSink();
      const backend = new FakeBackend([hit()]);
      const fetcher = new FakeFetcher(fetched({ contentHash: "b".repeat(64) }));
      const { gateway } = makeGateway({ config: sensitiveConfig(), backend, fetcher, sink });

      const res = await gateway.search({ query: SENSITIVE_QUERY });

      assertOk(res);
      assert.equal(sink.records.length, 1);
      const record = sink.records[0];
      assert.ok(record);
      expectNoSensitiveMaterial(JSON.stringify(record));
      assert.equal(record.decision, "allow");
      assert.equal(record.backend, "local");
      assert.equal(record.time, FIXED_TIME.toISOString());
      assert.equal(record.query?.redacted, REDACTED_QUERY);
      assert.deepEqual(record.citationHashes, [res.results[0]?.citation.contentHash]);
    });

    it("the local audit file holds only redacted query material and metadata", async () => {
      const path = join(await tempDir(), "audit", "audit.jsonl");
      const sink = new FileAuditSink({ path });
      const backend = new FakeBackend([hit()]);
      const { gateway } = makeGateway({ config: sensitiveConfig(), backend, fetcher: null, sink });

      await gateway.search({ query: SENSITIVE_QUERY });

      const lines = (await readFile(path, "utf8")).trim().split("\n");
      assert.equal(lines.length, 1);
      expectNoSensitiveMaterial(lines[0] ?? "");
      const record = JSON.parse(lines[0] ?? "{}") as { query?: { redacted: string }; backend?: string };
      assert.equal(record.query?.redacted, REDACTED_QUERY);
      assert.equal(record.backend, "local");
    });

    it("fail closed: an audit sink that cannot record fails the request", async () => {
      const backend = new FakeBackend([hit()]);
      const { gateway } = makeGateway({ backend, fetcher: null, sink: new FailingSink() });

      const res = await gateway.search({ query: "caching guide" });

      assertFailed(res, "audit_write_failed");
      const failed = res;
      assert.ok(!("results" in failed), "results were returned although the audit write failed");
    });
  });

  describe("E. citations", () => {
    it("a successful path with bounded fetch returns url, fetch time and content hash", async () => {
      const fetchedAt = "2026-11-30T12:00:01.000Z";
      const contentHash = createHash("sha256").update("<html><body>guide</body></html>").digest("hex");
      const fetcher = new FakeFetcher(fetched({ text: "Extracted guide text.", fetchedAt, contentHash }));
      const { gateway } = makeGateway({ backend: new FakeBackend([hit({ url: GUIDE_URL })]), fetcher });

      const res = await gateway.search({ query: "caching guide" });

      assertOk(res);
      assert.deepEqual(fetcher.calls, [GUIDE_URL]);
      const result = res.results[0];
      assert.ok(result);
      assert.deepEqual(result.citation, { url: GUIDE_URL, fetchedAt, contentHash, hashOf: "page", untrusted: true });
      assert.deepEqual(res.citations, [result.citation]);
      assert.equal(result.content, "Extracted guide text.");
      assert.equal(result.untrusted, true);
      assert.deepEqual(result.fetch, { status: "fetched" });
      assert.deepEqual(res.fetch, { requested: true, fetched: 1, skipped: 0, failed: 0 });
    });

    it("results that were not fetched cite the snippet hash and the retrieval time", async () => {
      const defaults = hit();
      const snippetHash = createHash("sha256").update(`${defaults.title}\n${defaults.snippet}`).digest("hex");
      const { gateway } = makeGateway({ backend: new FakeBackend([hit({ url: GUIDE_URL })]), fetcher: null });

      const res = await gateway.search({ query: "caching guide" });

      assertOk(res);
      assert.deepEqual(res.results[0]?.citation, {
        url: GUIDE_URL,
        fetchedAt: FIXED_TIME.toISOString(),
        contentHash: snippetHash,
        hashOf: "snippet",
        untrusted: true,
      });
      assert.equal(res.results[0]?.content, undefined);
      assert.deepEqual(res.results[0]?.fetch, { status: "not_requested" });
    });
  });

  describe("bounded fetch inside a search", () => {
    it("only fetch.max_pages pages are fetched; the rest are skipped", async () => {
      const config = makeConfig({ fetch: { enabled: true, maxPages: 1 } });
      const backend = new FakeBackend([
        hit({ url: GUIDE_URL }),
        hit({ url: OTHER_URL }),
        hit({ url: "https://docs.example.org/third" }),
      ]);
      const { gateway, fetcher } = makeGateway({ config, backend });

      const res = await gateway.search({ query: "caching guide" });

      assertOk(res);
      assert.deepEqual(fetcher?.calls, [GUIDE_URL]);
      assert.equal(res.results[0]?.fetch.status, "fetched");
      assert.equal(res.results[1]?.fetch.status, "skipped");
      assert.equal(res.results[2]?.fetch.status, "skipped");
      assert.equal(res.results[1]?.citation.hashOf, "snippet");
    });

    it("does not return content when a fetch lands on a denied domain", async () => {
      const config = makeConfig({ policy: { domains: { deny: ["pastebin.com"] } } });
      const fetcher = new FakeFetcher(
        fetched({ url: "https://pastebin.com/secret", text: "should not be returned", contentHash: "b".repeat(64) }),
      );
      const { gateway } = makeGateway({
        config,
        backend: new FakeBackend([hit({ url: GUIDE_URL })]),
        fetcher,
      });

      const res = await gateway.search({ query: "caching guide" });

      assertOk(res);
      assert.equal(fetcher.calls.length, 1);
      assert.equal(res.results[0]?.url, GUIDE_URL);
      assert.equal(res.results[0]?.content, undefined);
      assert.equal(res.results[0]?.citation.hashOf, "snippet");
      assert.equal(res.results[0]?.citation.url, GUIDE_URL);
      assert.equal(res.results[0]?.fetch.status, "blocked");
      assert.deepEqual(res.fetch, { requested: true, fetched: 0, skipped: 0, failed: 1 });
    });

    it("a page that cannot be fetched does not fail the search", async () => {
      const fetcher = new FakeFetcher({ ok: false, code: "robots_disallowed", detail: "disallowed by robots.txt" });
      const { gateway } = makeGateway({ backend: new FakeBackend([hit({ url: GUIDE_URL })]), fetcher });

      const res = await gateway.search({ query: "caching guide" });

      assertOk(res);
      assert.deepEqual(res.results[0]?.fetch, { status: "robots_disallowed", detail: "disallowed by robots.txt" });
      assert.equal(res.results[0]?.content, undefined);
      assert.deepEqual(res.fetch, { requested: true, fetched: 0, skipped: 0, failed: 1 });
    });

    it("the per-request flag overrides the configuration in both directions", async () => {
      const enabled = makeGateway({ config: makeConfig({ fetch: { enabled: true } }), backend: new FakeBackend([hit()]) });
      const resOff = await enabled.gateway.search({ query: "caching guide", fetch: false });
      assertOk(resOff);
      assert.equal(enabled.fetcher?.calls.length, 0);
      assert.deepEqual(resOff.results[0]?.fetch, { status: "not_requested" });
      assert.deepEqual(resOff.fetch, { requested: false, fetched: 0, skipped: 0, failed: 0 });

      const disabled = makeGateway({ config: makeConfig({ fetch: { enabled: false } }), backend: new FakeBackend([hit()]) });
      const resOn = await disabled.gateway.search({ query: "caching guide", fetch: true });
      assertOk(resOn);
      assert.equal(disabled.fetcher?.calls.length, 1);
      assert.equal(resOn.results[0]?.fetch.status, "fetched");
    });
  });

  describe("optional result-side redaction", () => {
    const snippet = `Contact ${EMAIL} for ticket ${INTERNAL_ID}`;

    it("is off by default: snippets and page text are returned as received", async () => {
      const fetcher = new FakeFetcher(fetched({ text: `Owner: ${EMAIL}` }));
      const { gateway } = makeGateway({
        backend: new FakeBackend([hit({ url: GUIDE_URL, snippet })]),
        fetcher,
      });

      const res = await gateway.search({ query: "caching guide" });

      assertOk(res);
      assert.equal(res.results[0]?.snippet, snippet);
      assert.equal(res.results[0]?.content, `Owner: ${EMAIL}`);
    });

    it("strips sensitive material from snippets and page text when enabled", async () => {
      const fetcher = new FakeFetcher(fetched({ text: `Owner: ${EMAIL}` }));
      const { gateway } = makeGateway({
        config: makeConfig({
          redaction: { results: true, patterns: [{ label: "INTERNAL_ID", pattern: "\\bACME-\\d{3,}\\b" }] },
        }),
        backend: new FakeBackend([hit({ url: GUIDE_URL, snippet })]),
        fetcher,
      });

      const res = await gateway.search({ query: "caching guide" });

      assertOk(res);
      assert.equal(res.results[0]?.snippet, "Contact [EMAIL] for ticket [INTERNAL_ID]");
      assert.equal(res.results[0]?.content, "Owner: [EMAIL]");
      expectNoSensitiveMaterial(JSON.stringify(res));
    });
  });

  describe("fail-closed behavior", () => {
    it("a backend error becomes a structured failure that does not echo the raw query", async () => {
      const backend = new ThrowingBackend(new Error("upstream unavailable"));
      const { gateway } = makeGateway({ config: sensitiveConfig(), backend, fetcher: null });

      const res = await gateway.search({ query: SENSITIVE_QUERY });

      assertFailed(res, "backend_error");
      const failed = res;
      assert.ok(failed.error.message.includes("upstream unavailable"));
      expectNoSensitiveMaterial(JSON.stringify(res));
    });

    it("an unconfigured backend is rejected before any request is made", async () => {
      const backend = new FakeBackend([hit()]);
      const { gateway } = makeGateway({ backend, fetcher: null });

      const res = await gateway.search({ query: "caching guide", backend: "brave" });

      assertFailed(res, "backend_not_configured");
      assert.equal(backend.calls.length, 0);
    });

    it("invalid requests are rejected", async () => {
      const backend = new FakeBackend([hit()]);
      const { gateway } = makeGateway({ backend, fetcher: null });

      assertFailed(await gateway.search({ query: "" }), "invalid_request");
      assertFailed(await gateway.search({ query: "   " }), "invalid_request");
      assertFailed(await gateway.search({ query: 42 as unknown as string }), "invalid_request");
      assertFailed(await gateway.search({ query: "caching guide", limit: 0 }), "invalid_request");
      assertFailed(await gateway.search({ query: "caching guide", limit: 1.5 }), "invalid_request");
      assertFailed(await gateway.search({ query: "caching guide", backend: "google" as "local" }), "invalid_request");
      assert.equal(backend.calls.length, 0);
    });
  });

  describe("fetch tool", () => {
    it("fetches an allowed URL and returns it marked untrusted, with a citation", async () => {
      const fetcher = new FakeFetcher(fetched({ text: "Guide body." }));
      const { gateway } = makeGateway({ fetcher });

      const res = await gateway.fetch({ url: GUIDE_URL });

      assertOk(res);
      assert.deepEqual(fetcher.calls, [GUIDE_URL]);
      assert.equal(res.policy.decision, "allow");
      assert.equal(res.page.untrusted, true);
      assert.equal(res.page.text, "Guide body.");
      assert.deepEqual(res.citation, {
        url: GUIDE_URL,
        fetchedAt: FIXED_TIME.toISOString(),
        contentHash: "a".repeat(64),
        hashOf: "page",
        untrusted: true,
      });
    });

    it("a denied URL is blocked with a structured denial and never fetched", async () => {
      const config = makeConfig({ policy: { domains: { deny: ["corp.example"] } } });
      const { gateway, fetcher } = makeGateway({ config });

      const res = await gateway.fetch({ url: DENIED_URL });

      assertFailed(res, "policy_denied");
      assert.equal(fetcher?.calls.length, 0);
    });

    it("does not return a page whose final URL is on a denied domain", async () => {
      const config = makeConfig({ policy: { domains: { deny: ["pastebin.com"] } } });
      const fetcher = new FakeFetcher(fetched({ url: "https://pastebin.com/secret", text: "should not be returned" }));
      const { gateway } = makeGateway({ config, fetcher });

      const res = await gateway.fetch({ url: GUIDE_URL });

      assertFailed(res, "policy_denied");
      assert.deepEqual(fetcher.calls, [GUIDE_URL]);
      assert.equal("page" in res, false);
    });

    it("an SSRF target fails closed without any connection attempt", async () => {
      const config = makeConfig();
      const calls: string[] = [];
      const transport: Transport = async (url) => {
        calls.push(url.toString());
        return { status: 200, headers: { "content-type": "text/html" }, body: Buffer.from("x") };
      };
      const { gateway } = makeGateway({
        config,
        fetcher: buildPageFetcher(config.fetch, {
          resolve: async () => [{ address: "93.184.216.34", family: 4 }],
          transport,
          now: () => new Date(FIXED_TIME.getTime()),
        }),
      });

      const res = await gateway.fetch({ url: "http://169.254.169.254/latest/meta-data/" });

      assertFailed(res, "ssrf_blocked");
      const failed = res;
      assert.equal(failed.fetch?.status, "blocked");
      assert.deepEqual(calls, []);
    });
  });

  it("a custom sink supplied by the embedder receives every audit record", async () => {
    const seen: unknown[] = [];
    const sink: AuditSink = { write: (record) => void seen.push(record) };
    const { gateway } = makeGateway({ backend: new FakeBackend([hit()]), fetcher: null, sink });

    await gateway.search({ query: "caching guide" });

    assert.equal(seen.length, 1);
  });
});
