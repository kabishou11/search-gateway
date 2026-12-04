import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { buildPageFetcher, type Transport } from "../src/fetch/pageFetcher.js";
import { createMcpServer } from "../src/mcp/server.js";
import type { Gateway } from "../src/pipeline.js";
import type { GatewayFailure, SearchOutcome } from "../src/types.js";
import { DEFAULT_PAGE_URL, FakeBackend, hit, makeConfig, makeGateway } from "./helpers.js";

async function connect(gateway: Gateway) {
  const server = createMcpServer(gateway);
  const client = new Client({ name: "test-client", version: "0.0.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  return { client, server };
}

/** Reads the structured payload of a tool call result. */
function payload<T>(result: CallToolResult): T {
  return result.structuredContent as T;
}

describe("MCP tool surface", () => {
  it("exposes exactly the search and fetch tools", async () => {
    const { gateway } = makeGateway({ fetcher: null });
    const { client } = await connect(gateway);

    const { tools } = await client.listTools();

    assert.deepEqual(
      tools.map((tool) => tool.name),
      ["search", "fetch"],
    );
    const search = tools.find((tool) => tool.name === "search");
    const schema = search?.inputSchema as { required?: string[]; properties: Record<string, unknown> };
    assert.deepEqual(schema.required, ["query"]);
    assert.deepEqual(
      Object.keys(schema.properties).sort(),
      ["backend", "fetch", "limit", "query"],
    );
    assert.ok((search?.description ?? "").length > 20, "the search tool needs a description");
    assert.ok(search?.outputSchema, "the search tool needs an output schema");
  });

  it("declares all four annotation hints as booleans on both tools", async () => {
    const { gateway } = makeGateway({ fetcher: null });
    const { client } = await connect(gateway);

    const { tools } = await client.listTools();

    // Both tools only read from the outside world, so no hint is left for a client to default.
    const hints = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };
    for (const name of ["search", "fetch"]) {
      const annotations = tools.find((tool) => tool.name === name)?.annotations;
      assert.deepEqual(annotations, hints, `${name} does not declare the four hints as booleans`);
    }
  });

  it("limits the backend argument to the configured backends", async () => {
    const config = makeConfig({
      backends: { local: { indexPath: "./index.json" }, kagi: { apiKeyEnv: "KAGI_API_KEY" } },
      search: { backend: "local" },
    });
    const { gateway } = makeGateway({ config, fetcher: null });
    const { client } = await connect(gateway);

    const { tools } = await client.listTools();
    const properties = (tools[0]?.inputSchema as { properties: Record<string, { enum?: string[] }> }).properties;

    // Listed in the registry's canonical order, whatever order the configuration uses.
    assert.deepEqual(properties.backend?.enum, ["kagi", "local"]);
  });

  it("returns structured results whose citations carry url, fetch time and content hash", async () => {
    const { gateway } = makeGateway({ backend: new FakeBackend([hit()]) });
    const { client } = await connect(gateway);

    const res = (await client.callTool({ name: "search", arguments: { query: "caching guide" } })) as CallToolResult;

    assert.ok(!res.isError);
    const structured = payload<SearchOutcome>(res);
    assert.ok(structured.ok);
    const citation = structured.results[0]?.citation;
    assert.ok(citation);
    assert.equal(citation.url, DEFAULT_PAGE_URL);
    assert.match(citation.fetchedAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    assert.match(citation.contentHash, /^[0-9a-f]{64}$/);
    assert.equal(citation.hashOf, "page");
    const text = res.content.find((block) => block.type === "text");
    assert.ok(text && text.type === "text");
    assert.deepEqual(JSON.parse(text.text), structured);
  });

  it("marks everything that came from outside as untrusted", async () => {
    const { gateway } = makeGateway({ backend: new FakeBackend([hit()]) });
    const { client } = await connect(gateway);

    const res = (await client.callTool({ name: "search", arguments: { query: "caching guide" } })) as CallToolResult;

    const structured = payload<SearchOutcome>(res);
    assert.ok(structured.ok);
    for (const result of structured.results) {
      assert.equal(result.untrusted, true);
      assert.equal(result.citation.untrusted, true);
    }
    const text = res.content.find((block) => block.type === "text");
    assert.ok(text && text.type === "text");
    assert.ok(text.text.includes('"untrusted": true'), "the text payload does not mark external content as untrusted");
  });

  it("returns a minimized query with redaction counts that satisfy the declared output schema", async () => {
    const config = makeConfig({ redaction: { patterns: [{ label: "EMPLOYEE", pattern: "\\bEMP-\\d{3,}\\b" }] } });
    const backend = new FakeBackend([hit()]);
    const { gateway } = makeGateway({ config, backend, fetcher: null });
    const { client } = await connect(gateway);

    const res = (await client.callTool({ name: "search", arguments: { query: "notify alice.wu@corp.example.com about EMP-10007" } })) as CallToolResult;

    assert.ok(!res.isError);
    const structured = payload<SearchOutcome>(res);
    assert.ok(structured.ok);
    assert.equal(structured.query.text, "notify [EMAIL] about [EMPLOYEE]");
    assert.deepEqual(structured.query.redactions, { email: 1, internal_id: 1 });
    assert.equal(backend.calls[0]?.query, "notify [EMAIL] about [EMPLOYEE]");
    assert.ok(!JSON.stringify(res).includes("alice.wu@corp.example.com"));
    assert.ok(!JSON.stringify(res).includes("EMP-10007"));
  });

  it("reports a policy denial as a tool error carrying the structured decision", async () => {
    const config = makeConfig({ policy: { domains: { deny: ["corp.example"] } }, fetch: { enabled: true } });
    const backend = new FakeBackend([hit()]);
    const { gateway } = makeGateway({ config, backend });
    const { client } = await connect(gateway);

    const res = (await client.callTool({ name: "search", arguments: { query: "site:wiki.corp.example/x" } })) as CallToolResult;

    assert.equal(res.isError, true);
    const structured = payload<GatewayFailure>(res);
    assert.equal(structured.ok, false);
    assert.equal(structured.error.code, "policy_denied");
    assert.equal(structured.policy?.decision, "deny");
    assert.equal(backend.calls.length, 0);
  });

  it("reports an SSRF target as a blocked fetch", async () => {
    const config = makeConfig();
    const calls: string[] = [];
    const transport: Transport = async (url) => {
      calls.push(url.toString());
      return { status: 200, headers: {}, body: Buffer.from("") };
    };
    const fetcher = buildPageFetcher(config.fetch, {
      resolve: async () => [{ address: "93.184.216.34", family: 4 }],
      transport,
    });
    const { gateway } = makeGateway({ config, fetcher });
    const { client } = await connect(gateway);

    const res = (await client.callTool({ name: "fetch", arguments: { url: "http://169.254.169.254/latest/meta-data/" } })) as CallToolResult;

    assert.equal(res.isError, true);
    const structured = payload<GatewayFailure>(res);
    assert.equal(structured.error.code, "ssrf_blocked");
    assert.equal(structured.fetch?.status, "blocked");
    assert.deepEqual(calls, []);
  });

  it("reports a call that misses a required argument as a tool error", async () => {
    const { gateway } = makeGateway({ fetcher: null });
    const { client } = await connect(gateway);

    const res = (await client.callTool({ name: "search", arguments: {} })) as CallToolResult;

    assert.equal(res.isError, true);
    assert.match(JSON.stringify(res.content), /Invalid arguments|validation/i);
    assert.equal(res.structuredContent, undefined);
  });
});
