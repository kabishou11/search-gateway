/**
 * Smoke check.
 *
 * Loads the real configuration, wires a gateway the way the server does, connects to
 * the MCP tool surface over an in-memory link and runs two searches against the local
 * index: one that policy allows and one that policy refuses. No network access and no
 * API key are needed. Exits 0 when everything behaves, 1 otherwise.
 *
 *   npm run smoke [-- --config path/to/config.yaml]
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { loadConfigFile } from "../src/config.js";
import { buildGateway } from "../src/index.js";
import { createMcpServer } from "../src/mcp/server.js";
import type { GatewayFailure, SearchResponse } from "../src/types.js";

const ALLOWED_QUERY = "caching";
const DENIED_QUERY = "site:pastebin.com dumped credentials";

function configPath(): string {
  const inline = process.argv.find((arg) => arg.startsWith("--config="));
  if (inline) {
    return inline.slice("--config=".length);
  }
  const flag = process.argv.indexOf("--config");
  const afterFlag = flag >= 0 ? process.argv[flag + 1] : undefined;
  if (afterFlag) {
    return afterFlag;
  }
  return "config.example.yaml";
}

function check(condition: unknown, what: string): void {
  if (!condition) {
    throw new Error(`expected ${what}`);
  }
  console.log(`ok    ${what}`);
}

/** Reads the structured payload of a tool call. */
function structured<T>(result: unknown): T {
  return (result as { structuredContent?: unknown }).structuredContent as T;
}

/** Reads a top-level flag of a tool call result, such as `isError`. */
function flag(result: unknown, name: string): unknown {
  return (result as Record<string, unknown>)[name];
}

async function main(): Promise<void> {
  const path = configPath();
  const gateway = buildGateway(await loadConfigFile(path));
  console.log(`ok    configuration loaded from ${path} (default backend: ${gateway.config.search.backend})`);

  const server = createMcpServer(gateway);
  const client = new Client({ name: "search-gateway-smoke", version: "0.0.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

  const { tools } = await client.listTools();
  const names = tools.map((tool) => tool.name).sort();
  check(names.join(",") === "fetch,search", `tool surface exposes search and fetch (found: ${names.join(", ") || "none"})`);
  check(tools.every((tool) => tool.outputSchema !== undefined), "every tool declares an output schema");

  const allowed = structured<SearchResponse>(
    await client.callTool({ name: "search", arguments: { query: ALLOWED_QUERY, fetch: false } }),
  );
  check(allowed.ok === true, `allowed query "${ALLOWED_QUERY}" returns results`);
  check(allowed.results.length > 0, "at least one result came back");
  check(
    allowed.results.every((result) => result.untrusted === true),
    "every result is marked untrusted",
  );
  check(
    allowed.citations.every(
      (citation) => citation.url.length > 0 && !Number.isNaN(Date.parse(citation.fetchedAt)) && /^[0-9a-f]{64}$/.test(citation.contentHash),
    ),
    "every citation carries a url, a fetch time and a sha-256 content hash",
  );
  console.log(`      ${allowed.results.map((result) => result.url).join("  ")}`);

  const deniedResult = await client.callTool({ name: "search", arguments: { query: DENIED_QUERY, fetch: false } });
  const denied = structured<GatewayFailure>(deniedResult);
  check(flag(deniedResult, "isError") === true && denied.ok === false, "denied query is reported as a tool error");
  check(denied.error?.code === "policy_denied", "the denial is a structured policy decision");
  check(denied.policy?.decision === "deny", "the decision names the rule that refused the query");

  await client.close();
  await server.close();
  console.log("smoke check passed");
}

main().catch((err: unknown) => {
  console.error(`smoke check failed: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
