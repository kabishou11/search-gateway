/**
 * stdio round-trip example.
 *
 * Launches the server the way an MCP host does, as a child process running the stdio
 * entry (`src/bin.ts`), and talks to it over its stdin and stdout with the SDK's stdio
 * client transport: lists the tools, runs one search that policy allows and one that
 * policy refuses, then closes the connection. The example configuration and its local
 * index answer both, so no network access and no API key are needed. Exits 0 when
 * everything behaves, 1 otherwise.
 *
 *   npm run stdio [-- --config path/to/config.yaml]
 *
 * The protocol travels only over the child's stdin and stdout. This process prints a
 * short summary on stdout and relays the server's diagnostics to stderr.
 */
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport, type StdioServerParameters } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import type { GatewayFailure, SearchResponse } from "../src/types.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const ALLOWED_QUERY = "caching";
const DENIED_QUERY = "site:pastebin.com dumped credentials";
/** Bound on every exchange with the server, so a server that stops answering fails the run instead of hanging it. */
const REQUEST_TIMEOUT_MS = 10_000;

/** `--config <path>` from the command line, else the example configuration of this repository. */
function configPath(): string {
  const inline = process.argv.find((arg) => arg.startsWith("--config="));
  if (inline) {
    return resolve(inline.slice("--config=".length));
  }
  const flag = process.argv.indexOf("--config");
  const afterFlag = flag >= 0 ? process.argv[flag + 1] : undefined;
  if (afterFlag) {
    return resolve(afterFlag);
  }
  return resolve(ROOT, "config.example.yaml");
}

/**
 * The stdio entry, run from the sources with tsx. Node is started by its own executable
 * path so that the run does not depend on tsx being on the PATH of whoever runs it.
 */
function serverParameters(config: string): StdioServerParameters {
  return {
    command: process.execPath,
    args: ["--import", "tsx", "src/bin.ts", "--config", config],
    cwd: ROOT,
    stderr: "pipe",
  };
}

function check(condition: unknown, what: string): void {
  if (!condition) {
    throw new Error(`expected ${what}`);
  }
  console.log(`ok    ${what}`);
}

/** Reads the structured payload of a tool call. */
function structured<T>(result: CallToolResult): T {
  return result.structuredContent as T;
}

async function callSearch(client: Client, query: string): Promise<CallToolResult> {
  const result = await client.callTool({ name: "search", arguments: { query, fetch: false } }, undefined, {
    timeout: REQUEST_TIMEOUT_MS,
  });
  return result as CallToolResult;
}

async function main(): Promise<void> {
  const config = configPath();
  const transport = new StdioClientTransport(serverParameters(config));
  // The server writes its diagnostics to stderr; relay them there, set apart from the summary.
  transport.stderr?.on("data", (chunk: Buffer) => {
    process.stderr.write(`server: ${chunk}`);
  });

  const client = new Client({ name: "search-gateway-stdio-client", version: "0.0.0" });
  // Fires once the child process is gone, whichever side closed the connection first.
  let serverExited = false;
  client.onclose = () => {
    serverExited = true;
  };
  client.onerror = (error) => {
    process.stderr.write(`client: ${error.message}\n`);
  };

  try {
    await client.connect(transport, { timeout: REQUEST_TIMEOUT_MS });
    const server = client.getServerVersion();
    console.log(`ok    server ${server?.name} ${server?.version} started as pid ${transport.pid} and initialized over stdio`);

    const { tools } = await client.listTools(undefined, { timeout: REQUEST_TIMEOUT_MS });
    const names = tools.map((tool) => tool.name);
    check(names.includes("search") && names.includes("fetch"), `search and fetch are offered (found: ${names.join(", ") || "none"})`);
    console.log(`      ${tools.map((tool) => `${tool.name}: ${tool.title ?? "(no title)"}`).join(", ")}`);

    const allowedResult = await callSearch(client, ALLOWED_QUERY);
    check(allowedResult.isError !== true, "the allowed query is answered, not reported as an error");
    const allowed = structured<SearchResponse>(allowedResult);
    check(allowed.ok === true && allowed.results.length > 0, "at least one result came back");
    check(
      allowed.results.every((result) => result.untrusted === true && result.citation.untrusted === true),
      "every result is marked untrusted",
    );
    check(
      allowed.citations.every(
        (citation) =>
          citation.url.length > 0 && !Number.isNaN(Date.parse(citation.fetchedAt)) && /^[0-9a-f]{64}$/.test(citation.contentHash),
      ),
      "every citation carries a url, a fetch time and a sha-256 content hash",
    );
    for (const result of allowed.results) {
      console.log(`      ${result.rank}. ${result.url}  untrusted=${result.untrusted}`);
      console.log(`         fetchedAt=${result.citation.fetchedAt}  contentHash=${result.citation.contentHash}`);
    }

    const deniedResult = await callSearch(client, DENIED_QUERY);
    const denied = structured<GatewayFailure>(deniedResult);
    check(deniedResult.isError === true && denied.ok === false, "the denied query is reported as a tool error");
    check(denied.error?.code === "policy_denied", "the error is a structured policy denial");
    check(denied.policy?.decision === "deny", "the denial carries the decision and the rule that refused the query");
    console.log(`      isError=${deniedResult.isError}  error=${denied.error?.code}`);
    console.log(`      policy=${JSON.stringify(denied.policy)}`);
  } finally {
    // Closing the client ends the server's input, and the server exits when its input ends.
    await client.close();
  }

  check(serverExited, "the server exited once the client closed its input");
  console.log("stdio round-trip passed");
}

main().catch((err: unknown) => {
  console.error(`stdio round-trip failed: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
