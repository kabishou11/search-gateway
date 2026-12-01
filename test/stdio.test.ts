import assert from "node:assert/strict";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport, type StdioServerParameters } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { errorMessage } from "../src/errors.js";
import type { GatewayFailure, SearchResponse } from "../src/types.js";
import { NAME, VERSION } from "../src/version.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const ALLOWED_QUERY = "caching";
const DENIED_QUERY = "site:pastebin.com dumped credentials";
/** Bound on each exchange with the server, so one that stops answering fails the test instead of hanging it. */
const REQUEST_TIMEOUT_MS = 10_000;
/** Bound on taking the child process down, so a server that ignores its input ending cannot hang the suite. */
const SHUTDOWN_TIMEOUT_MS = 10_000;
const TEST_TIMEOUT_MS = 30_000;

/**
 * The stdio entry as a host launches it: `src/bin.ts`, run from the sources with tsx against
 * the example configuration and its local index. Node is started by its own executable path,
 * and the server answers from the local index, so nothing here needs the network.
 */
function serverParameters(): StdioServerParameters {
  return {
    command: process.execPath,
    args: ["--import", "tsx", "src/bin.ts", "--config", join(ROOT, "config.example.yaml")],
    cwd: ROOT,
    stderr: "pipe",
  };
}

/** A running stdio entry with its connected client. */
interface Server {
  readonly client: Client;
  /** Pid of the child process, for checks that it is really gone. */
  readonly pid: number;
  /** Closes the client and waits until the child process is gone; false if it outlived the bound. */
  close(): Promise<boolean>;
}

/**
 * Closes the client and waits for `exit`, the signal that the child process has closed.
 *
 * Waiting matters: after a failed `connect()` the client is already closing in the
 * background and a further `close()` returns at once, while the child may still be running.
 */
async function closeAndWait(client: Client, exit: Promise<void>): Promise<boolean> {
  await client.close();
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      exit.then(() => true),
      new Promise<false>((resolve) => {
        timer = setTimeout(() => resolve(false), SHUTDOWN_TIMEOUT_MS);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** Starts the stdio entry and connects a client to it over the child's stdin and stdout. */
async function startServer(): Promise<Server> {
  const transport = new StdioClientTransport(serverParameters());
  let stderr = "";
  transport.stderr?.on("data", (chunk: Buffer) => {
    stderr += chunk;
  });

  const client = new Client({ name: "search-gateway-stdio-test", version: "0.0.0" });
  // Fires once the child process is gone, whichever side closed the connection first.
  const exit = new Promise<void>((resolve) => {
    client.onclose = () => resolve();
  });

  try {
    await client.connect(transport, { timeout: REQUEST_TIMEOUT_MS });
  } catch (err) {
    await closeAndWait(client, exit);
    throw new Error(`the stdio entry did not start: ${errorMessage(err)}\nserver stderr:\n${stderr.trim()}`, {
      cause: err,
    });
  }
  const pid = transport.pid ?? 0;
  assert.ok(pid > 0, "the server runs as a child process");
  return { client, pid, close: () => closeAndWait(client, exit) };
}

/** Runs `run` against a freshly started server and, whatever happens, closes it again. */
async function withServer<T>(run: (client: Client) => Promise<T>): Promise<T> {
  const server = await startServer();
  try {
    return await run(server.client);
  } finally {
    await server.close();
  }
}

/** Calls the search tool with page fetches turned off. */
async function callSearch(client: Client, query: string): Promise<CallToolResult> {
  const result = await client.callTool({ name: "search", arguments: { query, fetch: false } }, undefined, {
    timeout: REQUEST_TIMEOUT_MS,
  });
  return result as CallToolResult;
}

/** Reads the structured payload of a tool call result. */
function payload<T>(result: CallToolResult): T {
  return result.structuredContent as T;
}

/** Asserts that the text payload carries the same object as the structured payload. */
function assertTextMirrorsStructure(result: CallToolResult, structured: unknown): void {
  const text = result.content.find((block) => block.type === "text");
  assert.ok(text && text.type === "text", "the result carries a text block");
  assert.deepEqual(JSON.parse(text.text), structured);
}

describe("stdio entry", () => {
  it("initializes over stdio and exposes exactly the search and fetch tools", { timeout: TEST_TIMEOUT_MS }, async () => {
    await withServer(async (client) => {
      const server = client.getServerVersion();
      assert.equal(server?.name, NAME);
      assert.equal(server?.version, VERSION);

      const { tools } = await client.listTools(undefined, { timeout: REQUEST_TIMEOUT_MS });

      assert.deepEqual(
        tools.map((tool) => tool.name).sort(),
        ["fetch", "search"],
      );
      assert.ok(tools.every((tool) => tool.outputSchema !== undefined), "every tool declares an output schema");
    });
  });

  it("answers an allowed search with untrusted results whose citations are complete", { timeout: TEST_TIMEOUT_MS }, async () => {
    await withServer(async (client) => {
      const res = await callSearch(client, ALLOWED_QUERY);

      assert.ok(!res.isError);
      const structured = payload<SearchResponse>(res);
      assert.ok(structured.ok);
      assert.equal(structured.backend, "local");
      assert.ok(structured.results.length > 0, "at least one result came back");
      assert.deepEqual(
        structured.citations,
        structured.results.map((result) => result.citation),
      );
      for (const result of structured.results) {
        assert.equal(result.untrusted, true);
        assert.equal(result.citation.untrusted, true);
        assert.equal(result.citation.url, result.url);
        assert.ok(!Number.isNaN(Date.parse(result.citation.fetchedAt)), "the citation carries a fetch time");
        assert.match(result.citation.contentHash, /^[0-9a-f]{64}$/);
        // `fetch: false` reached the server: nothing was fetched, so the hash covers title and snippet.
        assert.equal(result.citation.hashOf, "snippet");
        assert.equal(result.fetch.status, "not_requested");
      }
      assert.equal(structured.fetch.requested, false);

      assertTextMirrorsStructure(res, structured);
    });
  });

  it("returns a policy denial as a tool error that carries the structured decision", { timeout: TEST_TIMEOUT_MS }, async () => {
    await withServer(async (client) => {
      const res = await callSearch(client, DENIED_QUERY);

      assert.equal(res.isError, true);
      const structured = payload<GatewayFailure>(res);
      assert.equal(structured.ok, false);
      assert.equal(structured.error.code, "policy_denied");
      assert.equal(structured.policy?.decision, "deny");
      assert.equal(structured.policy?.subject, "query");
      assert.equal(structured.policy?.reason, "query_domain_denied");
      assert.deepEqual(structured.policy?.rule, { list: "domains.deny", index: 0, pattern: "pastebin.com" });
      assert.ok(!("results" in structured), "a denial carries no results");

      assertTextMirrorsStructure(res, structured);
    });
  });

  it("exits on its own once the client closes its input", { timeout: TEST_TIMEOUT_MS }, async () => {
    const server = await startServer();
    try {
      // Closing the client ends the server's input; a well-behaved server exits when its input ends.
      const gone = await server.close();

      assert.equal(gone, true, "the server was still running after the client closed its input");
      assert.throws(() => process.kill(server.pid, 0), "the child process is still alive");
    } finally {
      await server.close();
    }
  });
});
