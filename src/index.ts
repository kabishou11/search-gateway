import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import type { AuditSink } from "./audit/types.js";
import { createBackend } from "./backends/registry.js";
import type { BackendDeps, Env, FetchFn } from "./backends/http.js";
import type { GatewayConfig } from "./config.js";
import { BackendNotConfiguredError } from "./errors.js";
import { buildPageFetcher } from "./fetch/pageFetcher.js";
import { createMcpServer } from "./mcp/server.js";
import type { McpServerOptions } from "./mcp/server.js";
import { createGateway } from "./pipeline.js";
import type { Gateway } from "./pipeline.js";
import { PolicyEngine } from "./policy/engine.js";
import { NAME, VERSION } from "./version.js";

export { Auditor } from "./audit/auditor.js";
export type { AuditRecord, AuditSink } from "./audit/types.js";
export { createAuditSink, FileAuditSink, HttpAuditSink, MemoryAuditSink, NullAuditSink } from "./audit/sinks.js";
export type { BackendDeps, Env, FetchFn } from "./backends/http.js";
export { createBackend } from "./backends/registry.js";
export { loadConfigFile, parseConfig, parseConfigYaml, resolveConfigPath } from "./config.js";
export type { AuditConfig, BackendConfig, PolicyConfig } from "./config.js";
export * from "./errors.js";
export { createPageFetcher, buildPageFetcher } from "./fetch/pageFetcher.js";
export type { PageFetchOutcome, PageFetcher } from "./fetch/pageFetcher.js";
export { createMcpServer } from "./mcp/server.js";
export type { McpServerOptions } from "./mcp/server.js";
export { createGateway } from "./pipeline.js";
export type { Gateway, GatewayOptions } from "./pipeline.js";
export { PolicyEngine, extractDomainTargets } from "./policy/engine.js";
export { Redactor } from "./redaction/redactor.js";
export { SsrfGuard } from "./fetch/ssrf.js";
export * from "./types.js";
export { NAME, VERSION };

export interface BuildGatewayDeps {
  /** Environment consulted for API keys. Defaults to `process.env`. */
  env?: Env;
  /** HTTP implementation used by backends and the http audit sink. Defaults to the global `fetch`. */
  fetchFn?: FetchFn;
  /** Replaces the configured audit sink with one supplied by the embedder. */
  auditSink?: AuditSink;
  now?: () => Date;
}

/**
 * Wires a gateway from a validated configuration: the default backend, the bounded
 * page fetcher and the audit sink.
 *
 * The default backend is built here, not on first use, so a missing key or an unreadable
 * index file stops the process at startup instead of surfacing as a failed first search.
 * Other configured backends are built when they are first selected.
 */
export function buildGateway(config: GatewayConfig, deps: BuildGatewayDeps = {}): Gateway {
  const backendDeps: BackendDeps = { env: deps.env, fetchFn: deps.fetchFn };
  const defaultConfig = config.backends[config.search.backend];
  if (defaultConfig === undefined) {
    throw new BackendNotConfiguredError(`the default backend "${config.search.backend}" is not configured`);
  }
  const defaultBackend = createBackend(config.search.backend, defaultConfig, backendDeps);
  const policy = new PolicyEngine(config.policy);

  return createGateway({
    config,
    backends: { [config.search.backend]: defaultBackend },
    fetcher: buildPageFetcher(config.fetch, {
      now: deps.now,
      allowUrl: (url) => {
        const decision = policy.checkUrl(url);
        return decision.decision === "allow"
          ? { ok: true }
          : { ok: false, detail: `Blocked by policy: ${decision.reason}` };
      },
    }),
    auditSink: deps.auditSink,
    deps: backendDeps,
    now: deps.now,
  });
}

/** Serves the gateway over stdio, for hosts that launch it as a subprocess. */
export async function serveStdio(gateway: Gateway, options: McpServerOptions = {}): Promise<void> {
  const server = createMcpServer(gateway, options);
  await server.connect(new StdioServerTransport());
}
