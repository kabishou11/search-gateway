import type { z } from "zod";
import { braveSchema, formatZodIssues, kagiSchema, localSchema, searxngSchema, tavilySchema } from "../config.js";
import { ConfigError } from "../errors.js";
import { BACKEND_TYPES, isBackendType, type SearchBackend } from "../types.js";
import { createBraveBackend } from "./brave.js";
import type { BackendDeps } from "./http.js";
import { createKagiBackend } from "./kagi.js";
import { createLocalBackend } from "./local.js";
import { createSearxngBackend } from "./searxng.js";
import { createTavilyBackend } from "./tavily.js";

export { BACKEND_TYPES };

/**
 * Builds a backend of the given type.
 *
 * This is the only place backends come into existence, and the set is closed: the
 * operator's SearXNG, the official Brave, Kagi and Tavily APIs, and the local index.
 * There is no provider that requests a search engine's results page, and an unknown
 * type name is a configuration error rather than a fallback.
 */
export function createBackend(type: string, config: unknown, deps: BackendDeps = {}): SearchBackend {
  if (!isBackendType(type)) {
    throw new ConfigError(`unknown backend type "${type}"; supported backends: ${BACKEND_TYPES.join(", ")}`);
  }

  switch (type) {
    case "searxng":
      return createSearxngBackend(parseConfig(searxngSchema, type, config), deps);
    case "brave":
      return createBraveBackend(parseConfig(braveSchema, type, config), deps);
    case "kagi":
      return createKagiBackend(parseConfig(kagiSchema, type, config), deps);
    case "tavily":
      return createTavilyBackend(parseConfig(tavilySchema, type, config), deps);
    case "local":
      return createLocalBackend(parseConfig(localSchema, type, config));
  }
}

function parseConfig<S extends z.ZodType>(schema: S, type: string, config: unknown): z.output<S> {
  const parsed = schema.safeParse(config ?? {});
  if (!parsed.success) {
    throw new ConfigError(`invalid configuration for backend "${type}": ${formatZodIssues(parsed.error)}`);
  }
  return parsed.data;
}
