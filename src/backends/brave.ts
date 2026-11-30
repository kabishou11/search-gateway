import type { KeyedBackendConfig } from "../config.js";
import type { BackendHit, BackendQuery, SearchBackend } from "../types.js";
import { asArray, asRecord, asString, collectHits, fetchJson, resolveApiKey, type BackendDeps } from "./http.js";

// Brave's documented maximum results per request.
const MAX_COUNT = 20;

/** Brave Search API: `GET /res/v1/web/search`, authenticated with the subscription token header. */
export function createBraveBackend(config: KeyedBackendConfig, deps: BackendDeps = {}): SearchBackend {
  const apiKey = resolveApiKey(config, "brave", deps);
  const timeoutMs = deps.timeoutMs ?? config.timeoutMs;

  return {
    type: "brave",
    async search(query: BackendQuery): Promise<BackendHit[]> {
      const params = new URLSearchParams({ q: query.query, count: String(Math.min(query.limit, MAX_COUNT)) });
      const body = await fetchJson(
        new URL(`${config.baseUrl}/res/v1/web/search?${params}`),
        { backend: "Brave Search API", method: "GET", headers: { "x-subscription-token": apiKey }, timeoutMs },
        deps,
      );

      return collectHits(asArray(asRecord(asRecord(body).web).results), query.limit, (item) => ({
        url: asString(item.url),
        title: asString(item.title),
        snippet: asString(item.description),
      }));
    },
  };
}
