import type { SearxngBackendConfig } from "../config.js";
import { BackendError } from "../errors.js";
import type { BackendHit, BackendQuery, SearchBackend } from "../types.js";
import { asArray, asRecord, asString, collectHits, fetchJson, isHttpUrl, type BackendDeps } from "./http.js";
import { assertNoSerpScrapingEngines } from "./serp.js";

/**
 * Talks to a SearXNG instance the operator runs, through its JSON API, restricted to
 * an explicit engine allowlist. The adapter itself never requests a results page.
 */
export function createSearxngBackend(config: SearxngBackendConfig, deps: BackendDeps = {}): SearchBackend {
  assertNoSerpScrapingEngines(config.engines);
  const allowedEngines = new Set(config.engines);
  const timeoutMs = deps.timeoutMs ?? config.timeoutMs;

  return {
    type: "searxng",
    async search(query: BackendQuery): Promise<BackendHit[]> {
      const params = new URLSearchParams({
        q: query.query,
        format: "json",
        engines: config.engines.join(","),
        categories: config.categories.join(","),
        language: config.language,
      });
      let body: unknown;
      try {
        body = await fetchJson(new URL(`${config.baseUrl}/search?${params}`), { backend: "SearXNG", method: "GET", timeoutMs }, deps);
      } catch (err) {
        if (err instanceof BackendError && err.status === 403) {
          // SearXNG answers 403 when the requested output format is not enabled on the instance.
          throw new BackendError(
            'SearXNG refused the JSON format (HTTP 403): add "json" to search.formats in the instance settings',
            403,
            { cause: err },
          );
        }
        throw err;
      }

      return collectHits(asArray(asRecord(body).results), query.limit, (item) => {
        const engines = asArray(item.engines).map(asString).filter((engine) => engine.length > 0);
        if (engines.length === 0) {
          const single = asString(item.engine);
          if (single.length === 0) {
            return null;
          }
          engines.push(single);
        }
        // A hit is only as trustworthy as every engine that contributed to it.
        if (!engines.every((engine) => allowedEngines.has(engine))) {
          return null;
        }
        const url = asString(item.url);
        return isHttpUrl(url) ? { url, title: asString(item.title), snippet: asString(item.content), engine: engines[0] } : null;
      });
    },
  };
}
