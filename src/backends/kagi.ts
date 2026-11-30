import type { KeyedBackendConfig } from "../config.js";
import type { BackendHit, BackendQuery, SearchBackend } from "../types.js";
import { asArray, asRecord, asString, collectHits, fetchJson, resolveApiKey, type BackendDeps } from "./http.js";

/**
 * Kagi Search API: `POST /api/v1/search` with a bearer token and a JSON body.
 * Results arrive under `data.search`; older deployments used `results` with a `t` title
 * field, which is accepted as well so a format change degrades to zero hits only when
 * the response truly has none.
 */
export function createKagiBackend(config: KeyedBackendConfig, deps: BackendDeps = {}): SearchBackend {
  const apiKey = resolveApiKey(config, "kagi", deps);
  const timeoutMs = deps.timeoutMs ?? config.timeoutMs;

  return {
    type: "kagi",
    async search(query: BackendQuery): Promise<BackendHit[]> {
      const body = await fetchJson(
        new URL(`${config.baseUrl}/search`),
        {
          backend: "Kagi Search API",
          method: "POST",
          headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json" },
          body: JSON.stringify({ query: query.query, limit: query.limit }),
          timeoutMs,
        },
        deps,
      );

      const current = asArray(asRecord(asRecord(body).data).search);
      const legacy = asArray(asRecord(body).results);
      return collectHits(current.length > 0 ? current : legacy, query.limit, (item) => ({
        url: asString(item.url),
        title: asString(item.title) || asString(item.t),
        snippet: asString(item.snippet),
      }));
    },
  };
}
