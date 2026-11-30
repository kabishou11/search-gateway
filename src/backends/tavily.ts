import type { TavilyBackendConfig } from "../config.js";
import { BackendNotConfiguredError } from "../errors.js";
import type { BackendHit, BackendQuery, SearchBackend } from "../types.js";
import { asArray, asRecord, asString, collectHits, fetchJson, resolveApiKey, type BackendDeps } from "./http.js";

/**
 * Tavily Search API: `POST /search` with a bearer token and a JSON body.
 *
 * The vendor's request schema has no per-request control over whether queries are used
 * for training or service improvement; whether they are is a contractual matter. The
 * gateway can therefore only guarantee "not used for training" by not sending anything,
 * and that is what it does until the operator confirms a contractual opt-out.
 */
export function createTavilyBackend(config: TavilyBackendConfig, deps: BackendDeps = {}): SearchBackend {
  // The training default is checked before a key is required, so a closed adapter
  // can be constructed and still guarantees that nothing is sent.
  const apiKey = config.trainingOptOutConfirmed ? resolveApiKey(config, "tavily", deps) : undefined;
  const timeoutMs = deps.timeoutMs ?? config.timeoutMs;

  return {
    type: "tavily",
    async search(query: BackendQuery): Promise<BackendHit[]> {
      if (!config.trainingOptOutConfirmed || apiKey === undefined) {
        throw new BackendNotConfiguredError(
          "Tavily backend is closed by default: Tavily's Search API offers no per-request switch against the use of queries " +
            "for training or service improvement. No query has been sent. To open it, confirm that your Tavily agreement " +
            "excludes such use by setting backends.tavily.training_opt_out_confirmed: true.",
        );
      }
      const body = await fetchJson(
        new URL(`${config.baseUrl}/search`),
        {
          backend: "Tavily Search API",
          method: "POST",
          headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json" },
          // Every optional vendor feature that derives more from the query than raw results is off.
          body: JSON.stringify({
            query: query.query,
            max_results: query.limit,
            search_depth: "basic",
            topic: "general",
            include_answer: false,
            include_raw_content: false,
            include_images: false,
            auto_parameters: false,
          }),
          timeoutMs,
        },
        deps,
      );

      return collectHits(asArray(asRecord(body).results), query.limit, (item) => ({
        url: asString(item.url),
        title: asString(item.title),
        snippet: asString(item.content),
      }));
    },
  };
}
