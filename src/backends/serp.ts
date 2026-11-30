import { BackendNotConfiguredError } from "../errors.js";

/**
 * SearXNG engines that obtain results by requesting a search engine's results page.
 * The gateway never talks to such pages itself, and it refuses to drive an instance
 * into doing so on its behalf. Other engines are the operator's responsibility.
 */
export const SERP_SCRAPING_ENGINE_NAMES: readonly string[] = ["google", "bing", "baidu", "yandex", "duckduckgo"];

/** The first engine in the allowlist that scrapes a results page, if any. */
export function findSerpScrapingEngine(engines: readonly string[]): string | undefined {
  return engines.find((engine) => {
    const lowered = engine.toLowerCase();
    return SERP_SCRAPING_ENGINE_NAMES.some((name) => lowered.includes(name));
  });
}

export function assertNoSerpScrapingEngines(engines: readonly string[]): void {
  const refused = findSerpScrapingEngine(engines);
  if (refused !== undefined) {
    throw new BackendNotConfiguredError(
      `SearXNG engine "${refused}" scrapes a search-engine result page and is refused; ` +
        `remove it from backends.searxng.engines`,
    );
  }
}
