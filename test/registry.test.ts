import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";
import { BACKEND_TYPES, createBackend } from "../src/backends/registry.js";
import { ConfigError } from "../src/errors.js";

const SRC = fileURLToPath(new URL("../src/", import.meta.url));

const RESULTS_PAGE = /(?:google|bing|baidu|yandex)\.[a-z.]{2,}\/(?:search|s)\b|duckduckgo\.com\/(?:html|lite)\b/i;

describe("H. no SERP scraper", () => {
  it("exposes exactly the SearXNG, official-API and local backends", () => {
    assert.deepEqual([...BACKEND_TYPES], ["searxng", "brave", "kagi", "tavily", "local"]);
  });

  it("refuses to build a search-engine result-page provider", () => {
    const requested = ["google", "bing", "baidu", "yandex", "duckduckgo", "serp", "serper", "google-serp", "html-scraper", ""];

    for (const name of requested) {
      assert.throws(
        () => createBackend(name, {}, {}),
        (err: unknown) => err instanceof ConfigError && /unknown backend type/i.test(err.message),
        name,
      );
    }
  });

  it("ships no code that requests a search-engine results page", async () => {
    const files = (await readdir(SRC, { recursive: true }))
      .map((entry) => String(entry))
      .filter((entry) => entry.endsWith(".ts"));

    assert.ok(files.length > 5, "backend sources were not found");
    for (const file of files) {
      const text = await readFile(join(SRC, file), "utf8");
      assert.ok(!RESULTS_PAGE.test(text), `${file} references a search-engine results page`);
    }
  });
});
