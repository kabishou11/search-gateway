import { readFileSync } from "node:fs";
import type { LocalBackendConfig } from "../config.js";
import { ConfigError } from "../errors.js";
import type { BackendHit, BackendQuery, SearchBackend } from "../types.js";
import { isHttpUrl } from "./http.js";

/**
 * First-party adapter for an intranet or local index.
 *
 * The index is a JSON file the operator produces by whatever means suits them:
 *
 *   { "documents": [ { "url": "...", "title": "...", "text": "...", "keywords": ["..."] } ] }
 *
 * or a bare array of the same objects. It is loaded once, when the backend is built, and
 * a file that cannot be read or parsed stops the gateway from starting. Results are
 * ranked by simple term matching and then go through the same policy, fetch and audit
 * stages as any other backend.
 */

interface IndexedDocument {
  url: string;
  title: string;
  text: string;
  keywords: string[];
  titleLower: string;
  textLower: string;
  keywordsLower: string[];
}

const SNIPPET_CHARS = 300;

const STOP_WORDS = new Set([
  "a", "an", "and", "are", "as", "at", "be", "but", "by", "can", "do", "does", "for", "from", "how", "in", "is", "it",
  "i", "me", "my", "of", "on", "or", "our", "that", "the", "this", "to", "we", "what", "when", "where", "which", "who",
  "why", "with", "about", "you", "your", "site", "http", "https", "www", "com",
]);

function tokenize(text: string): string[] {
  return text.toLowerCase().match(/[\p{L}\p{N}]+/gu) ?? [];
}

function searchTerms(query: string): string[] {
  return [...new Set(tokenize(query).filter((term) => !STOP_WORDS.has(term)))];
}

function score(document: IndexedDocument, term: string): number {
  let points = 0;
  if (document.titleLower.includes(term)) {
    points += 5;
  }
  if (document.keywordsLower.some((keyword) => keyword === term || (term.length >= 3 && keyword.includes(term)) || (keyword.length >= 3 && term.includes(keyword)))) {
    points += 3;
  }
  if (document.textLower.includes(term)) {
    points += 1;
  }
  return points;
}

export function loadLocalIndex(path: string): IndexedDocument[] {
  let raw: string;
  try {
    raw = readFileSync(path, "utf8");
  } catch (err) {
    throw new ConfigError(`local index cannot be read: ${path} (${(err as Error).message})`, { cause: err });
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new ConfigError(`local index is not valid JSON: ${path}`, { cause: err });
  }

  const items = Array.isArray(parsed)
    ? parsed
    : typeof parsed === "object" && parsed !== null && Array.isArray((parsed as { documents?: unknown }).documents)
      ? (parsed as { documents: unknown[] }).documents
      : null;
  if (!items) {
    throw new ConfigError(`local index must be a JSON array or an object with a "documents" array: ${path}`);
  }

  return items.map((item, index) => {
    const entry = typeof item === "object" && item !== null ? (item as Record<string, unknown>) : {};
    const url = typeof entry.url === "string" ? entry.url.trim() : "";
    if (url.length === 0) {
      throw new ConfigError(`local index entry ${index} has no "url": ${path}`);
    }
    if (!isHttpUrl(url)) {
      throw new ConfigError(
        `local index entry ${index} must have an http(s) URL without embedded credentials: ${path}`,
      );
    }
    const title = typeof entry.title === "string" ? entry.title : "";
    const text = typeof entry.text === "string" ? entry.text : "";
    const keywords = Array.isArray(entry.keywords)
      ? entry.keywords.filter((keyword): keyword is string => typeof keyword === "string")
      : [];
    return {
      url,
      title,
      text,
      keywords,
      titleLower: title.toLowerCase(),
      textLower: text.toLowerCase(),
      keywordsLower: keywords.map((keyword) => keyword.toLowerCase()),
    };
  });
}

export function createLocalBackend(config: LocalBackendConfig): SearchBackend {
  const documents = loadLocalIndex(config.indexPath);

  return {
    type: "local",
    async search(query: BackendQuery): Promise<BackendHit[]> {
      const terms = searchTerms(query.query);
      if (terms.length === 0) {
        return [];
      }
      return documents
        .map((document) => ({ document, score: terms.reduce((sum, term) => sum + score(document, term), 0) }))
        .filter((entry) => entry.score > 0)
        .sort((left, right) => right.score - left.score)
        .slice(0, query.limit)
        .map(({ document }) => ({
          url: document.url,
          title: document.title,
          snippet: document.text.replace(/\s+/g, " ").trim().slice(0, SNIPPET_CHARS),
        }));
    },
  };
}
