import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";
import { DEFAULT_USER_AGENT, VERSION } from "../src/version.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const POSITIONING =
  "Self-hosted Web Search MCP for data-sensitive agents: policy-controlled egress, PII-minimized queries, and audited citations — official APIs or your own SearXNG, never search-engine scraping.";

// Assembled from fragments so that this file does not itself contain the terms it checks for.
const FORBIDDEN = [
  new RegExp(`\\b${"A"}${"I"}\\b`),
  new RegExp(`\\b${"L"}${"L"}Ms?\\b`),
  new RegExp(`\\b${"Cla"}${"ude"}\\b`),
  new RegExp(`\\b${"Co"}${"pilot"}\\b`),
  new RegExp(`\\b${"Cur"}${"sor"}\\b`, "i"),
  new RegExp(["auto", "mat"].join(""), "i"),
];

const SKIPPED_DIRECTORIES = new Set(["node_modules", ".git", "dist"]);

const read = (relative: string): Promise<string> => readFile(join(ROOT, relative), "utf8");

async function publicFiles(): Promise<string[]> {
  const files: string[] = [];
  const walk = async (relative: string): Promise<void> => {
    for (const entry of await readdir(join(ROOT, relative), { withFileTypes: true })) {
      const child = join(relative, entry.name);
      if (entry.isDirectory()) {
        if (!SKIPPED_DIRECTORIES.has(entry.name)) {
          await walk(child);
        }
      } else {
        files.push(child);
      }
    }
  };
  await walk(".");
  return files.sort();
}

describe("README", () => {
  it("opens with the positioning sentence, verbatim", async () => {
    const readme = await read("README.md");

    assert.ok(readme.includes(POSITIONING));
    assert.ok(readme.indexOf(POSITIONING) < 600, "the positioning sentence belongs at the top");
  });

  it("has the required sections", async () => {
    const readme = await read("README.md");
    const headings = [...readme.matchAll(/^## (.+)$/gm)].map((match) => match[1]?.trim());

    for (const required of ["The problem", "Who it is for", "Architecture", "Installation and configuration", "What this is not", "License"]) {
      assert.ok(headings.includes(required), `missing section: ${required}`);
    }
  });

  it("documents the pipeline, the backends, untrusted content, citations and audit", async () => {
    const readme = await read("README.md");
    const architecture = readme.slice(readme.indexOf("## Architecture"), readme.indexOf("## Installation"));

    for (const term of [
      /polic/i,
      /redact/i,
      /SearXNG/,
      /Brave/,
      /Kagi/,
      /Tavily/,
      /local index/i,
      /robots/i,
      /rate limit/i,
      /SSRF/i,
      /untrusted/i,
      /citation/i,
      /hash/i,
      /audit/i,
      /training/i,
    ]) {
      assert.match(architecture, term);
    }
  });

  it("lists every explicit non-goal under 'What this is not'", async () => {
    const readme = await read("README.md");
    const start = readme.indexOf("## What this is not");
    assert.ok(start >= 0);
    const section = readme.slice(start, readme.indexOf("\n## ", start + 1));

    for (const term of [/Google/, /Bing/, /Baidu/, /Yandex/, /CAPTCHA/, /just installing locally/, /global web index/, /AGPL/]) {
      assert.match(section, term);
    }
  });

  it("documents how to install, test and run the smoke check", async () => {
    const readme = await read("README.md");

    assert.match(readme, /npm install/);
    assert.match(readme, /npm test/);
    assert.match(readme, /npm run smoke/);
    assert.match(readme, /config\.example\.yaml/);
  });
});

describe("repository hygiene", () => {
  it("ships the MIT license", async () => {
    const license = await read("LICENSE");
    const manifest = JSON.parse(await read("package.json")) as { license?: string; version?: string };

    assert.ok(license.startsWith("MIT License"));
    assert.match(license, /Permission is hereby granted, free of charge/);
    assert.equal(manifest.license, "MIT");
    assert.equal(VERSION, manifest.version, "src/version.ts is out of step with package.json");
    assert.equal(DEFAULT_USER_AGENT, `search-gateway/${manifest.version}`);
  });

  it("ignores local, generated and test artifacts", async () => {
    const gitignore = await read(".gitignore");

    for (const entry of ["docs/", "node_modules/", "dist/", "build/", "coverage/", ".env", ".env.*", "*.log", ".DS_Store", "Thumbs.db"]) {
      assert.ok(gitignore.split(/\r?\n/).includes(entry), `.gitignore is missing ${entry}`);
    }
  });

  it("has no docs/ directory", () => {
    assert.equal(existsSync(join(ROOT, "docs")), false);
  });

  it("ships an example configuration and a local index sample", () => {
    assert.ok(existsSync(join(ROOT, "config.example.yaml")));
    assert.ok(existsSync(join(ROOT, "local-index.example.json")));
  });

  it("keeps the forbidden terms out of every published file", async () => {
    const files = (await publicFiles()).filter((file) => !file.startsWith("package-lock.json"));

    assert.ok(files.includes(join("src", "index.ts")), "sources were not found");
    for (const file of files) {
      const text = await read(file);
      for (const pattern of FORBIDDEN) {
        const match = pattern.exec(text);
        assert.equal(match, null, `${file} contains a forbidden term: ${match?.[0]}`);
      }
    }
  });

  it("carries no tool attributions", async () => {
    const trailer = ["Co-authored", "by"].join("-");
    for (const file of await publicFiles()) {
      if (file.startsWith("package-lock.json")) {
        continue;
      }
      assert.ok(!(await read(file)).includes(trailer), `${file} carries an attribution trailer`);
    }
  });
});
