import { readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { dirname, isAbsolute, resolve } from "node:path";
import { parse as parseYaml } from "yaml";
import { z } from "zod";
import { findSerpScrapingEngine, SERP_SCRAPING_ENGINE_NAMES } from "./backends/serp.js";
import { ConfigError } from "./errors.js";
import { isValidDomainRule } from "./policy/domains.js";
import { normalizeRedactionPatterns, type RedactionPattern } from "./redaction/redactor.js";
import { BACKEND_TYPES, type BackendType } from "./types.js";
import { DEFAULT_USER_AGENT } from "./version.js";

export const MAX_LIMIT = 50;
export const CONFIG_PATH_ENV = "SEARCH_GATEWAY_CONFIG";

export interface PolicyConfig {
  default: "allow" | "deny";
  domains: { allow: string[]; deny: string[] };
  sources: { allow: BackendType[]; deny: BackendType[] };
  query: { denyTerms: string[]; maxLength: number };
}

export interface SearxngBackendConfig {
  baseUrl: string;
  engines: string[];
  language: string;
  categories: string[];
  timeoutMs: number;
}

export interface KeyedBackendConfig {
  apiKey?: string | undefined;
  apiKeyEnv: string;
  baseUrl: string;
  timeoutMs: number;
}

export interface TavilyBackendConfig extends KeyedBackendConfig {
  trainingOptOutConfirmed: boolean;
}

export interface LocalBackendConfig {
  indexPath: string;
}

export type BackendConfig = SearxngBackendConfig | KeyedBackendConfig | TavilyBackendConfig | LocalBackendConfig;

export interface BackendConfigs {
  searxng?: SearxngBackendConfig | undefined;
  brave?: KeyedBackendConfig | undefined;
  kagi?: KeyedBackendConfig | undefined;
  tavily?: TavilyBackendConfig | undefined;
  local?: LocalBackendConfig | undefined;
}

export interface FetchConfig {
  enabled: boolean;
  maxPages: number;
  timeoutMs: number;
  maxBytes: number;
  maxRedirects: number;
  maxTextChars: number;
  robotsCacheMs: number;
  rateLimit: { intervalMs: number; burst: number; maxWaitMs: number };
  userAgent: string;
}

export type AuditConfig =
  | { sink: "none" }
  | { sink: "file"; file: { path: string } }
  | { sink: "http"; http: { url: string; headers: Record<string, string>; timeoutMs: number } };

export interface GatewayConfig {
  policy: PolicyConfig;
  backends: BackendConfigs;
  search: { backend: BackendType; limit: number; maxLimit: number };
  redaction: { patterns: Required<RedactionPattern>[]; results: boolean };
  fetch: FetchConfig;
  audit: AuditConfig;
}

const positiveInt = (max: number) => z.number().int().positive().max(max);

const domainRule = z
  .string()
  .refine((value) => isValidDomainRule(value), { error: "must be a bare domain such as example.org or *.example.org" });

const httpUrl = z
  .url({ protocol: /^https?$/, error: "must be an http(s) URL" })
  .transform((value) => value.replace(/\/+$/, ""));

const policySchema = z.strictObject({
  default: z.enum(["allow", "deny"]).default("allow"),
  domains: z
    .strictObject({ allow: z.array(domainRule).default([]), deny: z.array(domainRule).default([]) })
    .prefault({}),
  sources: z
    .strictObject({
      allow: z.array(z.enum(BACKEND_TYPES)).default([]),
      deny: z.array(z.enum(BACKEND_TYPES)).default([]),
    })
    .prefault({}),
  query: z
    .strictObject({ denyTerms: z.array(z.string().trim().min(1)).default([]), maxLength: positiveInt(4000).default(500) })
    .prefault({}),
}).prefault({});

const searxngSchema = z.strictObject({
  baseUrl: httpUrl,
  engines: z
    .array(z.string().trim().min(1))
    .min(1, "at least one engine is required; the allowlist must not be empty")
    .refine((engines) => findSerpScrapingEngine(engines) === undefined, {
      error: `contains an engine that scrapes a search-engine result page and is refused (${SERP_SCRAPING_ENGINE_NAMES.join(", ")})`,
    }),
  language: z.string().trim().min(1).default("en"),
  categories: z.array(z.string().trim().min(1)).min(1).default(["general"]),
  timeoutMs: positiveInt(120_000).default(10_000),
});

const keyedBackendSchema = (apiKeyEnv: string, baseUrl: string) =>
  z.strictObject({
    apiKey: z.string().trim().min(1).optional(),
    apiKeyEnv: z.string().trim().regex(/^[A-Z_][A-Z0-9_]*$/).default(apiKeyEnv),
    baseUrl: httpUrl.default(baseUrl),
    timeoutMs: positiveInt(120_000).default(10_000),
  });

const braveSchema = keyedBackendSchema("BRAVE_API_KEY", "https://api.search.brave.com");
const kagiSchema = keyedBackendSchema("KAGI_API_KEY", "https://kagi.com/api/v1");
const tavilySchema = keyedBackendSchema("TAVILY_API_KEY", "https://api.tavily.com").extend({
  trainingOptOutConfirmed: z.boolean().default(false),
});
const localSchema = z.strictObject({ indexPath: z.string().min(1) });

const backendsSchema = z
  .strictObject({
    searxng: searxngSchema.optional(),
    brave: braveSchema.optional(),
    kagi: kagiSchema.optional(),
    tavily: tavilySchema.optional(),
    local: localSchema.optional(),
  })
  .prefault({});

export { searxngSchema, braveSchema, kagiSchema, tavilySchema, localSchema, backendsSchema };

const redactionPatternSchema = z.strictObject({
  label: z.string().trim().min(1).max(64),
  pattern: z.string().min(1),
  flags: z.string().trim().regex(/^[imsuv]*$/).default(""),
});

const rateLimitSchema = z
  .strictObject({
    intervalMs: positiveInt(3_600_000).default(1000),
    burst: positiveInt(100).default(2),
    maxWaitMs: z.number().int().min(0).max(600_000).default(5000),
  })
  .prefault({});

const fetchSchema = z
  .strictObject({
    enabled: z.boolean().default(true),
    maxPages: positiveInt(20).default(3),
    timeoutMs: positiveInt(120_000).default(10_000),
    maxBytes: positiveInt(50 * 1024 * 1024).default(1_048_576),
    maxRedirects: z.number().int().min(0).max(10).default(3),
    maxTextChars: positiveInt(500_000).default(20_000),
    robotsCacheMs: positiveInt(86_400_000).default(3_600_000),
    rateLimit: rateLimitSchema,
    userAgent: z.string().trim().min(1).default(DEFAULT_USER_AGENT),
  })
  .prefault({});

const auditSchema = z
  .discriminatedUnion("sink", [
    z.strictObject({ sink: z.literal("none") }),
    z.strictObject({ sink: z.literal("file"), file: z.strictObject({ path: z.string().min(1) }) }),
    z.strictObject({
      sink: z.literal("http"),
      http: z.strictObject({
        url: httpUrl,
        headers: z.record(z.string().trim().min(1), z.string()).default({}),
        timeoutMs: positiveInt(120_000).default(5000),
      }),
    }),
  ])
  .prefault({ sink: "none" });

const configSchema = z.strictObject({
  policy: policySchema,
  backends: backendsSchema,
  search: z.strictObject({ backend: z.enum(BACKEND_TYPES).optional(), limit: positiveInt(MAX_LIMIT).default(10) }).prefault({}),
  redaction: z
    .strictObject({ patterns: z.array(redactionPatternSchema).default([]), results: z.boolean().default(false) })
    .prefault({}),
  fetch: fetchSchema,
  audit: auditSchema,
});

export function formatZodIssues(error: z.ZodError): string {
  return error.issues
    .map((issue) => `${issue.path.map(String).join(".") || "(top level)"}: ${issue.message}`)
    .join("; ");
}

function camelize(key: string): string {
  return key.replace(/_([a-z0-9])/g, (_match, letter: string) => letter.toUpperCase());
}

/** Converts snake_case keys to camelCase at every depth. */
export function camelizeKeys<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((entry) => camelizeKeys(entry)) as unknown as T;
  }
  const proto = value !== null && typeof value === "object" ? Object.getPrototypeOf(value) : undefined;
  if (proto === Object.prototype || proto === null) {
    const output: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      output[camelize(key)] = camelizeKeys(entry);
    }
    return output as T;
  }
  return value;
}

/**
 * Validates a configuration object (camelCase keys, sections optional) and fills in defaults.
 * Throws `ConfigError` for anything it does not understand: unknown keys, bad values,
 * a selected backend that is not configured, patterns that do not compile.
 */
export function parseConfig(raw: unknown): GatewayConfig {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new ConfigError("configuration must be an object");
  }

  const parsed = configSchema.safeParse(raw);
  if (!parsed.success) {
    throw new ConfigError(`invalid configuration: ${formatZodIssues(parsed.error)}`);
  }
  const data = parsed.data;

  const configured = BACKEND_TYPES.filter((type) => data.backends[type] !== undefined);
  if (configured.length === 0) {
    throw new ConfigError("invalid configuration: at least one backend must be configured under backends");
  }
  const selected = data.search.backend ?? (configured.length === 1 ? configured[0] : undefined);
  if (!selected) {
    throw new ConfigError(
      `invalid configuration: search.backend is required when more than one backend is configured (found: ${configured.join(", ")})`,
    );
  }
  if (data.backends[selected] === undefined) {
    throw new ConfigError(`invalid configuration: search.backend: "${selected}" is selected but not configured under backends`);
  }

  let patterns: Required<RedactionPattern>[];
  try {
    patterns = normalizeRedactionPatterns(data.redaction.patterns);
  } catch (err) {
    throw new ConfigError(`invalid configuration: ${(err as Error).message}`, { cause: err });
  }

  return {
    policy: data.policy,
    backends: data.backends,
    search: { backend: selected, limit: data.search.limit, maxLimit: MAX_LIMIT },
    redaction: { patterns, results: data.redaction.results },
    fetch: data.fetch,
    audit: data.audit,
  };
}

/** Parses configuration text in YAML (snake_case keys). */
export function parseConfigYaml(text: string): GatewayConfig {
  let document: unknown;
  try {
    document = parseYaml(text);
  } catch (err) {
    throw new ConfigError(`configuration is not valid YAML: ${(err as Error).message}`, { cause: err });
  }
  return parseConfig(camelizeKeys(document ?? {}));
}

function resolvePath(baseDir: string, target: string): string {
  return isAbsolute(target) ? target : resolve(baseDir, target);
}

/**
 * Loads a YAML configuration file. Relative file paths inside it (local index, audit log)
 * are resolved against the file's own directory so the gateway behaves the same from any
 * working directory.
 */
export async function loadConfigFile(path: string): Promise<GatewayConfig> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (err) {
    throw new ConfigError(`cannot read configuration file ${path}: ${(err as Error).message}`, { cause: err });
  }

  const config = parseConfigYaml(text);
  const baseDir = dirname(path);
  if (config.backends.local) {
    config.backends.local.indexPath = resolvePath(baseDir, config.backends.local.indexPath);
  }
  if (config.audit.sink === "file") {
    config.audit.file.path = resolvePath(baseDir, config.audit.file.path);
  }
  return config;
}

/** `--config <path>`, then `$SEARCH_GATEWAY_CONFIG`, then `./config.yaml`. */
export function resolveConfigPath(
  argv: readonly string[],
  env: Readonly<Record<string, string | undefined>> = process.env,
): string {
  const inline = argv.find((arg) => arg.startsWith("--config="));
  if (inline !== undefined) {
    return inline.slice("--config=".length);
  }
  const flag = argv.indexOf("--config");
  if (flag >= 0) {
    const value = argv[flag + 1];
    if (value === undefined || value.startsWith("--")) {
      throw new ConfigError("--config requires a file path");
    }
    return value;
  }
  const fromEnv = env[CONFIG_PATH_ENV];
  if (fromEnv) {
    return fromEnv;
  }
  if (existsSync("config.yaml")) {
    return "config.yaml";
  }
  throw new ConfigError(
    `no configuration file: pass --config <path>, set ${CONFIG_PATH_ENV}, or create config.yaml (see config.example.yaml)`,
  );
}
