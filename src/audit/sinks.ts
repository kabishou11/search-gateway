import { mkdir, open } from "node:fs/promises";
import { dirname } from "node:path";
import type { FetchFn } from "../backends/http.js";
import type { AuditConfig } from "../config.js";
import { AuditError } from "../errors.js";
import type { AuditRecord, AuditSink } from "./types.js";

export { AuditError };

/** The default: records are written nowhere. */
export class NullAuditSink implements AuditSink {
  async write(_record: AuditRecord): Promise<void> {
    // Kept nowhere, by configuration.
  }
}

/** Holds records in process memory. For embedders that drain records on their own schedule. */
export class MemoryAuditSink implements AuditSink {
  readonly records: AuditRecord[] = [];

  write(record: AuditRecord): void {
    this.records.push(record);
  }
}

/**
 * Appends records as JSON lines to a local file. The file is created with owner-only
 * permissions, its directory is created on demand, and writes are serialized so
 * concurrent requests never interleave.
 */
export class FileAuditSink implements AuditSink {
  private queue: Promise<void> = Promise.resolve();

  constructor(private readonly options: { path: string }) {}

  write(record: AuditRecord): Promise<void> {
    const task = this.queue.then(() => this.appendLine(`${JSON.stringify(record)}\n`));
    // A failed write must not poison the queue for later records.
    this.queue = task.catch(() => undefined);
    return task;
  }

  private async appendLine(line: string): Promise<void> {
    try {
      await mkdir(dirname(this.options.path), { recursive: true, mode: 0o700 });
      const handle = await open(this.options.path, "a", 0o600);
      try {
        // `mode` on open only applies when the file is created; tighten an existing file too.
        await handle.chmod(0o600);
        await handle.writeFile(line);
      } finally {
        await handle.close();
      }
    } catch (err) {
      throw new AuditError(`audit file ${this.options.path} could not be written`, { cause: err });
    }
  }
}

/** Posts each record as JSON to a collector the operator names, such as a log pipeline or SIEM. */
export class HttpAuditSink implements AuditSink {
  constructor(
    private readonly options: {
      url: string;
      headers?: Record<string, string>;
      timeoutMs?: number;
      fetchFn?: FetchFn;
    },
  ) {}

  async write(record: AuditRecord): Promise<void> {
    const fetchFn = this.options.fetchFn ?? (globalThis as { fetch?: FetchFn }).fetch;
    if (!fetchFn) {
      throw new AuditError("the http audit sink has no fetch implementation available");
    }

    const timeoutMs = this.options.timeoutMs ?? 5000;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetchFn(this.options.url, {
        method: "POST",
        headers: { "content-type": "application/json", ...this.options.headers },
        body: JSON.stringify(record),
        redirect: "error",
        signal: controller.signal,
      });
      await response.body?.cancel();
      if (!response.ok) {
        throw new AuditError(`the audit collector responded with HTTP ${response.status}`);
      }
    } catch (err) {
      if (err instanceof AuditError) {
        throw err;
      }
      throw new AuditError("the audit record could not be delivered to the collector", { cause: err });
    } finally {
      clearTimeout(timer);
    }
  }
}

export interface AuditSinkDeps {
  fetchFn?: FetchFn;
}

/** Builds the sink named by `audit.sink`. An unknown name is an error, not a fallback to silence. */
export function createAuditSink(config: AuditConfig, deps: AuditSinkDeps = {}): AuditSink {
  switch (config.sink) {
    case "none":
      return new NullAuditSink();
    case "file":
      return new FileAuditSink({ path: config.file.path });
    case "http":
      return new HttpAuditSink({ url: config.http.url, headers: config.http.headers, timeoutMs: config.http.timeoutMs, fetchFn: deps.fetchFn });
    default:
      throw new AuditError(`unknown audit sink "${String((config as { sink: unknown }).sink)}"`);
  }
}
