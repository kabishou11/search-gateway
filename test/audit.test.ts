import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, it } from "node:test";
import { Auditor } from "../src/audit/auditor.js";
import { AuditError, FileAuditSink, HttpAuditSink, MemoryAuditSink, NullAuditSink, createAuditSink } from "../src/audit/sinks.js";
import { Redactor } from "../src/redaction/redactor.js";
import { FIXED_TIME } from "./helpers.js";

const tempDirs: string[] = [];
afterEach(async () => {
  await Promise.all(tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })));
});

async function tempPath(...parts: string[]): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "search-gateway-audit-"));
  tempDirs.push(dir);
  return join(dir, ...parts);
}

describe("audit sinks", () => {
  const input = {
    event: "search" as const,
    decision: "allow" as const,
    code: "allowed",
    backend: "local" as const,
    query: { redacted: "caching guide", redactions: {}, originalLength: 13 },
    durationMs: 3,
  };

  it("the null sink records nothing", async () => {
    const sink = new NullAuditSink();

    await sink.write({ v: 1, id: "a", time: "t", event: "search", decision: "allow", code: "ok", durationMs: 0 });
  });

  it("the memory sink keeps records in order", () => {
    const sink = new MemoryAuditSink();
    const record = { v: 1 as const, id: "a", time: "t", event: "search" as const, decision: "allow" as const, code: "ok", durationMs: 0 };

    sink.write(record);
    sink.write({ ...record, id: "b" });

    assert.deepEqual(
      sink.records.map((entry) => entry.id),
      ["a", "b"],
    );
  });

  it("the file sink appends one JSON object per line with owner-only permissions", async () => {
    const path = await tempPath("nested", "audit.jsonl");
    const auditor = new Auditor(new FileAuditSink({ path }), new Redactor(), () => FIXED_TIME);

    await auditor.record(input);
    await auditor.record(input);

    const lines = (await readFile(path, "utf8")).trim().split("\n");
    assert.equal(lines.length, 2);
    for (const line of lines) {
      const record = JSON.parse(line) as { v: number; time: string; backend: string };
      assert.equal(record.v, 1);
      assert.equal(record.time, FIXED_TIME.toISOString());
      assert.equal(record.backend, "local");
    }
    assert.equal((await stat(path)).mode & 0o777, 0o600);
  });

  it("the file sink tightens permissions on an existing file", async () => {
    const path = await tempPath("audit.jsonl");
    await writeFile(path, "", { mode: 0o644 });
    const auditor = new Auditor(new FileAuditSink({ path }), new Redactor(), () => FIXED_TIME);

    await auditor.record(input);

    assert.equal((await stat(path)).mode & 0o777, 0o600);
  });

  it("the file sink serializes concurrent writes", async () => {
    const path = await tempPath("audit.jsonl");
    const sink = new FileAuditSink({ path });
    const record = (n: number) => ({ v: 1 as const, id: String(n), time: "t", event: "search" as const, decision: "allow" as const, code: "ok", durationMs: 0 });

    await Promise.all(Array.from({ length: 25 }, (_, n) => sink.write(record(n))));

    const lines = (await readFile(path, "utf8")).trim().split("\n");
    assert.equal(lines.length, 25);
    assert.deepEqual(
      lines.map((line) => (JSON.parse(line) as { id: string }).id),
      Array.from({ length: 25 }, (_, n) => String(n)),
    );
  });

  it("the http sink posts each record as JSON to the customer's collector", async () => {
    const calls: Array<{ url: string; method: string; headers: Record<string, string>; body: string }> = [];
    const fetchFn: typeof fetch = async (input, init) => {
      calls.push({
        url: String(input),
        method: init?.method ?? "GET",
        headers: Object.fromEntries(new Headers(init?.headers).entries()),
        body: String(init?.body),
      });
      return new Response(null, { status: 204 });
    };
    const sink = new HttpAuditSink({ url: "https://collector.internal.example/ingest", headers: { "x-token": "abc" }, fetchFn });
    const record = { v: 1 as const, id: "a", time: "t", event: "fetch" as const, decision: "allow" as const, code: "ok", durationMs: 0 };

    await sink.write(record);

    assert.equal(calls.length, 1);
    assert.equal(calls[0]?.url, "https://collector.internal.example/ingest");
    assert.equal(calls[0]?.method, "POST");
    assert.equal(calls[0]?.headers["content-type"], "application/json");
    assert.equal(calls[0]?.headers["x-token"], "abc");
    assert.deepEqual(JSON.parse(calls[0]?.body ?? "{}"), record);
  });

  it("the http sink fails closed on a rejected post", async () => {
    const rejected = new HttpAuditSink({ url: "https://collector.internal.example/ingest", fetchFn: async () => new Response("no", { status: 500 }) });
    const unreachable = new HttpAuditSink({
      url: "https://collector.internal.example/ingest",
      fetchFn: async () => {
        throw new Error("offline");
      },
    });
    const record = { v: 1 as const, id: "a", time: "t", event: "fetch" as const, decision: "allow" as const, code: "ok", durationMs: 0 };

    await assert.rejects(rejected.write(record), AuditError);
    await assert.rejects(unreachable.write(record), AuditError);
  });

  it("maps the configured sink type and rejects unknown types", () => {
    assert.ok(createAuditSink({ sink: "none" }) instanceof NullAuditSink);
    assert.ok(createAuditSink({ sink: "file", file: { path: "/tmp/sg-audit-test.jsonl" } }) instanceof FileAuditSink);
    assert.ok(
      createAuditSink({ sink: "http", http: { url: "https://collector.internal.example/ingest", headers: {}, timeoutMs: 5000 } }) instanceof
        HttpAuditSink,
    );
    assert.throws(() => createAuditSink({ sink: "carrier-pigeon" } as never), /sink/i);
  });
});

describe("auditor", () => {
  it("stamps each record with an id and a timestamp and returns what was stored", async () => {
    const sink = new MemoryAuditSink();
    const auditor = new Auditor(sink, new Redactor(), () => FIXED_TIME, () => "id-1");

    const stored = await auditor.record({ event: "search", decision: "deny", code: "query_term_denied", durationMs: 1 });

    assert.equal(stored.id, "id-1");
    assert.equal(stored.time, FIXED_TIME.toISOString());
    assert.equal(sink.records.length, 1);
    assert.deepEqual(sink.records[0], stored);
  });

  it("refuses to hand the sink a record that still contains sensitive material", async () => {
    const sink = new MemoryAuditSink();
    const auditor = new Auditor(sink, new Redactor(), () => FIXED_TIME);

    await assert.rejects(
      auditor.record({
        event: "search",
        decision: "allow",
        code: "allowed",
        query: { redacted: "mail jane.doe@example.com about sk-abcdefghijklmnopqrst", redactions: {}, originalLength: 50 },
        durationMs: 0,
      }),
      (err: unknown) => err instanceof AuditError && !err.message.includes("jane.doe@example.com"),
    );

    assert.equal(sink.records.length, 0);
  });

  it("fails closed when the sink throws", async () => {
    const auditor = new Auditor(
      {
        write: () => {
          throw new Error("disk full");
        },
      },
      new Redactor(),
      () => FIXED_TIME,
    );

    await assert.rejects(auditor.record({ event: "search", decision: "allow", code: "allowed", durationMs: 0 }), AuditError);
  });

  it("hands the sink a detached copy of the record", async () => {
    let handed: Record<string, unknown> | undefined;
    const auditor = new Auditor(
      {
        write: (record) => {
          handed = record as unknown as Record<string, unknown>;
        },
      },
      new Redactor(),
      () => FIXED_TIME,
    );

    const stored = await auditor.record({ event: "search", decision: "allow", code: "allowed", durationMs: 0 });
    if (handed) {
      handed.id = "mutated";
    }

    assert.equal(stored.id === "mutated", false);
    assert.equal(stored.decision, "allow");
  });
});
