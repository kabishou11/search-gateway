import { randomUUID } from "node:crypto";
import { AuditError } from "../errors.js";
import type { Redactor } from "../redaction/redactor.js";
import type { AuditInput, AuditRecord, AuditSink } from "./types.js";

/**
 * The only path from the gateway to an audit sink.
 *
 * Two safeguards live here. The minimized query in a record is scanned once more with
 * the redactor and the record is refused if anything redactable is still in it, so a
 * future change that lets raw text slip into a record cannot end up on disk. And a
 * sink that fails makes the request fail: a search that cannot be recorded is not
 * answered.
 */
export class Auditor {
  constructor(
    private readonly sink: AuditSink,
    private readonly redactor: Redactor,
    private readonly now: () => Date,
    private readonly idFactory: () => string = randomUUID,
  ) {}

  async record(input: AuditInput): Promise<AuditRecord> {
    const record: AuditRecord = { v: 1, id: this.idFactory(), time: this.now().toISOString(), ...input };

    // Only the query is free text; every other field is an enum, a count or a hash.
    if (record.query !== undefined && this.redactor.redact(record.query.redacted).redacted) {
      throw new AuditError("audit record still contains sensitive material; refusing to write it");
    }

    try {
      // A copy, so that nothing the sink does can alter the record the caller keeps.
      await this.sink.write(structuredClone(record));
    } catch (err) {
      if (err instanceof AuditError) {
        throw err;
      }
      throw new AuditError("the audit sink rejected the record", { cause: err });
    }
    return record;
  }
}
