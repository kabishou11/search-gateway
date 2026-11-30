import { createHash } from "node:crypto";

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

/** Hash of what a caller sees when a result was not fetched: the title and snippet as returned. */
export function snippetHash(title: string, snippet: string): string {
  return sha256Hex(`${title}\n${snippet}`);
}
