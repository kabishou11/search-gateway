import * as http from "node:http";
import * as https from "node:https";
import type { ClientRequest } from "node:http";
import { brotliDecompressSync, gunzipSync, inflateSync } from "node:zlib";
import { createPinnedLookup, type ResolvedAddress } from "./ssrf.js";

export type HeaderValue = string | string[] | undefined;

export interface TransportResponse {
  status: number;
  headers: Record<string, HeaderValue>;
  body: Buffer;
}

export interface TransportRequest {
  method: "GET";
  headers: Record<string, string>;
  /** Hard cap on bytes kept from the response, counted again after decompression. */
  maxBytes: number;
  timeoutMs: number;
}

/**
 * Performs one HTTP exchange. It receives the addresses the SSRF guard validated and
 * must connect only to those. It never follows redirects: that is the caller's job,
 * because each hop has to be validated on its own.
 */
export type Transport = (
  url: URL,
  addresses: readonly ResolvedAddress[],
  request: TransportRequest,
) => Promise<TransportResponse>;

export class BodyTooLargeError extends Error {
  readonly code = "ERR_BODY_TOO_LARGE";

  constructor(limit: number) {
    super(`response body exceeded the ${limit} byte limit`);
    this.name = new.target.name;
  }
}

export class TransportTimeoutError extends Error {
  readonly code = "ETIMEDOUT";

  constructor(timeoutMs: number) {
    super(`request timed out after ${timeoutMs} ms`);
    this.name = new.target.name;
  }
}

/** Reads a stream and keeps at most `maxBytes`; anything beyond is an error, not a truncation. */
export async function readLimited(stream: AsyncIterable<Uint8Array | string>, maxBytes: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const piece of stream) {
    const chunk =
      typeof piece === "string"
        ? Buffer.from(piece)
        : Buffer.isBuffer(piece)
          ? piece
          : Buffer.from(piece.buffer, piece.byteOffset, piece.byteLength);
    total += chunk.length;
    if (total > maxBytes) {
      throw new BodyTooLargeError(maxBytes);
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, total);
}

/** Undoes content encoding, refusing both unknown encodings and bodies that inflate past the limit. */
export function decodeBody(body: Buffer, encoding: HeaderValue, maxBytes = Number.MAX_SAFE_INTEGER): Buffer {
  const name = (Array.isArray(encoding) ? (encoding[0] ?? "") : (encoding ?? "")).trim().toLowerCase();
  let decoded: Buffer;
  switch (name) {
    case "":
    case "identity":
      decoded = body;
      break;
    case "gzip":
    case "x-gzip":
      decoded = gunzipSync(body);
      break;
    case "deflate":
      try {
        decoded = inflateSync(body);
      } catch {
        // Some servers label raw deflate streams that are actually wrapped in zlib or gzip.
        decoded = gunzipSync(body);
      }
      break;
    case "br":
      decoded = brotliDecompressSync(body);
      break;
    default:
      throw new Error(`unsupported content-encoding "${name}"`);
  }
  if (decoded.length > maxBytes) {
    throw new BodyTooLargeError(maxBytes);
  }
  return decoded;
}

function firstHeader(headers: Record<string, HeaderValue>, name: string): string | undefined {
  const value = headers[name];
  if (value === undefined) {
    return undefined;
  }
  return Array.isArray(value) ? (value[0] ?? "") : value;
}

type RequestFactory = typeof https.request;

/** The production transport: an `http`/`https` request pinned to the validated addresses, bounded in time and size. */
export function createNodeTransport(deps: { request?: (url: URL) => RequestFactory } = {}): Transport {
  return (url, addresses, request) =>
    new Promise<TransportResponse>((resolve, reject) => {
      const factory =
        deps.request?.(url) ?? (url.protocol === "http:" ? (http.request as unknown as RequestFactory) : https.request);
      const lookup = createPinnedLookup(addresses);

      let timer: NodeJS.Timeout | undefined;
      let settled = false;
      const settle = (run: () => void): void => {
        if (settled) {
          return;
        }
        settled = true;
        clearTimeout(timer);
        run();
      };
      const fail = (error: unknown): void => {
        settle(() => {
          outgoing.destroy();
          reject(error instanceof Error ? error : new Error(String(error)));
        });
      };

      const outgoing: ClientRequest = factory(
        url,
        { method: request.method, headers: request.headers, lookup, timeout: request.timeoutMs },
        (res) => {
          const declared = Number(firstHeader(res.headers, "content-length"));
          if (Number.isFinite(declared) && declared > request.maxBytes) {
            fail(new BodyTooLargeError(request.maxBytes));
            return;
          }
          void (async () => {
            try {
              const raw = await readLimited(res, request.maxBytes);
              const body = decodeBody(raw, res.headers["content-encoding"], request.maxBytes);
              settle(() => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
            } catch (error) {
              fail(error);
            }
          })();
        },
      );

      // The socket timeout only bounds inactivity; this bounds the whole exchange.
      timer = setTimeout(() => fail(new TransportTimeoutError(request.timeoutMs)), request.timeoutMs);
      outgoing.setTimeout(request.timeoutMs, () => fail(new TransportTimeoutError(request.timeoutMs)));
      outgoing.on("error", (error: Error) => settle(() => reject(error)));
      outgoing.end();
    });
}
