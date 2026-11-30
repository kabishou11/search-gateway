import type { LookupOptions } from "node:dns";
import { isIP } from "node:net";
import type { LookupFunction } from "node:net";

export interface ResolvedAddress {
  address: string;
  family: 4 | 6;
}

/** Resolves a hostname to every address it names. Injectable so tests never touch DNS. */
export type Resolver = (hostname: string) => Promise<ResolvedAddress[]>;

export type SsrfCheck = { ok: true; url: URL; addresses: ResolvedAddress[] } | { ok: false; detail: string };

// Hostnames that can only ever name the local machine or a cloud metadata service.
const BLOCKED_HOSTNAMES = new Set(["localhost", "metadata", "metadata.google.internal", "instance-data"]);
const BLOCKED_HOSTNAME_SUFFIXES = [".localhost", ".local", ".internal", ".home.arpa", ".in-addr.arpa", ".ip6.arpa"];

// IPv4 blocks that never contain a publicly routable unicast address: [network, prefix bits].
const IPV4_NON_PUBLIC: ReadonlyArray<[number, number]> = [
  [0x00000000, 8], // "this network"
  [0x0a000000, 8], // private
  [0x64400000, 10], // carrier-grade NAT
  [0x7f000000, 8], // loopback
  [0xa9fe0000, 16], // link-local, including cloud metadata at 169.254.169.254
  [0xac100000, 12], // private
  [0xc0000000, 24], // IETF protocol assignments
  [0xc0000200, 24], // documentation
  [0xc0a80000, 16], // private
  [0xc6120000, 15], // benchmarking
  [0xc6336400, 24], // documentation
  [0xcb007100, 24], // documentation
  [0xe0000000, 4], // multicast
  [0xf0000000, 4], // reserved and broadcast
];

function ipv4ToNumber(address: string): number | null {
  const parts = address.split(".");
  if (parts.length !== 4) {
    return null;
  }
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const octet = Number(part);
    if (octet > 255) {
      return null;
    }
    value = value * 256 + octet;
  }
  return value >>> 0;
}

/** Parses an IPv6 address into its 16 bytes, or null if it is not one. */
function ipv6ToBytes(input: string): number[] | null {
  let address = input.includes("%") ? (input.slice(0, input.indexOf("%")) ?? "") : input;
  if (address.length === 0) {
    return null;
  }

  // An IPv4 address may be written at the end (::ffff:127.0.0.1); fold it into two groups.
  const lastColon = address.lastIndexOf(":");
  const lastGroup = lastColon >= 0 ? address.slice(lastColon + 1) : address;
  if (lastGroup.includes(".")) {
    const ipv4 = ipv4ToNumber(lastGroup);
    if (ipv4 === null) {
      return null;
    }
    const high = ((ipv4 >>> 16) & 0xffff).toString(16);
    const low = (ipv4 & 0xffff).toString(16);
    address = `${lastColon >= 0 ? address.slice(0, lastColon + 1) : ""}${high}:${low}`;
  }

  const halves = address.split("::");
  if (halves.length > 2) {
    return null;
  }
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - left.length - right.length;
  if (missing < 0 || (halves.length === 1 && missing !== 0)) {
    return null;
  }

  const groups = [...left, ...new Array<string>(missing).fill("0"), ...right];
  const bytes: number[] = [];
  for (const group of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) {
      return null;
    }
    const value = Number.parseInt(group, 16);
    bytes.push((value >> 8) & 0xff, value & 0xff);
  }
  return bytes;
}

function isPublicIpv4Number(value: number): boolean {
  return !IPV4_NON_PUBLIC.some(([network, bits]) => {
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return ((value & mask) >>> 0) === network;
  });
}

function isPublicIpv6(bytes: number[]): boolean {
  const [b0, b1, b2] = bytes as [number, number, number, ...number[]];
  const first12Zero = bytes.slice(0, 12).every((byte) => byte === 0);

  // ::  unspecified;  ::1  loopback
  if (bytes.every((byte) => byte === 0) || (first12Zero && bytes[15] === 1)) {
    return false;
  }
  // ::a.b.c.d and ::ffff:a.b.c.d wrap an IPv4 address: judge it by that address.
  if (first12Zero || (bytes.slice(0, 10).every((byte) => byte === 0) && bytes[10] === 0xff && bytes[11] === 0xff)) {
    const embedded = ((bytes[12]! << 24) | (bytes[13]! << 16) | (bytes[14]! << 8) | bytes[15]!) >>> 0;
    return isPublicIpv4Number(embedded);
  }
  // 64:ff9b::/96  NAT64 likewise wraps an IPv4 address.
  if (b0 === 0x00 && b1 === 0x64 && b2 === 0xff && bytes[3] === 0x9b && bytes.slice(4, 12).every((byte) => byte === 0)) {
    const embedded = ((bytes[12]! << 24) | (bytes[13]! << 16) | (bytes[14]! << 8) | bytes[15]!) >>> 0;
    return isPublicIpv4Number(embedded);
  }
  // fc00::/7  unique-local;  fe80::/10  link-local;  fec0::/10  site-local (deprecated)
  if ((b0 & 0xfe) === 0xfc || (b0 === 0xfe && (b1 & 0xc0) === 0x80) || (b0 === 0xfe && (b1 & 0xc0) === 0xc0)) {
    return false;
  }
  // ff00::/8  multicast
  if (b0 === 0xff) {
    return false;
  }
  if (b0 === 0x20 && b1 === 0x01) {
    // 2001::/23  IETF protocol assignments (Teredo, benchmarking, ORCHID, ...)
    if ((b2 & 0xfe) === 0x00) return false;
    // 2001:db8::/32  documentation
    if (b2 === 0x0d && bytes[3] === 0xb8) return false;
  }
  // 2002::/16  6to4 tunnels an IPv4 address in its prefix
  if (b0 === 0x20 && b1 === 0x02) {
    return false;
  }
  return true;
}

/**
 * True only for addresses that can name a host on the public internet. Anything that is
 * not an IP literal, or that is loopback, private, link-local, CGNAT, multicast or
 * reserved, is reported as non-public.
 */
export function isPublicAddress(address: string): boolean {
  const version = isIP(address);
  if (version === 4) {
    const value = ipv4ToNumber(address);
    return value !== null && isPublicIpv4Number(value);
  }
  if (version === 6) {
    const bytes = ipv6ToBytes(address);
    return bytes !== null && isPublicIpv6(bytes);
  }
  return false;
}

function hostnameIsBlocked(hostname: string): boolean {
  const normalized = hostname.toLowerCase().replace(/\.+$/, "");
  if (normalized.length === 0 || !normalized.includes(".")) {
    return true;
  }
  return BLOCKED_HOSTNAMES.has(normalized) || BLOCKED_HOSTNAME_SUFFIXES.some((suffix) => normalized.endsWith(suffix));
}

export class SsrfGuard {
  constructor(private readonly options: { resolve: Resolver }) {}

  /**
   * Validates a URL and everything its hostname resolves to, before any connection is
   * made. The result carries the validated addresses so the transport can connect to
   * exactly those, which closes the gap a second lookup would open.
   */
  async check(target: string): Promise<SsrfCheck> {
    let url: URL;
    try {
      url = new URL(target.trim());
    } catch {
      return { ok: false, detail: "malformed URL" };
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      return { ok: false, detail: `scheme "${url.protocol.replace(/:$/, "")}" is not allowed; only http and https can be fetched` };
    }
    if (url.username.length > 0 || url.password.length > 0) {
      return { ok: false, detail: "URLs that embed credentials are not allowed" };
    }

    // An IPv6 literal keeps its brackets in `hostname`; drop them before classifying.
    const literal = url.hostname.replace(/^\[|\]$/g, "");
    if (isIP(literal)) {
      return isPublicAddress(literal)
        ? { ok: true, url, addresses: [{ address: literal, family: isIP(literal) as 4 | 6 }] }
        : { ok: false, detail: `${literal} is not a public address` };
    }

    if (hostnameIsBlocked(url.hostname)) {
      return { ok: false, detail: `host "${url.hostname}" is not a public host` };
    }

    let addresses: ResolvedAddress[];
    try {
      addresses = await this.options.resolve(url.hostname);
    } catch {
      return { ok: false, detail: `host "${url.hostname}" could not be resolved` };
    }
    if (addresses.length === 0) {
      return { ok: false, detail: `host "${url.hostname}" could not be resolved` };
    }
    const privateAddress = addresses.find((entry) => !isPublicAddress(entry.address));
    if (privateAddress) {
      return { ok: false, detail: `host "${url.hostname}" resolves to non-public address ${privateAddress.address}` };
    }
    return { ok: true, url, addresses };
  }
}

/**
 * A `lookup` implementation for `http.request` that answers with addresses that were
 * validated up front and never consults DNS again.
 */
export function createPinnedLookup(addresses: readonly ResolvedAddress[]): LookupFunction {
  return (_hostname: string, options: LookupOptions, callback): void => {
    if (addresses.length === 0) {
      const error = new Error("refusing to connect: no validated address") as Error & { code?: string };
      error.code = "ERR_SSRF_BLOCKED";
      callback(error, "", 4);
      return;
    }
    if (options.all) {
      callback(null, addresses.map((entry) => ({ address: entry.address, family: entry.family })));
      return;
    }
    const preferred =
      options.family === 6 ? addresses.find((entry) => entry.family === 6)
      : options.family === 4 ? addresses.find((entry) => entry.family === 4)
      : addresses.find((entry) => entry.family === 4);
    const chosen = preferred ?? addresses[0]!;
    callback(null, chosen.address, chosen.family);
  };
}
