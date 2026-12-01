import { ConfigError } from "./errors.ts";

type ParsedIp =
  | { version: 4; value: number }
  | { version: 6; value: bigint };

const IPV4_OCTET_RE = /^(0|[1-9]\d{0,2})$/;
const IPV6_GROUP_RE = /^[0-9a-fA-F]{1,4}$/;
const PREFIX_RE = /^\d+$/;

function parseIpv4(raw: string): number | null {
  const parts = raw.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!IPV4_OCTET_RE.test(part)) return null;
    const n = Number(part);
    if (n > 255) return null;
    value = ((value << 8) | n) >>> 0;
  }
  return value;
}

function parseIpv6Groups(segment: string): number[] | null {
  if (segment === "") return [];
  const parts = segment.split(":");
  const groups: number[] = [];
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i]!;
    if (part.includes(".")) {
      // Embedded IPv4 is only valid as the final 32 bits.
      if (i !== parts.length - 1) return null;
      const v4 = parseIpv4(part);
      if (v4 === null) return null;
      groups.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
    } else {
      if (!IPV6_GROUP_RE.test(part)) return null;
      groups.push(Number.parseInt(part, 16));
    }
  }
  return groups;
}

function parseIpv6(raw: string): bigint | null {
  if (!raw.includes(":") || raw.includes("%")) return null;
  const doubleColonParts = raw.split("::");
  if (doubleColonParts.length > 2) return null;

  let groups: number[];
  if (doubleColonParts.length === 2) {
    const left = parseIpv6Groups(doubleColonParts[0]!);
    const right = parseIpv6Groups(doubleColonParts[1]!);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    const parsed = parseIpv6Groups(raw);
    if (!parsed || parsed.length !== 8) return null;
    groups = parsed;
  }

  let value = 0n;
  for (const g of groups) {
    value = (value << 16n) | BigInt(g);
  }
  return value;
}

function parseIp(raw: string): ParsedIp | null {
  if (!raw) return null;
  const v4 = parseIpv4(raw);
  if (v4 !== null) {
    return { version: 4, value: v4 };
  }
  const v6 = parseIpv6(raw);
  if (v6 !== null) {
    return { version: 6, value: v6 };
  }
  return null;
}

/** Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) to IPv4, matching Rust's `IpAddr::to_canonical()`. */
function canonicalizeIp(ip: ParsedIp): ParsedIp {
  if (ip.version === 6 && (ip.value >> 32n) === 0xffffn) {
    return { version: 4, value: Number(ip.value & 0xffffffffn) };
  }
  return ip;
}

function formatIp(ip: ParsedIp): string {
  if (ip.version === 4) {
    const v = ip.value;
    return `${(v >>> 24) & 255}.${(v >>> 16) & 255}.${(v >>> 8) & 255}.${v & 255}`;
  }
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(Number((ip.value >> BigInt(i * 16)) & 0xffffn));
  }
  // RFC 5952: compress the longest run of >= 2 consecutive zero groups.
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen += 1;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(":");
  }
  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(":");
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(":");
  return `${left}::${right}`;
}

class Cidr {
  private constructor(
    private readonly addr: ParsedIp,
    private readonly prefix: number,
  ) {}

  static parse(raw: string): Cidr {
    const parts = raw.split("/");
    if (parts.length > 2) {
      throw new ConfigError(
        `Invalid TRUSTED_PROXIES entry ${JSON.stringify(raw)}: not an IP address or CIDR`,
      );
    }
    const parsed = parseIp(parts[0]!);
    if (!parsed) {
      throw new ConfigError(
        `Invalid TRUSTED_PROXIES entry ${JSON.stringify(raw)}: not an IP address or CIDR`,
      );
    }
    const addr = canonicalizeIp(parsed);
    const max = addr.version === 4 ? 32 : 128;
    let prefix = max;
    if (parts.length === 2) {
      const pRaw = parts[1]!;
      if (!PREFIX_RE.test(pRaw)) {
        throw new ConfigError(
          `Invalid TRUSTED_PROXIES entry ${JSON.stringify(raw)}: invalid prefix length`,
        );
      }
      const p = Number(pRaw);
      if (!Number.isInteger(p) || p < 0 || p > max) {
        throw new ConfigError(
          `Invalid TRUSTED_PROXIES entry ${JSON.stringify(raw)}: invalid prefix length`,
        );
      }
      prefix = p;
    }
    return new Cidr(addr, prefix);
  }

  contains(ip: ParsedIp): boolean {
    const canonical = canonicalizeIp(ip);
    if (this.addr.version === 4 && canonical.version === 4) {
      const shift = BigInt(32 - this.prefix);
      return (BigInt(this.addr.value) >> shift) === (BigInt(canonical.value) >> shift);
    }
    if (this.addr.version === 6 && canonical.version === 6) {
      const shift = BigInt(128 - this.prefix);
      return (this.addr.value >> shift) === (canonical.value >> shift);
    }
    return false;
  }
}

/**
 * Trusted reverse proxies whose `X-Forwarded-For` header the issuer believes.
 * Empty = trust no proxies: the client IP is always the direct socket peer.
 *
 * Semantics match `plat5` gateway's `TRUSTED_PROXIES` (`client_ip.rs`):
 * when the direct peer matches a trusted CIDR, `X-Forwarded-For` is walked
 * right-to-left past trusted proxies to the first untrusted hop.
 */
export class TrustedProxies {
  private constructor(private readonly cidrs: readonly Cidr[]) {}

  static empty(): TrustedProxies {
    return new TrustedProxies([]);
  }

  static parse(raw: string | undefined): TrustedProxies {
    if (!raw) return TrustedProxies.empty();
    const cidrs = raw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((entry) => Cidr.parse(entry));
    return new TrustedProxies(cidrs);
  }

  get size(): number {
    return this.cidrs.length;
  }

  private trusts(ip: ParsedIp): boolean {
    return this.cidrs.some((c) => c.contains(ip));
  }

  resolve(peer: string | undefined, forwardedFor: string | null): string {
    const trimmedPeer = peer?.trim();
    if (!trimmedPeer) return "unknown";

    const parsedPeer = parseIp(trimmedPeer);
    if (!parsedPeer) return trimmedPeer;

    const canonicalPeer = canonicalizeIp(parsedPeer);
    if (!this.trusts(canonicalPeer)) {
      return formatIp(canonicalPeer);
    }
    if (forwardedFor === null) {
      return formatIp(canonicalPeer);
    }

    const hops = forwardedFor.split(",").map((s) => s.trim());
    let client = canonicalPeer;
    for (let i = hops.length - 1; i >= 0; i--) {
      const parsedHop = parseIp(hops[i]!);
      if (!parsedHop) {
        return formatIp(client);
      }
      client = canonicalizeIp(parsedHop);
      if (!this.trusts(client)) {
        return formatIp(client);
      }
    }
    return formatIp(client);
  }
}
