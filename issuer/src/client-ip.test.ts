import { describe, expect, test } from "bun:test";

import { TrustedProxies } from "./client-ip.ts";
import { ConfigError } from "./errors.ts";

describe("TrustedProxies", () => {
  test("empty or untrusted peer ignores X-Forwarded-For and returns canonical peer IP", () => {
    const none = TrustedProxies.empty();
    expect(none.resolve("203.0.113.7", "6.6.6.6")).toBe("203.0.113.7");
    expect(none.resolve(undefined, "6.6.6.6")).toBe("unknown");

    const t = TrustedProxies.parse("10.0.0.0/8");
    expect(t.resolve("203.0.113.7", "6.6.6.6")).toBe("203.0.113.7");
    expect(t.resolve(undefined, "198.51.100.4")).toBe("unknown");
  });

  test("trusted peer takes the rightmost untrusted hop", () => {
    const t = TrustedProxies.parse("10.0.0.0/8");
    expect(t.resolve("10.0.0.2", "6.6.6.6, 198.51.100.4")).toBe("198.51.100.4");
  });

  test("walks past a chain of trusted proxies", () => {
    const t = TrustedProxies.parse("10.0.0.0/8, 172.16.0.5");
    expect(
      t.resolve("10.0.0.2", "6.6.6.6, 198.51.100.4, 172.16.0.5, 10.1.2.3"),
    ).toBe("198.51.100.4");
  });

  test("trusted peer without X-Forwarded-For falls back to peer", () => {
    const t = TrustedProxies.parse("10.0.0.0/8");
    expect(t.resolve("10.0.0.2", null)).toBe("10.0.0.2");
  });

  test("every hop trusted returns the leftmost hop", () => {
    const t = TrustedProxies.parse("10.0.0.0/8");
    expect(t.resolve("10.0.0.2", "10.0.0.9, 10.0.0.3")).toBe("10.0.0.9");
  });

  test("garbage hops stop at the last trusted proxy", () => {
    const t = TrustedProxies.parse("10.0.0.0/8");
    expect(t.resolve("10.0.0.2", "unknown, 10.0.0.3")).toBe("10.0.0.3");
    expect(t.resolve("10.0.0.2", "")).toBe("10.0.0.2");
    expect(t.resolve("10.0.0.2", "not-an-ip")).toBe("10.0.0.2");
  });

  test("IPv4-mapped IPv6 peers and hops match IPv4 CIDRs cleanly", () => {
    const t = TrustedProxies.parse("10.0.0.0/8, 172.18.0.0/16");
    expect(t.resolve("::ffff:172.18.0.1", "198.51.100.4")).toBe("198.51.100.4");
    expect(t.resolve("::ffff:10.0.0.2", "::ffff:198.51.100.4, ::ffff:10.0.0.3")).toBe(
      "198.51.100.4",
    );
    expect(t.resolve("::ffff:203.0.113.7", "6.6.6.6")).toBe("203.0.113.7");
    expect(t.resolve("::ffff:0a00:0002", "198.51.100.9")).toBe("198.51.100.9");
  });

  test("IPv6 CIDR matching and canonical formatting", () => {
    const t = TrustedProxies.parse("fd00::/8");
    expect(t.resolve("fd12::1", "2001:0db8::0009")).toBe("2001:db8::9");
    expect(t.resolve("2001:db8::1", "6.6.6.6")).toBe("2001:db8::1");
  });

  test("zero prefix trusts all addresses of that family", () => {
    const t = TrustedProxies.parse("0.0.0.0/0");
    expect(t.resolve("203.0.113.7", "198.51.100.4")).toBe("198.51.100.4");
    expect(t.resolve("2001:db8::1", "198.51.100.4")).toBe("2001:db8::1");
  });

  test("parse rejects invalid IPs and CIDRs with ConfigError", () => {
    expect(TrustedProxies.parse(undefined).size).toBe(0);
    expect(TrustedProxies.parse("").size).toBe(0);
    expect(TrustedProxies.parse(" 10.0.0.1 , ").size).toBe(1);

    for (const bad of [
      "10.0.0.0/33",
      "not-an-ip",
      "10.0.0.0/x",
      "10.0.0.0/-1",
      "10.0.0.0/8/16",
      "10.0.0.0/",
      "256.0.0.1",
      "010.0.0.1",
      "fd00::/129",
      "2001:db8::1%eth0",
    ]) {
      expect(() => TrustedProxies.parse(bad)).toThrow(ConfigError);
    }
  });
});
