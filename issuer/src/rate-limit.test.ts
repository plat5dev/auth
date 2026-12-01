import { describe, expect, test } from "bun:test";
import { MemoryRateLimiter } from "./rate-limit.ts";

describe("MemoryRateLimiter", () => {
  test("allows requests up to limit and blocks until window expires", () => {
    let now = 1_000_000;
    const limiter = new MemoryRateLimiter(100, () => now);

    expect(limiter.consume("k", 2, 10_000)).toEqual({ allowed: true, retryAfterSeconds: 0 });
    expect(limiter.consume("k", 2, 10_000)).toEqual({ allowed: true, retryAfterSeconds: 0 });

    const blocked = limiter.consume("k", 2, 10_000);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSeconds).toBe(10);

    now += 4_500;
    const stillBlocked = limiter.consume("k", 2, 10_000);
    expect(stillBlocked.allowed).toBe(false);
    expect(stillBlocked.retryAfterSeconds).toBe(6);

    now += 5_500;
    expect(limiter.consume("k", 2, 10_000)).toEqual({ allowed: true, retryAfterSeconds: 0 });
  });

  test("evicts expired and oldest buckets when maxKeys capacity is reached", () => {
    let now = 1_000;
    const limiter = new MemoryRateLimiter(2, () => now);

    expect(limiter.consume("a", 1, 5_000).allowed).toBe(true);
    expect(limiter.consume("b", 1, 5_000).allowed).toBe(true);
    // Capacity hit; "a" is evicted as oldest so inserting "c" stays bounded.
    expect(limiter.consume("c", 1, 5_000).allowed).toBe(true);
    // "b" is still tracked and blocked.
    expect(limiter.consume("b", 1, 5_000).allowed).toBe(false);

    now += 6_000;
    expect(limiter.consume("b", 1, 5_000).allowed).toBe(true);
  });
});
