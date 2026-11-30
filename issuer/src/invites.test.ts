import { describe, expect, test } from "bun:test";
import { MemoryStorage } from "@openauthjs/openauth/storage/memory";
import { Storage } from "@openauthjs/openauth/storage/storage";
import { ScryptHasher } from "@openauthjs/openauth/provider/password";
import {
  type AuthInviteRow,
  type InviteRepo,
  createInviteHandler,
  generateInviteToken,
  hashInviteToken,
  parseTtlMs,
} from "./invites.ts";

function makeMemoryInvites(seed: Array<{ token: string; email: string | null; expired?: boolean }>) {
  const map = new Map<string, AuthInviteRow>();
  for (const s of seed) {
    map.set(hashInviteToken(s.token), {
      id: `inv_${s.token.slice(0, 6)}`,
      email: s.email,
      expires_at: new Date(Date.now() + (s.expired ? -60_000 : 3_600_000)),
      used_at: null,
      created_at: new Date(),
    });
  }

  const repo: InviteRepo = {
    async findValid(token) {
      const row = map.get(hashInviteToken(token));
      if (!row || row.used_at || row.expires_at.getTime() <= Date.now()) return null;
      return row;
    },
    async consume(token) {
      const row = await this.findValid(token);
      if (!row) return null;
      row.used_at = new Date();
      return row;
    },
  };
  return repo;
}

describe("invites flow", () => {
  test("parseTtlMs parses m/h/d and rejects invalid formats", () => {
    expect(parseTtlMs("30m")).toBe(30 * 60 * 1000);
    expect(parseTtlMs("24h")).toBe(24 * 60 * 60 * 1000);
    expect(parseTtlMs("7d")).toBe(7 * 24 * 60 * 60 * 1000);
    expect(parseTtlMs(undefined)).toBe(7 * 24 * 60 * 60 * 1000);
    expect(() => parseTtlMs("0d")).toThrow();
    expect(() => parseTtlMs("forever")).toThrow();
  });

  test("single-use invite creates scrypt password login and rejects second redemption", async () => {
    const token = generateInviteToken();
    const invites = makeMemoryInvites([{ token, email: "wife@yabro.io" }]);
    const storage = MemoryStorage();
    const createdUsers: Array<{ provider: string; identifier: string }> = [];

    const handleInvite = createInviteHandler({
      invites,
      storage,
      users: {
        async getOrCreateUser(provider, identifier) {
          createdUsers.push({ provider, identifier });
          return "01TESTUSERULID";
        },
      },
      displayName: "FamJam",
      appUrl: "https://yabro.io",
    });

    // GET renders locked email form
    const getRes = await handleInvite(
      new Request(`https://auth.yabro.io/invite/${token}`),
      token,
      "req-get",
    );
    expect(getRes.status).toBe(200);
    const getHtml = await getRes.text();
    expect(getHtml).toContain("wife@yabro.io");
    expect(getHtml).toContain("readonly");

    // POST with mismatched passwords returns 400 and does NOT consume invite
    const badRes = await handleInvite(
      new Request(`https://auth.yabro.io/invite/${token}`, {
        method: "POST",
        body: new URLSearchParams({
          email: "spoof@evil.com",
          password: "password123",
          confirm: "different123",
        }).toString(),
      }),
      token,
      "req-bad",
    );
    expect(badRes.status).toBe(400);
    expect(await invites.findValid(token)).not.toBeNull();

    // Valid POST consumes invite, ignores spoofed email in favor of locked email, stores scrypt hash
    const okRes = await handleInvite(
      new Request(`https://auth.yabro.io/invite/${token}`, {
        method: "POST",
        body: new URLSearchParams({
          email: "spoof@evil.com",
          password: "supersecretpassword",
          confirm: "supersecretpassword",
        }).toString(),
      }),
      token,
      "req-ok",
    );
    expect(okRes.status).toBe(200);
    const okHtml = await okRes.text();
    expect(okHtml).toContain("wife@yabro.io");
    expect(okHtml).toContain("https://yabro.io");

    expect(createdUsers).toEqual([{ provider: "password", identifier: "wife@yabro.io" }]);

    const storedHash = await Storage.get(storage, ["email", "wife@yabro.io", "password"]);
    expect(storedHash).toBeDefined();
    expect(await ScryptHasher().verify("supersecretpassword", storedHash as any)).toBe(true);

    // Second redemption fails with 410 Gone
    const replayRes = await handleInvite(
      new Request(`https://auth.yabro.io/invite/${token}`),
      token,
      "req-replay",
    );
    expect(replayRes.status).toBe(410);
  });

  test("expired or unknown invite returns 410", async () => {
    const expiredToken = generateInviteToken();
    const invites = makeMemoryInvites([{ token: expiredToken, email: null, expired: true }]);
    const handleInvite = createInviteHandler({
      invites,
      storage: MemoryStorage(),
      users: { async getOrCreateUser() { return "x"; } },
      displayName: "FamJam",
    });

    const res1 = await handleInvite(
      new Request(`https://auth.yabro.io/invite/${expiredToken}`),
      expiredToken,
      "req-exp",
    );
    expect(res1.status).toBe(410);

    const res2 = await handleInvite(
      new Request("https://auth.yabro.io/invite/not-a-real-token-123456"),
      "not-a-real-token-123456",
      "req-404",
    );
    expect(res2.status).toBe(410);
  });
});
