import { describe, expect, test } from "bun:test";
import { hashPassword, verifyPassword } from "./crypto.ts";
import {
  type AuthInviteRow,
  type InviteRepo,
  createInviteHandler,
  generateInviteToken,
  hashInviteToken,
  parseTtlMs,
} from "./invites.ts";
import { MemoryOAuthStore } from "./oauth/store.ts";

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

  test("single-use invite creates argon2id password login and rejects second redemption", async () => {
    const token = generateInviteToken();
    const invites = makeMemoryInvites([{ token, email: "wife@yabro.io" }]);
    const store = new MemoryOAuthStore();
    const createdUsers: Array<{ provider: string; identifier: string }> = [];

    const handleInvite = createInviteHandler({
      invites,
      credentials: store,
      users: {
        async getOrCreateUser(provider, identifier) {
          createdUsers.push({ provider, identifier });
          return "01TESTUSERULID";
        },
      },
      displayName: "FamJam",
      appUrl: "https://yabro.io",
    });

    const getRes = await handleInvite(
      new Request(`https://auth.yabro.io/invite/${token}`),
      token,
      "req-get",
    );
    expect(getRes.status).toBe(200);
    const getHtml = await getRes.text();
    expect(getHtml).toContain("wife@yabro.io");
    expect(getHtml).toContain("readonly");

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

    const storedHash = await store.getPasswordHash("wife@yabro.io");
    expect(storedHash).toBeTruthy();
    expect(await verifyPassword("supersecretpassword", storedHash!)).toBe(true);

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
      credentials: new MemoryOAuthStore(),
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

  test("unlocked invite cannot overwrite an existing account and stays unconsumed on 409", async () => {
    const token = generateInviteToken();
    const invites = makeMemoryInvites([{ token, email: null }]);
    const store = new MemoryOAuthStore();
    const originalHash = await hashPassword("victim-original-password");
    await store.setPassword("victim@yabro.io", originalHash);

    const handleInvite = createInviteHandler({
      invites,
      credentials: store,
      users: { async getOrCreateUser() { return "01TESTUSER"; } },
      displayName: "FamJam",
    });

    const hijackRes = await handleInvite(
      new Request(`https://auth.yabro.io/invite/${token}`, {
        method: "POST",
        body: new URLSearchParams({
          email: "Victim@Yabro.io",
          password: "attacker-new-password",
          confirm: "attacker-new-password",
        }).toString(),
      }),
      token,
      "req-hijack",
    );
    expect(hijackRes.status).toBe(409);
    expect(await hijackRes.text()).toContain("already exists");

    // Victim's password is untouched.
    const stillHash = await store.getPasswordHash("victim@yabro.io");
    expect(stillHash).toBe(originalHash);
    expect(await verifyPassword("victim-original-password", stillHash!)).toBe(true);

    // Open invite was NOT consumed by the 409 and can still onboard a new user.
    expect(await invites.findValid(token)).not.toBeNull();
    const validRes = await handleInvite(
      new Request(`https://auth.yabro.io/invite/${token}`, {
        method: "POST",
        body: new URLSearchParams({
          email: "newuser@yabro.io",
          password: "brand-new-password",
          confirm: "brand-new-password",
        }).toString(),
      }),
      token,
      "req-new",
    );
    expect(validRes.status).toBe(200);
    expect(await invites.findValid(token)).toBeNull();
  });

  test("email-locked invite for existing account returns 409 without overwriting password", async () => {
    const token = generateInviteToken();
    const invites = makeMemoryInvites([{ token, email: "existing@yabro.io" }]);
    const store = new MemoryOAuthStore();
    const originalHash = await hashPassword("original-secret-pass");
    await store.setPassword("existing@yabro.io", originalHash);

    const handleInvite = createInviteHandler({
      invites,
      credentials: store,
      users: { async getOrCreateUser() { return "01TESTUSER"; } },
      displayName: "FamJam",
    });

    const res = await handleInvite(
      new Request(`https://auth.yabro.io/invite/${token}`, {
        method: "POST",
        body: new URLSearchParams({
          email: "existing@yabro.io",
          password: "overwritten-pass",
          confirm: "overwritten-pass",
        }).toString(),
      }),
      token,
      "req-locked-conflict",
    );
    expect(res.status).toBe(409);
    expect(await store.getPasswordHash("existing@yabro.io")).toBe(originalHash);
    expect(await invites.findValid(token)).not.toBeNull();
  });

  test("invite responses include security headers, reject cross-origin POSTs, and cap password length", async () => {
    const token = generateInviteToken();
    const invites = makeMemoryInvites([{ token, email: null }]);
    const handleInvite = createInviteHandler({
      invites,
      credentials: new MemoryOAuthStore(),
      users: { async getOrCreateUser() { return "01TESTUSER"; } },
      displayName: "FamJam",
      publicIssuerUrl: new URL("https://auth.yabro.io"),
    });

    const getRes = await handleInvite(
      new Request(`https://auth.yabro.io/invite/${token}`),
      token,
      "req-headers",
    );
    expect(getRes.status).toBe(200);
    expect(getRes.headers.get("X-Frame-Options")).toBe("DENY");
    expect(getRes.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(getRes.headers.get("Referrer-Policy")).toBe("same-origin");
    expect(getRes.headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");
    expect(getRes.headers.get("Content-Security-Policy")).toContain("form-action 'self';");

    // Cross-origin POST rejected with 403
    const crossOriginRes = await handleInvite(
      new Request(`https://auth.yabro.io/invite/${token}`, {
        method: "POST",
        headers: { Origin: "https://evil.example" },
        body: new URLSearchParams({
          email: "a@b.com",
          password: "password123",
          confirm: "password123",
        }).toString(),
      }),
      token,
      "req-xorigin",
    );
    expect(crossOriginRes.status).toBe(403);
    expect(await invites.findValid(token)).not.toBeNull();

    // Password > 512 chars rejected with 400
    const longPw = "a".repeat(513);
    const longRes = await handleInvite(
      new Request(`https://auth.yabro.io/invite/${token}`, {
        method: "POST",
        headers: { Origin: "https://auth.yabro.io", "Sec-Fetch-Site": "same-origin" },
        body: new URLSearchParams({
          email: "a@b.com",
          password: longPw,
          confirm: longPw,
        }).toString(),
      }),
      token,
      "req-long",
    );
    expect(longRes.status).toBe(400);
    expect(await invites.findValid(token)).not.toBeNull();
  });
});
