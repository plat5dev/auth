import { createHash } from "node:crypto";
import { describe, expect, test } from "bun:test";
import { createLocalJWKSet, jwtVerify, type JSONWebKeySet } from "jose";

import { TrustedProxies } from "../client-ip.ts";
import { ClientRegistry } from "../clients.ts";
import { hashPassword, randomToken, sha256Hex, verifyPassword } from "../crypto.ts";
import { ConfigError, EmailDeliveryError } from "../errors.ts";
import { MemorySigningKeyStore } from "../keys.ts";
import { MemoryRateLimiter } from "../rate-limit.ts";
import { defaultTheme } from "../theme.ts";
import { createOAuthHandler, type OAuthHandlerDeps } from "./handlers.ts";
import { MAX_REFRESH_FAMILY_TTL_MS, MemoryOAuthStore } from "./store.ts";

const ISSUER = "https://auth.example.com";
const REDIRECT_URI = "http://localhost:3000/callback";
const USER_ID = "01JUSER0000000000000000000";

function pkcePair() {
  const verifier = randomToken(48);
  const challenge = createHash("sha256").update(verifier, "ascii").digest("base64url");
  return { verifier, challenge };
}

function extractCookie(res: Response): string {
  const raw = res.headers.get("Set-Cookie") ?? "";
  return raw.split(";")[0] ?? "";
}

type HarnessOverrides = Partial<OAuthHandlerDeps> & {
  allowedAudiences?: string[];
};

function makeHarness(overrides: HarnessOverrides = {}) {
  const { allowedAudiences, ...rest } = overrides;
  const store = new MemoryOAuthStore();
  const keys = new MemorySigningKeyStore();
  const sentCodes: Array<{ email: string; code: string }> = [];
  const clients =
    rest.clients ??
    ClientRegistry.fromSingle({
      id: "plat5",
      redirectUris: [REDIRECT_URI],
      audiences: allowedAudiences ?? [],
    });
  const handler = createOAuthHandler({
    store,
    keys,
    users: { getOrCreateUser: async () => USER_ID },
    sendCode: async (email, code) => {
      sentCodes.push({ email, code });
    },
    displayName: "Plat5",
    theme: defaultTheme("Plat5"),
    publicIssuerUrl: new URL(ISSUER),
    clients,
    disableSignup: false,
    hidePasswordReset: false,
    tokenEmail: false,
    ...rest,
  });
  return { store, keys, sentCodes, handler };
}

describe("native OAuth 2.0 + password auth handler", () => {
  test("serves RFC 8414 metadata and JWKS pinned to PUBLIC_ISSUER_URL", async () => {
    const { handler } = makeHarness();

    const metaRes = await handler(
      new Request("http://127.0.0.1:5000/.well-known/oauth-authorization-server"),
      "r-meta",
    );
    expect(metaRes.status).toBe(200);
    const meta = (await metaRes.json()) as Record<string, unknown>;
    expect(meta.issuer).toBe(ISSUER);
    expect(meta.authorization_endpoint).toBe(`${ISSUER}/authorize`);
    expect(meta.token_endpoint).toBe(`${ISSUER}/token`);
    expect(meta.jwks_uri).toBe(`${ISSUER}/.well-known/jwks.json`);
    expect(meta.code_challenge_methods_supported).toEqual(["S256"]);

    const jwksRes = await handler(
      new Request("http://127.0.0.1:5000/.well-known/jwks.json"),
      "r-jwks",
    );
    expect(jwksRes.status).toBe(200);
    const jwks = (await jwksRes.json()) as JSONWebKeySet;
    expect(jwks.keys.length).toBe(1);
    expect(jwks.keys[0]?.alg).toBe("ES256");
    expect(jwks.keys[0]?.use).toBe("sig");
    expect(jwks.keys[0]?.kid).toBeTruthy();
  });

  test("rejects disallowed client, redirect_uri, audience, or non-S256 PKCE", async () => {
    const { handler } = makeHarness({ allowedAudiences: ["plat5-api"] });

    for (const query of [
      `client_id=evil&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&audience=plat5-api`,
      `client_id=plat5&redirect_uri=https://evil.example/cb&response_type=code&audience=plat5-api`,
      `client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&audience=wrong`,
      `client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=token&audience=plat5-api`,
      `client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&audience=plat5-api&code_challenge=abc&code_challenge_method=plain`,
    ]) {
      const res = await handler(new Request(`http://127.0.0.1:5000/authorize?${query}`), "r-bad");
      expect(res.status).toBe(400);
    }
  });

  test("full auth-code + PKCE S256 login flow + JWT verification + refresh rotation & reuse detection", async () => {
    const { store, handler } = makeHarness({ tokenEmail: true });
    await store.setPassword("alice@example.com", await hashPassword("correct-horse-battery"));

    const { verifier, challenge } = pkcePair();
    const authRes = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&state=st-1&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-auth",
    );
    expect(authRes.status).toBe(302);
    expect(authRes.headers.get("Location")).toBe("/login");
    const cookie = extractCookie(authRes);
    expect(cookie).toContain("plat5_auth_session=");

    // Wrong password -> 401
    const badLogin = await handler(
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ email: "alice@example.com", password: "wrong-password" }),
      }),
      "r-login-bad",
    );
    expect(badLogin.status).toBe(401);

    // Valid password -> 302 to redirect_uri with code & state
    const okLogin = await handler(
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          email: "Alice@Example.com",
          password: "correct-horse-battery",
        }),
      }),
      "r-login-ok",
    );
    expect(okLogin.status).toBe(302);
    const cb = new URL(okLogin.headers.get("Location")!);
    expect(`${cb.origin}${cb.pathname}`).toBe(REDIRECT_URI);
    expect(cb.searchParams.get("state")).toBe("st-1");
    const code = cb.searchParams.get("code")!;
    expect(code).toBeTruthy();

    // Bad PKCE verifier -> 400 invalid_grant (and consumes code)
    const badPkce = await handler(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: REDIRECT_URI,
          client_id: "plat5",
          code_verifier: "x".repeat(64),
        }),
      }),
      "r-pkce-bad",
    );
    expect(badPkce.status).toBe(400);

    // Re-login to obtain a fresh code for valid exchange.
    const auth2 = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-auth2",
    );
    const login2 = await handler(
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: {
          Cookie: extractCookie(auth2),
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          email: "alice@example.com",
          password: "correct-horse-battery",
        }),
      }),
      "r-login2",
    );
    const code2 = new URL(login2.headers.get("Location")!).searchParams.get("code")!;

    const tokRes = await handler(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: code2,
          redirect_uri: REDIRECT_URI,
          client_id: "plat5",
          code_verifier: verifier,
        }),
      }),
      "r-tok",
    );
    expect(tokRes.status).toBe(200);
    const tok = (await tokRes.json()) as {
      access_token: string;
      token_type: string;
      expires_in: number;
      refresh_token: string;
    };
    expect(tok.token_type).toBe("Bearer");
    expect(tok.expires_in).toBe(3600);
    expect(tok.refresh_token).toBeTruthy();

    // Verify JWT signature against JWKS and assert standard sub + email claims.
    const jwks = (await (
      await handler(new Request("http://127.0.0.1:5000/.well-known/jwks.json"), "r-jwks")
    ).json()) as JSONWebKeySet;
    const { payload } = await jwtVerify(tok.access_token, createLocalJWKSet(jwks), {
      issuer: ISSUER,
      audience: "plat5",
    });
    expect(payload.sub).toBe(USER_ID);
    expect(payload.email).toBe("alice@example.com");

    // Replaying the same authorization code fails.
    const codeReplay = await handler(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: code2,
          redirect_uri: REDIRECT_URI,
          client_id: "plat5",
          code_verifier: verifier,
        }),
      }),
      "r-replay-code",
    );
    expect(codeReplay.status).toBe(400);

    // Refresh token rotation succeeds and issues a new refresh token.
    const ref1 = await handler(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: tok.refresh_token,
          client_id: "plat5",
        }),
      }),
      "r-ref1",
    );
    expect(ref1.status).toBe(200);
    const tok2 = (await ref1.json()) as { access_token: string; refresh_token: string };
    expect(tok2.refresh_token).not.toBe(tok.refresh_token);

    // Replaying the already-rotated refresh token revokes the entire family!
    const refReuse = await handler(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: tok.refresh_token,
          client_id: "plat5",
        }),
      }),
      "r-ref-reuse",
    );
    expect(refReuse.status).toBe(400);

    // Now even the rotated descendant refresh token is revoked.
    const refAfterRevoke = await handler(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: tok2.refresh_token,
          client_id: "plat5",
        }),
      }),
      "r-ref-dead",
    );
    expect(refAfterRevoke.status).toBe(400);
  });

  test("prompt=create routes to /register, email code verification works, and disableSignup blocks it", async () => {
    const { handler, sentCodes } = makeHarness();
    const { challenge } = pkcePair();
    const authRes = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256&prompt=create`,
      ),
      "r-create",
    );
    expect(authRes.status).toBe(302);
    expect(authRes.headers.get("Location")).toBe("/register");
    const cookie = extractCookie(authRes);

    const regPost = await handler(
      new Request("http://127.0.0.1:5000/register", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          email: "new@example.com",
          password: "newpassword123",
          confirm: "newpassword123",
        }),
      }),
      "r-reg-post",
    );
    expect(regPost.status).toBe(200);
    expect(sentCodes.length).toBe(1);
    expect(sentCodes[0]!.email).toBe("new@example.com");

    const verifyRes = await handler(
      new Request("http://127.0.0.1:5000/register/verify", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          email: "new@example.com",
          code: sentCodes[0]!.code,
        }),
      }),
      "r-reg-verify",
    );
    expect(verifyRes.status).toBe(302);
    expect(new URL(verifyRes.headers.get("Location")!).searchParams.get("code")).toBeTruthy();

    // Closed signup mode ignores prompt=create and returns 403 on /register.
    const closed = makeHarness({ disableSignup: true });
    const closedAuth = await closed.handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256&prompt=create`,
      ),
      "r-closed-auth",
    );
    expect(closedAuth.status).toBe(302);
    expect(closedAuth.headers.get("Location")).toBe("/login");

    const closedReg = await closed.handler(
      new Request("http://127.0.0.1:5000/register", {
        headers: { Cookie: extractCookie(closedAuth) },
      }),
      "r-closed-reg",
    );
    expect(closedReg.status).toBe(403);
  });

  test("password reset verifies 6-digit code, updates credentials, and revokes existing refresh tokens", async () => {
    const { store, handler, sentCodes } = makeHarness();
    await store.setPassword("bob@example.com", await hashPassword("oldpassword123"));

    // Obtain a live refresh token before the password reset.
    const { verifier, challenge } = pkcePair();
    const loginAuth = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-pre-reset-auth",
    );
    const loginRes = await handler(
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: {
          Cookie: extractCookie(loginAuth),
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ email: "bob@example.com", password: "oldpassword123" }),
      }),
      "r-pre-reset-login",
    );
    const preCode = new URL(loginRes.headers.get("Location")!).searchParams.get("code")!;
    const tokRes = await handler(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: preCode,
          redirect_uri: REDIRECT_URI,
          client_id: "plat5",
          code_verifier: verifier,
        }),
      }),
      "r-pre-reset-tok",
    );
    const { refresh_token: oldRefresh } = (await tokRes.json()) as { refresh_token: string };

    const authRes = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-reset-auth",
    );
    const cookie = extractCookie(authRes);

    const startReset = await handler(
      new Request("http://127.0.0.1:5000/reset", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ email: "bob@example.com" }),
      }),
      "r-reset-start",
    );
    expect(startReset.status).toBe(200);
    expect(sentCodes.length).toBe(1);

    const finishReset = await handler(
      new Request("http://127.0.0.1:5000/reset/verify", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          email: "bob@example.com",
          code: sentCodes[0]!.code,
          password: "newpassword999",
          confirm: "newpassword999",
        }),
      }),
      "r-reset-finish",
    );
    expect(finishReset.status).toBe(302);
    expect(finishReset.headers.get("Location")).toBe("/login?reset=1");

    // Pre-reset refresh token is now revoked.
    const revokedRef = await handler(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: oldRefresh,
          client_id: "plat5",
        }),
      }),
      "r-post-reset-ref",
    );
    expect(revokedRef.status).toBe(400);

    // Login succeeds with the new password.
    const loginNew = await handler(
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ email: "bob@example.com", password: "newpassword999" }),
      }),
      "r-reset-login",
    );
    expect(loginNew.status).toBe(302);
  });

  test("requires PKCE S256 with valid 43-char base64url code_challenge and ignores scope", async () => {
    const { store, handler } = makeHarness();
    await store.setPassword("pkce@example.com", await hashPassword("validpassword123"));
    const { verifier, challenge } = pkcePair();

    // Missing code_challenge, missing method, wrong method, invalid challenge format -> 400
    for (const extra of [
      "",
      `&code_challenge=${challenge}`,
      `&code_challenge=${challenge}&code_challenge_method=plain`,
      `&code_challenge=too-short&code_challenge_method=S256`,
      `&code_challenge=${"a".repeat(42)}=&code_challenge_method=S256`,
    ]) {
      const res = await handler(
        new Request(
          `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code${extra}`,
        ),
        "r-pkce-req",
      );
      expect(res.status).toBe(400);
    }

    // Valid PKCE + ?scope=openid%20profile is accepted, and `scope` is NOT emitted in JWT.
    const okAuth = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&scope=openid%20profile&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-scope-ignored",
    );
    expect(okAuth.status).toBe(302);
    const loginRes = await handler(
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: {
          Cookie: extractCookie(okAuth),
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ email: "pkce@example.com", password: "validpassword123" }),
      }),
      "r-scope-login",
    );
    const code = new URL(loginRes.headers.get("Location")!).searchParams.get("code")!;
    const tokRes = await handler(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: REDIRECT_URI,
          client_id: "plat5",
          code_verifier: verifier,
        }),
      }),
      "r-scope-tok",
    );
    expect(tokRes.status).toBe(200);
    const { access_token } = (await tokRes.json()) as { access_token: string };
    const jwks = (await (
      await handler(new Request("http://127.0.0.1:5000/.well-known/jwks.json"), "r-jwks")
    ).json()) as JSONWebKeySet;
    const { payload } = await jwtVerify(access_token, createLocalJWKSet(jwks), {
      issuer: ISSUER,
      audience: "plat5",
    });
    expect(payload.scope).toBeUndefined();
  });

  test("empty AUTH_ALLOWED_AUDIENCES only allows omitted audience or audience === client_id", async () => {
    const { handler } = makeHarness({ allowedAudiences: [] });
    const { challenge } = pkcePair();

    const omitted = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-aud-none",
    );
    expect(omitted.status).toBe(302);

    const matching = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&audience=plat5&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-aud-match",
    );
    expect(matching.status).toBe(302);

    const foreign = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&audience=other-service&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-aud-foreign",
    );
    expect(foreign.status).toBe(400);
  });

  test("verification codes are bound to auth session and cannot overwrite existing accounts on verify", async () => {
    const { store, handler, sentCodes } = makeHarness();
    const { challenge } = pkcePair();

    const authA = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-sess-a",
    );
    const cookieA = extractCookie(authA);

    const authB = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-sess-b",
    );
    const cookieB = extractCookie(authB);

    // Attacker (session A) starts registration for victim@example.com with attacker's password.
    await handler(
      new Request("http://127.0.0.1:5000/register", {
        method: "POST",
        headers: { Cookie: cookieA, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          email: "victim@example.com",
          password: "attacker-password",
          confirm: "attacker-password",
        }),
      }),
      "r-reg-a",
    );
    const codeA = sentCodes[0]!.code;

    // Victim (session B) starts registration for victim@example.com with victim's password.
    await handler(
      new Request("http://127.0.0.1:5000/register", {
        method: "POST",
        headers: { Cookie: cookieB, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          email: "victim@example.com",
          password: "victim-real-password",
          confirm: "victim-real-password",
        }),
      }),
      "r-reg-b",
    );
    const codeB = sentCodes[1]!.code;

    // Session A cannot submit session B's code.
    const crossSession = await handler(
      new Request("http://127.0.0.1:5000/register/verify", {
        method: "POST",
        headers: { Cookie: cookieA, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ email: "victim@example.com", code: codeB }),
      }),
      "r-cross",
    );
    expect(crossSession.status).toBe(400);

    // Victim completes registration with codeB -> 302.
    const victimDone = await handler(
      new Request("http://127.0.0.1:5000/register/verify", {
        method: "POST",
        headers: { Cookie: cookieB, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ email: "victim@example.com", code: codeB }),
      }),
      "r-victim-done",
    );
    expect(victimDone.status).toBe(302);

    // Even if attacker later submits codeA, createPasswordIfAbsent refuses overwrite -> 409!
    const lateOverwrite = await handler(
      new Request("http://127.0.0.1:5000/register/verify", {
        method: "POST",
        headers: { Cookie: cookieA, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ email: "victim@example.com", code: codeA }),
      }),
      "r-late-overwrite",
    );
    expect(lateOverwrite.status).toBe(409);
    const storedHash = await store.getPasswordHash("victim@example.com");
    expect(await verifyPassword("victim-real-password", storedHash!)).toBe(true);
    expect(await verifyPassword("attacker-password", storedHash!)).toBe(false);
  });

  test("refresh token fails when user credentials have been deleted", async () => {
    const { store, handler } = makeHarness();
    await store.setPassword("del@example.com", await hashPassword("delete-me-pass"));
    const { verifier, challenge } = pkcePair();

    const authRes = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-del-auth",
    );
    const loginRes = await handler(
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: {
          Cookie: extractCookie(authRes),
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ email: "del@example.com", password: "delete-me-pass" }),
      }),
      "r-del-login",
    );
    const code = new URL(loginRes.headers.get("Location")!).searchParams.get("code")!;
    const tokRes = await handler(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: REDIRECT_URI,
          client_id: "plat5",
          code_verifier: verifier,
        }),
      }),
      "r-del-tok",
    );
    const { refresh_token } = (await tokRes.json()) as { refresh_token: string };

    // Remove password credentials without explicitly calling revoke -> refresh must still fail closed.
    await store.deletePassword("del@example.com");
    const refRes = await handler(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token,
          client_id: "plat5",
        }),
      }),
      "r-del-ref",
    );
    expect(refRes.status).toBe(400);
    const body = (await refRes.json()) as { error: string };
    expect(body.error).toBe("invalid_grant");
  });

  test("verification code attempt cap locks out after 5 failed attempts", async () => {
    const { handler, sentCodes } = makeHarness({ rateLimiter: null });
    const { challenge } = pkcePair();

    const authRes = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-cap-auth",
    );
    const cookie = extractCookie(authRes);

    await handler(
      new Request("http://127.0.0.1:5000/register", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          email: "cap@example.com",
          password: "password1234",
          confirm: "password1234",
        }),
      }),
      "r-cap-reg",
    );
    const realCode = sentCodes[0]!.code;
    const wrongCode = realCode === "000000" ? "111111" : "000000";

    for (let i = 0; i < 5; i++) {
      const res = await handler(
        new Request("http://127.0.0.1:5000/register/verify", {
          method: "POST",
          headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ email: "cap@example.com", code: wrongCode }),
        }),
        `r-wrong-${i}`,
      );
      expect(res.status).toBe(400);
    }

    // 6th attempt fails even with the correct code.
    const sixth = await handler(
      new Request("http://127.0.0.1:5000/register/verify", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ email: "cap@example.com", code: realCode }),
      }),
      "r-sixth",
    );
    expect(sixth.status).toBe(400);
    expect(await sixth.text()).toContain("expired or too many attempts");
  });

  test("malformed Cookie header returns 400 session expired instead of 500", async () => {
    const { handler } = makeHarness();
    const res = await handler(
      new Request("http://127.0.0.1:5000/login", {
        headers: { Cookie: "__Host-plat5_auth_session=%E0%A4%A; other=%ZZ" },
      }),
      "r-bad-cookie",
    );
    expect(res.status).toBe(400);
    expect(await res.text()).toContain("Sign-in session expired");
  });

  test("sendCode ConfigError/EmailDeliveryError returns 503 HTML and invalidates unsent code", async () => {
    const { challenge } = pkcePair();

    // ConfigError on /register
    const h1 = makeHarness({
      sendCode: async () => {
        throw new ConfigError("SMTP missing");
      },
    });
    const auth1 = await h1.handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-err-1",
    );
    const res1 = await h1.handler(
      new Request("http://127.0.0.1:5000/register", {
        method: "POST",
        headers: {
          Cookie: extractCookie(auth1),
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          email: "fail@example.com",
          password: "password1234",
          confirm: "password1234",
        }),
      }),
      "r-err-reg",
    );
    expect(res1.status).toBe(503);
    expect(await res1.text()).toContain("temporarily unavailable");
    // Unsent verification code was invalidated.
    expect(h1.store.verifications.every((v) => v.used_at !== null)).toBe(true);

    // EmailDeliveryError on /reset
    const h2 = makeHarness({
      sendCode: async () => {
        throw new EmailDeliveryError("SMTP timeout");
      },
    });
    await h2.store.setPassword("fail@example.com", await hashPassword("password1234"));
    const auth2 = await h2.handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-err-2",
    );
    const res2 = await h2.handler(
      new Request("http://127.0.0.1:5000/reset", {
        method: "POST",
        headers: {
          Cookie: extractCookie(auth2),
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ email: "fail@example.com" }),
      }),
      "r-err-reset",
    );
    expect(res2.status).toBe(503);
    expect(await res2.text()).toContain("temporarily unavailable");
    expect(h2.store.verifications.every((v) => v.used_at !== null)).toBe(true);
  });

  test("security headers, __Host- cookie prefix on HTTPS vs HTTP, Origin/Sec-Fetch-Site, max password length, and rate limiting", async () => {
    const { challenge } = pkcePair();

    // HTTPS issuer uses __Host-plat5_auth_session + Secure
    const httpsH = makeHarness({
      publicIssuerUrl: new URL("https://auth.example.com"),
      rateLimiter: new MemoryRateLimiter(),
    });
    const httpsAuth = await httpsH.handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-https-auth",
    );
    const httpsSetCookie = httpsAuth.headers.get("Set-Cookie") ?? "";
    expect(httpsSetCookie).toContain("__Host-plat5_auth_session=");
    expect(httpsSetCookie).toContain("Secure");
    const httpsCookie = extractCookie(httpsAuth);

    // HTML response carries browser security headers
    const loginGet = await httpsH.handler(
      new Request("http://127.0.0.1:5000/login", { headers: { Cookie: httpsCookie } }),
      "r-login-get",
    );
    expect(loginGet.status).toBe(200);
    expect(loginGet.headers.get("X-Frame-Options")).toBe("DENY");
    expect(loginGet.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(loginGet.headers.get("Referrer-Policy")).toBe("same-origin");
    expect(loginGet.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
    expect(loginGet.headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");

    // Cross-origin POST rejected with 403
    const crossOrigin = await httpsH.handler(
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: {
          Cookie: httpsCookie,
          Origin: "https://evil.example",
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ email: "a@b.com", password: "password123" }),
      }),
      "r-csrf-origin",
    );
    expect(crossOrigin.status).toBe(403);

    const crossSiteFetch = await httpsH.handler(
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: {
          Cookie: httpsCookie,
          "Sec-Fetch-Site": "cross-site",
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ email: "a@b.com", password: "password123" }),
      }),
      "r-csrf-fetch",
    );
    expect(crossSiteFetch.status).toBe(403);

    // Same-origin matching PUBLIC_ISSUER_URL is allowed; >512 char password rejected cleanly
    const overlong = await httpsH.handler(
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: {
          Cookie: httpsCookie,
          Origin: "https://auth.example.com",
          "Sec-Fetch-Site": "same-origin",
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ email: "a@b.com", password: "x".repeat(513) }),
      }),
      "r-long-pw",
    );
    expect(overlong.status).toBe(401);

    // Rate limiting kicks in after per-email limit (10) on /login
    let hit429: Response | null = null;
    for (let i = 0; i < 12; i++) {
      const res = await httpsH.handler(
        new Request("http://127.0.0.1:5000/login", {
          method: "POST",
          headers: {
            Cookie: httpsCookie,
            "Content-Type": "application/x-www-form-urlencoded",
          },
          body: new URLSearchParams({ email: "ratelimit@example.com", password: "x".repeat(513) }),
        }),
        `r-rl-${i}`,
      );
      if (res.status === 429) {
        hit429 = res;
        break;
      }
    }
    expect(hit429).not.toBeNull();
    expect(Number(hit429!.headers.get("Retry-After"))).toBeGreaterThanOrEqual(1);

    // HTTP issuer uses plat5_auth_session without Secure
    const httpH = makeHarness({ publicIssuerUrl: new URL("http://localhost:5401") });
    const httpAuth = await httpH.handler(
      new Request(
        `http://localhost:5401/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-http-auth",
    );
    const httpSetCookie = httpAuth.headers.get("Set-Cookie") ?? "";
    expect(httpSetCookie.startsWith("plat5_auth_session=")).toBe(true);
    expect(httpSetCookie).not.toContain("Secure");
    expect(httpSetCookie).toContain("Max-Age=1200");
  });

  test("C1: CSP form-action includes redirect origin on /login, /register, /register/verify, and stays 'self' on /reset and error pages", async () => {
    const callbackOrigin = "https://app.example.com";
    const callbackUri = `${callbackOrigin}/oauth/callback`;
    const { handler, sentCodes } = makeHarness({
      clients: ClientRegistry.fromSingle({
        id: "plat5",
        redirectUris: [callbackUri],
        audiences: [],
      }),
    });
    const { challenge } = pkcePair();

    // Error page without session -> strict form-action 'self'
    const noSess = await handler(new Request("http://127.0.0.1:5000/login"), "r-csp-nosess");
    expect(noSess.status).toBe(400);
    expect(noSess.headers.get("Content-Security-Policy")).toContain("form-action 'self';");

    // Start session
    const authRes = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(callbackUri)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-csp-auth",
    );
    const cookie = extractCookie(authRes);

    // /login GET and POST 401 include redirect origin
    const loginGet = await handler(
      new Request("http://127.0.0.1:5000/login", { headers: { Cookie: cookie } }),
      "r-csp-login-get",
    );
    expect(loginGet.status).toBe(200);
    expect(loginGet.headers.get("Content-Security-Policy")).toContain(
      `form-action 'self' ${callbackOrigin};`,
    );

    const loginBad = await handler(
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ email: "nobody@example.com", password: "wrongpassword" }),
      }),
      "r-csp-login-bad",
    );
    expect(loginBad.status).toBe(401);
    expect(loginBad.headers.get("Content-Security-Policy")).toContain(
      `form-action 'self' ${callbackOrigin};`,
    );

    // /register GET and POST (renders /register/verify form) include redirect origin
    const regGet = await handler(
      new Request("http://127.0.0.1:5000/register", { headers: { Cookie: cookie } }),
      "r-csp-reg-get",
    );
    expect(regGet.status).toBe(200);
    expect(regGet.headers.get("Content-Security-Policy")).toContain(
      `form-action 'self' ${callbackOrigin};`,
    );

    const regPost = await handler(
      new Request("http://127.0.0.1:5000/register", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          email: "csp@example.com",
          password: "validpassword123",
          confirm: "validpassword123",
        }),
      }),
      "r-csp-reg-post",
    );
    expect(regPost.status).toBe(200);
    expect(regPost.headers.get("Content-Security-Policy")).toContain(
      `form-action 'self' ${callbackOrigin};`,
    );
    expect(sentCodes.length).toBe(1);

    // /register/verify POST 400 includes redirect origin
    const regVerifyBad = await handler(
      new Request("http://127.0.0.1:5000/register/verify", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ email: "csp@example.com", code: "000000" }),
      }),
      "r-csp-reg-verify-bad",
    );
    expect(regVerifyBad.status).toBe(400);
    expect(regVerifyBad.headers.get("Content-Security-Policy")).toContain(
      `form-action 'self' ${callbackOrigin};`,
    );

    // /reset GET and POST keep strict form-action 'self' (never redirects to redirect_uri)
    const resetGet = await handler(
      new Request("http://127.0.0.1:5000/reset", { headers: { Cookie: cookie } }),
      "r-csp-reset-get",
    );
    expect(resetGet.status).toBe(200);
    expect(resetGet.headers.get("Content-Security-Policy")).toContain("form-action 'self';");

    const resetPost = await handler(
      new Request("http://127.0.0.1:5000/reset", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ email: "csp@example.com" }),
      }),
      "r-csp-reset-post",
    );
    expect(resetPost.status).toBe(200);
    expect(resetPost.headers.get("Content-Security-Policy")).toContain("form-action 'self';");
  });

  test("H1: rate limiting ignores forwarded headers unless peer is in TRUSTED_PROXIES", async () => {
    const { challenge } = pkcePair();

    // Without TRUSTED_PROXIES: spoofed X-Forwarded-For / CF-Connecting-IP / X-Real-IP cannot evade IP limit.
    const untrusted = makeHarness({
      trustedProxies: TrustedProxies.empty(),
      ipRateLimiter: new MemoryRateLimiter(),
      emailRateLimiter: null,
    });
    const auth1 = await untrusted.handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-h1-auth1",
    );
    const cookie1 = extractCookie(auth1);

    let limitedUntrusted = false;
    for (let i = 0; i < 25; i++) {
      const res = await untrusted.handler(
        new Request("http://127.0.0.1:5000/login", {
          method: "POST",
          headers: {
            Cookie: cookie1,
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Forwarded-For": `198.51.100.${i + 1}`,
            "CF-Connecting-IP": `203.0.113.${i + 1}`,
            "X-Real-IP": `192.0.2.${i + 1}`,
          },
          body: new URLSearchParams({ email: `u${i}@example.com`, password: "x".repeat(513) }),
        }),
        `r-h1-untrusted-${i}`,
        "203.0.113.50",
      );
      if (res.status === 429) {
        limitedUntrusted = true;
        break;
      }
    }
    expect(limitedUntrusted).toBe(true);

    // With TRUSTED_PROXIES: trusted proxy peer extracts rightmost untrusted X-Forwarded-For hop.
    const trusted = makeHarness({
      trustedProxies: TrustedProxies.parse("172.18.0.0/16"),
      ipRateLimiter: new MemoryRateLimiter(),
      emailRateLimiter: null,
    });
    const auth2 = await trusted.handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-h1-auth2",
    );
    const cookie2 = extractCookie(auth2);

    // Client A (198.51.100.10) spoofing left hop still hits IP limit of 20.
    let limitedClientA = false;
    for (let i = 0; i < 25; i++) {
      const res = await trusted.handler(
        new Request("http://127.0.0.1:5000/login", {
          method: "POST",
          headers: {
            Cookie: cookie2,
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Forwarded-For": `6.6.6.${i}, 198.51.100.10`,
          },
          body: new URLSearchParams({ email: `a${i}@example.com`, password: "x".repeat(513) }),
        }),
        `r-h1-trusted-a-${i}`,
        "::ffff:172.18.0.1",
      );
      if (res.status === 429) {
        limitedClientA = true;
        break;
      }
    }
    expect(limitedClientA).toBe(true);

    // Client B (198.51.100.20) behind the same proxy is NOT locked out!
    const clientBRes = await trusted.handler(
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: {
          Cookie: cookie2,
          "Content-Type": "application/x-www-form-urlencoded",
          "X-Forwarded-For": "198.51.100.20",
        },
        body: new URLSearchParams({ email: "b@example.com", password: "x".repeat(513) }),
      }),
      "r-h1-trusted-b",
      "::ffff:172.18.0.1",
    );
    expect(clientBRes.status).toBe(401);
  });

  test("M1: multi-client config isolates redirect_uris and audiences per client", async () => {
    const clients = ClientRegistry.fromList([
      {
        id: "web",
        redirectUris: ["https://web.example.com/cb"],
        audiences: ["web-api"],
      },
      {
        id: "mobile",
        redirectUris: ["https://mobile.example.com/cb"],
        audiences: ["mobile-api"],
      },
    ]);
    const { handler } = makeHarness({ clients });
    const { challenge } = pkcePair();

    // Valid per-client combinations succeed.
    const okWeb = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=web&redirect_uri=${encodeURIComponent("https://web.example.com/cb")}&audience=web-api&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-m1-web",
    );
    expect(okWeb.status).toBe(302);

    // Cross-client redirect_uri fails.
    const crossRedirect = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=web&redirect_uri=${encodeURIComponent("https://mobile.example.com/cb")}&audience=web-api&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-m1-cross-redir",
    );
    expect(crossRedirect.status).toBe(400);

    // Cross-client audience fails.
    const crossAud = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=web&redirect_uri=${encodeURIComponent("https://web.example.com/cb")}&audience=mobile-api&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-m1-cross-aud",
    );
    expect(crossAud.status).toBe(400);
  });

  test("M2: refresh token enforces current client/audience config and 90-day absolute max family lifetime", async () => {
    const store = new MemoryOAuthStore();
    const keys = new MemorySigningKeyStore();
    await store.setPassword("alice@example.com", await hashPassword("correct-horse-battery"));
    const { verifier, challenge } = pkcePair();

    const activeClients = ClientRegistry.fromSingle({
      id: "plat5",
      redirectUris: [REDIRECT_URI],
      audiences: ["api-v1"],
    });
    const handlerV1 = createOAuthHandler({
      store,
      keys,
      users: { getOrCreateUser: async () => USER_ID },
      sendCode: async () => {},
      displayName: "Plat5",
      theme: defaultTheme("Plat5"),
      publicIssuerUrl: new URL(ISSUER),
      clients: activeClients,
      disableSignup: false,
      hidePasswordReset: false,
      tokenEmail: false,
    });

    const authRes = await handlerV1(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&audience=api-v1&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-m2-auth",
    );
    const loginRes = await handlerV1(
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: {
          Cookie: extractCookie(authRes),
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ email: "alice@example.com", password: "correct-horse-battery" }),
      }),
      "r-m2-login",
    );
    const code = new URL(loginRes.headers.get("Location")!).searchParams.get("code")!;
    const tokRes = await handlerV1(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: REDIRECT_URI,
          client_id: "plat5",
          code_verifier: verifier,
        }),
      }),
      "r-m2-tok",
    );
    const { refresh_token: rt1 } = (await tokRes.json()) as { refresh_token: string };

    // 1) If audience is removed from client config, refresh fails WITHOUT revoking/rotating the token.
    const handlerV2 = createOAuthHandler({
      store,
      keys,
      users: { getOrCreateUser: async () => USER_ID },
      sendCode: async () => {},
      displayName: "Plat5",
      theme: defaultTheme("Plat5"),
      publicIssuerUrl: new URL(ISSUER),
      clients: ClientRegistry.fromSingle({
        id: "plat5",
        redirectUris: [REDIRECT_URI],
        audiences: ["api-v2"],
      }),
      disableSignup: false,
      hidePasswordReset: false,
      tokenEmail: false,
    });
    const deniedRef = await handlerV2(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: rt1 }),
      }),
      "r-m2-aud-removed",
    );
    expect(deniedRef.status).toBe(400);
    expect(((await deniedRef.json()) as { error: string }).error).toBe("invalid_grant");

    // 2) Family created 80 days ago -> rotation caps next token expiry at created_at + 90d (10d left, not 30d).
    const rt1Record = store.refreshes.get(sha256Hex(rt1))!;
    const family = store.families.get(rt1Record.family_id)!;
    const eightyDaysAgo = new Date(Date.now() - 80 * 24 * 60 * 60 * 1000);
    family.created_at = eightyDaysAgo;
    const expectedCap = eightyDaysAgo.getTime() + MAX_REFRESH_FAMILY_TTL_MS;

    const cappedRes = await handlerV1(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: rt1 }),
      }),
      "r-m2-capped",
    );
    expect(cappedRes.status).toBe(200);
    const { refresh_token: rt2 } = (await cappedRes.json()) as { refresh_token: string };
    const rt2Record = store.refreshes.get(sha256Hex(rt2))!;
    expect(rt2Record.expires_at.getTime()).toBe(expectedCap);
    expect(family.expires_at.getTime()).toBeLessThanOrEqual(expectedCap);

    // 3) Family created >90 days ago -> rotation rejected even if token's own expires_at is in the future.
    family.created_at = new Date(Date.now() - MAX_REFRESH_FAMILY_TTL_MS - 1000);
    const expiredFamRes = await handlerV1(
      new Request("http://127.0.0.1:5000/token", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: rt2 }),
      }),
      "r-m2-fam-expired",
    );
    expect(expiredFamRes.status).toBe(400);
    expect(((await expiredFamRes.json()) as { error: string }).error).toBe("invalid_grant");
  });

  test("M3: password reset cannot resurrect a deleted account", async () => {
    const { store, handler, sentCodes } = makeHarness();
    await store.setPassword("ghost@example.com", await hashPassword("initial-password"));
    const { challenge } = pkcePair();

    const authRes = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-m3-auth",
    );
    const cookie = extractCookie(authRes);

    await handler(
      new Request("http://127.0.0.1:5000/reset", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ email: "ghost@example.com" }),
      }),
      "r-m3-start",
    );
    expect(sentCodes.length).toBe(1);

    // Simulate admin deleting user before /reset/verify completes.
    await store.deletePassword("ghost@example.com");

    const verifyRes = await handler(
      new Request("http://127.0.0.1:5000/reset/verify", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          email: "ghost@example.com",
          code: sentCodes[0]!.code,
          password: "resurrected-password",
          confirm: "resurrected-password",
        }),
      }),
      "r-m3-verify",
    );
    expect(verifyRes.status).toBe(400);
    expect(await store.getPasswordHash("ghost@example.com")).toBeNull();
  });

  test("M4: atomic consumeSession prevents concurrent POST /login from issuing two auth codes", async () => {
    const { store, handler } = makeHarness();
    await store.setPassword("race@example.com", await hashPassword("correct-horse-battery"));
    const { challenge } = pkcePair();

    const authRes = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-m4-auth",
    );
    const cookie = extractCookie(authRes);

    const req = () =>
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          email: "race@example.com",
          password: "correct-horse-battery",
        }),
      });

    const [res1, res2] = await Promise.all([
      handler(req(), "r-m4-1"),
      handler(req(), "r-m4-2"),
    ]);
    const statuses = [res1.status, res2.status].sort((a, b) => a - b);
    expect(statuses).toEqual([302, 400]);
    expect(store.codes.size).toBe(1);
  });

  test("M6: bogus email flooding cannot evict IP rate-limit buckets", async () => {
    const { challenge } = pkcePair();
    const { handler } = makeHarness({
      ipRateLimiter: new MemoryRateLimiter(5),
      emailRateLimiter: new MemoryRateLimiter(5),
    });

    const authRes = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-m6-auth",
    );
    const cookie = extractCookie(authRes);

    // Exhaust IP limit (20) for attacker IP 198.51.100.77 using distinct emails.
    for (let i = 0; i < 20; i++) {
      const r = await handler(
        new Request("http://127.0.0.1:5000/login", {
          method: "POST",
          headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ email: `flood-${i}@example.com`, password: "x".repeat(513) }),
        }),
        `r-m6-fill-${i}`,
        "198.51.100.77",
      );
      expect(r.status).toBe(401);
    }

    // Even after 20+ unique emails overflowed the 5-key email limiter, the attacker IP is still blocked!
    const blocked = await handler(
      new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ email: "fresh@example.com", password: "x".repeat(513) }),
      }),
      "r-m6-blocked",
      "198.51.100.77",
    );
    expect(blocked.status).toBe(429);
  });

  test("HEAD /authorize returns 405 without creating a session, and consumeVerificationCode clears password_hash", async () => {
    const { store, handler, sentCodes } = makeHarness();
    const { challenge } = pkcePair();

    const headRes = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
        { method: "HEAD" },
      ),
      "r-head-auth",
    );
    expect(headRes.status).toBe(405);
    expect(store.sessions.size).toBe(0);

    // Register flow: consuming verification code nulls stored password_hash.
    const authRes = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&code_challenge=${challenge}&code_challenge_method=S256`,
      ),
      "r-vc-auth",
    );
    const cookie = extractCookie(authRes);
    await handler(
      new Request("http://127.0.0.1:5000/register", {
        method: "POST",
        headers: { Cookie: cookie, "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          email: "clearhash@example.com",
          password: "password1234",
          confirm: "password1234",
        }),
      }),
      "r-vc-reg",
    );
    expect(store.verifications[0]!.password_hash).toBeTruthy();

    const consumed = await store.consumeVerificationCode(store.verifications[0]!.id);
    expect(consumed).toBe(true);
    expect(store.verifications[0]!.password_hash).toBeNull();
    expect(sentCodes.length).toBe(1);
  });
});
