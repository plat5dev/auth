import { createHash } from "node:crypto";
import { describe, expect, test } from "bun:test";
import { createLocalJWKSet, jwtVerify, type JSONWebKeySet } from "jose";

import { hashPassword, randomToken } from "../crypto.ts";
import { MemorySigningKeyStore } from "../keys.ts";
import { defaultTheme } from "../theme.ts";
import { createOAuthHandler, type OAuthHandlerDeps } from "./handlers.ts";
import { MemoryOAuthStore } from "./store.ts";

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

function makeHarness(overrides: Partial<OAuthHandlerDeps> = {}) {
  const store = new MemoryOAuthStore();
  const keys = new MemorySigningKeyStore();
  const sentCodes: Array<{ email: string; code: string }> = [];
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
    allowedClients: ["plat5"],
    allowedRedirectURIs: [REDIRECT_URI],
    allowedAudiences: [],
    disableSignup: false,
    hidePasswordReset: false,
    tokenEmail: false,
    ...overrides,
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
    const authRes = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&prompt=create`,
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
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code&prompt=create`,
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

  test("password reset verifies 6-digit code and updates credentials", async () => {
    const { store, handler, sentCodes } = makeHarness();
    await store.setPassword("bob@example.com", await hashPassword("oldpassword123"));

    const authRes = await handler(
      new Request(
        `http://127.0.0.1:5000/authorize?client_id=plat5&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&response_type=code`,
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
});
