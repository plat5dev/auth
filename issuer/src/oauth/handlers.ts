import { ulid } from "ulid";
import {
  constantTimeEqual,
  generateSixDigitCode,
  hashPassword,
  isValidPkceChallenge,
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  randomToken,
  sha256Hex,
  verifyPassword,
  verifyPkceS256,
} from "../crypto.ts";
import type { UsersStore } from "../db/users.ts";
import { ConfigError, EmailDeliveryError } from "../errors.ts";
import { isValidEmail, normalizeEmail } from "../invites.ts";
import { ACCESS_TOKEN_TTL_SECS, signAccessToken, type SigningKeyStore } from "../keys.ts";
import { resolveIssuerUrl } from "../public-issuer.ts";
import { MemoryRateLimiter, type RateLimiter } from "../rate-limit.ts";
import type { Theme } from "../theme.ts";
import { escapeHtml, HTML_SECURITY_HEADERS, isCrossOriginPost, renderAuthPage } from "../ui.ts";
import type { AuthSession, OAuthStore } from "./store.ts";

const SESSION_COOKIE_HTTP = "plat5_auth_session";
const SESSION_COOKIE_HTTPS = "__Host-plat5_auth_session";
const SESSION_TTL_MS = 10 * 60 * 1000;
const AUTH_CODE_TTL_MS = 60 * 1000;
const VERIFICATION_CODE_TTL_MS = 10 * 60 * 1000;
const MAX_VERIFICATION_ATTEMPTS = 5;
const REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;

const RATE_LIMITS = {
  login: { ip: { limit: 20, windowMs: 60_000 }, email: { limit: 10, windowMs: 60_000 } },
  register: { ip: { limit: 10, windowMs: 60_000 }, email: { limit: 5, windowMs: 10 * 60_000 } },
  registerVerify: { ip: { limit: 20, windowMs: 60_000 }, email: { limit: 10, windowMs: 60_000 } },
  reset: { ip: { limit: 10, windowMs: 60_000 }, email: { limit: 5, windowMs: 10 * 60_000 } },
  resetVerify: { ip: { limit: 20, windowMs: 60_000 }, email: { limit: 10, windowMs: 60_000 } },
} as const;

let dummyPasswordHashPromise: Promise<string> | null = null;
function getDummyPasswordHash(): Promise<string> {
  if (!dummyPasswordHashPromise) {
    dummyPasswordHashPromise = hashPassword("dummy-timing-equalization-password");
  }
  return dummyPasswordHashPromise;
}

export interface OAuthHandlerDeps {
  store: OAuthStore;
  keys: SigningKeyStore;
  users: Pick<UsersStore, "getOrCreateUser">;
  sendCode: (email: string, code: string) => Promise<void>;
  displayName: string;
  theme: Theme;
  publicIssuerUrl: URL | null;
  allowedClients: string[];
  allowedRedirectURIs: string[];
  allowedAudiences: string[];
  disableSignup: boolean;
  hidePasswordReset: boolean;
  tokenEmail: boolean;
  /** Optional rate limiter; omitted uses default in-memory limiter, `null` disables rate limiting. */
  rateLimiter?: RateLimiter | null;
  onDecision?: (outcome: "allow" | "deny", detail: {
    clientId: string;
    redirectUri: string;
    audience: string;
    clientAllowed: boolean;
    redirectAllowed: boolean;
    audienceAllowed: boolean;
  }) => void;
  onAuthSuccess?: (userId: string) => void;
  onAuthFailure?: (reason: string) => void;
}

function htmlResponse(
  html: string,
  status: number,
  requestId: string,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(html, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Request-ID": requestId,
      ...HTML_SECURITY_HEADERS,
      ...extraHeaders,
    },
  });
}

function oauthError(
  status: number,
  error: string,
  description: string,
  requestId: string,
): Response {
  return new Response(
    JSON.stringify({ error, error_description: description }),
    {
      status,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        Pragma: "no-cache",
        "X-Request-ID": requestId,
      },
    },
  );
}

function parseCookies(request: Request): Record<string, string> {
  const raw = request.headers.get("Cookie");
  if (!raw) return {};
  const out: Record<string, string> = {};
  for (const part of raw.split(";")) {
    const eq = part.indexOf("=");
    if (eq < 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (!k) continue;
    try {
      out[k] = decodeURIComponent(v);
    } catch {
      // Ignore malformed percent-encoding instead of failing the request.
    }
  }
  return out;
}

function sessionCookieName(isHttps: boolean): string {
  return isHttps ? SESSION_COOKIE_HTTPS : SESSION_COOKIE_HTTP;
}

function buildSessionCookie(id: string, isHttps: boolean): string {
  const parts = [
    `${sessionCookieName(isHttps)}=${encodeURIComponent(id)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`,
  ];
  if (isHttps) parts.push("Secure");
  return parts.join("; ");
}

function clearSessionCookie(isHttps: boolean): string {
  const parts = [
    `${sessionCookieName(isHttps)}=`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    "Max-Age=0",
  ];
  if (isHttps) parts.push("Secure");
  return parts.join("; ");
}

function resolveClientIp(request: Request, clientIp?: string): string {
  if (clientIp) return clientIp;
  const cfIp = request.headers.get("CF-Connecting-IP")?.trim();
  if (cfIp) return cfIp;
  const realIp = request.headers.get("X-Real-IP")?.trim();
  if (realIp) return realIp;
  const xff = request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim();
  if (xff) return xff;
  return "unknown";
}

async function parseBodyParams(request: Request): Promise<URLSearchParams | null> {
  const ct = (request.headers.get("Content-Type") ?? "").toLowerCase();
  const text = await request.text();
  if (ct.includes("application/json")) {
    try {
      const obj = JSON.parse(text);
      if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
      const params = new URLSearchParams();
      for (const [k, v] of Object.entries(obj)) {
        if (typeof v === "string") params.set(k, v);
      }
      return params;
    } catch {
      return null;
    }
  }
  return new URLSearchParams(text);
}

export function createOAuthHandler(deps: OAuthHandlerDeps) {
  const rateLimiter = deps.rateLimiter === undefined ? new MemoryRateLimiter() : deps.rateLimiter;

  function isSecure(request: Request): boolean {
    return resolveIssuerUrl(request, deps.publicIssuerUrl).startsWith("https://");
  }

  function checkRateLimit(
    scope: keyof typeof RATE_LIMITS,
    dimension: "ip" | "email",
    identifier: string,
  ): number | null {
    if (!rateLimiter || !identifier) return null;
    const cfg = RATE_LIMITS[scope][dimension];
    const result = rateLimiter.consume(`${scope}:${dimension}:${identifier}`, cfg.limit, cfg.windowMs);
    return result.allowed ? null : result.retryAfterSeconds;
  }

  function renderCrossOriginForbidden(requestId: string): Response {
    return htmlResponse(
      renderAuthPage({
        title: "Forbidden",
        displayName: deps.displayName,
        theme: deps.theme,
        body: `
          <h1>Request rejected</h1>
          <p>Cross-origin form submissions are not allowed.</p>
        `,
      }),
      403,
      requestId,
    );
  }

  function renderLogin(opts: { email?: string; error?: string; notice?: string }): string {
    const errHtml = opts.error ? `<div class="err">${escapeHtml(opts.error)}</div>` : "";
    const okHtml = opts.notice ? `<div class="ok">${escapeHtml(opts.notice)}</div>` : "";
    const links: string[] = [];
    if (!deps.disableSignup) {
      links.push(`<a href="/register">Create account</a>`);
    }
    if (!deps.hidePasswordReset) {
      links.push(`<a href="/reset">Forgot password?</a>`);
    }
    const linksHtml = links.length > 0 ? `<div class="links">${links.join("")}</div>` : "";
    return renderAuthPage({
      title: "Sign in",
      displayName: deps.displayName,
      theme: deps.theme,
      body: `
        <h1>Sign in to ${escapeHtml(deps.displayName)}</h1>
        <p>Enter your email and password to continue.</p>
        ${okHtml}
        ${errHtml}
        <form method="POST" action="/login">
          <label>
            Email
            <input type="email" name="email" required autocomplete="email" value="${escapeHtml(opts.email ?? "")}" />
          </label>
          <label>
            Password
            <input type="password" name="password" required maxlength="${MAX_PASSWORD_LENGTH}" autocomplete="current-password" />
          </label>
          <button type="submit">Sign in</button>
        </form>
        ${linksHtml}
      `,
    });
  }

  function renderRegister(opts: { email?: string; error?: string }): string {
    const errHtml = opts.error ? `<div class="err">${escapeHtml(opts.error)}</div>` : "";
    return renderAuthPage({
      title: "Create account",
      displayName: deps.displayName,
      theme: deps.theme,
      body: `
        <h1>Create your ${escapeHtml(deps.displayName)} account</h1>
        <p>We&apos;ll send a 6-digit verification code to confirm your email.</p>
        ${errHtml}
        <form method="POST" action="/register">
          <label>
            Email
            <input type="email" name="email" required autocomplete="email" value="${escapeHtml(opts.email ?? "")}" />
          </label>
          <label>
            Password (min 8 characters)
            <input type="password" name="password" required minlength="${MIN_PASSWORD_LENGTH}" maxlength="${MAX_PASSWORD_LENGTH}" autocomplete="new-password" />
          </label>
          <label>
            Confirm password
            <input type="password" name="confirm" required minlength="${MIN_PASSWORD_LENGTH}" maxlength="${MAX_PASSWORD_LENGTH}" autocomplete="new-password" />
          </label>
          <button type="submit">Continue</button>
        </form>
        <div class="links"><a href="/login">Already have an account? Sign in</a></div>
      `,
    });
  }

  function renderRegisterVerify(opts: { email: string; error?: string }): string {
    const errHtml = opts.error ? `<div class="err">${escapeHtml(opts.error)}</div>` : "";
    return renderAuthPage({
      title: "Verify email",
      displayName: deps.displayName,
      theme: deps.theme,
      body: `
        <h1>Check your email</h1>
        <p>Enter the 6-digit verification code sent to <strong>${escapeHtml(opts.email)}</strong>.</p>
        ${errHtml}
        <form method="POST" action="/register/verify">
          <input type="hidden" name="email" value="${escapeHtml(opts.email)}" />
          <label>
            Verification code
            <input type="text" name="code" required inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" autofocus />
          </label>
          <button type="submit">Verify and continue</button>
        </form>
        <div class="links"><a href="/register">Use a different email</a></div>
      `,
    });
  }

  function renderReset(opts: { email?: string; error?: string }): string {
    const errHtml = opts.error ? `<div class="err">${escapeHtml(opts.error)}</div>` : "";
    return renderAuthPage({
      title: "Reset password",
      displayName: deps.displayName,
      theme: deps.theme,
      body: `
        <h1>Reset your password</h1>
        <p>Enter your email address and we&apos;ll send a 6-digit reset code.</p>
        ${errHtml}
        <form method="POST" action="/reset">
          <label>
            Email
            <input type="email" name="email" required autocomplete="email" value="${escapeHtml(opts.email ?? "")}" />
          </label>
          <button type="submit">Send reset code</button>
        </form>
        <div class="links"><a href="/login">Back to sign in</a></div>
      `,
    });
  }

  function renderResetVerify(opts: { email: string; error?: string }): string {
    const errHtml = opts.error ? `<div class="err">${escapeHtml(opts.error)}</div>` : "";
    return renderAuthPage({
      title: "Choose a new password",
      displayName: deps.displayName,
      theme: deps.theme,
      body: `
        <h1>Choose a new password</h1>
        <p>If an account exists for <strong>${escapeHtml(opts.email)}</strong>, we sent a 6-digit code.</p>
        ${errHtml}
        <form method="POST" action="/reset/verify">
          <input type="hidden" name="email" value="${escapeHtml(opts.email)}" />
          <label>
            Reset code
            <input type="text" name="code" required inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" autofocus />
          </label>
          <label>
            New password (min 8 characters)
            <input type="password" name="password" required minlength="${MIN_PASSWORD_LENGTH}" maxlength="${MAX_PASSWORD_LENGTH}" autocomplete="new-password" />
          </label>
          <label>
            Confirm new password
            <input type="password" name="confirm" required minlength="${MIN_PASSWORD_LENGTH}" maxlength="${MAX_PASSWORD_LENGTH}" autocomplete="new-password" />
          </label>
          <button type="submit">Update password</button>
        </form>
        <div class="links"><a href="/login">Back to sign in</a></div>
      `,
    });
  }

  function renderSessionExpired(requestId: string): Response {
    return htmlResponse(
      renderAuthPage({
        title: "Session expired",
        displayName: deps.displayName,
        theme: deps.theme,
        body: `
          <h1>Sign-in session expired</h1>
          <p>Your sign-in link or session is missing or has expired. Return to the application and start signing in again.</p>
        `,
      }),
      400,
      requestId,
    );
  }

  async function requireSession(request: Request): Promise<AuthSession | null> {
    const cookies = parseCookies(request);
    const id = cookies[sessionCookieName(isSecure(request))];
    if (!id) return null;
    return deps.store.getSession(id);
  }

  async function completeAuthorization(
    request: Request,
    session: AuthSession,
    email: string,
    requestId: string,
  ): Promise<Response> {
    const userId = await deps.users.getOrCreateUser("password", email);
    const rawCode = randomToken(32);
    await deps.store.createAuthCode({
      code_hash: sha256Hex(rawCode),
      user_id: userId,
      email,
      client_id: session.client_id,
      redirect_uri: session.redirect_uri,
      audience: session.audience,
      code_challenge: session.code_challenge,
      code_challenge_method: session.code_challenge_method,
      expires_at: new Date(Date.now() + AUTH_CODE_TTL_MS),
    });
    await deps.store.deleteSession(session.id);
    deps.onAuthSuccess?.(userId);

    const target = new URL(session.redirect_uri);
    target.searchParams.set("code", rawCode);
    if (session.state) {
      target.searchParams.set("state", session.state);
    }

    return new Response(null, {
      status: 302,
      headers: {
        Location: target.toString(),
        "Set-Cookie": clearSessionCookie(isSecure(request)),
        "Cache-Control": "no-store",
        "X-Request-ID": requestId,
      },
    });
  }

  async function handleAuthorize(request: Request, url: URL, requestId: string): Promise<Response> {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return oauthError(405, "invalid_request", "Method not allowed", requestId);
    }
    const clientId = url.searchParams.get("client_id")?.trim() ?? "";
    const redirectUri = url.searchParams.get("redirect_uri")?.trim() ?? "";
    const responseType = url.searchParams.get("response_type")?.trim() ?? "";
    const audience = url.searchParams.get("audience")?.trim() || null;
    const state = url.searchParams.get("state") || null;
    // Ignore any incoming `scope` param so standard OAuth/OIDC clients aren't rejected.
    const codeChallenge = url.searchParams.get("code_challenge")?.trim() ?? "";
    const codeChallengeMethod = url.searchParams.get("code_challenge_method")?.trim() ?? "";
    const prompt = url.searchParams.get("prompt")?.trim() ?? "";

    const clientAllowed = clientId !== "" && deps.allowedClients.includes(clientId);
    const redirectAllowed = redirectUri !== "" && deps.allowedRedirectURIs.includes(redirectUri);
    const audienceAllowed =
      deps.allowedAudiences.length === 0
        ? audience === null || audience === clientId
        : audience !== null && deps.allowedAudiences.includes(audience);
    const allowed = clientAllowed && redirectAllowed && audienceAllowed;

    deps.onDecision?.(allowed ? "allow" : "deny", {
      clientId,
      redirectUri,
      audience: audience ?? "",
      clientAllowed,
      redirectAllowed,
      audienceAllowed,
    });

    if (!allowed) {
      return oauthError(
        400,
        "invalid_request",
        "Client, redirect_uri, or audience is not allowed",
        requestId,
      );
    }
    if (responseType !== "code") {
      return oauthError(
        400,
        "unsupported_response_type",
        'Only response_type="code" is supported',
        requestId,
      );
    }
    if (!codeChallenge) {
      return oauthError(
        400,
        "invalid_request",
        "code_challenge is required",
        requestId,
      );
    }
    if (codeChallengeMethod !== "S256") {
      return oauthError(
        400,
        "invalid_request",
        'code_challenge_method must be "S256"',
        requestId,
      );
    }
    if (!isValidPkceChallenge(codeChallenge)) {
      return oauthError(
        400,
        "invalid_request",
        "code_challenge must be a 43-character base64url SHA-256 digest",
        requestId,
      );
    }

    const sessionId = randomToken(32);
    await deps.store.createSession({
      id: sessionId,
      client_id: clientId,
      redirect_uri: redirectUri,
      audience,
      state,
      code_challenge: codeChallenge,
      code_challenge_method: codeChallengeMethod,
      expires_at: new Date(Date.now() + SESSION_TTL_MS),
    });

    const wantsCreate = !deps.disableSignup && prompt.split(/\s+/).includes("create");
    const destination = wantsCreate ? "/register" : "/login";

    return new Response(null, {
      status: 302,
      headers: {
        Location: destination,
        "Set-Cookie": buildSessionCookie(sessionId, isSecure(request)),
        "Cache-Control": "no-store",
        "X-Request-ID": requestId,
      },
    });
  }

  async function handleToken(request: Request, requestId: string): Promise<Response> {
    if (request.method !== "POST") {
      return oauthError(405, "invalid_request", "POST required", requestId);
    }
    const form = await parseBodyParams(request);
    if (!form) {
      return oauthError(400, "invalid_request", "Malformed request body", requestId);
    }
    const grantType = form.get("grant_type")?.trim() ?? "";
    const issuer = resolveIssuerUrl(request, deps.publicIssuerUrl);

    if (grantType === "authorization_code") {
      const code = form.get("code")?.trim() ?? "";
      const redirectUri = form.get("redirect_uri")?.trim() ?? "";
      const clientId = form.get("client_id")?.trim() ?? "";
      const codeVerifier = form.get("code_verifier")?.trim() ?? "";

      if (!code || !redirectUri || !clientId) {
        return oauthError(
          400,
          "invalid_request",
          "code, redirect_uri, and client_id are required",
          requestId,
        );
      }

      const record = await deps.store.consumeAuthCode(sha256Hex(code));
      if (!record) {
        return oauthError(400, "invalid_grant", "Authorization code is invalid or expired", requestId);
      }
      if (record.client_id !== clientId || record.redirect_uri !== redirectUri) {
        return oauthError(400, "invalid_grant", "Client or redirect_uri mismatch", requestId);
      }
      if (!codeVerifier || !verifyPkceS256(codeVerifier, record.code_challenge)) {
        return oauthError(400, "invalid_grant", "PKCE verification failed", requestId);
      }

      const key = await deps.keys.getActiveKey();
      const aud = record.audience || record.client_id;
      const accessToken = await signAccessToken({
        key,
        issuer,
        subject: record.user_id,
        audience: aud,
        email: deps.tokenEmail ? record.email : undefined,
      });

      const refreshRaw = randomToken(32);
      const familyId = ulid();
      await deps.store.createRefreshToken({
        token_hash: sha256Hex(refreshRaw),
        family_id: familyId,
        user_id: record.user_id,
        email: record.email,
        client_id: record.client_id,
        audience: record.audience,
        expires_at: new Date(Date.now() + REFRESH_TOKEN_TTL_MS),
      });

      return new Response(
        JSON.stringify({
          access_token: accessToken,
          token_type: "Bearer",
          expires_in: ACCESS_TOKEN_TTL_SECS,
          refresh_token: refreshRaw,
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            Pragma: "no-cache",
            "X-Request-ID": requestId,
          },
        },
      );
    }

    if (grantType === "refresh_token") {
      const refreshToken = form.get("refresh_token")?.trim() ?? "";
      const clientId = form.get("client_id")?.trim() ?? "";
      if (!refreshToken) {
        return oauthError(400, "invalid_request", "refresh_token is required", requestId);
      }

      const nextRefresh = randomToken(32);
      const rotated = await deps.store.rotateRefreshToken({
        tokenHash: sha256Hex(refreshToken),
        nextTokenHash: sha256Hex(nextRefresh),
        nextExpiresAt: new Date(Date.now() + REFRESH_TOKEN_TTL_MS),
        clientId: clientId || undefined,
      });

      if (rotated.status === "reused") {
        return oauthError(400, "invalid_grant", "Refresh token reuse detected", requestId);
      }
      if (rotated.status === "client_mismatch") {
        return oauthError(400, "invalid_grant", "Client mismatch", requestId);
      }
      if (rotated.status === "inactive_user") {
        return oauthError(400, "invalid_grant", "Account is no longer active", requestId);
      }
      if (rotated.status !== "ok") {
        return oauthError(400, "invalid_grant", "Refresh token is invalid or expired", requestId);
      }

      const record = rotated.record;
      const key = await deps.keys.getActiveKey();
      const aud = record.audience || record.client_id;
      const accessToken = await signAccessToken({
        key,
        issuer,
        subject: record.user_id,
        audience: aud,
        email: deps.tokenEmail ? record.email : undefined,
      });

      return new Response(
        JSON.stringify({
          access_token: accessToken,
          token_type: "Bearer",
          expires_in: ACCESS_TOKEN_TTL_SECS,
          refresh_token: nextRefresh,
        }),
        {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            Pragma: "no-cache",
            "X-Request-ID": requestId,
          },
        },
      );
    }

    return oauthError(
      400,
      "unsupported_grant_type",
      'Supported grant_types are "authorization_code" and "refresh_token"',
      requestId,
    );
  }

  return async (request: Request, requestId: string, clientIp?: string): Promise<Response> => {
    const url = new URL(request.url);
    const { pathname } = url;

    if (pathname === "/.well-known/jwks.json" && (request.method === "GET" || request.method === "HEAD")) {
      const jwks = await deps.keys.getPublicJwks();
      return new Response(request.method === "HEAD" ? null : JSON.stringify(jwks), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "public, max-age=300",
          "X-Request-ID": requestId,
        },
      });
    }

    if (
      pathname === "/.well-known/oauth-authorization-server" &&
      (request.method === "GET" || request.method === "HEAD")
    ) {
      const issuer = resolveIssuerUrl(request, deps.publicIssuerUrl);
      const metadata = {
        issuer,
        authorization_endpoint: `${issuer}/authorize`,
        token_endpoint: `${issuer}/token`,
        jwks_uri: `${issuer}/.well-known/jwks.json`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none"],
      };
      return new Response(request.method === "HEAD" ? null : JSON.stringify(metadata), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "public, max-age=300",
          "X-Request-ID": requestId,
        },
      });
    }

    if (pathname === "/authorize") {
      return handleAuthorize(request, url, requestId);
    }

    if (pathname === "/token") {
      return handleToken(request, requestId);
    }

    if (pathname === "/login") {
      const session = await requireSession(request);
      if (!session) return renderSessionExpired(requestId);

      if (request.method === "GET") {
        const notice = url.searchParams.get("reset") === "1"
          ? "Your password has been updated. Sign in with your new password."
          : undefined;
        return htmlResponse(renderLogin({ notice }), 200, requestId);
      }
      if (request.method === "POST") {
        if (isCrossOriginPost(request, deps.publicIssuerUrl)) {
          return renderCrossOriginForbidden(requestId);
        }
        const ip = resolveClientIp(request, clientIp);
        const ipRetry = checkRateLimit("login", "ip", ip);
        if (ipRetry !== null) {
          return htmlResponse(
            renderLogin({ error: "Too many sign-in attempts. Please try again shortly." }),
            429,
            requestId,
            { "Retry-After": String(ipRetry) },
          );
        }

        const form = new URLSearchParams(await request.text());
        const email = normalizeEmail(form.get("email") ?? "");
        const password = form.get("password") ?? "";

        const emailRetry = checkRateLimit("login", "email", email);
        if (emailRetry !== null) {
          return htmlResponse(
            renderLogin({ email, error: "Too many sign-in attempts. Please try again shortly." }),
            429,
            requestId,
            { "Retry-After": String(emailRetry) },
          );
        }

        let ok = false;
        if (password.length <= MAX_PASSWORD_LENGTH) {
          const storedHash = email ? await deps.store.getPasswordHash(email) : null;
          if (storedHash) {
            ok = await verifyPassword(password, storedHash);
          } else {
            // Equalize timing when user does not exist.
            await verifyPassword(password, await getDummyPasswordHash());
          }
        }

        if (!ok) {
          deps.onAuthFailure?.("invalid_credentials");
          return htmlResponse(
            renderLogin({ email, error: "Invalid email or password." }),
            401,
            requestId,
          );
        }
        return completeAuthorization(request, session, email, requestId);
      }
      return htmlResponse("Method Not Allowed", 405, requestId, { Allow: "GET, POST" });
    }

    if (pathname === "/register" || pathname === "/register/verify") {
      if (deps.disableSignup) {
        return htmlResponse(
          renderAuthPage({
            title: "Registration Disabled",
            displayName: deps.displayName,
            theme: deps.theme,
            body: `
              <h1>Registration is invite-only</h1>
              <p>Self-service sign-up is disabled for ${escapeHtml(deps.displayName)}. Contact your administrator for an invite link, or sign in with an existing account.</p>
            `,
          }),
          403,
          requestId,
        );
      }

      const session = await requireSession(request);
      if (!session) return renderSessionExpired(requestId);

      if (pathname === "/register" && request.method === "GET") {
        return htmlResponse(renderRegister({}), 200, requestId);
      }

      if (pathname === "/register" && request.method === "POST") {
        if (isCrossOriginPost(request, deps.publicIssuerUrl)) {
          return renderCrossOriginForbidden(requestId);
        }
        const ip = resolveClientIp(request, clientIp);
        const ipRetry = checkRateLimit("register", "ip", ip);
        if (ipRetry !== null) {
          return htmlResponse(
            renderRegister({ error: "Too many registration attempts. Please try again shortly." }),
            429,
            requestId,
            { "Retry-After": String(ipRetry) },
          );
        }

        const form = new URLSearchParams(await request.text());
        const email = normalizeEmail(form.get("email") ?? "");
        const password = form.get("password") ?? "";
        const confirm = form.get("confirm") ?? "";

        if (!email || !isValidEmail(email)) {
          return htmlResponse(
            renderRegister({ email, error: "Please enter a valid email address." }),
            400,
            requestId,
          );
        }
        const emailRetry = checkRateLimit("register", "email", email);
        if (emailRetry !== null) {
          return htmlResponse(
            renderRegister({ email, error: "Too many verification codes requested. Please try again shortly." }),
            429,
            requestId,
            { "Retry-After": String(emailRetry) },
          );
        }
        if (password.length < MIN_PASSWORD_LENGTH) {
          return htmlResponse(
            renderRegister({ email, error: "Password must be at least 8 characters." }),
            400,
            requestId,
          );
        }
        if (password.length > MAX_PASSWORD_LENGTH) {
          return htmlResponse(
            renderRegister({ email, error: `Password must be at most ${MAX_PASSWORD_LENGTH} characters.` }),
            400,
            requestId,
          );
        }
        if (password !== confirm) {
          return htmlResponse(
            renderRegister({ email, error: "Passwords do not match." }),
            400,
            requestId,
          );
        }
        const existing = await deps.store.getPasswordHash(email);
        if (existing) {
          return htmlResponse(
            renderRegister({ email, error: "An account with this email already exists. Try signing in." }),
            409,
            requestId,
          );
        }

        const code = generateSixDigitCode();
        const passwordHash = await hashPassword(password);
        const codeId = await deps.store.createVerificationCode({
          purpose: "register",
          email,
          session_id: session.id,
          code_hash: sha256Hex(code),
          password_hash: passwordHash,
          expires_at: new Date(Date.now() + VERIFICATION_CODE_TTL_MS),
        });
        try {
          await deps.sendCode(email, code);
        } catch (error) {
          await deps.store.consumeVerificationCode(codeId).catch(() => {});
          if (error instanceof ConfigError || error instanceof EmailDeliveryError) {
            return htmlResponse(
              renderRegister({ email, error: error.clientMessage }),
              503,
              requestId,
            );
          }
          throw error;
        }

        return htmlResponse(renderRegisterVerify({ email }), 200, requestId);
      }

      if (pathname === "/register/verify" && request.method === "POST") {
        if (isCrossOriginPost(request, deps.publicIssuerUrl)) {
          return renderCrossOriginForbidden(requestId);
        }
        const ip = resolveClientIp(request, clientIp);
        const ipRetry = checkRateLimit("registerVerify", "ip", ip);
        if (ipRetry !== null) {
          return htmlResponse(
            renderRegister({ error: "Too many verification attempts. Please try again shortly." }),
            429,
            requestId,
            { "Retry-After": String(ipRetry) },
          );
        }

        const form = new URLSearchParams(await request.text());
        const email = normalizeEmail(form.get("email") ?? "");
        const code = (form.get("code") ?? "").trim();

        const emailRetry = checkRateLimit("registerVerify", "email", email);
        if (emailRetry !== null) {
          return htmlResponse(
            renderRegisterVerify({ email, error: "Too many verification attempts. Please try again shortly." }),
            429,
            requestId,
            { "Retry-After": String(emailRetry) },
          );
        }

        const claimed = await deps.store.claimVerificationAttempt(
          "register",
          email,
          session.id,
          MAX_VERIFICATION_ATTEMPTS,
        );
        if (!claimed) {
          return htmlResponse(
            renderRegisterVerify({ email, error: "Verification code expired or too many attempts. Start again." }),
            400,
            requestId,
          );
        }
        if (!constantTimeEqual(sha256Hex(code), claimed.code_hash)) {
          return htmlResponse(
            renderRegisterVerify({ email, error: "Invalid verification code." }),
            400,
            requestId,
          );
        }
        const consumed = await deps.store.consumeVerificationCode(claimed.id);
        if (!consumed || !claimed.password_hash) {
          return htmlResponse(
            renderRegisterVerify({ email, error: "Verification code is no longer valid." }),
            400,
            requestId,
          );
        }
        const created = await deps.store.createPasswordIfAbsent(email, claimed.password_hash);
        if (!created) {
          return htmlResponse(
            renderRegister({ email, error: "An account with this email already exists. Try signing in." }),
            409,
            requestId,
          );
        }
        return completeAuthorization(request, session, email, requestId);
      }

      return htmlResponse("Method Not Allowed", 405, requestId, { Allow: "GET, POST" });
    }

    if (pathname === "/reset" || pathname === "/reset/verify") {
      if (deps.hidePasswordReset) {
        return htmlResponse(
          renderAuthPage({
            title: "Password Reset Unavailable",
            displayName: deps.displayName,
            theme: deps.theme,
            body: `
              <h1>Password reset unavailable</h1>
              <p>Email delivery is not configured for ${escapeHtml(deps.displayName)}. Contact an administrator to reset your password.</p>
            `,
          }),
          403,
          requestId,
        );
      }

      const session = await requireSession(request);
      if (!session) return renderSessionExpired(requestId);

      if (pathname === "/reset" && request.method === "GET") {
        return htmlResponse(renderReset({}), 200, requestId);
      }

      if (pathname === "/reset" && request.method === "POST") {
        if (isCrossOriginPost(request, deps.publicIssuerUrl)) {
          return renderCrossOriginForbidden(requestId);
        }
        const ip = resolveClientIp(request, clientIp);
        const ipRetry = checkRateLimit("reset", "ip", ip);
        if (ipRetry !== null) {
          return htmlResponse(
            renderReset({ error: "Too many reset requests. Please try again shortly." }),
            429,
            requestId,
            { "Retry-After": String(ipRetry) },
          );
        }

        const form = new URLSearchParams(await request.text());
        const email = normalizeEmail(form.get("email") ?? "");
        if (!email || !isValidEmail(email)) {
          return htmlResponse(
            renderReset({ email, error: "Please enter a valid email address." }),
            400,
            requestId,
          );
        }
        const emailRetry = checkRateLimit("reset", "email", email);
        if (emailRetry !== null) {
          return htmlResponse(
            renderReset({ email, error: "Too many reset requests. Please try again shortly." }),
            429,
            requestId,
            { "Retry-After": String(emailRetry) },
          );
        }

        // Always render verify screen regardless of whether email exists (no account enumeration).
        const existing = await deps.store.getPasswordHash(email);
        if (existing) {
          const code = generateSixDigitCode();
          const codeId = await deps.store.createVerificationCode({
            purpose: "reset",
            email,
            session_id: session.id,
            code_hash: sha256Hex(code),
            expires_at: new Date(Date.now() + VERIFICATION_CODE_TTL_MS),
          });
          try {
            await deps.sendCode(email, code);
          } catch (error) {
            await deps.store.consumeVerificationCode(codeId).catch(() => {});
            if (error instanceof ConfigError || error instanceof EmailDeliveryError) {
              return htmlResponse(
                renderReset({ email, error: error.clientMessage }),
                503,
                requestId,
              );
            }
            throw error;
          }
        }
        return htmlResponse(renderResetVerify({ email }), 200, requestId);
      }

      if (pathname === "/reset/verify" && request.method === "POST") {
        if (isCrossOriginPost(request, deps.publicIssuerUrl)) {
          return renderCrossOriginForbidden(requestId);
        }
        const ip = resolveClientIp(request, clientIp);
        const ipRetry = checkRateLimit("resetVerify", "ip", ip);
        if (ipRetry !== null) {
          return htmlResponse(
            renderReset({ error: "Too many verification attempts. Please try again shortly." }),
            429,
            requestId,
            { "Retry-After": String(ipRetry) },
          );
        }

        const form = new URLSearchParams(await request.text());
        const email = normalizeEmail(form.get("email") ?? "");
        const code = (form.get("code") ?? "").trim();
        const password = form.get("password") ?? "";
        const confirm = form.get("confirm") ?? "";

        const emailRetry = checkRateLimit("resetVerify", "email", email);
        if (emailRetry !== null) {
          return htmlResponse(
            renderResetVerify({ email, error: "Too many verification attempts. Please try again shortly." }),
            429,
            requestId,
            { "Retry-After": String(emailRetry) },
          );
        }

        if (password.length < MIN_PASSWORD_LENGTH) {
          return htmlResponse(
            renderResetVerify({ email, error: "Password must be at least 8 characters." }),
            400,
            requestId,
          );
        }
        if (password.length > MAX_PASSWORD_LENGTH) {
          return htmlResponse(
            renderResetVerify({ email, error: `Password must be at most ${MAX_PASSWORD_LENGTH} characters.` }),
            400,
            requestId,
          );
        }
        if (password !== confirm) {
          return htmlResponse(
            renderResetVerify({ email, error: "Passwords do not match." }),
            400,
            requestId,
          );
        }
        const claimed = await deps.store.claimVerificationAttempt(
          "reset",
          email,
          session.id,
          MAX_VERIFICATION_ATTEMPTS,
        );
        if (!claimed) {
          return htmlResponse(
            renderResetVerify({ email, error: "Reset code expired or too many attempts." }),
            400,
            requestId,
          );
        }
        if (!constantTimeEqual(sha256Hex(code), claimed.code_hash)) {
          return htmlResponse(
            renderResetVerify({ email, error: "Invalid reset code." }),
            400,
            requestId,
          );
        }
        const consumed = await deps.store.consumeVerificationCode(claimed.id);
        if (!consumed) {
          return htmlResponse(
            renderResetVerify({ email, error: "Reset code is no longer valid." }),
            400,
            requestId,
          );
        }
        await deps.store.setPassword(email, await hashPassword(password));
        await deps.store.revokeRefreshTokensByEmail(email);
        return new Response(null, {
          status: 302,
          headers: {
            Location: "/login?reset=1",
            "Cache-Control": "no-store",
            "X-Request-ID": requestId,
          },
        });
      }

      return htmlResponse("Method Not Allowed", 405, requestId, { Allow: "GET, POST" });
    }

    return new Response(
      JSON.stringify({
        error: {
          type: "invalid_request_error",
          code: "NOT_FOUND",
          message: "Route not found",
          request_id: requestId,
          details: null,
        },
      }),
      {
        status: 404,
        headers: {
          "Content-Type": "application/json",
          "X-Request-ID": requestId,
        },
      },
    );
  };
}
