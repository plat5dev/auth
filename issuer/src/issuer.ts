import { join } from "node:path";
import { issuer } from "@openauthjs/openauth";
import { PasswordProvider } from "@openauthjs/openauth/provider/password";
import { PasswordUI } from "@openauthjs/openauth/ui/password";
import { metrics, trace, SpanStatusCode } from "@opentelemetry/api";

import { logger } from "./logger.ts";
import { installConsoleCapture } from "./console.ts";
import { ErrorType, isDatabaseUnavailableError } from "./errors.ts";
import { PostgresStorage } from "./storage/postgres.ts";
import { connect } from "./db/pool.ts";
import { migrate } from "./db/migrate.ts";
import { UsersStore } from "./db/users.ts";
import { subjects } from "./subjects.ts";
import { startTelemetry, shutdownTelemetry } from "./telemetry.ts";
import { startHealthServer } from "./health.ts";
import { createCorsHeaders } from "./cors.ts";
import { getSmtpFrom, getSmtpTransporter, smtpConfigured, validateSmtpStartup } from "./smtp.ts";
import { devModeEnabled, logDevModeStartup } from "./dev/mode.ts";
import { installClientErrorBoundary } from "./client-error.ts";
import { createDevTokenHandler } from "./dev/token.ts";
import { seedDevUsers } from "./dev/users.ts";
import { tokenEmailEnabled, tokenProperties } from "./token-properties.ts";
import { createSendCode } from "./password-code.ts";
import { applyPublicIssuerUrl, parsePublicIssuerUrl } from "./public-issuer.ts";
import { resolveRequestId } from "./request-id.ts";
import { authorizeStartLocation } from "./authorize-start.ts";
import { withTokenType } from "./token-type.ts";
import { loadTheme, verificationEmail } from "./theme.ts";
import { isRegisterPath, signupDisabled, signupDisabledResponse } from "./signup-gate.ts";
import { createInviteHandler, InvitesStore } from "./invites.ts";

const PUBLIC_DIR = join(import.meta.dir, "..", "public");

const STATIC_FILES: Record<string, { file: string; type: string }> = {
  "/static/wordmark.svg": { file: "wordmark.svg", type: "image/svg+xml" },
  "/static/wordmark-dark.svg": { file: "wordmark-dark.svg", type: "image/svg+xml" },
  "/static/favicon.svg": { file: "favicon.svg", type: "image/svg+xml" },
  "/static/inter-latin.woff2": { file: "inter-latin.woff2", type: "font/woff2" },
};

installConsoleCapture();

function envString(name: string, fallback: string): string {
  const raw = process.env[name]?.trim();
  return raw ? raw : fallback;
}

function envPort(name: string, fallback: number): number {
  const raw = process.env[name]?.trim();
  if (!raw) return fallback;
  const port = Number(raw);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(
      `Invalid ${name} ${JSON.stringify(raw)}: must be a port number between 1 and 65535`,
    );
  }
  return port;
}

const displayName = envString("AUTH_DISPLAY_NAME", "Plat5");
const disableSignup = signupDisabled(process.env);
const theme = loadTheme({
  displayName,
  themeFile: process.env.AUTH_THEME_FILE,
  disableSignup,
  hidePasswordReset: disableSignup && !smtpConfigured(),
});
const publicIssuerUrl = parsePublicIssuerUrl(process.env);

try {
  startTelemetry();
} catch (error) {
  // An invalid telemetry variable stops the issuer, naming it.
  logger.error("invalid telemetry configuration", undefined, {
    error_message: error instanceof Error ? error.message : String(error),
  });
  process.exit(1);
}

// Import after telemetry starts so meters are registered with the SDK
const { withHttpMetrics } = await import("./http-metrics.ts");
const { served } = await import("./http-server.ts");
await import("./process-metrics.ts");

const sql = connect();
await migrate(sql);
const storage = new PostgresStorage(sql);
const usersStore = new UsersStore(sql);
const invitesStore = new InvitesStore(sql);

const tracer = trace.getTracer("issuer.issuer");
const meter = metrics.getMeter("issuer.issuer");

const authDecisionCounter = meter.createCounter("auth_decisions_total", {
  description: "Authorization decision outcomes per client",
});
const authSuccessCounter = meter.createCounter("auth_success_total", {
  description: "Successful authentications issued by issuer",
});
const authFailureCounter = meter.createCounter("auth_failures_total", {
  description: "Failed authentications processed by issuer",
});
const purgeExpiredCounter = meter.createCounter("auth_kv_purge_total", {
  description: "OpenAuth KV expired-row purge runs",
});

async function runPurgeExpired() {
  try {
    const removed = await storage.purgeExpired();
    const removedInvites = await invitesStore.purgeExpired();
    purgeExpiredCounter.add(1, { outcome: "success" });
    if (removed > 0 || removedInvites > 0) {
      logger.info("Purged expired OpenAuth rows", { removed, removed_invites: removedInvites });
    }
  } catch (error) {
    purgeExpiredCounter.add(1, { outcome: "error" });
    logger.error("Failed to purge expired OpenAuth rows", error, {
      error_type: ErrorType.DB,
    });
  }
}

void runPurgeExpired();
const purgeInterval = setInterval(() => {
  void runPurgeExpired();
}, 60 * 60 * 1000);
purgeInterval.unref?.();

function csvEnv(name: string, fallback: string[]): string[] {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

const allowedClients = csvEnv("AUTH_ALLOWED_CLIENTS", ["plat5"]);
const allowedRedirectURIs = csvEnv("AUTH_ALLOWED_REDIRECT_URIS", []);
// Empty = no audience restriction. Non-empty = audience required and must match.
const allowedAudiences = csvEnv("AUTH_ALLOWED_AUDIENCES", []);
// Browser SPA origins for token refresh CORS. Empty until a client exists.
const allowedOrigins = csvEnv("AUTH_ALLOWED_ORIGINS", []);
const getCorsHeaders = createCorsHeaders(allowedOrigins);

const handleInvite = createInviteHandler({
  invites: invitesStore,
  storage,
  users: usersStore,
  displayName,
  appUrl: allowedOrigins[0] ?? null,
});

if (disableSignup) {
  logger.info("AUTH_DISABLE_SIGNUP=true: self-service registration is disabled (invite & CLI onboarding only)");
}

// Fail fast on invalid boolean flags or missing SMTP when running non-dev self-service.
tokenEmailEnabled(process.env);
logDevModeStartup(process.env, logger);
validateSmtpStartup(devModeEnabled(process.env), disableSignup, process.env);
const seeded = await seedDevUsers(process.env, { storage, users: usersStore });
if (seeded.length > 0) {
  logger.warn("AUTH_DEV_USERS: seeded password logins", { emails: seeded.join(",") });
}
const devToken = createDevTokenHandler(process.env, {
  storage,
  users: usersStore,
  allowedClients,
  allowedAudiences,
});

const sendCode = createSendCode(process.env, {
  smtpConfigured,
  sendEmail: async (email, code) => {
    const mail = verificationEmail(displayName, code);
    await getSmtpTransporter().sendMail({
      from: getSmtpFrom(),
      to: email,
      subject: mail.subject,
      text: mail.text,
    });
  },
  logger,
});

async function getUser(provider: string, identifier: string): Promise<string> {
  return tracer.startActiveSpan("issuer.get_user", async (span) => {
    try {
      span.setAttributes({
        "auth.provider": provider,
      });
      const userId = await usersStore.getOrCreateUser(provider, identifier);
      span.setAttribute("user.id", userId);
      span.setStatus({ code: SpanStatusCode.OK });
      return userId;
    } catch (error) {
      span.recordException(error as Error);
      span.setAttribute("error.type", ErrorType.DB);
      span.setStatus({ code: SpanStatusCode.ERROR });
      logger.error("Failed to resolve user identifier", error, {
        error_type: ErrorType.DB,
        provider,
      });
      throw error;
    } finally {
      span.end();
    }
  });
}

const app = issuer({
  theme,
  ttl: {
    access: 60 * 60,
    refresh: 60 * 60 * 24 * 30,
  },
  subjects,
  storage,
  providers: {
    password: PasswordProvider(
      PasswordUI({
        sendCode,
        validatePassword: (password) => {
          if (password.length < 8) {
            return "Password must be at least 8 characters";
          }
        },
      }),
    ),
  },
  allow: async (input) => {
    const { clientID, redirectURI, audience } = input;

    return tracer.startActiveSpan("issuer.allow", async (span) => {
      try {
        span.setAttributes({
          "auth.client_id": clientID,
          "auth.redirect_uri": redirectURI,
          "auth.audience": audience ?? "",
        });
        const clientAllowed = allowedClients.includes(clientID);
        const redirectAllowed = allowedRedirectURIs.includes(redirectURI);
        const audienceAllowed =
          allowedAudiences.length === 0 ||
          (typeof audience === "string" &&
            audience.length > 0 &&
            allowedAudiences.includes(audience));
        const allowed = clientAllowed && redirectAllowed && audienceAllowed;
        const outcome = allowed ? "allow" : "deny";

        authDecisionCounter.add(1, { outcome });
        span.setAttribute("auth.outcome", outcome);
        span.setAttribute("auth.client_allowed", clientAllowed);
        span.setAttribute("auth.redirect_allowed", redirectAllowed);
        span.setAttribute("auth.audience_allowed", audienceAllowed);

        if (!allowed) {
          logger.warn("Authorization request denied", {
            client_id: clientID,
            redirect_uri: redirectURI,
            audience: audience ?? "",
            client_allowed: clientAllowed,
            redirect_allowed: redirectAllowed,
            audience_allowed: audienceAllowed,
          });
        } else {
          logger.debug("Authorization request approved", {
            client_id: clientID,
            redirect_uri: redirectURI,
            audience: audience ?? "",
          });
        }

        span.setStatus({ code: SpanStatusCode.OK });
        return allowed;
      } catch (error) {
        span.recordException(error as Error);
        span.setAttribute("error.type", ErrorType.Internal);
        span.setStatus({ code: SpanStatusCode.ERROR });
        logger.error("Authorization allow handler failed", error, {
          error_type: ErrorType.Internal,
          client_id: clientID,
          redirect_uri: redirectURI,
        });
        throw error;
      } finally {
        span.end();
      }
    });
  },
  success: async (ctx, value) => {
    return tracer.startActiveSpan("issuer.success", async (span) => {
      try {
        span.setAttributes({
          "auth.provider": value.provider,
        });
        if (value.provider === "password") {
          const userId = await getUser(value.provider, value.email);
          const subject = tokenProperties(userId, value.email);
          authSuccessCounter.add(1, { provider: value.provider });
          logger.info("Authentication successful", {
            provider: value.provider,
            user_id: subject.user_id,
          });
          span.setStatus({ code: SpanStatusCode.OK });
          return ctx.subject("user", subject);
        }

        throw new Error("Invalid provider");
      } catch (error) {
        authFailureCounter.add(1, { provider: value.provider });
        span.recordException(error as Error);
        span.setAttribute("error.type", ErrorType.Auth);
        span.setStatus({ code: SpanStatusCode.ERROR });
        logger.error("Authentication flow failed", error, {
          error_type: ErrorType.Auth,
          provider: value.provider,
        });
        throw error;
      } finally {
        span.end();
      }
    });
  },
});

installClientErrorBoundary(app);

async function serveStatic(pathname: string): Promise<Response | null> {
  const entry = STATIC_FILES[pathname];
  if (!entry) return null;
  const file = Bun.file(join(PUBLIC_DIR, entry.file));
  if (!(await file.exists())) {
    return new Response("Not Found", { status: 404 });
  }
  return new Response(file, {
    headers: {
      "Content-Type": entry.type,
      "Cache-Control": "public, max-age=86400",
    },
  });
}

function serviceUnavailableResponse(
  requestId: string,
  headers: Record<string, string>,
): Response {
  return new Response(
    JSON.stringify({
      error: {
        type: "api_error",
        code: "SERVICE_UNAVAILABLE",
        message: "Service temporarily unavailable",
        request_id: requestId,
        details: null,
      },
    }),
    {
      status: 503,
      headers: {
        "Content-Type": "application/json",
        "X-Request-ID": requestId,
        ...headers,
      },
    },
  );
}

function fallbackErrorResponse(
  error: unknown,
  requestId: string,
  headers: Record<string, string>,
): Response {
  if (isDatabaseUnavailableError(error)) {
    return serviceUnavailableResponse(requestId, headers);
  }
  return internalErrorResponse(requestId, headers);
}

function internalErrorResponse(requestId: string, headers: Record<string, string>): Response {
  return new Response(
    JSON.stringify({
      error: {
        type: "api_error",
        code: "INTERNAL_ERROR",
        message: "An unexpected error occurred",
        request_id: requestId,
        details: null,
      },
    }),
    {
      status: 500,
      headers: {
        "Content-Type": "application/json",
        "X-Request-ID": requestId,
        ...headers,
      },
    },
  );
}

async function handleRequest(request: Request, server?: unknown): Promise<Response> {
  const requestId = resolveRequestId(request.headers.get("X-Request-ID"));
  const url = new URL(request.url);

  if (request.method === "OPTIONS") {
    const corsHeaders = getCorsHeaders(request);
    const headers = new Headers(corsHeaders);
    headers.set("X-Request-ID", requestId);
    return new Response(null, { status: 204, headers });
  }

  if (request.method === "GET" || request.method === "HEAD") {
    const staticResponse = await serveStatic(url.pathname);
    if (staticResponse) {
      const headers = new Headers(staticResponse.headers);
      headers.set("X-Request-ID", requestId);
      return new Response(
        request.method === "HEAD" ? null : staticResponse.body,
        { status: staticResponse.status, headers },
      );
    }
  }

  // Single-use admin invite links (`/invite/<token>`)
  const inviteMatch = url.pathname.match(/^\/invite\/([A-Za-z0-9_-]{16,128})$/);
  if (inviteMatch) {
    return served(
      request,
      requestId,
      () => handleInvite(request, inviteMatch[1]!, requestId),
      (error) => fallbackErrorResponse(error, requestId, {}),
    );
  }

  // Closed-registration gate: block self-service /{provider}/register when AUTH_DISABLE_SIGNUP=true
  if (disableSignup && isRegisterPath(url.pathname)) {
    return signupDisabledResponse(request, displayName, requestId, getCorsHeaders(request));
  }

  // Dev-only mint: only registered when AUTH_DEV_MODE=true
  if (devToken && url.pathname === "/dev/token") {
    return served(
      request,
      requestId,
      () => devToken(request, requestId),
      (error) => fallbackErrorResponse(error, requestId, {}),
    );
  }

  return served(
    request,
    requestId,
    async () => {
      const response = await withTokenType(
        request,
        await app.fetch(applyPublicIssuerUrl(request, publicIssuerUrl), server),
      );
      const newHeaders = new Headers(response.headers);
      for (const [key, value] of Object.entries(getCorsHeaders(request))) {
        newHeaders.set(key, value);
      }
      newHeaders.set("X-Request-ID", requestId);
      const startLocation = authorizeStartLocation(request, newHeaders.get("Location"), {
        disableSignup,
      });
      if (startLocation !== null) {
        newHeaders.set("Location", startLocation);
      }
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers: newHeaders,
      });
    },
    (error) => fallbackErrorResponse(error, requestId, getCorsHeaders(request)),
  );
}

const internalPort = envPort("INTERNAL_PORT", 5001);
const healthServer = startHealthServer(internalPort, {
  checkReady: () => sql`SELECT 1`,
});

const port = envPort("PORT", 5000);
const server = Bun.serve({
  port,
  fetch: withHttpMetrics(handleRequest),
});

logger.info("Issuer listening", { port: server.port, internal_port: healthServer.port });

let shuttingDown = false;

async function shutdown(signal: string) {
  if (shuttingDown) return;
  shuttingDown = true;
  logger.info("Shutting down", { signal });

  clearInterval(purgeInterval);

  try {
    await server.stop(false);
  } catch (error) {
    logger.error("Error stopping HTTP server", error, {
      error_type: ErrorType.Internal,
    });
  }

  try {
    await healthServer.stop(false);
  } catch (error) {
    logger.error("Error stopping health server", error, {
      error_type: ErrorType.Internal,
    });
  }

  try {
    await sql.end({ timeout: 5 });
  } catch (error) {
    logger.error("Error closing database pool", error, {
      error_type: ErrorType.DB,
    });
  }

  await shutdownTelemetry();
  process.exit(0);
}

for (const signal of ["SIGTERM", "SIGINT"] as const) {
  process.once(signal, () => {
    shutdown(signal).catch((err) => {
      logger.error("shutdown failed", err);
      process.exit(1);
    });
  });
}
