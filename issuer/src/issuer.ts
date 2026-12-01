import { join } from "node:path";
import { metrics } from "@opentelemetry/api";

import { createCorsHeaders } from "./cors.ts";
import { migrate } from "./db/migrate.ts";
import { connect } from "./db/pool.ts";
import { UsersStore } from "./db/users.ts";
import { devModeEnabled, logDevModeStartup, parseStrictBool } from "./dev/mode.ts";
import { createDevTokenHandler } from "./dev/token.ts";
import { seedDevUsers } from "./dev/users.ts";
import { ErrorType, isDatabaseUnavailableError } from "./errors.ts";
import { startHealthServer } from "./health.ts";
import { createInviteHandler, InvitesStore } from "./invites.ts";
import { PostgresSigningKeyStore } from "./keys.ts";
import { logger } from "./logger.ts";
import { createOAuthHandler } from "./oauth/handlers.ts";
import { PostgresOAuthStore } from "./oauth/store.ts";
import { createSendCode } from "./password-code.ts";
import { parsePublicIssuerUrl } from "./public-issuer.ts";
import { resolveRequestId } from "./request-id.ts";
import { getSmtpFrom, getSmtpTransporter, smtpConfigured, validateSmtpStartup } from "./smtp.ts";
import { shutdownTelemetry, startTelemetry } from "./telemetry.ts";
import { loadTheme, verificationEmail } from "./theme.ts";
import { tokenEmailEnabled } from "./token-properties.ts";

const PUBLIC_DIR = join(import.meta.dir, "..", "public");

const STATIC_FILES: Record<string, { file: string; type: string }> = {
  "/static/wordmark.svg": { file: "wordmark.svg", type: "image/svg+xml" },
  "/static/wordmark-dark.svg": { file: "wordmark-dark.svg", type: "image/svg+xml" },
  "/static/favicon.svg": { file: "favicon.svg", type: "image/svg+xml" },
  "/static/inter-latin.woff2": { file: "inter-latin.woff2", type: "font/woff2" },
};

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

function csvEnv(name: string, fallback: string[]): string[] {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

const displayName = envString("AUTH_DISPLAY_NAME", "Plat5");
const disableSignup = parseStrictBool("AUTH_DISABLE_SIGNUP", process.env);
const tokenEmail = tokenEmailEnabled(process.env);
const hidePasswordReset = disableSignup && !smtpConfigured();
const theme = loadTheme({
  displayName,
  themeFile: process.env.AUTH_THEME_FILE,
});
const publicIssuerUrl = parsePublicIssuerUrl(process.env);

try {
  startTelemetry();
} catch (error) {
  logger.error("invalid telemetry configuration", undefined, {
    error_message: error instanceof Error ? error.message : String(error),
  });
  process.exit(1);
}

// Import after telemetry starts so meters are registered with the SDK.
const { withHttpMetrics } = await import("./http-metrics.ts");
const { served } = await import("./http-server.ts");
await import("./process-metrics.ts");

const sql = connect();
await migrate(sql);
const store = new PostgresOAuthStore(sql);
const keys = new PostgresSigningKeyStore(sql);
const usersStore = new UsersStore(sql);
const invitesStore = new InvitesStore(sql);

// Ensure an active signing key exists before accepting traffic.
await keys.getActiveKey();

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
const purgeExpiredCounter = meter.createCounter("auth_purge_total", {
  description: "Expired auth row purge runs",
});

async function runPurgeExpired() {
  try {
    const removed = await store.purgeExpired();
    const removedInvites = await invitesStore.purgeExpired();
    purgeExpiredCounter.add(1, { outcome: "success" });
    if (removed > 0 || removedInvites > 0) {
      logger.info("Purged expired auth rows", { removed, removed_invites: removedInvites });
    }
  } catch (error) {
    purgeExpiredCounter.add(1, { outcome: "error" });
    logger.error("Failed to purge expired auth rows", error, {
      error_type: ErrorType.DB,
    });
  }
}

void runPurgeExpired();
const purgeInterval = setInterval(() => {
  void runPurgeExpired();
}, 60 * 60 * 1000);
purgeInterval.unref?.();

const allowedClients = csvEnv("AUTH_ALLOWED_CLIENTS", ["plat5"]);
const allowedRedirectURIs = csvEnv("AUTH_ALLOWED_REDIRECT_URIS", []);
const allowedAudiences = csvEnv("AUTH_ALLOWED_AUDIENCES", []);
const allowedOrigins = csvEnv("AUTH_ALLOWED_ORIGINS", []);
const getCorsHeaders = createCorsHeaders(allowedOrigins);

if (disableSignup) {
  logger.info(
    "AUTH_DISABLE_SIGNUP=true: self-service registration is disabled (invite & CLI onboarding only)",
  );
}

logDevModeStartup(process.env, logger);
validateSmtpStartup(devModeEnabled(process.env), disableSignup, process.env);

const seeded = await seedDevUsers(process.env, { credentials: store, users: usersStore });
if (seeded.length > 0) {
  logger.warn("AUTH_DEV_USERS: seeded password logins", { emails: seeded.join(",") });
}

const devToken = createDevTokenHandler(process.env, {
  keys,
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

const handleInvite = createInviteHandler({
  invites: invitesStore,
  credentials: store,
  users: usersStore,
  displayName,
  theme,
  appUrl: allowedOrigins[0] ?? null,
  publicIssuerUrl,
});

const handleOAuth = createOAuthHandler({
  store,
  keys,
  users: usersStore,
  sendCode,
  displayName,
  theme,
  publicIssuerUrl,
  allowedClients,
  allowedRedirectURIs,
  allowedAudiences,
  disableSignup,
  hidePasswordReset,
  tokenEmail,
  onDecision: (outcome, detail) => {
    authDecisionCounter.add(1, { outcome });
    if (outcome === "deny") {
      logger.warn("Authorization request denied", {
        client_id: detail.clientId,
        redirect_uri: detail.redirectUri,
        audience: detail.audience,
        client_allowed: detail.clientAllowed,
        redirect_allowed: detail.redirectAllowed,
        audience_allowed: detail.audienceAllowed,
      });
    }
  },
  onAuthSuccess: (userId) => {
    authSuccessCounter.add(1, { provider: "password" });
    logger.info("Authentication successful", { provider: "password", user_id: userId });
  },
  onAuthFailure: (reason) => {
    authFailureCounter.add(1, { provider: "password", reason });
  },
});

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

function errorEnvelopeResponse(
  status: number,
  code: string,
  message: string,
  requestId: string,
  headers: Record<string, string>,
): Response {
  return new Response(
    JSON.stringify({
      error: {
        type: "api_error",
        code,
        message,
        request_id: requestId,
        details: null,
      },
    }),
    {
      status,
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
    return errorEnvelopeResponse(
      503,
      "SERVICE_UNAVAILABLE",
      "Service temporarily unavailable",
      requestId,
      headers,
    );
  }
  return errorEnvelopeResponse(
    500,
    "INTERNAL_ERROR",
    "An unexpected error occurred",
    requestId,
    headers,
  );
}

function applyCors(response: Response, request: Request, requestId: string): Response {
  const cors = getCorsHeaders(request);
  const headers = new Headers(response.headers);
  for (const [key, value] of Object.entries(cors)) {
    headers.set(key, value);
  }
  headers.set("X-Request-ID", requestId);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

async function handleRequest(request: Request, bunServer?: unknown): Promise<Response> {
  const requestId = resolveRequestId(request.headers.get("X-Request-ID"));
  const url = new URL(request.url);
  const directIp =
    bunServer &&
    typeof bunServer === "object" &&
    "requestIP" in bunServer &&
    typeof (bunServer as { requestIP?: (req: Request) => { address?: string } | null }).requestIP ===
      "function"
      ? (bunServer as { requestIP: (req: Request) => { address?: string } | null }).requestIP(
          request,
        )?.address
      : undefined;

  if (request.method === "OPTIONS") {
    const headers = new Headers(getCorsHeaders(request));
    headers.set("X-Request-ID", requestId);
    return new Response(null, { status: 204, headers });
  }

  if (request.method === "GET" || request.method === "HEAD") {
    const staticResponse = await serveStatic(url.pathname);
    if (staticResponse) {
      const headers = new Headers(staticResponse.headers);
      headers.set("X-Request-ID", requestId);
      return new Response(request.method === "HEAD" ? null : staticResponse.body, {
        status: staticResponse.status,
        headers,
      });
    }
  }

  const inviteMatch = url.pathname.match(/^\/invite\/([A-Za-z0-9_-]{16,128})$/);
  if (inviteMatch) {
    return served(
      request,
      requestId,
      () => handleInvite(request, inviteMatch[1]!, requestId),
      (error) => fallbackErrorResponse(error, requestId, {}),
    );
  }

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
    async () => applyCors(await handleOAuth(request, requestId, directIp), request, requestId),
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
  maxRequestBodySize: 64 * 1024,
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
    logger.error("Error stopping HTTP server", error, { error_type: ErrorType.Internal });
  }

  try {
    await healthServer.stop(false);
  } catch (error) {
    logger.error("Error stopping health server", error, { error_type: ErrorType.Internal });
  }

  try {
    await sql.end({ timeout: 5 });
  } catch (error) {
    logger.error("Error closing database pool", error, { error_type: ErrorType.DB });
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
