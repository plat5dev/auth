import type { UsersStore } from "../db/users.ts";
import { ACCESS_TOKEN_TTL_SECS, signAccessToken, type SigningKeyStore } from "../keys.ts";
import { parsePublicIssuerUrl, resolveIssuerUrl } from "../public-issuer.ts";
import { tokenEmailEnabled } from "../token-properties.ts";
import { devModeEnabled } from "./mode.ts";

export type DevTokenDeps = {
  keys: SigningKeyStore;
  users: Pick<UsersStore, "getOrCreateUser">;
  allowedClients: string[];
  /** Optional AUTH_ALLOWED_AUDIENCES restriction (empty = audience must be omitted or match client_id). */
  allowedAudiences?: string[];
  /** Identity provider label stored on the user row (matches password flow). */
  provider?: string;
};

function json(status: number, body: unknown, requestId: string): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      Pragma: "no-cache",
      "X-Request-ID": requestId,
    },
  });
}

export type DevTokenHandler = (request: Request, requestId: string) => Promise<Response>;

/**
 * Returns the `/dev/token` handler, or `null` unless `AUTH_DEV_MODE=true`.
 */
export function createDevTokenHandler(
  env: Record<string, string | undefined>,
  deps: DevTokenDeps,
): DevTokenHandler | null {
  if (!devModeEnabled(env)) return null;
  parsePublicIssuerUrl(env);
  return (request, requestId) => handleDevToken(request, requestId, deps, env);
}

/**
 * Dev-only: mint a standard OAuth 2.0 JWT access token for an email without
 * walking the browser login flow. Uses `getOrCreateUser` so fixture emails
 * stay stable across runs.
 */
export async function handleDevToken(
  request: Request,
  requestId: string,
  deps: DevTokenDeps,
  env: Record<string, string | undefined> = process.env,
): Promise<Response> {
  if (request.method !== "POST") {
    return json(
      405,
      {
        error: {
          type: "invalid_request_error",
          code: "METHOD_NOT_ALLOWED",
          message: "POST only",
          request_id: requestId,
          details: null,
        },
      },
      requestId,
    );
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return json(
      400,
      {
        error: {
          type: "invalid_request_error",
          code: "INVALID_REQUEST",
          message: "Invalid JSON body",
          request_id: requestId,
          details: null,
        },
      },
      requestId,
    );
  }

  const email =
    typeof body === "object" &&
    body !== null &&
    "email" in body &&
    typeof (body as { email: unknown }).email === "string"
      ? (body as { email: string }).email.trim().toLowerCase()
      : "";
  const clientIdRaw =
    typeof body === "object" &&
    body !== null &&
    "client_id" in body &&
    typeof (body as { client_id: unknown }).client_id === "string"
      ? (body as { client_id: string }).client_id.trim()
      : (deps.allowedClients[0] ?? "plat5");
  const audienceField =
    typeof body === "object" &&
    body !== null &&
    "audience" in body &&
    typeof (body as { audience: unknown }).audience === "string"
      ? (body as { audience: string }).audience.trim()
      : "";
  const audienceRaw = audienceField || clientIdRaw;

  if (!email || !email.includes("@")) {
    return json(
      422,
      {
        error: {
          type: "invalid_request_error",
          code: "VALIDATION_ERROR",
          message: "email is required",
          request_id: requestId,
          details: null,
        },
      },
      requestId,
    );
  }

  if (!deps.allowedClients.includes(clientIdRaw)) {
    const allowedHint =
      deps.allowedClients.length > 0
        ? ` (allowed: ${deps.allowedClients.join(", ")})`
        : "";
    return json(
      422,
      {
        error: {
          type: "invalid_request_error",
          code: "VALIDATION_ERROR",
          message: `client_id not allowed: ${clientIdRaw}${allowedHint}`,
          request_id: requestId,
          details: null,
        },
      },
      requestId,
    );
  }

  const allowedAudiences = deps.allowedAudiences ?? [];
  if (allowedAudiences.length === 0) {
    if (audienceRaw !== clientIdRaw) {
      return json(
        422,
        {
          error: {
            type: "invalid_request_error",
            code: "VALIDATION_ERROR",
            message: `audience not allowed: ${audienceRaw} (must match client_id ${clientIdRaw} when AUTH_ALLOWED_AUDIENCES is empty)`,
            request_id: requestId,
            details: null,
          },
        },
        requestId,
      );
    }
  } else if (!allowedAudiences.includes(audienceRaw)) {
    return json(
      422,
      {
        error: {
          type: "invalid_request_error",
          code: "VALIDATION_ERROR",
          message: `audience not allowed: ${audienceRaw} (allowed: ${allowedAudiences.join(", ")})`,
          request_id: requestId,
          details: null,
        },
      },
      requestId,
    );
  }

  const provider = deps.provider ?? "password";
  const userId = await deps.users.getOrCreateUser(provider, email);
  const key = await deps.keys.getActiveKey();
  const parsedIssuer = parsePublicIssuerUrl(env);
  const issuer = resolveIssuerUrl(request, parsedIssuer);

  const accessToken = await signAccessToken({
    key,
    issuer,
    subject: userId,
    audience: audienceRaw,
    email: tokenEmailEnabled(env) ? email : undefined,
    ttlSeconds: ACCESS_TOKEN_TTL_SECS,
  });

  return json(
    200,
    {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: ACCESS_TOKEN_TTL_SECS,
      user_id: userId,
    },
    requestId,
  );
}
