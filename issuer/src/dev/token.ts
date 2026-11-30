import { SignJWT } from "jose";
import { signingKeys } from "@openauthjs/openauth/keys";
import type { StorageAdapter } from "@openauthjs/openauth/storage/storage";
import type { UsersStore } from "../db/users.ts";
import { devModeEnabled } from "./mode.ts";
import { formatPublicIssuerUrl, parsePublicIssuerUrl } from "../public-issuer.ts";
import { tokenProperties } from "../token-properties.ts";

const ACCESS_TTL_SECS = 60 * 60;

export type DevTokenDeps = {
  storage: StorageAdapter;
  users: Pick<UsersStore, "getOrCreateUser">;
  allowedClients: string[];
  /** Optional AUTH_ALLOWED_AUDIENCES restriction (empty = unrestricted). */
  allowedAudiences?: string[];
  /** Identity provider label stored on the user row (matches password flow). */
  provider?: string;
};

async function resolveSubject(
  type: string,
  properties: Record<string, unknown>,
): Promise<string> {
  const jsonString = JSON.stringify(properties);
  const data = new TextEncoder().encode(jsonString);
  const hashBuffer = await crypto.subtle.digest("SHA-1", data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const hashHex = hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
  return `${type}:${hashHex.slice(0, 16)}`;
}

function issuerFromRequest(
  request: Request,
  env: Record<string, string | undefined> = process.env,
): string {
  const parsed = parsePublicIssuerUrl(env);
  if (parsed) return formatPublicIssuerUrl(parsed);
  return new URL(request.url).origin;
}

function json(
  status: number,
  body: unknown,
  requestId: string,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "X-Request-ID": requestId,
    },
  });
}

export type DevTokenHandler = (
  request: Request,
  requestId: string,
) => Promise<Response>;

/**
 * Returns the `/dev/token` handler, or `null` unless `AUTH_DEV_MODE=true`
 * (route not registered; requests fall through to OpenAuth → 404).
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
 * Dev-only: mint an access token for an email without the OAuth login flow.
 * getOrCreateUser so fixture emails stay stable across runs.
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
  const audienceRaw =
    typeof body === "object" &&
    body !== null &&
    "audience" in body &&
    typeof (body as { audience: unknown }).audience === "string"
      ? (body as { audience: string }).audience.trim()
      : clientIdRaw;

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
  if (allowedAudiences.length > 0 && !allowedAudiences.includes(audienceRaw)) {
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
  const properties = tokenProperties(userId, email, env);
  const subject = await resolveSubject("user", properties);
  const keys = await signingKeys(deps.storage);
  const key = keys.find((k) => !k.expired) ?? keys[0];
  if (!key) {
    return json(
      500,
      {
        error: {
          type: "api_error",
          code: "INTERNAL_ERROR",
          message: "No signing key available",
          request_id: requestId,
          details: null,
        },
      },
      requestId,
    );
  }

  const now = Math.floor(Date.now() / 1000);
  const accessToken = await new SignJWT({
    mode: "access",
    type: "user",
    properties,
    aud: audienceRaw,
    iss: issuerFromRequest(request, env),
    sub: subject,
  })
    .setExpirationTime(now + ACCESS_TTL_SECS)
    .setProtectedHeader({
      alg: key.alg,
      kid: key.id,
      typ: "JWT",
    })
    .sign(key.private);

  return json(
    200,
    {
      access_token: accessToken,
      token_type: "Bearer",
      expires_in: ACCESS_TTL_SECS,
      user_id: userId,
    },
    requestId,
  );
}
