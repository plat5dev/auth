import { ConfigError } from "./errors.ts";

/**
 * Parses and validates comma-separated `AUTH_ALLOWED_ORIGINS`.
 * Each entry must be a bare `http://` or `https://` origin without path, query, fragment, or userinfo.
 */
export function parseAllowedOrigins(raw: string | undefined): string[] {
  if (!raw) return [];
  const entries = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  return entries.map((entry) => {
    if (entry.includes("#") || entry.includes("?")) {
      throw new ConfigError(
        `Invalid AUTH_ALLOWED_ORIGINS entry ${JSON.stringify(entry)}: must be a bare http:// or https:// origin without path, query, or fragment`,
      );
    }
    let parsed: URL;
    try {
      parsed = new URL(entry);
    } catch {
      throw new ConfigError(
        `Invalid AUTH_ALLOWED_ORIGINS entry ${JSON.stringify(entry)}: must be a valid http:// or https:// origin`,
      );
    }
    if (
      (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      !parsed.host ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.pathname !== "/" ||
      entry.endsWith("/")
    ) {
      throw new ConfigError(
        `Invalid AUTH_ALLOWED_ORIGINS entry ${JSON.stringify(entry)}: must be a bare http:// or https:// origin (e.g. https://app.example.com)`,
      );
    }
    return parsed.origin;
  });
}

export function createCorsHeaders(allowedOrigins: string[]) {
  return function getCorsHeaders(request: Request): Record<string, string> {
    const origin = request.headers.get("origin");
    if (origin && allowedOrigins.includes(origin)) {
      return {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, Authorization",
        "Access-Control-Max-Age": "86400",
        Vary: "Origin",
      };
    }
    return {};
  };
}
