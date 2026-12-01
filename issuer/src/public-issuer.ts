/**
 * Parses `PUBLIC_ISSUER_URL` so JWT `iss` and RFC 8414 authorization server
 * metadata stay pinned to the public origin relying parties use as `AUTH_ISSUER`.
 */
export function parsePublicIssuerUrl(
  env: Record<string, string | undefined> = process.env,
): URL | null {
  const raw = env.PUBLIC_ISSUER_URL?.trim();
  if (!raw) return null;

  let publicUrl: URL;
  try {
    publicUrl = new URL(raw);
  } catch {
    throw new Error(
      `Invalid PUBLIC_ISSUER_URL ${JSON.stringify(raw)}: want an http:// or https:// URL`,
    );
  }
  if (
    (publicUrl.protocol !== "http:" && publicUrl.protocol !== "https:") ||
    !publicUrl.host ||
    publicUrl.username !== "" ||
    publicUrl.password !== "" ||
    publicUrl.pathname !== "/" ||
    publicUrl.search !== "" ||
    publicUrl.hash !== "" ||
    raw.includes("?") ||
    raw.includes("#")
  ) {
    throw new Error(
      `Invalid PUBLIC_ISSUER_URL ${JSON.stringify(raw)}: want a bare http:// or https:// origin without path, query, or fragment`,
    );
  }
  return publicUrl;
}

export function formatPublicIssuerUrl(url: URL): string {
  return url.href.replace(/\/+$/, "");
}

/**
 * Resolves the issuer base URL for a request: pinned `PUBLIC_ISSUER_URL` when
 * configured, otherwise the incoming request's origin.
 */
export function resolveIssuerUrl(
  request: Request,
  parsed: URL | null | undefined = undefined,
): string {
  const publicUrl =
    parsed === undefined ? parsePublicIssuerUrl(process.env) : parsed;
  if (publicUrl) return formatPublicIssuerUrl(publicUrl);
  return new URL(request.url).origin;
}
