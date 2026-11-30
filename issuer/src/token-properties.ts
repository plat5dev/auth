import { parseStrictBool } from "./dev/mode.ts";

/**
 * Whether access tokens include the top-level `email` claim (`AUTH_TOKEN_EMAIL=true`).
 * Used for operator issuers whose relying party logs the actor's email; off by default
 * for customer issuers.
 */
export function tokenEmailEnabled(
  env: Record<string, string | undefined> = process.env,
): boolean {
  return parseStrictBool("AUTH_TOKEN_EMAIL", env);
}
