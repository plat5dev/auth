import { ConfigError } from "../errors.ts";

/**
 * `AUTH_DEV_MODE` gates every dev-only convenience in the issuer:
 * - `POST /dev/token` (mints a valid token for any email)
 * - logging one-time login codes when SMTP is not fully configured
 *
 * Unset/empty or `"false"` = off; `"true"` = on; any other value refuses boot.
 */
export function parseStrictBool(
  name: string,
  env: Record<string, string | undefined> = process.env,
): boolean {
  const raw = env[name]?.trim();
  if (!raw || raw === "false") return false;
  if (raw === "true") return true;
  throw new ConfigError(
    `Invalid ${name} ${JSON.stringify(raw)}: must be "true" or "false"`,
  );
}

export function devModeEnabled(
  env: Record<string, string | undefined> = process.env,
): boolean {
  return parseStrictBool("AUTH_DEV_MODE", env);
}

const DEV_MODE_ON =
  "AUTH_DEV_MODE=true: POST /dev/token is enabled and login codes are logged when SMTP is incomplete (anyone can sign in as anyone; never enable in production)";

type DevModeLog = {
  info(message: string): void;
  warn(message: string): void;
};

/** One startup line: warn when dev mode is on; fail fast on invalid values. */
export function logDevModeStartup(
  env: Record<string, string | undefined>,
  log: DevModeLog,
): void {
  if (devModeEnabled(env)) {
    log.warn(DEV_MODE_ON);
  }
}
