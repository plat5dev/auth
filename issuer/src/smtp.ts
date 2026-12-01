import nodemailer from "nodemailer";
import { parseStrictBool } from "./dev/mode.ts";
import { ConfigError } from "./errors.ts";
import { logger } from "./logger.ts";


let smtpTransporter: nodemailer.Transporter | undefined;

/**
 * Fail fast when SMTP_HOST is unreachable. Nodemailer's defaults (2 min connect,
 * 30 s greeting, 10 min socket) leave the sign-in request hanging.
 */
export const SMTP_CONNECTION_TIMEOUT_MS = 10_000;
export const SMTP_GREETING_TIMEOUT_MS = 10_000;
export const SMTP_SOCKET_TIMEOUT_MS = 30_000;

export function parseSmtpPort(raw: string | undefined): number {
  const trimmed = raw?.trim();
  if (!trimmed) {
    return 587;
  }
  const port = Number(trimmed);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new ConfigError("SMTP_PORT must be a valid port number");
  }
  return port;
}

export function smtpConfigured(
  env: Record<string, string | undefined> = process.env,
): boolean {
  return Boolean(
    env.SMTP_HOST?.trim() &&
      env.SMTP_USER?.trim() &&
      env.SMTP_PASS &&
      env.SMTP_FROM?.trim(),
  );
}

/** Fail fast at boot when SMTP is invalid or missing in non-dev self-service mode. */
export function validateSmtpStartup(
  devMode: boolean,
  disableSignup: boolean,
  env: Record<string, string | undefined> = process.env,
): void {
  parseSmtpPort(env.SMTP_PORT);
  parseStrictBool("SMTP_TLS_INSECURE", env);
  if (!devMode && !disableSignup && !smtpConfigured(env)) {
    throw new ConfigError(
      "SMTP_HOST, SMTP_USER, SMTP_PASS, and SMTP_FROM must be set unless AUTH_DEV_MODE=true or AUTH_DISABLE_SIGNUP=true",
    );
  }
}

export function buildSmtpTransportOptions(
  env: Record<string, string | undefined> = process.env,
) {
  const host = env.SMTP_HOST?.trim();
  const port = parseSmtpPort(env.SMTP_PORT);
  const user = env.SMTP_USER?.trim();
  const pass = env.SMTP_PASS;

  if (!host) {
    throw new ConfigError("SMTP_HOST must be set to send email codes");
  }
  if (!user || !pass) {
    throw new ConfigError("SMTP_USER and SMTP_PASS must be set to send email codes");
  }

  const tlsInsecure = parseStrictBool("SMTP_TLS_INSECURE", env);

  return {
    host,
    port,
    secure: port === 465,
    ...(port !== 465 ? { requireTLS: !tlsInsecure } : {}),
    connectionTimeout: SMTP_CONNECTION_TIMEOUT_MS,
    greetingTimeout: SMTP_GREETING_TIMEOUT_MS,
    socketTimeout: SMTP_SOCKET_TIMEOUT_MS,
    auth: {
      user,
      pass,
    },
    tls: {
      rejectUnauthorized: !tlsInsecure,
    },
  };
}

export function getSmtpTransporter() {
  if (smtpTransporter) {
    return smtpTransporter;
  }

  const options = buildSmtpTransportOptions(process.env);
  smtpTransporter = nodemailer.createTransport(options);

  logger.info("SMTP transport configured", { host: options.host, port: options.port });
  return smtpTransporter;
}

export function getSmtpFrom(
  env: Record<string, string | undefined> = process.env,
): string {
  const raw = env.SMTP_FROM?.trim();
  if (!raw) {
    throw new ConfigError("SMTP_FROM must be set to send email codes");
  }
  return raw;
}
