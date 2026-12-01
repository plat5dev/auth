import { createHash, randomBytes, randomInt, timingSafeEqual } from "node:crypto";

export const MIN_PASSWORD_LENGTH = 8;
export const MAX_PASSWORD_LENGTH = 512;

/** Hash a password with Bun's native Argon2id implementation. */
export async function hashPassword(password: string): Promise<string> {
  return Bun.password.hash(password, { algorithm: "argon2id" });
}

/** Verify a password against an Argon2id hash. */
export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  try {
    return await Bun.password.verify(password, hash);
  } catch {
    return false;
  }
}

/** Cryptographically random base64url token. */
export function randomToken(byteLength = 32): string {
  return randomBytes(byteLength).toString("base64url");
}

/** Lowercase hex SHA-256 digest of a UTF-8 string. */
export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

/** Cryptographically random 6-digit numeric verification code ("000000"–"999999"). */
export function generateSixDigitCode(): string {
  return randomInt(0, 1_000_000).toString().padStart(6, "0");
}

/** Constant-time string comparison via SHA-256 digests so lengths never leak. */
export function constantTimeEqual(a: string, b: string): boolean {
  const ha = createHash("sha256").update(a, "utf8").digest();
  const hb = createHash("sha256").update(b, "utf8").digest();
  return timingSafeEqual(ha, hb);
}

const PKCE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;
const PKCE_VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;

/** Validate an S256 PKCE code_challenge (43 base64url characters, RFC 7636). */
export function isValidPkceChallenge(challenge: string): boolean {
  return PKCE_CHALLENGE_RE.test(challenge);
}

/** Verify a PKCE S256 code_verifier against its stored code_challenge (RFC 7636). */
export function verifyPkceS256(verifier: string, challenge: string): boolean {
  if (!PKCE_VERIFIER_RE.test(verifier)) return false;
  if (!PKCE_CHALLENGE_RE.test(challenge)) return false;
  const computed = createHash("sha256").update(verifier, "ascii").digest("base64url");
  return constantTimeEqual(computed, challenge);
}
