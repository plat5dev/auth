import { createHash } from "node:crypto";
import { describe, expect, test } from "bun:test";
import {
  constantTimeEqual,
  generateSixDigitCode,
  hashPassword,
  isValidPkceChallenge,
  randomToken,
  sha256Hex,
  verifyPassword,
  verifyPkceS256,
} from "./crypto.ts";

describe("crypto helpers", () => {
  test("hashPassword and verifyPassword round-trip and reject wrong/malformed hashes", async () => {
    const hash = await hashPassword("correct-horse-battery");
    expect(await verifyPassword("correct-horse-battery", hash)).toBe(true);
    expect(await verifyPassword("wrong-password", hash)).toBe(false);
    expect(await verifyPassword("anything", "not-a-valid-argon2-hash")).toBe(false);
  });

  test("constantTimeEqual compares strings of equal and differing lengths", () => {
    expect(constantTimeEqual("abc123", "abc123")).toBe(true);
    expect(constantTimeEqual("abc123", "abc124")).toBe(false);
    expect(constantTimeEqual("short", "much-longer-string")).toBe(false);
    expect(constantTimeEqual("", "")).toBe(true);
  });

  test("generateSixDigitCode produces 6 ASCII digits", () => {
    for (let i = 0; i < 20; i++) {
      expect(generateSixDigitCode()).toMatch(/^[0-9]{6}$/);
    }
  });

  test("isValidPkceChallenge enforces 43-char base64url format", () => {
    const valid = createHash("sha256").update("a".repeat(43), "ascii").digest("base64url");
    expect(isValidPkceChallenge(valid)).toBe(true);
    expect(isValidPkceChallenge(valid.slice(0, 42))).toBe(false);
    expect(isValidPkceChallenge(`${valid}a`)).toBe(false);
    expect(isValidPkceChallenge(`${valid.slice(0, 42)}=`)).toBe(false);
    expect(isValidPkceChallenge(`${valid.slice(0, 42)}+`)).toBe(false);
    expect(isValidPkceChallenge(`${valid.slice(0, 42)}/`)).toBe(false);
  });

  test("verifyPkceS256 enforces RFC 7636 verifier charset and length", () => {
    const verifier = `${randomToken(32)}-._~`;
    const challenge = createHash("sha256").update(verifier, "ascii").digest("base64url");
    expect(verifyPkceS256(verifier, challenge)).toBe(true);
    expect(verifyPkceS256(`${verifier}x`, challenge)).toBe(false);

    // Too short (< 43 chars)
    const shortVerifier = "a".repeat(42);
    const shortChallenge = createHash("sha256").update(shortVerifier, "ascii").digest("base64url");
    expect(verifyPkceS256(shortVerifier, shortChallenge)).toBe(false);

    // Too long (> 128 chars)
    const longVerifier = "a".repeat(129);
    const longChallenge = createHash("sha256").update(longVerifier, "ascii").digest("base64url");
    expect(verifyPkceS256(longVerifier, longChallenge)).toBe(false);

    // Disallowed characters (spaces, plus, slash, non-ASCII) even with matching hash
    for (const badVerifier of [
      `${"a".repeat(42)} `,
      `${"a".repeat(42)}+`,
      `${"a".repeat(42)}/`,
      `${"a".repeat(42)}é`,
    ]) {
      const badChallenge = createHash("sha256").update(badVerifier, "ascii").digest("base64url");
      expect(verifyPkceS256(badVerifier, badChallenge)).toBe(false);
    }

    // Invalid challenge format rejected
    expect(verifyPkceS256(verifier, "too-short")).toBe(false);
  });

  test("sha256Hex returns lowercase 64-char hex digest", () => {
    expect(sha256Hex("hello")).toBe(
      "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
    );
  });
});
