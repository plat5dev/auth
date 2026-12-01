import { afterEach, describe, expect, test } from "bun:test";

import { parsePublicIssuerUrl, resolveIssuerUrl } from "./public-issuer.ts";

const PUBLIC_ISSUER = "https://auth.example.com";
const CONTAINER_ORIGIN = "http://127.0.0.1:5000";

afterEach(() => {
  delete process.env.PUBLIC_ISSUER_URL;
});

describe("public-issuer", () => {
  test("falls back to request origin when PUBLIC_ISSUER_URL is unset or blank", () => {
    const request = new Request(`${CONTAINER_ORIGIN}/token`);
    expect(parsePublicIssuerUrl({})).toBeNull();
    expect(resolveIssuerUrl(request, null)).toBe(CONTAINER_ORIGIN);

    process.env.PUBLIC_ISSUER_URL = "   ";
    expect(parsePublicIssuerUrl()).toBeNull();
    expect(resolveIssuerUrl(request)).toBe(CONTAINER_ORIGIN);
  });

  test("pins issuer to PUBLIC_ISSUER_URL without trailing slash", () => {
    const parsed = parsePublicIssuerUrl({ PUBLIC_ISSUER_URL: `${PUBLIC_ISSUER}/` });
    expect(parsed).not.toBeNull();
    expect(resolveIssuerUrl(new Request(`${CONTAINER_ORIGIN}/token`), parsed)).toBe(PUBLIC_ISSUER);
  });

  test("throws on invalid URL, non-http(s) scheme, or path/query/hash/userinfo", () => {
    for (const bad of [
      "not-a-url",
      "auth.example.com",
      "ftp://auth.example.com",
      "javascript:alert(1)",
      "file:///etc/passwd",
      "https://auth.example.com/auth",
      "https://auth.example.com//",
      "https://auth.example.com?foo=bar",
      "https://auth.example.com?",
      "https://auth.example.com#frag",
      "https://auth.example.com#",
      "https://user:pass@auth.example.com",
    ]) {
      expect(() => parsePublicIssuerUrl({ PUBLIC_ISSUER_URL: bad })).toThrow(
        "Invalid PUBLIC_ISSUER_URL",
      );
    }
  });
});
