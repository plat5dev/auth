import { describe, expect, test } from "bun:test";

import { createCorsHeaders, parseAllowedOrigins } from "./cors.ts";
import { ConfigError } from "./errors.ts";

describe("parseAllowedOrigins", () => {
  test("parses empty or valid http(s) origins", () => {
    expect(parseAllowedOrigins(undefined)).toEqual([]);
    expect(parseAllowedOrigins("")).toEqual([]);
    expect(parseAllowedOrigins("   ")).toEqual([]);
    expect(
      parseAllowedOrigins("https://app.example.com, http://localhost:5173 , https://a.test:8443"),
    ).toEqual(["https://app.example.com", "http://localhost:5173", "https://a.test:8443"]);
  });

  test("rejects invalid origins, paths, trailing slashes, queries, fragments, credentials, and non-http schemes", () => {
    for (const bad of [
      "not-a-url",
      "app.example.com",
      "ftp://app.example.com",
      "javascript:alert(1)",
      "https://app.example.com/",
      "https://app.example.com/path",
      "https://app.example.com?foo=1",
      "https://app.example.com#frag",
      "https://user:pass@app.example.com",
      "*",
    ]) {
      expect(() => parseAllowedOrigins(bad)).toThrow(ConfigError);
    }
  });
});

describe("createCorsHeaders", () => {
  test("returns CORS headers only for allowed origins", () => {
    const getCors = createCorsHeaders(["https://app.example.com"]);
    const allowed = getCors(
      new Request("https://auth.example.com/token", {
        headers: { Origin: "https://app.example.com" },
      }),
    );
    expect(allowed["Access-Control-Allow-Origin"]).toBe("https://app.example.com");
    expect(allowed.Vary).toBe("Origin");

    const denied = getCors(
      new Request("https://auth.example.com/token", {
        headers: { Origin: "https://evil.example" },
      }),
    );
    expect(denied).toEqual({});
  });
});
