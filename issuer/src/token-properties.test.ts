import { describe, expect, test } from "bun:test";
import { ConfigError } from "./errors.ts";
import { tokenEmailEnabled } from "./token-properties.ts";

describe("tokenEmailEnabled", () => {
  test("off by default or empty/false", () => {
    expect(tokenEmailEnabled({})).toBe(false);
    expect(tokenEmailEnabled({ AUTH_TOKEN_EMAIL: "" })).toBe(false);
    expect(tokenEmailEnabled({ AUTH_TOKEN_EMAIL: "false" })).toBe(false);
  });

  test("enabled only with exact true and rejects invalid booleans", () => {
    expect(tokenEmailEnabled({ AUTH_TOKEN_EMAIL: "true" })).toBe(true);
    for (const value of ["1", "TRUE", "True", "yes"]) {
      expect(() => tokenEmailEnabled({ AUTH_TOKEN_EMAIL: value })).toThrow(ConfigError);
    }
  });
});
