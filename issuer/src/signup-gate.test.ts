import { describe, expect, test } from "bun:test";
import { authorizeStartLocation } from "./authorize-start.ts";
import { ConfigError } from "./errors.ts";
import { isRegisterPath, signupDisabled, signupDisabledResponse } from "./signup-gate.ts";

describe("signup gate (AUTH_DISABLE_SIGNUP)", () => {
  test("strictly parses true/false and rejects invalid values", () => {
    expect(signupDisabled({})).toBe(false);
    expect(signupDisabled({ AUTH_DISABLE_SIGNUP: "" })).toBe(false);
    expect(signupDisabled({ AUTH_DISABLE_SIGNUP: "false" })).toBe(false);
    expect(signupDisabled({ AUTH_DISABLE_SIGNUP: "true" })).toBe(true);
    expect(() => signupDisabled({ AUTH_DISABLE_SIGNUP: "1" })).toThrow(ConfigError);
  });

  test("matches provider register paths only", () => {
    expect(isRegisterPath("/password/register")).toBe(true);
    expect(isRegisterPath("/password/register/confirm")).toBe(true);
    expect(isRegisterPath("/password/authorize")).toBe(false);
    expect(isRegisterPath("/invite/abc123")).toBe(false);
  });

  test("authorizeStartLocation ignores prompt=create when disableSignup is true", () => {
    const req = new Request("https://auth.example.com/authorize?client_id=plat5&prompt=create");
    expect(authorizeStartLocation(req, "/password/authorize", { disableSignup: true })).toBe(
      "/password/authorize",
    );
  });

  test("returns 403 HTML by default and JSON when Accept: application/json", async () => {
    const htmlRes = signupDisabledResponse(
      new Request("https://auth.example.com/password/register"),
      "FamJam",
      "req-1",
    );
    expect(htmlRes.status).toBe(403);
    expect(htmlRes.headers.get("Content-Type")).toContain("text/html");
    expect(await htmlRes.text()).toContain("Sign-ups are closed");

    const jsonRes = signupDisabledResponse(
      new Request("https://auth.example.com/password/register", {
        headers: { Accept: "application/json" },
      }),
      "FamJam",
      "req-2",
    );
    expect(jsonRes.status).toBe(403);
    const body = (await jsonRes.json()) as { error: { code: string } };
    expect(body.error.code).toBe("SIGNUP_DISABLED");
  });
});
