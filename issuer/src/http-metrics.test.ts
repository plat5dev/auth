import { describe, expect, test } from "bun:test";
import { normalizeRoute } from "./http-metrics.ts";

describe("normalizeRoute", () => {
  test("keeps served OAuth, UI, and static paths", () => {
    expect(normalizeRoute("/authorize")).toBe("/authorize");
    expect(normalizeRoute("/login")).toBe("/login");
    expect(normalizeRoute("/register")).toBe("/register");
    expect(normalizeRoute("/register/verify")).toBe("/register/verify");
    expect(normalizeRoute("/reset")).toBe("/reset");
    expect(normalizeRoute("/reset/verify")).toBe("/reset/verify");
    expect(normalizeRoute("/token")).toBe("/token");
    expect(normalizeRoute("/dev/token")).toBe("/dev/token");
    expect(normalizeRoute("/static/wordmark.svg")).toBe("/static/wordmark.svg");
    expect(normalizeRoute("/static/inter-latin.woff2")).toBe("/static/inter-latin.woff2");
    expect(normalizeRoute("/.well-known/jwks.json")).toBe("/.well-known/jwks.json");
    expect(normalizeRoute("/.well-known/oauth-authorization-server")).toBe(
      "/.well-known/oauth-authorization-server",
    );
    expect(normalizeRoute("/invite/abcdefghijklmnop123456")).toBe("/invite/{token}");
  });

  test("collapses unknown paths including scanners and other well-known suffixes", () => {
    expect(normalizeRoute("/.aws_credentials")).toBe("unmatched");
    expect(normalizeRoute("/.well-known/openid-configuration")).toBe("unmatched");
    expect(normalizeRoute("/userinfo")).toBe("unmatched");
    expect(normalizeRoute("/revoke")).toBe("unmatched");
    expect(normalizeRoute("/callback")).toBe("unmatched");
    expect(normalizeRoute("/@fs/proc/self/environ")).toBe("unmatched");
    expect(normalizeRoute("/")).toBe("unmatched");
  });
});
