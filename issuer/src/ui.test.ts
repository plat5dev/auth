import { describe, expect, test } from "bun:test";
import { buildHtmlSecurityHeaders, isCrossOriginPost } from "./ui.ts";

describe("buildHtmlSecurityHeaders", () => {
  test("uses same-origin Referrer-Policy so same-origin form POSTs send a real Origin", () => {
    const headers = buildHtmlSecurityHeaders();
    expect(headers["Referrer-Policy"]).toBe("same-origin");
    expect(headers["X-Frame-Options"]).toBe("DENY");
    expect(headers["X-Content-Type-Options"]).toBe("nosniff");
    expect(headers["Content-Security-Policy"]).toContain("form-action 'self';");
  });
});

describe("isCrossOriginPost", () => {
  const publicIssuer = new URL("https://auth.example.com");

  test("trusts Sec-Fetch-Site: same-origin even when Origin is null (e.g. proxy-enforced no-referrer)", () => {
    const req = new Request("http://127.0.0.1:5000/login", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "same-origin",
        Origin: "null",
      },
    });
    expect(isCrossOriginPost(req, publicIssuer)).toBe(false);
  });

  test("trusts Sec-Fetch-Site: none", () => {
    const req = new Request("http://127.0.0.1:5000/login", {
      method: "POST",
      headers: {
        "Sec-Fetch-Site": "none",
      },
    });
    expect(isCrossOriginPost(req, publicIssuer)).toBe(false);
  });

  test("rejects Sec-Fetch-Site: cross-site and same-site", () => {
    for (const site of ["cross-site", "same-site", "unknown"]) {
      const req = new Request("http://127.0.0.1:5000/login", {
        method: "POST",
        headers: {
          "Sec-Fetch-Site": site,
          Origin: "https://auth.example.com",
        },
      });
      expect(isCrossOriginPost(req, publicIssuer)).toBe(true);
    }
  });

  test("falls back to Origin when Sec-Fetch-Site is absent", () => {
    const matching = new Request("http://127.0.0.1:5000/login", {
      method: "POST",
      headers: { Origin: "https://auth.example.com" },
    });
    expect(isCrossOriginPost(matching, publicIssuer)).toBe(false);

    const requestOrigin = new Request("http://127.0.0.1:5000/login", {
      method: "POST",
      headers: { Origin: "http://127.0.0.1:5000" },
    });
    expect(isCrossOriginPost(requestOrigin, publicIssuer)).toBe(false);

    const nullOrigin = new Request("http://127.0.0.1:5000/login", {
      method: "POST",
      headers: { Origin: "null" },
    });
    expect(isCrossOriginPost(nullOrigin, publicIssuer)).toBe(true);

    const evilOrigin = new Request("http://127.0.0.1:5000/login", {
      method: "POST",
      headers: { Origin: "https://evil.example" },
    });
    expect(isCrossOriginPost(evilOrigin, publicIssuer)).toBe(true);
  });

  test("allows requests without Sec-Fetch-Site or Origin (non-browser clients)", () => {
    const req = new Request("http://127.0.0.1:5000/login", { method: "POST" });
    expect(isCrossOriginPost(req, publicIssuer)).toBe(false);
  });
});
