import { describe, expect, test } from "bun:test";
import { decodeJwt } from "jose";

import { MemorySigningKeyStore } from "../keys.ts";
import { devModeEnabled } from "./mode.ts";
import { createDevTokenHandler, type DevTokenDeps } from "./token.ts";

const USER_ID = "01TESTUSERID00000000000000";

function deps(): DevTokenDeps {
  return {
    keys: new MemorySigningKeyStore(),
    users: { getOrCreateUser: async () => USER_ID },
    allowedClients: ["plat5"],
  };
}

function mintRequest() {
  return new Request("http://127.0.0.1:5000/dev/token", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "e2e-a@plat5.test" }),
  });
}

describe("AUTH_DEV_MODE gate on /dev/token", () => {
  test("unset: /dev/token is not registered", () => {
    expect(devModeEnabled({})).toBe(false);
    expect(createDevTokenHandler({}, deps())).toBeNull();
  });

  test("false or empty disables it; invalid values throw", () => {
    expect(createDevTokenHandler({ AUTH_DEV_MODE: "" }, deps())).toBeNull();
    expect(createDevTokenHandler({ AUTH_DEV_MODE: "false" }, deps())).toBeNull();
    for (const value of ["1", "TRUE", "True", "yes"]) {
      expect(() => createDevTokenHandler({ AUTH_DEV_MODE: value }, deps())).toThrow();
    }
  });

  test("honors injected env AUTH_TOKEN_EMAIL and enforces allowedAudiences", async () => {
    const handler = createDevTokenHandler(
      { AUTH_DEV_MODE: "true", AUTH_TOKEN_EMAIL: "true" },
      { ...deps(), allowedAudiences: ["plat5-api"] },
    );
    expect(handler).not.toBeNull();
    const bad = await handler!(mintRequest(), "req-aud-bad");
    expect(bad.status).toBe(422);
    const badBody = (await bad.json()) as { error: { type: string; details: unknown } };
    expect(badBody.error.type).toBe("invalid_request_error");
    expect(badBody.error.details).toBeNull();

    const goodReq = new Request("http://localhost:5000/dev/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "e2e-a@plat5.test", audience: "plat5-api" }),
    });
    const good = await handler!(goodReq, "req-aud-ok");
    expect(good.status).toBe(200);
    const goodBody = (await good.json()) as { access_token: string };
    const claims = decodeJwt(goodBody.access_token);
    expect(claims.aud).toBe("plat5-api");
    expect(claims.sub).toBe(USER_ID);
    expect(claims.email).toBe("e2e-a@plat5.test");
  });

  test("true: /dev/token mints an access token with standard sub claim", async () => {
    const handler = createDevTokenHandler({ AUTH_DEV_MODE: "true" }, deps());
    expect(handler).not.toBeNull();
    const res = await handler!(mintRequest(), "req-1");
    expect(res.status).toBe(200);
    const body = (await res.json()) as { access_token: string; user_id: string };
    expect(body.user_id).toBe(USER_ID);
    const claims = decodeJwt(body.access_token);
    expect(claims.aud).toBe("plat5");
    expect(claims.sub).toBe(USER_ID);
    expect(claims.email).toBeUndefined();
  });

  test("trims and validates PUBLIC_ISSUER_URL", async () => {
    const handler = createDevTokenHandler(
      { AUTH_DEV_MODE: "true", PUBLIC_ISSUER_URL: "  https://auth.example.com/  " },
      deps(),
    );
    const res = await handler!(mintRequest(), "req-2");
    expect(res.status).toBe(200);
    const body = (await res.json()) as { access_token: string };
    expect(decodeJwt(body.access_token).iss).toBe("https://auth.example.com");

    expect(() =>
      createDevTokenHandler(
        { AUTH_DEV_MODE: "true", PUBLIC_ISSUER_URL: "ftp://bad.example.com" },
        deps(),
      ),
    ).toThrow("Invalid PUBLIC_ISSUER_URL");
    expect(() =>
      createDevTokenHandler(
        { AUTH_DEV_MODE: "true", PUBLIC_ISSUER_URL: "not-a-url" },
        deps(),
      ),
    ).toThrow("Invalid PUBLIC_ISSUER_URL");
  });

  test("defaults client_id to the first allowed client when omitted", async () => {
    const handler = createDevTokenHandler(
      { AUTH_DEV_MODE: "true" },
      { ...deps(), allowedClients: ["operator-console", "cli"] },
    );
    const res = await handler!(mintRequest(), "req-3");
    expect(res.status).toBe(200);
    const body = (await res.json()) as { access_token: string };
    expect(decodeJwt(body.access_token).aud).toBe("operator-console");
  });

  test("lists allowed client_ids in 422 when client_id is not allowed", async () => {
    const handler = createDevTokenHandler(
      { AUTH_DEV_MODE: "true" },
      { ...deps(), allowedClients: ["operator-console", "cli"] },
    );
    const req = new Request("http://127.0.0.1:5000/dev/token", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "op@plat5.test", client_id: "plat5" }),
    });
    const res = await handler!(req, "req-4");
    expect(res.status).toBe(422);
    const body = (await res.json()) as { error: { message: string } };
    expect(body.error.message).toBe(
      "client_id not allowed: plat5 (allowed: operator-console, cli)",
    );
  });

  test("restricts arbitrary audience when AUTH_ALLOWED_AUDIENCES is empty and sets no-store headers", async () => {
    const handler = createDevTokenHandler({ AUTH_DEV_MODE: "true" }, deps());
    expect(handler).not.toBeNull();

    // Audience differing from client_id is rejected when allowedAudiences is empty.
    const badAud = await handler!(
      new Request("http://127.0.0.1:5000/dev/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "op@plat5.test", audience: "other-service" }),
      }),
      "req-empty-aud-bad",
    );
    expect(badAud.status).toBe(422);
    expect(badAud.headers.get("Cache-Control")).toBe("no-store");
    expect(badAud.headers.get("Pragma")).toBe("no-cache");

    // Audience matching client_id succeeds with no-store headers.
    const okAud = await handler!(
      new Request("http://127.0.0.1:5000/dev/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "op@plat5.test", audience: "plat5" }),
      }),
      "req-empty-aud-ok",
    );
    expect(okAud.status).toBe(200);
    expect(okAud.headers.get("Cache-Control")).toBe("no-store");
    expect(okAud.headers.get("Pragma")).toBe("no-cache");
  });
});
