import { describe, expect, test } from "bun:test";
import { decodeJwt } from "jose";

import { ClientRegistry } from "../clients.ts";
import { MemorySigningKeyStore } from "../keys.ts";
import { devModeEnabled } from "./mode.ts";
import { createDevTokenHandler, type DevTokenDeps } from "./token.ts";

const USER_ID = "01TESTUSERID00000000000000";

function deps(clients?: ClientRegistry): DevTokenDeps {
  return {
    keys: new MemorySigningKeyStore(),
    users: { getOrCreateUser: async () => USER_ID },
    clients: clients ?? ClientRegistry.fromSingle({ id: "plat5", redirectUris: [], audiences: [] }),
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

  test("honors injected env AUTH_TOKEN_EMAIL and enforces per-client audiences", async () => {
    const handler = createDevTokenHandler(
      { AUTH_DEV_MODE: "true", AUTH_TOKEN_EMAIL: "true" },
      deps(ClientRegistry.fromSingle({ id: "plat5", redirectUris: [], audiences: ["plat5-api"] })),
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

  test("defaults client_id to the first allowed client when omitted and isolates per-client audiences", async () => {
    const multi = ClientRegistry.fromList([
      { id: "operator-console", redirectUris: [], audiences: ["operator-api"] },
      { id: "cli", redirectUris: [], audiences: [] },
    ]);
    const handler = createDevTokenHandler({ AUTH_DEV_MODE: "true" }, deps(multi));

    // Default client is operator-console, which requires operator-api audience.
    const defaultWithAud = await handler!(
      new Request("http://127.0.0.1:5000/dev/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "e2e-a@plat5.test", audience: "operator-api" }),
      }),
      "req-3",
    );
    expect(defaultWithAud.status).toBe(200);
    const body = (await defaultWithAud.json()) as { access_token: string };
    expect(decodeJwt(body.access_token).aud).toBe("operator-api");

    // Cross-client audience: cli cannot mint operator-api!
    const crossAud = await handler!(
      new Request("http://127.0.0.1:5000/dev/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "e2e-a@plat5.test",
          client_id: "cli",
          audience: "operator-api",
        }),
      }),
      "req-cross-aud",
    );
    expect(crossAud.status).toBe(422);

    // cli can mint its own default audience ("cli").
    const cliOwn = await handler!(
      new Request("http://127.0.0.1:5000/dev/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "e2e-a@plat5.test", client_id: "cli" }),
      }),
      "req-cli-own",
    );
    expect(cliOwn.status).toBe(200);
    expect(decodeJwt(((await cliOwn.json()) as { access_token: string }).access_token).aud).toBe(
      "cli",
    );
  });

  test("lists allowed client_ids in 422 when client_id is not allowed", async () => {
    const multi = ClientRegistry.fromList([
      { id: "operator-console", redirectUris: [], audiences: [] },
      { id: "cli", redirectUris: [], audiences: [] },
    ]);
    const handler = createDevTokenHandler({ AUTH_DEV_MODE: "true" }, deps(multi));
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

  test("restricts arbitrary audience when client audiences is empty and sets no-store headers", async () => {
    const handler = createDevTokenHandler({ AUTH_DEV_MODE: "true" }, deps());
    expect(handler).not.toBeNull();

    // Audience differing from client_id is rejected when client audiences is empty.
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
