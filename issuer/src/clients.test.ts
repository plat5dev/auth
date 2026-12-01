import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, test } from "bun:test";

import { loadClientsConfig } from "./clients.ts";
import { ConfigError } from "./errors.ts";

describe("loadClientsConfig", () => {
  test("flat env vars default to single plat5 client with empty redirects/audiences", () => {
    const reg = loadClientsConfig({});
    expect(reg.listIds()).toEqual(["plat5"]);
    expect(reg.get("plat5")).toEqual({ id: "plat5", redirectUris: [], audiences: [] });
  });

  test("flat env vars accept a single client with valid redirect URIs and audiences", () => {
    const reg = loadClientsConfig({
      AUTH_ALLOWED_CLIENTS: "console",
      AUTH_ALLOWED_REDIRECT_URIS:
        "https://app.example.com/callback, http://localhost:5173/callback?x=1",
      AUTH_ALLOWED_AUDIENCES: "https://api.example.com, console-api",
    });
    expect(reg.listIds()).toEqual(["console"]);
    expect(reg.checkAuthorize("console", "https://app.example.com/callback", "https://api.example.com").allowed).toBe(true);
    expect(reg.checkAuthorize("console", "https://app.example.com/callback", null).allowed).toBe(false);
    expect(reg.checkRefresh("console", "console-api")).toBe(true);
    expect(reg.checkRefresh("console", "other")).toBe(false);
  });

  test("flat env vars reject more than 1 client in AUTH_ALLOWED_CLIENTS", () => {
    expect(() =>
      loadClientsConfig({
        AUTH_ALLOWED_CLIENTS: "web, mobile",
        AUTH_ALLOWED_REDIRECT_URIS: "https://app.example.com/cb",
      }),
    ).toThrow(ConfigError);
    expect(() =>
      loadClientsConfig({
        AUTH_ALLOWED_CLIENTS: "web, mobile",
      }),
    ).toThrow("AUTH_CLIENTS_FILE");
  });

  test("flat env vars reject invalid redirect URIs and fragments", () => {
    for (const bad of [
      "not-a-url",
      "ftp://app.example.com/cb",
      "javascript:alert(1)",
      "https://app.example.com/cb#frag",
      "https://app.example.com/cb#",
    ]) {
      expect(() =>
        loadClientsConfig({ AUTH_ALLOWED_REDIRECT_URIS: bad }),
      ).toThrow(ConfigError);
    }
  });

  test("AUTH_CLIENTS_FILE is mutually exclusive with flat env vars", () => {
    const validJson = JSON.stringify([
      { id: "web", redirect_uris: ["https://web.example.com/cb"] },
    ]);
    const readFile = () => validJson;

    for (const conflict of [
      { AUTH_ALLOWED_CLIENTS: "plat5" },
      { AUTH_ALLOWED_REDIRECT_URIS: "https://web.example.com/cb" },
      { AUTH_ALLOWED_AUDIENCES: "api" },
    ]) {
      expect(() =>
        loadClientsConfig({ AUTH_CLIENTS_FILE: "/config/clients.json", ...conflict }, { readFile }),
      ).toThrow(ConfigError);
    }

    // Blank/whitespace flat env vars do not conflict with AUTH_CLIENTS_FILE.
    const reg = loadClientsConfig(
      {
        AUTH_CLIENTS_FILE: "/config/clients.json",
        AUTH_ALLOWED_CLIENTS: "   ",
        AUTH_ALLOWED_REDIRECT_URIS: "",
        AUTH_ALLOWED_AUDIENCES: "",
      },
      { readFile },
    );
    expect(reg.listIds()).toEqual(["web"]);
  });

  test("AUTH_CLIENTS_FILE loads multiple clients with isolated redirect_uris and audiences", () => {
    const reg = loadClientsConfig(
      { AUTH_CLIENTS_FILE: "/config/clients.json" },
      {
        readFile: () =>
          JSON.stringify([
            {
              id: "web",
              redirect_uris: ["https://web.example.com/callback"],
              audiences: ["https://api.example.com"],
            },
            {
              id: "admin",
              redirect_uris: ["https://admin.example.com/callback"],
            },
          ]),
      },
    );

    expect(reg.listIds()).toEqual(["web", "admin"]);

    // Own redirect + audience succeeds.
    expect(
      reg.checkAuthorize("web", "https://web.example.com/callback", "https://api.example.com")
        .allowed,
    ).toBe(true);
    expect(
      reg.checkAuthorize("admin", "https://admin.example.com/callback", null).allowed,
    ).toBe(true);
    expect(
      reg.checkAuthorize("admin", "https://admin.example.com/callback", "admin").allowed,
    ).toBe(true);

    // Cross-client redirect URI and audience are rejected!
    expect(
      reg.checkAuthorize("web", "https://admin.example.com/callback", "https://api.example.com")
        .allowed,
    ).toBe(false);
    expect(
      reg.checkAuthorize("admin", "https://web.example.com/callback", null).allowed,
    ).toBe(false);
    expect(
      reg.checkAuthorize("admin", "https://admin.example.com/callback", "https://api.example.com")
        .allowed,
    ).toBe(false);
    expect(
      reg.checkAuthorize("web", "https://web.example.com/callback", "web").allowed,
    ).toBe(false);
  });

  test("AUTH_CLIENTS_FILE fails closed on missing file, bad JSON, or invalid entries", () => {
    expect(() =>
      loadClientsConfig({ AUTH_CLIENTS_FILE: "/nonexistent/clients.json" }),
    ).toThrow(ConfigError);

    for (const raw of [
      "not json",
      "{}",
      "[]",
      "[null]",
      JSON.stringify([{ id: "", redirect_uris: [] }]),
      JSON.stringify([{ id: " web ", redirect_uris: [] }]),
      JSON.stringify([
        { id: "dup", redirect_uris: [] },
        { id: "dup", redirect_uris: [] },
      ]),
      JSON.stringify([{ id: "web" }]),
      JSON.stringify([{ id: "web", redirect_uris: ["https://web.example.com/cb#hash"] }]),
      JSON.stringify([{ id: "web", redirect_uris: ["ftp://web.example.com/cb"] }]),
      JSON.stringify([{ id: "web", redirect_uris: [], audiences: "api" }]),
      JSON.stringify([{ id: "web", redirect_uris: [], audiences: [""] }]),
    ]) {
      expect(() =>
        loadClientsConfig({ AUTH_CLIENTS_FILE: "/config/clients.json" }, { readFile: () => raw }),
      ).toThrow(ConfigError);
    }
  });

  test("AUTH_CLIENTS_FILE reads a real file from disk", () => {
    const dir = mkdtempSync(join(tmpdir(), "auth-clients-"));
    try {
      const path = join(dir, "clients.json");
      writeFileSync(
        path,
        JSON.stringify([{ id: "cli", redirect_uris: ["http://127.0.0.1:8080/cb"] }]),
      );
      const reg = loadClientsConfig({ AUTH_CLIENTS_FILE: path });
      expect(reg.listIds()).toEqual(["cli"]);
      expect(reg.checkAuthorize("cli", "http://127.0.0.1:8080/cb", null).allowed).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
