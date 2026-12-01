import { readFileSync } from "node:fs";
import { ConfigError } from "./errors.ts";

export interface OAuthClientConfig {
  id: string;
  redirectUris: string[];
  audiences: string[];
}

export interface AuthorizeDecision {
  clientAllowed: boolean;
  redirectAllowed: boolean;
  audienceAllowed: boolean;
  allowed: boolean;
}

export function validateRedirectUri(raw: unknown, source: string): string {
  if (typeof raw !== "string" || raw.length === 0 || raw.trim() !== raw) {
    throw new ConfigError(
      `Invalid redirect URI in ${source}: must be a non-empty http:// or https:// URL without surrounding whitespace`,
    );
  }
  if (raw.includes("#")) {
    throw new ConfigError(
      `Invalid redirect URI ${JSON.stringify(raw)} in ${source}: fragment (#) is not allowed per RFC 6749 §3.1.2`,
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new ConfigError(
      `Invalid redirect URI ${JSON.stringify(raw)} in ${source}: must be a valid http:// or https:// URL`,
    );
  }
  if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || !parsed.host) {
    throw new ConfigError(
      `Invalid redirect URI ${JSON.stringify(raw)} in ${source}: must use http:// or https:// scheme`,
    );
  }
  return raw;
}

export class ClientRegistry {
  private readonly byId = new Map<string, OAuthClientConfig>();
  private readonly orderedIds: string[] = [];

  private constructor(clients: OAuthClientConfig[]) {
    for (const c of clients) {
      const copy: OAuthClientConfig = {
        id: c.id,
        redirectUris: [...c.redirectUris],
        audiences: [...c.audiences],
      };
      this.byId.set(copy.id, copy);
      this.orderedIds.push(copy.id);
    }
  }

  static fromList(clients: OAuthClientConfig[]): ClientRegistry {
    return new ClientRegistry(clients);
  }

  static fromSingle(client: OAuthClientConfig): ClientRegistry {
    return new ClientRegistry([client]);
  }

  get(clientId: string): OAuthClientConfig | undefined {
    return this.byId.get(clientId);
  }

  listIds(): string[] {
    return [...this.orderedIds];
  }

  firstId(): string | undefined {
    return this.orderedIds[0];
  }

  isAudienceAllowed(clientId: string, audience: string | null): boolean {
    const client = this.byId.get(clientId);
    if (!client) return false;
    if (client.audiences.length === 0) {
      return audience === null || audience === client.id;
    }
    return audience !== null && client.audiences.includes(audience);
  }

  checkAuthorize(
    clientId: string,
    redirectUri: string,
    audience: string | null,
  ): AuthorizeDecision {
    const client = clientId ? this.byId.get(clientId) : undefined;
    if (!client) {
      return {
        clientAllowed: false,
        redirectAllowed: false,
        audienceAllowed: false,
        allowed: false,
      };
    }
    const clientAllowed = true;
    const redirectAllowed = redirectUri !== "" && client.redirectUris.includes(redirectUri);
    const audienceAllowed = this.isAudienceAllowed(client.id, audience);
    return {
      clientAllowed,
      redirectAllowed,
      audienceAllowed,
      allowed: clientAllowed && redirectAllowed && audienceAllowed,
    };
  }

  checkRefresh(clientId: string, audience: string | null): boolean {
    return this.isAudienceAllowed(clientId, audience);
  }
}

function splitCsv(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

const FLAT_CLIENT_VARS = [
  "AUTH_ALLOWED_CLIENTS",
  "AUTH_ALLOWED_REDIRECT_URIS",
  "AUTH_ALLOWED_AUDIENCES",
] as const;

export function loadClientsConfig(
  env: Record<string, string | undefined> = process.env,
  opts?: { readFile?: (path: string) => string },
): ClientRegistry {
  const clientsFile = env.AUTH_CLIENTS_FILE?.trim();

  if (clientsFile) {
    const conflicts = FLAT_CLIENT_VARS.filter((name) => Boolean(env[name]?.trim()));
    if (conflicts.length > 0) {
      throw new ConfigError(
        `AUTH_CLIENTS_FILE cannot be combined with ${conflicts.join(", ")}; remove the flat env vars or unset AUTH_CLIENTS_FILE`,
      );
    }

    const read = opts?.readFile ?? ((p: string) => readFileSync(p, "utf8"));
    let raw: string;
    try {
      raw = read(clientsFile);
    } catch {
      throw new ConfigError(`AUTH_CLIENTS_FILE: cannot read ${clientsFile}`);
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new ConfigError(`AUTH_CLIENTS_FILE: invalid JSON (${clientsFile})`);
    }

    if (!Array.isArray(parsed) || parsed.length === 0) {
      throw new ConfigError(
        `AUTH_CLIENTS_FILE: must be a non-empty JSON array of client objects (${clientsFile})`,
      );
    }

    const seen = new Set<string>();
    const clients: OAuthClientConfig[] = [];

    for (let i = 0; i < parsed.length; i++) {
      const entry = parsed[i];
      const ctx = `AUTH_CLIENTS_FILE[${i}]`;
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        throw new ConfigError(`${ctx}: must be a JSON object`);
      }
      const obj = entry as Record<string, unknown>;

      if (typeof obj.id !== "string" || obj.id.length === 0 || obj.id.trim() !== obj.id) {
        throw new ConfigError(`${ctx}.id: must be a non-empty string without surrounding whitespace`);
      }
      if (seen.has(obj.id)) {
        throw new ConfigError(`${ctx}.id: duplicate client id ${JSON.stringify(obj.id)}`);
      }
      seen.add(obj.id);

      if (!Array.isArray(obj.redirect_uris)) {
        throw new ConfigError(`${ctx}.redirect_uris: must be an array of http(s) URLs`);
      }
      const redirectUris = obj.redirect_uris.map((u, j) =>
        validateRedirectUri(u, `${ctx}.redirect_uris[${j}]`),
      );

      let audiences: string[] = [];
      if (obj.audiences !== undefined) {
        if (!Array.isArray(obj.audiences)) {
          throw new ConfigError(`${ctx}.audiences: must be an array of non-empty strings`);
        }
        audiences = obj.audiences.map((a, j) => {
          if (typeof a !== "string" || a.length === 0 || a.trim() !== a) {
            throw new ConfigError(
              `${ctx}.audiences[${j}]: must be a non-empty string without surrounding whitespace`,
            );
          }
          return a;
        });
      }

      clients.push({ id: obj.id, redirectUris, audiences });
    }

    return ClientRegistry.fromList(clients);
  }

  const rawClients = splitCsv(env.AUTH_ALLOWED_CLIENTS);
  if (rawClients.length > 1) {
    throw new ConfigError(
      `AUTH_ALLOWED_CLIENTS supports at most 1 client (got ${rawClients.length}); use AUTH_CLIENTS_FILE to configure multiple clients with per-client redirect URIs and audiences`,
    );
  }
  const clientId = rawClients[0] ?? "plat5";
  const redirectUris = splitCsv(env.AUTH_ALLOWED_REDIRECT_URIS).map((u) =>
    validateRedirectUri(u, "AUTH_ALLOWED_REDIRECT_URIS"),
  );
  const audiences = splitCsv(env.AUTH_ALLOWED_AUDIENCES);

  return ClientRegistry.fromSingle({
    id: clientId,
    redirectUris,
    audiences,
  });
}
