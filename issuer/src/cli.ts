import { hashPassword, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH } from "./crypto.ts";
import { migrate } from "./db/migrate.ts";
import { connect, type Sql } from "./db/pool.ts";
import { UsersStore } from "./db/users.ts";
import { InvitesStore, isValidEmail, normalizeEmail, parseTtlMs } from "./invites.ts";
import { PostgresOAuthStore } from "./oauth/store.ts";
import { formatPublicIssuerUrl, parsePublicIssuerUrl } from "./public-issuer.ts";

function usage(): never {
  console.error(`Plat5 Auth Admin CLI

Usage:
  bun src/cli.ts user:set <email> [password]        Create/update user password (or pass USER_PASSWORD env / stdin)
  bun src/cli.ts user:list                          List registered password users
  bun src/cli.ts user:delete <email>                Remove a user's password login
  bun src/cli.ts invite:create [--email <e>] [--ttl 7d]  Create a single-use signup invite link
  bun src/cli.ts invite:list                        List invites
  bun src/cli.ts invite:revoke <id>                 Revoke an invite by ID
`);
  process.exit(1);
}

export function parseInviteCreateArgs(args: string[]): { email?: string; ttl?: string } {
  let email: string | undefined;
  let ttl: string | undefined;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--email") {
      const value = args[++i];
      if (!value || value.startsWith("--")) {
        throw new Error("Missing value for --email");
      }
      email = value;
    } else if (arg === "--ttl") {
      const value = args[++i];
      if (!value || value.startsWith("--")) {
        throw new Error("Missing value for --ttl");
      }
      ttl = value;
    } else {
      throw new Error(`Unknown flag or argument for invite:create: ${arg}`);
    }
  }
  return { email, ttl };
}

export async function resolvePasswordInput(
  argPassword: string | undefined,
  envPassword: string | undefined,
  readStdin: () => Promise<string>,
): Promise<string> {
  if (argPassword !== undefined) return argPassword;
  if (envPassword !== undefined && envPassword !== "") return envPassword;
  return readStdin();
}

async function readTtyPassword(): Promise<string> {
  process.stdout.write("Password (min 8 chars): ");
  const stdin = process.stdin;
  const wasRaw = Boolean(stdin.isRaw);
  stdin.setRawMode(true);
  stdin.resume();

  return new Promise<string>((resolve) => {
    let buffer = "";
    const cleanup = () => {
      stdin.off("data", onData);
      stdin.setRawMode(wasRaw);
      stdin.pause();
    };
    const onData = (chunk: Buffer | string) => {
      const str = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      for (const ch of str) {
        if (ch === "\u0003") {
          // Ctrl+C
          cleanup();
          process.stdout.write("\n");
          process.exit(130);
        } else if (ch === "\r" || ch === "\n") {
          cleanup();
          process.stdout.write("\n");
          resolve(buffer);
          return;
        } else if (ch === "\u007f" || ch === "\b") {
          if (buffer.length > 0) {
            buffer = buffer.slice(0, -1);
          }
        } else {
          buffer += ch;
        }
      }
    };
    stdin.on("data", onData);
  });
}

async function readStdinLine(): Promise<string> {
  if (process.stdin.isTTY && typeof process.stdin.setRawMode === "function") {
    return readTtyPassword();
  }
  if (process.stdin.isTTY) {
    process.stdout.write("Password (min 8 chars): ");
  }
  const chunks: Uint8Array[] = [];
  for await (const chunk of Bun.stdin.stream()) {
    chunks.push(chunk);
    const str = Buffer.concat(chunks).toString("utf8");
    if (str.includes("\n")) {
      return str.split(/\r?\n/)[0] ?? "";
    }
  }
  return Buffer.concat(chunks).toString("utf8").trim();
}

export async function deleteUserAccount(sql: Sql, rawEmail: string): Promise<string> {
  const email = normalizeEmail(rawEmail);
  await sql.begin(async (tx) => {
    const identities = await tx<{ user_id: string }[]>`
      SELECT user_id FROM user_identities WHERE provider = 'password' AND identifier = ${email}
    `;
    await tx`DELETE FROM password_credentials WHERE email = ${email}`;
    for (const row of identities) {
      await tx`
        UPDATE refresh_token_families
        SET revoked_at = COALESCE(revoked_at, now())
        WHERE family_id IN (SELECT DISTINCT family_id FROM refresh_tokens WHERE user_id = ${row.user_id})
          AND revoked_at IS NULL
      `;
      await tx`
        UPDATE refresh_tokens
        SET revoked_at = now()
        WHERE user_id = ${row.user_id} AND revoked_at IS NULL
      `;
    }
    await tx`
      UPDATE refresh_token_families
      SET revoked_at = COALESCE(revoked_at, now())
      WHERE family_id IN (SELECT DISTINCT family_id FROM refresh_tokens WHERE email = ${email})
        AND revoked_at IS NULL
    `;
    await tx`
      UPDATE refresh_tokens
      SET revoked_at = now()
      WHERE email = ${email} AND revoked_at IS NULL
    `;
    await tx`DELETE FROM auth_codes WHERE email = ${email}`;
    await tx`DELETE FROM verification_codes WHERE email = ${email}`;
    await tx`DELETE FROM auth_invites WHERE email = ${email} AND used_at IS NULL`;
    await tx`
      DELETE FROM user_identities WHERE provider = 'password' AND identifier = ${email}
    `;
  });
  return email;
}

async function main() {
  const [, , command, ...args] = process.argv;
  if (!command) usage();

  const sql = connect();
  await migrate(sql);
  const store = new PostgresOAuthStore(sql);
  const users = new UsersStore(sql);
  const invites = new InvitesStore(sql);

  try {
    if (command === "user:set") {
      const rawEmail = args[0];
      if (!rawEmail) usage();
      const email = normalizeEmail(rawEmail);
      if (!isValidEmail(email)) {
        console.error(`Invalid email: ${rawEmail}`);
        process.exit(1);
      }
      const password = await resolvePasswordInput(args[1], process.env.USER_PASSWORD, readStdinLine);
      if (!password || password.length < MIN_PASSWORD_LENGTH) {
        console.error(`Password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
        process.exit(1);
      }
      if (password.length > MAX_PASSWORD_LENGTH) {
        console.error(`Password must be at most ${MAX_PASSWORD_LENGTH} characters.`);
        process.exit(1);
      }

      await store.setPassword(email, await hashPassword(password));
      const userId = await users.getOrCreateUser("password", email);
      await store.revokeUserRefreshTokens(userId);
      await store.revokeRefreshTokensByEmail(email);
      console.log(`Set password for ${email} (user_id=${userId})`);
    } else if (command === "user:list") {
      const rows = await sql<{ user_id: string; identifier: string; created_at: Date }[]>`
        SELECT user_id, identifier, created_at
        FROM user_identities
        WHERE provider = 'password'
        ORDER BY created_at ASC
      `;
      if (rows.length === 0) {
        console.log("No users yet.");
      } else {
        for (const r of rows) {
          console.log(`${r.user_id}  ${r.identifier}  (${r.created_at.toISOString()})`);
        }
      }
    } else if (command === "user:delete") {
      const rawEmail = args[0];
      if (!rawEmail) usage();
      const email = await deleteUserAccount(sql, rawEmail);
      console.log(`Removed password login for ${email}`);
    } else if (command === "invite:create") {
      let parsed: { email?: string; ttl?: string };
      try {
        parsed = parseInviteCreateArgs(args);
      } catch (err) {
        console.error(err instanceof Error ? err.message : String(err));
        process.exit(1);
      }
      const ttlMs = parseTtlMs(parsed.ttl);
      const created = await invites.createInvite({ email: parsed.email, ttlMs });
      const parsedIssuer = parsePublicIssuerUrl(process.env);
      const issuerBase = parsedIssuer
        ? formatPublicIssuerUrl(parsedIssuer)
        : `http://localhost:${process.env.PORT ?? 5000}`;
      const url = `${issuerBase}/invite/${created.token}`;
      console.log(`Invite ID:  ${created.id}`);
      if (created.email) console.log(`Email:      ${created.email}`);
      console.log(`Expires:    ${created.expires_at.toISOString()}`);
      console.log(`Invite URL: ${url}`);
    } else if (command === "invite:list") {
      const rows = await invites.listInvites();
      if (rows.length === 0) {
        console.log("No invites.");
      } else {
        for (const r of rows) {
          const state = r.used_at
            ? `used ${r.used_at.toISOString()}`
            : r.expires_at.getTime() < Date.now()
              ? "expired"
              : `active until ${r.expires_at.toISOString()}`;
          console.log(`${r.id}  ${r.email ?? "(any email)"}  [${state}]`);
        }
      }
    } else if (command === "invite:revoke") {
      const id = args[0];
      if (!id) usage();
      const ok = await invites.revokeInvite(id);
      if (!ok) {
        console.error(`Invite not found: ${id}`);
        process.exit(1);
      }
      console.log(`Revoked invite ${id}`);
    } else {
      usage();
    }
  } finally {
    await sql.end({ timeout: 5 });
  }
}

if (import.meta.main) {
  await main();
}
