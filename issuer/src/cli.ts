import { hashPassword, MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH } from "./crypto.ts";
import { migrate } from "./db/migrate.ts";
import { connect } from "./db/pool.ts";
import { UsersStore } from "./db/users.ts";
import { InvitesStore, isValidEmail, normalizeEmail, parseTtlMs } from "./invites.ts";
import { PostgresOAuthStore } from "./oauth/store.ts";
import { parsePublicIssuerUrl } from "./public-issuer.ts";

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

async function readStdinLine(): Promise<string> {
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
      const password = args[1] ?? process.env.USER_PASSWORD ?? (await readStdinLine());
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
      const email = normalizeEmail(rawEmail);
      const identities = await sql<{ user_id: string }[]>`
        SELECT user_id FROM user_identities WHERE provider = 'password' AND identifier = ${email}
      `;
      await store.deletePassword(email);
      for (const row of identities) {
        await store.revokeUserRefreshTokens(row.user_id);
      }
      await store.revokeRefreshTokensByEmail(email);
      await store.deleteUserCodesByEmail(email);
      await sql`
        DELETE FROM user_identities WHERE provider = 'password' AND identifier = ${email}
      `;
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
      const issuerBase =
        parsePublicIssuerUrl(process.env)?.origin ?? `http://localhost:${process.env.PORT ?? 5000}`;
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
