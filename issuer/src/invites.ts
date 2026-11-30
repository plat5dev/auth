import { createHash, randomBytes } from "node:crypto";
import { ulid } from "ulid";
import { hashPassword } from "./crypto.ts";
import type { Sql } from "./db/pool.ts";
import type { UsersStore } from "./db/users.ts";
import type { PasswordCredentialsRepo } from "./oauth/store.ts";
import type { Theme } from "./theme.ts";
import { escapeHtml, renderAuthPage } from "./ui.ts";

export interface AuthInviteRow {
  id: string;
  email: string | null;
  expires_at: Date;
  used_at: Date | null;
  created_at: Date;
}

export interface CreatedInvite {
  id: string;
  token: string;
  email: string | null;
  expires_at: Date;
}

export function generateInviteToken(): string {
  return randomBytes(32).toString("base64url");
}

export function hashInviteToken(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

/** Parse a compact duration like `30m`, `24h`, `7d` into milliseconds. Default: 7 days. */
export function parseTtlMs(raw: string | undefined): number {
  const input = (raw ?? "7d").trim().toLowerCase();
  const match = input.match(/^(\d+)([mhd])$/);
  if (!match) {
    throw new Error(`Invalid TTL ${JSON.stringify(raw)}: expected <number><m|h|d>, e.g. 24h or 7d`);
  }
  const amount = Number(match[1]);
  const unit = match[2];
  if (amount <= 0) {
    throw new Error(`Invalid TTL ${JSON.stringify(raw)}: must be positive`);
  }
  if (unit === "m") return amount * 60 * 1000;
  if (unit === "h") return amount * 60 * 60 * 1000;
  return amount * 24 * 60 * 60 * 1000;
}

export function normalizeEmail(raw: string): string {
  return raw.trim().toLowerCase();
}

export function isValidEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

export interface InviteRepo {
  findValid(token: string): Promise<AuthInviteRow | null>;
  consume(token: string): Promise<AuthInviteRow | null>;
}

export class InvitesStore implements InviteRepo {
  constructor(private readonly sql: Sql) {}

  async createInvite(opts: { email?: string | null; ttlMs?: number } = {}): Promise<CreatedInvite> {
    const email = opts.email ? normalizeEmail(opts.email) : null;
    if (email && !isValidEmail(email)) {
      throw new Error(`Invalid email address: ${JSON.stringify(opts.email)}`);
    }
    const ttlMs = opts.ttlMs ?? 7 * 24 * 60 * 60 * 1000;
    const id = ulid();
    const token = generateInviteToken();
    const tokenHash = hashInviteToken(token);
    const expiresAt = new Date(Date.now() + ttlMs);

    await this.sql`
      INSERT INTO auth_invites (id, token_hash, email, expires_at)
      VALUES (${id}, ${tokenHash}, ${email}, ${expiresAt})
    `;

    return { id, token, email, expires_at: expiresAt };
  }

  async findValid(token: string): Promise<AuthInviteRow | null> {
    const tokenHash = hashInviteToken(token);
    const rows = await this.sql<AuthInviteRow[]>`
      SELECT id, email, expires_at, used_at, created_at
      FROM auth_invites
      WHERE token_hash = ${tokenHash}
        AND used_at IS NULL
        AND expires_at > now()
      LIMIT 1
    `;
    return rows[0] ?? null;
  }

  async consume(token: string): Promise<AuthInviteRow | null> {
    const tokenHash = hashInviteToken(token);
    const rows = await this.sql<AuthInviteRow[]>`
      UPDATE auth_invites
      SET used_at = now()
      WHERE token_hash = ${tokenHash}
        AND used_at IS NULL
        AND expires_at > now()
      RETURNING id, email, expires_at, used_at, created_at
    `;
    return rows[0] ?? null;
  }

  async listInvites(): Promise<AuthInviteRow[]> {
    return this.sql<AuthInviteRow[]>`
      SELECT id, email, expires_at, used_at, created_at
      FROM auth_invites
      ORDER BY created_at DESC
      LIMIT 100
    `;
  }

  async revokeInvite(id: string): Promise<boolean> {
    const rows = await this.sql<{ id: string }[]>`
      DELETE FROM auth_invites WHERE id = ${id} RETURNING id
    `;
    return rows.length > 0;
  }

  async purgeExpired(): Promise<number> {
    const rows = await this.sql<{ id: string }[]>`
      DELETE FROM auth_invites
      WHERE expires_at < now() - interval '7 days'
         OR (used_at IS NOT NULL AND used_at < now() - interval '7 days')
      RETURNING id
    `;
    return rows.length;
  }
}

function renderInviteForm(opts: {
  displayName: string;
  theme?: Theme;
  lockedEmail: string | null;
  emailValue: string;
  error?: string;
}): string {
  const errHtml = opts.error ? `<div class="err">${escapeHtml(opts.error)}</div>` : "";
  const readonlyAttr = opts.lockedEmail ? "readonly" : "";
  const body = `
    <h1>You&apos;re invited to ${escapeHtml(opts.displayName)}</h1>
    <p>Choose a password to activate your account. This invite link can only be used once.</p>
    ${errHtml}
    <form method="POST">
      <label>
        Email
        <input type="email" name="email" required autocomplete="email" value="${escapeHtml(opts.emailValue)}" ${readonlyAttr} />
      </label>
      <label>
        Password (min 8 characters)
        <input type="password" name="password" required minlength="8" autocomplete="new-password" />
      </label>
      <label>
        Confirm password
        <input type="password" name="confirm" required minlength="8" autocomplete="new-password" />
      </label>
      <button type="submit">Create account</button>
    </form>
  `;
  return renderAuthPage({
    title: "Accept Invite",
    displayName: opts.displayName,
    theme: opts.theme,
    body,
  });
}

export interface InviteHandlerDeps {
  invites: InviteRepo;
  credentials: Pick<PasswordCredentialsRepo, "setPassword">;
  users: Pick<UsersStore, "getOrCreateUser">;
  displayName: string;
  theme?: Theme;
  appUrl?: string | null;
}

export function createInviteHandler(deps: InviteHandlerDeps) {
  return async (request: Request, token: string, requestId: string): Promise<Response> => {
    const htmlHeaders = {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Request-ID": requestId,
    };

    const invalidResponse = () =>
      new Response(
        renderAuthPage({
          title: "Invalid Invite",
          displayName: deps.displayName,
          theme: deps.theme,
          body: `<h1>Invite link unavailable</h1>
                 <p>This invite link is invalid, has already been used, or has expired. Ask an administrator for a new one.</p>`,
        }),
        { status: 410, headers: htmlHeaders },
      );

    if (request.method === "GET") {
      const invite = await deps.invites.findValid(token);
      if (!invite) return invalidResponse();
      return new Response(
        renderInviteForm({
          displayName: deps.displayName,
          theme: deps.theme,
          lockedEmail: invite.email,
          emailValue: invite.email ?? "",
        }),
        { status: 200, headers: htmlHeaders },
      );
    }

    if (request.method === "POST") {
      const invite = await deps.invites.findValid(token);
      if (!invite) return invalidResponse();

      const rawBody = await request.text();
      const form = new URLSearchParams(rawBody);
      const submittedEmail = normalizeEmail(form.get("email") ?? "");
      const email = invite.email ? normalizeEmail(invite.email) : submittedEmail;
      const password = form.get("password") ?? "";
      const confirm = form.get("confirm") ?? "";

      if (!email || !isValidEmail(email)) {
        return new Response(
          renderInviteForm({
            displayName: deps.displayName,
            theme: deps.theme,
            lockedEmail: invite.email,
            emailValue: submittedEmail,
            error: "Please enter a valid email address.",
          }),
          { status: 400, headers: htmlHeaders },
        );
      }

      if (password.length < 8) {
        return new Response(
          renderInviteForm({
            displayName: deps.displayName,
            theme: deps.theme,
            lockedEmail: invite.email,
            emailValue: email,
            error: "Password must be at least 8 characters.",
          }),
          { status: 400, headers: htmlHeaders },
        );
      }

      if (password !== confirm) {
        return new Response(
          renderInviteForm({
            displayName: deps.displayName,
            theme: deps.theme,
            lockedEmail: invite.email,
            emailValue: email,
            error: "Passwords do not match.",
          }),
          { status: 400, headers: htmlHeaders },
        );
      }

      // Atomically consume the one-time invite before writing credentials.
      const consumed = await deps.invites.consume(token);
      if (!consumed) return invalidResponse();

      const hash = await hashPassword(password);
      await deps.credentials.setPassword(email, hash);
      await deps.users.getOrCreateUser("password", email);

      const continueLink = deps.appUrl
        ? `<a class="btn" href="${escapeHtml(deps.appUrl)}">Continue to ${escapeHtml(deps.displayName)}</a>`
        : "";
      return new Response(
        renderAuthPage({
          title: "Account Created",
          displayName: deps.displayName,
          theme: deps.theme,
          body: `<h1>Account ready</h1>
                 <div class="ok">Your account for <strong>${escapeHtml(email)}</strong> is active. You can now sign in with your password.</div>
                 ${continueLink}`,
        }),
        { status: 200, headers: htmlHeaders },
      );
    }

    return new Response("Method Not Allowed", {
      status: 405,
      headers: { Allow: "GET, POST", "X-Request-ID": requestId },
    });
  };
}
