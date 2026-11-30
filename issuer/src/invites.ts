import { createHash, randomBytes } from "node:crypto";
import { ScryptHasher } from "@openauthjs/openauth/provider/password";
import { Storage, type StorageAdapter } from "@openauthjs/openauth/storage/storage";
import { ulid } from "ulid";
import type { Sql } from "./db/pool.ts";
import type { UsersStore } from "./db/users.ts";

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

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function renderPage(opts: { title: string; displayName: string; body: string }): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(opts.title)} · ${escapeHtml(opts.displayName)}</title>
  <link rel="icon" href="/static/favicon.svg" />
  <style>
    @font-face {
      font-family: "Inter Variable";
      src: url("/static/inter-latin.woff2") format("woff2-variations");
      font-weight: 100 900;
      font-display: swap;
    }
    :root {
      color-scheme: light dark;
      --bg: #f2f2ef;
      --card: #fafaf8;
      --field: #ffffff;
      --ink: #0f1013;
      --muted: #5a5d64;
      --rule: #dadad5;
      --accent: #2b33f5;
      --accent-hover: #1e25d6;
      --danger: #c93636;
      --danger-bg: rgba(201,54,54,0.09);
      --ok: #1f7a4d;
      --ok-bg: rgba(31,122,77,0.1);
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0f1013;
        --card: #16171b;
        --field: #0f1013;
        --ink: #f2f2ef;
        --muted: #9a9ca2;
        --rule: #2a2c31;
        --accent: #4a52ff;
        --accent-hover: #6269ff;
        --danger: #ff6b6b;
        --danger-bg: rgba(255,107,107,0.12);
        --ok: #4cc38a;
        --ok-bg: rgba(76,195,138,0.12);
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 1.5rem;
      background: var(--bg);
      color: var(--ink);
      font-family: "Inter Variable", Inter, ui-sans-serif, system-ui, sans-serif;
    }
    main {
      width: min(25rem, 100%);
      background: var(--card);
      border: 1px solid var(--rule);
      border-radius: 0.75rem;
      padding: 1.75rem;
    }
    h1 { margin: 0 0 0.35rem; font-size: 1.2rem; font-weight: 600; letter-spacing: -0.01em; }
    p { margin: 0 0 1.25rem; font-size: 0.875rem; line-height: 1.5; color: var(--muted); }
    label { display: block; margin-bottom: 0.9rem; font-size: 0.8rem; font-weight: 500; }
    input {
      display: block;
      width: 100%;
      margin-top: 0.35rem;
      padding: 0.6rem 0.75rem;
      font: inherit;
      font-size: 0.9rem;
      color: var(--ink);
      background: var(--field);
      border: 1px solid var(--rule);
      border-radius: 0.45rem;
    }
    input[readonly] { opacity: 0.75; cursor: not-allowed; }
    button, a.btn {
      display: inline-flex;
      width: 100%;
      justify-content: center;
      align-items: center;
      padding: 0.65rem 1rem;
      font: inherit;
      font-size: 0.9rem;
      font-weight: 600;
      color: #fff;
      background: var(--accent);
      border: 0;
      border-radius: 0.45rem;
      cursor: pointer;
      text-decoration: none;
    }
    button:hover, a.btn:hover { background: var(--accent-hover); }
    .err {
      margin-bottom: 1rem;
      padding: 0.65rem 0.75rem;
      border-radius: 0.45rem;
      font-size: 0.825rem;
      color: var(--danger);
      background: var(--danger-bg);
    }
    .ok {
      margin-bottom: 1.25rem;
      padding: 0.75rem;
      border-radius: 0.45rem;
      font-size: 0.875rem;
      color: var(--ok);
      background: var(--ok-bg);
    }
  </style>
</head>
<body>
  <main>${opts.body}</main>
</body>
</html>`;
}

function renderInviteForm(opts: {
  displayName: string;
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
  return renderPage({ title: "Accept Invite", displayName: opts.displayName, body });
}

export interface InviteHandlerDeps {
  invites: InviteRepo;
  storage: StorageAdapter;
  users: Pick<UsersStore, "getOrCreateUser">;
  displayName: string;
  appUrl?: string | null;
}

export function createInviteHandler(deps: InviteHandlerDeps) {
  const hasher = ScryptHasher();

  return async (request: Request, token: string, requestId: string): Promise<Response> => {
    const htmlHeaders = {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Request-ID": requestId,
    };

    const invalidResponse = () =>
      new Response(
        renderPage({
          title: "Invalid Invite",
          displayName: deps.displayName,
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

      const hash = await hasher.hash(password);
      await Storage.set(deps.storage, ["email", email, "password"], hash);
      await deps.users.getOrCreateUser("password", email);

      const continueLink = deps.appUrl
        ? `<a class="btn" href="${escapeHtml(deps.appUrl)}">Continue to ${escapeHtml(deps.displayName)}</a>`
        : "";
      return new Response(
        renderPage({
          title: "Account Created",
          displayName: deps.displayName,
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
