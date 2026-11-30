/**
 * Closed-registration gate (`AUTH_DISABLE_SIGNUP=true`).
 *
 * When enabled, self-service registration (`/password/register`, `prompt=create`)
 * is refused with 403. Existing users sign in normally via `/password/authorize`
 * (no SMTP required), and new users are onboarded via CLI (`bun run user:set`)
 * or single-use invite links (`/invite/<token>`).
 */

import { parseStrictBool } from "./dev/mode.ts";

export function signupDisabled(
  env: Record<string, string | undefined> = process.env,
): boolean {
  return parseStrictBool("AUTH_DISABLE_SIGNUP", env);
}

export function isRegisterPath(pathname: string): boolean {
  return /^\/[A-Za-z0-9_-]+\/register(?:\/|$)/.test(pathname);
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function signupDisabledResponse(
  request: Request,
  displayName: string,
  requestId: string,
  corsHeaders: Record<string, string> = {},
): Response {
  const accept = request.headers.get("Accept") ?? "";
  if (accept.includes("application/json") && !accept.includes("text/html")) {
    return new Response(
      JSON.stringify({
        error: {
          type: "invalid_request_error",
          code: "SIGNUP_DISABLED",
          message: "Self-service registration is disabled. Use an invite link to create an account.",
          request_id: requestId,
          details: null,
        },
      }),
      {
        status: 403,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "X-Request-ID": requestId,
          ...corsHeaders,
        },
      },
    );
  }

  const title = escapeHtml(displayName);
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Sign-ups closed · ${title}</title>
  <link rel="icon" href="/static/favicon.svg" />
  <style>
    @font-face {
      font-family: "Inter Variable";
      src: url("/static/inter-latin.woff2") format("woff2-variations");
      font-weight: 100 900;
      font-display: swap;
    }
    :root { color-scheme: light dark; --bg:#f2f2ef; --card:#fafaf8; --ink:#0f1013; --muted:#5a5d64; --rule:#dadad5; }
    @media (prefers-color-scheme: dark) {
      :root { --bg:#0f1013; --card:#16171b; --ink:#f2f2ef; --muted:#9a9ca2; --rule:#2a2c31; }
    }
    * { box-sizing: border-box; }
    body { margin:0; min-height:100vh; display:grid; place-items:center; padding:1.5rem; background:var(--bg); color:var(--ink); font-family:"Inter Variable",Inter,system-ui,sans-serif; }
    main { width:min(24rem,100%); background:var(--card); border:1px solid var(--rule); border-radius:0.75rem; padding:1.75rem; }
    h1 { margin:0 0 0.5rem; font-size:1.125rem; font-weight:600; }
    p { margin:0; font-size:0.9rem; line-height:1.5; color:var(--muted); }
  </style>
</head>
<body>
  <main>
    <h1>Sign-ups are closed</h1>
    <p>${title} is invite-only. Ask an administrator for a one-time invite link to create an account.</p>
  </main>
</body>
</html>`;

  return new Response(html, {
    status: 403,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "X-Request-ID": requestId,
      ...corsHeaders,
    },
  });
}
