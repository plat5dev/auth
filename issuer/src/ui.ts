import type { ColorScheme, Theme } from "./theme.ts";

const BASE_CSP_PREFIX =
  "default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; img-src 'self' https: data:";

export function buildHtmlSecurityHeaders(opts?: {
  formActionOrigins?: string[];
}): Record<string, string> {
  const extraOrigins = (opts?.formActionOrigins ?? []).filter(Boolean);
  const uniqueOrigins = [...new Set(extraOrigins)];
  const formAction =
    uniqueOrigins.length > 0 ? `'self' ${uniqueOrigins.join(" ")}` : "'self'";
  return {
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": `${BASE_CSP_PREFIX}; form-action ${formAction}; frame-ancestors 'none'`,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
  };
}

export const HTML_SECURITY_HEADERS: Record<string, string> = buildHtmlSecurityHeaders();

/**
 * Rejects browser cross-origin POSTs using `Sec-Fetch-Site` when present,
 * falling back to `Origin` when `Sec-Fetch-Site` is absent.
 * Requests without either header (e.g. non-browser clients) are allowed.
 */
export function isCrossOriginPost(request: Request, publicIssuerUrl?: URL | null): boolean {
  const secFetchSite = request.headers.get("Sec-Fetch-Site")?.trim().toLowerCase();
  if (secFetchSite) {
    return secFetchSite !== "same-origin" && secFetchSite !== "none";
  }

  const origin = request.headers.get("Origin")?.trim();
  if (origin) {
    const allowedOrigins = new Set<string>([new URL(request.url).origin]);
    if (publicIssuerUrl) {
      allowedOrigins.add(publicIssuerUrl.origin);
    }
    if (!allowedOrigins.has(origin)) {
      return true;
    }
  }

  return false;
}

export function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function pickScheme(val: ColorScheme<string> | undefined, fallbackLight: string, fallbackDark: string): {
  light: string;
  dark: string;
} {
  if (!val) return { light: fallbackLight, dark: fallbackDark };
  if (typeof val === "string") return { light: val, dark: val };
  return { light: val.light || fallbackLight, dark: val.dark || fallbackDark };
}

function radiusPx(radius: Theme["radius"]): string {
  switch (radius) {
    case "none":
      return "0px";
    case "md":
      return "0.6rem";
    case "lg":
      return "0.85rem";
    case "full":
      return "9999px";
    case "sm":
    default:
      return "0.45rem";
  }
}

export function renderAuthPage(opts: {
  title: string;
  displayName: string;
  theme?: Theme;
  body: string;
}): string {
  const theme = opts.theme;
  const bg = pickScheme(theme?.background, "#f2f2ef", "#0f1013");
  const accent = pickScheme(theme?.primary, "#2b33f5", "#4a52ff");
  const logo = theme?.logo ? pickScheme(theme.logo, "", "") : null;
  const favicon = theme?.favicon ?? "/static/favicon.svg";
  const fontFamily =
    theme?.font?.family ?? '"Inter Variable", Inter, ui-sans-serif, system-ui, sans-serif';
  const radius = radiusPx(theme?.radius);
  const customCss = theme?.css ?? "";
  const pageTitle = theme?.title || opts.displayName;

  const logoHtml = logo && (logo.light || logo.dark)
    ? `<div class="brand">
         ${logo.light ? `<img class="logo logo-light" src="${escapeHtml(logo.light)}" alt="${escapeHtml(pageTitle)}" />` : ""}
         ${logo.dark ? `<img class="logo logo-dark" src="${escapeHtml(logo.dark)}" alt="${escapeHtml(pageTitle)}" />` : ""}
       </div>`
    : "";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(opts.title)} · ${escapeHtml(pageTitle)}</title>
  <link rel="icon" href="${escapeHtml(favicon)}" />
  <style>
    @font-face {
      font-family: "Inter Variable";
      src: url("/static/inter-latin.woff2") format("woff2-variations");
      font-weight: 100 900;
      font-style: normal;
      font-display: swap;
    }
    :root {
      color-scheme: light dark;
      --bg: ${bg.light};
      --card: #fafaf8;
      --field: #ffffff;
      --ink: #0f1013;
      --muted: #5a5d64;
      --rule: #dadad5;
      --accent: ${accent.light};
      --danger: #c93636;
      --danger-bg: rgba(201,54,54,0.09);
      --ok: #1f7a4d;
      --ok-bg: rgba(31,122,77,0.1);
      --radius: ${radius};
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: ${bg.dark};
        --card: #16171b;
        --field: #0f1013;
        --ink: #f2f2ef;
        --muted: #9a9ca2;
        --rule: #2a2c31;
        --accent: ${accent.dark};
        --danger: #ff6b6b;
        --danger-bg: rgba(255,107,107,0.12);
        --ok: #4cc38a;
        --ok-bg: rgba(76,195,138,0.12);
      }
      .logo-light { display: none; }
      .logo-dark { display: block; }
    }
    @media (prefers-color-scheme: light) {
      .logo-light { display: block; }
      .logo-dark { display: none; }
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
      font-family: ${fontFamily};
    }
    main {
      width: min(25rem, 100%);
      background: var(--card);
      border: 1px solid var(--rule);
      border-radius: 0.75rem;
      padding: 1.75rem;
    }
    .brand { margin-bottom: 1.25rem; }
    .logo { height: 1.75rem; width: auto; }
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
      border-radius: var(--radius);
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
      border-radius: var(--radius);
      cursor: pointer;
      text-decoration: none;
    }
    button:hover, a.btn:hover { filter: brightness(0.92); }
    .err {
      margin-bottom: 1rem;
      padding: 0.65rem 0.75rem;
      border-radius: var(--radius);
      font-size: 0.825rem;
      color: var(--danger);
      background: var(--danger-bg);
    }
    .ok {
      margin-bottom: 1.25rem;
      padding: 0.75rem;
      border-radius: var(--radius);
      font-size: 0.875rem;
      color: var(--ok);
      background: var(--ok-bg);
    }
    .links {
      margin-top: 1.1rem;
      display: flex;
      justify-content: space-between;
      gap: 0.75rem;
      font-size: 0.825rem;
    }
    .links a {
      color: var(--muted);
      text-decoration: underline;
      text-decoration-thickness: 1px;
      text-underline-offset: 2px;
    }
    .links a:hover { color: var(--ink); }
    ${customCss}
  </style>
</head>
<body>
  <main>${logoHtml}${opts.body}</main>
</body>
</html>`;
}
