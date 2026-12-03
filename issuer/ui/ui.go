package ui

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/plat5dev/auth/config"
)

const baseCSPPrefix = "default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; img-src 'self' https: data:"

var closeStyleRe = regexp.MustCompile(`(?i)</\s*style`)

// BuildHTMLSecurityHeaders returns strict CSP + clickjacking + MIME headers for hosted auth pages.
func BuildHTMLSecurityHeaders(formActionOrigins ...string) map[string]string {
	seen := make(map[string]bool)
	var extra []string
	for _, o := range formActionOrigins {
		if o != "" && !seen[o] {
			seen[o] = true
			extra = append(extra, o)
		}
	}
	formAction := "'self'"
	if len(extra) > 0 {
		formAction = "'self' " + strings.Join(extra, " ")
	}
	return map[string]string{
		"X-Frame-Options":         "DENY",
		"Content-Security-Policy": fmt.Sprintf("%s; form-action %s; frame-ancestors 'none'", baseCSPPrefix, formAction),
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "same-origin",
	}
}

// IsCrossOriginPost rejects browser cross-origin POSTs using Sec-Fetch-Site when present,
// falling back to Origin otherwise.
func IsCrossOriginPost(r *http.Request, publicIssuer *url.URL) bool {
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		return sfs != "same-origin" && sfs != "none"
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		allowed := map[string]bool{
			requestOrigin(r): true,
		}
		if publicIssuer != nil {
			allowed[config.FormatOrigin(publicIssuer)] = true
		}
		return !allowed[origin]
	}
	return false
}

func requestOrigin(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

// EscapeHTML escapes text for safe HTML interpolation.
func EscapeHTML(s string) string {
	return html.EscapeString(s)
}

// SanitizeCSSValue removes characters that could break out of a CSS property value or <style> tag.
func SanitizeCSSValue(v, fallback string) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, "<>;{}\r\n") || closeStyleRe.MatchString(v) {
		return fallback
	}
	return v
}

// SanitizeStyleBlock neutralizes any closing </style> tag inside custom theme CSS.
func SanitizeStyleBlock(css string) string {
	return closeStyleRe.ReplaceAllString(css, `<\/style`)
}

func pickScheme(cs *config.ColorScheme, fallbackLight, fallbackDark string) (string, string) {
	if cs == nil {
		return fallbackLight, fallbackDark
	}
	return SanitizeCSSValue(cs.Light, fallbackLight), SanitizeCSSValue(cs.Dark, fallbackDark)
}

func radiusPx(radius string) string {
	switch radius {
	case "none":
		return "0px"
	case "md":
		return "0.6rem"
	case "lg":
		return "0.85rem"
	case "full":
		return "9999px"
	default:
		return "0.45rem"
	}
}

// PageOptions configures RenderAuthPage.
type PageOptions struct {
	Title       string
	DisplayName string
	Theme       config.Theme
	Body        string
}

// RenderAuthPage renders the hosted auth HTML document matching the Plat5 design tokens.
func RenderAuthPage(opts PageOptions) string {
	bgLight, bgDark := pickScheme(opts.Theme.Background, "#f2f2ef", "#0f1013")
	accLight, accDark := pickScheme(opts.Theme.Primary, "#2b33f5", "#4a52ff")
	favicon := opts.Theme.Favicon
	if favicon == "" {
		favicon = "/static/favicon.svg"
	}
	defaultFont := `"Inter Variable", Inter, ui-sans-serif, system-ui, sans-serif`
	fontFamily := defaultFont
	if opts.Theme.Font != nil && opts.Theme.Font.Family != "" {
		fontFamily = SanitizeCSSValue(opts.Theme.Font.Family, defaultFont)
	}
	radius := radiusPx(opts.Theme.Radius)
	pageTitle := opts.Theme.Title
	if pageTitle == "" {
		pageTitle = opts.DisplayName
	}

	var logoHTML string
	if opts.Theme.Logo != nil && (opts.Theme.Logo.Light != "" || opts.Theme.Logo.Dark != "") {
		var parts strings.Builder
		parts.WriteString(`<div class="brand">`)
		if opts.Theme.Logo.Light != "" {
			fmt.Fprintf(&parts, `<img class="logo logo-light" src="%s" alt="%s" />`, EscapeHTML(opts.Theme.Logo.Light), EscapeHTML(pageTitle))
		}
		if opts.Theme.Logo.Dark != "" {
			fmt.Fprintf(&parts, `<img class="logo logo-dark" src="%s" alt="%s" />`, EscapeHTML(opts.Theme.Logo.Dark), EscapeHTML(pageTitle))
		}
		parts.WriteString(`</div>`)
		logoHTML = parts.String()
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>%s · %s</title>
  <link rel="icon" href="%s" />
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
      --bg: %s;
      --card: #fafaf8;
      --field: #ffffff;
      --ink: #0f1013;
      --muted: #5a5d64;
      --rule: #dadad5;
      --accent: %s;
      --danger: #c93636;
      --danger-bg: rgba(201,54,54,0.09);
      --ok: #1f7a4d;
      --ok-bg: rgba(31,122,77,0.1);
      --radius: %s;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: %s;
        --card: #16171b;
        --field: #0f1013;
        --ink: #f2f2ef;
        --muted: #9a9ca2;
        --rule: #2a2c31;
        --accent: %s;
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
      font-family: %s;
    }
    main {
      width: min(25rem, 100%%);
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
      width: 100%%;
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
      width: 100%%;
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
    %s
  </style>
</head>
<body>
  <main>%s%s</main>
</body>
</html>`,
		EscapeHTML(opts.Title), EscapeHTML(pageTitle),
		EscapeHTML(favicon),
		bgLight, accLight, radius,
		bgDark, accDark,
		fontFamily,
		SanitizeStyleBlock(opts.Theme.CSS),
		logoHTML, opts.Body,
	)
}

// VerificationEmail builds subject and plaintext body for a 6-digit verification email.
func VerificationEmail(displayName, code string) (subject, text string) {
	return fmt.Sprintf("Your %s verification code", displayName),
		fmt.Sprintf("Your %s verification code is %s.", displayName, code)
}
