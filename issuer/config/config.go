package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/plat5dev/auth/crypto"
	"github.com/plat5dev/auth/telemetry"
)

const (
	maxConfigFileBytes = 1024 * 1024 // 1 MiB cap for AUTH_THEME_FILE and AUTH_CLIENTS_FILE
	maxTTLDuration     = 3650 * 24 * time.Hour
)

// Config holds validated runtime configuration for `auth serve`.
type Config struct {
	DatabaseURL       string
	Port              int
	InternalPort      int
	LogLevel          slog.Level
	DisplayName       string
	Theme             Theme
	PublicIssuerURL   *url.URL
	KeyRing           *crypto.KeyRing
	Clients           *ClientRegistry
	AllowedOrigins    []string
	TrustedProxies    *TrustedProxies
	DisableSignup     bool
	HidePasswordReset bool
	TokenEmail        bool
	DevMode           bool
	DevUsers          []DevUser
	SMTP              SMTPConfig
	Argon2Concurrency int
}

// DevUser is a pre-seeded local development user from AUTH_DEV_USERS.
type DevUser struct {
	Email    string
	Password string
}

// SMTPConfig holds optional outbound SMTP settings.
type SMTPConfig struct {
	Host        string
	Port        int
	User        string
	Pass        string
	From        string
	TLSInsecure bool
}

// Configured reports whether all four required SMTP variables are present.
func (s SMTPConfig) Configured() bool {
	return s.Host != "" && s.User != "" && s.Pass != "" && s.From != ""
}

// ColorScheme supports either a bare CSS/URL string or `{ "light": ..., "dark": ... }`.
type ColorScheme struct {
	Light string
	Dark  string
}

func (c *ColorScheme) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		c.Light = s
		c.Dark = s
		return nil
	}
	var obj struct {
		Light string `json:"light"`
		Dark  string `json:"dark"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&obj); err != nil {
		return err
	}
	c.Light = obj.Light
	c.Dark = obj.Dark
	return nil
}

// ThemeFont configures the hosted auth UI font family.
type ThemeFont struct {
	Family string `json:"family"`
}

// Theme controls branding for the hosted sign-in/register/reset/invite HTML pages.
type Theme struct {
	Title      string       `json:"title"`
	Favicon    string       `json:"favicon"`
	Logo       *ColorScheme `json:"logo"`
	Background *ColorScheme `json:"background"`
	Primary    *ColorScheme `json:"primary"`
	Font       *ThemeFont   `json:"font"`
	Radius     string       `json:"radius"`
	CSS        string       `json:"css"`
}

const interFontFace = `@font-face {
  font-family: "Inter Variable";
  src: url("/static/inter-latin.woff2") format("woff2-variations");
  font-weight: 100 900;
  font-style: normal;
  font-display: swap;
}`

// DefaultTheme returns the built-in Plat5 hosted login theme.
func DefaultTheme(displayName string) Theme {
	return Theme{
		Title:   displayName,
		Favicon: "/static/favicon.svg",
		Logo: &ColorScheme{
			Light: "/static/wordmark.svg",
			Dark:  "/static/wordmark-dark.svg",
		},
		Background: &ColorScheme{
			Light: "#f2f2ef",
			Dark:  "#0f1013",
		},
		Primary: &ColorScheme{
			Light: "#2b33f5",
			Dark:  "#4a52ff",
		},
		Font: &ThemeFont{
			Family: `"Inter Variable", Inter, ui-sans-serif, system-ui, sans-serif`,
		},
		Radius: "sm",
		CSS:    interFontFace + "\n:root { color-scheme: light dark; }",
	}
}

func readBoundedFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err == nil && info.Size() > maxConfigFileBytes {
		return nil, fmt.Errorf("file exceeds %d bytes", maxConfigFileBytes)
	}
	limited := io.LimitReader(f, maxConfigFileBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxConfigFileBytes {
		return nil, fmt.Errorf("file exceeds %d bytes", maxConfigFileBytes)
	}
	return raw, nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON content")
	}
	return nil
}

func hasStyleBreakout(s string) bool {
	return strings.Contains(strings.ToLower(s), "</style")
}

func hasUnsafeStyleToken(s string) bool {
	return strings.ContainsAny(s, "<>;{}\r\n")
}

// LoadTheme reads AUTH_THEME_FILE if set, or returns DefaultTheme.
func LoadTheme(displayName, themeFile string, readFile func(string) ([]byte, error)) (Theme, error) {
	path := strings.TrimSpace(themeFile)
	if path == "" {
		return DefaultTheme(displayName), nil
	}
	if readFile == nil {
		readFile = readBoundedFile
	}
	raw, err := readFile(path)
	if err != nil {
		return Theme{}, fmt.Errorf("AUTH_THEME_FILE: cannot read %s: %w", path, err)
	}
	if len(raw) > maxConfigFileBytes {
		return Theme{}, fmt.Errorf("AUTH_THEME_FILE: file exceeds %d bytes (%s)", maxConfigFileBytes, path)
	}
	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawObj); err != nil || rawObj == nil {
		return Theme{}, fmt.Errorf("AUTH_THEME_FILE: must be a JSON object (%s)", path)
	}
	var theme Theme
	if err := decodeStrictJSON(raw, &theme); err != nil {
		return Theme{}, fmt.Errorf("AUTH_THEME_FILE: invalid theme JSON (%s): %w", path, err)
	}
	if hasStyleBreakout(theme.CSS) {
		return Theme{}, fmt.Errorf("AUTH_THEME_FILE: css must not contain </style> (%s)", path)
	}
	for _, cs := range []*ColorScheme{theme.Background, theme.Primary} {
		if cs != nil && (hasUnsafeStyleToken(cs.Light) || hasUnsafeStyleToken(cs.Dark)) {
			return Theme{}, fmt.Errorf("AUTH_THEME_FILE: color values must not contain CSS/HTML control characters (%s)", path)
		}
	}
	if theme.Font != nil && hasUnsafeStyleToken(theme.Font.Family) {
		return Theme{}, fmt.Errorf("AUTH_THEME_FILE: font.family must not contain CSS/HTML control characters (%s)", path)
	}
	if strings.TrimSpace(theme.Title) == "" {
		theme.Title = displayName
	}
	return theme, nil
}

// OAuthClientConfig defines one allowed public PKCE client.
type OAuthClientConfig struct {
	ID           string   `json:"id"`
	RedirectURIs []string `json:"redirect_uris"`
	Audiences    []string `json:"audiences"`
}

// AuthorizeDecision reports the per-dimension decision on /authorize.
type AuthorizeDecision struct {
	ClientAllowed   bool
	RedirectAllowed bool
	AudienceAllowed bool
	Allowed         bool
}

// ClientRegistry stores validated OAuth/OIDC clients.
type ClientRegistry struct {
	byID       map[string]OAuthClientConfig
	orderedIDs []string
}

// NewClientRegistry constructs a ClientRegistry from validated client configs.
func NewClientRegistry(clients []OAuthClientConfig) *ClientRegistry {
	reg := &ClientRegistry{
		byID:       make(map[string]OAuthClientConfig, len(clients)),
		orderedIDs: make([]string, 0, len(clients)),
	}
	for _, c := range clients {
		cp := OAuthClientConfig{
			ID:           c.ID,
			RedirectURIs: append([]string(nil), c.RedirectURIs...),
			Audiences:    append([]string(nil), c.Audiences...),
		}
		reg.byID[cp.ID] = cp
		reg.orderedIDs = append(reg.orderedIDs, cp.ID)
	}
	return reg
}

func (r *ClientRegistry) Get(clientID string) (OAuthClientConfig, bool) {
	c, ok := r.byID[clientID]
	return c, ok
}

func (r *ClientRegistry) ListIDs() []string {
	return append([]string(nil), r.orderedIDs...)
}

func (r *ClientRegistry) FirstID() string {
	if len(r.orderedIDs) == 0 {
		return ""
	}
	return r.orderedIDs[0]
}

func (r *ClientRegistry) IsAudienceAllowed(clientID string, audience string) bool {
	client, ok := r.byID[clientID]
	if !ok {
		return false
	}
	if len(client.Audiences) == 0 {
		return audience == "" || audience == client.ID
	}
	if audience == "" {
		return false
	}
	for _, a := range client.Audiences {
		if a == audience {
			return true
		}
	}
	return false
}

func (r *ClientRegistry) CheckAuthorize(clientID, redirectURI, audience string) AuthorizeDecision {
	client, ok := r.byID[clientID]
	if !ok {
		return AuthorizeDecision{}
	}
	redirectAllowed := false
	if redirectURI != "" {
		for _, u := range client.RedirectURIs {
			if u == redirectURI {
				redirectAllowed = true
				break
			}
		}
	}
	audAllowed := r.IsAudienceAllowed(client.ID, audience)
	return AuthorizeDecision{
		ClientAllowed:   true,
		RedirectAllowed: redirectAllowed,
		AudienceAllowed: audAllowed,
		Allowed:         redirectAllowed && audAllowed,
	}
}

func (r *ClientRegistry) CheckRefresh(clientID, audience string) bool {
	return r.IsAudienceAllowed(clientID, audience)
}

// ValidateRedirectURI validates an http:// or https:// redirect URI without fragment (RFC 6749 §3.1.2).
func ValidateRedirectURI(raw, source string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return "", fmt.Errorf("invalid redirect URI in %s: must be a non-empty http:// or https:// URL without surrounding whitespace", source)
	}
	if strings.Contains(raw, "#") {
		return "", fmt.Errorf("invalid redirect URI %q in %s: fragment (#) is not allowed per RFC 6749 §3.1.2", raw, source)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid redirect URI %q in %s: must use http:// or https:// scheme with a host", raw, source)
	}
	return raw, nil
}

// LoadClientsConfig parses AUTH_CLIENTS_FILE or flat AUTH_ALLOWED_* env vars (mutually exclusive).
func LoadClientsConfig(getenv func(string) string, readFile func(string) ([]byte, error)) (*ClientRegistry, error) {
	clientsFile := strings.TrimSpace(getenv("AUTH_CLIENTS_FILE"))
	flatVars := []string{"AUTH_ALLOWED_CLIENTS", "AUTH_ALLOWED_REDIRECT_URIS", "AUTH_ALLOWED_AUDIENCES"}

	if clientsFile != "" {
		var conflicts []string
		for _, name := range flatVars {
			if strings.TrimSpace(getenv(name)) != "" {
				conflicts = append(conflicts, name)
			}
		}
		if len(conflicts) > 0 {
			return nil, fmt.Errorf("AUTH_CLIENTS_FILE cannot be combined with %s; remove the flat env vars or unset AUTH_CLIENTS_FILE", strings.Join(conflicts, ", "))
		}
		if readFile == nil {
			readFile = readBoundedFile
		}
		raw, err := readFile(clientsFile)
		if err != nil {
			return nil, fmt.Errorf("AUTH_CLIENTS_FILE: cannot read %s: %w", clientsFile, err)
		}
		if len(raw) > maxConfigFileBytes {
			return nil, fmt.Errorf("AUTH_CLIENTS_FILE: file exceeds %d bytes (%s)", maxConfigFileBytes, clientsFile)
		}
		var entries []struct {
			ID           *string  `json:"id"`
			RedirectURIs []string `json:"redirect_uris"`
			Audiences    []string `json:"audiences"`
		}
		if err := decodeStrictJSON(raw, &entries); err != nil {
			return nil, fmt.Errorf("AUTH_CLIENTS_FILE: invalid JSON (%s): %w", clientsFile, err)
		}
		if len(entries) == 0 {
			return nil, fmt.Errorf("AUTH_CLIENTS_FILE: must be a non-empty JSON array of client objects (%s)", clientsFile)
		}
		seen := make(map[string]bool, len(entries))
		clients := make([]OAuthClientConfig, 0, len(entries))
		for i, e := range entries {
			ctx := fmt.Sprintf("AUTH_CLIENTS_FILE[%d]", i)
			if e.ID == nil || *e.ID == "" || strings.TrimSpace(*e.ID) != *e.ID {
				return nil, fmt.Errorf("%s.id: must be a non-empty string without surrounding whitespace", ctx)
			}
			if seen[*e.ID] {
				return nil, fmt.Errorf("%s.id: duplicate client id %q", ctx, *e.ID)
			}
			seen[*e.ID] = true
			if e.RedirectURIs == nil {
				return nil, fmt.Errorf("%s.redirect_uris: must be an array of http(s) URLs", ctx)
			}
			redirects := make([]string, 0, len(e.RedirectURIs))
			for j, u := range e.RedirectURIs {
				v, err := ValidateRedirectURI(u, fmt.Sprintf("%s.redirect_uris[%d]", ctx, j))
				if err != nil {
					return nil, err
				}
				redirects = append(redirects, v)
			}
			audiences := make([]string, 0, len(e.Audiences))
			for j, a := range e.Audiences {
				if a == "" || strings.TrimSpace(a) != a {
					return nil, fmt.Errorf("%s.audiences[%d]: must be a non-empty string without surrounding whitespace", ctx, j)
				}
				if a == "*" {
					return nil, fmt.Errorf("%s.audiences[%d]: wildcard audience \"*\" is forbidden", ctx, j)
				}
				audiences = append(audiences, a)
			}
			clients = append(clients, OAuthClientConfig{
				ID:           *e.ID,
				RedirectURIs: redirects,
				Audiences:    audiences,
			})
		}
		return NewClientRegistry(clients), nil
	}

	rawClients := splitCSV(getenv("AUTH_ALLOWED_CLIENTS"))
	if len(rawClients) > 1 {
		return nil, fmt.Errorf("AUTH_ALLOWED_CLIENTS supports at most 1 client (got %d); use AUTH_CLIENTS_FILE to configure multiple clients with per-client redirect URIs and audiences", len(rawClients))
	}
	clientID := "plat5"
	if len(rawClients) == 1 {
		clientID = rawClients[0]
	}
	rawRedirects := splitCSV(getenv("AUTH_ALLOWED_REDIRECT_URIS"))
	redirects := make([]string, 0, len(rawRedirects))
	for _, u := range rawRedirects {
		v, err := ValidateRedirectURI(u, "AUTH_ALLOWED_REDIRECT_URIS")
		if err != nil {
			return nil, err
		}
		redirects = append(redirects, v)
	}
	audiences := splitCSV(getenv("AUTH_ALLOWED_AUDIENCES"))
	for _, a := range audiences {
		if a == "*" {
			return nil, errors.New(`AUTH_ALLOWED_AUDIENCES: wildcard audience "*" is forbidden`)
		}
	}
	return NewClientRegistry([]OAuthClientConfig{{
		ID:           clientID,
		RedirectURIs: redirects,
		Audiences:    audiences,
	}}), nil
}

// ParsePublicIssuerURL validates PUBLIC_ISSUER_URL as a bare http:// or https:// origin.
func ParsePublicIssuerURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if strings.ContainsAny(trimmed, "?#") {
		return nil, fmt.Errorf("invalid PUBLIC_ISSUER_URL %q: want a bare http:// or https:// origin without path, query, or fragment", trimmed)
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("invalid PUBLIC_ISSUER_URL %q: want a bare http:// or https:// origin without path, query, or fragment", trimmed)
	}
	if u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("invalid PUBLIC_ISSUER_URL %q: want a bare http:// or https:// origin without path, query, or fragment", trimmed)
	}
	u.Path = ""
	u.RawPath = ""
	return u, nil
}

// FormatOrigin returns scheme://host without a trailing slash.
func FormatOrigin(u *url.URL) string {
	return u.Scheme + "://" + u.Host
}

// ParseAllowedOrigins validates comma-separated bare http(s) origins for CORS.
func ParseAllowedOrigins(raw string) ([]string, error) {
	entries := splitCSV(raw)
	if len(entries) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		if strings.ContainsAny(entry, "?#") || strings.HasSuffix(entry, "/") {
			return nil, fmt.Errorf("invalid AUTH_ALLOWED_ORIGINS entry %q: must be a bare http:// or https:// origin", entry)
		}
		u, err := url.Parse(entry)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
			return nil, fmt.Errorf("invalid AUTH_ALLOWED_ORIGINS entry %q: must be a bare http:// or https:// origin", entry)
		}
		out = append(out, FormatOrigin(u))
	}
	return out, nil
}

// TrustedProxies holds CIDR ranges whose X-Forwarded-For header is trusted.
type TrustedProxies struct {
	prefixes []netip.Prefix
}

// ParseTrustedProxies parses a comma-separated list of IP addresses or CIDRs.
func ParseTrustedProxies(raw string) (*TrustedProxies, error) {
	entries := splitCSV(raw)
	if len(entries) == 0 {
		return &TrustedProxies{}, nil
	}
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, entry := range entries {
		if strings.Contains(entry, "/") {
			p, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, fmt.Errorf("invalid TRUSTED_PROXIES entry %q: %w", entry, err)
			}
			addr := p.Addr()
			if addr.Is4In6() {
				unmapped := addr.Unmap()
				bits := p.Bits() - 96
				if bits < 0 {
					bits = 0
				}
				p = netip.PrefixFrom(unmapped, bits)
			}
			prefixes = append(prefixes, p.Masked())
		} else {
			addr, err := netip.ParseAddr(entry)
			if err != nil || addr.Zone() != "" {
				return nil, fmt.Errorf("invalid TRUSTED_PROXIES entry %q: not an IP address or CIDR", entry)
			}
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return &TrustedProxies{prefixes: prefixes}, nil
}

// TrustsAddr reports whether a remote address (host or host:port) is in TRUSTED_PROXIES.
func (tp *TrustedProxies) TrustsAddr(remoteAddr string) bool {
	peer := strings.TrimSpace(remoteAddr)
	if peer == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	addr, err := netip.ParseAddr(peer)
	if err != nil {
		return false
	}
	return tp.trusts(addr)
}

func (tp *TrustedProxies) trusts(addr netip.Addr) bool {
	if tp == nil || len(tp.prefixes) == 0 {
		return false
	}
	addr = addr.Unmap()
	for _, p := range tp.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Resolve determines the effective client IP from direct RemoteAddr and X-Forwarded-For,
// walking X-Forwarded-For right-to-left past trusted proxies to the first untrusted hop.
func (tp *TrustedProxies) Resolve(remoteAddr, forwardedFor string) string {
	peer := strings.TrimSpace(remoteAddr)
	if peer == "" {
		return "unknown"
	}
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	addr, err := netip.ParseAddr(peer)
	if err != nil {
		return peer
	}
	addr = addr.Unmap()
	if !tp.trusts(addr) || strings.TrimSpace(forwardedFor) == "" {
		return addr.String()
	}
	hops := strings.Split(forwardedFor, ",")
	client := addr
	for i := len(hops) - 1; i >= 0; i-- {
		hopStr := strings.TrimSpace(hops[i])
		hop, err := netip.ParseAddr(hopStr)
		if err != nil || hop.Zone() != "" {
			return client.String()
		}
		client = hop.Unmap()
		if !tp.trusts(client) {
			return client.String()
		}
	}
	return client.String()
}

// ParseStrictBool parses unset/""/"false" -> false, "true" -> true, anything else -> error.
func ParseStrictBool(name, raw string) (bool, error) {
	v := strings.TrimSpace(raw)
	switch v {
	case "", "false":
		return false, nil
	case "true":
		return true, nil
	default:
		return false, fmt.Errorf("invalid %s %q: must be \"true\" or \"false\"", name, v)
	}
}

// ParseDefaultTrueBool parses unset/""/"true" -> true, "false" -> false, anything else -> error.
func ParseDefaultTrueBool(name, raw string) (bool, error) {
	v := strings.TrimSpace(raw)
	switch v {
	case "", "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("invalid %s %q: must be \"true\" or \"false\"", name, v)
	}
}

// ParseDevUsers parses comma-separated email:password pairs from AUTH_DEV_USERS.
func ParseDevUsers(raw string) ([]DevUser, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	var out []DevUser
	for _, pair := range strings.Split(trimmed, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		email, pass, ok := strings.Cut(pair, ":")
		email = strings.ToLower(strings.TrimSpace(email))
		if !ok || !strings.Contains(email, "@") || pass == "" {
			return nil, fmt.Errorf("AUTH_DEV_USERS: expected email:password, got %q", email)
		}
		if len(pass) < crypto.MinPasswordLength {
			return nil, fmt.Errorf("AUTH_DEV_USERS: password for %s must be at least %d characters", email, crypto.MinPasswordLength)
		}
		if len(pass) > crypto.MaxPasswordLength {
			return nil, fmt.Errorf("AUTH_DEV_USERS: password for %s must be at most %d characters", email, crypto.MaxPasswordLength)
		}
		out = append(out, DevUser{Email: email, Password: pass})
	}
	return out, nil
}

// ParsePort parses a TCP port env var with fallback.
func ParsePort(name, raw string, fallback int) (int, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return fallback, nil
	}
	p, err := strconv.Atoi(v)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid %s %q: must be a port number between 1 and 65535", name, v)
	}
	return p, nil
}

// ParseTTL parses compact durations like "30m", "24h", "7d" (default 7d, max 3650d).
var ttlRe = regexp.MustCompile(`^(\d+)([mhd])$`)

func ParseTTL(raw string) (time.Duration, error) {
	input := strings.ToLower(strings.TrimSpace(raw))
	if input == "" {
		input = "7d"
	}
	m := ttlRe.FindStringSubmatch(input)
	if m == nil {
		return 0, fmt.Errorf("invalid TTL %q: expected <number><m|h|d>, e.g. 24h or 7d", raw)
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid TTL %q: must be positive", raw)
	}
	var unit time.Duration
	switch m[2] {
	case "m":
		unit = time.Minute
	case "h":
		unit = time.Hour
	default:
		unit = 24 * time.Hour
	}
	maxUnits := int64(maxTTLDuration / unit)
	if n > maxUnits {
		return 0, fmt.Errorf("invalid TTL %q: exceeds maximum of 3650d", raw)
	}
	return time.Duration(n) * unit, nil
}

// ParseSMTPConfig parses optional outbound SMTP settings from getenv.
func ParseSMTPConfig(getenv func(string) string) (SMTPConfig, error) {
	smtpPort, err := ParsePort("SMTP_PORT", getenv("SMTP_PORT"), 587)
	if err != nil {
		return SMTPConfig{}, err
	}
	smtpTLSInsecure, err := ParseStrictBool("SMTP_TLS_INSECURE", getenv("SMTP_TLS_INSECURE"))
	if err != nil {
		return SMTPConfig{}, err
	}
	return SMTPConfig{
		Host:        strings.TrimSpace(getenv("SMTP_HOST")),
		Port:        smtpPort,
		User:        strings.TrimSpace(getenv("SMTP_USER")),
		Pass:        getenv("SMTP_PASS"),
		From:        strings.TrimSpace(getenv("SMTP_FROM")),
		TLSInsecure: smtpTLSInsecure,
	}, nil
}

// Load parses and validates the complete server configuration from getenv.
func Load(getenv func(string) string) (*Config, error) {
	dbURL := strings.TrimSpace(getenv("DATABASE_URL"))
	if dbURL == "" {
		return nil, errors.New("DATABASE_URL must be set")
	}
	port, err := ParsePort("PORT", getenv("PORT"), 5000)
	if err != nil {
		return nil, err
	}
	internalPort, err := ParsePort("INTERNAL_PORT", getenv("INTERNAL_PORT"), 5001)
	if err != nil {
		return nil, err
	}
	if port == internalPort {
		return nil, fmt.Errorf("INTERNAL_PORT (%d) must differ from PORT (%d)", internalPort, port)
	}
	logLevel, err := telemetry.ParseLogLevel(getenv("LOG_LEVEL"))
	if err != nil {
		return nil, err
	}
	displayName := strings.TrimSpace(getenv("AUTH_DISPLAY_NAME"))
	if displayName == "" {
		displayName = "Plat5"
	}
	theme, err := LoadTheme(displayName, getenv("AUTH_THEME_FILE"), nil)
	if err != nil {
		return nil, err
	}
	publicIssuer, err := ParsePublicIssuerURL(getenv("PUBLIC_ISSUER_URL"))
	if err != nil {
		return nil, err
	}
	keyRing, err := crypto.ParseKeyRing(getenv("AUTH_KEY_ENCRYPTION_KEY"))
	if err != nil {
		return nil, err
	}
	clients, err := LoadClientsConfig(getenv, nil)
	if err != nil {
		return nil, err
	}
	allowedOrigins, err := ParseAllowedOrigins(getenv("AUTH_ALLOWED_ORIGINS"))
	if err != nil {
		return nil, err
	}
	trustedProxies, err := ParseTrustedProxies(getenv("TRUSTED_PROXIES"))
	if err != nil {
		return nil, err
	}
	disableSignup, err := ParseStrictBool("AUTH_DISABLE_SIGNUP", getenv("AUTH_DISABLE_SIGNUP"))
	if err != nil {
		return nil, err
	}
	tokenEmail, err := ParseDefaultTrueBool("AUTH_TOKEN_EMAIL", getenv("AUTH_TOKEN_EMAIL"))
	if err != nil {
		return nil, err
	}
	devMode, err := ParseStrictBool("AUTH_DEV_MODE", getenv("AUTH_DEV_MODE"))
	if err != nil {
		return nil, err
	}
	if !devMode && publicIssuer == nil {
		return nil, errors.New("PUBLIC_ISSUER_URL must be set unless AUTH_DEV_MODE=true")
	}
	if !devMode && keyRing == nil {
		return nil, errors.New("AUTH_KEY_ENCRYPTION_KEY must be set unless AUTH_DEV_MODE=true")
	}
	devUsers, err := ParseDevUsers(getenv("AUTH_DEV_USERS"))
	if err != nil {
		return nil, err
	}
	if len(devUsers) > 0 && !devMode {
		return nil, errors.New("AUTH_DEV_USERS needs AUTH_DEV_MODE=true")
	}
	smtpCfg, err := ParseSMTPConfig(getenv)
	if err != nil {
		return nil, err
	}
	if !devMode && !disableSignup && !smtpCfg.Configured() {
		return nil, errors.New("SMTP_HOST, SMTP_USER, SMTP_PASS, and SMTP_FROM must be set unless AUTH_DEV_MODE=true or AUTH_DISABLE_SIGNUP=true")
	}
	argonConcurrency, err := crypto.ParseArgon2Concurrency(getenv("AUTH_ARGON2_CONCURRENCY"))
	if err != nil {
		return nil, err
	}

	return &Config{
		DatabaseURL:       dbURL,
		Port:              port,
		InternalPort:      internalPort,
		LogLevel:          logLevel,
		DisplayName:       displayName,
		Theme:             theme,
		PublicIssuerURL:   publicIssuer,
		KeyRing:           keyRing,
		Clients:           clients,
		AllowedOrigins:    allowedOrigins,
		TrustedProxies:    trustedProxies,
		DisableSignup:     disableSignup,
		HidePasswordReset: disableSignup && !smtpCfg.Configured(),
		TokenEmail:        tokenEmail,
		DevMode:           devMode,
		DevUsers:          devUsers,
		SMTP:              smtpCfg,
		Argon2Concurrency: argonConcurrency,
	}, nil
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}
