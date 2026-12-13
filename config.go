// Package mcpoauth implements an OAuth 2.1 PKCE S256 authorization server with
// Dynamic Client Registration, refresh token rotation, and a Streamable HTTP
// JSON-RPC 2.0 Model Context Protocol (MCP) server for Laravel Go applications.
package mcpoauth

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"path"
	"strings"
	"time"

	"go.laravel.com/config"
)

const (
	DefaultAppName        = "Laravel App"
	DefaultServerVersion  = "1.0.0"
	DefaultAppDescription = "API and MCP server"
	DefaultMCPPath        = "/api/mcp"
	DefaultRESTBasePath   = "/api/rest"
	DefaultAPIKeysPath    = "/settings"
	DefaultReadScope      = "mcp:read"
	DefaultWriteScope     = "mcp:write"

	DefaultCodeTTL         = 5 * time.Minute
	DefaultTokenTTL        = 8 * time.Hour
	DefaultRefreshTokenTTL = 30 * 24 * time.Hour
	DefaultClientTTL       = 30 * 24 * time.Hour
	DefaultMaxClients      = 2048
)

var defaultHTTPSRedirects = []string{
	"https://chatgpt.com/connector/oauth/",
	"https://chatgpt.com/aip/oauth/callback",
	"https://claude.ai/api/mcp/auth_callback",
}

// Config configures the OAuth 2.1 authorization server and MCP JSON-RPC endpoint.
type Config struct {
	AppName        string
	ServerVersion  string
	AppDescription string

	// BaseURL is the canonical public origin (e.g. "https://api.example.com").
	// Never derived from untrusted proxy headers.
	BaseURL string

	// MCPPath is the mounted Streamable HTTP MCP route (default "/api/mcp").
	MCPPath string

	RESTBasePath string
	OpenAPIPath  string
	APIKeysPath  string

	ReadScope  string
	WriteScope string

	CodeTTL         time.Duration
	TokenTTL        time.Duration
	RefreshTokenTTL time.Duration
	ClientTTL       time.Duration

	AllowDynamicRegistration bool
	AllowLoopbackRedirects   bool
	AllowedRedirectPrefixes  []string

	// DisableLlmsTxt prevents Register from auto-mounting GET /llms.txt so apps
	// serving their own custom /llms.txt route do not collide.
	DisableLlmsTxt bool

	// AllowUnauthenticatedDiscovery lets MCP clients (such as ChatGPT and Claude)
	// invoke initialize, notifications/*, ping, tools/list, and resources/list
	// without a bearer token, challenging only on tools/call and resources/read
	// with both an HTTP WWW-Authenticate header and JSON-RPC _meta["mcp/www_authenticate"].
	AllowUnauthenticatedDiscovery bool

	// IssueRefreshTokens controls whether /oauth/token mints rotating refresh tokens.
	// Enabled by default.
	IssueRefreshTokens bool

	// Store persists OAuth clients, codes, access tokens, and refresh tokens.
	// Defaults to an in-memory thread-safe store.
	Store Store

	// TokenVerifier optionally verifies non-mcpoauth Bearer tokens (for example,
	// BetterAuth OAuth 2.1 access tokens via NewBetterAuthTokenVerifier) before
	// falling back to raw API key verification.
	TokenVerifier TokenVerifier

	// KeyLookup optionally re-verifies an API key by Caller.APIKeyID instead of
	// persisting the raw API key inside OAuth code/token records.
	KeyLookup func(ctx context.Context, apiKeyID string) (*Caller, error)

	// EncryptionKey is used to derive an AES-256-GCM key for sealing persisted
	// API keys at rest when KeyLookup is not configured. Falls back to
	// MCP_ENCRYPTION_KEY and Laravel's APP_KEY.
	EncryptionKey string

	// Now returns the current time. Defaults to time.Now().UTC().
	Now func() time.Time
}

// DefaultConfig returns a Config initialized with secure defaults.
func DefaultConfig() Config {
	return Config{
		AppName:                  DefaultAppName,
		ServerVersion:            DefaultServerVersion,
		AppDescription:           DefaultAppDescription,
		MCPPath:                  DefaultMCPPath,
		RESTBasePath:             DefaultRESTBasePath,
		APIKeysPath:              DefaultAPIKeysPath,
		ReadScope:                DefaultReadScope,
		WriteScope:               DefaultWriteScope,
		CodeTTL:                  DefaultCodeTTL,
		TokenTTL:                 DefaultTokenTTL,
		RefreshTokenTTL:          DefaultRefreshTokenTTL,
		ClientTTL:                DefaultClientTTL,
		AllowDynamicRegistration: true,
		AllowLoopbackRedirects:   true,
		IssueRefreshTokens:       true,
	}
}

func configFromEnv(env *config.Env) Config {
	cfg := DefaultConfig()
	if env == nil {
		return cfg
	}

	cfg.AppName = env.String("MCP_APP_NAME", DefaultAppName)
	cfg.ServerVersion = env.String("MCP_SERVER_VERSION", DefaultServerVersion)
	cfg.AppDescription = env.String("MCP_APP_DESCRIPTION", DefaultAppDescription)
	cfg.BaseURL = env.String("MCP_BASE_URL", "")
	cfg.MCPPath = env.String("MCP_PATH", DefaultMCPPath)
	cfg.RESTBasePath = env.String("MCP_REST_BASE_PATH", DefaultRESTBasePath)
	cfg.OpenAPIPath = env.String("MCP_OPENAPI_PATH", "")
	cfg.APIKeysPath = env.String("MCP_API_KEYS_PATH", DefaultAPIKeysPath)
	cfg.ReadScope = env.String("MCP_READ_SCOPE", DefaultReadScope)
	cfg.WriteScope = env.String("MCP_WRITE_SCOPE", DefaultWriteScope)

	if secs := env.Int("MCP_CODE_TTL_SECS", int(DefaultCodeTTL/time.Second)); secs > 0 {
		cfg.CodeTTL = time.Duration(secs) * time.Second
	}
	if secs := env.Int("MCP_TOKEN_TTL_SECS", int(DefaultTokenTTL/time.Second)); secs > 0 {
		cfg.TokenTTL = time.Duration(secs) * time.Second
	}
	if secs := env.Int("MCP_REFRESH_TOKEN_TTL_SECS", int(DefaultRefreshTokenTTL/time.Second)); secs > 0 {
		cfg.RefreshTokenTTL = time.Duration(secs) * time.Second
	}
	if secs := env.Int("MCP_CLIENT_TTL_SECS", int(DefaultClientTTL/time.Second)); secs > 0 {
		cfg.ClientTTL = time.Duration(secs) * time.Second
	}

	cfg.AllowDynamicRegistration = env.Bool("MCP_ALLOW_DYNAMIC_REGISTRATION", true)
	cfg.AllowLoopbackRedirects = env.Bool("MCP_ALLOW_LOOPBACK_REDIRECTS", true)
	cfg.DisableLlmsTxt = env.Bool("MCP_DISABLE_LLMS_TXT", false)
	cfg.AllowUnauthenticatedDiscovery = env.Bool("MCP_ALLOW_UNAUTHENTICATED_DISCOVERY", false)
	cfg.IssueRefreshTokens = env.Bool("MCP_ISSUE_REFRESH_TOKENS", true)
	cfg.EncryptionKey = env.String("MCP_ENCRYPTION_KEY", "")
	if cfg.EncryptionKey == "" {
		cfg.EncryptionKey = env.String("APP_KEY", "")
	}

	if raw := env.String("MCP_ALLOWED_REDIRECT_PREFIXES", ""); raw != "" {
		for part := range strings.SplitSeq(raw, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				cfg.AllowedRedirectPrefixes = append(cfg.AllowedRedirectPrefixes, trimmed)
			}
		}
	}

	return cfg
}

// parseCanonicalOrigin validates and normalizes a bare http(s) origin without
// userinfo, non-root path, query string, or fragment.
func parseCanonicalOrigin(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", ErrMissingCanonicalOrigin
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] <= 0x20 || trimmed[i] >= 0x7f {
			return "", fmt.Errorf("%w: invalid origin %q", ErrMissingCanonicalOrigin, trimmed)
		}
	}
	if strings.Contains(trimmed, "#") || strings.Contains(trimmed, "\\") {
		return "", fmt.Errorf("%w: invalid origin %q", ErrMissingCanonicalOrigin, trimmed)
	}
	u, err := url.Parse(trimmed)
	if err != nil ||
		(u.Scheme != "http" && u.Scheme != "https") ||
		u.Hostname() == "" ||
		u.User != nil ||
		u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") ||
		(u.RawPath != "" && u.RawPath != "/") ||
		u.RawQuery != "" ||
		u.ForceQuery ||
		u.Fragment != "" ||
		u.RawFragment != "" ||
		strings.Contains(u.Host, "@") ||
		strings.HasSuffix(u.Host, ":") {
		return "", fmt.Errorf("%w: invalid origin %q", ErrMissingCanonicalOrigin, trimmed)
	}
	return u.Scheme + "://" + u.Host, nil
}

// Validate checks startup invariants.
func (c Config) Validate() error {
	if strings.TrimSpace(c.ReadScope) == "" || strings.TrimSpace(c.WriteScope) == "" {
		return fmt.Errorf("mcpoauth: read and write scopes must not be empty")
	}
	if base := strings.TrimSpace(c.BaseURL); base != "" {
		if _, err := parseCanonicalOrigin(base); err != nil {
			return fmt.Errorf("mcpoauth: invalid BaseURL %q", base)
		}
	}
	return nil
}

// NormalizedMCPPath returns a clean leading-slash path without trailing slash.
func (c Config) NormalizedMCPPath() string {
	trimmed := strings.TrimSpace(c.MCPPath)
	if trimmed == "" || trimmed == "/" {
		return DefaultMCPPath
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	trimmed = strings.TrimRight(trimmed, "/")
	if trimmed == "" {
		return DefaultMCPPath
	}
	return trimmed
}

// EffectiveCodeTTL returns a clamped authorization code lifetime (30s..=1h).
func (c Config) EffectiveCodeTTL() time.Duration {
	if c.CodeTTL >= 30*time.Second && c.CodeTTL <= time.Hour {
		return c.CodeTTL
	}
	return DefaultCodeTTL
}

// EffectiveTokenTTL returns a clamped access token lifetime (60s..=30d).
func (c Config) EffectiveTokenTTL() time.Duration {
	if c.TokenTTL >= time.Minute && c.TokenTTL <= 30*24*time.Hour {
		return c.TokenTTL
	}
	return DefaultTokenTTL
}

// EffectiveRefreshTokenTTL returns a clamped refresh token lifetime (5m..=365d).
func (c Config) EffectiveRefreshTokenTTL() time.Duration {
	if c.RefreshTokenTTL >= 5*time.Minute && c.RefreshTokenTTL <= 365*24*time.Hour {
		return c.RefreshTokenTTL
	}
	return DefaultRefreshTokenTTL
}

// EffectiveClientTTL returns a clamped dynamic client registration lifetime (>= 5m).
func (c Config) EffectiveClientTTL() time.Duration {
	if c.ClientTTL >= 5*time.Minute {
		return c.ClientTTL
	}
	return DefaultClientTTL
}

// EffectiveHTTPSRedirectRules returns the configured HTTPS redirect allowlist or defaults.
func (c Config) EffectiveHTTPSRedirectRules() []string {
	if len(c.AllowedRedirectPrefixes) == 0 {
		out := make([]string, len(defaultHTTPSRedirects))
		copy(out, defaultHTTPSRedirects)
		return out
	}
	out := make([]string, 0, len(c.AllowedRedirectPrefixes))
	for _, s := range c.AllowedRedirectPrefixes {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func (c Config) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	default:
		return ""
	}
}

func hasPathTraversal(u *url.URL) bool {
	for _, p := range []string{u.Path, u.RawPath} {
		if p == "" {
			continue
		}
		if strings.Contains(p, "\\") {
			return true
		}
		lower := strings.ToLower(p)
		if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
			return true
		}
		for seg := range strings.SplitSeq(p, "/") {
			if seg == ".." || seg == "." {
				return true
			}
		}
	}
	return false
}

func pathMatchesRule(candidatePath, rulePath string) bool {
	cleanCand := candidatePath
	if cleanCand == "" {
		cleanCand = "/"
	}
	if rulePath == "" {
		return cleanCand == "/"
	}
	if strings.HasSuffix(rulePath, "/") {
		// Ensure path.Clean does not escape the prefix.
		cleaned := path.Clean(cleanCand)
		if strings.HasSuffix(cleanCand, "/") && !strings.HasSuffix(cleaned, "/") {
			cleaned += "/"
		}
		return strings.HasPrefix(cleaned, rulePath)
	}
	return cleanCand == rulePath
}

// IsRedirectAllowed validates rawURI against strict OAuth 2.1 redirect URI boundaries:
//   - Rejects empty, overly long (>512), control/whitespace chars, userinfo (user@host),
//     fragments (#...), opaque URIs, and path traversal segments (..).
//   - Allows http:// loopback (localhost, 127.0.0.1, [::1], any port) only when
//     AllowLoopbackRedirects is enabled (exact host check; blocks localhost.evil.com).
//   - Requires https:// URIs to match an allowed rule's exact scheme, host, port,
//     and exact or trailing-slash segment-prefixed path.
func (c Config) IsRedirectAllowed(rawURI string) bool {
	trimmed := strings.TrimSpace(rawURI)
	if trimmed == "" || len(trimmed) > 512 {
		return false
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] <= 0x20 || trimmed[i] >= 0x7f {
			return false
		}
	}
	if strings.Contains(trimmed, "#") || strings.Contains(trimmed, "\\") {
		return false
	}

	cand, err := url.Parse(trimmed)
	if err != nil || cand.Opaque != "" || cand.User != nil || cand.Fragment != "" || cand.RawFragment != "" || cand.Host == "" || strings.Contains(cand.Host, "@") {
		return false
	}
	if hasPathTraversal(cand) {
		return false
	}

	scheme := strings.ToLower(cand.Scheme)
	if scheme == "http" {
		return c.AllowLoopbackRedirects && isLoopbackHost(cand.Hostname())
	}
	if scheme != "https" {
		return false
	}

	candHost := strings.ToLower(cand.Hostname())
	candPort := effectivePort(cand)

	for _, ruleRaw := range c.EffectiveHTTPSRedirectRules() {
		rule, err := url.Parse(ruleRaw)
		if err != nil || !strings.EqualFold(rule.Scheme, "https") || rule.Host == "" || rule.User != nil || rule.Fragment != "" {
			continue
		}
		if strings.EqualFold(candHost, rule.Hostname()) &&
			candPort == effectivePort(rule) &&
			pathMatchesRule(cand.Path, rule.Path) {
			return true
		}
	}
	return false
}
