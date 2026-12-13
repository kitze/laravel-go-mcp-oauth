package mcpoauth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.laravel.com/web"
)

func applyCORSHeaders(res *web.Response) *web.Response {
	if res.Header == nil {
		res.Header = make(http.Header)
	}
	res.Header.Set("Access-Control-Allow-Origin", "*")
	res.Header.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	res.Header.Set("Access-Control-Allow-Headers", "authorization, content-type, x-api-key, mcp-protocol-version, mcp-session-id")
	res.Header.Set("Cache-Control", "no-store")
	return res
}

func applyHTMLSecurityHeaders(res *web.Response) *web.Response {
	if res.Header == nil {
		res.Header = make(http.Header)
	}
	res.Header.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'")
	res.Header.Set("Referrer-Policy", "no-referrer")
	res.Header.Set("X-Frame-Options", "DENY")
	res.Header.Set("Cache-Control", "no-store")
	return res
}

func oauthError(status int, code string, description ...string) *web.Response {
	payload := map[string]any{"error": code}
	if len(description) > 0 && description[0] != "" {
		payload["error_description"] = description[0]
	}
	return applyCORSHeaders(web.JSON(payload).WithStatus(status))
}

const (
	sealedAPIKeyPrefix = "enc:v1:"
	sealedAPIKeyAAD    = "mcpoauth:api-key:v1"
)

func deriveAPIKeySealKey(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, ErrMissingEncryptionKey
	}
	material := []byte(trimmed)
	if b64, ok := strings.CutPrefix(trimmed, "base64:"); ok {
		if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64)); err == nil && len(decoded) > 0 {
			material = decoded
		}
	}
	h := sha256.New()
	_, _ = h.Write([]byte("mcpoauth:api-key-seal:v1:"))
	_, _ = h.Write(material)
	return h.Sum(nil), nil
}

func (s *Server) apiKeySealKeys() (primary []byte, fallbacks [][]byte, err error) {
	s.ensureConfigured()
	s.mu.RLock()
	encKey := strings.TrimSpace(s.cfg.EncryptionKey)
	appKey := strings.TrimSpace(s.appKey)
	prevKeys := slices.Clone(s.prevAppKeys)
	s.mu.RUnlock()

	primaryRaw := encKey
	if primaryRaw == "" {
		primaryRaw = appKey
	}
	if primaryRaw == "" {
		return nil, nil, ErrMissingEncryptionKey
	}
	primary, err = deriveAPIKeySealKey(primaryRaw)
	if err != nil {
		return nil, nil, err
	}
	for _, k := range prevKeys {
		if derived, derr := deriveAPIKeySealKey(k); derr == nil {
			fallbacks = append(fallbacks, derived)
		}
	}
	return primary, fallbacks, nil
}

func (s *Server) sealAPIKey(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	key, _, err := s.apiKeySealKeys()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), []byte(sealedAPIKeyAAD))
	return sealedAPIKeyPrefix + base64.RawURLEncoding.EncodeToString(ciphertext), nil
}

func (s *Server) unsealAPIKey(sealed string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	encoded, ok := strings.CutPrefix(sealed, sealedAPIKeyPrefix)
	if !ok || encoded == "" {
		return "", ErrDecryptAPIKey
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", ErrDecryptAPIKey
	}
	primary, fallbacks, err := s.apiKeySealKeys()
	if err != nil {
		return "", err
	}
	tryOpen := func(key []byte) (string, bool) {
		block, err := aes.NewCipher(key)
		if err != nil {
			return "", false
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return "", false
		}
		nonceSize := gcm.NonceSize()
		if len(raw) < nonceSize+gcm.Overhead() {
			return "", false
		}
		plain, err := gcm.Open(nil, raw[:nonceSize], raw[nonceSize:], []byte(sealedAPIKeyAAD))
		if err != nil {
			return "", false
		}
		return string(plain), true
	}
	if plain, ok := tryOpen(primary); ok {
		return plain, nil
	}
	for _, fb := range fallbacks {
		if plain, ok := tryOpen(fb); ok {
			return plain, nil
		}
	}
	return "", ErrDecryptAPIKey
}

// CanonicalOrigin resolves the trusted public origin from Config.BaseURL or
// Laravel's APP_URL. It fails closed with ErrMissingCanonicalOrigin when neither
// is configured and never trusts r.Host, r.Root(), or X-Forwarded-* headers.
func (s *Server) CanonicalOrigin(_ *web.Request) (string, error) {
	s.ensureConfigured()
	s.mu.RLock()
	baseURL := strings.TrimSpace(s.cfg.BaseURL)
	appURL := strings.TrimSpace(s.appURL)
	s.mu.RUnlock()

	raw := baseURL
	if raw == "" {
		raw = appURL
	}
	if raw == "" {
		return "", ErrMissingCanonicalOrigin
	}
	return parseCanonicalOrigin(raw)
}

// ResolveGrantedScopes narrows requested scopes against the server's allowed scopes
// ({ReadScope, WriteScope}) and the caller's actual permissions.
// Defaults to least-privilege ReadScope when omitted. Rejects wildcards and unknown scopes.
func (s *Server) ResolveGrantedScopes(requestedRaw string, caller Caller) (string, error) {
	cfg := s.Config()
	trimmed := strings.TrimSpace(requestedRaw)

	if trimmed == "" {
		if caller.HasScope(cfg.ReadScope) {
			return cfg.ReadScope, nil
		}
		return "", ErrInvalidScope
	}

	granted := make([]string, 0, 2)
	for token := range strings.FieldsSeq(trimmed) {
		if token != cfg.ReadScope && token != cfg.WriteScope {
			return "", ErrInvalidScope
		}
		if !caller.HasScope(token) {
			return "", ErrInvalidScope
		}
		if !slices.Contains(granted, token) {
			granted = append(granted, token)
		}
	}
	if len(granted) == 0 {
		return "", ErrInvalidScope
	}
	return strings.Join(granted, " "), nil
}

func (s *Server) handlePreflight(_ *web.Request) *web.Response {
	return applyCORSHeaders(web.NoContent())
}

func (s *Server) handleAuthServerMetadata(r *web.Request) *web.Response {
	cfg := s.Config()
	origin, err := s.CanonicalOrigin(r)
	if err != nil {
		return oauthError(http.StatusInternalServerError, "server_error", "Canonical origin is not configured.")
	}

	grantTypes := []string{"authorization_code"}
	if cfg.IssueRefreshTokens {
		grantTypes = append(grantTypes, "refresh_token")
	}

	meta := map[string]any{
		"issuer":                                origin,
		"authorization_endpoint":                origin + "/oauth/authorize",
		"token_endpoint":                        origin + "/oauth/token",
		"response_types_supported":              []string{"code"},
		"grant_types_supported":                 grantTypes,
		"code_challenge_methods_supported":      []string{"S256"},
		"token_endpoint_auth_methods_supported": []string{"none", "client_secret_post", "client_secret_basic"},
		"scopes_supported":                      []string{cfg.ReadScope, cfg.WriteScope},
	}
	if cfg.AllowDynamicRegistration {
		meta["registration_endpoint"] = origin + "/oauth/register"
	}
	return applyCORSHeaders(web.JSON(meta))
}

func (s *Server) handleProtectedResourceMetadata(r *web.Request) *web.Response {
	cfg := s.Config()
	origin, err := s.CanonicalOrigin(r)
	if err != nil {
		return oauthError(http.StatusInternalServerError, "server_error", "Canonical origin is not configured.")
	}
	mcpPath := cfg.NormalizedMCPPath()

	return applyCORSHeaders(web.JSON(map[string]any{
		"resource":                 origin + mcpPath,
		"authorization_servers":    []string{origin},
		"scopes_supported":         []string{cfg.ReadScope, cfg.WriteScope},
		"bearer_methods_supported": []string{"header"},
	}))
}

const maxRequestBodyBytes = 2 << 20 // 2 MiB

func readBoundedBody(r *web.Request) ([]byte, bool, error) {
	if r.Body == nil {
		return nil, false, nil
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, true, nil
		}
		var webErr *web.Error
		if errors.As(err, &webErr) && webErr != nil && webErr.Status == http.StatusRequestEntityTooLarge {
			return nil, true, nil
		}
		return nil, false, err
	}
	if len(raw) > maxRequestBodyBytes {
		return nil, true, nil
	}
	return raw, false, nil
}

func (s *Server) handleRegisterClient(r *web.Request) *web.Response {
	cfg := s.Config()
	if !cfg.AllowDynamicRegistration {
		return oauthError(http.StatusForbidden, "access_denied", "Dynamic client registration is disabled.")
	}

	rawBody, tooLarge, err := readBoundedBody(r)
	if tooLarge {
		return oauthError(http.StatusRequestEntityTooLarge, "invalid_request", "Request body too large.")
	}
	if err != nil || len(rawBody) == 0 {
		return oauthError(http.StatusBadRequest, "invalid_client_metadata")
	}
	var body map[string]any
	if err := json.Unmarshal(rawBody, &body); err != nil {
		return oauthError(http.StatusBadRequest, "invalid_client_metadata")
	}

	rawURIs, ok := body["redirect_uris"].([]any)
	if !ok || len(rawURIs) == 0 || len(rawURIs) > 10 {
		return oauthError(http.StatusBadRequest, "invalid_redirect_uri")
	}

	redirectURIs := make([]string, 0, len(rawURIs))
	for _, entry := range rawURIs {
		uri, ok := entry.(string)
		if !ok || !cfg.IsRedirectAllowed(uri) {
			return oauthError(http.StatusBadRequest, "invalid_redirect_uri")
		}
		redirectURIs = append(redirectURIs, uri)
	}

	authMethod := "none"
	if rawMethod, exists := body["token_endpoint_auth_method"]; exists && rawMethod != nil {
		m, ok := rawMethod.(string)
		if !ok || (m != "none" && m != "client_secret_post" && m != "client_secret_basic") {
			return oauthError(http.StatusBadRequest, "invalid_client_metadata")
		}
		authMethod = m
	}

	idSuffix, err := randomToken(18)
	if err != nil {
		return web.Fail(err)
	}
	clientID := "mcp_client_" + idSuffix

	var clientSecret, secretHash string
	if authMethod != "none" {
		secSuffix, err := randomToken(24)
		if err != nil {
			return web.Fail(err)
		}
		clientSecret = "mcp_sec_" + secSuffix
		secretHash = HashToken("client-secret", clientSecret)
	}

	now := cfg.now()
	client := &Client{
		ClientID:                clientID,
		ClientSecretHash:        secretHash,
		RedirectURIs:            redirectURIs,
		TokenEndpointAuthMethod: authMethod,
		CreatedAt:               now,
		ExpiresAt:               now.Add(cfg.EffectiveClientTTL()),
	}

	if err := s.Store().SaveClient(r.Context(), client); err != nil {
		if errors.Is(err, ErrClientStoreFull) {
			return oauthError(http.StatusTooManyRequests, "temporarily_unavailable", "Client registration capacity reached.")
		}
		return web.Fail(err)
	}

	grantTypes := []string{"authorization_code"}
	if cfg.IssueRefreshTokens {
		grantTypes = append(grantTypes, "refresh_token")
	}

	resp := map[string]any{
		"client_id":                  clientID,
		"redirect_uris":              redirectURIs,
		"token_endpoint_auth_method": authMethod,
		"grant_types":                grantTypes,
		"response_types":             []string{"code"},
	}
	if clientSecret != "" {
		resp["client_secret"] = clientSecret
		resp["client_secret_expires_at"] = client.ExpiresAt.Unix()
	}

	return applyCORSHeaders(web.JSON(resp).WithStatus(http.StatusCreated))
}

func redirectURIMatches(registered, presented string) bool {
	if registered == presented {
		return true
	}
	// RFC 8252 §7.3 / OAuth 2.1 §8.4.2: loopback http:// redirects allow any port.
	ru, err1 := url.Parse(registered)
	pu, err2 := url.Parse(presented)
	if err1 != nil || err2 != nil {
		return false
	}
	if !strings.EqualFold(ru.Scheme, "http") || !strings.EqualFold(pu.Scheme, "http") {
		return false
	}
	if !isLoopbackHost(ru.Hostname()) || !isLoopbackHost(pu.Hostname()) {
		return false
	}
	return strings.EqualFold(ru.Hostname(), pu.Hostname()) &&
		ru.Path == pu.Path &&
		ru.RawQuery == pu.RawQuery
}

func (s *Server) resolveRegisteredClient(ctx context.Context, clientID, redirectURI string) (*Client, error) {
	cfg := s.Config()
	if !cfg.IsRedirectAllowed(redirectURI) {
		return nil, nil
	}
	client, err := s.Store().GetClient(ctx, clientID, cfg.now())
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if slices.ContainsFunc(client.RedirectURIs, func(reg string) bool {
		return redirectURIMatches(reg, redirectURI)
	}) {
		return client, nil
	}
	return nil, nil
}

// IssueCodeInput holds parameters for programmatically issuing an OAuth 2.1 PKCE authorization code.
type IssueCodeInput struct {
	Issuer        string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	Scope         string
	Caller        Caller
	APIKey        string
}

// IssueAuthCode validates client, redirect_uri, PKCE S256 challenge, and scope non-amplification,
// then mints and persists a single-use authorization code.
func (s *Server) IssueAuthCode(ctx context.Context, input IssueCodeInput) (string, string, error) {
	cfg := s.Config()

	if !IsValidPKCEChallenge(input.CodeChallenge) {
		return "", "", ErrInvalidChallenge
	}

	client, err := s.resolveRegisteredClient(ctx, input.ClientID, input.RedirectURI)
	if err != nil {
		return "", "", err
	}
	if client == nil {
		return "", "", ErrUnknownClient
	}

	grantedScope, err := s.ResolveGrantedScopes(input.Scope, input.Caller)
	if err != nil {
		return "", "", err
	}

	rawSuffix, err := randomToken(32)
	if err != nil {
		return "", "", err
	}
	rawCode := AuthCodePrefix + rawSuffix
	now := cfg.now()

	issuer := strings.TrimSpace(input.Issuer)
	if issuer == "" {
		issuer, err = s.CanonicalOrigin(nil)
		if err != nil {
			return "", "", err
		}
	} else {
		issuer, err = parseCanonicalOrigin(issuer)
		if err != nil {
			return "", "", err
		}
	}

	sealedAPIKey, err := s.sealAPIKey(input.APIKey)
	if err != nil {
		return "", "", err
	}

	record := &AuthCode{
		CodeHash:      HashToken("auth-code", rawCode),
		Issuer:        issuer,
		ClientID:      input.ClientID,
		RedirectURI:   input.RedirectURI,
		CodeChallenge: input.CodeChallenge,
		Scope:         grantedScope,
		Caller:        input.Caller,
		APIKey:        sealedAPIKey,
		CreatedAt:     now,
		ExpiresAt:     now.Add(cfg.EffectiveCodeTTL()),
	}

	if err := s.Store().SaveAuthCode(ctx, record); err != nil {
		return "", "", err
	}
	return rawCode, grantedScope, nil
}

// BuildAuthorizeRedirect appends code and optional state query parameters to redirectURI.
// It rejects malformed URIs, invalid query strings, fragments, userinfo, non-http/https
// schemes, and non-loopback http:// URIs, while preserving existing query parameter order
// and percent-encoding verbatim.
func BuildAuthorizeRedirect(redirectURI, code, state string) (string, error) {
	trimmed := strings.TrimSpace(redirectURI)
	if trimmed == "" || strings.Contains(trimmed, "#") || strings.Contains(trimmed, "\\") {
		return "", ErrInvalidRedirectURI
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] <= 0x20 || trimmed[i] >= 0x7f {
			return "", ErrInvalidRedirectURI
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Opaque != "" || u.User != nil || u.Fragment != "" || u.RawFragment != "" || u.Host == "" || strings.Contains(u.Host, "@") {
		return "", ErrInvalidRedirectURI
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(scheme == "http" && isLoopbackHost(u.Hostname())) {
		return "", ErrInvalidRedirectURI
	}

	var kept []string
	if u.RawQuery != "" {
		if _, err := url.ParseQuery(u.RawQuery); err != nil {
			return "", ErrInvalidRedirectURI
		}
		for seg := range strings.SplitSeq(u.RawQuery, "&") {
			if seg == "" {
				continue
			}
			rawKey, _, _ := strings.Cut(seg, "=")
			key, err := url.QueryUnescape(rawKey)
			if err != nil {
				return "", ErrInvalidRedirectURI
			}
			if key == "code" || (state != "" && key == "state") {
				continue
			}
			kept = append(kept, seg)
		}
	}

	kept = append(kept, "code="+url.QueryEscape(code))
	if state != "" {
		kept = append(kept, "state="+url.QueryEscape(state))
	}
	u.ForceQuery = false
	u.RawQuery = strings.Join(kept, "&")
	return u.String(), nil
}

func (s *Server) handleAuthorizeForm(r *web.Request) *web.Response {
	cfg := s.Config()
	q := r.URL.Query()

	responseType := q.Get("response_type")
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	state := q.Get("state")
	scope := strings.TrimSpace(q.Get("scope"))

	if responseType != "code" || codeChallengeMethod != "S256" || !IsValidPKCEChallenge(codeChallenge) {
		return applyHTMLSecurityHeaders(
			web.Text("Unsupported response_type or invalid PKCE code_challenge").WithStatus(http.StatusBadRequest),
		)
	}

	client, err := s.resolveRegisteredClient(r.Context(), clientID, redirectURI)
	if err != nil {
		return web.Fail(err)
	}
	if client == nil {
		return applyHTMLSecurityHeaders(
			web.Text("Unknown client or redirect_uri").WithStatus(http.StatusBadRequest),
		)
	}

	redirectHost := "unknown"
	if parsed, err := url.Parse(redirectURI); err == nil && parsed.Hostname() != "" {
		redirectHost = parsed.Hostname()
	}
	if scope == "" {
		scope = cfg.ReadScope
	}

	page := fmt.Sprintf(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Connect %s</title></head>
<body style="font-family:system-ui,sans-serif;max-width:460px;margin:64px auto;padding:24px;background:#0a0a0a;color:#fafafa">
<h1 style="font-size:20px;margin-bottom:8px">Authorize %s MCP</h1>
<p style="color:#a1a1aa;font-size:14px">Client <code>%s</code> (redirecting to <strong>%s</strong>) requests scopes <code>%s</code>.</p>
<p style="color:#a1a1aa;font-size:13px">Paste an API key from <a href="%s" style="color:#fff">your settings</a>.</p>
<form method="POST" action="/oauth/authorize" style="display:flex;flex-direction:column;gap:12px;margin-top:20px">
  <input type="hidden" name="client_id" value="%s">
  <input type="hidden" name="redirect_uri" value="%s">
  <input type="hidden" name="code_challenge" value="%s">
  <input type="hidden" name="code_challenge_method" value="S256">
  <input type="hidden" name="state" value="%s">
  <input type="hidden" name="scope" value="%s">
  <input type="password" name="api_key" placeholder="API key" required autocomplete="off" style="padding:10px;border-radius:8px;border:1px solid #27272a;background:#18181b;color:#fff">
  <button type="submit" style="padding:10px 16px;border-radius:8px;border:0;background:#fff;color:#0a0a0a;font-weight:600;cursor:pointer">Authorize</button>
</form>
</body></html>`,
		html.EscapeString(cfg.AppName),
		html.EscapeString(cfg.AppName),
		html.EscapeString(clientID),
		html.EscapeString(redirectHost),
		html.EscapeString(scope),
		html.EscapeString(cfg.APIKeysPath),
		html.EscapeString(clientID),
		html.EscapeString(redirectURI),
		html.EscapeString(codeChallenge),
		html.EscapeString(state),
		html.EscapeString(scope),
	)

	res := applyHTMLSecurityHeaders(web.HTML(page))
	// Allow Chromium/Safari form-navigation 303 redirect to the validated callback origin.
	if parsed, err := url.Parse(redirectURI); err == nil && parsed.Host != "" {
		callbackOrigin := strings.ToLower(parsed.Scheme) + "://" + parsed.Host
		res.Header.Set("Content-Security-Policy",
			"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self' "+callbackOrigin)
	}
	return res
}

type authorizeSubmitInput struct {
	ClientID            string `json:"client_id"`
	RedirectURI         string `json:"redirect_uri"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
	ResponseType        string `json:"response_type"`
	State               string `json:"state"`
	Scope               string `json:"scope"`
	APIKey              string `json:"api_key"`
}

func parseFormOrJSON(r *web.Request, dst any) (map[string]string, error) {
	raw, tooLarge, err := readBoundedBody(r)
	if err != nil {
		return nil, err
	}
	if tooLarge {
		return nil, ErrRequestBodyTooLarge
	}
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") {
		if err := json.Unmarshal(raw, dst); err != nil {
			return nil, err
		}
		return nil, nil
	}

	// Default: application/x-www-form-urlencoded (or fallback to JSON if body starts with '{').
	trimmed := strings.TrimSpace(string(raw))
	if mediaType == "" && strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(raw, dst); err != nil {
			return nil, err
		}
		return nil, nil
	}

	values, err := url.ParseQuery(string(raw))
	if err != nil {
		return nil, err
	}
	flat := make(map[string]string, len(values))
	for k, v := range values {
		if len(v) > 0 {
			flat[k] = v[0]
		}
	}
	return flat, nil
}

func (s *Server) handleAuthorizeSubmit(r *web.Request) *web.Response {
	var form authorizeSubmitInput
	flat, err := parseFormOrJSON(r, &form)
	if err != nil {
		if errors.Is(err, ErrRequestBodyTooLarge) {
			return applyHTMLSecurityHeaders(web.Text("Request body too large").WithStatus(http.StatusRequestEntityTooLarge))
		}
		return applyHTMLSecurityHeaders(web.Text("Invalid authorization request").WithStatus(http.StatusBadRequest))
	}
	if flat != nil {
		form.ClientID = flat["client_id"]
		form.RedirectURI = flat["redirect_uri"]
		form.CodeChallenge = flat["code_challenge"]
		form.CodeChallengeMethod = flat["code_challenge_method"]
		form.ResponseType = flat["response_type"]
		form.State = flat["state"]
		form.Scope = flat["scope"]
		form.APIKey = flat["api_key"]
	}

	if form.ResponseType != "" && form.ResponseType != "code" {
		return applyHTMLSecurityHeaders(web.Text("Unsupported response_type").WithStatus(http.StatusBadRequest))
	}
	if form.CodeChallengeMethod != "S256" || !IsValidPKCEChallenge(form.CodeChallenge) {
		return applyHTMLSecurityHeaders(web.Text("PKCE S256 code_challenge_method and valid code_challenge are required").WithStatus(http.StatusBadRequest))
	}

	client, err := s.resolveRegisteredClient(r.Context(), form.ClientID, form.RedirectURI)
	if err != nil {
		return web.Fail(err)
	}
	if client == nil {
		return applyHTMLSecurityHeaders(web.Text("Unknown client or redirect_uri").WithStatus(http.StatusBadRequest))
	}

	rawKey := strings.TrimSpace(form.APIKey)
	if len(rawKey) >= 7 && strings.EqualFold(rawKey[:7], "bearer ") {
		rawKey = strings.TrimSpace(rawKey[7:])
	}
	if rawKey == "" || IsReservedOAuthToken(rawKey) {
		return applyHTMLSecurityHeaders(web.Text("Invalid or inactive API key").WithStatus(http.StatusUnauthorized))
	}

	caller, err := s.verifyAPIKey(r.Context(), rawKey)
	if err != nil {
		return web.Fail(err)
	}
	if caller == nil {
		return applyHTMLSecurityHeaders(web.Text("Invalid or inactive API key").WithStatus(http.StatusUnauthorized))
	}

	origin, err := s.CanonicalOrigin(r)
	if err != nil {
		return web.Fail(err)
	}
	cfg := s.Config()
	persistedAPIKey := rawKey
	if cfg.KeyLookup != nil && caller.APIKeyID != "" {
		persistedAPIKey = ""
	}
	code, _, err := s.IssueAuthCode(r.Context(), IssueCodeInput{
		Issuer:        origin,
		ClientID:      form.ClientID,
		RedirectURI:   form.RedirectURI,
		CodeChallenge: form.CodeChallenge,
		Scope:         form.Scope,
		Caller:        *caller,
		APIKey:        persistedAPIKey,
	})
	if err != nil {
		if errors.Is(err, ErrInvalidScope) {
			return applyHTMLSecurityHeaders(web.JSON(map[string]any{
				"error":             "invalid_scope",
				"error_description": "Requested scope exceeds key permissions.",
			}).WithStatus(http.StatusBadRequest))
		}
		if errors.Is(err, ErrInvalidChallenge) || errors.Is(err, ErrUnknownClient) || errors.Is(err, ErrInvalidRedirectURI) {
			return applyHTMLSecurityHeaders(web.Text("Invalid authorization request").WithStatus(http.StatusBadRequest))
		}
		return web.Fail(err)
	}

	redirectTarget, err := BuildAuthorizeRedirect(form.RedirectURI, code, form.State)
	if err != nil {
		return applyHTMLSecurityHeaders(web.Text("Invalid redirect_uri").WithStatus(http.StatusBadRequest))
	}

	// 303 See Other ensures browsers switch POST -> GET and never resend api_key.
	res := web.Text("").WithStatus(http.StatusSeeOther).WithHeader("Location", redirectTarget)
	return applyHTMLSecurityHeaders(res)
}

type tokenRequest struct {
	GrantType    string `json:"grant_type"`
	Code         string `json:"code"`
	RedirectURI  string `json:"redirect_uri"`
	CodeVerifier string `json:"code_verifier"`
	RefreshToken string `json:"refresh_token"`
	Scope        string `json:"scope"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

func parseBasicAuth(r *web.Request) (clientID, clientSecret string, ok bool) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(header) < 6 || !strings.EqualFold(header[:6], "basic ") {
		return "", "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[6:]))
	if err != nil {
		return "", "", false
	}
	id, secret, found := strings.Cut(string(decoded), ":")
	if !found {
		return "", "", false
	}
	// RFC 6749 §2.3.1: client_id and client_secret in HTTP Basic may be URL-encoded.
	if unescapedID, err := url.QueryUnescape(id); err == nil {
		id = unescapedID
	}
	if unescapedSecret, err := url.QueryUnescape(secret); err == nil {
		secret = unescapedSecret
	}
	return id, secret, true
}

func (s *Server) authenticateTokenClient(
	ctx context.Context,
	r *web.Request,
	expectedClientID string,
	bodyClientID, bodyClientSecret string,
) *web.Response {
	basicID, basicSecret, hasBasic := parseBasicAuth(r)

	if hasBasic && bodyClientID != "" && basicID != bodyClientID {
		return oauthError(http.StatusUnauthorized, "invalid_client")
	}

	reqClientID := bodyClientID
	if hasBasic {
		reqClientID = basicID
	}
	if reqClientID == "" || reqClientID != expectedClientID {
		return oauthError(http.StatusUnauthorized, "invalid_client")
	}

	cfg := s.Config()
	client, err := s.Store().GetClient(ctx, expectedClientID, cfg.now())
	if errors.Is(err, ErrNotFound) || (err == nil && client == nil) {
		return oauthError(http.StatusUnauthorized, "invalid_client")
	}
	if err != nil {
		return web.Fail(err)
	}

	switch client.TokenEndpointAuthMethod {
	case "none":
		if hasBasic || bodyClientSecret != "" {
			return oauthError(http.StatusUnauthorized, "invalid_client")
		}
	case "client_secret_basic":
		if !hasBasic {
			return oauthError(http.StatusUnauthorized, "invalid_client").
				WithHeader("WWW-Authenticate", `Basic realm="mcp-oauth"`)
		}
		valid, err := s.verifyClientSecret(ctx, client, basicSecret)
		if err != nil {
			return web.Fail(err)
		}
		if !valid {
			return oauthError(http.StatusUnauthorized, "invalid_client").
				WithHeader("WWW-Authenticate", `Basic realm="mcp-oauth"`)
		}
	case "client_secret_post":
		if bodyClientSecret == "" {
			return oauthError(http.StatusUnauthorized, "invalid_client")
		}
		valid, err := s.verifyClientSecret(ctx, client, bodyClientSecret)
		if err != nil {
			return web.Fail(err)
		}
		if !valid {
			return oauthError(http.StatusUnauthorized, "invalid_client")
		}
	default:
		return oauthError(http.StatusUnauthorized, "invalid_client")
	}

	return nil
}

func (s *Server) verifyClientSecret(ctx context.Context, client *Client, rawSecret string) (bool, error) {
	if auth, ok := s.Store().(ClientSecretAuthenticator); ok {
		return auth.VerifyClientSecret(ctx, client, rawSecret)
	}
	if client == nil || client.ClientSecretHash == "" {
		return false, nil
	}
	return constantTimeEqual(HashToken("client-secret", rawSecret), client.ClientSecretHash), nil
}

func (s *Server) handleToken(r *web.Request) *web.Response {
	var payload tokenRequest
	flat, err := parseFormOrJSON(r, &payload)
	if err != nil {
		if errors.Is(err, ErrRequestBodyTooLarge) {
			return oauthError(http.StatusRequestEntityTooLarge, "invalid_request", "Request body too large.")
		}
		return oauthError(http.StatusBadRequest, "invalid_request")
	}
	if flat != nil {
		payload.GrantType = flat["grant_type"]
		payload.Code = flat["code"]
		payload.RedirectURI = flat["redirect_uri"]
		payload.CodeVerifier = flat["code_verifier"]
		payload.RefreshToken = flat["refresh_token"]
		payload.Scope = flat["scope"]
		payload.ClientID = flat["client_id"]
		payload.ClientSecret = flat["client_secret"]
	}

	switch payload.GrantType {
	case "authorization_code":
		return s.handleAuthorizationCodeGrant(r, payload)
	case "refresh_token":
		return s.handleRefreshTokenGrant(r, payload)
	default:
		return oauthError(http.StatusBadRequest, "unsupported_grant_type")
	}
}

func (s *Server) handleAuthorizationCodeGrant(r *web.Request, payload tokenRequest) *web.Response {
	cfg := s.Config()
	origin, err := s.CanonicalOrigin(r)
	if err != nil {
		return oauthError(http.StatusInternalServerError, "server_error", "Canonical origin is not configured.")
	}
	now := cfg.now()

	if !IsValidPKCEVerifier(payload.CodeVerifier) {
		return oauthError(http.StatusBadRequest, "invalid_grant")
	}
	if !strings.HasPrefix(payload.Code, AuthCodePrefix) {
		return oauthError(http.StatusBadRequest, "invalid_grant")
	}

	codeHash := HashToken("auth-code", payload.Code)
	stored, err := s.Store().GetAuthCode(r.Context(), codeHash)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return oauthError(http.StatusBadRequest, "invalid_grant")
		}
		return web.Fail(err)
	}

	if !now.Before(stored.ExpiresAt) || (stored.Issuer != "" && stored.Issuer != origin) {
		return oauthError(http.StatusBadRequest, "invalid_grant")
	}

	if errRes := s.authenticateTokenClient(r.Context(), r, stored.ClientID, payload.ClientID, payload.ClientSecret); errRes != nil {
		return errRes
	}

	if payload.RedirectURI != stored.RedirectURI {
		return oauthError(http.StatusBadRequest, "invalid_grant")
	}

	computedChallenge := SHA256Base64URL(payload.CodeVerifier)
	if !constantTimeEqual(computedChallenge, stored.CodeChallenge) {
		return oauthError(http.StatusBadRequest, "invalid_grant")
	}

	// Unseal and prepare replacement tokens BEFORE consuming the single-use code so
	// encryption or RNG failures never burn the authorization code.
	rawAPIKey, err := s.unsealAPIKey(stored.APIKey)
	if err != nil {
		return web.Fail(err)
	}

	familyID := uuid.NewString()
	prepared, err := s.prepareIssuedTokens(cfg, now, origin, familyID, stored.ClientID, stored.Scope, stored.Caller, rawAPIKey)
	if err != nil {
		return web.Fail(err)
	}

	ctx := r.Context()
	store := s.Store()
	if ex, ok := store.(AuthCodeExchanger); ok {
		if _, err := ex.ExchangeAuthCode(ctx, codeHash, now, prepared.accessToken, prepared.refreshToken, prepared.extendClientUntil); err != nil {
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrTokenReused) {
				return oauthError(http.StatusBadRequest, "invalid_grant")
			}
			return web.Fail(err)
		}
		return tokenSuccessResponse(prepared, stored.Scope)
	}

	if errRes := s.extendClientExpiryOrRespond(ctx, stored.ClientID, now, prepared.extendClientUntil); errRes != nil {
		return errRes
	}

	// All proofs verified — atomically consume the single-use authorization code.
	if _, err := store.ConsumeAuthCode(ctx, codeHash, now); err != nil {
		if errors.Is(err, ErrNotFound) {
			return oauthError(http.StatusBadRequest, "invalid_grant")
		}
		return web.Fail(err)
	}

	return s.persistPreparedTokens(ctx, prepared, stored.Scope)
}

func (s *Server) handleRefreshTokenGrant(r *web.Request, payload tokenRequest) *web.Response {
	cfg := s.Config()
	if !cfg.IssueRefreshTokens {
		return oauthError(http.StatusBadRequest, "unsupported_grant_type")
	}
	origin, err := s.CanonicalOrigin(r)
	if err != nil {
		return oauthError(http.StatusInternalServerError, "server_error", "Canonical origin is not configured.")
	}
	now := cfg.now()

	if !strings.HasPrefix(payload.RefreshToken, RefreshTokenPrefix) {
		return oauthError(http.StatusBadRequest, "invalid_grant")
	}

	rtHash := HashToken("refresh-token", payload.RefreshToken)
	stored, err := s.Store().GetRefreshToken(r.Context(), rtHash)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return oauthError(http.StatusBadRequest, "invalid_grant")
		}
		return web.Fail(err)
	}

	if stored.Issuer != "" && stored.Issuer != origin {
		return oauthError(http.StatusBadRequest, "invalid_grant")
	}

	if errRes := s.authenticateTokenClient(r.Context(), r, stored.ClientID, payload.ClientID, payload.ClientSecret); errRes != nil {
		return errRes
	}

	// If this refresh token was already used, trigger atomic reuse detection and family revocation immediately.
	if stored.Used {
		_, _ = s.Store().ConsumeRefreshToken(r.Context(), rtHash, now)
		return oauthError(http.StatusBadRequest, "invalid_grant")
	}
	if stored.Revoked || !now.Before(stored.ExpiresAt) {
		return oauthError(http.StatusBadRequest, "invalid_grant")
	}

	// Re-verify underlying API key BEFORE consuming the refresh token so transient
	// verifier errors do not burn the token, while confirmed key revocation revokes the family.
	caller := stored.Caller
	liveChecked := false
	var rawAPIKey string
	if stored.APIKey != "" {
		var err error
		rawAPIKey, err = s.unsealAPIKey(stored.APIKey)
		if err != nil {
			return web.Fail(err)
		}
		liveCaller, err := s.verifyAPIKey(r.Context(), rawAPIKey)
		if err != nil {
			return web.Fail(err)
		}
		if liveCaller == nil {
			_ = s.Store().RevokeTokenFamily(r.Context(), stored.FamilyID)
			return oauthError(http.StatusBadRequest, "invalid_grant")
		}
		caller = *liveCaller
		liveChecked = true
	} else if cfg.KeyLookup != nil && stored.Caller.APIKeyID != "" {
		liveCaller, err := cfg.KeyLookup(r.Context(), stored.Caller.APIKeyID)
		if err != nil {
			return web.Fail(err)
		}
		if liveCaller == nil {
			_ = s.Store().RevokeTokenFamily(r.Context(), stored.FamilyID)
			return oauthError(http.StatusBadRequest, "invalid_grant")
		}
		caller = *liveCaller
		liveChecked = true
	}

	// Validate scope narrowing BEFORE consuming the refresh token so an invalid_scope
	// error does not burn the credential and trigger family revocation on retry.
	grantedScope := stored.Scope
	if reqScope := strings.TrimSpace(payload.Scope); reqScope != "" {
		origScopes := strings.Fields(stored.Scope)
		narrowed := make([]string, 0, len(origScopes))
		for token := range strings.FieldsSeq(reqScope) {
			if !slices.Contains(origScopes, token) || !caller.HasScope(token) {
				return oauthError(http.StatusBadRequest, "invalid_scope")
			}
			if !slices.Contains(narrowed, token) {
				narrowed = append(narrowed, token)
			}
		}
		if len(narrowed) == 0 {
			return oauthError(http.StatusBadRequest, "invalid_scope")
		}
		grantedScope = strings.Join(narrowed, " ")
	} else if liveChecked {
		// Intersect with live key scopes so down-scoping propagates across refresh.
		narrowed := make([]string, 0)
		for token := range strings.FieldsSeq(stored.Scope) {
			if caller.HasScope(token) {
				narrowed = append(narrowed, token)
			}
		}
		if len(narrowed) == 0 {
			return oauthError(http.StatusBadRequest, "invalid_grant")
		}
		grantedScope = strings.Join(narrowed, " ")
	}

	// Generate and seal replacement tokens BEFORE consuming the refresh token so
	// encryption or RNG failures never burn the previous refresh token.
	prepared, err := s.prepareIssuedTokens(cfg, now, origin, stored.FamilyID, stored.ClientID, grantedScope, caller, rawAPIKey)
	if err != nil {
		return web.Fail(err)
	}

	ctx := r.Context()
	store := s.Store()
	if rot, ok := store.(RefreshTokenRotator); ok {
		if _, err := rot.RotateRefreshToken(ctx, rtHash, now, prepared.accessToken, prepared.refreshToken, prepared.extendClientUntil); err != nil {
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrTokenReused) {
				return oauthError(http.StatusBadRequest, "invalid_grant")
			}
			return web.Fail(err)
		}
		return tokenSuccessResponse(prepared, grantedScope)
	}

	if errRes := s.extendClientExpiryOrRespond(ctx, stored.ClientID, now, prepared.extendClientUntil); errRes != nil {
		return errRes
	}

	// All validations passed — atomically consume the refresh token.
	if _, err := store.ConsumeRefreshToken(ctx, rtHash, now); err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrTokenReused) {
			return oauthError(http.StatusBadRequest, "invalid_grant")
		}
		return web.Fail(err)
	}

	return s.persistPreparedTokens(ctx, prepared, grantedScope)
}

type preparedTokenIssuance struct {
	accessToken       *AccessToken
	refreshToken      *RefreshToken
	rawAccessToken    string
	rawRefreshToken   string
	tokenTTL          time.Duration
	extendClientUntil time.Time
}

func (s *Server) prepareIssuedTokens(
	cfg Config,
	now time.Time,
	origin, familyID, clientID, scope string,
	caller Caller,
	apiKey string,
) (*preparedTokenIssuance, error) {
	tokenTTL := cfg.EffectiveTokenTTL()

	atSealedKey, err := s.sealAPIKey(apiKey)
	if err != nil {
		return nil, err
	}
	atSuffix, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	rawAccessToken := AccessTokenPrefix + atSuffix
	at := &AccessToken{
		TokenHash: HashToken("access-token", rawAccessToken),
		FamilyID:  familyID,
		Issuer:    origin,
		ClientID:  clientID,
		Scope:     scope,
		Caller:    caller,
		APIKey:    atSealedKey,
		CreatedAt: now,
		ExpiresAt: now.Add(tokenTTL),
	}

	out := &preparedTokenIssuance{
		accessToken:    at,
		rawAccessToken: rawAccessToken,
		tokenTTL:       tokenTTL,
	}

	if cfg.IssueRefreshTokens {
		rtSealedKey, err := s.sealAPIKey(apiKey)
		if err != nil {
			return nil, err
		}
		rtSuffix, err := randomToken(32)
		if err != nil {
			return nil, err
		}
		rawRefreshToken := RefreshTokenPrefix + rtSuffix
		rtExpiresAt := now.Add(cfg.EffectiveRefreshTokenTTL())
		out.rawRefreshToken = rawRefreshToken
		out.refreshToken = &RefreshToken{
			TokenHash: HashToken("refresh-token", rawRefreshToken),
			FamilyID:  familyID,
			Issuer:    origin,
			ClientID:  clientID,
			Scope:     scope,
			Caller:    caller,
			APIKey:    rtSealedKey,
			CreatedAt: now,
			ExpiresAt: rtExpiresAt,
		}
		desiredExp := now.Add(cfg.EffectiveClientTTL())
		if rtExpiresAt.After(desiredExp) {
			desiredExp = rtExpiresAt
		}
		out.extendClientUntil = desiredExp
	}

	return out, nil
}

func (s *Server) extendClientExpiryOrRespond(ctx context.Context, clientID string, now, desiredExp time.Time) *web.Response {
	if desiredExp.IsZero() {
		return nil
	}
	store := s.Store()
	var err error
	if ext, ok := store.(ClientExpiryExtender); ok {
		err = ext.ExtendClientExpiry(ctx, clientID, now, desiredExp)
	} else {
		var client *Client
		client, err = store.GetClient(ctx, clientID, now)
		if err == nil && client == nil {
			err = ErrNotFound
		}
		if err == nil && !client.ExpiresAt.IsZero() && desiredExp.After(client.ExpiresAt) {
			client.ExpiresAt = desiredExp
			err = store.SaveClient(ctx, client)
		}
	}
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return oauthError(http.StatusUnauthorized, "invalid_client")
		}
		return web.Fail(err)
	}
	return nil
}

func (s *Server) persistPreparedTokens(ctx context.Context, prepared *preparedTokenIssuance, scope string) *web.Response {
	store := s.Store()
	if err := store.SaveAccessToken(ctx, prepared.accessToken); err != nil {
		if errors.Is(err, ErrTokenReused) {
			return oauthError(http.StatusBadRequest, "invalid_grant")
		}
		return web.Fail(err)
	}
	if prepared.refreshToken != nil {
		if err := store.SaveRefreshToken(ctx, prepared.refreshToken); err != nil {
			if errors.Is(err, ErrTokenReused) {
				return oauthError(http.StatusBadRequest, "invalid_grant")
			}
			return web.Fail(err)
		}
	}
	return tokenSuccessResponse(prepared, scope)
}

func tokenSuccessResponse(prepared *preparedTokenIssuance, scope string) *web.Response {
	resp := map[string]any{
		"access_token": prepared.rawAccessToken,
		"token_type":   "Bearer",
		"expires_in":   int64(prepared.tokenTTL.Seconds()),
		"scope":        scope,
	}
	if prepared.rawRefreshToken != "" {
		resp["refresh_token"] = prepared.rawRefreshToken
	}
	return applyCORSHeaders(web.JSON(resp))
}
