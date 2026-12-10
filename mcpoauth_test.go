package mcpoauth_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"

	"github.com/kitze/laravel-go-mcp-oauth"
)

func newTestApp(t testing.TB, srv *mcpoauth.Server, envVars map[string]string) *laravel.App {
	t.Helper()

	vars := map[string]string{
		"APP_ENV":            "testing",
		"APP_KEY":            crypt.GenerateKey(crypt.AES256CBC),
		"APP_URL":            "https://api.example.test",
		"MCP_BASE_URL":       "https://api.example.test",
		"MCP_APP_NAME":       "DemoApp",
		"MCP_SERVER_VERSION": "2.4.0",
		"MCP_READ_SCOPE":     "demo:read",
		"MCP_WRITE_SCOPE":    "demo:write",
	}
	for k, v := range envVars {
		vars[k] = v
	}
	env := config.NewEnv(vars)

	app, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(env),
		Env:      env,
		Packages: []laravel.Package{srv},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app
}

func registerTestTools(srv *mcpoauth.Server) {
	srv.SetKeyVerifier(func(_ context.Context, key string) (*mcpoauth.Caller, error) {
		switch key {
		case "rw_key_123":
			return &mcpoauth.Caller{
				UserID:   "1",
				Scopes:   []string{"demo:read", "demo:write"},
				APIKeyID: "1",
				IsPro:    true,
			}, nil
		case "ro_key_123":
			return &mcpoauth.Caller{
				UserID:   "2",
				Scopes:   []string{"demo:read"},
				APIKeyID: "2",
			}, nil
		case "empty_scope_key":
			return &mcpoauth.Caller{
				UserID:   "3",
				Scopes:   []string{},
				APIKeyID: "3",
			}, nil
		default:
			return nil, nil
		}
	})

	srv.RegisterTool(mcpoauth.Tool{
		Name:        "list_items",
		Description: "List items",
		IsQuery:     true,
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		RESTHint:    "GET /api/rest/items",
	}, func(_ context.Context, caller mcpoauth.Caller, _ json.RawMessage) (any, error) {
		return map[string]any{"items": []string{"a", "b"}, "user": caller.UserID}, nil
	})

	// Deliberately named get_* with IsQuery=false to verify name heuristics never override auth.
	srv.RegisterTool(mcpoauth.Tool{
		Name:        "get_or_create_secret",
		Description: "Mutating tool with get_ prefix",
		IsQuery:     false,
		InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
	}, func(_ context.Context, _ mcpoauth.Caller, _ json.RawMessage) (any, error) {
		return map[string]any{"created": true}, nil
	})

	srv.RegisterTool(mcpoauth.Tool{
		Name:        "failing_tool",
		Description: "Returns an internal DB error",
		IsQuery:     true,
	}, func(_ context.Context, _ mcpoauth.Caller, _ json.RawMessage) (any, error) {
		return nil, errors.New("SQLSTATE 42P01 secret_internal_table missing")
	})

	srv.RegisterTool(mcpoauth.Tool{
		Name:        "rpc_error_tool",
		Description: "Returns explicit JSON-RPC internal error",
		IsQuery:     true,
	}, func(_ context.Context, _ mcpoauth.Caller, _ json.RawMessage) (any, error) {
		return nil, mcpoauth.NewRPCError(mcpoauth.ErrCodeInternal, "Upstream service unavailable")
	})

	srv.RegisterResource(mcpoauth.Resource{
		URI:         "demo://readme",
		Name:        "Readme",
		Description: "Demo documentation",
		MimeType:    "text/markdown",
	}, func(_ context.Context, _ mcpoauth.Caller, uri string) ([]mcpoauth.ResourceContent, error) {
		return []mcpoauth.ResourceContent{
			{URI: uri, MimeType: "text/markdown", Text: "# DemoApp"},
		}, nil
	})
}

func doReq(t testing.TB, app http.Handler, method, target, contentType string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, target, reader)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	return rec
}

func postJSON(t testing.TB, app http.Handler, target string, payload any, headers map[string]string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	rec := doReq(t, app, http.MethodPost, target, "application/json", raw, headers)
	var out map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec, out
}

func postForm(t testing.TB, app http.Handler, target string, values url.Values, headers map[string]string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	rec := doReq(t, app, http.MethodPost, target, "application/x-www-form-urlencoded", []byte(values.Encode()), headers)
	var out map[string]any
	if rec.Body.Len() > 0 {
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
	}
	return rec, out
}

func TestRedirectAllowlistBlocksAuthorityAndPathTraversalBypasses(t *testing.T) {
	t.Parallel()

	cfg := mcpoauth.DefaultConfig()

	for _, allowed := range []string{
		"https://claude.ai/api/mcp/auth_callback",
		"https://chatgpt.com/connector/oauth/abc123",
		"http://127.0.0.1:41234/callback",
		"http://localhost:8080/cb",
		"http://[::1]:9000/callback",
	} {
		if !cfg.IsRedirectAllowed(allowed) {
			t.Errorf("expected %q to be allowed", allowed)
		}
	}

	for _, blocked := range []string{
		"http://localhost@evil.com/cb",
		"http://localhost.evil.com/cb",
		"http://127.0.0.1.evil.com/cb",
		"https://claude.ai/api/mcp/auth_callbackEVIL",
		"https://chatgpt.com/connector/oauth/../../evil",
		"https://chatgpt.com/connector/oauth/%2e%2e/evil",
		"https://claude.ai/api/mcp/auth_callback#frag",
		"https://evil.example/cb",
		"javascript:alert(1)",
		"https:evil.com/cb",
		"",
	} {
		if cfg.IsRedirectAllowed(blocked) {
			t.Errorf("expected %q to be blocked", blocked)
		}
	}
}

func TestMetadataEndpointsAndOriginProtection(t *testing.T) {
	t.Parallel()

	srv := mcpoauth.New()
	registerTestTools(srv)
	app := newTestApp(t, srv, nil)

	// Spoofed X-Forwarded-Host must NOT poison /llms.txt or discovery metadata.
	rec := doReq(t, app, http.MethodGet, "/llms.txt", "", nil, map[string]string{
		"X-Forwarded-Host":  "evil.attacker.com",
		"X-Forwarded-Proto": "http",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("/llms.txt status=%d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "https://api.example.test/api/mcp") {
		t.Fatalf("/llms.txt missing canonical mcp URL: %s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "evil.attacker.com") {
		t.Fatalf("/llms.txt poisoned by spoofed X-Forwarded-Host")
	}

	// Both /.well-known/oauth-authorization-server and /.well-known/openid-configuration work.
	for _, path := range []string{
		"/.well-known/oauth-authorization-server",
		"/.well-known/openid-configuration",
	} {
		r := doReq(t, app, http.MethodGet, path, "", nil, nil)
		if r.Code != http.StatusOK {
			t.Fatalf("%s status=%d", path, r.Code)
		}
		var meta map[string]any
		if err := json.Unmarshal(r.Body.Bytes(), &meta); err != nil {
			t.Fatalf("%s invalid json: %v", path, err)
		}
		if meta["issuer"] != "https://api.example.test" ||
			meta["token_endpoint"] != "https://api.example.test/oauth/token" ||
			meta["registration_endpoint"] != "https://api.example.test/oauth/register" {
			t.Fatalf("%s unexpected metadata: %v", path, meta)
		}
	}

	// Both root and subpath protected resource metadata endpoints work.
	for _, path := range []string{
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-protected-resource/api/mcp",
	} {
		r := doReq(t, app, http.MethodGet, path, "", nil, nil)
		if r.Code != http.StatusOK {
			t.Fatalf("%s status=%d", path, r.Code)
		}
		var meta map[string]any
		if err := json.Unmarshal(r.Body.Bytes(), &meta); err != nil {
			t.Fatalf("%s invalid json: %v", path, err)
		}
		if meta["resource"] != "https://api.example.test/api/mcp" {
			t.Fatalf("%s unexpected resource: %v", path, meta)
		}
	}

	// Unauthenticated POST /api/mcp returns 401 with WWW-Authenticate resource_metadata.
	unauth, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
	}, nil)
	if unauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", unauth.Code)
	}
	wwwAuth := unauth.Header().Get("WWW-Authenticate")
	if !strings.Contains(wwwAuth, `resource_metadata="https://api.example.test/.well-known/oauth-protected-resource/api/mcp"`) {
		t.Fatalf("unexpected WWW-Authenticate: %q", wwwAuth)
	}

	// GET /api/mcp returns 405 with Allow header; GET /mcp returns 404 hint.
	getMCP := doReq(t, app, http.MethodGet, "/api/mcp", "", nil, nil)
	if getMCP.Code != http.StatusMethodNotAllowed || getMCP.Header().Get("Allow") != "OPTIONS, POST" {
		t.Fatalf("GET /api/mcp status=%d allow=%q", getMCP.Code, getMCP.Header().Get("Allow"))
	}
	hint := doReq(t, app, http.MethodGet, "/mcp", "", nil, nil)
	if hint.Code != http.StatusNotFound || !strings.Contains(hint.Body.String(), "/api/mcp") {
		t.Fatalf("GET /mcp status=%d body=%s", hint.Code, hint.Body.String())
	}
}

func TestEndToEndPKCEOAuthRefreshRotationAndMCPProtocol(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	srv := mcpoauth.New(func(cfg *mcpoauth.Config) {
		cfg.Now = clock
	})
	registerTestTools(srv)
	app := newTestApp(t, srv, nil)

	// 1. Dynamic client registration (public client with auth method "none").
	regRec, regBody := postJSON(t, app, "/oauth/register", map[string]any{
		"redirect_uris":              []string{"http://127.0.0.1:41234/cb"},
		"token_endpoint_auth_method": "none",
	}, nil)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register public client: status=%d body=%s", regRec.Code, regRec.Body.String())
	}
	clientID, _ := regBody["client_id"].(string)
	if !strings.HasPrefix(clientID, "mcp_client_") || regBody["token_endpoint_auth_method"] != "none" {
		t.Fatalf("unexpected registration response: %v", regBody)
	}

	// 2. RFC 7636 Appendix B PKCE S256 verifier & challenge.
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := mcpoauth.SHA256Base64URL(verifier)
	if challenge != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatalf("unexpected PKCE S256 challenge: %s", challenge)
	}

	// GET /oauth/authorize renders HTML consent form with strict CSP headers.
	authFormURL := "/oauth/authorize?response_type=code&code_challenge_method=S256" +
		"&code_challenge=" + url.QueryEscape(challenge) +
		"&client_id=" + url.QueryEscape(clientID) +
		"&redirect_uri=" + url.QueryEscape("http://127.0.0.1:41234/cb") +
		"&state=st_1&scope=demo:read"
	formRec := doReq(t, app, http.MethodGet, authFormURL, "", nil, nil)
	if formRec.Code != http.StatusOK || !strings.Contains(formRec.Body.String(), "Authorize DemoApp MCP") {
		t.Fatalf("GET /oauth/authorize status=%d body=%s", formRec.Code, formRec.Body.String())
	}
	if formRec.Header().Get("X-Frame-Options") != "DENY" || formRec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers on authorize form: %v", formRec.Header())
	}

	// Scope non-amplification: read-only key requesting write scope or "*" must fail with 400 invalid_scope!
	for _, badScope := range []string{"demo:write", "*"} {
		rec, body := postForm(t, app, "/oauth/authorize", url.Values{
			"client_id":             {clientID},
			"redirect_uri":          {"http://127.0.0.1:41234/cb"},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
			"scope":                 {badScope},
			"api_key":               {"ro_key_123"},
		}, nil)
		if rec.Code != http.StatusBadRequest || body["error"] != "invalid_scope" {
			t.Fatalf("scope %q should fail with 400 invalid_scope, got status=%d body=%v", badScope, rec.Code, body)
		}
	}

	// Valid POST /oauth/authorize returns 303 See Other with code and state.
	authRec, _ := postForm(t, app, "/oauth/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://127.0.0.1:41234/cb"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"st_1"},
		"scope":                 {"demo:read"},
		"api_key":               {"ro_key_123"},
	}, nil)
	if authRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /oauth/authorize status=%d body=%s", authRec.Code, authRec.Body.String())
	}
	loc, err := url.Parse(authRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("invalid redirect Location: %v", err)
	}
	code := loc.Query().Get("code")
	if !strings.HasPrefix(code, mcpoauth.AuthCodePrefix) || loc.Query().Get("state") != "st_1" {
		t.Fatalf("unexpected authorize redirect: %s", loc.String())
	}

	// Token type separation: using auth code (or re-prefixed as mcp_at_) against /api/mcp must fail 401!
	for _, badToken := range []string{
		code,
		mcpoauth.AccessTokenPrefix + strings.TrimPrefix(code, mcpoauth.AuthCodePrefix),
	} {
		r, _ := postJSON(t, app, "/api/mcp", map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/list",
		}, map[string]string{"Authorization": "Bearer " + badToken})
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("forged token %q should be 401, got %d", badToken, r.Code)
		}
	}

	// Wrong PKCE verifier fails with 400 invalid_grant and does NOT burn the code.
	badExch, badExchBody := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:41234/cb"},
		"code_verifier": {"WRONG_VERIFIER_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"},
	}, nil)
	if badExch.Code != http.StatusBadRequest || badExchBody["error"] != "invalid_grant" {
		t.Fatalf("wrong verifier: status=%d body=%v", badExch.Code, badExchBody)
	}

	// Valid PKCE exchange (via application/x-www-form-urlencoded) mints access_token + refresh_token.
	tokRec, tokBody := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:41234/cb"},
		"code_verifier": {verifier},
	}, nil)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("token exchange failed: status=%d body=%s", tokRec.Code, tokRec.Body.String())
	}
	accessToken, _ := tokBody["access_token"].(string)
	refreshToken1, _ := tokBody["refresh_token"].(string)
	if !strings.HasPrefix(accessToken, mcpoauth.AccessTokenPrefix) ||
		!strings.HasPrefix(refreshToken1, mcpoauth.RefreshTokenPrefix) ||
		tokBody["token_type"] != "Bearer" ||
		tokBody["scope"] != "demo:read" {
		t.Fatalf("unexpected token response: %v", tokBody)
	}

	// Replaying the consumed auth code must fail with 400 invalid_grant.
	replayRec, replayBody := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:41234/cb"},
		"code_verifier": {verifier},
	}, nil)
	if replayRec.Code != http.StatusBadRequest || replayBody["error"] != "invalid_grant" {
		t.Fatalf("code replay: status=%d body=%v", replayRec.Code, replayBody)
	}

	authHeader := map[string]string{"Authorization": "Bearer " + accessToken}

	// 3. Full MCP JSON-RPC 2.0 session flow: initialize -> notifications/initialized -> ping -> tools/list -> tools/call -> resources/list -> resources/read.
	initRec, initBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
	}, authHeader)
	if initRec.Code != http.StatusOK {
		t.Fatalf("initialize status=%d body=%s", initRec.Code, initRec.Body.String())
	}
	initResult := initBody["result"].(map[string]any)
	if initResult["protocolVersion"] != mcpoauth.MCPProtocolVersion {
		t.Fatalf("unexpected protocolVersion: %v", initResult)
	}
	serverInfo := initResult["serverInfo"].(map[string]any)
	if serverInfo["name"] != "DemoApp" || serverInfo["version"] != "2.4.0" {
		t.Fatalf("unexpected serverInfo: %v", serverInfo)
	}

	// Notification (no "id") -> 202 Accepted with empty body.
	notifRec, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "method": "notifications/initialized",
	}, authHeader)
	if notifRec.Code != http.StatusAccepted || notifRec.Body.Len() != 0 {
		t.Fatalf("notification: status=%d body=%q", notifRec.Code, notifRec.Body.String())
	}

	// Ping -> 200 empty result object.
	pingRec, pingBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": "p1", "method": "ping",
	}, authHeader)
	if pingRec.Code != http.StatusOK || pingBody["id"] != "p1" {
		t.Fatalf("ping: status=%d body=%v", pingRec.Code, pingBody)
	}

	// tools/list returns all registered tools.
	listRec, listBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/list",
	}, authHeader)
	if listRec.Code != http.StatusOK {
		t.Fatalf("tools/list: status=%d", listRec.Code)
	}
	tools := listBody["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 4 {
		t.Fatalf("tools/list count = %d, want 4", len(tools))
	}

	// tools/call on read tool succeeds.
	callRec, callBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params":  map[string]any{"name": "list_items", "arguments": map[string]any{}},
	}, authHeader)
	if callRec.Code != http.StatusOK {
		t.Fatalf("tools/call list_items: status=%d body=%v", callRec.Code, callBody)
	}
	content := callBody["result"].(map[string]any)["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, `"items":["a","b"]`) || !strings.Contains(text, `"user":"2"`) {
		t.Fatalf("tools/call list_items unexpected text: %s", text)
	}

	// tools/call on mutating get_or_create_secret denied with insufficient_scope (despite get_ name!).
	denyRec, denyBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params":  map[string]any{"name": "get_or_create_secret", "arguments": map[string]any{}},
	}, authHeader)
	if denyRec.Code != http.StatusOK {
		t.Fatalf("tools/call denied status=%d", denyRec.Code)
	}
	denyRes := denyBody["result"].(map[string]any)
	if denyRes["isError"] != true || !strings.Contains(denyRec.Body.String(), "insufficient_scope") {
		t.Fatalf("expected insufficient_scope tool error, got: %v", denyBody)
	}

	// Internal tool errors are sanitized (never leak SQL table names).
	failRec, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params":  map[string]any{"name": "failing_tool", "arguments": map[string]any{}},
	}, authHeader)
	if failRec.Code != http.StatusOK || strings.Contains(failRec.Body.String(), "secret_internal_table") {
		t.Fatalf("failing_tool leaked internal error: %s", failRec.Body.String())
	}

	// resources/list and resources/read.
	resListRec, resListBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "resources/list",
	}, authHeader)
	if resListRec.Code != http.StatusOK || len(resListBody["result"].(map[string]any)["resources"].([]any)) != 1 {
		t.Fatalf("resources/list: status=%d body=%v", resListRec.Code, resListBody)
	}
	resReadRec, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 7, "method": "resources/read",
		"params": map[string]any{"uri": "demo://readme"},
	}, authHeader)
	if resReadRec.Code != http.StatusOK || !strings.Contains(resReadRec.Body.String(), "# DemoApp") {
		t.Fatalf("resources/read: status=%d body=%s", resReadRec.Code, resReadRec.Body.String())
	}

	// 4. Refresh token rotation (also testing JSON body on /oauth/token!).
	rotRec, rotBody := postJSON(t, app, "/oauth/token", map[string]any{
		"grant_type":    "refresh_token",
		"client_id":     clientID,
		"refresh_token": refreshToken1,
	}, nil)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("refresh rotation failed: status=%d body=%s", rotRec.Code, rotRec.Body.String())
	}
	accessToken2, _ := rotBody["access_token"].(string)
	refreshToken2, _ := rotBody["refresh_token"].(string)
	if accessToken2 == accessToken || refreshToken2 == refreshToken1 {
		t.Fatalf("refresh token rotation did not issue fresh tokens")
	}

	// New access token works on MCP.
	okRec, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 8, "method": "ping",
	}, map[string]string{"Authorization": "Bearer " + accessToken2})
	if okRec.Code != http.StatusOK {
		t.Fatalf("rotated access token failed: status=%d", okRec.Code)
	}

	// Reusing old refreshToken1 triggers OAuth 2.1 reuse detection and revokes the entire family (including accessToken2 & refreshToken2)!
	reuseRec, reuseBody := postJSON(t, app, "/oauth/token", map[string]any{
		"grant_type":    "refresh_token",
		"client_id":     clientID,
		"refresh_token": refreshToken1,
	}, nil)
	if reuseRec.Code != http.StatusBadRequest || reuseBody["error"] != "invalid_grant" {
		t.Fatalf("refresh reuse should return 400 invalid_grant, got status=%d body=%v", reuseRec.Code, reuseBody)
	}

	// Family revocation invalidated both accessToken2 and refreshToken2!
	revokedMCP, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 9, "method": "ping",
	}, map[string]string{"Authorization": "Bearer " + accessToken2})
	if revokedMCP.Code != http.StatusUnauthorized {
		t.Fatalf("family-revoked accessToken2 should return 401, got %d", revokedMCP.Code)
	}
	revokedRT, _ := postJSON(t, app, "/oauth/token", map[string]any{
		"grant_type":    "refresh_token",
		"client_id":     clientID,
		"refresh_token": refreshToken2,
	}, nil)
	if revokedRT.Code != http.StatusBadRequest {
		t.Fatalf("family-revoked refreshToken2 should return 400, got %d", revokedRT.Code)
	}
}

func TestConfidentialClientAuthAndJSONRPCErrorCodes(t *testing.T) {
	t.Parallel()

	srv := mcpoauth.New()
	registerTestTools(srv)
	app := newTestApp(t, srv, nil)

	// Confidential client with client_secret_basic.
	regRec, regBody := postJSON(t, app, "/oauth/register", map[string]any{
		"redirect_uris":              []string{"http://127.0.0.1:41234/cb"},
		"token_endpoint_auth_method": "client_secret_basic",
	}, nil)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register confidential client: status=%d", regRec.Code)
	}
	clientID := regBody["client_id"].(string)
	clientSecret := regBody["client_secret"].(string)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := mcpoauth.SHA256Base64URL(verifier)
	authRec, _ := postForm(t, app, "/oauth/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://127.0.0.1:41234/cb"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"scope":                 {"demo:read demo:write"},
		"api_key":               {"rw_key_123"},
	}, nil)
	loc, _ := url.Parse(authRec.Header().Get("Location"))
	code := loc.Query().Get("code")

	// Missing Basic auth returns 401 invalid_client + WWW-Authenticate: Basic.
	noBasic, noBasicBody := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:41234/cb"},
		"code_verifier": {verifier},
	}, nil)
	if noBasic.Code != http.StatusUnauthorized || noBasicBody["error"] != "invalid_client" ||
		!strings.Contains(noBasic.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("missing Basic auth: status=%d body=%v hdr=%v", noBasic.Code, noBasicBody, noBasic.Header())
	}

	// Valid Basic auth succeeds.
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":"+clientSecret))
	okTok, _ := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:41234/cb"},
		"code_verifier": {verifier},
	}, map[string]string{"Authorization": basic})
	if okTok.Code != http.StatusOK {
		t.Fatalf("confidential token exchange failed: status=%d body=%s", okTok.Code, okTok.Body.String())
	}

	// Verify all 5 JSON-RPC 2.0 error codes (-32700, -32600, -32601, -32602, -32603).
	keyHeader := map[string]string{"x-api-key": "rw_key_123"}

	// -32700 Parse error
	rParse := doReq(t, app, http.MethodPost, "/api/mcp", "application/json", []byte("{not-json"), keyHeader)
	if rParse.Code != http.StatusBadRequest || !strings.Contains(rParse.Body.String(), "-32700") {
		t.Fatalf("expected -32700, got status=%d body=%s", rParse.Code, rParse.Body.String())
	}

	// -32600 Invalid Request
	rInvalid, invalidBody := postJSON(t, app, "/api/mcp", map[string]any{"jsonrpc": "1.0", "id": 1, "method": "ping"}, keyHeader)
	if rInvalid.Code != http.StatusBadRequest || invalidBody["error"].(map[string]any)["code"] != float64(mcpoauth.ErrCodeInvalidRequest) {
		t.Fatalf("expected -32600, got status=%d body=%v", rInvalid.Code, invalidBody)
	}

	// -32601 Method not found
	_, mnfBody := postJSON(t, app, "/api/mcp", map[string]any{"jsonrpc": "2.0", "id": 2, "method": "nope/method"}, keyHeader)
	if mnfBody["error"].(map[string]any)["code"] != float64(mcpoauth.ErrCodeMethodNotFound) {
		t.Fatalf("expected -32601, got %v", mnfBody)
	}

	// -32602 Invalid params (unknown tool)
	_, ipBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "does_not_exist"},
	}, keyHeader)
	if ipBody["error"].(map[string]any)["code"] != float64(mcpoauth.ErrCodeInvalidParams) {
		t.Fatalf("expected -32602, got %v", ipBody)
	}

	// -32603 Internal error
	_, intBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "rpc_error_tool"},
	}, keyHeader)
	if intBody["error"].(map[string]any)["code"] != float64(mcpoauth.ErrCodeInternal) {
		t.Fatalf("expected -32603, got %v", intBody)
	}

	// Empty-scope caller fails closed.
	_, emptyBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{"name": "list_items"},
	}, map[string]string{"Authorization": "Bearer empty_scope_key"})
	if emptyBody["result"].(map[string]any)["isError"] != true {
		t.Fatalf("empty_scope_key should fail closed, got %v", emptyBody)
	}
}

func TestRawHandlerPreservesLaravelContext(t *testing.T) {
	t.Parallel()

	var verifierSawService, toolSawService bool
	srv := mcpoauth.New()
	srv.SetKeyVerifier(func(ctx context.Context, rawKey string) (*mcpoauth.Caller, error) {
		if mcpoauth.From(ctx) != nil {
			verifierSawService = true
		}
		if rawKey == "ctx_key_1" {
			return &mcpoauth.Caller{UserID: "u-ctx", Scopes: []string{"demo:read"}}, nil
		}
		return nil, nil
	})
	srv.RegisterTool(mcpoauth.Tool{
		Name:          "ctx_probe",
		Description:   "Verifies Laravel app context is preserved in rawHandler",
		RequiredScope: "demo:read",
		InputSchema:   map[string]any{"type": "object"},
	}, func(ctx context.Context, caller mcpoauth.Caller, args json.RawMessage) (any, error) {
		if mcpoauth.From(ctx) != nil {
			toolSawService = true
		}
		return map[string]string{"ok": caller.UserID}, nil
	})
	app := newTestApp(t, srv, nil)

	rec, body := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": "ctx_probe"},
	}, map[string]string{"x-api-key": "ctx_key_1"})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%v", rec.Code, body)
	}
	if !verifierSawService || !toolSawService {
		t.Fatalf("expected Laravel services context preserved (verifier=%v, tool=%v)", verifierSawService, toolSawService)
	}
}

func TestMCPOAuthHardeningFixes(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		now = now.Add(d)
	}

	var keyLookupCalls int
	srv := mcpoauth.New(func(cfg *mcpoauth.Config) {
		cfg.Now = clock
		cfg.AllowedRedirectPrefixes = []string{
			"https://app.example.com",
			"https://claude.ai/api/mcp/auth_callback",
		}
		cfg.KeyLookup = func(_ context.Context, apiKeyID string) (*mcpoauth.Caller, error) {
			keyLookupCalls++
			if apiKeyID == "key-id-1" {
				return &mcpoauth.Caller{UserID: "u1", APIKeyID: "key-id-1", Scopes: []string{"demo:read"}}, nil
			}
			return nil, nil
		}
	})
	srv.SetKeyVerifier(func(_ context.Context, rawKey string) (*mcpoauth.Caller, error) {
		if rawKey == "raw_secret_key_1" {
			return &mcpoauth.Caller{UserID: "u1", APIKeyID: "key-id-1", Scopes: []string{"demo:read"}}, nil
		}
		return nil, nil
	})

	var receivedRecordID int64
	srv.RegisterTool(mcpoauth.Tool{
		Name:        "read_record",
		Description: "Reads a 64-bit integer ID",
		IsQuery:     true,
	}, func(_ context.Context, _ mcpoauth.Caller, args json.RawMessage) (any, error) {
		var p struct {
			RecordID int64 `json:"record_id"`
		}
		if err := json.Unmarshal(args, &p); err != nil {
			return nil, err
		}
		receivedRecordID = p.RecordID
		return map[string]any{"record_id": p.RecordID}, nil
	})
	app := newTestApp(t, srv, nil)

	// 1. Pathless HTTPS allowlist rule matches exact root and rejects arbitrary paths.
	cfgSnap := srv.Config()
	if !cfgSnap.IsRedirectAllowed("https://app.example.com") || !cfgSnap.IsRedirectAllowed("https://app.example.com/") {
		t.Fatal("pathless allowlist rule should match exact root")
	}
	if cfgSnap.IsRedirectAllowed("https://app.example.com/evil") {
		t.Fatal("pathless allowlist rule must NOT match arbitrary subpaths")
	}

	// 2. Register confidential client: plaintext ClientSecret must NOT be persisted in Store,
	//    and client_secret_expires_at must report actual expiry.
	regRec, regBody := postJSON(t, app, "/oauth/register", map[string]any{
		"redirect_uris":              []string{"http://127.0.0.1:40000/cb", "https://claude.ai/api/mcp/auth_callback"},
		"token_endpoint_auth_method": "client_secret_post",
	}, nil)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", regRec.Code, regRec.Body.String())
	}
	clientID := regBody["client_id"].(string)
	clientSecret := regBody["client_secret"].(string)
	if exp, ok := regBody["client_secret_expires_at"].(float64); !ok || exp <= 0 {
		t.Fatalf("expected non-zero client_secret_expires_at, got %v", regBody["client_secret_expires_at"])
	}
	storedClient, err := srv.Store().GetClient(context.Background(), clientID, clock())
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if storedClient.ClientSecret != "" {
		t.Fatalf("plaintext ClientSecret was persisted in Store")
	}

	// 3. Consent form CSP includes validated callback origin in form-action for Chromium redirects.
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := mcpoauth.SHA256Base64URL(verifier)
	formURL := "/oauth/authorize?response_type=code&code_challenge_method=S256" +
		"&code_challenge=" + url.QueryEscape(challenge) +
		"&client_id=" + url.QueryEscape(clientID) +
		"&redirect_uri=" + url.QueryEscape("https://claude.ai/api/mcp/auth_callback")
	formRec := doReq(t, app, http.MethodGet, formURL, "", nil, nil)
	if formRec.Code != http.StatusOK {
		t.Fatalf("consent form status=%d", formRec.Code)
	}
	csp := formRec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "form-action 'self' https://claude.ai") {
		t.Fatalf("CSP missing validated callback origin in form-action: %q", csp)
	}

	// 4. Loopback redirect URI accepts dynamic ephemeral port (RFC 8252 §7.3) and omits raw APIKey when KeyLookup is set.
	dynamicCB := "http://127.0.0.1:54321/cb"
	authRec, _ := postForm(t, app, "/oauth/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {dynamicCB},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"scope":                 {"demo:read"},
		"api_key":               {"raw_secret_key_1"},
	}, nil)
	if authRec.Code != http.StatusSeeOther {
		t.Fatalf("dynamic loopback authorize status=%d body=%s", authRec.Code, authRec.Body.String())
	}
	loc, _ := url.Parse(authRec.Header().Get("Location"))
	code := loc.Query().Get("code")

	// Verify raw APIKey was NOT stored on AuthCode (and JSON/GoString omit it).
	storedCode, err := srv.Store().GetAuthCode(context.Background(), mcpoauth.HashToken("auth-code", code))
	if err != nil {
		t.Fatalf("GetAuthCode: %v", err)
	}
	if storedCode.APIKey != "" {
		t.Fatalf("expected empty APIKey when KeyLookup is configured, got %q", storedCode.APIKey)
	}
	if strings.Contains(fmt.Sprintf("%#v", *storedCode), "raw_secret_key_1") {
		t.Fatal("AuthCode GoString leaked secret")
	}

	tokRec, tokBody := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"code":          {code},
		"redirect_uri":  {dynamicCB},
		"code_verifier": {verifier},
	}, nil)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("token exchange failed: status=%d body=%s", tokRec.Code, tokRec.Body.String())
	}
	accessTok := tokBody["access_token"].(string)
	refreshTok := tokBody["refresh_token"].(string)

	// 5. Rejected refresh (invalid_scope) must NOT consume the refresh token; corrected retry succeeds!
	badScopeRec, badScopeBody := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"refresh_token": {refreshTok},
		"scope":         {"demo:write"},
	}, nil)
	if badScopeRec.Code != http.StatusBadRequest || badScopeBody["error"] != "invalid_scope" {
		t.Fatalf("invalid_scope refresh: status=%d body=%v", badScopeRec.Code, badScopeBody)
	}

	// Advance 29 days (still inside 30d refresh TTL) and retry with valid scope — must succeed and extend client TTL!
	advance(29 * 24 * time.Hour)
	goodRefRec, goodRefBody := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"refresh_token": {refreshTok},
		"scope":         {"demo:read"},
	}, nil)
	if goodRefRec.Code != http.StatusOK {
		t.Fatalf("retry after invalid_scope failed: status=%d body=%s", goodRefRec.Code, goodRefRec.Body.String())
	}
	refreshTok2 := goodRefBody["refresh_token"].(string)
	accessTok2 := goodRefBody["access_token"].(string)

	// Advance 5 more days (day 34, past original 30d ClientTTL) — active client lifetime was extended so refresh still works!
	advance(5 * 24 * time.Hour)
	day34Rec, day34Body := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"refresh_token": {refreshTok2},
	}, nil)
	if day34Rec.Code != http.StatusOK {
		t.Fatalf("day 34 refresh failed due to stale client TTL: status=%d body=%s", day34Rec.Code, day34Rec.Body.String())
	}
	accessTok3 := day34Body["access_token"].(string)
	if keyLookupCalls == 0 {
		t.Fatal("expected KeyLookup to be called for live re-verification")
	}

	// 6. Family revocation rejects subsequent SaveAccessToken / SaveRefreshToken in that revoked family!
	memStore := mcpoauth.NewMemoryStore()
	if err := memStore.RevokeTokenFamily(context.Background(), "fam-dead"); err != nil {
		t.Fatalf("RevokeTokenFamily: %v", err)
	}
	if err := memStore.SaveAccessToken(context.Background(), &mcpoauth.AccessToken{
		TokenHash: "h-at", FamilyID: "fam-dead", CreatedAt: clock(), ExpiresAt: clock().Add(time.Hour),
	}); !errors.Is(err, mcpoauth.ErrTokenReused) {
		t.Fatalf("SaveAccessToken in revoked family = %v, want ErrTokenReused", err)
	}
	if err := memStore.SaveRefreshToken(context.Background(), &mcpoauth.RefreshToken{
		TokenHash: "h-rt", FamilyID: "fam-dead", CreatedAt: clock(), ExpiresAt: clock().Add(time.Hour),
	}); !errors.Is(err, mcpoauth.ErrTokenReused) {
		t.Fatalf("SaveRefreshToken in revoked family = %v, want ErrTokenReused", err)
	}

	// 7. 64-bit integer tool argument & ID preservation + JSON-RPC 2.0 batch support!
	_ = accessTok
	_ = accessTok2
	authHdr := map[string]string{"Authorization": "Bearer " + accessTok3}
	rawIntCall := []byte(`{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"read_record","arguments":{"record_id":9007199254740993}}}`)
	intRec := doReq(t, app, http.MethodPost, "/api/mcp", "application/json", rawIntCall, authHdr)
	if intRec.Code != http.StatusOK {
		t.Fatalf("int64 tool call status=%d body=%s", intRec.Code, intRec.Body.String())
	}
	if receivedRecordID != 9007199254740993 {
		t.Fatalf("int64 argument corrupted: got %d, want 9007199254740993", receivedRecordID)
	}
	if !strings.Contains(intRec.Body.String(), `"id":9007199254740993`) {
		t.Fatalf("int64 JSON-RPC id corrupted in response: %s", intRec.Body.String())
	}

	// Batch containing 2 requests + 1 notification -> HTTP 200 JSON array with 2 responses.
	batchBody := []byte(`[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]`)
	batchRec := doReq(t, app, http.MethodPost, "/api/mcp", "application/json", batchBody, authHdr)
	if batchRec.Code != http.StatusOK {
		t.Fatalf("batch status=%d body=%s", batchRec.Code, batchRec.Body.String())
	}
	var batchResp []map[string]any
	if err := json.Unmarshal(batchRec.Body.Bytes(), &batchResp); err != nil || len(batchResp) != 2 {
		t.Fatalf("batch response invalid: len=%d err=%v body=%s", len(batchResp), err, batchRec.Body.String())
	}

	// Notification-only batch -> HTTP 202 empty body.
	notifBatch := doReq(t, app, http.MethodPost, "/api/mcp", "application/json", []byte(`[{"jsonrpc":"2.0","method":"notifications/initialized"}]`), authHdr)
	if notifBatch.Code != http.StatusAccepted || notifBatch.Body.Len() != 0 {
		t.Fatalf("notification-only batch: status=%d body=%q", notifBatch.Code, notifBatch.Body.String())
	}

	// Empty batch -> HTTP 400 Invalid Request.
	emptyBatch := doReq(t, app, http.MethodPost, "/api/mcp", "application/json", []byte(`[]`), authHdr)
	if emptyBatch.Code != http.StatusBadRequest {
		t.Fatalf("empty batch status=%d, want 400", emptyBatch.Code)
	}

	// 8. Client registration capacity refuses new registrations instead of evicting live clients.
	capStore := mcpoauth.NewMemoryStore()
	for i := range mcpoauth.DefaultMaxClients {
		if err := capStore.SaveClient(context.Background(), &mcpoauth.Client{
			ClientID:  fmt.Sprintf("c-%d", i),
			CreatedAt: clock(),
			ExpiresAt: clock().Add(24 * time.Hour),
		}); err != nil {
			t.Fatalf("SaveClient %d: %v", i, err)
		}
	}
	if err := capStore.SaveClient(context.Background(), &mcpoauth.Client{
		ClientID:  "c-overflow",
		CreatedAt: clock(),
		ExpiresAt: clock().Add(24 * time.Hour),
	}); !errors.Is(err, mcpoauth.ErrClientStoreFull) {
		t.Fatalf("expected ErrClientStoreFull when full of live clients, got %v", err)
	}
	// First registered live client must still exist!
	if _, err := capStore.GetClient(context.Background(), "c-0", clock()); err != nil {
		t.Fatalf("live client c-0 was evicted: %v", err)
	}
}

func TestCanonicalOriginFailsClosedWithoutConfig(t *testing.T) {
	t.Parallel()

	srv := mcpoauth.New()
	registerTestTools(srv)
	app := newTestApp(t, srv, map[string]string{
		"APP_URL":      "",
		"MCP_BASE_URL": "",
	})

	if _, err := srv.CanonicalOrigin(nil); !errors.Is(err, mcpoauth.ErrMissingCanonicalOrigin) {
		t.Fatalf("expected ErrMissingCanonicalOrigin, got %v", err)
	}

	hostileHeaders := map[string]string{
		"Host":              "evil.attacker.test",
		"X-Forwarded-Host":  "evil.attacker.test",
		"X-Forwarded-Proto": "https",
	}
	for _, endpoint := range []string{
		"/.well-known/oauth-authorization-server",
		"/.well-known/oauth-protected-resource",
		"/llms.txt",
	} {
		rec := doReq(t, app, http.MethodGet, endpoint, "", nil, hostileHeaders)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("GET %s without BaseURL/APP_URL = %d, want 500 (body=%s)", endpoint, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "evil.attacker.test") {
			t.Fatalf("GET %s reflected untrusted host: %s", endpoint, rec.Body.String())
		}
	}

	mcpRec, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "ping",
	}, hostileHeaders)
	if mcpRec.Code != http.StatusInternalServerError {
		t.Fatalf("POST /api/mcp without BaseURL/APP_URL = %d, want 500", mcpRec.Code)
	}
}

func TestAPIKeySealedAtRestWithAESGCMAndDecryptedOnExchange(t *testing.T) {
	t.Parallel()

	srv := mcpoauth.New()
	registerTestTools(srv)
	app := newTestApp(t, srv, nil)

	regRec, regBody := postJSON(t, app, "/oauth/register", map[string]any{
		"redirect_uris":              []string{"http://127.0.0.1:41234/cb"},
		"token_endpoint_auth_method": "none",
	}, nil)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register: status=%d", regRec.Code)
	}
	clientID := regBody["client_id"].(string)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := mcpoauth.SHA256Base64URL(verifier)
	authRec, _ := postForm(t, app, "/oauth/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://127.0.0.1:41234/cb"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"scope":                 {"demo:read"},
		"api_key":               {"ro_key_123"},
	}, nil)
	if authRec.Code != http.StatusSeeOther {
		t.Fatalf("authorize: status=%d body=%s", authRec.Code, authRec.Body.String())
	}
	loc, _ := url.Parse(authRec.Header().Get("Location"))
	code := loc.Query().Get("code")

	// Stored AuthCode must hold AES-256-GCM ciphertext, never plaintext APIKey.
	storedCode, err := srv.Store().GetAuthCode(context.Background(), mcpoauth.HashToken("auth-code", code))
	if err != nil {
		t.Fatalf("GetAuthCode: %v", err)
	}
	if storedCode.APIKey == "" || storedCode.APIKey == "ro_key_123" || strings.Contains(storedCode.APIKey, "ro_key_123") {
		t.Fatalf("AuthCode.APIKey must be sealed at rest, got %q", storedCode.APIKey)
	}
	if !strings.HasPrefix(storedCode.APIKey, "enc:v1:") {
		t.Fatalf("AuthCode.APIKey missing enc:v1: prefix: %q", storedCode.APIKey)
	}

	// Exchange decrypts the sealed API key and re-seals freshly for access and refresh tokens.
	tokRec, tokBody := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:41234/cb"},
		"code_verifier": {verifier},
	}, nil)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("exchange failed: status=%d body=%s", tokRec.Code, tokRec.Body.String())
	}
	accessTok := tokBody["access_token"].(string)
	refreshTok := tokBody["refresh_token"].(string)

	storedAT, err := srv.Store().GetAccessToken(context.Background(), mcpoauth.HashToken("access-token", accessTok), time.Now().UTC())
	if err != nil {
		t.Fatalf("GetAccessToken: %v", err)
	}
	if !strings.HasPrefix(storedAT.APIKey, "enc:v1:") || strings.Contains(storedAT.APIKey, "ro_key_123") || storedAT.APIKey == storedCode.APIKey {
		t.Fatalf("AccessToken.APIKey must be freshly sealed with unique nonce, got %q", storedAT.APIKey)
	}

	storedRT, err := srv.Store().GetRefreshToken(context.Background(), mcpoauth.HashToken("refresh-token", refreshTok))
	if err != nil {
		t.Fatalf("GetRefreshToken: %v", err)
	}
	if !strings.HasPrefix(storedRT.APIKey, "enc:v1:") || strings.Contains(storedRT.APIKey, "ro_key_123") || storedRT.APIKey == storedAT.APIKey {
		t.Fatalf("RefreshToken.APIKey must be freshly sealed with unique nonce, got %q", storedRT.APIKey)
	}

	// Tampered ciphertext in Store fails closed on token exchange.
	badCode, _, err := srv.IssueAuthCode(context.Background(), mcpoauth.IssueCodeInput{
		ClientID:      clientID,
		RedirectURI:   "http://127.0.0.1:41234/cb",
		CodeChallenge: challenge,
		Scope:         "demo:read",
		Caller:        mcpoauth.Caller{UserID: "2", Scopes: []string{"demo:read"}},
		APIKey:        "ro_key_123",
	})
	if err != nil {
		t.Fatalf("IssueAuthCode: %v", err)
	}
	tampered, err := srv.Store().GetAuthCode(context.Background(), mcpoauth.HashToken("auth-code", badCode))
	if err != nil {
		t.Fatalf("GetAuthCode tampered: %v", err)
	}
	tampered.APIKey = "enc:v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if err := srv.Store().SaveAuthCode(context.Background(), tampered); err != nil {
		t.Fatalf("SaveAuthCode tampered: %v", err)
	}
	tamperedRec, _ := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {badCode},
		"redirect_uri":  {"http://127.0.0.1:41234/cb"},
		"code_verifier": {verifier},
	}, nil)
	if tamperedRec.Code != http.StatusInternalServerError {
		t.Fatalf("tampered sealed APIKey must fail closed with 500, got %d", tamperedRec.Code)
	}

	// Standalone Server without EncryptionKey/APP_KEY fails closed when sealing non-empty APIKey.
	unkeyed := mcpoauth.New(func(cfg *mcpoauth.Config) {
		cfg.BaseURL = "https://api.example.test"
	})
	_ = unkeyed.Store().SaveClient(context.Background(), &mcpoauth.Client{
		ClientID:                "c1",
		RedirectURIs:            []string{"http://127.0.0.1:41234/cb"},
		TokenEndpointAuthMethod: "none",
		ExpiresAt:               time.Now().Add(time.Hour),
	})
	if _, _, err := unkeyed.IssueAuthCode(context.Background(), mcpoauth.IssueCodeInput{
		ClientID:      "c1",
		RedirectURI:   "http://127.0.0.1:41234/cb",
		CodeChallenge: challenge,
		Scope:         mcpoauth.DefaultReadScope,
		Caller:        mcpoauth.Caller{UserID: "u1", Scopes: []string{mcpoauth.DefaultReadScope}},
		APIKey:        "raw_secret_without_enc_key",
	}); !errors.Is(err, mcpoauth.ErrMissingEncryptionKey) {
		t.Fatalf("expected ErrMissingEncryptionKey without key, got %v", err)
	}
}

func TestRedirectValidationAndPostAuthorizeS256Enforcement(t *testing.T) {
	t.Parallel()

	cfg := mcpoauth.DefaultConfig()
	for _, bad := range []string{
		"https://claude.ai/api/mcp/auth_callback#fragment",
		"http://127.0.0.1:8080/cb#frag",
		"https://user:pass@claude.ai/api/mcp/auth_callback",
		"https://@claude.ai/api/mcp/auth_callback",
		"javascript:alert(1)",
		"JAVASCRIPT:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"http://example.com/cb",
		"http://192.168.1.10/cb",
		"http://0.0.0.0:8080/cb",
		`https://claude.ai\api/mcp/auth_callback`,
	} {
		if cfg.IsRedirectAllowed(bad) {
			t.Errorf("IsRedirectAllowed(%q) = true, want false", bad)
		}
		if _, err := mcpoauth.BuildAuthorizeRedirect(bad, "code_1", "st_1"); !errors.Is(err, mcpoauth.ErrInvalidRedirectURI) {
			t.Errorf("BuildAuthorizeRedirect(%q) err = %v, want ErrInvalidRedirectURI", bad, err)
		}
	}

	srv := mcpoauth.New()
	registerTestTools(srv)
	app := newTestApp(t, srv, nil)

	regRec, regBody := postJSON(t, app, "/oauth/register", map[string]any{
		"redirect_uris":              []string{"http://127.0.0.1:41234/cb"},
		"token_endpoint_auth_method": "none",
	}, nil)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register: status=%d", regRec.Code)
	}
	clientID := regBody["client_id"].(string)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := mcpoauth.SHA256Base64URL(verifier)

	// GET consent form embeds hidden code_challenge_method=S256.
	formRec := doReq(t, app, http.MethodGet,
		"/oauth/authorize?response_type=code&code_challenge_method=S256&code_challenge="+url.QueryEscape(challenge)+
			"&client_id="+url.QueryEscape(clientID)+"&redirect_uri="+url.QueryEscape("http://127.0.0.1:41234/cb"),
		"", nil, nil)
	if formRec.Code != http.StatusOK || !strings.Contains(formRec.Body.String(), `name="code_challenge_method" value="S256"`) {
		t.Fatalf("GET /oauth/authorize missing hidden code_challenge_method=S256 input: status=%d", formRec.Code)
	}

	// POST /oauth/authorize rejects missing code_challenge_method, plain method, and invalid response_type.
	for _, tc := range []struct {
		name   string
		values url.Values
	}{
		{
			name: "missing_method",
			values: url.Values{
				"client_id":      {clientID},
				"redirect_uri":   {"http://127.0.0.1:41234/cb"},
				"code_challenge": {challenge},
				"api_key":        {"ro_key_123"},
			},
		},
		{
			name: "plain_method",
			values: url.Values{
				"client_id":             {clientID},
				"redirect_uri":          {"http://127.0.0.1:41234/cb"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"plain"},
				"api_key":               {"ro_key_123"},
			},
		},
		{
			name: "lowercase_s256",
			values: url.Values{
				"client_id":             {clientID},
				"redirect_uri":          {"http://127.0.0.1:41234/cb"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"s256"},
				"api_key":               {"ro_key_123"},
			},
		},
		{
			name: "wrong_response_type",
			values: url.Values{
				"client_id":             {clientID},
				"redirect_uri":          {"http://127.0.0.1:41234/cb"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"S256"},
				"response_type":         {"token"},
				"api_key":               {"ro_key_123"},
			},
		},
	} {
		rec, _ := postForm(t, app, "/oauth/authorize", tc.values, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("POST /oauth/authorize (%s) = %d, want 400 (body=%s)", tc.name, rec.Code, rec.Body.String())
		}
	}
}
