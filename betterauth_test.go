package mcpoauth_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-mcp-oauth"
)

func TestDisableLlmsTxtOptionAndEnv(t *testing.T) {
	t.Parallel()

	// 1. Config option disables auto-mounted /llms.txt so custom app routes do not collide.
	srv := mcpoauth.New(func(cfg *mcpoauth.Config) {
		cfg.DisableLlmsTxt = true
	})
	registerTestTools(srv)

	env := config.NewEnv(map[string]string{
		"APP_ENV":      "testing",
		"APP_KEY":      crypt.GenerateKey(crypt.AES256CBC),
		"APP_URL":      "https://api.example.test",
		"MCP_BASE_URL": "https://api.example.test",
		"MCP_APP_NAME": "CustomApp",
	})
	app, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(env),
		Env:      env,
		Packages: []laravel.Package{srv},
		Routes: laravel.Routes{
			Bare: func(route *routing.Router, _ *config.Config) {
				route.Get("/llms.txt", func(_ *web.Request) *web.Response {
					return web.Text("# Custom App LLMs Index\n")
				})
			},
		},
	})
	if err != nil {
		t.Fatalf("laravel.New with custom /llms.txt: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	rec := doReq(t, app, http.MethodGet, "/llms.txt", "", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Custom App LLMs Index") {
		t.Fatalf("expected custom /llms.txt response, got status=%d body=%q", rec.Code, rec.Body.String())
	}

	// OAuth discovery and programmatic RenderLLMsTxt still work.
	metaRec := doReq(t, app, http.MethodGet, "/.well-known/oauth-authorization-server", "", nil, nil)
	if metaRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on OAuth metadata, got %d", metaRec.Code)
	}
	if !strings.Contains(srv.RenderLLMsTxt("https://api.example.test"), "https://api.example.test/api/mcp") {
		t.Fatal("RenderLLMsTxt should still render programmatically when DisableLlmsTxt is true")
	}

	// 2. MCP_DISABLE_LLMS_TXT=true env var omits /llms.txt (returns 404 when app defines no custom route).
	srvEnv := mcpoauth.New()
	appEnv := newTestApp(t, srvEnv, map[string]string{
		"MCP_DISABLE_LLMS_TXT": "true",
	})
	rec404 := doReq(t, appEnv, http.MethodGet, "/llms.txt", "", nil, nil)
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when MCP_DISABLE_LLMS_TXT=true and no custom route, got %d", rec404.Code)
	}
}

func TestAllowUnauthenticatedDiscoveryMode(t *testing.T) {
	t.Parallel()

	var readToolCalls, writeToolCalls, resourceReads int
	srv := mcpoauth.New(func(cfg *mcpoauth.Config) {
		cfg.AllowUnauthenticatedDiscovery = true
	})
	srv.SetKeyVerifier(func(_ context.Context, rawKey string) (*mcpoauth.Caller, error) {
		switch rawKey {
		case "ro_key":
			return &mcpoauth.Caller{UserID: "u1", Scopes: []string{"demo:read"}}, nil
		case "rw_key":
			return &mcpoauth.Caller{UserID: "u1", Scopes: []string{"demo:read", "demo:write"}}, nil
		default:
			return nil, nil
		}
	})
	srv.RegisterTool(mcpoauth.Tool{
		Name:        "list_projects",
		Description: "List projects",
		IsQuery:     true,
	}, func(_ context.Context, caller mcpoauth.Caller, _ json.RawMessage) (any, error) {
		readToolCalls++
		return map[string]any{"user": caller.UserID}, nil
	})
	srv.RegisterTool(mcpoauth.Tool{
		Name:        "delete_project",
		Description: "Delete a project",
		IsQuery:     false,
	}, func(_ context.Context, caller mcpoauth.Caller, _ json.RawMessage) (any, error) {
		writeToolCalls++
		return map[string]any{"deleted": true, "user": caller.UserID}, nil
	})
	srv.RegisterResource(mcpoauth.Resource{
		URI:      "demo://secret",
		Name:     "Secret Doc",
		MimeType: "text/plain",
	}, func(_ context.Context, _ mcpoauth.Caller, uri string) ([]mcpoauth.ResourceContent, error) {
		resourceReads++
		return []mcpoauth.ResourceContent{{URI: uri, Text: "classified"}}, nil
	})
	app := newTestApp(t, srv, nil)

	// 1. Unauthenticated initialize, notifications/initialized, ping, tools/list, resources/list all succeed.
	initRec, initBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
	}, nil)
	if initRec.Code != http.StatusOK || initBody["result"].(map[string]any)["protocolVersion"] != mcpoauth.MCPProtocolVersion {
		t.Fatalf("unauthenticated initialize failed: status=%d body=%v", initRec.Code, initBody)
	}
	if !strings.Contains(strings.ToLower(initRec.Header().Get("Access-Control-Expose-Headers")), "www-authenticate") {
		t.Fatalf("expected www-authenticate in Access-Control-Expose-Headers, got %q", initRec.Header().Get("Access-Control-Expose-Headers"))
	}

	notifRec, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "method": "notifications/initialized",
	}, nil)
	if notifRec.Code != http.StatusAccepted || notifRec.Body.Len() != 0 {
		t.Fatalf("unauthenticated notifications/initialized: status=%d body=%q", notifRec.Code, notifRec.Body.String())
	}

	pingRec, pingBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "ping",
	}, nil)
	if pingRec.Code != http.StatusOK || pingBody["error"] != nil {
		t.Fatalf("unauthenticated ping failed: status=%d body=%v", pingRec.Code, pingBody)
	}

	listRec, listBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/list",
	}, nil)
	if listRec.Code != http.StatusOK {
		t.Fatalf("unauthenticated tools/list failed: status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	tools := listBody["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 2 {
		t.Fatalf("expected 2 tools in unauthenticated tools/list, got %d", len(tools))
	}

	resListRec, resListBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "resources/list",
	}, nil)
	if resListRec.Code != http.StatusOK || len(resListBody["result"].(map[string]any)["resources"].([]any)) != 1 {
		t.Fatalf("unauthenticated resources/list failed: status=%d body=%v", resListRec.Code, resListBody)
	}

	// 2. Unauthenticated tools/call (read tool) challenges via BOTH HTTP WWW-Authenticate and _meta["mcp/www_authenticate"].
	callReadRec, callReadBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{"name": "list_projects", "arguments": map[string]any{}},
	}, nil)
	if callReadRec.Code != http.StatusOK {
		t.Fatalf("expected 200 JSON-RPC challenge on unauth tools/call, got %d", callReadRec.Code)
	}
	wantReadMeta := `resource_metadata="https://api.example.test/.well-known/oauth-protected-resource/api/mcp"`
	wwwAuth := callReadRec.Header().Get("WWW-Authenticate")
	if !strings.Contains(wwwAuth, wantReadMeta) || !strings.Contains(wwwAuth, `scope="demo:read"`) || !strings.Contains(wwwAuth, `error="invalid_token"`) {
		t.Fatalf("unexpected HTTP WWW-Authenticate header: %q", wwwAuth)
	}
	resObj := callReadBody["result"].(map[string]any)
	if resObj["isError"] != true {
		t.Fatalf("expected isError=true on auth challenge result: %v", resObj)
	}
	metaObj := resObj["_meta"].(map[string]any)
	challenges := metaObj["mcp/www_authenticate"].([]any)
	if len(challenges) != 1 || challenges[0].(string) != wwwAuth {
		t.Fatalf("expected _meta[mcp/www_authenticate] to match WWW-Authenticate header, got %v vs %q", challenges, wwwAuth)
	}

	// 3. Unauthenticated tools/call (write tool) challenges with write scope and never executes handler.
	callWriteRec, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "tools/call",
		"params": map[string]any{"name": "delete_project", "arguments": "even-invalid-args"},
	}, map[string]string{"Authorization": "Bearer expired_or_bad_token"})
	if callWriteRec.Code != http.StatusOK {
		t.Fatalf("expected 200 JSON-RPC challenge on bad-token write tools/call, got %d", callWriteRec.Code)
	}
	writeHdr := callWriteRec.Header().Get("WWW-Authenticate")
	if !strings.Contains(writeHdr, `scope="demo:write"`) || !strings.Contains(callWriteRec.Body.String(), `"mcp/www_authenticate"`) {
		t.Fatalf("expected demo:write challenge in header & _meta, hdr=%q body=%s", writeHdr, callWriteRec.Body.String())
	}

	// 4. Unauthenticated resources/read challenges and never invokes handler.
	resReadRec, resReadBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 7, "method": "resources/read",
		"params": map[string]any{"uri": "demo://secret"},
	}, nil)
	if resReadRec.Code != http.StatusOK || resReadBody["error"] == nil {
		t.Fatalf("expected JSON-RPC auth error on unauth resources/read, got status=%d body=%v", resReadRec.Code, resReadBody)
	}
	if !strings.Contains(resReadRec.Header().Get("WWW-Authenticate"), wantReadMeta) || !strings.Contains(resReadRec.Body.String(), `"mcp/www_authenticate"`) {
		t.Fatalf("expected WWW-Authenticate + mcp/www_authenticate on resources/read, hdr=%q body=%s", resReadRec.Header().Get("WWW-Authenticate"), resReadRec.Body.String())
	}

	// 5. Unauthenticated batch mixing discovery + tools/call succeeds for discovery, challenges for tools/call, and sets WWW-Authenticate.
	batchBody := []byte(`[{"jsonrpc":"2.0","id":10,"method":"tools/list"},{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"list_projects"}}]`)
	batchRec := doReq(t, app, http.MethodPost, "/api/mcp", "application/json", batchBody, nil)
	if batchRec.Code != http.StatusOK {
		t.Fatalf("discovery batch status=%d body=%s", batchRec.Code, batchRec.Body.String())
	}
	if !strings.Contains(batchRec.Header().Get("WWW-Authenticate"), `scope="demo:read"`) {
		t.Fatalf("expected batch WWW-Authenticate header, got %q", batchRec.Header().Get("WWW-Authenticate"))
	}
	var batchResp []map[string]any
	if err := json.Unmarshal(batchRec.Body.Bytes(), &batchResp); err != nil || len(batchResp) != 2 {
		t.Fatalf("expected 2 batch results, got err=%v len=%d body=%s", err, len(batchResp), batchRec.Body.String())
	}
	if batchResp[0]["result"].(map[string]any)["tools"] == nil {
		t.Fatalf("expected tools/list result in batch[0], got %v", batchResp[0])
	}
	if batchResp[1]["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected auth challenge in batch[1], got %v", batchResp[1])
	}

	if readToolCalls != 0 || writeToolCalls != 0 || resourceReads != 0 {
		t.Fatalf("unauthenticated requests must NEVER invoke tool/resource handlers: read=%d write=%d res=%d", readToolCalls, writeToolCalls, resourceReads)
	}

	// 6. Authenticated caller succeeds on read tool and gets insufficient_scope challenge (header + _meta) on write tool.
	okCallRec, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 12, "method": "tools/call",
		"params": map[string]any{"name": "list_projects"},
	}, map[string]string{"Authorization": "Bearer ro_key"})
	if okCallRec.Code != http.StatusOK || readToolCalls != 1 || okCallRec.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("authenticated read tool failed: status=%d calls=%d hdr=%q", okCallRec.Code, readToolCalls, okCallRec.Header().Get("WWW-Authenticate"))
	}

	insuffRec, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 13, "method": "tools/call",
		"params": map[string]any{"name": "delete_project"},
	}, map[string]string{"Authorization": "Bearer ro_key"})
	if !strings.Contains(insuffRec.Header().Get("WWW-Authenticate"), `error="insufficient_scope"`) ||
		!strings.Contains(insuffRec.Body.String(), `"mcp/www_authenticate"`) || writeToolCalls != 0 {
		t.Fatalf("expected insufficient_scope in both header and _meta, hdr=%q body=%s calls=%d", insuffRec.Header().Get("WWW-Authenticate"), insuffRec.Body.String(), writeToolCalls)
	}

	// 7. Env var MCP_ALLOW_UNAUTHENTICATED_DISCOVERY=true enables discovery mode.
	envSrv := mcpoauth.New()
	envApp := newTestApp(t, envSrv, map[string]string{
		"MCP_ALLOW_UNAUTHENTICATED_DISCOVERY": "true",
	})
	envInit, _ := postJSON(t, envApp, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
	}, nil)
	if envInit.Code != http.StatusOK {
		t.Fatalf("expected 200 with MCP_ALLOW_UNAUTHENTICATED_DISCOVERY=true, got %d", envInit.Code)
	}
}

// mockBetterAuthRepo simulates BetterAuth's oauthApplication, oauthAccessToken, and oauthConsent tables.
type mockBetterAuthRepo struct {
	mu       sync.RWMutex
	apps     map[string]*mcpoauth.BetterAuthApplication
	access   map[string]*mcpoauth.BetterAuthAccessToken
	refresh  map[string]*mcpoauth.BetterAuthAccessToken
	consents map[string]*mcpoauth.BetterAuthConsent
	revoked  map[string]bool
}

func newMockBetterAuthRepo() *mockBetterAuthRepo {
	return &mockBetterAuthRepo{
		apps:     make(map[string]*mcpoauth.BetterAuthApplication),
		access:   make(map[string]*mcpoauth.BetterAuthAccessToken),
		refresh:  make(map[string]*mcpoauth.BetterAuthAccessToken),
		consents: make(map[string]*mcpoauth.BetterAuthConsent),
		revoked:  make(map[string]bool),
	}
}

func (m *mockBetterAuthRepo) FindApplication(_ context.Context, clientID string) (*mcpoauth.BetterAuthApplication, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	app, ok := m.apps[clientID]
	if !ok {
		return nil, mcpoauth.ErrNotFound
	}
	cp := *app
	cp.RedirectURLs = slices.Clone(app.RedirectURLs)
	return &cp, nil
}

func (m *mockBetterAuthRepo) SaveApplication(_ context.Context, app *mcpoauth.BetterAuthApplication) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *app
	cp.RedirectURLs = slices.Clone(app.RedirectURLs)
	m.apps[app.ClientID] = &cp
	return nil
}

func (m *mockBetterAuthRepo) FindAccessToken(_ context.Context, lookup string) (*mcpoauth.BetterAuthAccessToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tok, ok := m.access[lookup]
	if !ok {
		return nil, mcpoauth.ErrNotFound
	}
	cp := *tok
	cp.Scopes = slices.Clone(tok.Scopes)
	if m.revoked[cp.FamilyID] {
		cp.Revoked = true
	}
	return &cp, nil
}

func (m *mockBetterAuthRepo) SaveAccessToken(_ context.Context, tok *mcpoauth.BetterAuthAccessToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tok.FamilyID != "" && m.revoked[tok.FamilyID] {
		return mcpoauth.ErrTokenReused
	}
	cp := *tok
	cp.Scopes = slices.Clone(tok.Scopes)
	if cp.AccessToken != "" {
		m.access[cp.AccessToken] = &cp
	}
	if cp.RefreshToken != "" {
		m.refresh[cp.RefreshToken] = &cp
	}
	return nil
}

func (m *mockBetterAuthRepo) FindRefreshToken(_ context.Context, lookup string) (*mcpoauth.BetterAuthAccessToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tok, ok := m.refresh[lookup]
	if !ok {
		return nil, mcpoauth.ErrNotFound
	}
	cp := *tok
	cp.Scopes = slices.Clone(tok.Scopes)
	if m.revoked[cp.FamilyID] {
		cp.Revoked = true
	}
	return &cp, nil
}

func (m *mockBetterAuthRepo) ConsumeRefreshToken(_ context.Context, lookup string, now time.Time) (*mcpoauth.BetterAuthAccessToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.refresh[lookup]
	if !ok {
		return nil, mcpoauth.ErrNotFound
	}
	if tok.Used {
		if tok.FamilyID != "" {
			m.revoked[tok.FamilyID] = true
		}
		return nil, mcpoauth.ErrTokenReused
	}
	if tok.IsRevoked() || m.revoked[tok.FamilyID] || (!tok.RefreshTokenExpiresAt.IsZero() && !now.Before(tok.RefreshTokenExpiresAt)) {
		return nil, mcpoauth.ErrNotFound
	}
	tok.Used = true
	cp := *tok
	cp.Scopes = slices.Clone(tok.Scopes)
	return &cp, nil
}

func (m *mockBetterAuthRepo) RevokeTokenFamily(_ context.Context, familyID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if familyID != "" {
		m.revoked[familyID] = true
	}
	return nil
}

func (m *mockBetterAuthRepo) FindConsent(_ context.Context, userID, clientID string) (*mcpoauth.BetterAuthConsent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.consents[userID+"|"+clientID]
	if !ok {
		return nil, mcpoauth.ErrNotFound
	}
	cp := *c
	cp.Scopes = slices.Clone(c.Scopes)
	return &cp, nil
}

func (m *mockBetterAuthRepo) SaveConsent(_ context.Context, consent *mcpoauth.BetterAuthConsent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *consent
	cp.Scopes = slices.Clone(consent.Scopes)
	m.consents[consent.UserID+"|"+consent.ClientID] = &cp
	return nil
}

func TestBetterAuthTokenVerifier(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	repo := newMockBetterAuthRepo()

	// Seed BetterAuth oauthApplication, oauthAccessToken, and oauthConsent rows.
	_ = repo.SaveApplication(context.Background(), &mcpoauth.BetterAuthApplication{
		ClientID:     "ba_client_1",
		Name:         "ChatGPT",
		RedirectURLs: []string{"https://chatgpt.com/connector/oauth/cb"},
		Type:         "public",
	})
	_ = repo.SaveApplication(context.Background(), &mcpoauth.BetterAuthApplication{
		ClientID: "ba_client_disabled",
		Disabled: true,
	})

	hashedRawToken := "ba_opaque_hashed_token_123"
	_ = repo.SaveAccessToken(context.Background(), &mcpoauth.BetterAuthAccessToken{
		ID:                   "tok-1",
		AccessToken:          mcpoauth.BetterAuthTokenHash(hashedRawToken),
		ClientID:             "ba_client_1",
		UserID:               "user-42",
		Scopes:               []string{"demo:read", "demo:write"},
		AccessTokenExpiresAt: now.Add(time.Hour),
	})
	_ = repo.SaveConsent(context.Background(), &mcpoauth.BetterAuthConsent{
		ID:           "consent-1",
		ClientID:     "ba_client_1",
		UserID:       "user-42",
		Scopes:       []string{"demo:read"}, // Narrowed consent!
		ConsentGiven: true,
	})

	plainRawToken := "ba_opaque_plain_token_456"
	_ = repo.SaveAccessToken(context.Background(), &mcpoauth.BetterAuthAccessToken{
		ID:                   "tok-plain",
		AccessToken:          plainRawToken,
		ClientID:             "ba_client_1",
		UserID:               "user-42",
		Scopes:               []string{"demo:read"},
		AccessTokenExpiresAt: now.Add(time.Hour),
	})

	revokedAt := now.Add(-time.Minute)
	_ = repo.SaveAccessToken(context.Background(), &mcpoauth.BetterAuthAccessToken{
		ID:                   "tok-revoked",
		AccessToken:          mcpoauth.BetterAuthTokenHash("ba_revoked_tok"),
		ClientID:             "ba_client_1",
		UserID:               "user-42",
		Scopes:               []string{"demo:read"},
		AccessTokenExpiresAt: now.Add(time.Hour),
		RevokedAt:            &revokedAt,
	})

	_ = repo.SaveAccessToken(context.Background(), &mcpoauth.BetterAuthAccessToken{
		ID:                   "tok-expired",
		AccessToken:          mcpoauth.BetterAuthTokenHash("ba_expired_tok"),
		ClientID:             "ba_client_1",
		UserID:               "user-42",
		Scopes:               []string{"demo:read"},
		AccessTokenExpiresAt: now.Add(-time.Second),
	})

	_ = repo.SaveAccessToken(context.Background(), &mcpoauth.BetterAuthAccessToken{
		ID:                   "tok-disabled-client",
		AccessToken:          mcpoauth.BetterAuthTokenHash("ba_disabled_client_tok"),
		ClientID:             "ba_client_disabled",
		UserID:               "user-42",
		Scopes:               []string{"demo:read"},
		AccessTokenExpiresAt: now.Add(time.Hour),
	})

	_ = repo.SaveAccessToken(context.Background(), &mcpoauth.BetterAuthAccessToken{
		ID:                   "tok-banned",
		AccessToken:          mcpoauth.BetterAuthTokenHash("ba_banned_user_tok"),
		ClientID:             "ba_client_1",
		UserID:               "user-banned",
		Scopes:               []string{"demo:read"},
		AccessTokenExpiresAt: now.Add(time.Hour),
	})
	_ = repo.SaveConsent(context.Background(), &mcpoauth.BetterAuthConsent{
		ClientID:     "ba_client_1",
		UserID:       "user-banned",
		Scopes:       []string{"demo:read"},
		ConsentGiven: true,
	})

	var lastCaller mcpoauth.Caller
	srv := mcpoauth.New(func(cfg *mcpoauth.Config) {
		cfg.Now = func() time.Time { return now }
		cfg.TokenVerifier = mcpoauth.NewBetterAuthTokenVerifier(mcpoauth.BetterAuthVerifierConfig{
			Tokens:   repo,
			Clients:  repo,
			Consents: repo,
			Now:      func() time.Time { return now },
			UserLoader: func(_ context.Context, userID string) (*mcpoauth.Caller, error) {
				if userID == "user-banned" {
					return nil, nil
				}
				return &mcpoauth.Caller{
					UserID:  userID,
					IsPro:   true,
					IsAdmin: userID == "user-42",
				}, nil
			},
		})
	})
	srv.SetKeyVerifier(func(_ context.Context, rawKey string) (*mcpoauth.Caller, error) {
		if rawKey == "fallback_api_key" {
			return &mcpoauth.Caller{UserID: "api-user", Scopes: []string{"demo:read", "demo:write"}}, nil
		}
		return nil, nil
	})
	srv.RegisterTool(mcpoauth.Tool{
		Name:        "whoami",
		Description: "Returns caller details",
		IsQuery:     true,
	}, func(_ context.Context, caller mcpoauth.Caller, _ json.RawMessage) (any, error) {
		lastCaller = caller
		return caller, nil
	})
	srv.RegisterTool(mcpoauth.Tool{
		Name:        "mutate",
		Description: "Write tool",
		IsQuery:     false,
	}, func(_ context.Context, caller mcpoauth.Caller, _ json.RawMessage) (any, error) {
		return map[string]any{"ok": true, "user": caller.UserID}, nil
	})
	app := newTestApp(t, srv, nil)

	// 1. BetterAuth SHA-256 base64url hashed token authenticates, enriches IsPro/IsAdmin, and narrows scopes to consent.
	rec, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "whoami"},
	}, map[string]string{"Authorization": "Bearer " + hashedRawToken})
	if rec.Code != http.StatusOK {
		t.Fatalf("BetterAuth hashed token failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if lastCaller.UserID != "user-42" || lastCaller.ClientID != "ba_client_1" || !lastCaller.IsPro || !lastCaller.IsAdmin {
		t.Fatalf("unexpected enriched caller: %+v", lastCaller)
	}
	if !slices.Equal(lastCaller.Scopes, []string{"demo:read"}) {
		t.Fatalf("expected consent-narrowed scopes [demo:read], got %v", lastCaller.Scopes)
	}

	// Write tool denied because consent narrowed scopes to demo:read.
	denyRec, denyBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "mutate"},
	}, map[string]string{"Authorization": "Bearer " + hashedRawToken})
	if denyRec.Code != http.StatusOK || denyBody["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected insufficient_scope due to narrowed consent, got status=%d body=%v", denyRec.Code, denyBody)
	}

	// 2. Plaintext BetterAuth token also works when RequireHashedTokens is false.
	plainRec, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "ping",
	}, map[string]string{"Authorization": "Bearer " + plainRawToken})
	if plainRec.Code != http.StatusOK {
		t.Fatalf("plaintext BetterAuth token should work by default: status=%d", plainRec.Code)
	}

	// 3. Revoked, expired, disabled-client, and banned-user tokens all fail 401.
	for _, bad := range []string{"ba_revoked_tok", "ba_expired_tok", "ba_disabled_client_tok", "ba_banned_user_tok", "mcp_code_forged"} {
		r, _ := postJSON(t, app, "/api/mcp", map[string]any{
			"jsonrpc": "2.0", "id": 4, "method": "ping",
		}, map[string]string{"Authorization": "Bearer " + bad})
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("token %q should be rejected 401, got %d", bad, r.Code)
		}
	}

	// 4. Bearer API key falls through to KeyVerifier seamlessly.
	apiRec, apiBody := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{"name": "mutate"},
	}, map[string]string{"Authorization": "Bearer fallback_api_key"})
	if apiRec.Code != http.StatusOK {
		t.Fatalf("Bearer API key fallback failed: status=%d body=%s", apiRec.Code, apiRec.Body.String())
	}
	apiContent := apiBody["result"].(map[string]any)["content"].([]any)
	apiText := apiContent[0].(map[string]any)["text"].(string)
	if !strings.Contains(apiText, `"api-user"`) {
		t.Fatalf("Bearer API key fallback unexpected text: %q", apiText)
	}

	// 5. Issuer mismatch rejects token; missing consent rejects token; UserLoader scope intersection narrows scopes.
	_ = repo.SaveAccessToken(context.Background(), &mcpoauth.BetterAuthAccessToken{
		ID:                   "tok-wrong-iss",
		AccessToken:          mcpoauth.BetterAuthTokenHash("ba_wrong_issuer_tok"),
		Issuer:               "https://other.example.test",
		ClientID:             "ba_client_1",
		UserID:               "user-42",
		Scopes:               []string{"demo:read"},
		AccessTokenExpiresAt: now.Add(time.Hour),
	})
	_ = repo.SaveAccessToken(context.Background(), &mcpoauth.BetterAuthAccessToken{
		ID:                   "tok-no-consent",
		AccessToken:          mcpoauth.BetterAuthTokenHash("ba_no_consent_tok"),
		ClientID:             "ba_client_1",
		UserID:               "user-no-consent",
		Scopes:               []string{"demo:read"},
		AccessTokenExpiresAt: now.Add(time.Hour),
	})
	for _, bad := range []string{"ba_wrong_issuer_tok", "ba_no_consent_tok"} {
		r, _ := postJSON(t, app, "/api/mcp", map[string]any{
			"jsonrpc": "2.0", "id": 6, "method": "ping",
		}, map[string]string{"Authorization": "Bearer " + bad})
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("token %q should be rejected 401, got %d", bad, r.Code)
		}
	}

	// 6. RequireHashedTokens: true blocks plaintext lookup while still accepting hashed lookup.
	strictVerifier := mcpoauth.NewBetterAuthTokenVerifier(mcpoauth.BetterAuthVerifierConfig{
		Tokens:              repo,
		Clients:             repo,
		Consents:            repo,
		RequireHashedTokens: true,
		Now:                 func() time.Time { return now },
		UserLoader: func(_ context.Context, userID string) (*mcpoauth.Caller, error) {
			return &mcpoauth.Caller{UserID: userID, Scopes: []string{"demo:read"}}, nil
		},
	})
	if c, err := strictVerifier(context.Background(), plainRawToken, "https://api.example.test"); err != nil || c != nil {
		t.Fatalf("RequireHashedTokens should reject plaintext token, got caller=%+v err=%v", c, err)
	}
	if c, err := strictVerifier(context.Background(), hashedRawToken, "https://api.example.test"); err != nil || c == nil || c.UserID != "user-42" || !slices.Equal(c.Scopes, []string{"demo:read"}) {
		t.Fatalf("RequireHashedTokens should accept hashed token, got caller=%+v err=%v", c, err)
	}
}

func TestBetterAuthStoreEndToEndOAuthAndCompositeStore(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)
	repo := newMockBetterAuthRepo()

	// Pre-seed a BetterAuth confidential client with BetterAuth SHA-256 base64url hashed secret.
	preSecret := "ba_preseeded_client_secret"
	_ = repo.SaveApplication(context.Background(), &mcpoauth.BetterAuthApplication{
		ClientID:                "ba_pre_client",
		ClientSecret:            mcpoauth.BetterAuthTokenHash(preSecret),
		RedirectURLs:            []string{"https://claude.ai/api/mcp/auth_callback"},
		Type:                    "confidential",
		TokenEndpointAuthMethod: "client_secret_basic",
	})

	baStore := mcpoauth.NewBetterAuthStore(mcpoauth.BetterAuthStoreConfig{
		Clients:              repo,
		Tokens:               repo,
		Consents:             repo,
		RecordConsentOnGrant: true,
		Now:                  func() time.Time { return now },
	})

	srv := mcpoauth.New(func(cfg *mcpoauth.Config) {
		cfg.Now = func() time.Time { return now }
		cfg.Store = baStore
	})
	srv.SetTokenVerifier(baStore.TokenVerifier())
	registerTestTools(srv)
	app := newTestApp(t, srv, nil)

	// 1. Dynamic client registration persists into BetterAuth oauthApplication (hashed secret only).
	regRec, regBody := postJSON(t, app, "/oauth/register", map[string]any{
		"redirect_uris":              []string{"http://127.0.0.1:41234/cb"},
		"token_endpoint_auth_method": "client_secret_post",
	}, nil)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register via BetterAuthStore failed: status=%d body=%s", regRec.Code, regRec.Body.String())
	}
	clientID := regBody["client_id"].(string)
	clientSecret := regBody["client_secret"].(string)

	savedApp, err := repo.FindApplication(context.Background(), clientID)
	if err != nil || savedApp.ClientSecret != "" || savedApp.ClientSecretHash == "" {
		t.Fatalf("expected hashed secret only in BetterAuthApplication, got %+v err=%v", savedApp, err)
	}

	// 2. Authorize + PKCE exchange with pass-the-hash rejection!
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
		t.Fatalf("authorize status=%d body=%s", authRec.Code, authRec.Body.String())
	}
	loc, _ := url.Parse(authRec.Header().Get("Location"))
	code := loc.Query().Get("code")

	// Presenting the stored hash itself as client_secret must be rejected (no pass-the-hash!).
	pthRec, _ := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"client_secret": {savedApp.ClientSecretHash},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:41234/cb"},
		"code_verifier": {verifier},
	}, nil)
	if pthRec.Code != http.StatusUnauthorized {
		t.Fatalf("pass-the-hash must be rejected 401, got %d", pthRec.Code)
	}

	// Real client_secret succeeds and records oauthConsent automatically.
	tokRec, tokBody := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:41234/cb"},
		"code_verifier": {verifier},
	}, nil)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("token exchange via BetterAuthStore failed: status=%d body=%s", tokRec.Code, tokRec.Body.String())
	}
	accessTok := tokBody["access_token"].(string)
	refreshTok := tokBody["refresh_token"].(string)

	consent, err := repo.FindConsent(context.Background(), "2", clientID)
	if err != nil || !consent.ConsentGiven || !slices.Equal(consent.Scopes, []string{"demo:read"}) {
		t.Fatalf("expected oauthConsent recorded on grant, got %+v err=%v", consent, err)
	}

	// Access token works on MCP.
	okMCP, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "ping",
	}, map[string]string{"Authorization": "Bearer " + accessTok})
	if okMCP.Code != http.StatusOK {
		t.Fatalf("MCP with BetterAuthStore token failed: status=%d", okMCP.Code)
	}

	// Revoking oauthConsent immediately invalidates MCP access.
	_ = repo.SaveConsent(context.Background(), &mcpoauth.BetterAuthConsent{
		ClientID:     clientID,
		UserID:       "2",
		Scopes:       []string{"demo:read"},
		ConsentGiven: false,
	})
	revokedMCP, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "ping",
	}, map[string]string{"Authorization": "Bearer " + accessTok})
	if revokedMCP.Code != http.StatusUnauthorized {
		t.Fatalf("revoked consent should fail 401, got %d", revokedMCP.Code)
	}

	// Restore consent and test refresh rotation + reuse revocation.
	_ = repo.SaveConsent(context.Background(), &mcpoauth.BetterAuthConsent{
		ClientID:     clientID,
		UserID:       "2",
		Scopes:       []string{"demo:read"},
		ConsentGiven: true,
	})
	rotRec, rotBody := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"refresh_token": {refreshTok},
	}, nil)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("refresh via BetterAuthStore failed: status=%d body=%s", rotRec.Code, rotRec.Body.String())
	}
	accessTok2 := rotBody["access_token"].(string)

	// Reusing old refresh token triggers ErrTokenReused and family revocation.
	reuseRec, _ := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"refresh_token": {refreshTok},
	}, nil)
	if reuseRec.Code != http.StatusBadRequest {
		t.Fatalf("refresh reuse should fail 400, got %d", reuseRec.Code)
	}
	deadMCP, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "ping",
	}, map[string]string{"Authorization": "Bearer " + accessTok2})
	if deadMCP.Code != http.StatusUnauthorized {
		t.Fatalf("family-revoked accessTok2 should fail 401, got %d", deadMCP.Code)
	}

	// 3. Pre-seeded BetterAuth confidential client (BetterAuth SHA-256 base64url hashed secret) works with Basic auth.
	code2, _, err := srv.IssueAuthCode(context.Background(), mcpoauth.IssueCodeInput{
		Issuer:        "https://api.example.test",
		ClientID:      "ba_pre_client",
		RedirectURI:   "https://claude.ai/api/mcp/auth_callback",
		CodeChallenge: challenge,
		Scope:         "demo:read",
		Caller:        mcpoauth.Caller{UserID: "2", Scopes: []string{"demo:read"}},
	})
	if err != nil {
		t.Fatalf("IssueAuthCode for pre-seeded BetterAuth client: %v", err)
	}
	basicHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte("ba_pre_client:"+preSecret))
	preTokRec, _ := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code2},
		"redirect_uri":  {"https://claude.ai/api/mcp/auth_callback"},
		"code_verifier": {verifier},
	}, map[string]string{"Authorization": basicHdr})
	if preTokRec.Code != http.StatusOK {
		t.Fatalf("pre-seeded BetterAuth client token exchange failed: status=%d body=%s", preTokRec.Code, preTokRec.Body.String())
	}

	// 4. Plaintext clientSecret is rejected by default and accepted only when AllowPlaintextClientSecrets is opted in.
	plainRepo := newMockBetterAuthRepo()
	_ = plainRepo.SaveApplication(context.Background(), &mcpoauth.BetterAuthApplication{
		ClientID:     "legacy_plain",
		ClientSecret: "raw_legacy_secret",
		Type:         "confidential",
	})
	strictAdapter := mcpoauth.NewBetterAuthClientAdapter(plainRepo)
	ok, err := strictAdapter.VerifyClientSecret(context.Background(), &mcpoauth.Client{ClientID: "legacy_plain"}, "raw_legacy_secret")
	if err != nil || ok {
		t.Fatalf("plaintext clientSecret should fail closed by default, got ok=%v err=%v", ok, err)
	}
	optInAdapter := mcpoauth.NewBetterAuthClientAdapter(plainRepo, mcpoauth.WithBetterAuthPlaintextClientSecrets(true))
	ok, err = optInAdapter.VerifyClientSecret(context.Background(), &mcpoauth.Client{ClientID: "legacy_plain"}, "raw_legacy_secret")
	if err != nil || !ok {
		t.Fatalf("plaintext clientSecret should succeed when opted in, got ok=%v err=%v", ok, err)
	}

	// 5. CompositeStore works cleanly with partial sub-stores + PruneExpired.
	comp := mcpoauth.NewCompositeStore(strictAdapter, nil, nil)
	if _, err := comp.PruneExpired(context.Background(), now); err != nil {
		t.Fatalf("CompositeStore.PruneExpired: %v", err)
	}
	if _, err := comp.GetClient(context.Background(), "legacy_plain", now); err != nil {
		t.Fatalf("CompositeStore.GetClient: %v", err)
	}
	if _, err := comp.GetClient(context.Background(), "missing", now); !errors.Is(err, mcpoauth.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestBetterAuthParsersAndRedaction(t *testing.T) {
	t.Parallel()

	if got := mcpoauth.ParseBetterAuthScopes(`["mcp:read", "mcp:write", "mcp:read"]`); !slices.Equal(got, []string{"mcp:read", "mcp:write"}) {
		t.Fatalf("ParseBetterAuthScopes JSON = %v", got)
	}
	if got := mcpoauth.ParseBetterAuthScopes("mcp:read, mcp:write  mcp:read"); !slices.Equal(got, []string{"mcp:read", "mcp:write"}) {
		t.Fatalf("ParseBetterAuthScopes delimited = %v", got)
	}
	if got := mcpoauth.ParseBetterAuthScopes("   "); got != nil {
		t.Fatalf("ParseBetterAuthScopes empty = %v", got)
	}

	if got := mcpoauth.ParseBetterAuthRedirectURLs(`["https://a.test/cb","https://b.test/cb"]`); !slices.Equal(got, []string{"https://a.test/cb", "https://b.test/cb"}) {
		t.Fatalf("ParseBetterAuthRedirectURLs JSON = %v", got)
	}
	if got := mcpoauth.ParseBetterAuthRedirectURLs("https://a.test/cb, https://b.test/cb\nhttps://a.test/cb"); !slices.Equal(got, []string{"https://a.test/cb", "https://b.test/cb"}) {
		t.Fatalf("ParseBetterAuthRedirectURLs delimited = %v", got)
	}

	app := mcpoauth.BetterAuthApplication{ClientID: "c1", ClientSecret: "super_secret_123"}
	if strings.Contains(fmt.Sprintf("%s %#v", app, app), "super_secret_123") {
		t.Fatal("BetterAuthApplication leaked secret in String/GoString")
	}
	tok := mcpoauth.BetterAuthAccessToken{ID: "t1", AccessToken: "at_secret_999", RefreshToken: "rt_secret_999", APIKey: "key_999"}
	formatted := fmt.Sprintf("%s %#v", tok, tok)
	if strings.Contains(formatted, "at_secret_999") || strings.Contains(formatted, "rt_secret_999") || strings.Contains(formatted, "key_999") {
		t.Fatal("BetterAuthAccessToken leaked secrets in String/GoString")
	}
}
