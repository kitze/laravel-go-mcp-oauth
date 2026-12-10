package mcpoauth

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// Server coordinates OAuth 2.1 endpoints, MCP tool/resource registration, and
// JSON-RPC 2.0 dispatch. It implements laravel.Package.
type Server struct {
	configure []func(*Config)

	mu            sync.RWMutex
	cfg           Config
	appURL        string
	appKey        string
	prevAppKeys   []string
	store         Store
	verifier      KeyVerifier
	tokenVerifier TokenVerifier
	tools         []*registeredTool
	resources     []*registeredResource
}

// New creates a new mcpoauth Server and laravel.Package.
func New(configure ...func(*Config)) *Server {
	s := &Server{
		configure: configure,
	}
	s.applyConfig(DefaultConfig(), "", "", nil)
	return s
}

func (s *Server) applyConfig(base Config, appURL, appKey string, prevAppKeys []string) {
	cfg := base
	for _, fn := range s.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if cfg.Store != nil {
		s.store = cfg.Store
	} else if s.store == nil {
		s.store = NewMemoryStore()
	}
	if cfg.TokenVerifier != nil {
		s.tokenVerifier = cfg.TokenVerifier
	}
	s.cfg = cfg
	s.appURL = appURL
	s.appKey = appKey
	s.prevAppKeys = slices.Clone(prevAppKeys)
}

// Register installs the mcpoauth service and mounts OAuth 2.1 + MCP routes on a Laravel app.
func (s *Server) Register(app *laravel.Registrar) error {
	var appURL, appKey string
	var prevAppKeys []string
	if env := app.Env(); env != nil {
		appURL = strings.TrimSpace(env.String("APP_URL", ""))
	}
	if appCfg := app.Config(); appCfg != nil {
		if appURL == "" {
			candidate := strings.TrimSpace(appCfg.App.URL)
			if app.Env() == nil || (candidate != "" && candidate != "http://localhost") {
				appURL = candidate
			}
		}
		appKey = appCfg.App.Key
		prevAppKeys = appCfg.App.PreviousKeys
	}
	s.applyConfig(configFromEnv(app.Env()), appURL, appKey, prevAppKeys)

	cfg := s.Config()
	if err := cfg.Validate(); err != nil {
		return err
	}

	app.Services(s)

	mcpPath := cfg.NormalizedMCPPath()
	protectedSubpath := "/.well-known/oauth-protected-resource" + mcpPath

	app.Bare(func(route *routing.Router, _ *config.Config) {
		if !cfg.DisableLlmsTxt {
			route.Get("/llms.txt", s.handleLLMsTxt).Name("mcpoauth.llms")
		}
		if mcpPath != "/mcp" {
			route.Get("/mcp", s.handleMCPHint).Name("mcpoauth.mcp.hint")
		}

		route.Handle("POST "+mcpPath, rawHandler(s.handleMCPPost)).Name("mcpoauth.mcp")
		route.Options(mcpPath, s.handleMCPOptions).Name("mcpoauth.mcp.options")
		route.Get(mcpPath, s.handleMCPMethodNotAllowed).Name("mcpoauth.mcp.get")
		route.Delete(mcpPath, s.handleMCPMethodNotAllowed).Name("mcpoauth.mcp.delete")

		route.Get("/.well-known/oauth-authorization-server", s.handleAuthServerMetadata).Name("mcpoauth.metadata.as")
		route.Get("/.well-known/openid-configuration", s.handleAuthServerMetadata).Name("mcpoauth.metadata.oidc")
		route.Get("/.well-known/oauth-protected-resource", s.handleProtectedResourceMetadata).Name("mcpoauth.metadata.pr")
		route.Get(protectedSubpath, s.handleProtectedResourceMetadata).Name("mcpoauth.metadata.pr.subpath")

		route.Handle("POST /oauth/register", rawHandler(s.handleRegisterClient)).Name("mcpoauth.register")
		route.Options("/oauth/register", s.handlePreflight).Name("mcpoauth.register.options")
		route.Get("/oauth/authorize", s.handleAuthorizeForm).Name("mcpoauth.authorize.form")
		route.Handle("POST /oauth/authorize", rawHandler(s.handleAuthorizeSubmit)).Name("mcpoauth.authorize.submit")
		route.Handle("POST /oauth/token", rawHandler(s.handleToken)).Name("mcpoauth.token")
		route.Options("/oauth/token", s.handlePreflight).Name("mcpoauth.token.options")
	})

	return nil
}

// rawHandler adapts a web.Handler to a standard http.Handler so routing.Router.Handle
// skips Laravel's pre-handler ParseInput and lets OAuth / JSON-RPC endpoints emit
// spec-compliant parse errors (-32700 / invalid_request / invalid_client_metadata).
func rawHandler(h web.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origCtx := r.Context()
		res := h(web.NewRequest(r).WithContext(origCtx))
		if res == nil {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"server_error"}`))
			return
		}
		if res.Header != nil {
			maps.Copy(w.Header(), res.Header)
		}
		status := res.Status
		if cause := res.Cause(); cause != nil {
			if status == 0 || status == http.StatusOK {
				status = http.StatusInternalServerError
			}
			if status >= 500 {
				slog.ErrorContext(origCtx, "mcpoauth: handler error", "err", cause)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(status)
			errCode := "invalid_request"
			if status >= 500 {
				errCode = "server_error"
			}
			if payload, err := json.Marshal(map[string]any{"error": errCode}); err == nil {
				_, _ = w.Write(payload)
			}
			return
		}
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		if len(res.Body) > 0 {
			_, _ = w.Write(res.Body)
		}
	}
}

// From returns the mcpoauth Server registered on ctx's Laravel application.
func From(ctx context.Context) *Server {
	return laravel.ServicesOf[*Server](ctx)
}

// Config returns a copy of the active server configuration.
func (s *Server) Config() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.AllowedRedirectPrefixes = slices.Clone(s.cfg.AllowedRedirectPrefixes)
	return cp
}

// Store returns the backing OAuth Store.
func (s *Server) Store() Store {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.store
}

// SetKeyVerifier installs the callback used to validate raw API keys for both
// direct MCP access and OAuth /oauth/authorize consent submissions.
func (s *Server) SetKeyVerifier(verifier KeyVerifier) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.verifier = verifier
}

// SetTokenVerifier installs an optional verifier for non-mcpoauth Bearer tokens
// (for example, BetterAuth OAuth 2.1 access tokens via NewBetterAuthTokenVerifier).
func (s *Server) SetTokenVerifier(verifier TokenVerifier) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokenVerifier = verifier
}

func (s *Server) verifyAPIKey(ctx context.Context, rawKey string) (*Caller, error) {
	s.mu.RLock()
	verifier := s.verifier
	s.mu.RUnlock()
	if verifier == nil {
		return nil, nil
	}
	return verifier(ctx, rawKey)
}

func (s *Server) verifyBearerToken(ctx context.Context, rawToken, origin string) (*Caller, error) {
	s.mu.RLock()
	verifier := s.tokenVerifier
	s.mu.RUnlock()
	if verifier == nil {
		return nil, nil
	}
	return verifier(ctx, rawToken, origin)
}

// RegisterTool registers (or replaces by name) an MCP tool and its handler.
func (s *Server) RegisterTool(tool Tool, handler ToolHandler) {
	if tool.InputSchema == nil {
		tool.InputSchema = map[string]any{"type": "object", "properties": map[string]any{}}
	}
	var ann ToolAnnotations
	if tool.Annotations != nil {
		ann = *tool.Annotations
	} else {
		ann = ClassifyToolAnnotations(tool.Name, tool.IsQuery)
	}

	rt := &registeredTool{
		tool:        tool,
		annotations: ann,
		handler:     handler,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	filtered := s.tools[:0]
	for _, existing := range s.tools {
		if existing.tool.Name != tool.Name {
			filtered = append(filtered, existing)
		}
	}
	s.tools = append(filtered, rt)
}

// RegisterResource registers (or replaces by URI) an MCP resource and its read handler.
func (s *Server) RegisterResource(resource Resource, handler ResourceHandler) {
	rr := &registeredResource{
		resource: resource,
		handler:  handler,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	filtered := s.resources[:0]
	for _, existing := range s.resources {
		if existing.resource.URI != resource.URI {
			filtered = append(filtered, existing)
		}
	}
	s.resources = append(filtered, rr)
}

// Tools returns a snapshot of all registered MCP tools.
func (s *Server) Tools() []Tool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Tool, len(s.tools))
	for i, rt := range s.tools {
		t := rt.tool
		ann := rt.annotations
		t.Annotations = &ann
		out[i] = t
	}
	return out
}

// Resources returns a snapshot of all registered MCP resources.
func (s *Server) Resources() []Resource {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Resource, len(s.resources))
	for i, rr := range s.resources {
		out[i] = rr.resource
	}
	return out
}

func (s *Server) findTool(name string) *registeredTool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, rt := range s.tools {
		if rt.tool.Name == name {
			return rt
		}
	}
	return nil
}

func (s *Server) findResource(uri string) *registeredResource {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, rr := range s.resources {
		if rr.resource.URI == uri {
			return rr
		}
	}
	return nil
}

func (s *Server) hasResources() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.resources) > 0
}

func (s *Server) toolsListPayload(cfg Config) []map[string]any {
	s.mu.RLock()
	snapshot := slices.Clone(s.tools)
	s.mu.RUnlock()

	out := make([]map[string]any, 0, len(snapshot))
	for _, rt := range snapshot {
		requiredScope := rt.tool.RequiredScope
		if requiredScope == "" {
			if rt.tool.IsQuery {
				requiredScope = cfg.ReadScope
			} else {
				requiredScope = cfg.WriteScope
			}
		}
		security := []map[string]any{
			{"type": "oauth2", "scopes": []string{requiredScope}},
		}
		out = append(out, map[string]any{
			"name":            rt.tool.Name,
			"description":     rt.tool.Description,
			"inputSchema":     rt.tool.InputSchema,
			"annotations":     rt.annotations,
			"securitySchemes": security,
			"_meta":           map[string]any{"securitySchemes": security},
		})
	}
	return out
}

func (s *Server) resourcesListPayload() []Resource {
	return s.Resources()
}

// RenderLLMsTxt generates a machine-readable /llms.txt index of REST, OAuth, and MCP endpoints.
func (s *Server) RenderLLMsTxt(origin string) string {
	cfg := s.Config()
	s.mu.RLock()
	snapshot := slices.Clone(s.tools)
	s.mu.RUnlock()

	mcpPath := cfg.NormalizedMCPPath()
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n> %s\n\n## Endpoints\n\n", cfg.AppName, cfg.AppDescription)
	fmt.Fprintf(&b, "- Base URL: `%s`\n", origin)
	fmt.Fprintf(&b, "- REST API: `%s%s`\n", origin, cfg.RESTBasePath)
	if openapiPath := strings.TrimSpace(cfg.OpenAPIPath); openapiPath != "" {
		fmt.Fprintf(&b, "- OpenAPI: `%s%s`\n", origin, openapiPath)
	}
	fmt.Fprintf(&b, "- MCP (Streamable HTTP): `%s%s`\n", origin, mcpPath)
	fmt.Fprintf(&b, "- OAuth 2.1 Discovery: `%s/.well-known/oauth-authorization-server`\n", origin)
	fmt.Fprintf(&b, "\n## Authentication\n\nSend an API key via `Authorization: Bearer <key>` or `x-api-key: <key>`, or connect via OAuth 2.1 PKCE (scopes `%s` and `%s`).\n", cfg.ReadScope, cfg.WriteScope)

	var readTools, writeTools []*registeredTool
	for _, rt := range snapshot {
		if rt.tool.IsQuery {
			readTools = append(readTools, rt)
		} else {
			writeTools = append(writeTools, rt)
		}
	}

	if len(readTools) > 0 {
		b.WriteString("\n## Read-only tools\n\n")
		for _, rt := range readTools {
			hint := ""
			if rt.tool.RESTHint != "" {
				hint = fmt.Sprintf(" (`%s`)", rt.tool.RESTHint)
			}
			fmt.Fprintf(&b, "- `%s`%s: %s\n", rt.tool.Name, hint, rt.tool.Description)
		}
	}

	if len(writeTools) > 0 {
		b.WriteString("\n## Write tools\n\n")
		for _, rt := range writeTools {
			tag := ""
			if rt.annotations.DestructiveHint {
				tag = " [destructive]"
			}
			hint := ""
			if rt.tool.RESTHint != "" {
				hint = fmt.Sprintf(" (`%s`)", rt.tool.RESTHint)
			}
			fmt.Fprintf(&b, "- `%s`%s%s: %s\n", rt.tool.Name, tag, hint, rt.tool.Description)
		}
	}

	return b.String()
}
