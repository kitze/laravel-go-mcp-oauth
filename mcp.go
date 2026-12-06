package mcpoauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"go.laravel.com/web"
)

func applyMCPHeaders(res *web.Response) *web.Response {
	if res.Header == nil {
		res.Header = make(http.Header)
	}
	res.Header.Set("Access-Control-Allow-Origin", "*")
	res.Header.Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	res.Header.Set("Access-Control-Allow-Headers", "authorization, content-type, x-api-key, mcp-protocol-version, mcp-session-id")
	res.Header.Set("Access-Control-Expose-Headers", "mcp-session-id, mcp-protocol-version")
	res.Header.Set("Cache-Control", "no-store")
	return res
}

func jsonRPCError(status int, id any, code int, message string, data any) *web.Response {
	errObj := map[string]any{
		"code":    code,
		"message": message,
	}
	if data != nil {
		errObj["data"] = data
	}
	return applyMCPHeaders(web.JSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   errObj,
	}).WithStatus(status))
}

func jsonRPCResult(id any, result any) *web.Response {
	return applyMCPHeaders(web.JSON(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	}))
}

func (s *Server) resolveCaller(ctx context.Context, r *web.Request, origin string) (*Caller, error) {
	token := strings.TrimSpace(r.BearerToken())
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("x-api-key"))
	}
	if token == "" {
		return nil, nil
	}

	// Reserved OAuth namespaces fail closed — never fall back to raw API key verification.
	if IsReservedOAuthToken(token) {
		if !strings.HasPrefix(token, AccessTokenPrefix) {
			return nil, nil
		}
		cfg := s.Config()
		stored, err := s.Store().GetAccessToken(ctx, HashToken("access-token", token), cfg.now())
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil, nil
			}
			return nil, err
		}
		if stored.Issuer != "" && stored.Issuer != origin {
			return nil, nil
		}

		caller := stored.Caller
		caller.ClientID = stored.ClientID

		if stored.APIKey != "" {
			live, err := s.verifyAPIKey(ctx, stored.APIKey)
			if err != nil {
				return nil, err
			}
			if live == nil {
				return nil, nil
			}
			// Intersect live API key scopes with granted OAuth scopes.
			allowed := make([]string, 0, 2)
			for scope := range strings.FieldsSeq(stored.Scope) {
				if (scope == cfg.ReadScope || scope == cfg.WriteScope) && live.HasScope(scope) {
					allowed = append(allowed, scope)
				}
			}
			caller = *live
			caller.ClientID = stored.ClientID
			caller.Scopes = allowed
		} else {
			allowed := make([]string, 0, 2)
			for scope := range strings.FieldsSeq(stored.Scope) {
				if scope == cfg.ReadScope || scope == cfg.WriteScope {
					allowed = append(allowed, scope)
				}
			}
			caller.Scopes = allowed
		}
		return &caller, nil
	}

	return s.verifyAPIKey(ctx, token)
}

func (s *Server) handleMCPOptions(_ *web.Request) *web.Response {
	return applyMCPHeaders(web.NoContent())
}

func (s *Server) handleMCPMethodNotAllowed(_ *web.Request) *web.Response {
	return applyMCPHeaders(
		web.JSON(map[string]any{
			"error": "Stateless MCP endpoint accepts POST and OPTIONS only.",
		}).WithStatus(http.StatusMethodNotAllowed).WithHeader("Allow", "OPTIONS, POST"),
	)
}

func (s *Server) handleMCPHint(_ *web.Request) *web.Response {
	mcpPath := s.Config().NormalizedMCPPath()
	return applyMCPHeaders(
		web.JSON(map[string]any{
			"error": fmt.Sprintf("MCP is available at %s", mcpPath),
		}).WithStatus(http.StatusNotFound),
	)
}

func (s *Server) handleLLMsTxt(r *web.Request) *web.Response {
	origin := s.CanonicalOrigin(r)
	body := s.RenderLLMsTxt(origin)
	return web.Text(body).
		WithHeader("Content-Type", "text/plain; charset=utf-8").
		WithHeader("Cache-Control", "public, max-age=300")
}

func (s *Server) handleMCPPost(r *web.Request) *web.Response {
	cfg := s.Config()
	origin := s.CanonicalOrigin(r)
	mcpPath := cfg.NormalizedMCPPath()

	caller, err := s.resolveCaller(r.Context(), r, origin)
	if err != nil {
		return web.Fail(err)
	}
	if caller == nil {
		challenge := fmt.Sprintf(
			`Bearer error="invalid_token", resource_metadata="%s/.well-known/oauth-protected-resource%s"`,
			origin, mcpPath,
		)
		return applyMCPHeaders(
			web.JSON(map[string]any{"error": "Unauthorized"}).
				WithStatus(http.StatusUnauthorized).
				WithHeader("WWW-Authenticate", challenge),
		)
	}

	rawBody, tooLarge, err := readBoundedBody(r)
	if tooLarge {
		return jsonRPCError(http.StatusRequestEntityTooLarge, nil, ErrCodeInvalidRequest, "Request body too large", nil)
	}
	if err != nil || len(rawBody) == 0 {
		return jsonRPCError(http.StatusBadRequest, nil, ErrCodeParse, "Parse error", nil)
	}

	var rawAny any
	if err := json.Unmarshal(rawBody, &rawAny); err != nil {
		return jsonRPCError(http.StatusBadRequest, nil, ErrCodeParse, "Parse error", nil)
	}

	obj, ok := rawAny.(map[string]any)
	if !ok {
		return jsonRPCError(http.StatusBadRequest, nil, ErrCodeInvalidRequest, "Invalid Request", nil)
	}

	idVal, hasID := obj["id"]
	jsonrpcVer, _ := obj["jsonrpc"].(string)
	method, _ := obj["method"].(string)
	if jsonrpcVer != "2.0" || method == "" {
		return jsonRPCError(http.StatusBadRequest, idVal, ErrCodeInvalidRequest, "Invalid Request", nil)
	}

	// JSON-RPC notifications (no "id" member) receive 202 Accepted with an empty body.
	if !hasID {
		return applyMCPHeaders(web.Text("").WithStatus(http.StatusAccepted))
	}

	switch method {
	case "initialize":
		caps := map[string]any{
			"tools": map[string]any{"listChanged": false},
		}
		if s.hasResources() {
			caps["resources"] = map[string]any{"listChanged": false}
		}
		return jsonRPCResult(idVal, map[string]any{
			"protocolVersion": MCPProtocolVersion,
			"capabilities":    caps,
			"serverInfo": map[string]any{
				"name":    cfg.AppName,
				"version": cfg.ServerVersion,
			},
		})

	case "ping":
		return jsonRPCResult(idVal, map[string]any{})

	case "tools/list":
		return jsonRPCResult(idVal, map[string]any{
			"tools": s.toolsListPayload(cfg),
		})

	case "tools/call":
		return s.handleToolCall(r.Context(), cfg, origin, mcpPath, *caller, idVal, obj["params"])

	case "resources/list":
		return jsonRPCResult(idVal, map[string]any{
			"resources": s.resourcesListPayload(),
		})

	case "resources/read":
		return s.handleResourceRead(r.Context(), cfg, origin, mcpPath, *caller, idVal, obj["params"])

	default:
		return jsonRPCError(http.StatusOK, idVal, ErrCodeMethodNotFound, fmt.Sprintf("Method not found: %s", method), nil)
	}
}

func (s *Server) handleToolCall(
	ctx context.Context,
	cfg Config,
	origin, mcpPath string,
	caller Caller,
	id any,
	rawParams any,
) *web.Response {
	paramsMap, ok := rawParams.(map[string]any)
	if !ok {
		return jsonRPCError(http.StatusOK, id, ErrCodeInvalidParams, "Invalid params", nil)
	}
	name, _ := paramsMap["name"].(string)
	if name == "" {
		return jsonRPCError(http.StatusOK, id, ErrCodeInvalidParams, "Missing tool name", nil)
	}

	rt := s.findTool(name)
	if rt == nil {
		return jsonRPCError(http.StatusOK, id, ErrCodeInvalidParams, fmt.Sprintf("Unknown tool: %s", name), nil)
	}

	var argsRaw json.RawMessage
	if rawArgs, exists := paramsMap["arguments"]; exists && rawArgs != nil {
		if _, isObj := rawArgs.(map[string]any); !isObj {
			return jsonRPCError(http.StatusOK, id, ErrCodeInvalidParams, "Tool arguments must be a JSON object", nil)
		}
		encoded, err := json.Marshal(rawArgs)
		if err != nil {
			return jsonRPCError(http.StatusOK, id, ErrCodeInvalidParams, "Invalid tool arguments", nil)
		}
		argsRaw = encoded
	} else {
		argsRaw = json.RawMessage(`{}`)
	}

	// Authorization policy comes strictly from explicit tool metadata, never name heuristics.
	requiredScope := rt.tool.RequiredScope
	if requiredScope == "" {
		if rt.tool.IsQuery {
			requiredScope = cfg.ReadScope
		} else {
			requiredScope = cfg.WriteScope
		}
	}

	if !caller.HasScope(requiredScope) {
		challenge := fmt.Sprintf(
			`Bearer error="insufficient_scope", scope="%s", resource_metadata="%s/.well-known/oauth-protected-resource%s"`,
			requiredScope, origin, mcpPath,
		)
		return jsonRPCResult(id, map[string]any{
			"isError": true,
			"content": []ToolContent{
				{Type: "text", Text: fmt.Sprintf("Insufficient scope: requires %s", requiredScope)},
			},
			"_meta": map[string]any{
				"mcp/www_authenticate": []string{challenge},
			},
		})
	}

	result, err := rt.handler(ctx, caller, argsRaw)
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) {
			return jsonRPCError(http.StatusOK, id, rpcErr.Code, rpcErr.Message, rpcErr.Data)
		}
		// Sanitize internal errors so DB/SQL internals never leak to MCP clients.
		return jsonRPCResult(id, map[string]any{
			"isError": true,
			"content": []ToolContent{
				{Type: "text", Text: "Tool execution failed."},
			},
		})
	}

	if tr, ok := result.(*ToolResult); ok && tr != nil {
		return jsonRPCResult(id, tr)
	}
	if tr, ok := result.(ToolResult); ok {
		return jsonRPCResult(id, tr)
	}

	encoded, err := json.Marshal(result)
	if err != nil {
		return jsonRPCError(http.StatusOK, id, ErrCodeInternal, "Internal error", nil)
	}
	return jsonRPCResult(id, map[string]any{
		"content": []ToolContent{
			{Type: "text", Text: string(encoded)},
		},
	})
}

func (s *Server) handleResourceRead(
	ctx context.Context,
	cfg Config,
	origin, mcpPath string,
	caller Caller,
	id any,
	rawParams any,
) *web.Response {
	paramsMap, ok := rawParams.(map[string]any)
	if !ok {
		return jsonRPCError(http.StatusOK, id, ErrCodeInvalidParams, "Invalid params", nil)
	}
	uri, _ := paramsMap["uri"].(string)
	if uri == "" {
		return jsonRPCError(http.StatusOK, id, ErrCodeInvalidParams, "Missing resource uri", nil)
	}

	rr := s.findResource(uri)
	if rr == nil {
		return jsonRPCError(http.StatusOK, id, ErrCodeInvalidParams, fmt.Sprintf("Unknown resource: %s", uri), nil)
	}

	if !caller.HasScope(cfg.ReadScope) {
		challenge := fmt.Sprintf(
			`Bearer error="insufficient_scope", scope="%s", resource_metadata="%s/.well-known/oauth-protected-resource%s"`,
			cfg.ReadScope, origin, mcpPath,
		)
		return jsonRPCError(http.StatusOK, id, ErrCodeInvalidParams, "Insufficient scope", map[string]any{
			"mcp/www_authenticate": []string{challenge},
		})
	}

	contents, err := rr.handler(ctx, caller, uri)
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) {
			return jsonRPCError(http.StatusOK, id, rpcErr.Code, rpcErr.Message, rpcErr.Data)
		}
		return jsonRPCError(http.StatusOK, id, ErrCodeInternal, "Resource read failed.", nil)
	}

	return jsonRPCResult(id, map[string]any{
		"contents": contents,
	})
}
