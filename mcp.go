package mcpoauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"go.laravel.com/web"
)

const maxMCPBatchSize = 64

func applyMCPHeaders(res *web.Response) *web.Response {
	if res.Header == nil {
		res.Header = make(http.Header)
	}
	res.Header.Set("Access-Control-Allow-Origin", "*")
	res.Header.Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	res.Header.Set("Access-Control-Allow-Headers", "authorization, content-type, x-api-key, mcp-protocol-version, mcp-session-id")
	res.Header.Set("Access-Control-Expose-Headers", "mcp-session-id, mcp-protocol-version, www-authenticate")
	res.Header.Set("Cache-Control", "no-store")
	return res
}

func jsonRPCError(status int, id any, code int, message string, data any) *web.Response {
	return applyMCPHeaders(web.JSON(jsonRPCErrorPayload(id, code, message, data)).WithStatus(status))
}

func (s *Server) resolveCaller(ctx context.Context, r *web.Request, origin string) (*Caller, error) {
	bearer := strings.TrimSpace(r.BearerToken())
	token := bearer
	fromBearer := bearer != ""
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("x-api-key"))
	}
	if token == "" {
		return nil, nil
	}

	// Reserved OAuth namespaces fail closed — never fall back to external token or raw API key verification.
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
			rawAPIKey, err := s.unsealAPIKey(stored.APIKey)
			if err != nil {
				return nil, err
			}
			live, err := s.verifyAPIKey(ctx, rawAPIKey)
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
		} else if cfg.KeyLookup != nil && stored.Caller.APIKeyID != "" {
			live, err := cfg.KeyLookup(ctx, stored.Caller.APIKeyID)
			if err != nil {
				return nil, err
			}
			if live == nil {
				return nil, nil
			}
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

	if fromBearer {
		if caller, err := s.verifyBearerToken(ctx, token, origin); err != nil || caller != nil {
			return caller, err
		}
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
	origin, err := s.CanonicalOrigin(r)
	if err != nil {
		return web.Text("Canonical origin is not configured.").WithStatus(http.StatusInternalServerError)
	}
	body := s.RenderLLMsTxt(origin)
	return web.Text(body).
		WithHeader("Content-Type", "text/plain; charset=utf-8").
		WithHeader("Cache-Control", "public, max-age=300")
}

func (s *Server) handleMCPPost(r *web.Request) *web.Response {
	cfg := s.Config()
	origin, err := s.CanonicalOrigin(r)
	if err != nil {
		return web.Fail(err)
	}
	mcpPath := cfg.NormalizedMCPPath()

	caller, err := s.resolveCaller(r.Context(), r, origin)
	if err != nil {
		return web.Fail(err)
	}
	if caller == nil && !cfg.AllowUnauthenticatedDiscovery {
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

	rawAny, err := decodeJSONUseNumber(rawBody)
	if err != nil {
		return jsonRPCError(http.StatusBadRequest, nil, ErrCodeParse, "Parse error", nil)
	}

	if batch, isBatch := rawAny.([]any); isBatch {
		if len(batch) == 0 || len(batch) > maxMCPBatchSize {
			return jsonRPCError(http.StatusBadRequest, nil, ErrCodeInvalidRequest, "Invalid Request", nil)
		}
		responses := make([]map[string]any, 0, len(batch))
		var wwwAuth string
		for _, item := range batch {
			obj, ok := item.(map[string]any)
			if !ok {
				responses = append(responses, jsonRPCErrorPayload(nil, ErrCodeInvalidRequest, "Invalid Request", nil))
				continue
			}
			payload, isNotif, challenge := s.dispatchMCPObject(r.Context(), cfg, origin, mcpPath, caller, obj)
			if challenge != "" && wwwAuth == "" {
				wwwAuth = challenge
			}
			if !isNotif && payload != nil {
				responses = append(responses, payload)
			}
		}
		if len(responses) == 0 {
			return applyMCPHeaders(web.Text("").WithStatus(http.StatusAccepted))
		}
		res := applyMCPHeaders(web.JSON(responses))
		if wwwAuth != "" {
			res = res.WithHeader("WWW-Authenticate", wwwAuth)
		}
		return res
	}

	obj, ok := rawAny.(map[string]any)
	if !ok {
		return jsonRPCError(http.StatusBadRequest, nil, ErrCodeInvalidRequest, "Invalid Request", nil)
	}

	_, hasID, _, errPayload := validateJSONRPCRequest(obj)
	if errPayload != nil {
		return applyMCPHeaders(web.JSON(errPayload).WithStatus(http.StatusBadRequest))
	}

	// JSON-RPC notifications (no "id" member) receive 202 Accepted with an empty body.
	if !hasID {
		return applyMCPHeaders(web.Text("").WithStatus(http.StatusAccepted))
	}

	payload, _, wwwAuth := s.dispatchMCPObject(r.Context(), cfg, origin, mcpPath, caller, obj)
	res := applyMCPHeaders(web.JSON(payload))
	if wwwAuth != "" {
		res = res.WithHeader("WWW-Authenticate", wwwAuth)
	}
	return res
}

func isJSONInteger(raw string) bool {
	if raw == "" {
		return false
	}
	i := 0
	if raw[0] == '-' {
		if len(raw) == 1 {
			return false
		}
		i = 1
	}
	if raw[i] == '0' {
		return i == len(raw)-1
	}
	for ; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
	}
	return true
}

func isValidJSONRPCID(v any) bool {
	switch id := v.(type) {
	case string:
		return true
	case json.Number:
		return isJSONInteger(id.String())
	default:
		return false
	}
}

func validateJSONRPCRequest(obj map[string]any) (id any, hasID bool, method string, errPayload map[string]any) {
	idVal, exists := obj["id"]
	if exists {
		if !isValidJSONRPCID(idVal) {
			return nil, true, "", jsonRPCErrorPayload(nil, ErrCodeInvalidRequest, "Invalid Request", nil)
		}
		id = idVal
		hasID = true
	}
	jsonrpcVer, okVer := obj["jsonrpc"].(string)
	methodStr, okMethod := obj["method"].(string)
	if !okVer || jsonrpcVer != "2.0" || !okMethod || methodStr == "" {
		return id, hasID, "", jsonRPCErrorPayload(id, ErrCodeInvalidRequest, "Invalid Request", nil)
	}
	return id, hasID, methodStr, nil
}

func decodeJSONUseNumber(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("trailing JSON data")
	}
	return val, nil
}

func jsonRPCErrorPayload(id any, code int, message string, data any) map[string]any {
	errObj := map[string]any{
		"code":    code,
		"message": message,
	}
	if data != nil {
		errObj["data"] = data
	}
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   errObj,
	}
}

func jsonRPCResultPayload(id any, result any) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result":  result,
	}
}

func (s *Server) dispatchMCPObject(
	ctx context.Context,
	cfg Config,
	origin, mcpPath string,
	caller *Caller,
	obj map[string]any,
) (map[string]any, bool, string) {
	idVal, hasID, method, errPayload := validateJSONRPCRequest(obj)
	if errPayload != nil {
		return errPayload, false, ""
	}
	if !hasID {
		return nil, true, ""
	}

	switch method {
	case "initialize":
		caps := map[string]any{
			"tools": map[string]any{"listChanged": false},
		}
		if s.hasResources() {
			caps["resources"] = map[string]any{"listChanged": false}
		}
		return jsonRPCResultPayload(idVal, map[string]any{
			"protocolVersion": MCPProtocolVersion,
			"capabilities":    caps,
			"serverInfo": map[string]any{
				"name":    cfg.AppName,
				"version": cfg.ServerVersion,
			},
		}), false, ""

	case "ping":
		return jsonRPCResultPayload(idVal, map[string]any{}), false, ""

	case "tools/list":
		return jsonRPCResultPayload(idVal, map[string]any{
			"tools": s.toolsListPayload(cfg),
		}), false, ""

	case "tools/call":
		payload, challenge := s.handleToolCallPayload(ctx, cfg, origin, mcpPath, caller, idVal, obj["params"])
		return payload, false, challenge

	case "resources/list":
		return jsonRPCResultPayload(idVal, map[string]any{
			"resources": s.resourcesListPayload(),
		}), false, ""

	case "resources/read":
		payload, challenge := s.handleResourceReadPayload(ctx, cfg, origin, mcpPath, caller, idVal, obj["params"])
		return payload, false, challenge

	default:
		return jsonRPCErrorPayload(idVal, ErrCodeMethodNotFound, fmt.Sprintf("Method not found: %s", method), nil), false, ""
	}
}

func (s *Server) handleToolCallPayload(
	ctx context.Context,
	cfg Config,
	origin, mcpPath string,
	caller *Caller,
	id any,
	rawParams any,
) (map[string]any, string) {
	paramsMap, ok := rawParams.(map[string]any)
	if !ok {
		return jsonRPCErrorPayload(id, ErrCodeInvalidParams, "Invalid params", nil), ""
	}
	name, _ := paramsMap["name"].(string)
	if name == "" {
		return jsonRPCErrorPayload(id, ErrCodeInvalidParams, "Missing tool name", nil), ""
	}

	rt := s.findTool(name)
	if rt == nil {
		return jsonRPCErrorPayload(id, ErrCodeInvalidParams, fmt.Sprintf("Unknown tool: %s", name), nil), ""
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

	if caller == nil {
		challenge := fmt.Sprintf(
			`Bearer error="invalid_token", scope="%s", resource_metadata="%s/.well-known/oauth-protected-resource%s"`,
			requiredScope, origin, mcpPath,
		)
		return jsonRPCResultPayload(id, map[string]any{
			"isError": true,
			"content": []ToolContent{
				{Type: "text", Text: fmt.Sprintf("Authentication required: connect %s to continue.", cfg.AppName)},
			},
			"_meta": map[string]any{
				"mcp/www_authenticate": []string{challenge},
			},
		}), challenge
	}

	var argsRaw json.RawMessage
	if rawArgs, exists := paramsMap["arguments"]; exists && rawArgs != nil {
		if _, isObj := rawArgs.(map[string]any); !isObj {
			return jsonRPCErrorPayload(id, ErrCodeInvalidParams, "Tool arguments must be a JSON object", nil), ""
		}
		encoded, err := json.Marshal(rawArgs)
		if err != nil {
			return jsonRPCErrorPayload(id, ErrCodeInvalidParams, "Invalid tool arguments", nil), ""
		}
		argsRaw = encoded
	} else {
		argsRaw = json.RawMessage(`{}`)
	}

	if !caller.HasScope(requiredScope) {
		challenge := fmt.Sprintf(
			`Bearer error="insufficient_scope", scope="%s", resource_metadata="%s/.well-known/oauth-protected-resource%s"`,
			requiredScope, origin, mcpPath,
		)
		return jsonRPCResultPayload(id, map[string]any{
			"isError": true,
			"content": []ToolContent{
				{Type: "text", Text: fmt.Sprintf("Insufficient scope: requires %s", requiredScope)},
			},
			"_meta": map[string]any{
				"mcp/www_authenticate": []string{challenge},
			},
		}), challenge
	}

	result, err := rt.handler(ctx, *caller, argsRaw)
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) && rpcErr != nil {
			return jsonRPCErrorPayload(id, rpcErr.Code, rpcErr.Message, rpcErr.Data), ""
		}
		// Sanitize internal errors so DB/SQL internals never leak to MCP clients.
		return jsonRPCResultPayload(id, map[string]any{
			"isError": true,
			"content": []ToolContent{
				{Type: "text", Text: "Tool execution failed."},
			},
		}), ""
	}

	if tr, ok := result.(*ToolResult); ok && tr != nil {
		cp := *tr
		if cp.Content == nil {
			cp.Content = []ToolContent{}
		}
		return jsonRPCResultPayload(id, cp), ""
	}
	if tr, ok := result.(ToolResult); ok {
		if tr.Content == nil {
			tr.Content = []ToolContent{}
		}
		return jsonRPCResultPayload(id, tr), ""
	}

	encoded, err := json.Marshal(result)
	if err != nil {
		return jsonRPCErrorPayload(id, ErrCodeInternal, "Internal error", nil), ""
	}
	return jsonRPCResultPayload(id, map[string]any{
		"content": []ToolContent{
			{Type: "text", Text: string(encoded)},
		},
	}), ""
}

func (s *Server) handleResourceReadPayload(
	ctx context.Context,
	cfg Config,
	origin, mcpPath string,
	caller *Caller,
	id any,
	rawParams any,
) (map[string]any, string) {
	paramsMap, ok := rawParams.(map[string]any)
	if !ok {
		return jsonRPCErrorPayload(id, ErrCodeInvalidParams, "Invalid params", nil), ""
	}
	uri, _ := paramsMap["uri"].(string)
	if uri == "" {
		return jsonRPCErrorPayload(id, ErrCodeInvalidParams, "Missing resource uri", nil), ""
	}

	rr := s.findResource(uri)
	if rr == nil {
		return jsonRPCErrorPayload(id, ErrCodeInvalidParams, fmt.Sprintf("Unknown resource: %s", uri), nil), ""
	}

	if caller == nil {
		challenge := fmt.Sprintf(
			`Bearer error="invalid_token", scope="%s", resource_metadata="%s/.well-known/oauth-protected-resource%s"`,
			cfg.ReadScope, origin, mcpPath,
		)
		return jsonRPCErrorPayload(id, ErrCodeInvalidRequest, "Authentication required", map[string]any{
			"mcp/www_authenticate": []string{challenge},
		}), challenge
	}

	if !caller.HasScope(cfg.ReadScope) {
		challenge := fmt.Sprintf(
			`Bearer error="insufficient_scope", scope="%s", resource_metadata="%s/.well-known/oauth-protected-resource%s"`,
			cfg.ReadScope, origin, mcpPath,
		)
		return jsonRPCErrorPayload(id, ErrCodeInvalidParams, "Insufficient scope", map[string]any{
			"mcp/www_authenticate": []string{challenge},
		}), challenge
	}

	contents, err := rr.handler(ctx, *caller, uri)
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) && rpcErr != nil {
			return jsonRPCErrorPayload(id, rpcErr.Code, rpcErr.Message, rpcErr.Data), ""
		}
		return jsonRPCErrorPayload(id, ErrCodeInternal, "Resource read failed.", nil), ""
	}

	if contents == nil {
		contents = []ResourceContent{}
	}
	return jsonRPCResultPayload(id, map[string]any{
		"contents": contents,
	}), ""
}
