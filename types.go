package mcpoauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// AccessTokenPrefix identifies OAuth 2.1 access tokens minted by mcpoauth.
	AccessTokenPrefix = "mcp_at_"
	// AuthCodePrefix identifies single-use OAuth 2.1 authorization codes minted by mcpoauth.
	AuthCodePrefix = "mcp_code_"
	// RefreshTokenPrefix identifies rotating OAuth 2.1 refresh tokens minted by mcpoauth.
	RefreshTokenPrefix = "mcp_rt_"

	// JSON-RPC 2.0 standard error codes.
	ErrCodeParse          = -32700
	ErrCodeInvalidRequest = -32600
	ErrCodeMethodNotFound = -32601
	ErrCodeInvalidParams  = -32602
	ErrCodeInternal       = -32603

	// MCPProtocolVersion is the protocol version advertised during initialize.
	MCPProtocolVersion = "2025-03-26"
)

var (
	// ErrNotFound indicates a client, code, or token does not exist in the store.
	ErrNotFound = errors.New("mcpoauth: not found")
	// ErrTokenReused indicates an already-rotated refresh token was presented again.
	ErrTokenReused = errors.New("mcpoauth: refresh token reuse detected")
	// ErrInvalidRedirectURI indicates the redirect_uri failed allowlist or client checks.
	ErrInvalidRedirectURI = errors.New("mcpoauth: invalid redirect_uri")
	// ErrInvalidChallenge indicates the PKCE S256 code_challenge is malformed.
	ErrInvalidChallenge = errors.New("mcpoauth: invalid PKCE code_challenge")
	// ErrInvalidScope indicates a requested scope is unknown or exceeds caller permissions.
	ErrInvalidScope = errors.New("mcpoauth: invalid scope")
	// ErrUnknownClient indicates client_id is not registered.
	ErrUnknownClient = errors.New("mcpoauth: unknown client")
	// ErrClientStoreFull indicates dynamic client registration capacity is full.
	ErrClientStoreFull = errors.New("mcpoauth: client store capacity reached")
	// ErrMissingCanonicalOrigin indicates neither Config.BaseURL nor APP_URL is configured.
	ErrMissingCanonicalOrigin = errors.New("mcpoauth: BaseURL or APP_URL must be configured")
	// ErrMissingEncryptionKey indicates no encryption key is configured to seal API keys at rest.
	ErrMissingEncryptionKey = errors.New("mcpoauth: EncryptionKey, MCP_ENCRYPTION_KEY, or APP_KEY is required to seal API keys at rest")
	// ErrDecryptAPIKey indicates a sealed API key could not be decrypted or authenticated.
	ErrDecryptAPIKey = errors.New("mcpoauth: failed to decrypt sealed API key")
	// ErrRequestBodyTooLarge indicates an HTTP request body exceeded the configured size limit.
	ErrRequestBodyTooLarge = errors.New("mcpoauth: request body too large")
	// ErrIncompleteStoreConfig indicates a strict persistent store is missing required repositories.
	ErrIncompleteStoreConfig = errors.New("mcpoauth: incomplete persistent store configuration")
)

// RPCError allows tool or resource handlers to return a specific JSON-RPC 2.0 error code.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("jsonrpc error %d: %s", e.Code, e.Message)
}

// NewRPCError constructs an RPCError with a JSON-RPC 2.0 code and message.
func NewRPCError(code int, message string) *RPCError {
	return &RPCError{Code: code, Message: message}
}

// Caller represents an authenticated MCP principal (from either OAuth or raw API key).
type Caller struct {
	UserID   string   `json:"user_id"`
	Scopes   []string `json:"scopes"`
	APIKeyID string   `json:"api_key_id,omitempty"`
	ClientID string   `json:"client_id,omitempty"`
	IsPro    bool     `json:"is_pro,omitempty"`
	IsAdmin  bool     `json:"is_admin,omitempty"`
}

// HasScope reports whether caller explicitly holds required (or wildcard "*").
// Empty scopes fail closed (false).
func (c Caller) HasScope(required string) bool {
	if strings.TrimSpace(required) == "" || len(c.Scopes) == 0 {
		return false
	}
	for _, s := range c.Scopes {
		if s == "*" || s == required {
			return true
		}
	}
	return false
}

// ToolAnnotations holds informational MCP tool hints (never overrides authorization policy).
type ToolAnnotations struct {
	ReadOnlyHint    bool `json:"readOnlyHint"`
	DestructiveHint bool `json:"destructiveHint"`
	OpenWorldHint   bool `json:"openWorldHint"`
}

// ClassifyToolAnnotations derives default MCP hints from tool name and IsQuery flag.
func ClassifyToolAnnotations(name string, isQuery bool) ToolAnnotations {
	lower := strings.ToLower(name)
	destructive := false
	if !isQuery {
		for _, verb := range []string{"delete", "remove", "clear", "revoke", "drop"} {
			if strings.HasPrefix(lower, verb) || strings.Contains(lower, "_"+verb) {
				destructive = true
				break
			}
		}
	}
	return ToolAnnotations{
		ReadOnlyHint:    isQuery,
		DestructiveHint: destructive,
		OpenWorldHint:   false,
	}
}

// Tool defines an MCP tool exposed via tools/list and executable via tools/call.
type Tool struct {
	Name          string           `json:"name"`
	Description   string           `json:"description"`
	IsQuery       bool             `json:"-"`
	RequiredScope string           `json:"-"`
	InputSchema   map[string]any   `json:"inputSchema"`
	Annotations   *ToolAnnotations `json:"annotations,omitempty"`
	RESTHint      string           `json:"-"`
}

// ToolContent represents a single content entry in an MCP tools/call result.
type ToolContent struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	Data     string `json:"data,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
}

// MarshalJSON ensures required fields for standard MCP content types (such as
// "text" for type "text", or "data" and "mimeType" for "image"/"audio") are
// always serialized even when empty.
func (c ToolContent) MarshalJSON() ([]byte, error) {
	switch c.Type {
	case "text":
		type textContent struct {
			Type     string `json:"type"`
			Text     string `json:"text"`
			Data     string `json:"data,omitempty"`
			MimeType string `json:"mimeType,omitempty"`
		}
		return json.Marshal(textContent(c))
	case "image", "audio":
		type mediaContent struct {
			Type     string `json:"type"`
			Text     string `json:"text,omitempty"`
			Data     string `json:"data"`
			MimeType string `json:"mimeType"`
		}
		return json.Marshal(mediaContent(c))
	default:
		type rawContent ToolContent
		return json.Marshal(rawContent(c))
	}
}

// ToolResult allows a ToolHandler to return explicit MCP content blocks and error flags.
type ToolResult struct {
	Content []ToolContent  `json:"content"`
	IsError bool           `json:"isError,omitempty"`
	Meta    map[string]any `json:"_meta,omitempty"`
}

// MarshalJSON normalizes a nil Content slice to an empty JSON array ("[]") as required by MCP.
func (r ToolResult) MarshalJSON() ([]byte, error) {
	type rawToolResult ToolResult
	out := rawToolResult(r)
	if out.Content == nil {
		out.Content = []ToolContent{}
	}
	return json.Marshal(out)
}

// ToolHandler executes an MCP tool call. Return any JSON-serializable value or *ToolResult.
type ToolHandler func(ctx context.Context, caller Caller, args json.RawMessage) (any, error)

type registeredTool struct {
	tool        Tool
	annotations ToolAnnotations
	handler     ToolHandler
}

// Resource defines an MCP resource exposed via resources/list and resources/read.
type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// ResourceContent is returned by a ResourceHandler for resources/read.
type ResourceContent struct {
	URI      string `json:"uri"`
	MimeType string `json:"mimeType,omitempty"`
	Text     string `json:"text,omitempty"`
	Blob     string `json:"blob,omitempty"`
}

// MarshalJSON ensures text resources always serialize a "text" property even when empty,
// while binary resources (non-empty Blob) omit an empty "text" field.
func (c ResourceContent) MarshalJSON() ([]byte, error) {
	if c.Blob != "" {
		type blobResourceContent ResourceContent
		return json.Marshal(blobResourceContent(c))
	}
	type textResourceContent struct {
		URI      string `json:"uri"`
		MimeType string `json:"mimeType,omitempty"`
		Text     string `json:"text"`
		Blob     string `json:"blob,omitempty"`
	}
	return json.Marshal(textResourceContent(c))
}

// ResourceHandler reads a registered MCP resource.
type ResourceHandler func(ctx context.Context, caller Caller, uri string) ([]ResourceContent, error)

type registeredResource struct {
	resource Resource
	handler  ResourceHandler
}

// KeyVerifier verifies a raw API key and returns the associated Caller (or nil, nil if invalid).
type KeyVerifier func(ctx context.Context, rawKey string) (*Caller, error)

// TokenVerifier verifies a non-mcpoauth Bearer access token (such as a BetterAuth
// OAuth 2.1 access token) and returns the associated Caller (or nil, nil if unrecognized).
type TokenVerifier func(ctx context.Context, rawToken, origin string) (*Caller, error)

// Client represents a dynamically registered OAuth 2.1 client.
type Client struct {
	ClientID                string    `json:"client_id"`
	ClientSecret            string    `json:"-"`
	ClientSecretHash        string    `json:"-"`
	RedirectURIs            []string  `json:"redirect_uris"`
	TokenEndpointAuthMethod string    `json:"token_endpoint_auth_method"`
	CreatedAt               time.Time `json:"created_at"`
	ExpiresAt               time.Time `json:"expires_at"`
}

func (c Client) String() string {
	return fmt.Sprintf("Client{ClientID:%q, AuthMethod:%q, ClientSecret:[REDACTED]}", c.ClientID, c.TokenEndpointAuthMethod)
}

func (c Client) GoString() string {
	return c.String()
}

// AuthCode represents a short-lived, single-use PKCE authorization code record.
type AuthCode struct {
	CodeHash      string    `json:"-"`
	Issuer        string    `json:"issuer"`
	ClientID      string    `json:"client_id"`
	RedirectURI   string    `json:"redirect_uri"`
	CodeChallenge string    `json:"code_challenge"`
	Scope         string    `json:"scope"`
	Caller        Caller    `json:"caller"`
	APIKey        string    `json:"-"` // Optional underlying API key for live revocation/scope re-checks
	ExpiresAt     time.Time `json:"expires_at"`
	CreatedAt     time.Time `json:"created_at"`
}

func (a AuthCode) String() string {
	return fmt.Sprintf("AuthCode{ClientID:%q, Scope:%q, APIKey:[REDACTED]}", a.ClientID, a.Scope)
}

func (a AuthCode) GoString() string {
	return a.String()
}

// AccessToken represents an active OAuth 2.1 access token record.
type AccessToken struct {
	TokenHash string    `json:"-"`
	FamilyID  string    `json:"family_id"`
	Issuer    string    `json:"issuer"`
	ClientID  string    `json:"client_id"`
	Scope     string    `json:"scope"`
	Caller    Caller    `json:"caller"`
	APIKey    string    `json:"-"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
	Revoked   bool      `json:"revoked"`
}

func (t AccessToken) String() string {
	return fmt.Sprintf("AccessToken{ClientID:%q, FamilyID:%q, Scope:%q, APIKey:[REDACTED]}", t.ClientID, t.FamilyID, t.Scope)
}

func (t AccessToken) GoString() string {
	return t.String()
}

// RefreshToken represents a rotating OAuth 2.1 refresh token record.
type RefreshToken struct {
	TokenHash string    `json:"-"`
	FamilyID  string    `json:"family_id"`
	Issuer    string    `json:"issuer"`
	ClientID  string    `json:"client_id"`
	Scope     string    `json:"scope"`
	Caller    Caller    `json:"caller"`
	APIKey    string    `json:"-"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
	Used      bool      `json:"used"`
	Revoked   bool      `json:"revoked"`
}

func (t RefreshToken) String() string {
	return fmt.Sprintf("RefreshToken{ClientID:%q, FamilyID:%q, Scope:%q, APIKey:[REDACTED]}", t.ClientID, t.FamilyID, t.Scope)
}

func (t RefreshToken) GoString() string {
	return t.String()
}

// IsReservedOAuthToken reports whether token uses a reserved mcpoauth prefix.
func IsReservedOAuthToken(token string) bool {
	return strings.HasPrefix(token, AccessTokenPrefix) ||
		strings.HasPrefix(token, AuthCodePrefix) ||
		strings.HasPrefix(token, RefreshTokenPrefix)
}

// SHA256Base64URL computes unpadded base64url(SHA-256(value)) per RFC 7636 S256.
func SHA256Base64URL(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// HashToken computes a domain-separated hex SHA-256 hash for storing tokens at rest.
func HashToken(domain, raw string) string {
	sum := sha256.Sum256([]byte(domain + ":" + raw))
	return hex.EncodeToString(sum[:])
}

// IsValidPKCEVerifier validates RFC 7636 code_verifier syntax (43..=128 unreserved chars).
func IsValidPKCEVerifier(verifier string) bool {
	if len(verifier) < 43 || len(verifier) > 128 {
		return false
	}
	for i := 0; i < len(verifier); i++ {
		b := verifier[i]
		isAlphaNum := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
		if !isAlphaNum && b != '-' && b != '.' && b != '_' && b != '~' {
			return false
		}
	}
	return true
}

// IsValidPKCEChallenge validates a canonical 32-byte unpadded base64url SHA-256 challenge.
func IsValidPKCEChallenge(challenge string) bool {
	if len(challenge) != 43 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(challenge)
	if err != nil || len(decoded) != 32 {
		return false
	}
	return base64.RawURLEncoding.EncodeToString(decoded) == challenge
}

func constantTimeEqual(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func randomToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
