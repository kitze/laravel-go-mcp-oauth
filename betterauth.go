package mcpoauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// BetterAuthApplication models a BetterAuth OAuth 2.1 `oauthApplication`
// (or `OauthClient`) database row.
type BetterAuthApplication struct {
	ID                      string
	ClientID                string
	ClientSecret            string // Stored secret (BetterAuth hash or plaintext)
	ClientSecretHash        string // Optional mcpoauth HashToken("client-secret", raw)
	Name                    string
	RedirectURLs            []string
	Type                    string // e.g. "public", "confidential", "web", "native"
	TokenEndpointAuthMethod string // Optional: "none", "client_secret_basic", "client_secret_post"
	Disabled                bool
	UserID                  string
	CreatedAt               time.Time
	ExpiresAt               time.Time // Zero means non-expiring
}

func (a BetterAuthApplication) String() string {
	return fmt.Sprintf("BetterAuthApplication{ClientID:%q, Type:%q, Disabled:%v, ClientSecret:[REDACTED]}", a.ClientID, a.Type, a.Disabled)
}

func (a BetterAuthApplication) GoString() string {
	return a.String()
}

// BetterAuthAccessToken models a BetterAuth OAuth 2.1 `oauthAccessToken` database row.
type BetterAuthAccessToken struct {
	ID                    string
	AccessToken           string // Stored access token (hashed or raw)
	RefreshToken          string // Optional stored refresh token (hashed or raw)
	FamilyID              string // Optional token family identifier for rotation revocation
	Issuer                string // Optional canonical issuer binding
	ClientID              string
	UserID                string
	APIKeyID              string // Optional backing API key identifier
	APIKey                string // Optional backing raw API key (never formatted)
	Scopes                []string
	AccessTokenExpiresAt  time.Time // Zero means non-expiring
	RefreshTokenExpiresAt time.Time
	Revoked               bool
	RevokedAt             *time.Time // Non-nil marks the token revoked (BetterAuth `revoked` column)
	Used                  bool       // True once a rotating refresh token has been consumed
	CreatedAt             time.Time
}

func (t BetterAuthAccessToken) String() string {
	return fmt.Sprintf("BetterAuthAccessToken{ID:%q, ClientID:%q, UserID:%q, Revoked:%v, Tokens:[REDACTED]}", t.ID, t.ClientID, t.UserID, t.IsRevoked())
}

func (t BetterAuthAccessToken) GoString() string {
	return t.String()
}

// IsRevoked reports whether the token is explicitly revoked by flag or timestamp.
func (t BetterAuthAccessToken) IsRevoked() bool {
	return t.Revoked || t.RevokedAt != nil
}

// BetterAuthConsent models a BetterAuth OAuth 2.1 `oauthConsent` database row.
type BetterAuthConsent struct {
	ID           string
	ClientID     string
	UserID       string
	Scopes       []string
	ConsentGiven bool
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// BetterAuthClientReader looks up BetterAuth `oauthApplication` rows by client_id.
// Returning (nil, nil) or (nil, ErrNotFound) indicates the client does not exist.
type BetterAuthClientReader interface {
	FindApplication(ctx context.Context, clientID string) (*BetterAuthApplication, error)
}

// BetterAuthClientStore reads and persists BetterAuth `oauthApplication` rows.
type BetterAuthClientStore interface {
	BetterAuthClientReader
	SaveApplication(ctx context.Context, app *BetterAuthApplication) error
}

// BetterAuthClientExpiryExtender is an optional interface a BetterAuthClientStore
// may implement to atomically update only an application's ExpiresAt column when
// it is expiring and earlier than expiresAt, without touching other metadata.
type BetterAuthClientExpiryExtender interface {
	ExtendApplicationExpiry(ctx context.Context, clientID string, now, expiresAt time.Time) error
}

// BetterAuthAccessTokenReader looks up BetterAuth `oauthAccessToken` rows by token value or hash.
// Returning (nil, nil) or (nil, ErrNotFound) indicates no matching token exists.
type BetterAuthAccessTokenReader interface {
	FindAccessToken(ctx context.Context, tokenLookup string) (*BetterAuthAccessToken, error)
}

// BetterAuthTokenStore reads, writes, rotates, and revokes BetterAuth `oauthAccessToken` rows.
type BetterAuthTokenStore interface {
	BetterAuthAccessTokenReader
	SaveAccessToken(ctx context.Context, token *BetterAuthAccessToken) error
	FindRefreshToken(ctx context.Context, refreshTokenLookup string) (*BetterAuthAccessToken, error)
	// ConsumeRefreshToken atomically marks a valid refresh token as used and returns it.
	// Return ErrTokenReused (after revoking the family) if already used, or ErrNotFound
	// if missing, revoked, or expired.
	ConsumeRefreshToken(ctx context.Context, refreshTokenLookup string, now time.Time) (*BetterAuthAccessToken, error)
	RevokeTokenFamily(ctx context.Context, familyID string) error
}

// BetterAuthAccessTokenConsentSaver is an optional interface a BetterAuthTokenStore
// may implement to atomically persist an access token and its associated consent
// record in a single transaction (committing both or neither).
type BetterAuthAccessTokenConsentSaver interface {
	SaveAccessTokenWithConsent(ctx context.Context, token *BetterAuthAccessToken, consent *BetterAuthConsent) error
}

// BetterAuthAccessTokenDeleter is an optional interface a BetterAuthTokenStore
// may implement to delete a persisted access token row (used as compensating
// cleanup when a separate non-transactional consent store write fails).
type BetterAuthAccessTokenDeleter interface {
	DeleteAccessToken(ctx context.Context, tokenLookup string) error
}

// BetterAuthRefreshTokenRotator is an optional interface a BetterAuthTokenStore
// may implement to atomically consume a refresh token and persist its replacement
// access token, optional refresh token, and optional consent in a single transaction.
type BetterAuthRefreshTokenRotator interface {
	RotateRefreshToken(ctx context.Context, refreshTokenLookup string, now time.Time, newAccess, newRefresh *BetterAuthAccessToken, consent *BetterAuthConsent) (*BetterAuthAccessToken, error)
}

// BetterAuthConsentReader looks up a user's `oauthConsent` grant for a client.
// Returning (nil, nil) or (nil, ErrNotFound) indicates no consent record exists.
type BetterAuthConsentReader interface {
	FindConsent(ctx context.Context, userID, clientID string) (*BetterAuthConsent, error)
}

// BetterAuthConsentStore reads and writes BetterAuth `oauthConsent` rows.
type BetterAuthConsentStore interface {
	BetterAuthConsentReader
	SaveConsent(ctx context.Context, consent *BetterAuthConsent) error
}

// BetterAuthUserLoader optionally resolves or validates the user backing a BetterAuth
// token (e.g., checking ban status and attaching IsPro / IsAdmin / scope limits).
// Returning (nil, nil) rejects the caller (for example, banned or deleted users).
type BetterAuthUserLoader func(ctx context.Context, userID string) (*Caller, error)

// BetterAuthTokenHash computes BetterAuth's default SHA-256 unpadded base64url token hash.
func BetterAuthTokenHash(raw string) string {
	return SHA256Base64URL(raw)
}

// ParseBetterAuthScopes parses a BetterAuth `scopes` column encoded as a JSON array,
// space-separated list, or comma-separated list into deduplicated non-empty scopes.
func ParseBetterAuthScopes(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var arr []string
		if err := json.Unmarshal([]byte(trimmed), &arr); err == nil {
			return normalizeStringList(arr)
		}
	}
	parts := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	return normalizeStringList(parts)
}

// ParseBetterAuthRedirectURLs parses a BetterAuth `redirectURLs` / `redirectUris` column
// encoded as a JSON array, comma-separated list, or whitespace-separated list.
func ParseBetterAuthRedirectURLs(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var arr []string
		if err := json.Unmarshal([]byte(trimmed), &arr); err == nil {
			return normalizeStringList(arr)
		}
	}
	parts := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	return normalizeStringList(parts)
}

func normalizeStringList(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if _, exists := seen[s]; exists {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func intersectScopes(granted, allowed []string) []string {
	if len(granted) == 0 || len(allowed) == 0 {
		return nil
	}
	allowedSet := make(map[string]struct{}, len(allowed))
	hasWildcard := false
	for _, item := range allowed {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if s == "*" {
			hasWildcard = true
		}
		allowedSet[s] = struct{}{}
	}
	seen := make(map[string]struct{}, len(granted))
	out := make([]string, 0, len(granted))
	for _, item := range granted {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		if hasWildcard {
			out = append(out, s)
			continue
		}
		if _, ok := allowedSet[s]; ok {
			out = append(out, s)
		}
	}
	return out
}

// BetterAuthClientAdapter adapts a BetterAuthClientStore (`oauthApplication`)
// into mcpoauth's ClientStore and ClientSecretAuthenticator interfaces.
type BetterAuthClientAdapter struct {
	store                BetterAuthClientStore
	verifySecret         func(storedSecret, presentedSecret string) bool
	allowPlaintextSecret bool
}

// BetterAuthClientOption customizes a BetterAuthClientAdapter.
type BetterAuthClientOption func(*BetterAuthClientAdapter)

// WithBetterAuthSecretVerifier overrides how presented client secrets are verified
// against a BetterAuthApplication's stored secret.
func WithBetterAuthSecretVerifier(fn func(storedSecret, presentedSecret string) bool) BetterAuthClientOption {
	return func(a *BetterAuthClientAdapter) {
		a.verifySecret = fn
	}
}

// WithBetterAuthPlaintextClientSecrets enables constant-time plaintext fallback
// matching against BetterAuthApplication.ClientSecret (only when ClientSecretHash
// is empty). Disabled by default to prevent pass-the-hash attacks.
func WithBetterAuthPlaintextClientSecrets(allow bool) BetterAuthClientOption {
	return func(a *BetterAuthClientAdapter) {
		a.allowPlaintextSecret = allow
	}
}

// NewBetterAuthClientAdapter creates a ClientStore (and ClientSecretAuthenticator)
// backed by BetterAuth's `oauthApplication` table.
func NewBetterAuthClientAdapter(store BetterAuthClientStore, opts ...BetterAuthClientOption) *BetterAuthClientAdapter {
	a := &BetterAuthClientAdapter{store: store}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// SaveClient persists client into the BetterAuth `oauthApplication` store.
func (a *BetterAuthClientAdapter) SaveClient(ctx context.Context, client *Client) error {
	if a == nil || a.store == nil || client == nil {
		return ErrNotFound
	}
	appType := "public"
	if client.TokenEndpointAuthMethod != "" && client.TokenEndpointAuthMethod != "none" {
		appType = "confidential"
	}
	app := &BetterAuthApplication{
		ClientID:                client.ClientID,
		ClientSecretHash:        client.ClientSecretHash,
		RedirectURLs:            slices.Clone(client.RedirectURIs),
		Type:                    appType,
		TokenEndpointAuthMethod: client.TokenEndpointAuthMethod,
		CreatedAt:               client.CreatedAt,
		ExpiresAt:               client.ExpiresAt,
	}
	return a.store.SaveApplication(ctx, app)
}

// ExtendClientExpiry updates only an expiring BetterAuth application's ExpiresAt
// when expiresAt is later than its current ExpiresAt, preserving all other fields
// (ID, Name, UserID, Type, ClientSecret, ClientSecretHash, etc.).
func (a *BetterAuthClientAdapter) ExtendClientExpiry(ctx context.Context, clientID string, now, expiresAt time.Time) error {
	if a == nil || a.store == nil || strings.TrimSpace(clientID) == "" {
		return ErrNotFound
	}
	if ext, ok := a.store.(BetterAuthClientExpiryExtender); ok {
		return ext.ExtendApplicationExpiry(ctx, clientID, now, expiresAt)
	}
	app, err := a.store.FindApplication(ctx, clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrNotFound
		}
		return err
	}
	if app == nil || app.Disabled {
		return ErrNotFound
	}
	if !app.ExpiresAt.IsZero() && !now.Before(app.ExpiresAt) {
		return ErrNotFound
	}
	if !app.ExpiresAt.IsZero() && expiresAt.After(app.ExpiresAt) {
		app.ExpiresAt = expiresAt
		return a.store.SaveApplication(ctx, app)
	}
	return nil
}

// GetClient loads and validates an enabled, unexpired client from `oauthApplication`.
func (a *BetterAuthClientAdapter) GetClient(ctx context.Context, clientID string, now time.Time) (*Client, error) {
	if a == nil || a.store == nil || strings.TrimSpace(clientID) == "" {
		return nil, ErrNotFound
	}
	app, err := a.store.FindApplication(ctx, clientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if app == nil || app.Disabled {
		return nil, ErrNotFound
	}
	if !app.ExpiresAt.IsZero() && !now.Before(app.ExpiresAt) {
		return nil, ErrNotFound
	}
	return betterAuthAppToClient(app), nil
}

// VerifyClientSecret verifies rawSecret against the BetterAuth `oauthApplication` row.
func (a *BetterAuthClientAdapter) VerifyClientSecret(ctx context.Context, client *Client, rawSecret string) (bool, error) {
	if a == nil || a.store == nil || client == nil || rawSecret == "" {
		return false, nil
	}
	app, err := a.store.FindApplication(ctx, client.ClientID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	if app == nil || app.Disabled {
		return false, nil
	}
	stored := app.ClientSecretHash
	if stored == "" {
		stored = app.ClientSecret
	}
	if stored == "" {
		return false, nil
	}
	if a.verifySecret != nil {
		return a.verifySecret(stored, rawSecret), nil
	}
	return defaultVerifyBetterAuthSecret(app, rawSecret, a.allowPlaintextSecret), nil
}

func defaultVerifyBetterAuthSecret(app *BetterAuthApplication, rawSecret string, allowPlaintext bool) bool {
	if app.ClientSecretHash != "" {
		return constantTimeEqual(HashToken("client-secret", rawSecret), app.ClientSecretHash) ||
			constantTimeEqual(BetterAuthTokenHash(rawSecret), app.ClientSecretHash)
	}
	if app.ClientSecret != "" {
		if constantTimeEqual(HashToken("client-secret", rawSecret), app.ClientSecret) ||
			constantTimeEqual(BetterAuthTokenHash(rawSecret), app.ClientSecret) {
			return true
		}
		if allowPlaintext && constantTimeEqual(rawSecret, app.ClientSecret) {
			return true
		}
	}
	return false
}

func betterAuthAppToClient(app *BetterAuthApplication) *Client {
	authMethod := strings.TrimSpace(app.TokenEndpointAuthMethod)
	if authMethod == "" {
		if strings.EqualFold(app.Type, "public") || (app.ClientSecret == "" && app.ClientSecretHash == "") {
			authMethod = "none"
		} else {
			authMethod = "client_secret_basic"
		}
	}
	secretHash := app.ClientSecretHash
	if secretHash == "" && app.ClientSecret != "" {
		secretHash = HashToken("client-secret", app.ClientSecret)
	}
	return &Client{
		ClientID:                app.ClientID,
		ClientSecretHash:        secretHash,
		RedirectURIs:            normalizeStringList(app.RedirectURLs),
		TokenEndpointAuthMethod: authMethod,
		CreatedAt:               app.CreatedAt,
		ExpiresAt:               app.ExpiresAt,
	}
}

// BetterAuthTokenAdapterConfig configures a BetterAuthTokenAdapter.
type BetterAuthTokenAdapterConfig struct {
	Tokens               BetterAuthTokenStore
	Clients              BetterAuthClientReader
	Consents             BetterAuthConsentStore
	UserLoader           BetterAuthUserLoader
	RecordConsentOnGrant bool
}

// BetterAuthTokenAdapter adapts BetterAuth's `oauthAccessToken` (and optional
// `oauthApplication` + `oauthConsent`) repositories into mcpoauth's TokenStore.
type BetterAuthTokenAdapter struct {
	cfg BetterAuthTokenAdapterConfig
}

// NewBetterAuthTokenAdapter creates a TokenStore backed by BetterAuth's OAuth 2.1 tables.
func NewBetterAuthTokenAdapter(cfg BetterAuthTokenAdapterConfig) *BetterAuthTokenAdapter {
	return &BetterAuthTokenAdapter{cfg: cfg}
}

func (a *BetterAuthTokenAdapter) buildAccessTokenAndConsent(token *AccessToken) (*BetterAuthAccessToken, *BetterAuthConsent) {
	scopes := normalizeStringList(strings.Fields(token.Scope))
	baTok := &BetterAuthAccessToken{
		AccessToken:          token.TokenHash,
		FamilyID:             token.FamilyID,
		Issuer:               token.Issuer,
		ClientID:             token.ClientID,
		UserID:               token.Caller.UserID,
		APIKeyID:             token.Caller.APIKeyID,
		APIKey:               token.APIKey,
		Scopes:               scopes,
		AccessTokenExpiresAt: token.ExpiresAt,
		Revoked:              token.Revoked,
		CreatedAt:            token.CreatedAt,
	}
	var consent *BetterAuthConsent
	if a.cfg.RecordConsentOnGrant && token.Caller.UserID != "" && token.ClientID != "" {
		now := token.CreatedAt
		if now.IsZero() {
			now = time.Now().UTC()
		}
		consent = &BetterAuthConsent{
			ClientID:     token.ClientID,
			UserID:       token.Caller.UserID,
			Scopes:       scopes,
			ConsentGiven: true,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
	}
	return baTok, consent
}

func buildBetterAuthRefreshToken(token *RefreshToken) *BetterAuthAccessToken {
	if token == nil {
		return nil
	}
	return &BetterAuthAccessToken{
		RefreshToken:          token.TokenHash,
		FamilyID:              token.FamilyID,
		Issuer:                token.Issuer,
		ClientID:              token.ClientID,
		UserID:                token.Caller.UserID,
		APIKeyID:              token.Caller.APIKeyID,
		APIKey:                token.APIKey,
		Scopes:                normalizeStringList(strings.Fields(token.Scope)),
		RefreshTokenExpiresAt: token.ExpiresAt,
		Used:                  token.Used,
		Revoked:               token.Revoked,
		CreatedAt:             token.CreatedAt,
	}
}

func (a *BetterAuthTokenAdapter) SaveAccessToken(ctx context.Context, token *AccessToken) error {
	if a == nil || a.cfg.Tokens == nil || token == nil {
		return ErrNotFound
	}
	baTok, consent := a.buildAccessTokenAndConsent(token)
	if consent != nil {
		if saver, ok := a.cfg.Tokens.(BetterAuthAccessTokenConsentSaver); ok &&
			(a.cfg.Consents == nil || sameInterfaceValue(a.cfg.Tokens, a.cfg.Consents)) {
			return saver.SaveAccessTokenWithConsent(ctx, baTok, consent)
		}
		if a.cfg.Consents != nil {
			if err := a.cfg.Tokens.SaveAccessToken(ctx, baTok); err != nil {
				return err
			}
			if err := a.cfg.Consents.SaveConsent(ctx, consent); err != nil {
				if del, ok := a.cfg.Tokens.(BetterAuthAccessTokenDeleter); ok {
					_ = del.DeleteAccessToken(ctx, baTok.AccessToken)
				}
				return err
			}
			return nil
		}
	}
	return a.cfg.Tokens.SaveAccessToken(ctx, baTok)
}

func (a *BetterAuthTokenAdapter) GetAccessToken(ctx context.Context, tokenHash string, now time.Time) (*AccessToken, error) {
	if a == nil || a.cfg.Tokens == nil || tokenHash == "" {
		return nil, ErrNotFound
	}
	baTok, err := a.cfg.Tokens.FindAccessToken(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if baTok == nil || baTok.IsRevoked() {
		return nil, ErrNotFound
	}
	if !baTok.AccessTokenExpiresAt.IsZero() && !now.Before(baTok.AccessTokenExpiresAt) {
		return nil, ErrNotFound
	}
	caller, scopes, err := resolveBetterAuthCaller(ctx, baTok, now, a.cfg.Clients, a.cfg.Consents, a.cfg.UserLoader, nil)
	if err != nil {
		return nil, err
	}
	if caller == nil {
		return nil, ErrNotFound
	}
	return &AccessToken{
		TokenHash: tokenHash,
		FamilyID:  baTok.FamilyID,
		Issuer:    baTok.Issuer,
		ClientID:  baTok.ClientID,
		Scope:     strings.Join(scopes, " "),
		Caller:    *caller,
		APIKey:    baTok.APIKey,
		ExpiresAt: baTok.AccessTokenExpiresAt,
		CreatedAt: baTok.CreatedAt,
		Revoked:   baTok.IsRevoked(),
	}, nil
}

func (a *BetterAuthTokenAdapter) SaveRefreshToken(ctx context.Context, token *RefreshToken) error {
	if a == nil || a.cfg.Tokens == nil || token == nil {
		return ErrNotFound
	}
	return a.cfg.Tokens.SaveAccessToken(ctx, buildBetterAuthRefreshToken(token))
}

// RotateRefreshToken atomically rotates a refresh token when the underlying
// BetterAuthTokenStore implements BetterAuthRefreshTokenRotator, and otherwise
// falls back to ConsumeRefreshToken followed by saving the replacement tokens.
func (a *BetterAuthTokenAdapter) RotateRefreshToken(
	ctx context.Context,
	tokenHash string,
	now time.Time,
	newAccess *AccessToken,
	newRefresh *RefreshToken,
	_ time.Time,
) (*RefreshToken, error) {
	if a == nil || a.cfg.Tokens == nil || tokenHash == "" {
		return nil, ErrNotFound
	}
	var newBAccess *BetterAuthAccessToken
	var consent *BetterAuthConsent
	if newAccess != nil {
		newBAccess, consent = a.buildAccessTokenAndConsent(newAccess)
	}
	newBRefresh := buildBetterAuthRefreshToken(newRefresh)

	if rot, ok := a.cfg.Tokens.(BetterAuthRefreshTokenRotator); ok &&
		(consent == nil || a.cfg.Consents == nil || sameInterfaceValue(a.cfg.Tokens, a.cfg.Consents)) {
		baTok, err := rot.RotateRefreshToken(ctx, tokenHash, now, newBAccess, newBRefresh, consent)
		if err != nil {
			if errors.Is(err, ErrTokenReused) {
				return nil, ErrTokenReused
			}
			if errors.Is(err, ErrNotFound) {
				return nil, ErrNotFound
			}
			return nil, err
		}
		if baTok == nil || baTok.IsRevoked() {
			return nil, ErrNotFound
		}
		if !baTok.RefreshTokenExpiresAt.IsZero() && !now.Before(baTok.RefreshTokenExpiresAt) {
			return nil, ErrNotFound
		}
		return betterAuthTokenToRefresh(tokenHash, baTok), nil
	}

	consumed, err := a.ConsumeRefreshToken(ctx, tokenHash, now)
	if err != nil {
		return nil, err
	}
	if newAccess != nil {
		if err := a.SaveAccessToken(ctx, newAccess); err != nil {
			return nil, err
		}
	}
	if newRefresh != nil {
		if err := a.SaveRefreshToken(ctx, newRefresh); err != nil {
			return nil, err
		}
	}
	return consumed, nil
}

func (a *BetterAuthTokenAdapter) GetRefreshToken(ctx context.Context, tokenHash string) (*RefreshToken, error) {
	if a == nil || a.cfg.Tokens == nil || tokenHash == "" {
		return nil, ErrNotFound
	}
	baTok, err := a.cfg.Tokens.FindRefreshToken(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if baTok == nil {
		return nil, ErrNotFound
	}
	return betterAuthTokenToRefresh(tokenHash, baTok), nil
}

func (a *BetterAuthTokenAdapter) ConsumeRefreshToken(ctx context.Context, tokenHash string, now time.Time) (*RefreshToken, error) {
	if a == nil || a.cfg.Tokens == nil || tokenHash == "" {
		return nil, ErrNotFound
	}
	baTok, err := a.cfg.Tokens.ConsumeRefreshToken(ctx, tokenHash, now)
	if err != nil {
		if errors.Is(err, ErrTokenReused) {
			return nil, ErrTokenReused
		}
		if errors.Is(err, ErrNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if baTok == nil || baTok.IsRevoked() {
		return nil, ErrNotFound
	}
	if !baTok.RefreshTokenExpiresAt.IsZero() && !now.Before(baTok.RefreshTokenExpiresAt) {
		return nil, ErrNotFound
	}
	return betterAuthTokenToRefresh(tokenHash, baTok), nil
}

func (a *BetterAuthTokenAdapter) RevokeTokenFamily(ctx context.Context, familyID string) error {
	if a == nil || a.cfg.Tokens == nil || familyID == "" {
		return nil
	}
	return a.cfg.Tokens.RevokeTokenFamily(ctx, familyID)
}

func betterAuthTokenToRefresh(tokenHash string, baTok *BetterAuthAccessToken) *RefreshToken {
	scopes := normalizeStringList(baTok.Scopes)
	return &RefreshToken{
		TokenHash: tokenHash,
		FamilyID:  baTok.FamilyID,
		Issuer:    baTok.Issuer,
		ClientID:  baTok.ClientID,
		Scope:     strings.Join(scopes, " "),
		Caller: Caller{
			UserID:   baTok.UserID,
			APIKeyID: baTok.APIKeyID,
			ClientID: baTok.ClientID,
			Scopes:   scopes,
		},
		APIKey:    baTok.APIKey,
		ExpiresAt: baTok.RefreshTokenExpiresAt,
		CreatedAt: baTok.CreatedAt,
		Used:      baTok.Used,
		Revoked:   baTok.IsRevoked(),
	}
}

// BetterAuthStoreConfig configures a full mcpoauth.Store backed by BetterAuth's
// `oauthApplication`, `oauthAccessToken`, and optional `oauthConsent` tables.
type BetterAuthStoreConfig struct {
	Clients                     BetterAuthClientStore
	Tokens                      BetterAuthTokenStore
	Consents                    BetterAuthConsentStore
	Codes                       AuthCodeStore // Optional; defaults to an in-memory AuthCodeStore
	UserLoader                  BetterAuthUserLoader
	VerifyClientSecret          func(storedSecret, presentedSecret string) bool
	AllowPlaintextClientSecrets bool
	RecordConsentOnGrant        bool
	RequireHashedTokens         bool
	TokenHashers                []func(string) string
	DefaultScopes               []string
	Now                         func() time.Time
	Prune                       func(ctx context.Context, now time.Time) (int64, error)
}

// BetterAuthStore implements Store and ClientSecretAuthenticator using BetterAuth
// OAuth 2.1 repositories (`oauthApplication`, `oauthAccessToken`, `oauthConsent`).
type BetterAuthStore struct {
	*CompositeStore
	cfg BetterAuthStoreConfig
}

// NewStrictBetterAuthStore creates a BetterAuthStore requiring all persistent
// repositories (Clients, Tokens, and Codes) to be configured explicitly, preventing
// accidental process-local in-memory fallbacks in multi-instance deployments.
// When RecordConsentOnGrant is enabled, Consents must also be provided unless
// Tokens implements BetterAuthAccessTokenConsentSaver.
func NewStrictBetterAuthStore(cfg BetterAuthStoreConfig) (*BetterAuthStore, error) {
	var missing []string
	if cfg.Clients == nil {
		missing = append(missing, "Clients")
	}
	if cfg.Tokens == nil {
		missing = append(missing, "Tokens")
	}
	if cfg.Codes == nil {
		missing = append(missing, "Codes")
	}
	if cfg.RecordConsentOnGrant && cfg.Consents == nil {
		if _, ok := cfg.Tokens.(BetterAuthAccessTokenConsentSaver); !ok {
			missing = append(missing, "Consents")
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("%w: missing %s", ErrIncompleteStoreConfig, strings.Join(missing, ", "))
	}
	return NewBetterAuthStore(cfg), nil
}

// NewBetterAuthStore creates a Store backed by BetterAuth OAuth 2.1 repositories.
// Any omitted sub-repository (Clients, Tokens, Codes) falls back to an in-memory store.
// For multi-instance deployments, prefer NewStrictBetterAuthStore.
func NewBetterAuthStore(cfg BetterAuthStoreConfig) *BetterAuthStore {
	var clients ClientStore
	if cfg.Clients != nil {
		var opts []BetterAuthClientOption
		if cfg.VerifyClientSecret != nil {
			opts = append(opts, WithBetterAuthSecretVerifier(cfg.VerifyClientSecret))
		}
		if cfg.AllowPlaintextClientSecrets {
			opts = append(opts, WithBetterAuthPlaintextClientSecrets(true))
		}
		clients = NewBetterAuthClientAdapter(cfg.Clients, opts...)
	}
	var tokens TokenStore
	if cfg.Tokens != nil {
		tokens = NewBetterAuthTokenAdapter(BetterAuthTokenAdapterConfig{
			Tokens:               cfg.Tokens,
			Clients:              cfg.Clients,
			Consents:             cfg.Consents,
			UserLoader:           cfg.UserLoader,
			RecordConsentOnGrant: cfg.RecordConsentOnGrant,
		})
	}
	return &BetterAuthStore{
		CompositeStore: NewCompositeStore(clients, tokens, cfg.Codes),
		cfg:            cfg,
	}
}

// PruneExpired prunes in-memory/composable sub-stores and invokes cfg.Prune if set.
func (s *BetterAuthStore) PruneExpired(ctx context.Context, now time.Time) (int64, error) {
	total, err := s.CompositeStore.PruneExpired(ctx, now)
	if err != nil {
		return total, err
	}
	if s.cfg.Prune != nil {
		n, err := s.cfg.Prune(ctx, now)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// TokenVerifier returns a TokenVerifier backed by the same BetterAuth token,
// client, consent, and user repositories so non-mcpoauth Bearer tokens issued
// directly by BetterAuth are verified without duplicating lookup logic.
func (s *BetterAuthStore) TokenVerifier() TokenVerifier {
	return NewBetterAuthTokenVerifier(BetterAuthVerifierConfig{
		Tokens:              s.cfg.Tokens,
		Clients:             s.cfg.Clients,
		Consents:            s.cfg.Consents,
		UserLoader:          s.cfg.UserLoader,
		TokenHashers:        s.cfg.TokenHashers,
		RequireHashedTokens: s.cfg.RequireHashedTokens,
		DefaultScopes:       s.cfg.DefaultScopes,
		Now:                 s.cfg.Now,
	})
}

// BetterAuthVerifierConfig configures NewBetterAuthTokenVerifier for verifying
// BetterAuth-issued OAuth 2.1 Bearer tokens directly on MCP requests.
type BetterAuthVerifierConfig struct {
	Tokens   BetterAuthAccessTokenReader
	Clients  BetterAuthClientReader  // Optional: rejects disabled or expired oauthApplication rows
	Consents BetterAuthConsentReader // Optional: enforces oauthConsent rows and intersects scopes
	// UserLoader optionally enriches Caller (IsPro, IsAdmin, ban checks). Returning (nil, nil) rejects the token.
	UserLoader BetterAuthUserLoader
	// TokenHashers optionally overrides lookup hash functions tried against Tokens.FindAccessToken.
	// Defaults to [BetterAuthTokenHash, HashToken("access-token", ...)].
	TokenHashers []func(string) string
	// RequireHashedTokens disables raw plaintext token fallback lookup when true.
	RequireHashedTokens bool
	// DefaultScopes is used only when a valid token carries empty scopes and Consents is nil.
	DefaultScopes []string
	// Now returns the current time. Defaults to time.Now().UTC().
	Now func() time.Time
}

// NewBetterAuthTokenVerifier builds a TokenVerifier backed by BetterAuth's
// `oauthAccessToken` (and optional `oauthApplication` / `oauthConsent`) tables.
func NewBetterAuthTokenVerifier(cfg BetterAuthVerifierConfig) TokenVerifier {
	return func(ctx context.Context, rawToken, origin string) (*Caller, error) {
		if cfg.Tokens == nil {
			return nil, nil
		}
		tok := strings.TrimSpace(rawToken)
		if tok == "" || IsReservedOAuthToken(tok) {
			return nil, nil
		}

		now := time.Now().UTC()
		if cfg.Now != nil {
			now = cfg.Now().UTC()
		}

		candidates := buildBetterAuthTokenCandidates(tok, cfg.TokenHashers, cfg.RequireHashedTokens)
		var found *BetterAuthAccessToken
		for _, cand := range candidates {
			rec, err := cfg.Tokens.FindAccessToken(ctx, cand)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					continue
				}
				return nil, err
			}
			if rec != nil {
				found = rec
				break
			}
		}
		if found == nil || found.UserID == "" || found.IsRevoked() {
			return nil, nil
		}
		if !found.AccessTokenExpiresAt.IsZero() && !now.Before(found.AccessTokenExpiresAt) {
			return nil, nil
		}
		if found.Issuer != "" && origin != "" && found.Issuer != origin {
			return nil, nil
		}

		caller, _, err := resolveBetterAuthCaller(ctx, found, now, cfg.Clients, cfg.Consents, cfg.UserLoader, cfg.DefaultScopes)
		if err != nil {
			return nil, err
		}
		return caller, nil
	}
}

func buildBetterAuthTokenCandidates(raw string, hashers []func(string) string, requireHashed bool) []string {
	var out []string
	add := func(v string) {
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	if len(hashers) > 0 {
		for _, fn := range hashers {
			if fn != nil {
				add(fn(raw))
			}
		}
	} else {
		add(BetterAuthTokenHash(raw))
		add(HashToken("access-token", raw))
	}
	if !requireHashed {
		add(raw)
	}
	return out
}

func resolveBetterAuthCaller(
	ctx context.Context,
	tok *BetterAuthAccessToken,
	now time.Time,
	clients BetterAuthClientReader,
	consents BetterAuthConsentReader,
	userLoader BetterAuthUserLoader,
	defaultScopes []string,
) (*Caller, []string, error) {
	if clients != nil && tok.ClientID != "" {
		app, err := clients.FindApplication(ctx, tok.ClientID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil, nil, nil
			}
			return nil, nil, err
		}
		if app == nil || app.Disabled {
			return nil, nil, nil
		}
		if !app.ExpiresAt.IsZero() && !now.Before(app.ExpiresAt) {
			return nil, nil, nil
		}
	}

	scopes := normalizeStringList(tok.Scopes)
	if consents != nil && tok.ClientID != "" && tok.UserID != "" {
		consent, err := consents.FindConsent(ctx, tok.UserID, tok.ClientID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil, nil, nil
			}
			return nil, nil, err
		}
		if consent == nil || !consent.ConsentGiven {
			return nil, nil, nil
		}
		scopes = intersectScopes(scopes, consent.Scopes)
	} else if len(scopes) == 0 && len(defaultScopes) > 0 {
		scopes = normalizeStringList(defaultScopes)
	}

	caller := Caller{
		UserID:   tok.UserID,
		APIKeyID: tok.APIKeyID,
		ClientID: tok.ClientID,
		Scopes:   scopes,
	}

	if userLoader != nil && tok.UserID != "" {
		loaded, err := userLoader(ctx, tok.UserID)
		if err != nil {
			return nil, nil, err
		}
		if loaded == nil {
			return nil, nil, nil
		}
		if loaded.UserID != "" {
			caller.UserID = loaded.UserID
		}
		if loaded.APIKeyID != "" {
			caller.APIKeyID = loaded.APIKeyID
		}
		caller.IsPro = loaded.IsPro
		caller.IsAdmin = loaded.IsAdmin
		if len(loaded.Scopes) > 0 {
			scopes = intersectScopes(scopes, loaded.Scopes)
			caller.Scopes = scopes
		}
	}

	return &caller, scopes, nil
}
