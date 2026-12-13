package mcpoauth

import (
	"context"
	"reflect"
	"slices"
	"sync"
	"time"
)

// ClientStore persists and resolves registered OAuth 2.1 clients.
// MemoryStore implements ClientStore.
type ClientStore interface {
	SaveClient(ctx context.Context, client *Client) error
	GetClient(ctx context.Context, clientID string, now time.Time) (*Client, error)
}

// AuthCodeStore persists and atomically consumes short-lived PKCE authorization codes.
// MemoryStore implements AuthCodeStore.
type AuthCodeStore interface {
	SaveAuthCode(ctx context.Context, code *AuthCode) error
	GetAuthCode(ctx context.Context, codeHash string) (*AuthCode, error)
	// ConsumeAuthCode atomically deletes and returns an unexpired authorization code.
	// Returns ErrNotFound if missing, expired, or already consumed.
	ConsumeAuthCode(ctx context.Context, codeHash string, now time.Time) (*AuthCode, error)
}

// TokenStore persists, resolves, rotates, and revokes OAuth 2.1 access and refresh tokens.
// MemoryStore implements TokenStore.
type TokenStore interface {
	SaveAccessToken(ctx context.Context, token *AccessToken) error
	GetAccessToken(ctx context.Context, tokenHash string, now time.Time) (*AccessToken, error)

	SaveRefreshToken(ctx context.Context, token *RefreshToken) error
	GetRefreshToken(ctx context.Context, tokenHash string) (*RefreshToken, error)
	// ConsumeRefreshToken atomically marks a valid refresh token as used.
	// Returns ErrTokenReused (and revokes the entire token family) if already used.
	// Returns ErrNotFound if missing, revoked, or expired.
	ConsumeRefreshToken(ctx context.Context, tokenHash string, now time.Time) (*RefreshToken, error)

	RevokeTokenFamily(ctx context.Context, familyID string) error
}

// ClientSecretAuthenticator is an optional interface a Store (or ClientStore)
// may implement to customize confidential client secret verification (for example,
// verifying BetterAuth SHA-256 base64url or custom secret hashes).
type ClientSecretAuthenticator interface {
	VerifyClientSecret(ctx context.Context, client *Client, rawSecret string) (bool, error)
}

// ClientExpiryExtender is an optional interface a Store or ClientStore may implement
// to atomically extend an expiring client's ExpiresAt without overwriting unrelated
// client metadata. Implementations must leave non-expiring (zero ExpiresAt) clients
// unchanged and only advance ExpiresAt when expiresAt is later than the current value.
// Returns ErrNotFound if the client is missing or already expired at now.
type ClientExpiryExtender interface {
	ExtendClientExpiry(ctx context.Context, clientID string, now, expiresAt time.Time) error
}

// AuthCodeExchanger is an optional interface a Store may implement to atomically
// consume an authorization code and persist the newly minted access token, optional
// refresh token, and optional client lifetime extension in a single transaction.
// On any error, neither code consumption nor any replacement writes may commit.
type AuthCodeExchanger interface {
	ExchangeAuthCode(ctx context.Context, codeHash string, now time.Time, newAccess *AccessToken, newRefresh *RefreshToken, extendClientUntil time.Time) (*AuthCode, error)
}

// RefreshTokenRotator is an optional interface a Store or TokenStore may implement
// to atomically consume a refresh token and persist the replacement access token,
// optional refresh token, and optional client lifetime extension in a single transaction.
// If the refresh token was already used, implementations must revoke the token family
// and return ErrTokenReused. On any other failure, the previous refresh token must
// remain unconsumed and no replacement writes may commit.
type RefreshTokenRotator interface {
	RotateRefreshToken(ctx context.Context, tokenHash string, now time.Time, newAccess *AccessToken, newRefresh *RefreshToken, extendClientUntil time.Time) (*RefreshToken, error)
}

func sameInterfaceValue(a, b any) bool {
	if a == nil || b == nil {
		return false
	}
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if va.Type() != vb.Type() {
		return false
	}
	if va.Type().Comparable() {
		return a == b
	}
	return false
}

// Store defines the persistence contract for OAuth 2.1 clients, authorization codes,
// access tokens, and rotating refresh tokens.
type Store interface {
	ClientStore
	AuthCodeStore
	TokenStore
	PruneExpired(ctx context.Context, now time.Time) (int64, error)
}

type prunableStore interface {
	PruneExpired(ctx context.Context, now time.Time) (int64, error)
}

// CompositeStore combines separate ClientStore, TokenStore, and AuthCodeStore
// implementations into a single Store. Any nil component falls back to an
// internal MemoryStore.
type CompositeStore struct {
	ClientStore
	AuthCodeStore
	TokenStore
	fallback *MemoryStore
}

// NewCompositeStore builds a Store from separate ClientStore, TokenStore, and
// AuthCodeStore implementations. Any nil component uses a shared MemoryStore.
func NewCompositeStore(clients ClientStore, tokens TokenStore, codes AuthCodeStore) *CompositeStore {
	var fallback *MemoryStore
	ensureFallback := func() *MemoryStore {
		if fallback == nil {
			fallback = NewMemoryStore()
		}
		return fallback
	}
	if clients == nil {
		clients = ensureFallback()
	}
	if tokens == nil {
		tokens = ensureFallback()
	}
	if codes == nil {
		codes = ensureFallback()
	}
	return &CompositeStore{
		ClientStore:   clients,
		AuthCodeStore: codes,
		TokenStore:    tokens,
		fallback:      fallback,
	}
}

// VerifyClientSecret delegates to the underlying ClientStore when it implements
// ClientSecretAuthenticator, otherwise checks HashToken("client-secret", rawSecret).
func (c *CompositeStore) VerifyClientSecret(ctx context.Context, client *Client, rawSecret string) (bool, error) {
	if auth, ok := c.ClientStore.(ClientSecretAuthenticator); ok {
		return auth.VerifyClientSecret(ctx, client, rawSecret)
	}
	if client == nil || client.ClientSecretHash == "" {
		return false, nil
	}
	return constantTimeEqual(HashToken("client-secret", rawSecret), client.ClientSecretHash), nil
}

// ExtendClientExpiry delegates to ClientStore when it implements ClientExpiryExtender,
// otherwise loads and updates the client expiration if it is expiring and earlier than expiresAt.
func (c *CompositeStore) ExtendClientExpiry(ctx context.Context, clientID string, now, expiresAt time.Time) error {
	if ext, ok := c.ClientStore.(ClientExpiryExtender); ok {
		return ext.ExtendClientExpiry(ctx, clientID, now, expiresAt)
	}
	client, err := c.ClientStore.GetClient(ctx, clientID, now)
	if err != nil {
		return err
	}
	if client == nil {
		return ErrNotFound
	}
	if !client.ExpiresAt.IsZero() && expiresAt.After(client.ExpiresAt) {
		client.ExpiresAt = expiresAt
		return c.ClientStore.SaveClient(ctx, client)
	}
	return nil
}

// ExchangeAuthCode delegates atomically when sub-stores share an AuthCodeExchanger;
// otherwise extends client expiry before consuming the code and persisting minted tokens.
func (c *CompositeStore) ExchangeAuthCode(
	ctx context.Context,
	codeHash string,
	now time.Time,
	newAccess *AccessToken,
	newRefresh *RefreshToken,
	extendClientUntil time.Time,
) (*AuthCode, error) {
	if sameInterfaceValue(c.AuthCodeStore, c.TokenStore) &&
		(extendClientUntil.IsZero() || sameInterfaceValue(c.AuthCodeStore, c.ClientStore)) {
		if ex, ok := c.AuthCodeStore.(AuthCodeExchanger); ok {
			return ex.ExchangeAuthCode(ctx, codeHash, now, newAccess, newRefresh, extendClientUntil)
		}
	}

	clientID := ""
	if newAccess != nil {
		clientID = newAccess.ClientID
	} else if newRefresh != nil {
		clientID = newRefresh.ClientID
	}
	if !extendClientUntil.IsZero() && clientID != "" {
		if err := c.ExtendClientExpiry(ctx, clientID, now, extendClientUntil); err != nil {
			return nil, err
		}
	}
	consumed, err := c.AuthCodeStore.ConsumeAuthCode(ctx, codeHash, now)
	if err != nil {
		return nil, err
	}
	if newAccess != nil {
		if err := c.TokenStore.SaveAccessToken(ctx, newAccess); err != nil {
			return nil, err
		}
	}
	if newRefresh != nil {
		if err := c.TokenStore.SaveRefreshToken(ctx, newRefresh); err != nil {
			return nil, err
		}
	}
	return consumed, nil
}

// RotateRefreshToken delegates atomically when TokenStore implements RefreshTokenRotator
// (extending client expiry beforehand when ClientStore is separate).
func (c *CompositeStore) RotateRefreshToken(
	ctx context.Context,
	tokenHash string,
	now time.Time,
	newAccess *AccessToken,
	newRefresh *RefreshToken,
	extendClientUntil time.Time,
) (*RefreshToken, error) {
	if sameInterfaceValue(c.TokenStore, c.ClientStore) {
		if rot, ok := c.TokenStore.(RefreshTokenRotator); ok {
			return rot.RotateRefreshToken(ctx, tokenHash, now, newAccess, newRefresh, extendClientUntil)
		}
	}

	clientID := ""
	if newAccess != nil {
		clientID = newAccess.ClientID
	} else if newRefresh != nil {
		clientID = newRefresh.ClientID
	}
	if !extendClientUntil.IsZero() && clientID != "" {
		if err := c.ExtendClientExpiry(ctx, clientID, now, extendClientUntil); err != nil {
			return nil, err
		}
	}
	if rot, ok := c.TokenStore.(RefreshTokenRotator); ok {
		return rot.RotateRefreshToken(ctx, tokenHash, now, newAccess, newRefresh, time.Time{})
	}
	consumed, err := c.TokenStore.ConsumeRefreshToken(ctx, tokenHash, now)
	if err != nil {
		return nil, err
	}
	if newAccess != nil {
		if err := c.TokenStore.SaveAccessToken(ctx, newAccess); err != nil {
			return nil, err
		}
	}
	if newRefresh != nil {
		if err := c.TokenStore.SaveRefreshToken(ctx, newRefresh); err != nil {
			return nil, err
		}
	}
	return consumed, nil
}

// PruneExpired prunes any underlying sub-stores that implement PruneExpired.
func (c *CompositeStore) PruneExpired(ctx context.Context, now time.Time) (int64, error) {
	var total int64
	var prunedFallback bool
	pruneSub := func(sub any) error {
		if c.fallback != nil && sameInterfaceValue(sub, c.fallback) {
			if prunedFallback {
				return nil
			}
			prunedFallback = true
		}
		if p, ok := sub.(prunableStore); ok {
			n, err := p.PruneExpired(ctx, now)
			total += n
			if err != nil {
				return err
			}
		}
		return nil
	}
	if err := pruneSub(c.ClientStore); err != nil {
		return total, err
	}
	if err := pruneSub(c.AuthCodeStore); err != nil {
		return total, err
	}
	if err := pruneSub(c.TokenStore); err != nil {
		return total, err
	}
	return total, nil
}

const (
	defaultMemoryPruneThreshold = 256
	defaultMemoryPruneInterval  = 5 * time.Minute
)

// MemoryStore is a thread-safe in-memory Store with capacity-bounded dynamic client
// registrations (DefaultMaxClients) and automatic threshold- and time-based pruning
// of expired codes, tokens, and revoked family markers.
type MemoryStore struct {
	mu              sync.RWMutex
	maxClients      int
	pruneThreshold  int
	pruneInterval   time.Duration
	lastPruned      time.Time
	clients         map[string]*Client
	authCodes       map[string]*AuthCode
	accessTokens    map[string]*AccessToken
	refreshTokens   map[string]*RefreshToken
	revokedFamilies map[string]time.Time
}

// NewMemoryStore creates an initialized MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		maxClients:      DefaultMaxClients,
		pruneThreshold:  defaultMemoryPruneThreshold,
		pruneInterval:   defaultMemoryPruneInterval,
		clients:         make(map[string]*Client),
		authCodes:       make(map[string]*AuthCode),
		accessTokens:    make(map[string]*AccessToken),
		refreshTokens:   make(map[string]*RefreshToken),
		revokedFamilies: make(map[string]time.Time),
	}
}

func cloneClient(c *Client) *Client {
	if c == nil {
		return nil
	}
	cp := *c
	cp.RedirectURIs = slices.Clone(c.RedirectURIs)
	return &cp
}

func cloneCaller(c Caller) Caller {
	cp := c
	cp.Scopes = slices.Clone(c.Scopes)
	return cp
}

func cloneAuthCode(a *AuthCode) *AuthCode {
	if a == nil {
		return nil
	}
	cp := *a
	cp.Caller = cloneCaller(a.Caller)
	return &cp
}

func cloneAccessToken(t *AccessToken) *AccessToken {
	if t == nil {
		return nil
	}
	cp := *t
	cp.Caller = cloneCaller(t.Caller)
	return &cp
}

func cloneRefreshToken(t *RefreshToken) *RefreshToken {
	if t == nil {
		return nil
	}
	cp := *t
	cp.Caller = cloneCaller(t.Caller)
	return &cp
}

func (m *MemoryStore) SaveClient(_ context.Context, client *Client) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.clients[client.ClientID]; !exists && len(m.clients) >= m.maxClients {
		// Evict ONLY expired clients; never evict live registered clients.
		now := client.CreatedAt
		if now.IsZero() {
			now = time.Now().UTC()
		}
		for id, existing := range m.clients {
			if !existing.ExpiresAt.IsZero() && !now.Before(existing.ExpiresAt) {
				delete(m.clients, id)
			}
		}
		if len(m.clients) >= m.maxClients {
			return ErrClientStoreFull
		}
	}

	m.clients[client.ClientID] = cloneClient(client)
	return nil
}

func (m *MemoryStore) GetClient(_ context.Context, clientID string, now time.Time) (*Client, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	c, ok := m.clients[clientID]
	if !ok {
		return nil, ErrNotFound
	}
	if !c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt) {
		return nil, ErrNotFound
	}
	return cloneClient(c), nil
}

func (m *MemoryStore) ExtendClientExpiry(_ context.Context, clientID string, now, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, ok := m.clients[clientID]
	if !ok {
		return ErrNotFound
	}
	if !c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt) {
		return ErrNotFound
	}
	if !c.ExpiresAt.IsZero() && expiresAt.After(c.ExpiresAt) {
		c.ExpiresAt = expiresAt
	}
	return nil
}

func (m *MemoryStore) ExchangeAuthCode(
	_ context.Context,
	codeHash string,
	now time.Time,
	newAccess *AccessToken,
	newRefresh *RefreshToken,
	extendClientUntil time.Time,
) (*AuthCode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, ok := m.authCodes[codeHash]
	if !ok {
		return nil, ErrNotFound
	}
	if !now.Before(c.ExpiresAt) {
		delete(m.authCodes, codeHash)
		return nil, ErrNotFound
	}
	if newAccess != nil && m.isFamilyRevokedLocked(newAccess.FamilyID, newAccess.CreatedAt) {
		return nil, ErrTokenReused
	}
	if newRefresh != nil && m.isFamilyRevokedLocked(newRefresh.FamilyID, newRefresh.CreatedAt) {
		return nil, ErrTokenReused
	}
	var client *Client
	if !extendClientUntil.IsZero() {
		var exists bool
		client, exists = m.clients[c.ClientID]
		if !exists || (!client.ExpiresAt.IsZero() && !now.Before(client.ExpiresAt)) {
			return nil, ErrNotFound
		}
	}

	delete(m.authCodes, codeHash)
	if client != nil && !client.ExpiresAt.IsZero() && extendClientUntil.After(client.ExpiresAt) {
		client.ExpiresAt = extendClientUntil
	}
	if !now.IsZero() {
		m.maybePruneLocked(now)
	}
	if newAccess != nil {
		m.accessTokens[newAccess.TokenHash] = cloneAccessToken(newAccess)
	}
	if newRefresh != nil {
		m.refreshTokens[newRefresh.TokenHash] = cloneRefreshToken(newRefresh)
	}
	return cloneAuthCode(c), nil
}

func (m *MemoryStore) RotateRefreshToken(
	_ context.Context,
	tokenHash string,
	now time.Time,
	newAccess *AccessToken,
	newRefresh *RefreshToken,
	extendClientUntil time.Time,
) (*RefreshToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	t, ok := m.refreshTokens[tokenHash]
	if !ok {
		return nil, ErrNotFound
	}
	if t.Used {
		m.revokeFamilyLocked(t.FamilyID, now)
		return nil, ErrTokenReused
	}
	if t.Revoked || !now.Before(t.ExpiresAt) || m.isFamilyRevokedLocked(t.FamilyID, now) {
		return nil, ErrNotFound
	}
	if newAccess != nil && m.isFamilyRevokedLocked(newAccess.FamilyID, newAccess.CreatedAt) {
		return nil, ErrTokenReused
	}
	if newRefresh != nil && m.isFamilyRevokedLocked(newRefresh.FamilyID, newRefresh.CreatedAt) {
		return nil, ErrTokenReused
	}
	var client *Client
	if !extendClientUntil.IsZero() {
		var exists bool
		client, exists = m.clients[t.ClientID]
		if !exists || (!client.ExpiresAt.IsZero() && !now.Before(client.ExpiresAt)) {
			return nil, ErrNotFound
		}
	}

	t.Used = true
	if client != nil && !client.ExpiresAt.IsZero() && extendClientUntil.After(client.ExpiresAt) {
		client.ExpiresAt = extendClientUntil
	}
	if !now.IsZero() {
		m.maybePruneLocked(now)
	}
	if newAccess != nil {
		m.accessTokens[newAccess.TokenHash] = cloneAccessToken(newAccess)
	}
	if newRefresh != nil {
		m.refreshTokens[newRefresh.TokenHash] = cloneRefreshToken(newRefresh)
	}
	return cloneRefreshToken(t), nil
}

func (m *MemoryStore) SaveAuthCode(_ context.Context, code *AuthCode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !code.CreatedAt.IsZero() {
		m.maybePruneLocked(code.CreatedAt)
	}
	m.authCodes[code.CodeHash] = cloneAuthCode(code)
	return nil
}

func (m *MemoryStore) GetAuthCode(_ context.Context, codeHash string) (*AuthCode, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	c, ok := m.authCodes[codeHash]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneAuthCode(c), nil
}

func (m *MemoryStore) ConsumeAuthCode(_ context.Context, codeHash string, now time.Time) (*AuthCode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, ok := m.authCodes[codeHash]
	if !ok {
		return nil, ErrNotFound
	}
	delete(m.authCodes, codeHash)
	if !now.Before(c.ExpiresAt) {
		return nil, ErrNotFound
	}
	return cloneAuthCode(c), nil
}

func (m *MemoryStore) SaveAccessToken(_ context.Context, token *AccessToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !token.CreatedAt.IsZero() {
		m.maybePruneLocked(token.CreatedAt)
	}
	if m.isFamilyRevokedLocked(token.FamilyID, token.CreatedAt) {
		return ErrTokenReused
	}
	m.accessTokens[token.TokenHash] = cloneAccessToken(token)
	return nil
}

func (m *MemoryStore) GetAccessToken(_ context.Context, tokenHash string, now time.Time) (*AccessToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	t, ok := m.accessTokens[tokenHash]
	if !ok || t.Revoked || !now.Before(t.ExpiresAt) || m.isFamilyRevokedLocked(t.FamilyID, now) {
		return nil, ErrNotFound
	}
	return cloneAccessToken(t), nil
}

func (m *MemoryStore) SaveRefreshToken(_ context.Context, token *RefreshToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !token.CreatedAt.IsZero() {
		m.maybePruneLocked(token.CreatedAt)
	}
	if m.isFamilyRevokedLocked(token.FamilyID, token.CreatedAt) {
		return ErrTokenReused
	}
	m.refreshTokens[token.TokenHash] = cloneRefreshToken(token)
	return nil
}

func (m *MemoryStore) GetRefreshToken(_ context.Context, tokenHash string) (*RefreshToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	t, ok := m.refreshTokens[tokenHash]
	if !ok {
		return nil, ErrNotFound
	}
	cp := cloneRefreshToken(t)
	if m.isFamilyRevokedLocked(cp.FamilyID, time.Time{}) {
		cp.Revoked = true
	}
	return cp, nil
}

func (m *MemoryStore) ConsumeRefreshToken(_ context.Context, tokenHash string, now time.Time) (*RefreshToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	t, ok := m.refreshTokens[tokenHash]
	if !ok {
		return nil, ErrNotFound
	}
	if t.Used {
		// Refresh token reuse detected — revoke entire family immediately per OAuth 2.1.
		m.revokeFamilyLocked(t.FamilyID, now)
		return nil, ErrTokenReused
	}
	if t.Revoked || !now.Before(t.ExpiresAt) || m.isFamilyRevokedLocked(t.FamilyID, now) {
		return nil, ErrNotFound
	}
	t.Used = true
	return cloneRefreshToken(t), nil
}

func (m *MemoryStore) RevokeTokenFamily(_ context.Context, familyID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revokeFamilyLocked(familyID, time.Time{})
	return nil
}

func (m *MemoryStore) isFamilyRevokedLocked(familyID string, now time.Time) bool {
	if familyID == "" || m.revokedFamilies == nil {
		return false
	}
	exp, ok := m.revokedFamilies[familyID]
	if !ok {
		return false
	}
	return exp.IsZero() || now.IsZero() || now.Before(exp)
}

func (m *MemoryStore) revokeFamilyLocked(familyID string, now time.Time) {
	if familyID == "" {
		return
	}
	var retainUntil time.Time
	if !now.IsZero() {
		retainUntil = now.Add(DefaultRefreshTokenTTL)
	}
	for _, at := range m.accessTokens {
		if at.FamilyID == familyID {
			at.Revoked = true
			if at.ExpiresAt.After(retainUntil) {
				retainUntil = at.ExpiresAt
			}
		}
	}
	for _, rt := range m.refreshTokens {
		if rt.FamilyID == familyID {
			rt.Revoked = true
			if rt.ExpiresAt.After(retainUntil) {
				retainUntil = rt.ExpiresAt
			}
		}
	}
	if m.revokedFamilies == nil {
		m.revokedFamilies = make(map[string]time.Time)
	}
	if prev, ok := m.revokedFamilies[familyID]; !ok || retainUntil.IsZero() || (!prev.IsZero() && retainUntil.After(prev)) {
		m.revokedFamilies[familyID] = retainUntil
	}
}

func (m *MemoryStore) PruneExpired(_ context.Context, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pruneExpiredLocked(now), nil
}

func (m *MemoryStore) maybePruneLocked(now time.Time) {
	if m.pruneThreshold < defaultMemoryPruneThreshold {
		m.pruneThreshold = defaultMemoryPruneThreshold
	}
	if m.pruneInterval <= 0 {
		m.pruneInterval = defaultMemoryPruneInterval
	}
	total := len(m.authCodes) + len(m.accessTokens) + len(m.refreshTokens) + len(m.revokedFamilies)
	if total == 0 {
		if m.lastPruned.IsZero() && !now.IsZero() {
			m.lastPruned = now
		}
		return
	}
	if m.lastPruned.IsZero() && !now.IsZero() {
		m.lastPruned = now
	}
	timeDue := !now.IsZero() && !m.lastPruned.IsZero() && now.Sub(m.lastPruned) >= m.pruneInterval
	if total < m.pruneThreshold && !timeDue {
		return
	}
	m.pruneExpiredLocked(now)
}

func (m *MemoryStore) pruneExpiredLocked(now time.Time) int64 {
	var pruned int64
	for id, c := range m.clients {
		if !c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt) {
			delete(m.clients, id)
			pruned++
		}
	}
	for hash, c := range m.authCodes {
		if !now.Before(c.ExpiresAt) {
			delete(m.authCodes, hash)
			pruned++
		}
	}
	for hash, t := range m.accessTokens {
		if t.Revoked || !now.Before(t.ExpiresAt) {
			delete(m.accessTokens, hash)
			pruned++
		}
	}
	for hash, t := range m.refreshTokens {
		if !now.Before(t.ExpiresAt) {
			delete(m.refreshTokens, hash)
			pruned++
		}
	}
	for fam, exp := range m.revokedFamilies {
		if !exp.IsZero() && !now.Before(exp) {
			delete(m.revokedFamilies, fam)
			pruned++
		}
	}
	after := len(m.authCodes) + len(m.accessTokens) + len(m.refreshTokens) + len(m.revokedFamilies)
	m.pruneThreshold = max(defaultMemoryPruneThreshold, after*2)
	if !now.IsZero() {
		m.lastPruned = now
	}
	return pruned
}
