package mcpoauth

import (
	"context"
	"slices"
	"sync"
	"time"
)

// Store defines the persistence contract for OAuth 2.1 clients, authorization codes,
// access tokens, and rotating refresh tokens.
type Store interface {
	SaveClient(ctx context.Context, client *Client) error
	GetClient(ctx context.Context, clientID string, now time.Time) (*Client, error)

	SaveAuthCode(ctx context.Context, code *AuthCode) error
	GetAuthCode(ctx context.Context, codeHash string) (*AuthCode, error)
	// ConsumeAuthCode atomically deletes and returns an unexpired authorization code.
	// Returns ErrNotFound if missing, expired, or already consumed.
	ConsumeAuthCode(ctx context.Context, codeHash string, now time.Time) (*AuthCode, error)

	SaveAccessToken(ctx context.Context, token *AccessToken) error
	GetAccessToken(ctx context.Context, tokenHash string, now time.Time) (*AccessToken, error)

	SaveRefreshToken(ctx context.Context, token *RefreshToken) error
	GetRefreshToken(ctx context.Context, tokenHash string) (*RefreshToken, error)
	// ConsumeRefreshToken atomically marks a valid refresh token as used.
	// Returns ErrTokenReused (and revokes the entire token family) if already used.
	// Returns ErrNotFound if missing, revoked, or expired.
	ConsumeRefreshToken(ctx context.Context, tokenHash string, now time.Time) (*RefreshToken, error)

	RevokeTokenFamily(ctx context.Context, familyID string) error
	PruneExpired(ctx context.Context, now time.Time) (int64, error)
}

const defaultMemoryPruneThreshold = 256

// MemoryStore is a thread-safe, memory-bounded in-memory Store.
type MemoryStore struct {
	mu              sync.RWMutex
	maxClients      int
	pruneThreshold  int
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
	total := len(m.authCodes) + len(m.accessTokens) + len(m.refreshTokens) + len(m.revokedFamilies)
	if total < m.pruneThreshold {
		return
	}
	m.pruneExpiredLocked(now)
	after := len(m.authCodes) + len(m.accessTokens) + len(m.refreshTokens) + len(m.revokedFamilies)
	m.pruneThreshold = max(defaultMemoryPruneThreshold, after*2)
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
	return pruned
}
