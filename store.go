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

// MemoryStore is a thread-safe, memory-bounded in-memory Store.
type MemoryStore struct {
	mu            sync.RWMutex
	maxClients    int
	clients       map[string]*Client
	authCodes     map[string]*AuthCode
	accessTokens  map[string]*AccessToken
	refreshTokens map[string]*RefreshToken
}

// NewMemoryStore creates an initialized MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		maxClients:    DefaultMaxClients,
		clients:       make(map[string]*Client),
		authCodes:     make(map[string]*AuthCode),
		accessTokens:  make(map[string]*AccessToken),
		refreshTokens: make(map[string]*RefreshToken),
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

	if len(m.clients) >= m.maxClients {
		// Evict expired clients first, then oldest if still full.
		now := client.CreatedAt
		for id, existing := range m.clients {
			if !existing.ExpiresAt.IsZero() && !now.Before(existing.ExpiresAt) {
				delete(m.clients, id)
			}
		}
		if len(m.clients) >= m.maxClients {
			var oldestID string
			var oldestTime time.Time
			first := true
			for id, existing := range m.clients {
				if first || existing.CreatedAt.Before(oldestTime) {
					oldestID = id
					oldestTime = existing.CreatedAt
					first = false
				}
			}
			if oldestID != "" {
				delete(m.clients, oldestID)
			}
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
	m.accessTokens[token.TokenHash] = cloneAccessToken(token)
	return nil
}

func (m *MemoryStore) GetAccessToken(_ context.Context, tokenHash string, now time.Time) (*AccessToken, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	t, ok := m.accessTokens[tokenHash]
	if !ok || t.Revoked || !now.Before(t.ExpiresAt) {
		return nil, ErrNotFound
	}
	return cloneAccessToken(t), nil
}

func (m *MemoryStore) SaveRefreshToken(_ context.Context, token *RefreshToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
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
	return cloneRefreshToken(t), nil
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
		m.revokeFamilyLocked(t.FamilyID)
		return nil, ErrTokenReused
	}
	if t.Revoked || !now.Before(t.ExpiresAt) {
		return nil, ErrNotFound
	}
	t.Used = true
	return cloneRefreshToken(t), nil
}

func (m *MemoryStore) RevokeTokenFamily(_ context.Context, familyID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.revokeFamilyLocked(familyID)
	return nil
}

func (m *MemoryStore) revokeFamilyLocked(familyID string) {
	if familyID == "" {
		return
	}
	for _, at := range m.accessTokens {
		if at.FamilyID == familyID {
			at.Revoked = true
		}
	}
	for _, rt := range m.refreshTokens {
		if rt.FamilyID == familyID {
			rt.Revoked = true
		}
	}
}

func (m *MemoryStore) PruneExpired(_ context.Context, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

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
	return pruned, nil
}
