package mcpoauth_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/crypt"

	"github.com/kitze/laravel-go-mcp-oauth"
)

// faultInjectStore wraps MemoryStore to inject persistence failures on specific
// atomic or non-atomic operations while preserving MemoryStore's transactional rollback.
type faultInjectStore struct {
	*mcpoauth.MemoryStore
	mu                     sync.Mutex
	failGetClientAfter     int // >0 fails on Nth GetClient call
	getClientCalls         int
	getClientErr           error
	failSaveClientErr      error
	failExtendClientErr    error
	failSaveAuthCodeErr    error
	failExchangeAuthErr    error
	failRotateRefreshErr   error
	failSaveAccessErr      error
	failSaveRefreshErr     error
	disableAtomicExchanger bool
	disableAtomicRotator   bool
}

func newFaultInjectStore() *faultInjectStore {
	return &faultInjectStore{MemoryStore: mcpoauth.NewMemoryStore()}
}

func (f *faultInjectStore) GetClient(ctx context.Context, clientID string, now time.Time) (*mcpoauth.Client, error) {
	f.mu.Lock()
	f.getClientCalls++
	callNum := f.getClientCalls
	failAfter := f.failGetClientAfter
	err := f.getClientErr
	f.mu.Unlock()
	if err != nil && (failAfter == 0 || callNum >= failAfter) {
		return nil, err
	}
	return f.MemoryStore.GetClient(ctx, clientID, now)
}

func (f *faultInjectStore) SaveClient(ctx context.Context, client *mcpoauth.Client) error {
	f.mu.Lock()
	err := f.failSaveClientErr
	f.mu.Unlock()
	if err != nil {
		return err
	}
	return f.MemoryStore.SaveClient(ctx, client)
}

func (f *faultInjectStore) ExtendClientExpiry(ctx context.Context, clientID string, now, expiresAt time.Time) error {
	f.mu.Lock()
	err := f.failExtendClientErr
	f.mu.Unlock()
	if err != nil {
		return err
	}
	return f.MemoryStore.ExtendClientExpiry(ctx, clientID, now, expiresAt)
}

func (f *faultInjectStore) SaveAuthCode(ctx context.Context, code *mcpoauth.AuthCode) error {
	f.mu.Lock()
	err := f.failSaveAuthCodeErr
	f.mu.Unlock()
	if err != nil {
		return err
	}
	return f.MemoryStore.SaveAuthCode(ctx, code)
}

func (f *faultInjectStore) ExchangeAuthCode(
	ctx context.Context,
	codeHash string,
	now time.Time,
	newAccess *mcpoauth.AccessToken,
	newRefresh *mcpoauth.RefreshToken,
	extendClientUntil time.Time,
) (*mcpoauth.AuthCode, error) {
	f.mu.Lock()
	err := f.failExchangeAuthErr
	accessErr := f.failSaveAccessErr
	refreshErr := f.failSaveRefreshErr
	extendErr := f.failExtendClientErr
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if accessErr != nil {
		return nil, accessErr
	}
	if refreshErr != nil {
		return nil, refreshErr
	}
	if !extendClientUntil.IsZero() && extendErr != nil {
		return nil, extendErr
	}
	return f.MemoryStore.ExchangeAuthCode(ctx, codeHash, now, newAccess, newRefresh, extendClientUntil)
}

func (f *faultInjectStore) RotateRefreshToken(
	ctx context.Context,
	tokenHash string,
	now time.Time,
	newAccess *mcpoauth.AccessToken,
	newRefresh *mcpoauth.RefreshToken,
	extendClientUntil time.Time,
) (*mcpoauth.RefreshToken, error) {
	f.mu.Lock()
	err := f.failRotateRefreshErr
	accessErr := f.failSaveAccessErr
	refreshErr := f.failSaveRefreshErr
	extendErr := f.failExtendClientErr
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if accessErr != nil {
		return nil, accessErr
	}
	if refreshErr != nil {
		return nil, refreshErr
	}
	if !extendClientUntil.IsZero() && extendErr != nil {
		return nil, extendErr
	}
	return f.MemoryStore.RotateRefreshToken(ctx, tokenHash, now, newAccess, newRefresh, extendClientUntil)
}

// nonAtomicStore implements only the base mcpoauth.Store interface (no optional
// AuthCodeExchanger / RefreshTokenRotator / ClientExpiryExtender) to test fallback paths.
type nonAtomicStore struct {
	inner              *mcpoauth.MemoryStore
	mu                 sync.Mutex
	getClientCalls     int
	failGetClientAfter int
	getClientErr       error
	saveClientErr      error
	saveAuthCodeErr    error
}

func (s *nonAtomicStore) SaveClient(ctx context.Context, client *mcpoauth.Client) error {
	s.mu.Lock()
	err := s.saveClientErr
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.inner.SaveClient(ctx, client)
}

func (s *nonAtomicStore) GetClient(ctx context.Context, clientID string, now time.Time) (*mcpoauth.Client, error) {
	s.mu.Lock()
	s.getClientCalls++
	n := s.getClientCalls
	after := s.failGetClientAfter
	err := s.getClientErr
	s.mu.Unlock()
	if err != nil && (after == 0 || n >= after) {
		return nil, err
	}
	return s.inner.GetClient(ctx, clientID, now)
}

func (s *nonAtomicStore) SaveAuthCode(ctx context.Context, code *mcpoauth.AuthCode) error {
	s.mu.Lock()
	err := s.saveAuthCodeErr
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return s.inner.SaveAuthCode(ctx, code)
}

func (s *nonAtomicStore) GetAuthCode(ctx context.Context, codeHash string) (*mcpoauth.AuthCode, error) {
	return s.inner.GetAuthCode(ctx, codeHash)
}

func (s *nonAtomicStore) ConsumeAuthCode(ctx context.Context, codeHash string, now time.Time) (*mcpoauth.AuthCode, error) {
	return s.inner.ConsumeAuthCode(ctx, codeHash, now)
}

func (s *nonAtomicStore) SaveAccessToken(ctx context.Context, token *mcpoauth.AccessToken) error {
	return s.inner.SaveAccessToken(ctx, token)
}

func (s *nonAtomicStore) GetAccessToken(ctx context.Context, tokenHash string, now time.Time) (*mcpoauth.AccessToken, error) {
	return s.inner.GetAccessToken(ctx, tokenHash, now)
}

func (s *nonAtomicStore) SaveRefreshToken(ctx context.Context, token *mcpoauth.RefreshToken) error {
	return s.inner.SaveRefreshToken(ctx, token)
}

func (s *nonAtomicStore) GetRefreshToken(ctx context.Context, tokenHash string) (*mcpoauth.RefreshToken, error) {
	return s.inner.GetRefreshToken(ctx, tokenHash)
}

func (s *nonAtomicStore) ConsumeRefreshToken(ctx context.Context, tokenHash string, now time.Time) (*mcpoauth.RefreshToken, error) {
	return s.inner.ConsumeRefreshToken(ctx, tokenHash, now)
}

func (s *nonAtomicStore) RevokeTokenFamily(ctx context.Context, familyID string) error {
	return s.inner.RevokeTokenFamily(ctx, familyID)
}

func (s *nonAtomicStore) PruneExpired(ctx context.Context, now time.Time) (int64, error) {
	return s.inner.PruneExpired(ctx, now)
}

// 1 & 2: Atomic auth-code exchange + atomic refresh rotation + concurrent single-use guarantee.
func TestAtomicAuthCodeExchangeAndRefreshRotationFaultInjection(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	store := newFaultInjectStore()
	srv := mcpoauth.New(func(cfg *mcpoauth.Config) {
		cfg.Now = func() time.Time { return now }
		cfg.Store = store
	})
	registerTestTools(srv)
	app := newTestApp(t, srv, nil)

	regRec, regBody := postJSON(t, app, "/oauth/register", map[string]any{
		"redirect_uris": []string{"http://127.0.0.1:45555/cb"},
	}, nil)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register status=%d body=%s", regRec.Code, regRec.Body.String())
	}
	clientID := regBody["client_id"].(string)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := mcpoauth.SHA256Base64URL(verifier)
	authRec, _ := postForm(t, app, "/oauth/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://127.0.0.1:45555/cb"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"scope":                 {"demo:read"},
		"api_key":               {"ro_key_123"},
	}, nil)
	if authRec.Code != http.StatusSeeOther {
		t.Fatalf("authorize status=%d", authRec.Code)
	}
	loc, _ := url.Parse(authRec.Header().Get("Location"))
	code := loc.Query().Get("code")

	// Inject transient failures during auth-code exchange (access-token, refresh-token, client-expiry).
	for _, tc := range []struct {
		name string
		set  func()
	}{
		{"access_token_write_failure", func() { store.failSaveAccessErr = errors.New("db access write failed") }},
		{"refresh_token_write_failure", func() { store.failSaveRefreshErr = errors.New("db refresh write failed") }},
		{"client_expiry_write_failure", func() { store.failExtendClientErr = errors.New("db client extend failed") }},
	} {
		store.mu.Lock()
		store.failSaveAccessErr = nil
		store.failSaveRefreshErr = nil
		store.failExtendClientErr = nil
		tc.set()
		store.mu.Unlock()

		failRec, _ := postForm(t, app, "/oauth/token", url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {clientID},
			"code":          {code},
			"redirect_uri":  {"http://127.0.0.1:45555/cb"},
			"code_verifier": {verifier},
		}, nil)
		if failRec.Code != http.StatusInternalServerError {
			t.Fatalf("%s: expected 500, got %d body=%s", tc.name, failRec.Code, failRec.Body.String())
		}
		// Auth code must STILL exist unconsumed so caller can retry!
		if _, err := store.GetAuthCode(context.Background(), mcpoauth.HashToken("auth-code", code)); err != nil {
			t.Fatalf("%s: auth code was lost after failed exchange: %v", tc.name, err)
		}
	}

	// Clear faults: retry succeeds!
	store.mu.Lock()
	store.failSaveAccessErr = nil
	store.failSaveRefreshErr = nil
	store.failExtendClientErr = nil
	store.mu.Unlock()

	okRec, okBody := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:45555/cb"},
		"code_verifier": {verifier},
	}, nil)
	if okRec.Code != http.StatusOK {
		t.Fatalf("retry auth code exchange failed: status=%d body=%s", okRec.Code, okRec.Body.String())
	}
	refreshTok := okBody["refresh_token"].(string)

	// Inject transient failures during refresh rotation — original refresh token must remain intact!
	for _, tc := range []struct {
		name string
		set  func()
	}{
		{"access_token_write_failure", func() { store.failSaveAccessErr = errors.New("db access write failed") }},
		{"refresh_token_write_failure", func() { store.failSaveRefreshErr = errors.New("db refresh write failed") }},
		{"client_expiry_write_failure", func() { store.failExtendClientErr = errors.New("db client extend failed") }},
	} {
		store.mu.Lock()
		store.failSaveAccessErr = nil
		store.failSaveRefreshErr = nil
		store.failExtendClientErr = nil
		tc.set()
		store.mu.Unlock()

		failRec, _ := postForm(t, app, "/oauth/token", url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {clientID},
			"refresh_token": {refreshTok},
		}, nil)
		if failRec.Code != http.StatusInternalServerError {
			t.Fatalf("refresh %s: expected 500, got %d body=%s", tc.name, failRec.Code, failRec.Body.String())
		}
		rt, err := store.GetRefreshToken(context.Background(), mcpoauth.HashToken("refresh-token", refreshTok))
		if err != nil || rt.Used || rt.Revoked {
			t.Fatalf("refresh %s: original refresh token corrupted: rt=%+v err=%v", tc.name, rt, err)
		}
	}

	// Clear faults: retry refresh succeeds without triggering reuse revocation!
	store.mu.Lock()
	store.failSaveAccessErr = nil
	store.failSaveRefreshErr = nil
	store.failExtendClientErr = nil
	store.mu.Unlock()

	rotRec, rotBody := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {refreshTok},
	}, nil)
	if rotRec.Code != http.StatusOK || rotBody["access_token"] == "" || rotBody["refresh_token"] == "" {
		t.Fatalf("retry refresh failed: status=%d body=%s", rotRec.Code, rotRec.Body.String())
	}

	// Concurrent auth-code exchange: exactly ONE goroutine commits!
	code2, _, err := srv.IssueAuthCode(context.Background(), mcpoauth.IssueCodeInput{
		Issuer:        "https://api.example.test",
		ClientID:      clientID,
		RedirectURI:   "http://127.0.0.1:45555/cb",
		CodeChallenge: challenge,
		Scope:         "demo:read",
		Caller:        mcpoauth.Caller{UserID: "u1", Scopes: []string{"demo:read"}},
	})
	if err != nil {
		t.Fatalf("IssueAuthCode: %v", err)
	}
	const workers = 8
	var okCount, errCount atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			rec, _ := postForm(t, app, "/oauth/token", url.Values{
				"grant_type":    {"authorization_code"},
				"client_id":     {clientID},
				"code":          {code2},
				"redirect_uri":  {"http://127.0.0.1:45555/cb"},
				"code_verifier": {verifier},
			}, nil)
			if rec.Code == http.StatusOK {
				okCount.Add(1)
			} else if rec.Code == http.StatusBadRequest {
				errCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if okCount.Load() != 1 || errCount.Load() != workers-1 {
		t.Fatalf("concurrent exchange: ok=%d err=%d, want 1 and %d", okCount.Load(), errCount.Load(), workers-1)
	}
}

// 3: Client lifetime extension preserves BetterAuth application metadata and secret intact.
func TestBetterAuthClientLifetimeExtensionPreservesMetadata(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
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

	repo := newMockBetterAuthRepo()
	rawSecret := "ba_rich_secret_value"
	origCreated := now.Add(-24 * time.Hour)
	origExpires := now.Add(2 * time.Hour)

	_ = repo.SaveApplication(context.Background(), &mcpoauth.BetterAuthApplication{
		ID:                      "app-row-99",
		ClientID:                "ba_rich_client",
		ClientSecret:            mcpoauth.BetterAuthTokenHash(rawSecret),
		Name:                    "Claude Desktop",
		RedirectURLs:            []string{"https://claude.ai/api/mcp/auth_callback"},
		Type:                    "web",
		TokenEndpointAuthMethod: "client_secret_basic",
		UserID:                  "owner-7",
		CreatedAt:               origCreated,
		ExpiresAt:               origExpires,
	})

	baStore := mcpoauth.NewBetterAuthStore(mcpoauth.BetterAuthStoreConfig{
		Clients:              repo,
		Tokens:               repo,
		Consents:             repo,
		RecordConsentOnGrant: true,
		Now:                  clock,
	})
	srv := mcpoauth.New(func(cfg *mcpoauth.Config) {
		cfg.Now = clock
		cfg.Store = baStore
		cfg.ClientTTL = 24 * time.Hour
		cfg.RefreshTokenTTL = 7 * 24 * time.Hour
	})
	registerTestTools(srv)
	app := newTestApp(t, srv, nil)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := mcpoauth.SHA256Base64URL(verifier)
	code, _, err := srv.IssueAuthCode(context.Background(), mcpoauth.IssueCodeInput{
		Issuer:        "https://api.example.test",
		ClientID:      "ba_rich_client",
		RedirectURI:   "https://claude.ai/api/mcp/auth_callback",
		CodeChallenge: challenge,
		Scope:         "demo:read",
		Caller:        mcpoauth.Caller{UserID: "owner-7", Scopes: []string{"demo:read"}},
	})
	if err != nil {
		t.Fatalf("IssueAuthCode: %v", err)
	}

	basicHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte("ba_rich_client:"+rawSecret))
	tokRec, tokBody := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://claude.ai/api/mcp/auth_callback"},
		"code_verifier": {verifier},
	}, map[string]string{"Authorization": basicHdr})
	if tokRec.Code != http.StatusOK {
		t.Fatalf("token exchange failed: status=%d body=%s", tokRec.Code, tokRec.Body.String())
	}
	refreshTok := tokBody["refresh_token"].(string)

	// Verify ONLY ExpiresAt changed on the BetterAuthApplication row!
	updated, err := repo.FindApplication(context.Background(), "ba_rich_client")
	if err != nil {
		t.Fatalf("FindApplication: %v", err)
	}
	if updated.ID != "app-row-99" ||
		updated.Name != "Claude Desktop" ||
		updated.UserID != "owner-7" ||
		updated.Type != "web" ||
		updated.ClientSecret != mcpoauth.BetterAuthTokenHash(rawSecret) ||
		updated.ClientSecretHash != "" ||
		!updated.CreatedAt.Equal(origCreated) {
		t.Fatalf("BetterAuthApplication metadata corrupted: %+v", updated)
	}
	if !updated.ExpiresAt.After(origExpires) {
		t.Fatalf("expected ExpiresAt to be extended beyond %v, got %v", origExpires, updated.ExpiresAt)
	}

	// Advance clock past original client expiry and verify refresh STILL works using the original secret!
	advance(3 * time.Hour)
	rotRec, _ := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshTok},
	}, map[string]string{"Authorization": basicHdr})
	if rotRec.Code != http.StatusOK {
		t.Fatalf("refresh after original expiry failed: status=%d body=%s", rotRec.Code, rotRec.Body.String())
	}
}

// 4: Transactional BetterAuth access-token + consent persistence rolls back on consent failure.
type transactionalBetterAuthRepo struct {
	*mockBetterAuthRepo
	failConsentErr error
}

func (r *transactionalBetterAuthRepo) SaveAccessTokenWithConsent(
	ctx context.Context,
	token *mcpoauth.BetterAuthAccessToken,
	consent *mcpoauth.BetterAuthConsent,
) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if token.FamilyID != "" && r.revoked[token.FamilyID] {
		return mcpoauth.ErrTokenReused
	}
	// Simulate writing token first inside a transaction, then failing on consent write and rolling back.
	prevAccess := r.access[token.AccessToken]
	cpTok := *token
	cpTok.Scopes = slices.Clone(token.Scopes)
	r.access[cpTok.AccessToken] = &cpTok

	if r.failConsentErr != nil {
		// Roll back partial token write!
		if prevAccess == nil {
			delete(r.access, cpTok.AccessToken)
		} else {
			r.access[cpTok.AccessToken] = prevAccess
		}
		return r.failConsentErr
	}
	if consent != nil {
		cpConsent := *consent
		cpConsent.Scopes = slices.Clone(consent.Scopes)
		r.consents[consent.UserID+"|"+consent.ClientID] = &cpConsent
	}
	return nil
}

func (r *transactionalBetterAuthRepo) DeleteAccessToken(_ context.Context, tokenLookup string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.access, tokenLookup)
	return nil
}

type failingConsentStore struct {
	err error
}

func (f failingConsentStore) FindConsent(context.Context, string, string) (*mcpoauth.BetterAuthConsent, error) {
	return nil, mcpoauth.ErrNotFound
}

func (f failingConsentStore) SaveConsent(context.Context, *mcpoauth.BetterAuthConsent) error {
	return f.err
}

func TestBetterAuthAccessTokenAndConsentAtomicity(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)

	// 1. Transactional repository rolls back access-token write when consent write fails.
	txRepo := &transactionalBetterAuthRepo{
		mockBetterAuthRepo: newMockBetterAuthRepo(),
		failConsentErr:     errors.New("consent constraint failure"),
	}
	adapter := mcpoauth.NewBetterAuthTokenAdapter(mcpoauth.BetterAuthTokenAdapterConfig{
		Tokens:               txRepo,
		Consents:             txRepo,
		RecordConsentOnGrant: true,
	})
	tok := &mcpoauth.AccessToken{
		TokenHash: "hash-tx-1",
		FamilyID:  "fam-1",
		ClientID:  "c1",
		Scope:     "demo:read",
		Caller:    mcpoauth.Caller{UserID: "u1"},
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}
	if err := adapter.SaveAccessToken(context.Background(), tok); err == nil {
		t.Fatal("expected error when consent write fails")
	}
	if _, err := txRepo.FindAccessToken(context.Background(), "hash-tx-1"); !errors.Is(err, mcpoauth.ErrNotFound) {
		t.Fatalf("expected rolled-back access token not to exist, got err=%v", err)
	}
	if _, err := txRepo.FindConsent(context.Background(), "u1", "c1"); !errors.Is(err, mcpoauth.ErrNotFound) {
		t.Fatalf("expected no partial consent record, got err=%v", err)
	}

	// 2. Separate failing consent store triggers compensating DeleteAccessToken cleanup.
	sepRepo := &transactionalBetterAuthRepo{mockBetterAuthRepo: newMockBetterAuthRepo()}
	sepAdapter := mcpoauth.NewBetterAuthTokenAdapter(mcpoauth.BetterAuthTokenAdapterConfig{
		Tokens:               sepRepo,
		Consents:             failingConsentStore{err: errors.New("separate consent DB down")},
		RecordConsentOnGrant: true,
	})
	tok2 := &mcpoauth.AccessToken{
		TokenHash: "hash-sep-1",
		FamilyID:  "fam-2",
		ClientID:  "c1",
		Scope:     "demo:read",
		Caller:    mcpoauth.Caller{UserID: "u1"},
		CreatedAt: now,
		ExpiresAt: now.Add(time.Hour),
	}
	if err := sepAdapter.SaveAccessToken(context.Background(), tok2); err == nil {
		t.Fatal("expected error when separate consent store fails")
	}
	if _, err := sepRepo.FindAccessToken(context.Background(), "hash-sep-1"); !errors.Is(err, mcpoauth.ErrNotFound) {
		t.Fatalf("expected compensating delete to remove partial access token, got err=%v", err)
	}
}

// 5: Client lifetime-extension lookup and update failures are never silently discarded.
func TestClientLifetimeExtensionFailuresArePropagated(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	// Non-atomic store with expiring client (expires in 10m) vs RefreshTokenTTL (7d).
	store := &nonAtomicStore{inner: mcpoauth.NewMemoryStore()}
	srv := mcpoauth.New(func(cfg *mcpoauth.Config) {
		cfg.Now = clock
		cfg.Store = store
		cfg.ClientTTL = 10 * time.Minute
		cfg.RefreshTokenTTL = 7 * 24 * time.Hour
	})
	registerTestTools(srv)
	app := newTestApp(t, srv, nil)

	regRec, regBody := postJSON(t, app, "/oauth/register", map[string]any{
		"redirect_uris": []string{"http://127.0.0.1:45556/cb"},
	}, nil)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register failed: %d", regRec.Code)
	}
	clientID := regBody["client_id"].(string)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := mcpoauth.SHA256Base64URL(verifier)
	code, _, err := srv.IssueAuthCode(context.Background(), mcpoauth.IssueCodeInput{
		Issuer:        "https://api.example.test",
		ClientID:      clientID,
		RedirectURI:   "http://127.0.0.1:45556/cb",
		CodeChallenge: challenge,
		Scope:         "demo:read",
		Caller:        mcpoauth.Caller{UserID: "u1", Scopes: []string{"demo:read"}},
	})
	if err != nil {
		t.Fatalf("IssueAuthCode: %v", err)
	}

	// 1. SaveClient failure during extension fails token issuance with 500 and preserves code.
	store.mu.Lock()
	store.saveClientErr = errors.New("client update write timeout")
	store.mu.Unlock()

	rec1, _ := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:45556/cb"},
		"code_verifier": {verifier},
	}, nil)
	if rec1.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when SaveClient fails during extension, got %d body=%s", rec1.Code, rec1.Body.String())
	}

	// 2. GetClient failure on the extension lookup (2nd GetClient call in exchange) fails with 500.
	store.mu.Lock()
	store.saveClientErr = nil
	store.getClientCalls = 0
	store.failGetClientAfter = 2
	store.getClientErr = errors.New("client lookup db down")
	store.mu.Unlock()

	rec2, _ := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:45556/cb"},
		"code_verifier": {verifier},
	}, nil)
	if rec2.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 when GetClient fails during extension, got %d body=%s", rec2.Code, rec2.Body.String())
	}

	// 3. Once DB recovers, exchange succeeds and client survives past original 10m expiry!
	store.mu.Lock()
	store.getClientErr = nil
	store.failGetClientAfter = 0
	store.mu.Unlock()

	rec3, body3 := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:45556/cb"},
		"code_verifier": {verifier},
	}, nil)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 after DB recovery, got %d body=%s", rec3.Code, rec3.Body.String())
	}

	mu.Lock()
	now = now.Add(20 * time.Minute)
	mu.Unlock()

	rec4, _ := postForm(t, app, "/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {body3["refresh_token"].(string)},
	}, nil)
	if rec4.Code != http.StatusOK {
		t.Fatalf("expected refresh to succeed beyond original client expiry, got %d body=%s", rec4.Code, rec4.Body.String())
	}
}

// 6 & 7: DB outages in GetClient (500 vs 401) and SaveAuthCode (500 vs 400).
func TestOperationalDatabaseErrorsReturn500Not401Or400(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	store := newFaultInjectStore()
	srv := mcpoauth.New(func(cfg *mcpoauth.Config) {
		cfg.Now = func() time.Time { return now }
		cfg.Store = store
	})
	registerTestTools(srv)
	app := newTestApp(t, srv, nil)

	regRec, regBody := postJSON(t, app, "/oauth/register", map[string]any{
		"redirect_uris": []string{"http://127.0.0.1:45557/cb"},
	}, nil)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register failed: %d", regRec.Code)
	}
	clientID := regBody["client_id"].(string)
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := mcpoauth.SHA256Base64URL(verifier)

	// 1. SaveAuthCode DB failure on POST /oauth/authorize -> HTTP 500 (not 400).
	store.mu.Lock()
	store.failSaveAuthCodeErr = errors.New("postgres connection reset")
	store.mu.Unlock()

	authFailRec, _ := postForm(t, app, "/oauth/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://127.0.0.1:45557/cb"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"scope":                 {"demo:read"},
		"api_key":               {"ro_key_123"},
	}, nil)
	if authFailRec.Code != http.StatusInternalServerError {
		t.Fatalf("SaveAuthCode DB error: expected 500, got %d body=%s", authFailRec.Code, authFailRec.Body.String())
	}

	// Clear SaveAuthCode fault and issue a real code.
	store.mu.Lock()
	store.failSaveAuthCodeErr = nil
	store.mu.Unlock()

	code, _, err := srv.IssueAuthCode(context.Background(), mcpoauth.IssueCodeInput{
		Issuer:        "https://api.example.test",
		ClientID:      clientID,
		RedirectURI:   "http://127.0.0.1:45557/cb",
		CodeChallenge: challenge,
		Scope:         "demo:read",
		Caller:        mcpoauth.Caller{UserID: "u1", Scopes: []string{"demo:read"}},
	})
	if err != nil {
		t.Fatalf("IssueAuthCode: %v", err)
	}

	// 2. GetClient errors during token client authentication:
	//    - ErrNotFound -> 401 invalid_client
	//    - context.DeadlineExceeded -> 500
	//    - generic DB error -> 500
	for _, tc := range []struct {
		name     string
		err      error
		wantCode int
	}{
		{"not_found", mcpoauth.ErrNotFound, http.StatusUnauthorized},
		{"deadline_exceeded", context.DeadlineExceeded, http.StatusInternalServerError},
		{"db_error", errors.New("connection pool exhausted"), http.StatusInternalServerError},
	} {
		store.mu.Lock()
		store.getClientErr = tc.err
		store.mu.Unlock()

		rec, _ := postForm(t, app, "/oauth/token", url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {clientID},
			"code":          {code},
			"redirect_uri":  {"http://127.0.0.1:45557/cb"},
			"code_verifier": {verifier},
		}, nil)
		if rec.Code != tc.wantCode {
			t.Fatalf("GetClient(%s): expected %d, got %d body=%s", tc.name, tc.wantCode, rec.Code, rec.Body.String())
		}
	}
}

// 8: Tool schema deep-cloning, immutability, rejection of unsupported values, and race safety.
func TestToolSchemaDeepCloningAndConcurrentSafety(t *testing.T) {
	t.Parallel()

	srv := mcpoauth.New()
	origSchema := map[string]any{
		"type":     "object",
		"required": []string{"title"},
		"properties": map[string]any{
			"title": map[string]any{
				"type": "string",
				"enum": []any{"a", "b"},
			},
		},
	}
	srv.RegisterTool(mcpoauth.Tool{
		Name:        "create_note",
		Description: "Create note",
		InputSchema: origSchema,
	}, func(_ context.Context, _ mcpoauth.Caller, _ json.RawMessage) (any, error) {
		return map[string]any{"ok": true}, nil
	})

	// Mutate caller's original schema after registration.
	origSchema["type"] = "mutated"
	origSchema["required"].([]string)[0] = "hacked"
	origSchema["properties"].(map[string]any)["title"].(map[string]any)["enum"].([]any)[0] = "hacked"

	// Mutate snapshot returned by Tools().
	snap := srv.Tools()
	if len(snap) != 1 {
		t.Fatalf("expected 1 tool, got %d", len(snap))
	}
	if snap[0].InputSchema["type"] != "object" {
		t.Fatalf("caller mutation leaked into registered tool: %v", snap[0].InputSchema)
	}
	snap[0].InputSchema["type"] = "snap-mutated"
	snap[0].InputSchema["properties"].(map[string]any)["title"].(map[string]any)["type"] = "number"

	// Fresh snapshot must still be untouched.
	fresh := srv.Tools()
	props := fresh[0].InputSchema["properties"].(map[string]any)["title"].(map[string]any)
	if fresh[0].InputSchema["type"] != "object" || props["type"] != "string" || props["enum"].([]any)[0] != "a" {
		t.Fatalf("snapshot mutation leaked into server: %#v", fresh[0].InputSchema)
	}

	// Unsupported schema values (func, NaN) must be rejected during registration.
	for _, bad := range []map[string]any{
		{"fn": func() {}},
		{"nan": math.NaN()},
	} {
		panicked := false
		func() {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			srv.RegisterTool(mcpoauth.Tool{Name: "bad_tool", InputSchema: bad}, nil)
		}()
		if !panicked {
			t.Fatalf("expected RegisterTool to reject invalid schema %#v", bad)
		}
	}

	// Concurrent Tools() mutations + MCP tools/list serialization under -race.
	srv.SetKeyVerifier(func(_ context.Context, rawKey string) (*mcpoauth.Caller, error) {
		if rawKey == "k" {
			return &mcpoauth.Caller{UserID: "u1", Scopes: []string{"demo:read"}}, nil
		}
		return nil, nil
	})
	app := newTestApp(t, srv, nil)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for range 20 {
				ts := srv.Tools()
				ts[0].InputSchema["injected"] = "mutated"
				ts[0].InputSchema["properties"].(map[string]any)["extra"] = true
			}
		}()
		go func() {
			defer wg.Done()
			for range 20 {
				rec, _ := postJSON(t, app, "/api/mcp", map[string]any{
					"jsonrpc": "2.0", "id": 1, "method": "tools/list",
				}, map[string]string{"Authorization": "Bearer k"})
				if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "injected") {
					t.Errorf("concurrent tools/list saw corrupted schema: status=%d body=%s", rec.Code, rec.Body.String())
				}
			}
		}()
	}
	wg.Wait()
}

// 9: Config callbacks execute once and pre-registration Store records survive Register.
func TestConfigCallbacksRunOnceAndPreserveStoreAcrossRegister(t *testing.T) {
	t.Parallel()

	// Case A: Standard New -> Register executes callback exactly once with env loaded.
	var callsA int
	srvA := mcpoauth.New(func(cfg *mcpoauth.Config) {
		callsA++
		cfg.Store = mcpoauth.NewMemoryStore()
		cfg.AppName = "CallbackWins"
	})
	_ = newTestApp(t, srvA, map[string]string{
		"MCP_APP_NAME":   "EnvName",
		"MCP_READ_SCOPE": "env:read",
	})
	if callsA != 1 {
		t.Fatalf("expected callback to run once during Register, ran %d times", callsA)
	}
	if got := srvA.Config(); got.AppName != "CallbackWins" || got.ReadScope != "env:read" {
		t.Fatalf("unexpected merged config: AppName=%q ReadScope=%q", got.AppName, got.ReadScope)
	}

	// Case B: Accessing Store() before Register initializes store once, preserves records after Register.
	var callsB int
	srvB := mcpoauth.New(func(cfg *mcpoauth.Config) {
		callsB++
		cfg.Store = mcpoauth.NewMemoryStore()
	})
	storeBefore := srvB.Store()
	if callsB != 1 {
		t.Fatalf("expected callback to run once on Store(), ran %d times", callsB)
	}
	now := time.Now().UTC()
	if err := storeBefore.SaveClient(context.Background(), &mcpoauth.Client{
		ClientID:                "pre_reg_client",
		RedirectURIs:            []string{"http://127.0.0.1:41000/cb"},
		TokenEndpointAuthMethod: "none",
		CreatedAt:               now,
		ExpiresAt:               now.Add(time.Hour),
	}); err != nil {
		t.Fatalf("SaveClient before Register: %v", err)
	}

	_ = newTestApp(t, srvB, map[string]string{
		"MCP_READ_SCOPE": "merged:read",
	})
	if callsB != 1 {
		t.Fatalf("expected callback NOT to re-run during Register, ran %d times", callsB)
	}
	if srvB.Store() != storeBefore {
		t.Fatal("Register replaced the Store initialized before Register")
	}
	if c, err := srvB.Store().GetClient(context.Background(), "pre_reg_client", now); err != nil || c == nil {
		t.Fatalf("pre-registration client was lost after Register: client=%+v err=%v", c, err)
	}
	if srvB.Config().ReadScope != "merged:read" {
		t.Fatalf("expected env ReadScope merged after pre-init, got %q", srvB.Config().ReadScope)
	}
}

// 10: Canonical-origin validation rejects queries, fragments, non-root paths, userinfo.
func TestCanonicalOriginStrictValidation(t *testing.T) {
	t.Parallel()

	valid := []struct {
		raw  string
		want string
	}{
		{"https://api.example.test", "https://api.example.test"},
		{"https://api.example.test/", "https://api.example.test"},
		{"http://localhost:8080", "http://localhost:8080"},
		{"http://127.0.0.1:8443/", "http://127.0.0.1:8443"},
		{"https://[::1]:8443", "https://[::1]:8443"},
	}
	for _, tc := range valid {
		cfg := mcpoauth.DefaultConfig()
		cfg.BaseURL = tc.raw
		if err := cfg.Validate(); err != nil {
			t.Errorf("Config.Validate(%q) unexpected error: %v", tc.raw, err)
		}
		srv := mcpoauth.New(func(c *mcpoauth.Config) { c.BaseURL = tc.raw })
		got, err := srv.CanonicalOrigin(nil)
		if err != nil || got != tc.want {
			t.Errorf("CanonicalOrigin(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}

	invalid := []string{
		"https://api.example.test/prefix",
		"https://api.example.test/prefix/",
		"https://api.example.test?tenant=demo",
		"https://api.example.test?",
		"https://api.example.test#frag",
		"https://user:pass@api.example.test",
		"ftp://api.example.test",
		"https://",
		"https://api.example.test:",
		"https://api.example.test//",
	}
	for _, raw := range invalid {
		cfg := mcpoauth.DefaultConfig()
		cfg.BaseURL = raw
		if err := cfg.Validate(); err == nil {
			t.Errorf("Config.Validate(%q) expected error, got nil", raw)
		}
		srv := mcpoauth.New(func(c *mcpoauth.Config) { c.BaseURL = raw })
		if got, err := srv.CanonicalOrigin(nil); !errors.Is(err, mcpoauth.ErrMissingCanonicalOrigin) {
			t.Errorf("CanonicalOrigin(%q) = (%q, %v), want ErrMissingCanonicalOrigin", raw, got, err)
		}
	}
}

// 11: JSON-RPC request ID validation in both single and batch dispatch.
func TestMCPJSONRPCRequestIDValidation(t *testing.T) {
	t.Parallel()

	srv := mcpoauth.New()
	registerTestTools(srv)
	app := newTestApp(t, srv, nil)
	hdr := map[string]string{"Authorization": "Bearer ro_key_123"}

	// Valid IDs: string, integer, negative integer, 0, >2^53 integer.
	for _, raw := range []string{
		`{"jsonrpc":"2.0","id":"req-1","method":"ping"}`,
		`{"jsonrpc":"2.0","id":0,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":-42,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":9007199254740993,"method":"ping"}`,
	} {
		rec := doReq(t, app, http.MethodPost, "/api/mcp", "application/json", []byte(raw), hdr)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"error"`) {
			t.Fatalf("valid ID request %s failed: status=%d body=%s", raw, rec.Code, rec.Body.String())
		}
	}

	// Absent ID -> notification 202 Accepted.
	notifRec := doReq(t, app, http.MethodPost, "/api/mcp", "application/json",
		[]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`), hdr)
	if notifRec.Code != http.StatusAccepted {
		t.Fatalf("notification expected 202, got %d", notifRec.Code)
	}

	// Invalid IDs: boolean, object, array, null, fractional float, scientific float.
	invalidIDs := []string{`true`, `false`, `{}`, `[1]`, `null`, `1.5`, `1.0`, `1e5`}
	for _, badID := range invalidIDs {
		single := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"method":"ping"}`, badID)
		rec := doReq(t, app, http.MethodPost, "/api/mcp", "application/json", []byte(single), hdr)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("single invalid ID %s: expected 400, got %d body=%s", badID, rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode error body for %s: %v", badID, err)
		}
		if body["id"] != nil {
			t.Fatalf("single invalid ID %s: expected response id=null, got %#v", badID, body["id"])
		}
		errObj := body["error"].(map[string]any)
		if int(errObj["code"].(float64)) != mcpoauth.ErrCodeInvalidRequest {
			t.Fatalf("single invalid ID %s: expected -32600, got %v", badID, errObj["code"])
		}

		// Same validation in batch mode!
		batch := fmt.Sprintf(`[{"jsonrpc":"2.0","id":%s,"method":"ping"},{"jsonrpc":"2.0","id":7,"method":"ping"}]`, badID)
		bRec := doReq(t, app, http.MethodPost, "/api/mcp", "application/json", []byte(batch), hdr)
		if bRec.Code != http.StatusOK {
			t.Fatalf("batch invalid ID %s: expected 200, got %d", badID, bRec.Code)
		}
		var bResp []map[string]any
		if err := json.Unmarshal(bRec.Body.Bytes(), &bResp); err != nil || len(bResp) != 2 {
			t.Fatalf("batch invalid ID %s: unexpected body %s", badID, bRec.Body.String())
		}
		if bResp[0]["id"] != nil || int(bResp[0]["error"].(map[string]any)["code"].(float64)) != mcpoauth.ErrCodeInvalidRequest {
			t.Fatalf("batch invalid ID %s: unexpected item[0] %#v", badID, bResp[0])
		}
		if bResp[1]["error"] != nil {
			t.Fatalf("batch valid item[1] failed: %#v", bResp[1])
		}
	}
}

// 12: Explicit ToolResult / ToolContent / ResourceContent serialize valid MCP JSON.
func TestMCPExplicitToolAndResourceResultSerialization(t *testing.T) {
	t.Parallel()

	srv := mcpoauth.New()
	srv.SetKeyVerifier(func(_ context.Context, rawKey string) (*mcpoauth.Caller, error) {
		if rawKey == "k" {
			return &mcpoauth.Caller{UserID: "u1", Scopes: []string{"demo:read"}}, nil
		}
		return nil, nil
	})
	srv.RegisterTool(mcpoauth.Tool{Name: "zero_val", IsQuery: true}, func(context.Context, mcpoauth.Caller, json.RawMessage) (any, error) {
		return mcpoauth.ToolResult{}, nil
	})
	srv.RegisterTool(mcpoauth.Tool{Name: "zero_ptr", IsQuery: true}, func(context.Context, mcpoauth.Caller, json.RawMessage) (any, error) {
		return &mcpoauth.ToolResult{}, nil
	})
	srv.RegisterTool(mcpoauth.Tool{Name: "empty_text", IsQuery: true}, func(context.Context, mcpoauth.Caller, json.RawMessage) (any, error) {
		return &mcpoauth.ToolResult{
			Content: []mcpoauth.ToolContent{{Type: "text", Text: ""}},
		}, nil
	})
	srv.RegisterResource(mcpoauth.Resource{URI: "demo://nil", Name: "Nil"}, func(context.Context, mcpoauth.Caller, string) ([]mcpoauth.ResourceContent, error) {
		return nil, nil
	})
	srv.RegisterResource(mcpoauth.Resource{URI: "demo://empty", Name: "Empty"}, func(context.Context, mcpoauth.Caller, string) ([]mcpoauth.ResourceContent, error) {
		return []mcpoauth.ResourceContent{{URI: "demo://empty", MimeType: "text/plain", Text: ""}}, nil
	})
	app := newTestApp(t, srv, nil)
	hdr := map[string]string{"Authorization": "Bearer k"}

	for _, name := range []string{"zero_val", "zero_ptr"} {
		rec, _ := postJSON(t, app, "/api/mcp", map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "tools/call",
			"params": map[string]any{"name": name},
		}, hdr)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"content":[]`) {
			t.Fatalf("%s: expected content:[], got status=%d body=%s", name, rec.Code, rec.Body.String())
		}
	}

	emptyTextRec, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "empty_text"},
	}, hdr)
	if !strings.Contains(emptyTextRec.Body.String(), `{"type":"text","text":""}`) {
		t.Fatalf("empty_text: expected required text property, got %s", emptyTextRec.Body.String())
	}

	nilResRec, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "resources/read",
		"params": map[string]any{"uri": "demo://nil"},
	}, hdr)
	if !strings.Contains(nilResRec.Body.String(), `"contents":[]`) {
		t.Fatalf("nil resource: expected contents:[], got %s", nilResRec.Body.String())
	}

	emptyResRec, _ := postJSON(t, app, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "resources/read",
		"params": map[string]any{"uri": "demo://empty"},
	}, hdr)
	if !strings.Contains(emptyResRec.Body.String(), `"text":""`) {
		t.Fatalf("empty text resource: expected text property, got %s", emptyResRec.Body.String())
	}
}

// 13: Linear-time order-preserving scope and redirect deduplication + benchmark.
func TestBetterAuthScopeDeduplicationOrderPreserved(t *testing.T) {
	t.Parallel()

	got := mcpoauth.ParseBetterAuthScopes("z:read, a:write, m:read, a:write, z:read,  , b:read")
	want := []string{"z:read", "a:write", "m:read", "b:read"}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseBetterAuthScopes order/dedup = %v, want %v", got, want)
	}
}

func BenchmarkParseBetterAuthScopes(b *testing.B) {
	var parts []string
	for i := range 250 {
		parts = append(parts, fmt.Sprintf("scope:%03d", i))
	}
	parts = append(parts, parts...) // 500 items with 50% duplicates
	raw := strings.Join(parts, " ")
	b.ResetTimer()
	for range b.N {
		res := mcpoauth.ParseBetterAuthScopes(raw)
		if len(res) != 250 {
			b.Fatalf("expected 250 scopes, got %d", len(res))
		}
	}
}

// 14: MemoryStore time-based pruning reclaims expired records after a large workload spike.
func TestMemoryStorePrunesAfterWorkloadSpikeOnLowVolumeTraffic(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := mcpoauth.NewMemoryStore()
	t0 := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)

	// Spike: create 600 live access tokens (pushes pruneThreshold to ~1200).
	for i := range 600 {
		if err := store.SaveAccessToken(ctx, &mcpoauth.AccessToken{
			TokenHash: fmt.Sprintf("spike-%d", i),
			FamilyID:  fmt.Sprintf("fam-%d", i),
			ClientID:  "c1",
			Scope:     "demo:read",
			CreatedAt: t0,
			ExpiresAt: t0.Add(10 * time.Minute),
		}); err != nil {
			t.Fatalf("SaveAccessToken %d: %v", i, err)
		}
	}

	// Advance clock past expiry AND past prune interval (e.g., +20 minutes), then do ONE low-volume write.
	t1 := t0.Add(20 * time.Minute)
	if err := store.SaveAccessToken(ctx, &mcpoauth.AccessToken{
		TokenHash: "steady-1",
		FamilyID:  "fam-steady",
		ClientID:  "c1",
		Scope:     "demo:read",
		CreatedAt: t1,
		ExpiresAt: t1.Add(time.Hour),
	}); err != nil {
		t.Fatalf("SaveAccessToken steady: %v", err)
	}

	// Explicit PruneExpired at t1 should now find 0 expired records because automatic
	// time-based pruning ALREADY reclaimed all 600 expired spike records during the single write!
	pruned, err := store.PruneExpired(ctx, t1)
	if err != nil {
		t.Fatalf("PruneExpired: %v", err)
	}
	if pruned != 0 {
		t.Fatalf("expected 0 remaining expired records after automatic post-spike prune, got %d", pruned)
	}
	if _, err := store.GetAccessToken(ctx, "steady-1", t1); err != nil {
		t.Fatalf("steady live token should remain intact: %v", err)
	}
}

// 15: NewStrictBetterAuthStore rejects missing repositories and supports multi-instance sharing.
func TestStrictBetterAuthStoreValidationAndTwoInstanceFlow(t *testing.T) {
	t.Parallel()

	repo := newMockBetterAuthRepo()
	sharedCodes := mcpoauth.NewMemoryStore()

	if _, err := mcpoauth.NewStrictBetterAuthStore(mcpoauth.BetterAuthStoreConfig{
		Clients: repo,
		Tokens:  repo,
		// Missing Codes!
	}); !errors.Is(err, mcpoauth.ErrIncompleteStoreConfig) {
		t.Fatalf("expected ErrIncompleteStoreConfig when Codes omitted, got %v", err)
	}
	if _, err := mcpoauth.NewStrictBetterAuthStore(mcpoauth.BetterAuthStoreConfig{
		Clients:              repo,
		Tokens:               repo,
		Codes:                sharedCodes,
		RecordConsentOnGrant: true,
		// Missing Consents!
	}); !errors.Is(err, mcpoauth.ErrIncompleteStoreConfig) {
		t.Fatalf("expected ErrIncompleteStoreConfig when RecordConsentOnGrant lacks Consents, got %v", err)
	}

	now := time.Date(2026, 12, 13, 11, 0, 0, 0, time.UTC)
	sharedAppKey := crypt.GenerateKey(crypt.AES256CBC)
	makeInstance := func() (*mcpoauth.Server, *laravel.App) {
		strictStore, err := mcpoauth.NewStrictBetterAuthStore(mcpoauth.BetterAuthStoreConfig{
			Clients:              repo,
			Tokens:               repo,
			Consents:             repo,
			Codes:                sharedCodes,
			RecordConsentOnGrant: true,
			Now:                  func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewStrictBetterAuthStore: %v", err)
		}
		srv := mcpoauth.New(func(cfg *mcpoauth.Config) {
			cfg.Now = func() time.Time { return now }
			cfg.Store = strictStore
		})
		registerTestTools(srv)
		return srv, newTestApp(t, srv, map[string]string{
			"APP_KEY": sharedAppKey,
		})
	}

	_, appA := makeInstance()
	_, appB := makeInstance()

	// Instance A registers client and authorizes.
	regRec, regBody := postJSON(t, appA, "/oauth/register", map[string]any{
		"redirect_uris": []string{"http://127.0.0.1:45558/cb"},
	}, nil)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("instance A register: %d", regRec.Code)
	}
	clientID := regBody["client_id"].(string)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := mcpoauth.SHA256Base64URL(verifier)
	authRec, _ := postForm(t, appA, "/oauth/authorize", url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {"http://127.0.0.1:45558/cb"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"scope":                 {"demo:read"},
		"api_key":               {"ro_key_123"},
	}, nil)
	if authRec.Code != http.StatusSeeOther {
		t.Fatalf("instance A authorize: %d", authRec.Code)
	}
	loc, _ := url.Parse(authRec.Header().Get("Location"))
	code := loc.Query().Get("code")

	// Instance B exchanges the authorization code issued by Instance A!
	tokRec, tokBody := postForm(t, appB, "/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"redirect_uri":  {"http://127.0.0.1:45558/cb"},
		"code_verifier": {verifier},
	}, nil)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("instance B token exchange failed: status=%d body=%s", tokRec.Code, tokRec.Body.String())
	}

	// Instance A accepts the access token minted by Instance B!
	mcpRec, _ := postJSON(t, appA, "/api/mcp", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "ping",
	}, map[string]string{"Authorization": "Bearer " + tokBody["access_token"].(string)})
	if mcpRec.Code != http.StatusOK {
		t.Fatalf("instance A MCP call with instance B token failed: status=%d", mcpRec.Code)
	}
}

// 16: BuildAuthorizeRedirect preserves existing query order, repeated params, %20 encoding, and rejects malformed queries.
func TestBuildAuthorizeRedirectPreservesQueryAndRejectsMalformed(t *testing.T) {
	t.Parallel()

	got, err := mcpoauth.BuildAuthorizeRedirect(
		"https://chatgpt.com/connector/oauth/cb?z=1&a=hello%20world&tag=x&tag=y",
		"mcp_code_123",
		"st_abc",
	)
	if err != nil {
		t.Fatalf("BuildAuthorizeRedirect valid: %v", err)
	}
	want := "https://chatgpt.com/connector/oauth/cb?z=1&a=hello%20world&tag=x&tag=y&code=mcp_code_123&state=st_abc"
	if got != want {
		t.Fatalf("BuildAuthorizeRedirect = %q, want %q", got, want)
	}

	// Existing conflicting code/state parameters are replaced cleanly without duplication.
	replaced, err := mcpoauth.BuildAuthorizeRedirect(
		"https://chatgpt.com/connector/oauth/cb?code=old&keep=1&state=old_state",
		"mcp_code_new",
		"new_state",
	)
	if err != nil {
		t.Fatalf("BuildAuthorizeRedirect replace: %v", err)
	}
	wantReplaced := "https://chatgpt.com/connector/oauth/cb?keep=1&code=mcp_code_new&state=new_state"
	if replaced != wantReplaced {
		t.Fatalf("BuildAuthorizeRedirect replace = %q, want %q", replaced, wantReplaced)
	}

	// Malformed query strings (invalid percent escape, raw semicolon) are rejected.
	for _, bad := range []string{
		"https://chatgpt.com/connector/oauth/cb?bad=%ZZ",
		"https://chatgpt.com/connector/oauth/cb?a=1;b=2",
	} {
		if _, err := mcpoauth.BuildAuthorizeRedirect(bad, "code_1", "st_1"); !errors.Is(err, mcpoauth.ErrInvalidRedirectURI) {
			t.Errorf("BuildAuthorizeRedirect(%q) err = %v, want ErrInvalidRedirectURI", bad, err)
		}
	}
}

// 17: All four POST endpoints consistently enforce the 2 MiB request body limit with HTTP 413.
func TestOversizedRequestBodiesConsistentlyReturn413AcrossAllPostEndpoints(t *testing.T) {
	t.Parallel()

	srv := mcpoauth.New()
	registerTestTools(srv)
	app := newTestApp(t, srv, nil)

	const limit = 2 << 20 // 2 MiB
	hdr := map[string]string{"Authorization": "Bearer ro_key_123"}

	endpoints := []struct {
		path        string
		contentType string
		prefix      string
		suffix      string
	}{
		{"/oauth/register", "application/json", `{"pad":"`, `"}`},
		{"/oauth/authorize", "application/x-www-form-urlencoded", "pad=", ""},
		{"/oauth/token", "application/x-www-form-urlencoded", "pad=", ""},
		{"/api/mcp", "application/json", `{"pad":"`, `"}`},
	}

	for _, ep := range endpoints {
		overhead := len(ep.prefix) + len(ep.suffix)
		exactBody := append(append([]byte(ep.prefix), bytes.Repeat([]byte("a"), limit-overhead)...), []byte(ep.suffix)...)
		overBody := append(append([]byte(ep.prefix), bytes.Repeat([]byte("a"), limit-overhead+1)...), []byte(ep.suffix)...)

		exactRec := doReq(t, app, http.MethodPost, ep.path, ep.contentType, exactBody, hdr)
		if exactRec.Code == http.StatusRequestEntityTooLarge {
			t.Fatalf("%s at exact 2MiB limit returned 413 unexpectedly", ep.path)
		}

		overRec := doReq(t, app, http.MethodPost, ep.path, ep.contentType, overBody, hdr)
		if overRec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("%s at 2MiB+1 expected 413, got %d body=%s", ep.path, overRec.Code, overRec.Body.String())
		}
	}
}

// 18: CompositeStore.PruneExpired preserves partial deletion counts on error.
type partialPruneStore struct {
	mcpoauth.ClientStore
	pruned int64
	err    error
}

func (p partialPruneStore) PruneExpired(context.Context, time.Time) (int64, error) {
	return p.pruned, p.err
}

func TestCompositeStorePruneExpiredPreservesPartialCountOnError(t *testing.T) {
	t.Parallel()

	sentinel := errors.New("partial prune failure")
	comp := mcpoauth.NewCompositeStore(
		partialPruneStore{ClientStore: mcpoauth.NewMemoryStore(), pruned: 3, err: sentinel},
		nil,
		nil,
	)
	n, err := comp.PruneExpired(context.Background(), time.Now().UTC())
	if n != 3 || !errors.Is(err, sentinel) {
		t.Fatalf("CompositeStore.PruneExpired = (%d, %v), want (3, %v)", n, err, sentinel)
	}
}
