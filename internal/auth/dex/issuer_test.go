package dex

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	dexstorage "github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/secrets"
)

type memoryLocker struct {
	cleanup func(context.Context, time.Time) error
}

func (memoryLocker) Lock(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

func (memoryLocker) UserByID(context.Context, uuid.UUID) (db.UserRecord, error) {
	return db.UserRecord{Status: "active", IdentityProvider: "local"}, nil
}

func (s memoryLocker) CleanupAuthenticationMetadata(ctx context.Context, now time.Time) error {
	if s.cleanup == nil {
		return nil
	}
	return s.cleanup(ctx, now)
}

func newMemoryIssuer(t *testing.T) *Runtime {
	t.Helper()
	issuer, err := NewRuntime("file:///dex-test", time.Minute, memoryLocker{}, "https://izena.example.test", testIssuerMasterKey(t), config.IdentityProvidersConfig{}, config.SessionConfig{IdleTimeout: time.Hour, AbsoluteTimeout: 12 * time.Hour})
	if err != nil {
		t.Fatalf("NewRuntime() error = %v", err)
	}
	issuer.openStorage = fixedIssuerStore(memory.New(slog.Default()))
	return issuer
}

func testIssuerMasterKey(t *testing.T) secrets.MasterKey {
	t.Helper()
	key, err := secrets.NewMasterKey(make([]byte, secrets.MasterKeySize))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func fixedIssuerStore(store dexstorage.Storage) storageOpener {
	return func(context.Context) (dexstorage.Storage, error) { return store, nil }
}

func TestIssuerUsesOnlyConfiguredConnectors(t *testing.T) {
	issuer := newMemoryIssuer(t)
	store, err := issuer.openStorage(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CreateConnector(t.Context(), dexstorage.Connector{ID: "unconfigured", Type: "oidc", Name: "Unconfigured provider"}); err != nil {
		t.Fatal(err)
	}
	if err := issuer.Start(t.Context()); err != nil {
		t.Fatal("an unconfigured provider interfered with issuer startup", err)
	}
	t.Cleanup(func() { _ = issuer.Close(context.Background()) })
	if _, err := issuer.currentIssuer().sessionManager.Storage.GetConnector(t.Context(), "unconfigured"); !errors.Is(err, dexstorage.ErrNotFound) {
		t.Fatal("Dex storage exposed an unconfigured provider", err)
	}
	handler, err := issuer.Handler()
	if err != nil {
		t.Fatal(err)
	}
	query := url.Values{
		"client_id": {clientID}, "redirect_uri": {issuer.issuerURL + "/auth/callback"},
		"response_type": {"code"}, "scope": {"openid"},
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/auth/unconfigured?"+query.Encode(), nil))
	if response.Code != http.StatusForbidden {
		t.Fatalf("unconfigured provider selection returned %d, want forbidden", response.Code)
	}
}

func TestIssuerReplicasShareBrowserCredentialsWithoutStoringAClient(t *testing.T) {
	ctx := t.Context()
	first := newMemoryIssuer(t)
	if err := first.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close(context.Background()) })
	store := first.currentIssuer().store
	if _, err := store.GetClient(ctx, clientID); !errors.Is(err, dexstorage.ErrNotFound) {
		t.Fatal("browser client should be configured without a stored row", err)
	}
	now := time.Now()
	native := dexstorage.AuthSession{
		ID: dexstorage.NewID(), Secret: dexstorage.NewID(), UserID: "user", ConnectorID: "local",
		ClientStates: map[string]*dexstorage.ClientAuthState{clientID: {AuthenticatedAt: now, LastActivity: now}},
		CreatedAt:    now, LastActivity: now, IdleExpiry: now.Add(time.Hour), AbsoluteExpiry: now.Add(12 * time.Hour),
	}
	if err := store.CreateAuthSession(ctx, native); err != nil {
		t.Fatal(err)
	}
	writer := httptest.NewRecorder()
	first.currentIssuer().sessionManager.SetCookie(writer, native.ID, native.Secret, false)
	proof := writer.Result().Cookies()[0].Value

	// Both replicas use the same Dex backend, with independent runtime state.
	second := newMemoryIssuer(t)
	second.openStorage = fixedIssuerStore(store)
	if err := second.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close(context.Background()) })
	if second.currentIssuer().oidcConfig.ClientSecret != first.currentIssuer().oidcConfig.ClientSecret {
		t.Fatal("replicas derived different browser client credentials")
	}
	current, err := second.CurrentSession(ctx, proof, nil)
	if err != nil || current.ID != native.ID {
		t.Fatal("second replica did not accept the existing Dex session", err)
	}
}

type failingKeysStorage struct {
	dexstorage.Storage
}

func (failingKeysStorage) GetKeys(context.Context) (dexstorage.Keys, error) {
	return dexstorage.Keys{}, errors.New("signing keys unavailable")
}

func (failingKeysStorage) UpdateKeys(context.Context, func(dexstorage.Keys) (dexstorage.Keys, error)) error {
	return errors.New("signing keys unavailable")
}

func TestIssuerFailsBeforeReadyWhenSigningKeysCannotBeLoaded(t *testing.T) {
	issuer := newMemoryIssuer(t)
	store := memory.New(slog.Default())
	issuer.openStorage = fixedIssuerStore(failingKeysStorage{Storage: store})

	if err := issuer.Start(context.Background()); !errors.Is(err, ErrIssuerStartup) {
		t.Fatalf("Start() error = %v, want ErrIssuerStartup", err)
	}
	if _, err := issuer.Handler(); !errors.Is(err, ErrIssuerUnavailable) {
		t.Fatalf("Handler() after signer failure = %v, want ErrIssuerUnavailable", err)
	}
}
