package dex

import (
	"context"
	"errors"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	dexstorage "github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/secrets"
)

type memoryLocker struct{}

func (memoryLocker) Lock(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

func (memoryLocker) LockSessionActivity(_ context.Context, _ string, renew func() error) error {
	return renew()
}

func (memoryLocker) UserByID(_ context.Context, id uuid.UUID) (db.UserRecord, error) {
	return db.UserRecord{ID: id, Status: "active", IdentityProvider: "local"}, nil
}

func newMemoryIssuer(t *testing.T) *Runtime {
	t.Helper()
	issuer, err := NewRuntime("postgres://example.test/app", time.Minute, memoryLocker{}, "https://app.example.test", testIssuerMasterKey(t), config.IdentityProvidersConfig{}, config.SessionConfig{IdleTimeout: 45 * time.Minute, AbsoluteTimeout: 8 * time.Hour, LoginStateTimeout: 3 * time.Minute, PasswordMinLength: 12, PasswordMaxLength: 72})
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
	first.currentIssuer().sessions.SetCookie(writer, native.ID, native.Secret, false)
	proof := writer.Result().Cookies()[0].Value

	// Both replicas use the same Dex backend, with independent runtime state.
	second := newMemoryIssuer(t)
	second.openStorage = fixedIssuerStore(store)
	if err := second.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close(context.Background()) })
	if second.currentIssuer().client.ClientSecret != first.currentIssuer().client.ClientSecret {
		t.Fatal("replicas derived different browser client credentials")
	}
	current, err := second.CurrentSession(ctx, proof, nil)
	if err != nil || current.ID != native.ID {
		t.Fatal("second replica did not accept the existing Dex session", err)
	}
}

func newTestIssuer(t *testing.T) *Runtime {
	t.Helper()
	issuer := newMemoryIssuer(t)
	err := issuer.Start(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := issuer.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return issuer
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
	if issuer.currentIssuer() != nil || issuer.Ready(t.Context()) {
		t.Fatal("published issuer with unavailable signing keys")
	}
}
