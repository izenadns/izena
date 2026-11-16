package dex

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	directory "github.com/izenadns/izena/internal/identity"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/server/connectors"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
	"github.com/google/uuid"
)

func newPasswordAdapter(t *testing.T) *PasswordAdapter {
	t.Helper()
	adapter, err := NewPasswordAdapter(&Storage{store: memory.New(slog.Default())}, 12, 72)
	if err != nil {
		t.Fatalf("NewPasswordAdapter() error = %v", err)
	}
	return adapter
}

func TestPasswordAdapterUpdatesAnExistingNativeIdentityBlock(t *testing.T) {
	adapter := newPasswordAdapter(t)
	ctx := t.Context()
	identity := directory.LocalIdentity{UserID: uuid.NewString(), Email: "local@example.test"}
	if err := adapter.Create(ctx, identity, []byte("a temporary test password")); err != nil {
		t.Fatal(err)
	}
	store, err := adapter.store()
	if err != nil {
		t.Fatal(err)
	}
	native := dexstorage.UserIdentity{UserID: identity.UserID, ConnectorID: "local"}
	native.Claims.Email = identity.Email
	if err := store.CreateUserIdentity(ctx, native); err != nil {
		t.Fatal(err)
	}
	for _, enabled := range []bool{false, true} {
		if err := adapter.SetEnabled(ctx, identity, enabled); err != nil {
			t.Fatal(err)
		}
		current, err := store.GetUserIdentity(ctx, identity.UserID, "local")
		if err != nil || current.BlockedUntil.IsZero() != enabled || current.Claims.Email != native.Claims.Email {
			t.Fatalf("enabled = %t: block = %v, email = %q, error = %v", enabled, current.BlockedUntil, current.Claims.Email, err)
		}
	}
}

func TestPasswordAdapterDoesNotEnableAnUnboundPassword(t *testing.T) {
	adapter := newPasswordAdapter(t)
	ctx := t.Context()
	owner := directory.LocalIdentity{UserID: uuid.NewString(), Email: "local@example.test"}
	if err := adapter.Create(ctx, owner, []byte("a temporary test password")); err != nil {
		t.Fatal(err)
	}
	for _, identity := range []directory.LocalIdentity{
		{UserID: owner.UserID, Email: "missing@example.test"},
		{UserID: uuid.NewString(), Email: owner.Email},
	} {
		if err := adapter.SetEnabled(ctx, identity, true); !errors.Is(err, directory.ErrIdentityMissing) {
			t.Fatalf("enable without matching password = %v, want identity missing", err)
		}
	}
}

func authenticatePassword(ctx context.Context, adapter *PasswordAdapter, email string, password []byte) (directory.LocalIdentity, bool, error) {
	store, err := adapter.store()
	if err != nil {
		return directory.LocalIdentity{}, false, err
	}
	identity, valid, err := connectors.NewPasswordDB(store).Login(ctx, connector.Scopes{}, email, string(password))
	if err != nil || !valid {
		return directory.LocalIdentity{}, valid, err
	}
	return directory.LocalIdentity{UserID: identity.UserID, Email: identity.Email}, true, nil
}

func TestPasswordAdapterCreatesAndAuthenticatesWithoutReturningHash(t *testing.T) {
	adapter := newPasswordAdapter(t)
	want := directory.LocalIdentity{UserID: "6d4c2a10-9b1a-4c44-9cb9-1f04f560c2c2", Email: "admin@example.test"}
	password := []byte("correct horse battery staple")
	if err := adapter.Create(context.Background(), want, password); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	got, ok, err := authenticatePassword(context.Background(), adapter, want.Email, password)
	if err != nil || !ok {
		t.Fatalf("Authenticate() = %#v, %v, %v; want success", got, ok, err)
	}
	if got != want {
		t.Fatalf("identity = %#v, want %#v", got, want)
	}
	if _, ok, err := authenticatePassword(context.Background(), adapter, want.Email, []byte("wrong password")); err != nil || ok {
		t.Fatalf("wrong password = ok %v, err %v; want denial", ok, err)
	}
}

func TestPasswordDeletionChecksIdentityAndSupportsRetry(t *testing.T) {
	adapter := newPasswordAdapter(t)
	identity := directory.LocalIdentity{UserID: uuid.NewString(), Email: "delete@example.test"}
	if err := adapter.Create(t.Context(), identity, []byte("a disposable test password")); err != nil {
		t.Fatal(err)
	}
	other := identity
	other.UserID = uuid.NewString()
	if err := adapter.Delete(t.Context(), other); !errors.Is(err, directory.ErrIdentityConflict) {
		t.Fatal("another user's credential could be deleted", err)
	}
	if found, err := adapter.Exists(t.Context(), identity); err != nil || !found {
		t.Fatal("mismatched deletion removed the original credential", err)
	}
	if err := adapter.SetEnabled(t.Context(), identity, false); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := adapter.Delete(t.Context(), identity); err != nil {
			t.Fatal("credential deletion is not retryable", err)
		}
	}
	if found, err := adapter.Exists(t.Context(), identity); err != nil || found {
		t.Fatal("deleted password remains", err)
	}
	store, err := adapter.store()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetUserIdentity(t.Context(), identity.UserID, "local"); !errors.Is(err, dexstorage.ErrNotFound) {
		t.Fatal("deleted native identity remains", err)
	}
}

func TestPasswordAdapterReportsIdentityPresenceWithoutReturningSecretMaterial(t *testing.T) {
	adapter := newPasswordAdapter(t)
	identity := directory.LocalIdentity{UserID: uuid.NewString(), Email: "admin@example.test"}
	if err := adapter.Create(context.Background(), identity, []byte("correct horse battery staple")); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	present, err := adapter.Exists(context.Background(), identity)
	if err != nil || !present {
		t.Fatalf("Exists() = %v, %v; want true, nil", present, err)
	}
	missing, err := adapter.Exists(context.Background(), directory.LocalIdentity{UserID: uuid.NewString(), Email: "missing@example.test"})
	if err != nil || missing {
		t.Fatalf("Exists(missing) = %v, %v; want false, nil", missing, err)
	}
	otherUser, err := adapter.Exists(context.Background(), directory.LocalIdentity{UserID: uuid.NewString(), Email: identity.Email})
	if err != nil || otherUser {
		t.Fatalf("Exists(wrong user) = %v, %v; want false, nil", otherUser, err)
	}
}

func TestPasswordAdapterNormalizesEmailCase(t *testing.T) {
	adapter := newPasswordAdapter(t)
	identity := directory.LocalIdentity{UserID: "6d4c2a10-9b1a-4c44-9cb9-1f04f560c2c3", Email: "Admin@Example.Test"}
	password := []byte("correct horse battery staple")
	if err := adapter.Create(context.Background(), identity, password); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	got, ok, err := authenticatePassword(context.Background(), adapter, "admin@example.test", password)
	if err != nil || !ok {
		t.Fatalf("Authenticate() = %#v, %v, %v; want success", got, ok, err)
	}
	if got.Email != "admin@example.test" {
		t.Fatalf("identity email = %q, want normalized lowercase", got.Email)
	}
}

func TestPasswordAdapterDuplicateCreateDoesNotResetPassword(t *testing.T) {
	adapter := newPasswordAdapter(t)
	identity := directory.LocalIdentity{UserID: "6d4c2a10-9b1a-4c44-9cb9-1f04f560c2c2", Email: "admin@example.test"}
	if err := adapter.Create(context.Background(), identity, []byte("correct horse battery staple")); err != nil {
		t.Fatalf("first Create() error = %v", err)
	}
	if err := adapter.Create(context.Background(), identity, []byte("another correct password")); err != nil {
		t.Fatalf("duplicate Create() error = %v, want idempotent success", err)
	}
	if _, ok, err := authenticatePassword(context.Background(), adapter, identity.Email, []byte("correct horse battery staple")); err != nil || !ok {
		t.Fatalf("original password = ok %v, err %v; want success", ok, err)
	}
	if _, ok, _ := authenticatePassword(context.Background(), adapter, identity.Email, []byte("another correct password")); ok {
		t.Fatal("duplicate Create() replaced the existing password")
	}
}

func TestPasswordAdapterResetsAndDeletes(t *testing.T) {
	adapter := newPasswordAdapter(t)
	identity := directory.LocalIdentity{UserID: "6d4c2a10-9b1a-4c44-9cb9-1f04f560c2c2", Email: "admin@example.test"}
	if err := adapter.Create(context.Background(), identity, []byte("correct horse battery staple")); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if err := adapter.ReplacePassword(context.Background(), identity, []byte("new correct password")); err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if _, ok, _ := authenticatePassword(context.Background(), adapter, identity.Email, []byte("correct horse battery staple")); ok {
		t.Fatal("old password still authenticates after reset")
	}
	if got, ok, err := authenticatePassword(context.Background(), adapter, identity.Email, []byte("new correct password")); err != nil || !ok || got != identity {
		t.Fatalf("reset identity = %#v, ok %v, err %v; want success", got, ok, err)
	}
	if err := adapter.Delete(context.Background(), identity); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if _, ok, _ := authenticatePassword(context.Background(), adapter, identity.Email, []byte("new correct password")); ok {
		t.Fatal("deleted identity still authenticates")
	}
}

func TestPasswordAdapterRejectsInvalidPassword(t *testing.T) {
	adapter := newPasswordAdapter(t)
	identity := directory.LocalIdentity{UserID: "6d4c2a10-9b1a-4c44-9cb9-1f04f560c2c6", Email: "admin@example.test"}
	for _, password := range [][]byte{[]byte("short"), []byte("\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff")} {
		if err := adapter.Create(context.Background(), identity, password); !errors.Is(err, directory.ErrInvalidPassword) {
			t.Errorf("Create(%q) error = %v, want directory.ErrInvalidPassword", password, err)
		}
	}
}

func TestPasswordAdapterRejectsNonUUIDIdentity(t *testing.T) {
	adapter := newPasswordAdapter(t)
	identity := directory.LocalIdentity{UserID: "user-1", Email: "admin@example.test"}
	if err := adapter.Create(context.Background(), identity, []byte("correct horse battery staple")); !errors.Is(err, directory.ErrInvalidIdentity) {
		t.Fatalf("Create() error = %v, want directory.ErrInvalidIdentity", err)
	}
}

func TestPasswordAdapterRejectsPasswordsBeyondBcryptLimit(t *testing.T) {
	adapter := newPasswordAdapter(t)
	identity := directory.LocalIdentity{UserID: "6d4c2a10-9b1a-4c44-9cb9-1f04f560c2c7", Email: "admin@example.test"}
	if err := adapter.Create(context.Background(), identity, []byte(strings.Repeat("a", 73))); !errors.Is(err, directory.ErrInvalidPassword) {
		t.Fatalf("Create() error = %v, want directory.ErrInvalidPassword", err)
	}
}

func TestPasswordReplacementRejectsEmptyInputWithoutChangingCredential(t *testing.T) {
	adapter := newPasswordAdapter(t)
	user := directory.LocalIdentity{UserID: uuid.NewString(), Email: "unchanged@example.test"}
	password := []byte("original-test-password")
	if err := adapter.Create(t.Context(), user, password); err != nil {
		t.Fatal(err)
	}
	if err := adapter.ReplacePassword(t.Context(), user, nil); !errors.Is(err, directory.ErrInvalidPassword) {
		t.Fatalf("ReplacePassword() = %v, want invalid password", err)
	}
	if _, valid, err := authenticatePassword(t.Context(), adapter, user.Email, password); err != nil || !valid {
		t.Fatal("rejected replacement changed the credential", err)
	}
	renamed := user
	renamed.Email = "renamed@example.test"
	if err := adapter.ReplacePassword(t.Context(), renamed, []byte("replacement-test-password")); !errors.Is(err, directory.ErrIdentityMissing) {
		t.Fatalf("replacement renamed identity: %v", err)
	}
	if _, valid, err := authenticatePassword(t.Context(), adapter, user.Email, password); err != nil || !valid {
		t.Fatal("replacement at another address changed the credential", err)
	}
}
