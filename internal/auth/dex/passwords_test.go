package dex

import (
	"bytes"
	"errors"
	"log/slog"
	"testing"

	dexstorage "github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/config"
	directory "github.com/izenadns/izena/internal/identity"
)

func newPasswordRuntime() (*Runtime, dexstorage.Storage) {
	store := memory.New(slog.Default())
	runtime := &Runtime{sessionConfig: config.SessionConfig{PasswordMinLength: 12, PasswordMaxLength: 72}}
	runtime.active.Store(&runningIssuer{store: store})
	return runtime, store
}

func TestLocalCredentialStaysBoundToIzenaUser(t *testing.T) {
	ctx := t.Context()
	adapter, store := newPasswordRuntime()
	owner := directory.LocalIdentity{UserID: uuid.New(), Email: "Admin@Example.Test"}
	other := directory.LocalIdentity{UserID: uuid.New(), Email: owner.Email}
	original, replacement := uuid.NewString(), uuid.NewString()
	if err := adapter.Create(ctx, owner, []byte(original)); err != nil {
		t.Fatal(err)
	}
	first, err := store.GetPassword(ctx, owner.Email)
	if err != nil {
		t.Fatal(err)
	}

	for _, operation := range []struct {
		name string
		err  error
		want error
	}{
		{"duplicate same user", adapter.Create(ctx, owner, []byte(replacement)), nil},
		{"duplicate other user", adapter.Create(ctx, other, []byte(replacement)), directory.ErrIdentityExists},
		{"delete other user", adapter.Delete(ctx, other), directory.ErrIdentityConflict},
		{"reset other user", adapter.ReplacePassword(ctx, other, []byte(replacement)), directory.ErrIdentityConflict},
		{"empty replacement", adapter.ReplacePassword(ctx, owner, nil), directory.ErrInvalidPassword},
		{"reset different address", adapter.ReplacePassword(ctx, directory.LocalIdentity{
			UserID: owner.UserID, Email: "different@example.test",
		}, []byte(replacement)), directory.ErrIdentityMissing},
	} {
		if !errors.Is(operation.err, operation.want) {
			t.Fatalf("%s = %v, want %v", operation.name, operation.err, operation.want)
		}
	}

	if exists, err := adapter.Exists(ctx, other); err != nil || exists {
		t.Fatal("password existence was not bound to the owning user", err)
	}
	retained, err := store.GetPassword(ctx, owner.Email)
	if err != nil || retained.UserID != owner.UserID.String() || !bytes.Equal(retained.Hash, first.Hash) {
		t.Fatal("retry or rejected mutation changed the stored credential", err)
	}
}
