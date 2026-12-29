package dex

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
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

func TestLocalCredentialStaysBoundToOwningUser(t *testing.T) {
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

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	for _, operation := range []struct {
		name string
		err  error
		want error
	}{
		{"duplicate same user", adapter.Create(ctx, directory.LocalIdentity{
			UserID: owner.UserID, Email: strings.ToUpper(owner.Email),
		}, []byte(replacement)), nil},
		{"duplicate other user", adapter.Create(ctx, other, []byte(replacement)), directory.ErrIdentityExists},
		{"canceled deletion", adapter.Delete(canceled, owner), context.Canceled},
		{"canceled replacement", adapter.ReplacePassword(canceled, owner, []byte(replacement), false), context.Canceled},
		{"delete other user", adapter.Delete(ctx, other), directory.ErrIdentityConflict},
		{"reset other user", adapter.ReplacePassword(ctx, other, []byte(replacement), false), directory.ErrIdentityConflict},
		{"reuse temporary password", adapter.ReplacePassword(ctx, owner, []byte(original), true), directory.ErrInvalidPassword},
		{"empty replacement", adapter.ReplacePassword(ctx, owner, nil, false), directory.ErrInvalidPassword},
		{"reset different address", adapter.ReplacePassword(ctx, directory.LocalIdentity{
			UserID: owner.UserID, Email: "different@example.test",
		}, []byte(replacement), false), directory.ErrIdentityMissing},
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
