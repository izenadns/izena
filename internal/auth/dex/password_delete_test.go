package dex

import (
	"context"
	"errors"
	"testing"

	dexstorage "github.com/dexidp/dex/storage"
	"github.com/google/uuid"
	directory "github.com/izenadns/izena/internal/identity"
)

type interruptedPasswordDeletion struct {
	dexstorage.Storage
}

func (interruptedPasswordDeletion) DeletePassword(context.Context, string) error {
	return errors.New("password storage unavailable")
}

func TestPasswordDeletionCanBeRetriedWithoutRemovingNativeBlock(t *testing.T) {
	adapter := newPasswordAdapter(t)
	owner := directory.LocalIdentity{UserID: uuid.NewString(), Email: "owner@example.test"}
	if err := adapter.Create(t.Context(), owner, []byte(uuid.NewString())); err != nil {
		t.Fatal(err)
	}
	if err := adapter.SetEnabled(t.Context(), owner, false); err != nil {
		t.Fatal(err)
	}
	store := adapter.storage.store
	adapter.storage.store = interruptedPasswordDeletion{store}
	if err := adapter.Delete(t.Context(), owner); !errors.Is(err, directory.ErrIdentityConflict) {
		t.Fatal("incomplete deletion did not report failure", err)
	}
	native, err := store.GetUserIdentity(t.Context(), owner.UserID, "local")
	if err != nil || native.BlockedUntil.IsZero() {
		t.Fatal("incomplete deletion removed the native identity block", err)
	}

	adapter.storage.store = store
	if err := adapter.Delete(t.Context(), owner); err != nil {
		t.Fatal("credential deletion could not finish cleanup", err)
	}
	if _, err := store.GetPassword(t.Context(), owner.Email); !errors.Is(err, dexstorage.ErrNotFound) {
		t.Fatal("successful deletion retained the password", err)
	}
	if _, err := store.GetUserIdentity(t.Context(), owner.UserID, "local"); !errors.Is(err, dexstorage.ErrNotFound) {
		t.Fatal("successful deletion retained the native identity", err)
	}
}
