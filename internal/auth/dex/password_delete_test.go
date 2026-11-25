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

func TestPasswordDeletionRetainsNativeIdentityUntilCredentialDeletionSucceeds(t *testing.T) {
	adapter, store := newPasswordRuntime()
	owner := directory.LocalIdentity{UserID: uuid.New(), Email: "owner@example.test"}
	if err := adapter.Create(t.Context(), owner, []byte(uuid.NewString())); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateUserIdentity(t.Context(), dexstorage.UserIdentity{UserID: owner.UserID.String(), ConnectorID: "local"}); err != nil {
		t.Fatal(err)
	}
	adapter.active.Store(&runningIssuer{store: interruptedPasswordDeletion{store}})
	if err := adapter.Delete(t.Context(), owner); !errors.Is(err, directory.ErrIdentityConflict) {
		t.Fatal("incomplete deletion did not report failure", err)
	}
	if _, err := store.GetUserIdentity(t.Context(), owner.UserID.String(), "local"); err != nil {
		t.Fatal("incomplete deletion removed the native identity", err)
	}

	adapter.active.Store(&runningIssuer{store: store})
	for range 2 {
		if err := adapter.Delete(t.Context(), owner); err != nil {
			t.Fatal("credential deletion could not finish cleanup", err)
		}
	}
	if _, err := store.GetPassword(t.Context(), owner.Email); !errors.Is(err, dexstorage.ErrNotFound) {
		t.Fatal("successful deletion retained the password", err)
	}
	if _, err := store.GetUserIdentity(t.Context(), owner.UserID.String(), "local"); !errors.Is(err, dexstorage.ErrNotFound) {
		t.Fatal("successful deletion retained the native identity", err)
	}
}
