package identity

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type testPasswordLocker struct {
	mu     sync.Mutex
	before func()
}

func (l *testPasswordLocker) Lock(ctx context.Context, fn func(context.Context) error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.before != nil {
		l.before()
	}
	return fn(ctx)
}
func TestAdministrativeResetRevokesSessionsBeforeReplacingPassword(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local", ID: id, Email: "person@example.test", Status: "active"}}}
	passwords, revoker := &userPasswordFake{}, &userSessionRevokerFake{}
	revoker.before = func(_ context.Context, userID uuid.UUID) error {
		if userID != id || repository.users[0].MustChangePassword || len(passwords.updated) != 0 {
			t.Fatal("reset modified the password or change requirement before revoking sessions")
		}
		return nil
	}
	service, err := NewUserService(repository, passwords, userAuthorizerFake{}, newUserRelationshipsFake(), revoker, []Provider{{ID: "local", Kind: "local"}}, &testPasswordLocker{})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ResetPassword(t.Context(), authz.User(id), id, []byte("replacement password")); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("administrative self-reset = %v", err)
	}
	if err := service.ResetPassword(t.Context(), authz.User(uuid.New()), id, []byte("replacement password")); err != nil {
		t.Fatal(err)
	}
	if revoker.calls != 1 || len(revoker.deleted) != 0 || len(passwords.updated) != 1 || !repository.users[0].MustChangePassword {
		t.Fatal("reset did not revoke browser access and retain the password-change gate")
	}
}

func TestAdministrativeResetStopsOnRevocationFailure(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local", ID: id, Email: "person@example.test", Status: "active"}}}
	failure := errors.New("session revocation unavailable")
	passwords, revoker := &userPasswordFake{}, &userSessionRevokerFake{err: failure}
	service, err := NewUserService(repository, passwords, userAuthorizerFake{}, newUserRelationshipsFake(), revoker, []Provider{{ID: "local", Kind: "local"}}, &testPasswordLocker{})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ResetPassword(t.Context(), authz.User(uuid.New()), id, []byte("replacement password")); !errors.Is(err, failure) {
		t.Fatalf("reset without revocation = %v", err)
	}
	if repository.users[0].MustChangePassword || len(passwords.updated) != 0 {
		t.Fatal("failed revocation changed the password or set the change requirement")
	}
}
