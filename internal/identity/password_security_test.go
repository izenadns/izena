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
func testSessionFor(user db.UserRecord) func(context.Context) (db.UserRecord, error) {
	return func(context.Context) (db.UserRecord, error) { return user, nil }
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
	service, err := NewUserService(repository, passwords, userAuthorizerFake{}, newUserRelationshipsFake(), revoker, []Provider{{ID: "local", Kind: "local"}}, PasswordSecurity{Locker: &testPasswordLocker{}, Sessions: revoker})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ResetPassword(t.Context(), authz.User(id.String()), id, []byte("replacement password")); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("administrative self-reset = %v", err)
	}
	if err := service.ResetPassword(t.Context(), authz.User("administrator"), id, []byte("replacement password")); err != nil {
		t.Fatal(err)
	}
	if len(passwords.revoked) != 1 || passwords.revoked[0] != id.String() || revoker.calls != 1 || !repository.users[0].MustChangePassword {
		t.Fatal("reset did not revoke both browser authorities and retain the change gate")
	}
}

func TestPasswordChangeRejectsSessionRevokedWhileWaitingForResetLock(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local", ID: id, Email: "person@example.test", Status: "active", MustChangePassword: true}}}
	passwords := &userPasswordFake{}
	active := true
	locker := &testPasswordLocker{before: func() { active = false }}
	service, err := NewPasswordChangeService(repository, passwords, locker)
	if err != nil {
		t.Fatal(err)
	}
	denied := errors.New("session revoked")
	err = service.Change(t.Context(), []byte("replacement password"), func(context.Context) (db.UserRecord, error) {
		if !active {
			return db.UserRecord{}, denied
		}
		return repository.users[0], nil
	})
	if !errors.Is(err, denied) || len(passwords.updated) != 0 || !repository.users[0].MustChangePassword {
		t.Fatal("stale authenticated request changed the password or cleared the gate")
	}
}

func TestAdministrativeResetStopsOnRevocationFailure(t *testing.T) {
	id := uuid.New()
	repository := &userRepositoryFake{users: []db.UserRecord{{IdentityProvider: "local", IdentityProviderKind: "local", ID: id, Email: "person@example.test", Status: "active"}}}
	failure := errors.New("session revocation unavailable")
	passwords, revoker := &userPasswordFake{}, &userSessionRevokerFake{err: failure}
	service, err := NewUserService(repository, passwords, userAuthorizerFake{}, newUserRelationshipsFake(), revoker, []Provider{{ID: "local", Kind: "local"}}, PasswordSecurity{Locker: &testPasswordLocker{}, Sessions: revoker})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ResetPassword(t.Context(), authz.User("administrator"), id, []byte("replacement password")); !errors.Is(err, failure) {
		t.Fatalf("reset without revocation = %v", err)
	}
	if repository.users[0].MustChangePassword || len(passwords.updated) != 0 {
		t.Fatal("failed revocation changed the password or set the change requirement")
	}
}

var _ SessionRevoker = (*userSessionRevokerFake)(nil)
