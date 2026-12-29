package identity

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type pausedUserPasswordCreate struct {
	userPasswordFake
	entered chan LocalIdentity
	resume  chan struct{}
	exists  bool
}

func (p *pausedUserPasswordCreate) Create(ctx context.Context, identity LocalIdentity, password []byte) error {
	p.entered <- identity
	select {
	case <-p.resume:
		if err := p.userPasswordFake.Create(ctx, identity, password); err != nil {
			return err
		}
		p.exists = true
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (p *pausedUserPasswordCreate) Delete(ctx context.Context, identity LocalIdentity) error {
	if err := p.userPasswordFake.Delete(ctx, identity); err != nil {
		return err
	}
	p.exists = false
	return nil
}

func TestUserCreationFinishesCredentialsBeforeConcurrentDeletion(t *testing.T) {
	repository := &userRepositoryFake{}
	passwords := &pausedUserPasswordCreate{entered: make(chan LocalIdentity, 1), resume: make(chan struct{})}
	locker := &testPasswordLocker{}
	revoker := &userSessionRevokerFake{}
	service, err := NewUserService(repository, passwords, userAuthorizerFake{}, &userRelationshipsFake{}, revoker, []string{"local"}, locker)
	if err != nil {
		t.Fatal(err)
	}
	actor := authz.User(uuid.New())
	creation := make(chan error, 1)
	go func() {
		_, err := service.CreateWithProvider(t.Context(), actor, "person@example.test", "Example Person", "local", []byte("a temporary password"))
		creation <- err
	}()
	var identity LocalIdentity
	select {
	case identity = <-passwords.entered:
	case err := <-creation:
		t.Fatalf("creation ended before credential provisioning: %v", err)
	}
	// The directory record is visible but cannot be assigned access yet.
	user, err := repository.UserByID(t.Context(), identity.UserID)
	if err != nil || user.Status != "disabled" {
		t.Fatalf("user before credential provisioning = %q, %v; want disabled", user.Status, err)
	}
	// Deletion must wait for the credential authority to finish.
	if locker.mu.TryLock() {
		locker.mu.Unlock()
		close(passwords.resume)
		if err := <-creation; err != nil {
			t.Fatalf("creation cleanup failed: %v", err)
		}
		t.Fatal("user deletion can enter while its password is still being created")
	}
	deletion := make(chan error, 1)
	go func() {
		deletion <- service.Delete(t.Context(), actor, identity.UserID)
	}()
	close(passwords.resume)
	if err := <-creation; err != nil {
		t.Fatalf("CreateWithProvider() error = %v", err)
	}
	if err := <-deletion; err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if _, err := repository.UserByID(t.Context(), identity.UserID); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatalf("user after concurrent deletion = %v, want not found", err)
	}
	if passwords.exists || len(passwords.created) != 1 || len(passwords.deleted) != 1 {
		t.Fatal("concurrent deletion did not remove the completed password identity")
	}
}

func TestUserCreationRechecksAdministrationInsideLock(t *testing.T) {
	repository, passwords := &userRepositoryFake{}, &userPasswordFake{}
	authorizer := &userAuthorizerFake{}
	locker := &testPasswordLocker{before: func() { authorizer.err = authz.ErrForbidden }}
	service, err := NewUserService(repository, passwords, authorizer, &userRelationshipsFake{}, &userSessionRevokerFake{}, []string{"oidc"}, locker)
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.CreateWithProvider(t.Context(), authz.User(uuid.New()), "person@example.test", "Example Person", "oidc", nil)
	if !errors.Is(err, authz.ErrForbidden) || len(repository.users) != 0 {
		t.Fatalf("creation after access was revoked = %v, reserved %d identities", err, len(repository.users))
	}
}

func TestFailedLocalUserCreationPreservesAnotherUsersCredential(t *testing.T) {
	repository := &userRepositoryFake{}
	passwords := &userPasswordFake{fail: ErrIdentityExists}
	service := newTestUserService(t, repository, passwords, userAuthorizerFake{})
	_, err := service.CreateWithProvider(t.Context(), authz.User(uuid.New()), "person@example.test", "New identity", "local", []byte(uuid.NewString()))
	if !errors.Is(err, ErrUserExists) || len(repository.users) != 0 {
		t.Fatalf("foreign credential conflict = %v; remaining new users=%d", err, len(repository.users))
	}
	if len(passwords.deleted) != 0 || len(passwords.updated) != 0 {
		t.Fatal("conflict cleanup tried to change another user's credential")
	}
}
