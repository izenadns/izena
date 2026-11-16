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
	service, err := NewUserService(repository, passwords, userAuthorizerFake{}, newUserRelationshipsFake(), revoker, []Provider{{ID: "local", Kind: "local"}}, locker)
	if err != nil {
		t.Fatal(err)
	}
	actor := authz.User(uuid.NewString())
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
	user, err := repository.UserByID(t.Context(), uuid.MustParse(identity.UserID))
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
		deletion <- service.Delete(t.Context(), actor, uuid.MustParse(identity.UserID))
	}()
	close(passwords.resume)
	if err := <-creation; err != nil {
		t.Fatalf("CreateWithProvider() error = %v", err)
	}
	if err := <-deletion; err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if _, err := repository.UserByID(t.Context(), uuid.MustParse(identity.UserID)); !errors.Is(err, db.ErrUserNotFound) {
		t.Fatalf("user after concurrent deletion = %v, want not found", err)
	}
	if passwords.exists || len(passwords.created) != 1 || len(passwords.deleted) != 1 {
		t.Fatal("concurrent deletion did not remove the completed password identity")
	}
}

func TestUserCreationRejectsActorDisabledWhileWaitingForMutationLock(t *testing.T) {
	for _, kind := range []string{"local", "oidc"} {
		t.Run(kind, func(t *testing.T) {
			repository, passwords := &userRepositoryFake{}, &userPasswordFake{}
			activity := &userPrincipalActivityFake{enabled: true}
			locker := &testPasswordLocker{before: func() { activity.enabled = false }}
			authorizer, err := authz.NewRequestAuthorizer(&userAdministrationChecker{}, activity, unavailableTestCredential, nil)
			if err != nil {
				t.Fatal(err)
			}
			revoker := &userSessionRevokerFake{}
			service, err := NewUserService(repository, passwords, authorizer, newUserRelationshipsFake(), revoker, []Provider{{ID: kind, Kind: kind}}, locker)
			if err != nil {
				t.Fatal(err)
			}
			var password []byte
			if kind == "local" {
				password = []byte("a temporary password")
			}
			_, err = service.CreateWithProvider(t.Context(), authz.User(uuid.NewString()), "person@example.test", "Example Person", kind, password)
			if !errors.Is(err, authz.ErrForbidden) {
				t.Fatalf("creation after actor disable = %v, want forbidden", err)
			}
			if len(repository.users) != 0 || len(passwords.created) != 0 {
				t.Fatal("disabled actor created an identity")
			}
		})
	}
}

type userCreationPasswords struct {
	userPasswordFake
	identities map[string]LocalIdentity
}

func (p *userCreationPasswords) Create(_ context.Context, identity LocalIdentity, _ []byte) error {
	if _, exists := p.identities[identity.Email]; exists {
		return ErrIdentityExists
	}
	p.identities[identity.Email] = identity
	return nil
}

func TestFailedLocalUserCreationPreservesAnotherUsersCredential(t *testing.T) {
	foreign := LocalIdentity{UserID: uuid.NewString(), Email: "person@example.test"}
	repository := &userRepositoryFake{}
	passwords := &userCreationPasswords{identities: map[string]LocalIdentity{foreign.Email: foreign}}
	service := newTestUserService(t, repository, passwords, userAuthorizerFake{})
	_, err := service.CreateWithProvider(t.Context(), authz.User(uuid.NewString()), foreign.Email, "New identity", "local", []byte(uuid.NewString()))
	if !errors.Is(err, ErrUserExists) || len(repository.users) != 0 {
		t.Fatalf("foreign credential conflict = %v; remaining new users=%d", err, len(repository.users))
	}
	if passwords.identities[foreign.Email] != foreign {
		t.Fatal("creation changed another user's credential")
	}
}
