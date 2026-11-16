package identity

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type UserRelationships interface {
	EnsureAdministrationRetainedAfterRemoval(context.Context, authz.Principal) error
	DeletePrincipalGrants(context.Context, authz.Principal) error
}

// Disable fences authorization before revoking credentials. A failed cleanup
// leaves the identity disabled and can be retried without removing its grants.
func (s *UserService) Disable(ctx context.Context, actor authz.Principal, id uuid.UUID) (db.UserRecord, error) {
	var result db.UserRecord
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		if id == uuid.Nil {
			return ErrInvalidUserInput
		}
		if actor.Identity() == authz.User(id.String()) {
			return authz.ErrForbidden
		}
		current, err := s.userForMutation(lockContext, id)
		if err != nil {
			return err
		}
		if current.Status == "active" {
			if err := s.relationships.EnsureAdministrationRetainedAfterRemoval(lockContext, authz.User(id.String())); err != nil {
				return err
			}
			now := time.Now().UTC()
			current, err = s.users.SetUserStatus(lockContext, id, "disabled", &now)
			if err != nil {
				return userRepositoryError(err)
			}
		}
		if current.IdentityProvider == "local" {
			if err := s.passwords.SetEnabled(lockContext, LocalIdentity{UserID: id.String(), Email: current.Email}, false); err != nil {
				return err
			}
		}
		if err := s.revoker.RevokeBrowserSessions(lockContext, current); err != nil {
			return err
		}
		result = current
		return nil
	})
	if err != nil {
		return db.UserRecord{}, err
	}
	return result, nil
}

// Enable finishes revocation before restoring the directory authorization gate.
func (s *UserService) Enable(ctx context.Context, actor authz.Principal, id uuid.UUID) (db.UserRecord, error) {
	var result db.UserRecord
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		if id == uuid.Nil {
			return ErrInvalidUserInput
		}
		current, err := s.userForMutation(lockContext, id)
		if err != nil {
			return err
		}
		if current.Status == "active" {
			result = current
			return nil
		}
		if err := s.revoker.RevokeBrowserSessions(lockContext, current); err != nil {
			return err
		}
		result, err = activateUser(lockContext, s.users, s.passwords, current)
		return err
	})
	if err != nil {
		return db.UserRecord{}, err
	}
	return result, nil
}

// activateUser publishes the usable directory identity only after credential
// activation. A failed status acknowledgement leaves the credential intact.
func activateUser(ctx context.Context, users Users, passwords passwordActivation, user db.UserRecord) (db.UserRecord, error) {
	if user.IdentityProvider == "local" {
		identity := LocalIdentity{UserID: user.ID.String(), Email: user.Email}
		if err := passwords.SetEnabled(ctx, identity, true); err != nil {
			return db.UserRecord{}, userPasswordError(err)
		}
	}
	active, err := users.SetUserStatus(ctx, user.ID, "active", nil)
	return active, userRepositoryError(err)
}

func (s *UserService) Delete(ctx context.Context, actor authz.Principal, id uuid.UUID) error {
	return s.locker.Lock(ctx, func(lockContext context.Context) error {
		if err := s.authorizer.RequireGlobalAdministrator(lockContext, actor); err != nil {
			return err
		}
		if id == uuid.Nil {
			return ErrInvalidUserInput
		}
		if actor.Identity() == authz.User(id.String()) {
			return authz.ErrForbidden
		}
		current, err := s.users.UserByID(lockContext, id)
		if err != nil {
			return userRepositoryError(err)
		}
		principal := authz.User(id.String())
		if current.Status == "active" {
			if err := s.relationships.EnsureAdministrationRetainedAfterRemoval(lockContext, principal); err != nil {
				return err
			}
		}
		now := time.Now().UTC()
		if _, err := s.users.SetUserStatus(lockContext, id, db.IdentityStatusDeleting, &now); err != nil {
			return userRepositoryError(err)
		}
		if err := s.relationships.DeletePrincipalGrants(lockContext, principal); err != nil {
			return err
		}
		if err := s.revoker.DeleteUserCredentials(lockContext, current); err != nil {
			return err
		}
		if current.IdentityProvider == "local" {
			if err := s.passwords.Delete(lockContext, LocalIdentity{UserID: current.ID.String(), Email: current.Email}); err != nil {
				return userPasswordError(err)
			}
		}
		return userRepositoryError(s.users.DeleteUser(lockContext, id))
	})
}

func (s *UserService) userForMutation(ctx context.Context, id uuid.UUID) (db.UserRecord, error) {
	user, err := s.users.UserByID(ctx, id)
	if err != nil {
		return db.UserRecord{}, userRepositoryError(err)
	}
	if user.Status == db.IdentityStatusDeleting {
		return db.UserRecord{}, ErrUserDeleting
	}
	return user, nil
}
