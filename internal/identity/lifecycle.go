package identity

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type UserRelationships interface {
	EnsureAdministrationRetainedAfterRemoval(context.Context, authz.Principal, *bool) error
	DeletePrincipalGrants(context.Context, authz.Principal) error
}

// Disable fences authorization before revoking credentials. A failed cleanup
// leaves the identity disabled and can be retried without removing its grants.
func (s *UserService) Disable(ctx context.Context, actor authz.Principal, id uuid.UUID) (db.UserRecord, error) {
	return s.setStatus(ctx, actor, id, "disabled")
}

// Enable finishes revocation before restoring the directory authorization gate.
func (s *UserService) Enable(ctx context.Context, actor authz.Principal, id uuid.UUID) (db.UserRecord, error) {
	return s.setStatus(ctx, actor, id, "active")
}

func (s *UserService) setStatus(ctx context.Context, actor authz.Principal, id uuid.UUID, status string) (db.UserRecord, error) {
	var result db.UserRecord
	err := s.locker.Lock(ctx, func(lockContext context.Context) error {
		current, err := s.userForStatusChange(lockContext, actor, id, status)
		if err != nil {
			return err
		}
		if status == "active" && current.Status == "active" {
			result = current
			return nil
		}
		if status == "disabled" && current.Status == "active" {
			now := time.Now().UTC()
			current, err = s.users.SetUserStatus(lockContext, id, status, &now)
			if err != nil {
				return err
			}
		}
		if err := s.revoker.RevokeBrowserSessions(lockContext, current); err != nil {
			return err
		}
		if status == "active" {
			if current.IdentityProvider == "local" {
				if exists, err := s.passwords.Exists(lockContext, LocalIdentity{UserID: id, Email: current.Email}); err != nil || !exists {
					return ErrUserProvisioning
				}
			}
			current, err = s.users.SetUserStatus(lockContext, id, "active", nil)
		}
		result = current
		return err
	})
	if err != nil {
		return db.UserRecord{}, err
	}
	return result, nil
}

func (s *UserService) Delete(ctx context.Context, actor authz.Principal, id uuid.UUID) error {
	return s.locker.Lock(ctx, func(lockContext context.Context) error {
		current, err := s.userForStatusChange(lockContext, actor, id, db.IdentityStatusDeleting)
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		if _, err := s.users.SetUserStatus(lockContext, id, db.IdentityStatusDeleting, &now); err != nil {
			return err
		}
		if err := s.relationships.DeletePrincipalGrants(lockContext, authz.User(id)); err != nil {
			return err
		}
		if err := s.revoker.DeleteUserCredentials(lockContext, current); err != nil {
			return err
		}
		if current.IdentityProvider == "local" {
			if err := s.passwords.Delete(lockContext, LocalIdentity{UserID: current.ID, Email: current.Email}); err != nil {
				return userPasswordError(err)
			}
		}
		return s.users.DeleteUser(lockContext, id)
	})
}

// userForStatusChange checks actor and owner retention under the mutation lock.
// An incomplete deletion can only be retried as a deletion.
func (s *UserService) userForStatusChange(ctx context.Context, actor authz.Principal, id uuid.UUID, status string) (db.UserRecord, error) {
	if err := s.authorizer.RequireGlobalAdministrator(ctx, actor); err != nil {
		return db.UserRecord{}, err
	}
	if id == uuid.Nil {
		return db.UserRecord{}, ErrInvalidUserInput
	}
	principal := authz.User(id)
	if status != "active" && actor.Identity() == principal {
		return db.UserRecord{}, authz.ErrForbidden
	}
	user, err := s.userForMutation(ctx, id, status == db.IdentityStatusDeleting)
	if err != nil {
		return db.UserRecord{}, err
	}
	if user.Status == "active" && status != "active" {
		err = s.relationships.EnsureAdministrationRetainedAfterRemoval(ctx, principal, new(userEligibleForRetention(user, s.providers)))
	}
	return user, err
}

func (s *UserService) userForMutation(ctx context.Context, id uuid.UUID, retryingDeletion bool) (db.UserRecord, error) {
	user, err := s.users.UserByID(ctx, id)
	if err != nil {
		return db.UserRecord{}, err
	}
	if user.Status == db.IdentityStatusDeleting && !retryingDeletion {
		return db.UserRecord{}, ErrUserDeleting
	}
	return user, nil
}
