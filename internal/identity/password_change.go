package identity

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

var ErrPasswordChangeRequired = errors.New("password_change_required")

type PasswordUpdater interface {
	ReplacePassword(context.Context, LocalIdentity, []byte) error
	ValidatePassword([]byte) error
}

type passwordGate interface {
	SetUserMustChangePassword(context.Context, uuid.UUID, bool) error
}

// PasswordChangeService gates credential mutation and clears the requirement
// only after Dex confirms the password replacement.
type PasswordChangeService struct {
	gate      passwordGate
	passwords PasswordUpdater
	locker    locking.Locker
}

func NewPasswordChangeService(gate passwordGate, passwords PasswordUpdater, locker locking.Locker) (*PasswordChangeService, error) {
	if gate == nil || passwords == nil || locker == nil {
		return nil, ErrInvalidUser
	}
	return &PasswordChangeService{gate: gate, passwords: passwords, locker: locker}, nil
}

func (s *PasswordChangeService) Change(ctx context.Context, newPassword []byte, revalidate func(context.Context) (db.UserRecord, error)) error {
	if revalidate == nil {
		return ErrInvalidUser
	}
	if err := s.passwords.ValidatePassword(newPassword); err != nil {
		return err
	}

	return s.locker.Lock(ctx, func(lockContext context.Context) error {
		// Authentication performed before waiting on the lock can be stale:
		// an administrator may have reset this password in the meantime.
		user, err := revalidate(lockContext)
		if err != nil {
			return err
		}
		return s.changeLocked(lockContext, user, newPassword)
	})
}

func (s *PasswordChangeService) changeLocked(ctx context.Context, user db.UserRecord, newPassword []byte) error {
	if user.ID == uuid.Nil {
		return ErrInvalidUser
	}
	if user.IdentityProvider != "local" {
		return ErrProviderManaged
	}
	if user.Status != "active" {
		return ErrInvalidUser
	}
	if err := s.passwords.ReplacePassword(ctx, LocalIdentity{UserID: user.ID.String(), Email: user.Email}, newPassword); err != nil {
		return userPasswordError(err)
	}
	if user.MustChangePassword {
		return userRepositoryError(s.gate.SetUserMustChangePassword(ctx, user.ID, false))
	}
	return nil
}
