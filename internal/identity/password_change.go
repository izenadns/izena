package identity

import (
	"context"
	"errors"

	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/db"
)

var ErrPasswordChangeRequired = errors.New("password_change_required")

// ChangePassword uses the browser identity revalidated under the same lock as resets.
func (s *UserService) ChangePassword(ctx context.Context, newPassword []byte) error {
	return s.locker.Lock(ctx, func(ctx context.Context) error {
		user, ok := session.VerifiedBrowserUser(ctx, true)
		if !ok {
			return ErrInvalidUser
		}
		return s.changeLocalPassword(ctx, user, newPassword)
	})
}

func (s *UserService) changeLocalPassword(ctx context.Context, user db.UserRecord, password []byte) error {
	if user.IdentityProvider != "local" {
		return ErrProviderManaged
	}
	if err := s.passwords.ReplacePassword(ctx, LocalIdentity{UserID: user.ID, Email: user.Email}, password); err != nil {
		return userPasswordError(err)
	}
	if user.MustChangePassword {
		return s.users.SetUserMustChangePassword(ctx, user.ID, false)
	}
	return nil
}
