package identity

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
)

var (
	ErrInvalidIdentity  = errors.New("invalid identity")
	ErrInvalidPassword  = errors.New("invalid password")
	ErrIdentityExists   = errors.New("identity already exists")
	ErrIdentityMissing  = errors.New("identity not found")
	ErrIdentityConflict = errors.New("identity conflicts with stored record")
)

var ErrPasswordUnavailable = errors.New("password authority unavailable")

// LocalIdentity is the application identity bound to a local password.
type LocalIdentity struct {
	UserID uuid.UUID
	Email  string
}

func (i LocalIdentity) Valid() bool {
	return i.UserID != uuid.Nil && i.Email != "" && strings.TrimSpace(i.Email) == i.Email
}

// ValidateLocalPassword applies the configured length policy and the local
// password store's bcrypt byte limit.
func ValidateLocalPassword(password []byte, minLength, maxLength int) error {
	if minLength < 1 || !utf8.Valid(password) || len(password) > 72 || bytes.ContainsAny(password, "\r\n") {
		return ErrInvalidPassword
	}
	if length := utf8.RuneCount(password); length < minLength || length > maxLength {
		return ErrInvalidPassword
	}
	return nil
}

// PasswordManager is the project-owned credential boundary for administrator
// user operations. Implementations keep password hashes outside Izena.
type PasswordManager interface {
	Exists(context.Context, LocalIdentity) (bool, error)
	ReplacePassword(ctx context.Context, identity LocalIdentity, password []byte, mustDiffer bool) error
	ValidatePassword([]byte) error
	Create(context.Context, LocalIdentity, []byte) error
	Delete(context.Context, LocalIdentity) error
}
