package identity

import (
	"context"
	"errors"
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
	UserID string
	Email  string
}

type passwordActivation interface {
	SetEnabled(context.Context, LocalIdentity, bool) error
}

// PasswordManager is the project-owned credential boundary for administrator
// user operations. Implementations keep password hashes outside Izena.
type PasswordManager interface {
	passwordActivation
	Create(context.Context, LocalIdentity, []byte) error
	ReplacePassword(context.Context, LocalIdentity, []byte) error
	ValidatePassword([]byte) error
	RevokeSessions(context.Context, string) error
}
