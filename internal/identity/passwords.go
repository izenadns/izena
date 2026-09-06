package identity

import (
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
