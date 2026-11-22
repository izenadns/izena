package dex

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	directory "github.com/izenadns/izena/internal/identity"

	dexstorage "github.com/dexidp/dex/storage"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

// PasswordAdapter manages local identities through Dex's supported storage
// interface. Password hashes never enter Izena-owned tables or this package's
// public models.
type PasswordAdapter struct {
	storage *Storage
	minLen  int
	maxLen  int
}

// SetEnabled changes Dex account blocking. Enabling requires a password
// bound to the supplied address and user ID.
func (a *PasswordAdapter) SetEnabled(ctx context.Context, identity directory.LocalIdentity, enabled bool) error {
	if err := validateIdentity(identity); err != nil {
		return err
	}
	store, err := a.store()
	if err != nil {
		return err
	}
	var blockedUntil time.Time
	if enabled {
		exists, err := hasBoundPassword(ctx, store, identity)
		if err != nil {
			return err
		}
		if !exists {
			return directory.ErrIdentityMissing
		}
	} else {
		blockedUntil = time.Now().AddDate(100, 0, 0)
	}
	err = store.UpdateUserIdentity(ctx, identity.UserID, "local", func(current dexstorage.UserIdentity) (dexstorage.UserIdentity, error) {
		current.BlockedUntil = blockedUntil
		return current, nil
	})
	if errors.Is(err, dexstorage.ErrNotFound) {
		if enabled {
			return nil // No stored block to clear.
		}
		err = store.CreateUserIdentity(ctx, dexstorage.UserIdentity{
			UserID: identity.UserID, ConnectorID: "local", BlockedUntil: blockedUntil,
		})
	}
	if err != nil {
		return directory.ErrIdentityConflict
	}
	return nil
}

func NewPasswordAdapter(storage *Storage, minLen, maxLen int) (*PasswordAdapter, error) {
	if storage == nil || minLen < 1 || maxLen < minLen {
		return nil, directory.ErrInvalidIdentity
	}
	return &PasswordAdapter{storage: storage, minLen: minLen, maxLen: maxLen}, nil
}

// Create provisions a local Dex password identity. A duplicate with the same
// stable user ID is treated as success, which makes bootstrap retries safe and
// avoids replacing a password after the first completed start.
func (a *PasswordAdapter) Create(ctx context.Context, identity directory.LocalIdentity, password []byte) error {
	if err := validateIdentity(identity); err != nil {
		return err
	}
	identity.Email = strings.ToLower(identity.Email)
	if err := a.ValidatePassword(password); err != nil {
		return err
	}
	store, err := a.store()
	if err != nil {
		return err
	}
	hash, err := bcrypt.GenerateFromPassword(password, bcrypt.DefaultCost)
	if err != nil {
		return directory.ErrInvalidPassword
	}
	err = store.CreatePassword(ctx, dexstorage.Password{
		Email:             identity.Email,
		Hash:              hash,
		Username:          identity.Email,
		PreferredUsername: identity.Email,
		UserID:            identity.UserID,
	})
	if errors.Is(err, dexstorage.ErrAlreadyExists) {
		stored, getErr := store.GetPassword(ctx, identity.Email)
		if getErr != nil {
			return directory.ErrIdentityConflict
		}
		if stored.UserID == identity.UserID {
			return nil
		}
		return directory.ErrIdentityExists
	}
	if err != nil {
		return directory.ErrIdentityConflict
	}
	return nil
}

// Delete removes a local credential and its native identity after session
// revocation. A missing credential is expected when retrying partial cleanup.
func (a *PasswordAdapter) Delete(ctx context.Context, identity directory.LocalIdentity) error {
	if err := validateIdentity(identity); err != nil {
		return err
	}
	store, err := a.store()
	if err != nil {
		return err
	}
	email := strings.ToLower(identity.Email)
	password, err := store.GetPassword(ctx, email)
	if !errors.Is(err, dexstorage.ErrNotFound) {
		if err != nil || password.UserID != identity.UserID {
			return directory.ErrIdentityConflict
		}
		if err := store.DeletePassword(ctx, email); err != nil && !errors.Is(err, dexstorage.ErrNotFound) {
			return directory.ErrIdentityConflict
		}
	}
	if err := store.DeleteUserIdentity(ctx, identity.UserID, "local"); err != nil && !errors.Is(err, dexstorage.ErrNotFound) {
		return directory.ErrIdentityConflict
	}
	return nil
}

// Exists verifies that the Dex identity for an Izena user is still present
// and bound to the expected stable user ID, without returning password material.
func (a *PasswordAdapter) Exists(ctx context.Context, identity directory.LocalIdentity) (bool, error) {
	if err := validateIdentity(identity); err != nil {
		return false, err
	}
	store, err := a.store()
	if err != nil {
		return false, err
	}
	return hasBoundPassword(ctx, store, identity)
}

func hasBoundPassword(ctx context.Context, store dexstorage.Storage, identity directory.LocalIdentity) (bool, error) {
	stored, err := store.GetPassword(ctx, strings.ToLower(identity.Email))
	if errors.Is(err, dexstorage.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, directory.ErrIdentityConflict
	}
	return stored.UserID == identity.UserID, nil
}

func (a *PasswordAdapter) store() (dexstorage.Storage, error) {
	if a == nil || a.storage == nil {
		return nil, directory.ErrIdentityConflict
	}
	store, err := a.storage.storeBackend()
	if err != nil {
		return nil, directory.ErrPasswordUnavailable
	}
	return store, nil
}

// ValidatePassword checks the configured password policy without touching
// Dex. User administration uses this before creating project-owned records so
// invalid credentials cannot leave compensating state behind.
func (a *PasswordAdapter) ValidatePassword(password []byte) error {
	// Dex stores passwords as bcrypt hashes. bcrypt accepts at most 72 bytes,
	// regardless of the configured character bound.
	if a == nil || !utf8.Valid(password) || len(password) > 72 {
		return directory.ErrInvalidPassword
	}
	length := utf8.RuneCount(password)
	if length < a.minLen || length > a.maxLen {
		return directory.ErrInvalidPassword
	}
	return nil
}

func validateIdentity(identity directory.LocalIdentity) error {
	if strings.TrimSpace(identity.UserID) != identity.UserID || identity.UserID == "" || strings.TrimSpace(identity.Email) != identity.Email || identity.Email == "" {
		return directory.ErrInvalidIdentity
	}
	parsed, err := uuid.Parse(identity.UserID)
	if err != nil || parsed == uuid.Nil || parsed.String() != identity.UserID {
		return directory.ErrInvalidIdentity
	}
	return nil
}

// ReplacePassword changes the credential at the identity's current address.
func (a *PasswordAdapter) ReplacePassword(ctx context.Context, identity directory.LocalIdentity, password []byte) error {
	if err := validateIdentity(identity); err != nil {
		return err
	}
	if err := a.ValidatePassword(password); err != nil {
		return err
	}
	store, err := a.store()
	if err != nil {
		return err
	}
	email := strings.ToLower(identity.Email)
	hash, err := bcrypt.GenerateFromPassword(password, bcrypt.DefaultCost)
	if err != nil {
		return directory.ErrInvalidPassword
	}
	err = store.UpdatePassword(ctx, email, func(current dexstorage.Password) (dexstorage.Password, error) {
		if current.UserID != identity.UserID {
			return current, directory.ErrIdentityConflict
		}
		current.Hash = hash
		return current, nil
	})
	switch {
	case errors.Is(err, dexstorage.ErrNotFound):
		return directory.ErrIdentityMissing
	case errors.Is(err, directory.ErrIdentityConflict):
		return err
	case err != nil:
		return directory.ErrPasswordUnavailable
	default:
		return nil
	}
}
