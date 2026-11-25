package dex

import (
	"context"
	"errors"
	"strings"

	"github.com/dexidp/dex/server/connectors"
	dexstorage "github.com/dexidp/dex/storage"
	directory "github.com/izenadns/izena/internal/identity"
	"golang.org/x/crypto/bcrypt"
)

// Create retries safely without replacing an existing user's password.
func (a *Runtime) Create(ctx context.Context, identity directory.LocalIdentity, password []byte) error {
	store, hash, err := a.preparePassword(identity, password)
	if err != nil {
		return err
	}
	email := strings.ToLower(identity.Email)
	err = store.CreatePassword(ctx, dexstorage.Password{
		Email: email, Hash: hash, UserID: identity.UserID.String(), Username: email, PreferredUsername: email,
	})
	if errors.Is(err, dexstorage.ErrAlreadyExists) {
		err = passwordBinding(ctx, store, identity)
		if errors.Is(err, directory.ErrIdentityExists) {
			return err
		}
	}
	return dexLifecycleError(directory.ErrIdentityConflict, err)
}

// Delete removes a local credential and its native identity after session
// revocation. A missing credential is expected when retrying partial cleanup.
func (a *Runtime) Delete(ctx context.Context, identity directory.LocalIdentity) error {
	store, err := a.localStore(identity)
	if err != nil {
		return err
	}
	err = passwordBinding(ctx, store, identity)
	if err == nil {
		err = store.DeletePassword(ctx, identity.Email)
	}
	if err != nil && !errors.Is(err, directory.ErrIdentityMissing) && !errors.Is(err, dexstorage.ErrNotFound) {
		return dexLifecycleError(directory.ErrIdentityConflict, err)
	}
	err = store.DeleteUserIdentity(ctx, identity.UserID.String(), connectors.LocalConnector)
	if errors.Is(err, dexstorage.ErrNotFound) {
		return nil
	}
	return dexLifecycleError(directory.ErrIdentityConflict, err)
}

// Exists verifies that the Dex identity for an Izena user is still present
// and bound to the expected stable user ID, without returning password material.
func (a *Runtime) Exists(ctx context.Context, identity directory.LocalIdentity) (bool, error) {
	store, err := a.localStore(identity)
	if err != nil {
		return false, err
	}
	err = passwordBinding(ctx, store, identity)
	if errors.Is(err, directory.ErrIdentityMissing) || errors.Is(err, directory.ErrIdentityExists) {
		return false, nil
	}
	return err == nil, err
}

func passwordBinding(ctx context.Context, store dexstorage.Storage, identity directory.LocalIdentity) error {
	stored, err := store.GetPassword(ctx, identity.Email)
	switch {
	case errors.Is(err, dexstorage.ErrNotFound):
		return directory.ErrIdentityMissing
	case err != nil:
		return directory.ErrIdentityConflict
	case stored.UserID != identity.UserID.String():
		return directory.ErrIdentityExists
	default:
		return nil
	}
}

func (a *Runtime) localStore(identity directory.LocalIdentity) (dexstorage.Storage, error) {
	if !identity.Valid() {
		return nil, directory.ErrInvalidIdentity
	}
	current := a.currentIssuer()
	if current == nil {
		return nil, directory.ErrPasswordUnavailable
	}
	return current.store, nil
}

func (a *Runtime) ValidatePassword(password []byte) error {
	if a == nil {
		return directory.ErrInvalidPassword
	}
	return directory.ValidateLocalPassword(password, a.sessionConfig.PasswordMinLength, a.sessionConfig.PasswordMaxLength)
}

func (a *Runtime) preparePassword(identity directory.LocalIdentity, password []byte) (dexstorage.Storage, []byte, error) {
	store, err := a.localStore(identity)
	if err != nil {
		return nil, nil, err
	}
	if err := a.ValidatePassword(password); err != nil {
		return nil, nil, err
	}
	hash, err := bcrypt.GenerateFromPassword(password, bcrypt.DefaultCost)
	if err != nil {
		return nil, nil, directory.ErrInvalidPassword
	}
	return store, hash, nil
}

// ReplacePassword changes the credential at the identity's current address.
func (a *Runtime) ReplacePassword(ctx context.Context, identity directory.LocalIdentity, password []byte) error {
	store, hash, err := a.preparePassword(identity, password)
	if err != nil {
		return err
	}
	err = store.UpdatePassword(ctx, identity.Email, func(current dexstorage.Password) (dexstorage.Password, error) {
		// Dex's admin update takes only an email. Check the stable owner
		// inside the storage update so reset cannot replace another user's hash.
		if current.UserID != identity.UserID.String() {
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
	default:
		return dexLifecycleError(directory.ErrPasswordUnavailable, err)
	}
}
