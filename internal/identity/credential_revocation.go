package identity

import (
	"context"
	"crypto/sha256"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/serviceaccount"
)

type credentialBindings interface {
	DeleteUserSessions(context.Context, uuid.UUID) error
	ListAPITokensByUser(context.Context, uuid.UUID) ([]db.APITokenRecord, error)
}

type nativeCredentialRevoker interface {
	serviceaccount.CredentialRevoker
	RevokeLocalUserSessions(context.Context, uuid.UUID) error
	RevokeIdentitySessions(context.Context, [sha256.Size]byte) error
}

type CredentialRevoker struct {
	bindings credentialBindings
	native   nativeCredentialRevoker
}

func (r CredentialRevoker) DeleteUserCredentials(ctx context.Context, user db.UserRecord) error {
	// The terminal user status fences bindings until deletion cascades to them.
	if err := r.revokeNativeSessions(ctx, user); err != nil {
		return err
	}
	tokens, err := r.bindings.ListAPITokensByUser(ctx, user.ID)
	if err != nil {
		return err
	}
	return serviceaccount.RevokeOwnerCredentials(ctx, r.native, tokens)
}

func (r CredentialRevoker) RevokeBrowserSessions(ctx context.Context, user db.UserRecord) error {
	if err := r.revokeNativeSessions(ctx, user); err != nil {
		return err
	}
	return r.bindings.DeleteUserSessions(ctx, user.ID)
}

func (r CredentialRevoker) revokeNativeSessions(ctx context.Context, user db.UserRecord) error {
	if user.IdentityProvider == "local" {
		return r.native.RevokeLocalUserSessions(ctx, user.ID)
	}
	if user.UpstreamKey == nil {
		return nil
	}
	if len(user.UpstreamKey) != sha256.Size {
		return ErrInvalidIdentity
	}
	return r.native.RevokeIdentitySessions(ctx, [sha256.Size]byte(user.UpstreamKey))
}

func NewCredentialRevoker(bindings credentialBindings, native nativeCredentialRevoker) (*CredentialRevoker, error) {
	if bindings == nil || native == nil {
		return nil, ErrInvalidUser
	}
	return &CredentialRevoker{bindings: bindings, native: native}, nil
}
