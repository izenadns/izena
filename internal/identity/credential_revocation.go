package identity

import (
	"context"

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
	RevokeIdentitySessions(context.Context, db.UserRecord) error
}

type CredentialRevoker struct {
	bindings credentialBindings
	native   nativeCredentialRevoker
}

func (r CredentialRevoker) DeleteUserCredentials(ctx context.Context, user db.UserRecord) error {
	// The terminal user status fences bindings until deletion cascades to them.
	if err := r.native.RevokeIdentitySessions(ctx, user); err != nil {
		return err
	}
	tokens, err := r.bindings.ListAPITokensByUser(ctx, user.ID)
	if err != nil {
		return err
	}
	return serviceaccount.RevokeOwnerCredentials(ctx, r.native, tokens)
}

func (r CredentialRevoker) RevokeBrowserSessions(ctx context.Context, user db.UserRecord) error {
	if err := r.native.RevokeIdentitySessions(ctx, user); err != nil {
		return err
	}
	return r.bindings.DeleteUserSessions(ctx, user.ID)
}

func NewCredentialRevoker(bindings credentialBindings, native nativeCredentialRevoker) (*CredentialRevoker, error) {
	if bindings == nil || native == nil {
		return nil, ErrInvalidUser
	}
	return &CredentialRevoker{bindings: bindings, native: native}, nil
}
