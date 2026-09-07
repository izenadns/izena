package db

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db/sqlc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// ExternalIdentity is the validated directory projection of a federated login.
type ExternalIdentity struct {
	UpstreamKey     [sha256.Size]byte
	ConnectorID     string
	ProviderKind    string
	Email           string
	NormalizedEmail string
	DisplayName     string
	EmailVerified   bool
}

// ResolveExternalIdentity binds a federated account while the caller holds
// the shared membership mutation lock.
func (p *Pool) ResolveExternalIdentity(ctx context.Context, identity ExternalIdentity) (UserRecord, error) {
	bound, err := p.queries(ctx).GetBoundIdentityUser(ctx, identity.UpstreamKey[:])
	switch {
	case err == nil:
		user := userRecord(bound)
		if user.IdentityProvider != identity.ConnectorID || user.IdentityProviderKind != identity.ProviderKind {
			return UserRecord{}, ErrUserConflict
		}
		if user.Email != identity.Email || user.DisplayName != identity.DisplayName {
			return p.updateExternalUserProfile(ctx, user.ID, identity)
		}
		return user, nil
	case errors.Is(err, pgx.ErrNoRows):
		return p.bindExternalUser(ctx, identity)
	default:
		return UserRecord{}, &Error{Operation: "load verified identity", Kind: ErrQuery, cause: err}
	}
}

func (p *Pool) updateExternalUserProfile(ctx context.Context, id uuid.UUID, identity ExternalIdentity) (UserRecord, error) {
	updated, err := p.queries(ctx).UpdateExternalUserProfile(ctx, sqlc.UpdateExternalUserProfileParams{
		ID: uuidParam(id), Email: identity.Email, NormalizedEmail: identity.NormalizedEmail, DisplayName: identity.DisplayName,
		UpdatedAt: timestamptz(time.Now()),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return UserRecord{}, ErrUserNotFound
	}
	if err != nil {
		kind := ErrQuery
		if isUniqueViolation(err) {
			kind = ErrUserConflict
		}
		return UserRecord{}, &Error{Operation: "update external user profile", Kind: kind, cause: err}
	}
	return userRecord(updated), nil
}

func (p *Pool) bindExternalUser(ctx context.Context, identity ExternalIdentity) (UserRecord, error) {
	queries := p.queries(ctx)
	reserved, err := queries.GetPendingExternalUser(ctx, sqlc.GetPendingExternalUserParams{
		IdentityProviderKind: identity.ProviderKind, NormalizedEmail: identity.NormalizedEmail,
	})
	switch {
	case err == nil:
		if !identity.EmailVerified {
			return UserRecord{}, ErrUserConflict
		}
		updated, updateErr := queries.BindUserIdentityProvider(ctx, sqlc.BindUserIdentityProviderParams{
			ID:               reserved.ID,
			IdentityProvider: pgtype.Text{String: identity.ConnectorID, Valid: true},
			UpstreamKey:      identity.UpstreamKey[:],
			Email:            identity.Email,
			NormalizedEmail:  identity.NormalizedEmail,
			DisplayName:      identity.DisplayName,
			UpdatedAt:        timestamptz(time.Now()),
		})
		if updateErr != nil {
			kind := ErrQuery
			if isUniqueViolation(updateErr) {
				kind = ErrUserConflict
			}
			return UserRecord{}, &Error{Operation: "bind reserved identity provider", Kind: kind, cause: updateErr}
		}
		return userRecord(updated), nil
	case errors.Is(err, pgx.ErrNoRows):
		exists, checkErr := queries.ExternalUserExists(ctx, sqlc.ExternalUserExistsParams{
			ConnectorIds: []string{identity.ConnectorID}, NormalizedEmail: identity.NormalizedEmail,
		})
		if checkErr != nil {
			return UserRecord{}, &Error{Operation: "check existing external identity", Kind: ErrQuery, cause: checkErr}
		}
		if exists {
			return UserRecord{}, ErrUserConflict
		}
		return p.createUser(ctx, UserRecord{
			ID: uuid.New(), Email: identity.Email, NormalizedEmail: identity.NormalizedEmail,
			DisplayName: identity.DisplayName, Status: "active", IdentityProvider: identity.ConnectorID, IdentityProviderKind: identity.ProviderKind,
		}, identity.UpstreamKey[:])
	default:
		return UserRecord{}, &Error{Operation: "load identity reservation", Kind: ErrQuery, cause: err}
	}
}
