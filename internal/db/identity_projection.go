package db

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/db/sqlc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// ResolveUserIdentity maps a verified Dex account to one application principal.
// Local users already have a UUID. External accounts are bound while the
// caller holds the shared membership mutation lock.
func (p *Pool) ResolveUserIdentity(ctx context.Context, identity claims.Identity) (UserRecord, error) {
	if !identity.Valid() {
		return UserRecord{}, ErrUserConflict
	}
	if identity.ConnectorID == "local" {
		user, err := p.UserByID(ctx, identity.UserID)
		if err != nil {
			return UserRecord{}, err
		}
		if user.IdentityProvider != "local" {
			return UserRecord{}, ErrUserConflict
		}
		return user, nil
	}
	displayEmail := strings.TrimSpace(identity.Email)
	normalizedEmail := strings.ToLower(displayEmail)
	if normalizedEmail == "" {
		return UserRecord{}, ErrUserConflict
	}
	upstreamKey := claims.UpstreamKey(identity.Issuer, identity.ConnectorID, identity.UpstreamID)
	bound, err := p.queries(ctx).GetBoundIdentityUser(ctx, upstreamKey[:])
	switch {
	case err == nil:
		user := userRecord(bound)
		if user.IdentityProvider != identity.ConnectorID || user.IdentityProviderKind != identity.ProviderKind {
			return UserRecord{}, ErrUserConflict
		}
		if user.Email != displayEmail || user.DisplayName != identity.DisplayName {
			return p.updateExternalUserProfile(ctx, user.ID, displayEmail, normalizedEmail, identity.DisplayName)
		}
		return user, nil
	case errors.Is(err, pgx.ErrNoRows):
		return p.bindExternalUser(ctx, identity, displayEmail, normalizedEmail, upstreamKey[:])
	default:
		return UserRecord{}, &Error{Operation: "load verified identity", Kind: ErrQuery, cause: err}
	}
}

func (p *Pool) updateExternalUserProfile(ctx context.Context, id uuid.UUID, email, normalizedEmail, displayName string) (UserRecord, error) {
	updated, err := p.queries(ctx).UpdateExternalUserProfile(ctx, sqlc.UpdateExternalUserProfileParams{
		ID: uuidParam(id), Email: email, NormalizedEmail: normalizedEmail, DisplayName: displayName,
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

func (p *Pool) bindExternalUser(ctx context.Context, identity claims.Identity, displayEmail, normalizedEmail string, upstreamKey []byte) (UserRecord, error) {
	queries := p.queries(ctx)
	reserved, err := queries.GetPendingExternalUser(ctx, sqlc.GetPendingExternalUserParams{
		IdentityProviderKind: identity.ProviderKind, NormalizedEmail: normalizedEmail,
	})
	switch {
	case err == nil:
		if !identity.EmailVerified {
			return UserRecord{}, ErrUserConflict
		}
		updated, updateErr := queries.BindUserIdentityProvider(ctx, sqlc.BindUserIdentityProviderParams{
			ID: reserved.ID, IdentityProvider: pgtype.Text{String: identity.ConnectorID, Valid: true},
			UpstreamKey: upstreamKey, Email: displayEmail, NormalizedEmail: normalizedEmail,
			DisplayName: identity.DisplayName, UpdatedAt: timestamptz(time.Now()),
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
			ConnectorIds: []string{identity.ConnectorID}, NormalizedEmail: normalizedEmail,
		})
		if checkErr != nil {
			return UserRecord{}, &Error{Operation: "check existing external identity", Kind: ErrQuery, cause: checkErr}
		}
		if exists {
			return UserRecord{}, ErrUserConflict
		}
		return p.createUser(ctx, UserRecord{
			ID: uuid.New(), Email: displayEmail, NormalizedEmail: normalizedEmail,
			DisplayName: identity.DisplayName, Status: "active", IdentityProvider: identity.ConnectorID, IdentityProviderKind: identity.ProviderKind,
		}, upstreamKey)
	default:
		return UserRecord{}, &Error{Operation: "load identity reservation", Kind: ErrQuery, cause: err}
	}
}
