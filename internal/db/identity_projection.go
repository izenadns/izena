package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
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
	var user UserRecord
	dbConn, err := p.queries(ctx)
	if err != nil {
		return UserRecord{}, err
	}
	err = dbConn.NewSelect().Model((*userRow)(nil)).
		Where("upstream_key = ?", identity.UpstreamKey[:]).Scan(ctx, &user)
	if errors.Is(err, sql.ErrNoRows) {
		return p.bindExternalUser(ctx, identity)
	}
	if err != nil {
		return UserRecord{}, queryError("load verified identity", err)
	}
	if user.IdentityProvider != identity.ConnectorID || user.IdentityProviderKind != identity.ProviderKind {
		return UserRecord{}, ErrUserConflict
	}
	if user.Email != identity.Email || user.DisplayName != identity.DisplayName {
		query := p.updateExternalProfile(dbConn, user.ID, identity).Where("identity_provider <> 'local'")
		err := query.Returning("?Columns").Scan(ctx, &user)
		return userResult("update external user profile", user, err)
	}
	return user, nil
}

func (p *Pool) updateExternalProfile(queries bun.IDB, id uuid.UUID, identity ExternalIdentity) *bun.UpdateQuery {
	return queries.NewUpdate().Model((*userRow)(nil)).
		Set("email = ?", identity.Email).Set("normalized_email = ?", identity.NormalizedEmail).
		Set("display_name = ?", identity.DisplayName).Set("updated_at = ?", p.dbTime(time.Now())).
		Where("id = ?", id)
}

func (p *Pool) bindExternalUser(ctx context.Context, identity ExternalIdentity) (UserRecord, error) {
	var id uuid.UUID
	dbConn, err := p.queries(ctx)
	if err != nil {
		return UserRecord{}, err
	}
	err = dbConn.NewSelect().Model((*userRow)(nil)).Column("id").
		Where("identity_provider IS NULL AND identity_provider_kind = ? AND normalized_email = ?", identity.ProviderKind, identity.NormalizedEmail).
		Scan(ctx, &id)
	switch {
	case err == nil:
		if !identity.EmailVerified {
			return UserRecord{}, ErrUserConflict
		}
		var user UserRecord
		err = p.updateExternalProfile(dbConn, id, identity).
			Set("identity_provider = ?", identity.ConnectorID).Set("upstream_key = ?", identity.UpstreamKey[:]).
			Where("identity_provider IS NULL").Returning("?Columns").Scan(ctx, &user)
		return userResult("bind reserved identity provider", user, err)
	case errors.Is(err, sql.ErrNoRows):
		exists, err := p.externalUserExists(ctx, []string{identity.ConnectorID}, identity.NormalizedEmail)
		if err != nil {
			return UserRecord{}, err
		}
		if exists {
			return UserRecord{}, ErrUserConflict
		}
		return p.createUser(ctx, UserRecord{
			ID: uuid.New(), Email: identity.Email, NormalizedEmail: identity.NormalizedEmail,
			DisplayName: identity.DisplayName, Status: "active", IdentityProvider: identity.ConnectorID, IdentityProviderKind: identity.ProviderKind,
		}, identity.UpstreamKey[:])
	default:
		return UserRecord{}, queryError("load identity reservation", err)
	}
}

func (p *Pool) externalUserExists(ctx context.Context, connectorIDs []string, email string) (bool, error) {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return false, err
	}
	exists, err := dbConn.NewSelect().Model((*userRow)(nil)).
		Where("identity_provider IN (?) AND normalized_email = ?", bun.List(connectorIDs), email).Exists(ctx)
	return exists, queryError("check existing external identity", err)
}
