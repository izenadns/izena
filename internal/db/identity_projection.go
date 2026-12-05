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
	Provider        string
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
		return p.bindExternalUser(ctx, dbConn, identity)
	}
	if err != nil {
		return UserRecord{}, queryError("load verified identity", err)
	}
	if user.IdentityProvider != identity.Provider {
		return UserRecord{}, ErrUserConflict
	}
	if user.Email != identity.Email || user.DisplayName != identity.DisplayName {
		query := p.updateExternalProfile(dbConn, identity).Where("id = ? AND identity_provider <> 'local'", user.ID)
		err := query.Returning("?Columns").Scan(ctx, &user)
		return recordResult("update external user profile", user, err, ErrUserNotFound, ErrUserConflict)
	}
	return user, nil
}

func (p *Pool) updateExternalProfile(queries bun.IDB, identity ExternalIdentity) *bun.UpdateQuery {
	return queries.NewUpdate().Model((*userRow)(nil)).
		Set("email = ?", identity.Email).Set("normalized_email = ?", identity.NormalizedEmail).
		Set("display_name = ?", identity.DisplayName).Set("updated_at = ?", p.dbTime(time.Now()))
}

func (p *Pool) bindExternalUser(ctx context.Context, queries bun.IDB, identity ExternalIdentity) (UserRecord, error) {
	if identity.EmailVerified {
		var user UserRecord
		err := p.updateExternalProfile(queries, identity).
			Set("upstream_key = ?", identity.UpstreamKey[:]).
			Where("upstream_key IS NULL AND identity_provider = ? AND normalized_email = ?", identity.Provider, identity.NormalizedEmail).
			Returning("?Columns").Scan(ctx, &user)
		if !errors.Is(err, sql.ErrNoRows) {
			return recordResult("bind reserved identity provider", user, err, ErrUserNotFound, ErrUserConflict)
		}
	}
	exists, err := externalUserExists(ctx, queries, identity.Provider, identity.NormalizedEmail)
	if err != nil {
		return UserRecord{}, err
	}
	if exists {
		return UserRecord{}, ErrUserConflict
	}
	return p.createUser(ctx, UserRecord{
		ID: uuid.New(), Email: identity.Email, NormalizedEmail: identity.NormalizedEmail,
		DisplayName: identity.DisplayName, Status: "active", IdentityProvider: identity.Provider,
	}, identity.UpstreamKey[:])
}

func externalUserExists(ctx context.Context, queries bun.IDB, provider, email string) (bool, error) {
	exists, err := queries.NewSelect().Model((*userRow)(nil)).
		Where("identity_provider = ? AND normalized_email = ?", provider, email).Exists(ctx)
	return exists, queryError("check existing external identity", err)
}
