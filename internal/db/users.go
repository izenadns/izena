package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

var (
	ErrUserNotFound = errors.New("user not found")
	ErrUserConflict = errors.New("user conflicts with existing state")
)

// IdentityStatusDeleting fences human and machine identities during permanent deletion.
const IdentityStatusDeleting = "deleting"

// UserRecord is the project-owned representation of an Izena user. Local
// credentials belong to Dex.
type UserRecord struct {
	ID                   uuid.UUID
	Email                string
	NormalizedEmail      string
	DisplayName          string
	Status               string
	MustChangePassword   bool
	CreatedAt            time.Time
	UpdatedAt            time.Time
	DisabledAt           *time.Time
	IdentityProvider     string
	IdentityProviderKind string
	UpstreamKey          []byte `json:"-"` // Digest of the bound external identity, if present.
}

type userRow struct {
	bun.BaseModel `bun:"table:users,alias:u"`
	UserRecord
}

func (p *Pool) CountUsers(ctx context.Context) (int64, error) {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return 0, err
	}
	count, err := dbConn.NewSelect().Model((*userRow)(nil)).Count(ctx)
	return count, queryError("count users", err)
}

func (p *Pool) UserByID(ctx context.Context, id uuid.UUID) (UserRecord, error) {
	var user UserRecord
	dbConn, err := p.queries(ctx)
	if err != nil {
		return UserRecord{}, err
	}
	err = dbConn.NewSelect().Model((*userRow)(nil)).Where("id = ?", id).Scan(ctx, &user)
	return userResult("load user", user, err)
}

func (p *Pool) UsersByIDs(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]UserRecord, error) {
	users := make(map[uuid.UUID]UserRecord, len(ids))
	if len(ids) == 0 {
		return users, nil
	}
	var rows []UserRecord
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	err = dbConn.NewSelect().Model((*userRow)(nil)).
		Where("id IN (?)", bun.List(ids)).Scan(ctx, &rows)
	if err != nil {
		return nil, queryError("load users by id", err)
	}
	for _, user := range rows {
		users[user.ID] = user
	}
	return users, nil
}

type IdentityProviderConnector struct {
	ID   string
	Kind string
}

// RegisterIdentityProviderConnectors reserves each configured ID for its kind,
// including after the connector has been removed from configuration.
func (p *Pool) RegisterIdentityProviderConnectors(ctx context.Context, providers []IdentityProviderConnector) error {
	for _, provider := range providers {
		if provider.ID == "" || (provider.Kind != "oidc" && provider.Kind != "ldap") {
			return ErrUserConflict
		}
		// The conflict update is a no-op for the registered kind. A different
		// kind leaves the reservation untouched and affects no rows.
		row := map[string]any{"connector_id": provider.ID, "provider_kind": provider.Kind}
		dbConn, err := p.queries(ctx)
		if err != nil {
			return err
		}
		result, err := dbConn.NewInsert().Model(&row).Table("identity_provider_connectors").
			On("CONFLICT (connector_id) DO UPDATE").
			Set("provider_kind = EXCLUDED.provider_kind").
			Where("identity_provider_connectors.provider_kind = EXCLUDED.provider_kind").Exec(ctx)
		if err != nil {
			return queryError("register identity provider connector", err)
		}
		count, err := result.RowsAffected()
		if err != nil {
			return queryError("register identity provider connector", err)
		}
		if count == 0 {
			return ErrUserConflict
		}
	}
	return nil
}

func (p *Pool) CreateUser(ctx context.Context, user UserRecord) (UserRecord, error) {
	return p.createUser(ctx, user, nil)
}

func (p *Pool) createUser(ctx context.Context, user UserRecord, upstreamKey []byte) (UserRecord, error) {
	if user.ID == uuid.Nil {
		return UserRecord{}, ErrUserNotFound
	}
	now := p.dbTime(time.Now())
	user.DisabledAt = nil
	user.UpstreamKey = upstreamKey
	dbConn, err := p.queries(ctx)
	if err != nil {
		return UserRecord{}, err
	}
	err = dbConn.NewInsert().Model(&userRow{UserRecord: user}).
		Value("created_at", "?", now).Value("updated_at", "?", now).
		Value("identity_provider", "?", bun.NullZero(user.IdentityProvider)).
		Returning("?Columns").Scan(ctx, &user)
	return userResult("create user", user, err)
}

// CreateExternalIdentityReservation runs under the shared membership mutation lock.
func (p *Pool) CreateExternalIdentityReservation(ctx context.Context, user UserRecord, connectorIDs []string) (UserRecord, error) {
	if user.ID == uuid.Nil || user.NormalizedEmail == "" || len(connectorIDs) == 0 || user.IdentityProvider != "" || (user.IdentityProviderKind != "oidc" && user.IdentityProviderKind != "ldap") {
		return UserRecord{}, ErrUserConflict
	}
	seen := make(map[string]struct{}, len(connectorIDs))
	for _, connectorID := range connectorIDs {
		if connectorID == "" {
			return UserRecord{}, ErrUserConflict
		}
		if _, exists := seen[connectorID]; exists {
			return UserRecord{}, ErrUserConflict
		}
		seen[connectorID] = struct{}{}
	}
	exists, err := p.externalUserExists(ctx, connectorIDs, user.NormalizedEmail)
	if err != nil {
		return UserRecord{}, err
	}
	if exists {
		return UserRecord{}, ErrUserConflict
	}
	return p.CreateUser(ctx, user)
}

func (p *Pool) ListUsers(ctx context.Context, search, status string, limit, offset int) ([]UserRecord, int64, error) {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, 0, err
	}
	query := p.matchAny(dbConn.NewSelect().Model((*userRow)(nil)), search, "email", "normalized_email", "display_name")
	if status != "" {
		query.Where("status = ?", status)
	}
	users := make([]UserRecord, 0)
	total, err := query.Order("created_at DESC", "id DESC").Limit(int64(limit)).Offset(int64(offset)).ScanAndCount(ctx, &users)
	if err != nil {
		return nil, 0, queryError("list users", err)
	}
	return users, total, nil
}

func (p *Pool) SetLocalUserDisplayName(ctx context.Context, id uuid.UUID, displayName string) (UserRecord, error) {
	var user UserRecord
	dbConn, err := p.queries(ctx)
	if err != nil {
		return UserRecord{}, err
	}
	err = dbConn.NewUpdate().Model((*userRow)(nil)).
		Set("display_name = ?", displayName).Set("updated_at = ?", p.dbTime(time.Now())).
		Where("id = ? AND identity_provider = 'local'", id).Returning("?Columns").Scan(ctx, &user)
	return userResult("update local display name", user, err)
}

func (p *Pool) SetUserStatus(ctx context.Context, id uuid.UUID, status string, disabledAt *time.Time) (UserRecord, error) {
	var user UserRecord
	err := p.inTransaction(ctx, func(ctx context.Context) error {
		db, err := p.queries(ctx)
		if err != nil {
			return err
		}
		disabled := p.nullableDBTime(disabledAt)
		query := db.NewUpdate().Model((*userRow)(nil)).
			Set("status = ?", status).Set("disabled_at = ?", disabled).
			Set("updated_at = ?", p.dbTime(time.Now())).Where("id = ?", id)
		if status != IdentityStatusDeleting {
			query.Where("status <> ?", IdentityStatusDeleting)
		}
		if err := query.Returning("?Columns").Scan(ctx, &user); err != nil {
			return err
		}
		if status == "disabled" {
			return disableOwnerAPITokens(ctx, db, "user_id", id, disabled)
		}
		return nil
	})
	return userResult("update user status", user, err)
}

func (p *Pool) DeleteUser(ctx context.Context, id uuid.UUID) error {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	result, err := dbConn.NewDelete().Model((*userRow)(nil)).Where("id = ?", id).Exec(ctx)
	if err != nil {
		return queryError("delete user", err)
	}
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return ErrUserNotFound
	}
	return queryError("delete user", err)
}

func (p *Pool) SetUserMustChangePassword(ctx context.Context, id uuid.UUID, required bool) error {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	result, err := dbConn.NewUpdate().Model((*userRow)(nil)).
		Set("must_change_password = ?", required).Set("updated_at = ?", p.dbTime(time.Now())).
		Where("id = ?", id).Exec(ctx)
	if err != nil {
		return queryError("update user password requirement", err)
	}
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return ErrUserNotFound
	}
	return queryError("update user password requirement", err)
}

func userResult(operation string, user UserRecord, err error) (UserRecord, error) {
	if errors.Is(err, sql.ErrNoRows) {
		return UserRecord{}, ErrUserNotFound
	}
	if err != nil {
		err = queryError(operation, err)
		if isUniqueViolation(err) {
			err = NewError(operation, ErrUserConflict, err)
		}
		return UserRecord{}, err
	}
	return user, nil
}
