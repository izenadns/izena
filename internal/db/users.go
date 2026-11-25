package db

import (
	"context"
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

func (p *Pool) UserByID(ctx context.Context, id uuid.UUID) (UserRecord, error) {
	var user UserRecord
	dbConn, err := p.queries(ctx)
	if err != nil {
		return UserRecord{}, err
	}
	err = dbConn.NewSelect().Model((*userRow)(nil)).Where("id = ?", id).Scan(ctx, &user)
	return recordResult("load user", user, err, ErrUserNotFound, ErrUserConflict)
}

func (p *Pool) UsersByIDs(ctx context.Context, ids []uuid.UUID) ([]UserRecord, error) {
	users := make([]UserRecord, 0, len(ids))
	if len(ids) == 0 {
		return users, nil
	}
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	err = dbConn.NewSelect().Model((*userRow)(nil)).
		Where("id IN (?)", bun.List(ids)).Order("id").Scan(ctx, &users)
	if err != nil {
		return nil, queryError("load users by id", err)
	}
	return users, nil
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
	return recordResult("create user", user, err, ErrUserNotFound, ErrUserConflict)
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
	queries, err := p.queries(ctx)
	if err != nil {
		return UserRecord{}, err
	}
	exists, err := externalUserExists(ctx, queries, connectorIDs, user.NormalizedEmail, "")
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
	return recordResult("update local display name", user, err, ErrUserNotFound, ErrUserConflict)
}

func (p *Pool) SetUserStatus(ctx context.Context, id uuid.UUID, status string, disabledAt *time.Time) (UserRecord, error) {
	var row userRow
	err := p.setCredentialOwnerStatus(ctx, &row, "user_id", id, status, disabledAt)
	return recordResult("update user status", row.UserRecord, err, ErrUserNotFound, ErrUserConflict)
}

func (p *Pool) DeleteUser(ctx context.Context, id uuid.UUID) error {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	var deleted uuid.UUID
	err = dbConn.NewDelete().Model((*userRow)(nil)).Where("id = ?", id).Returning("id").Scan(ctx, &deleted)
	_, err = recordResult("delete user", deleted, err, ErrUserNotFound, nil)
	return err
}

func (p *Pool) SetUserMustChangePassword(ctx context.Context, id uuid.UUID, required bool) error {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	var changed uuid.UUID
	err = dbConn.NewUpdate().Model((*userRow)(nil)).
		Set("must_change_password = ?", required).Set("updated_at = ?", p.dbTime(time.Now())).
		Where("id = ?", id).Returning("id").Scan(ctx, &changed)
	_, err = recordResult("update user password requirement", changed, err, ErrUserNotFound, nil)
	return err
}
