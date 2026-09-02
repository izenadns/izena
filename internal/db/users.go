package db

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db/sqlc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var (
	ErrUserNotFound = errors.New("user not found")
	ErrUserConflict = errors.New("user conflicts with existing state")
)

// IdentityStatusDeleting fences human and machine identities during permanent deletion.
const IdentityStatusDeleting = "deleting"

// UserRecord is the project-owned representation of an Izena user. It does
// not contain a password or password hash; local credentials belong to Dex.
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

func (p *Pool) CountUsers(ctx context.Context) (int64, error) {
	count, err := p.queries(ctx).CountUsers(ctx)
	if err != nil {
		return 0, &Error{Operation: "count users", Kind: ErrQuery, cause: err}
	}
	return count, nil
}

func (p *Pool) UserByID(ctx context.Context, id uuid.UUID) (UserRecord, error) {
	user, err := p.queries(ctx).GetUserByID(ctx, uuidParam(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return UserRecord{}, ErrUserNotFound
	}
	if err != nil {
		return UserRecord{}, &Error{Operation: "load user", Kind: ErrQuery, cause: err}
	}
	return userRecord(user), nil
}

func (p *Pool) UsersByIDs(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]UserRecord, error) {
	users := make(map[uuid.UUID]UserRecord, len(ids))
	if len(ids) == 0 {
		return users, nil
	}
	params := make([]pgtype.UUID, len(ids))
	for index, id := range ids {
		params[index] = uuidParam(id)
	}
	rows, err := p.queries(ctx).GetUsersByIDs(ctx, params)
	if err != nil {
		return nil, &Error{Operation: "load users by id", Kind: ErrQuery, cause: err}
	}
	for _, row := range rows {
		user := userRecord(row)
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
		registered, err := p.queries(ctx).RegisterIdentityProviderConnector(ctx, sqlc.RegisterIdentityProviderConnectorParams{
			ConnectorID: provider.ID, ProviderKind: provider.Kind,
		})
		if err != nil {
			return &Error{Operation: "register identity provider connector", Kind: ErrQuery, cause: err}
		}
		if registered == 0 {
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
	now := time.Now().UTC()
	created, err := p.queries(ctx).CreateUser(ctx, sqlc.CreateUserParams{
		ID:                   uuidParam(user.ID),
		Email:                user.Email,
		NormalizedEmail:      user.NormalizedEmail,
		DisplayName:          user.DisplayName,
		Status:               user.Status,
		MustChangePassword:   user.MustChangePassword,
		CreatedAt:            timestamptz(now),
		UpdatedAt:            timestamptz(now),
		DisabledAt:           pgtype.Timestamptz{},
		IdentityProvider:     pgtype.Text{String: user.IdentityProvider, Valid: user.IdentityProvider != ""},
		IdentityProviderKind: user.IdentityProviderKind,
		UpstreamKey:          upstreamKey,
	})
	if err != nil {
		kind := ErrQuery
		if isUniqueViolation(err) {
			kind = ErrUserConflict
		}
		return UserRecord{}, &Error{Operation: "create user", Kind: kind, cause: err}
	}
	return userRecord(created), nil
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
	exists, err := p.queries(ctx).ExternalUserExists(ctx, sqlc.ExternalUserExistsParams{
		ConnectorIds: connectorIDs, NormalizedEmail: user.NormalizedEmail,
	})
	if err != nil {
		return UserRecord{}, &Error{Operation: "check existing external identity", Kind: ErrQuery, cause: err}
	}
	if exists {
		return UserRecord{}, ErrUserConflict
	}
	return p.CreateUser(ctx, user)
}

func (p *Pool) ListUsers(ctx context.Context, search, status string, limit, offset int) ([]UserRecord, int64, error) {
	rows, err := p.queries(ctx).ListUsers(ctx, sqlc.ListUsersParams{Column1: search, Column2: status, Limit: int32(limit), Offset: int32(offset)}) //nolint:gosec // pagination bounds are validated by the identity service
	if err != nil {
		return nil, 0, &Error{Operation: "list users", Kind: ErrQuery, cause: err}
	}
	users := make([]UserRecord, 0, len(rows))
	for _, row := range rows {
		users = append(users, userRecord(row))
	}
	total, err := p.queries(ctx).CountUsersBySearch(ctx, sqlc.CountUsersBySearchParams{Column1: search, Column2: status})
	if err != nil {
		return nil, 0, &Error{Operation: "count users", Kind: ErrQuery, cause: err}
	}
	return users, total, nil
}

func (p *Pool) SetLocalUserDisplayName(ctx context.Context, id uuid.UUID, displayName string) (UserRecord, error) {
	updated, err := p.queries(ctx).SetLocalUserDisplayName(ctx, sqlc.SetLocalUserDisplayNameParams{
		ID: uuidParam(id), DisplayName: displayName, UpdatedAt: timestamptz(time.Now()),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return UserRecord{}, ErrUserNotFound
	}
	if err != nil {
		return UserRecord{}, &Error{Operation: "update local display name", Kind: ErrQuery, cause: err}
	}
	return userRecord(updated), nil
}

func (p *Pool) SetUserStatus(ctx context.Context, id uuid.UUID, status string, disabledAt *time.Time) (UserRecord, error) {
	updated, err := p.queries(ctx).SetUserStatus(ctx, sqlc.SetUserStatusParams{
		ID: uuidParam(id), Status: status, DisabledAt: nullableTimestamptz(disabledAt), UpdatedAt: timestamptz(time.Now()),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return UserRecord{}, ErrUserNotFound
	}
	if err != nil {
		return UserRecord{}, &Error{Operation: "update user status", Kind: ErrQuery, cause: err}
	}
	return userRecord(sqlc.IzenaUser(updated)), nil
}

func (p *Pool) DeleteUser(ctx context.Context, id uuid.UUID) error {
	deleted, err := p.queries(ctx).DeleteUser(ctx, uuidParam(id))
	if err != nil {
		return &Error{Operation: "delete user", Kind: ErrQuery, cause: err}
	}
	if deleted == 0 {
		return ErrUserNotFound
	}
	return nil
}

func (p *Pool) SetUserMustChangePassword(ctx context.Context, id uuid.UUID, required bool) error {
	changed, err := p.queries(ctx).SetUserMustChangePassword(ctx, sqlc.SetUserMustChangePasswordParams{
		ID:                 uuidParam(id),
		MustChangePassword: required,
		UpdatedAt:          timestamptz(time.Now()),
	})
	if err != nil {
		return &Error{Operation: "update user password requirement", Kind: ErrQuery, cause: err}
	}
	if changed == 0 {
		return ErrUserNotFound
	}
	return nil
}

func userRecord(user sqlc.IzenaUser) UserRecord {
	return UserRecord{
		ID:                   uuidFromParam(user.ID),
		Email:                user.Email,
		NormalizedEmail:      user.NormalizedEmail,
		DisplayName:          user.DisplayName,
		Status:               user.Status,
		MustChangePassword:   user.MustChangePassword,
		CreatedAt:            user.CreatedAt.Time,
		UpdatedAt:            user.UpdatedAt.Time,
		DisabledAt:           nullableTime(user.DisabledAt),
		IdentityProvider:     user.IdentityProvider.String,
		IdentityProviderKind: user.IdentityProviderKind,
		UpstreamKey:          user.UpstreamKey,
	}
}
