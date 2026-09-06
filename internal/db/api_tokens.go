package db

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db/sqlc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var ErrAPITokenNotFound = errors.New("api token not found")

type APITokenStatus string

const (
	APITokenProvisioning APITokenStatus = "provisioning"
	APITokenActive       APITokenStatus = "active"
	APITokenDisabled     APITokenStatus = "disabled"
	APITokenRevoking     APITokenStatus = "revoking"
)

func (status APITokenStatus) Mutable() bool {
	return status == APITokenActive || status == APITokenDisabled
}

// APITokenRecord is the internal persistence representation of a service
// account credential reference. Credential secrets exist only in Dex.
type APITokenRecord struct {
	ID               uuid.UUID
	ServiceAccountID uuid.UUID
	UserID           uuid.UUID
	Name             string
	CreatedAt        time.Time
	Status           APITokenStatus
	DisabledAt       *time.Time
	Grants           json.RawMessage
}

func (p *Pool) CreateAPIToken(ctx context.Context, token APITokenRecord) (APITokenRecord, error) {
	if token.ID == uuid.Nil || (token.ServiceAccountID == uuid.Nil) == (token.UserID == uuid.Nil) {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	if len(token.Grants) == 0 {
		token.Grants = json.RawMessage(`[]`)
	}
	created, err := p.queries(ctx).CreateAPIToken(ctx, sqlc.CreateAPITokenParams{
		ID: uuidParam(token.ID), ServiceAccountID: uuidParamOrNull(token.ServiceAccountID), UserID: uuidParamOrNull(token.UserID), Name: token.Name,
		CreatedAt: timestamptz(token.CreatedAt), Status: string(token.Status),
		DisabledAt: nullableTimestamptz(token.DisabledAt), Grants: token.Grants,
	})
	if err != nil {
		return APITokenRecord{}, &Error{Operation: "create api token", Kind: ErrQuery, cause: err}
	}
	return apiTokenRecord(created), nil
}

func (p *Pool) PublishAPIToken(ctx context.Context, id uuid.UUID) (APITokenRecord, error) {
	token, err := p.queries(ctx).PublishAPIToken(ctx, uuidParam(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	if err != nil {
		return APITokenRecord{}, &Error{Operation: "publish api token", Kind: ErrQuery, cause: err}
	}
	return apiTokenRecord(token), nil
}

func (p *Pool) APITokenByID(ctx context.Context, id uuid.UUID) (APITokenRecord, error) {
	if id == uuid.Nil {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	token, err := p.queries(ctx).GetAPITokenByID(ctx, uuidParam(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	if err != nil {
		return APITokenRecord{}, &Error{Operation: "load api token", Kind: ErrQuery, cause: err}
	}
	return apiTokenRecord(token), nil
}

func (p *Pool) ServiceAccountTokenState(ctx context.Context, accountID, tokenID uuid.UUID) (string, APITokenStatus, error) {
	state, err := p.queries(ctx).GetServiceAccountTokenState(ctx, sqlc.GetServiceAccountTokenStateParams{
		AccountID: uuidParam(accountID),
		TokenID:   uuidParam(tokenID),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrAPITokenNotFound
	}
	if err != nil {
		return "", "", &Error{Operation: "load service account token state", Kind: ErrQuery, cause: err}
	}
	return state.AccountStatus, APITokenStatus(state.TokenStatus), nil
}

// ActiveAPIToken returns credentials whose application owner can use them now.
func (p *Pool) ActiveAPIToken(ctx context.Context, id uuid.UUID) (APITokenRecord, error) {
	token, err := p.queries(ctx).GetActiveAPIToken(ctx, uuidParam(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	if err != nil {
		return APITokenRecord{}, &Error{Operation: "load active api token", Kind: ErrQuery, cause: err}
	}
	return apiTokenRecord(token), nil
}

func (p *Pool) ListAPITokensByServiceAccount(ctx context.Context, serviceAccountID uuid.UUID) ([]APITokenRecord, error) {
	if serviceAccountID == uuid.Nil {
		return nil, ErrAPITokenNotFound
	}
	rows, err := p.queries(ctx).ListAPITokensByServiceAccount(ctx, uuidParam(serviceAccountID))
	if err != nil {
		return nil, &Error{Operation: "list api tokens", Kind: ErrQuery, cause: err}
	}
	result := make([]APITokenRecord, 0, len(rows))
	for _, row := range rows {
		result = append(result, apiTokenRecord(row))
	}
	return result, nil
}

func uuidParamOrNull(id uuid.UUID) pgtype.UUID {
	if id == uuid.Nil {
		return pgtype.UUID{}
	}
	return uuidParam(id)
}

func (p *Pool) ListAPITokensByUser(ctx context.Context, id uuid.UUID) ([]APITokenRecord, error) {
	if id == uuid.Nil {
		return nil, ErrAPITokenNotFound
	}
	rows, err := p.queries(ctx).ListAPITokensByUser(ctx, uuidParam(id))
	if err != nil {
		return nil, &Error{Operation: "list user credentials", Kind: ErrQuery, cause: err}
	}
	result := make([]APITokenRecord, 0, len(rows))
	for _, row := range rows {
		result = append(result, apiTokenRecord(row))
	}
	return result, nil
}

func (p *Pool) ServiceAccountHasUsableCredential(ctx context.Context, accountID, excludedID uuid.UUID) (bool, error) {
	if accountID == uuid.Nil {
		return false, ErrServiceAccountNotFound
	}
	usable, err := p.queries(ctx).ServiceAccountHasUsableCredential(ctx, sqlc.ServiceAccountHasUsableCredentialParams{
		AccountID:  uuidParam(accountID),
		ExcludedID: uuidParamOrNull(excludedID),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return false, ErrServiceAccountNotFound
	}
	if err != nil {
		return false, &Error{Operation: "check usable service account credential", Kind: ErrQuery, cause: err}
	}
	return usable, nil
}

func (p *Pool) DisableAPIToken(ctx context.Context, id uuid.UUID, now time.Time) (APITokenRecord, error) {
	if id == uuid.Nil {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	token, err := p.queries(ctx).DisableAPIToken(ctx, sqlc.DisableAPITokenParams{ID: uuidParam(id), DisabledAt: timestamptz(now)})
	if errors.Is(err, pgx.ErrNoRows) {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	if err != nil {
		return APITokenRecord{}, &Error{Operation: "disable api token", Kind: ErrQuery, cause: err}
	}
	return apiTokenRecord(token), nil
}

func (p *Pool) EnableAPIToken(ctx context.Context, id uuid.UUID) (APITokenRecord, error) {
	if id == uuid.Nil {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	token, err := p.queries(ctx).EnableAPIToken(ctx, uuidParam(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	if err != nil {
		return APITokenRecord{}, &Error{Operation: "enable api token", Kind: ErrQuery, cause: err}
	}
	return apiTokenRecord(token), nil
}

func (p *Pool) ReplaceAPITokenGrants(ctx context.Context, id uuid.UUID, grants json.RawMessage) (APITokenRecord, error) {
	token, err := p.queries(ctx).ReplaceAPITokenGrants(ctx, sqlc.ReplaceAPITokenGrantsParams{ID: uuidParam(id), Grants: grants})
	if errors.Is(err, pgx.ErrNoRows) {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	if err != nil {
		return APITokenRecord{}, &Error{Operation: "replace api token grants", Kind: ErrQuery, cause: err}
	}
	return apiTokenRecord(token), nil
}

func (p *Pool) BeginAPITokenRevocation(ctx context.Context, id uuid.UUID, now time.Time) error {
	changed, err := p.queries(ctx).BeginAPITokenRevocation(ctx, sqlc.BeginAPITokenRevocationParams{ID: uuidParam(id), DisabledAt: timestamptz(now)})
	if err != nil {
		return &Error{Operation: "begin api token revocation", Kind: ErrQuery, cause: err}
	}
	if changed == 0 {
		return ErrAPITokenNotFound
	}
	return nil
}

func (p *Pool) DeleteAPIToken(ctx context.Context, id uuid.UUID) error {
	if id == uuid.Nil {
		return ErrAPITokenNotFound
	}
	deleted, err := p.queries(ctx).DeleteAPIToken(ctx, uuidParam(id))
	if err != nil {
		return &Error{Operation: "delete api token", Kind: ErrQuery, cause: err}
	}
	if deleted == 0 {
		return ErrAPITokenNotFound
	}
	return nil
}

func apiTokenRecord(row sqlc.IzenaApiToken) APITokenRecord {
	return APITokenRecord{
		ID: uuidFromParam(row.ID), ServiceAccountID: uuidFromParam(row.ServiceAccountID), UserID: uuidFromParam(row.UserID), Name: row.Name,
		CreatedAt: row.CreatedAt.Time, Status: APITokenStatus(row.Status),
		DisabledAt: nullableTime(row.DisabledAt), Grants: row.Grants,
	}
}
