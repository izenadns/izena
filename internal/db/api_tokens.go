package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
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
	ID               uuid.UUID `bun:",pk"`
	ServiceAccountID uuid.UUID `bun:",nullzero"`
	UserID           uuid.UUID `bun:",nullzero"`
	Name             string
	CreatedAt        time.Time
	Status           APITokenStatus
	DisabledAt       *time.Time
	Grants           json.RawMessage
}

type apiToken struct {
	bun.BaseModel `bun:"table:api_tokens,alias:api_token"`
	APITokenRecord
}

func disableOwnerAPITokens(ctx context.Context, queries bun.IDB, ownerColumn string, id uuid.UUID, disabledAt any) error {
	_, err := queries.NewUpdate().Model((*apiToken)(nil)).
		Set("status = 'disabled'").Set("disabled_at = ?", disabledAt).
		Where("? = ? AND status = 'active'", bun.Ident(ownerColumn), id).Exec(ctx)
	return err
}

func (p *Pool) CreateAPIToken(ctx context.Context, token APITokenRecord) (APITokenRecord, error) {
	if token.ID == uuid.Nil || (token.ServiceAccountID == uuid.Nil) == (token.UserID == uuid.Nil) {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	if len(token.Grants) == 0 {
		token.Grants = json.RawMessage(`[]`)
	}
	row := apiToken{APITokenRecord: token}
	dbConn, err := p.queries(ctx)
	if err != nil {
		return APITokenRecord{}, err
	}
	err = dbConn.NewInsert().Model(&row).
		Value("created_at", "?", p.dbTime(token.CreatedAt)).
		Value("disabled_at", "?", p.nullableDBTime(token.DisabledAt)).
		Value("grants", "?", string(token.Grants)).
		Returning("?Columns").Scan(ctx)
	if err != nil {
		return APITokenRecord{}, queryError("create api token", err)
	}
	return row.APITokenRecord, nil
}

func (p *Pool) PublishAPIToken(ctx context.Context, id uuid.UUID) (APITokenRecord, error) {
	var row apiToken
	dbConn, err := p.queries(ctx)
	if err != nil {
		return APITokenRecord{}, err
	}
	err = dbConn.NewUpdate().Model(&row).
		Set("status = 'active'").Where("id = ? AND status = 'provisioning'", id).
		Returning("?Columns").Scan(ctx)
	return apiTokenResult("publish api token", row, err)
}

func (p *Pool) APITokenByID(ctx context.Context, id uuid.UUID) (APITokenRecord, error) {
	if id == uuid.Nil {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	var row apiToken
	dbConn, err := p.queries(ctx)
	if err != nil {
		return APITokenRecord{}, err
	}
	err = dbConn.NewSelect().Model(&row).Where("id = ?", id).Scan(ctx)
	return apiTokenResult("load api token", row, err)
}

func (p *Pool) ServiceAccountTokenState(ctx context.Context, accountID, tokenID uuid.UUID) (string, APITokenStatus, error) {
	var ownerStatus string
	var tokenStatus APITokenStatus
	dbConn, err := p.queries(ctx)
	if err != nil {
		return "", "", err
	}
	err = dbConn.NewSelect().TableExpr("api_tokens AS token").
		ColumnExpr("account.status, token.status").
		Join("JOIN service_accounts AS account ON account.id = token.service_account_id").
		Where("token.id = ? AND account.id = ?", tokenID, accountID).
		Scan(ctx, &ownerStatus, &tokenStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrAPITokenNotFound
	}
	if err != nil {
		return "", "", queryError("load service account token state", err)
	}
	return ownerStatus, tokenStatus, nil
}

// ActiveAPIToken returns credentials whose application owner can use them now.
func (p *Pool) ActiveAPIToken(ctx context.Context, id uuid.UUID) (APITokenRecord, error) {
	var row apiToken
	queries, err := p.queries(ctx)
	if err != nil {
		return APITokenRecord{}, err
	}
	activeUser := queries.NewSelect().TableExpr("users AS owner").ColumnExpr("1").
		Where("owner.id = api_token.user_id AND owner.status = 'active' AND NOT owner.must_change_password")
	activeAccount := queries.NewSelect().TableExpr("service_accounts AS owner").ColumnExpr("1").
		Where("owner.id = api_token.service_account_id AND owner.status = 'active'")
	err = queries.NewSelect().Model(&row).
		Where("api_token.id = ? AND api_token.status = 'active'", id).
		Where("(EXISTS (?) OR EXISTS (?))", activeUser, activeAccount).Scan(ctx)
	return apiTokenResult("load active api token", row, err)
}

func (p *Pool) ListAPITokensByServiceAccount(ctx context.Context, serviceAccountID uuid.UUID) ([]APITokenRecord, error) {
	if serviceAccountID == uuid.Nil {
		return nil, ErrAPITokenNotFound
	}
	tokens := make([]APITokenRecord, 0)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	err = dbConn.NewSelect().Model((*apiToken)(nil)).
		Where("service_account_id = ?", serviceAccountID).Order("id").Scan(ctx, &tokens)
	if err != nil {
		return nil, queryError("list api tokens", err)
	}
	return tokens, nil
}

func (p *Pool) ListAPITokensByUser(ctx context.Context, id uuid.UUID) ([]APITokenRecord, error) {
	if id == uuid.Nil {
		return nil, ErrAPITokenNotFound
	}
	tokens := make([]APITokenRecord, 0)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	err = dbConn.NewSelect().Model((*apiToken)(nil)).
		Where("user_id = ?", id).Order("id").Scan(ctx, &tokens)
	if err != nil {
		return nil, queryError("list user credentials", err)
	}
	return tokens, nil
}

func (p *Pool) ServiceAccountHasUsableCredential(ctx context.Context, accountID, excludedID uuid.UUID) (bool, error) {
	if accountID == uuid.Nil {
		return false, ErrServiceAccountNotFound
	}
	queries, err := p.queries(ctx)
	if err != nil {
		return false, err
	}
	tokens := queries.NewSelect().Table("api_tokens").ColumnExpr("1").
		Where("service_account_id = account.id AND status = 'active'")
	if excludedID != uuid.Nil {
		tokens.Where("id <> ?", excludedID)
	}
	var usable bool
	err = queries.NewSelect().TableExpr("service_accounts AS account").
		ColumnExpr("account.status = 'active' AND EXISTS (?)", tokens).
		Where("account.id = ?", accountID).Scan(ctx, &usable)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrServiceAccountNotFound
	}
	if err != nil {
		return false, queryError("check usable service account credential", err)
	}
	return usable, nil
}

func (p *Pool) DisableAPIToken(ctx context.Context, id uuid.UUID, now time.Time) (APITokenRecord, error) {
	if id == uuid.Nil {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	var row apiToken
	dbConn, err := p.queries(ctx)
	if err != nil {
		return APITokenRecord{}, err
	}
	err = dbConn.NewUpdate().Model(&row).
		Set("status = 'disabled'").Set("disabled_at = coalesce(disabled_at, ?)", p.dbTime(now)).
		Where("id = ? AND status IN ('active', 'disabled')", id).
		Returning("?Columns").Scan(ctx)
	return apiTokenResult("disable api token", row, err)
}

func (p *Pool) EnableAPIToken(ctx context.Context, id uuid.UUID) (APITokenRecord, error) {
	if id == uuid.Nil {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	var row apiToken
	dbConn, err := p.queries(ctx)
	if err != nil {
		return APITokenRecord{}, err
	}
	err = dbConn.NewUpdate().Model(&row).
		Set("status = 'active'").Set("disabled_at = NULL").
		Where("id = ? AND status IN ('active', 'disabled')", id).
		Returning("?Columns").Scan(ctx)
	return apiTokenResult("enable api token", row, err)
}

func (p *Pool) ReplaceAPITokenGrants(ctx context.Context, id uuid.UUID, grants json.RawMessage) (APITokenRecord, error) {
	var row apiToken
	dbConn, err := p.queries(ctx)
	if err != nil {
		return APITokenRecord{}, err
	}
	err = dbConn.NewUpdate().Model(&row).Set("grants = ?", string(grants)).
		Where("id = ? AND user_id IS NOT NULL AND status IN ('active', 'disabled')", id).
		Returning("?Columns").Scan(ctx)
	return apiTokenResult("replace api token grants", row, err)
}

func (p *Pool) BeginAPITokenRevocation(ctx context.Context, id uuid.UUID, now time.Time) error {
	var changed uuid.UUID
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	err = dbConn.NewUpdate().Model((*apiToken)(nil)).
		Set("status = 'revoking'").Set("disabled_at = coalesce(disabled_at, ?)", p.dbTime(now)).
		Where("id = ?", id).Returning("id").Scan(ctx, &changed)
	_, err = apiTokenResult("begin api token revocation", apiToken{}, err)
	return err
}

func (p *Pool) DeleteAPIToken(ctx context.Context, id uuid.UUID) error {
	if id == uuid.Nil {
		return ErrAPITokenNotFound
	}
	var deleted uuid.UUID
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	err = dbConn.NewDelete().Model((*apiToken)(nil)).
		Where("id = ?", id).Returning("id").Scan(ctx, &deleted)
	_, err = apiTokenResult("delete api token", apiToken{}, err)
	return err
}

func apiTokenResult(operation string, row apiToken, err error) (APITokenRecord, error) {
	if errors.Is(err, sql.ErrNoRows) {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	if err != nil {
		return APITokenRecord{}, queryError(operation, err)
	}
	return row.APITokenRecord, nil
}
