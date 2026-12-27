package db

import (
	"bytes"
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

// APITokenRecord stores metadata for one user or service account.
// Credential secrets exist only in Dex.
type APITokenRecord struct {
	ID               uuid.UUID `bun:",pk"`
	ServiceAccountID uuid.UUID `bun:",nullzero"`
	UserID           uuid.UUID `bun:",nullzero"`
	Name             string
	CreatedAt        time.Time
	Status           APITokenStatus
	DisabledAt       *time.Time
	Grants           []CredentialGrant `bun:"type:json"`
}

type CredentialGrant struct {
	EnvironmentID uuid.UUID  `json:"environment_id"`
	Parent        *ParentRef `json:"parent,omitempty"`
	ItemID        *string    `json:"item_id,omitempty"`
	Role          string     `json:"role"`
}

// UnmarshalJSON rejects unrecognized scope fields and explicit nulls. Only
// an omitted field denotes a broader grant. Authorization checks role and
// item semantics before admitting a credential.
func (g *CredentialGrant) UnmarshalJSON(data []byte) error {
	var fields map[string]json.RawMessage
	invalid := errors.New("invalid stored credential grant")
	if err := json.Unmarshal(data, &fields); err != nil {
		return invalid
	}
	var grant CredentialGrant
	for name, raw := range fields {
		var field any
		switch name {
		case "environment_id":
			field = &grant.EnvironmentID
		case "role":
			field = &grant.Role
		case "parent":
			grant.Parent = new(ParentRef)
			field = grant.Parent
		case "item_id":
			grant.ItemID = new(string)
			field = grant.ItemID
		default:
			return invalid
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(field); err != nil {
			return invalid
		}
	}
	if grant.EnvironmentID == uuid.Nil || grant.Role == "" || grant.Parent != nil && !grant.Parent.Valid() ||
		grant.ItemID != nil && (grant.Parent == nil || *grant.ItemID == "") {
		return invalid
	}
	*g = grant
	return nil
}

type apiToken struct {
	bun.BaseModel `bun:"table:api_tokens,alias:api_token"`
	APITokenRecord
}

// setCredentialOwnerStatus updates the owner and fences its active credentials
// in the same transaction. An identity pending deletion cannot be restored.
func (p *Pool) setCredentialOwnerStatus(ctx context.Context, owner any, ownerColumn string, id uuid.UUID, status string, disabledAt *time.Time) error {
	return p.InTransaction(ctx, func(ctx context.Context) error {
		queries, err := p.queries(ctx)
		if err != nil {
			return err
		}
		disabled := p.nullableDBTime(disabledAt)
		update := queries.NewUpdate().Model(owner).Where("id = ?", id).
			Set("status = ?", status).Set("disabled_at = ?", disabled).
			Set("updated_at = ?", p.dbTime(time.Now()))
		if status != IdentityStatusDeleting {
			update.Where("status <> ?", IdentityStatusDeleting)
		}
		if err := update.Returning("?Columns").Scan(ctx); err != nil || status != "disabled" {
			return err
		}
		_, err = queries.NewUpdate().Model((*apiToken)(nil)).
			Set("status = 'disabled'").Set("disabled_at = ?", disabled).
			Where("? = ? AND status = 'active'", bun.Ident(ownerColumn), id).Exec(ctx)
		return err
	})
}

func (p *Pool) CreateAPIToken(ctx context.Context, token APITokenRecord) error {
	if token.ID == uuid.Nil || (token.ServiceAccountID == uuid.Nil) == (token.UserID == uuid.Nil) {
		return ErrAPITokenNotFound
	}
	if token.Grants == nil {
		token.Grants = []CredentialGrant{}
	}
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	_, err = dbConn.NewInsert().Model(&apiToken{APITokenRecord: token}).
		Value("created_at", "?", p.dbTime(token.CreatedAt)).
		Value("disabled_at", "?", p.nullableDBTime(token.DisabledAt)).
		Returning("").Exec(ctx)
	return queryError("create api token", err)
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
	return recordResult("load api token", row.APITokenRecord, err, ErrAPITokenNotFound, nil)
}

func (p *Pool) ServiceAccountTokenState(ctx context.Context, accountID, tokenID uuid.UUID) (accountStatus string, tokenStatus APITokenStatus, lastUsable bool, err error) {
	queries, err := p.queries(ctx)
	if err != nil {
		return "", "", false, err
	}
	other := queries.NewSelect().Table("api_tokens").ColumnExpr("1").
		Where("service_account_id = account.id AND status = 'active' AND id <> token.id")
	err = queries.NewSelect().TableExpr("api_tokens AS token").
		ColumnExpr("account.status, token.status").
		ColumnExpr("account.status = 'active' AND token.status = 'active' AND NOT EXISTS (?)", other).
		Join("JOIN service_accounts AS account ON account.id = token.service_account_id").
		Where("token.id = ? AND account.id = ?", tokenID, accountID).
		Scan(ctx, &accountStatus, &tokenStatus, &lastUsable)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, ErrAPITokenNotFound
	}
	if err != nil {
		return "", "", false, queryError("load service account token state", err)
	}
	return accountStatus, tokenStatus, lastUsable, nil
}

// ActiveAPIToken resolves a live credential owner and optionally its grants.
func (p *Pool) ActiveAPIToken(ctx context.Context, id uuid.UUID, withGrants bool) (APITokenRecord, error) {
	var row apiToken
	queries, err := p.queries(ctx)
	if err != nil {
		return APITokenRecord{}, err
	}
	activeUser := queries.NewSelect().TableExpr("users AS owner").ColumnExpr("1").
		Where("owner.id = api_token.user_id AND owner.status = 'active' AND NOT owner.must_change_password")
	activeAccount := queries.NewSelect().TableExpr("service_accounts AS owner").ColumnExpr("1").
		Where("owner.id = api_token.service_account_id AND owner.status = 'active'")
	query := queries.NewSelect().Model(&row).Column("id", "user_id", "service_account_id").
		Where("api_token.id = ? AND api_token.status = 'active'", id).
		Where("(EXISTS (?) OR EXISTS (?))", activeUser, activeAccount)
	if withGrants {
		query.Column("grants")
	}
	err = query.Scan(ctx)
	return recordResult("load active api token", row.APITokenRecord, err, ErrAPITokenNotFound, nil)
}

func (p *Pool) ListAPITokensByServiceAccount(ctx context.Context, serviceAccountID uuid.UUID) ([]APITokenRecord, error) {
	return p.listAPITokens(ctx, "service_account_id", serviceAccountID)
}

func (p *Pool) ListAPITokensByUser(ctx context.Context, id uuid.UUID) ([]APITokenRecord, error) {
	return p.listAPITokens(ctx, "user_id", id)
}

func (p *Pool) listAPITokens(ctx context.Context, ownerColumn string, id uuid.UUID) ([]APITokenRecord, error) {
	if id == uuid.Nil {
		return nil, ErrAPITokenNotFound
	}
	tokens := make([]APITokenRecord, 0)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	err = dbConn.NewSelect().Model((*apiToken)(nil)).
		Where("? = ?", bun.Ident(ownerColumn), id).Order("id").Scan(ctx, &tokens)
	if err != nil {
		return nil, queryError("list api tokens", err)
	}
	return tokens, nil
}

func (p *Pool) ServiceAccountHasUsableCredential(ctx context.Context, accountID uuid.UUID) (bool, error) {
	if accountID == uuid.Nil {
		return false, ErrServiceAccountNotFound
	}
	queries, err := p.queries(ctx)
	if err != nil {
		return false, err
	}
	tokens := queries.NewSelect().Table("api_tokens").ColumnExpr("1").
		Where("service_account_id = account.id AND status = 'active'")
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

func (p *Pool) SetAPITokenStatus(ctx context.Context, target APITokenRecord, status APITokenStatus, now time.Time) (APITokenRecord, error) {
	if target.ID == uuid.Nil || (target.UserID == uuid.Nil) == (target.ServiceAccountID == uuid.Nil) ||
		status != APITokenRevoking && !status.Mutable() {
		return APITokenRecord{}, ErrAPITokenNotFound
	}
	var row apiToken
	dbConn, err := p.queries(ctx)
	if err != nil {
		return APITokenRecord{}, err
	}
	update := dbConn.NewUpdate().Model(&row).Where("id = ?", target.ID).
		Where("(user_id = ? OR service_account_id = ?)", optionalUUID(&target.UserID), optionalUUID(&target.ServiceAccountID)).
		Set("status = ?", status).
		Set("disabled_at = CASE WHEN ? = 'active' THEN NULL ELSE coalesce(disabled_at, ?) END", status, p.dbTime(now))
	returning := "id"
	if status != APITokenRevoking {
		if status == APITokenActive && target.Status == APITokenProvisioning {
			update.Where("status = ?", APITokenProvisioning)
		} else {
			update.Where("status IN ('active', 'disabled')")
		}
		returning = "?Columns"
	}
	err = update.Returning(returning).Scan(ctx)
	return recordResult("change api token status", row.APITokenRecord, err, ErrAPITokenNotFound, nil)
}

func (p *Pool) ReplaceAPITokenGrants(ctx context.Context, id uuid.UUID, grants []CredentialGrant) (APITokenRecord, error) {
	if grants == nil {
		grants = []CredentialGrant{}
	}
	var row apiToken
	dbConn, err := p.queries(ctx)
	if err != nil {
		return APITokenRecord{}, err
	}
	err = dbConn.NewUpdate().Model(&row).Set("grants = ?", grants).
		Where("id = ? AND user_id IS NOT NULL AND status IN ('active', 'disabled')", id).
		Returning("?Columns").Scan(ctx)
	return recordResult("replace api token grants", row.APITokenRecord, err, ErrAPITokenNotFound, nil)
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
	_, err = recordResult("delete api token", deleted, err, ErrAPITokenNotFound, nil)
	return err
}
