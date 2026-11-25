package db

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

var (
	ErrServiceAccountNotFound = errors.New("service account not found")
	ErrServiceAccountConflict = errors.New("service account conflicts with existing state")
)

// ServiceAccountRecord is the project-owned representation of a machine
// identity. Its authorization role is held in OpenFGA, not in this record.
type ServiceAccountRecord struct {
	ID          uuid.UUID `bun:",pk"`
	Name        string
	Description string
	Status      string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	DisabledAt  *time.Time
}

type serviceAccount struct {
	bun.BaseModel `bun:"table:service_accounts,alias:service_account"`
	ServiceAccountRecord
}

func (p *Pool) CreateGlobalServiceAccount(ctx context.Context, account ServiceAccountRecord) (ServiceAccountRecord, error) {
	if account.ID == uuid.Nil {
		return ServiceAccountRecord{}, ErrServiceAccountNotFound
	}
	row := serviceAccount{ServiceAccountRecord: account}
	dbConn, err := p.queries(ctx)
	if err != nil {
		return ServiceAccountRecord{}, err
	}
	err = dbConn.NewInsert().Model(&row).
		Value("created_at", "?", p.dbTime(account.CreatedAt)).
		Value("updated_at", "?", p.dbTime(account.UpdatedAt)).
		Value("disabled_at", "?", p.nullableDBTime(account.DisabledAt)).
		Returning("?Columns").Scan(ctx)
	return recordResult("create global service account", row.ServiceAccountRecord, err, ErrServiceAccountNotFound, ErrServiceAccountConflict)
}

func (p *Pool) GlobalServiceAccountByID(ctx context.Context, id uuid.UUID) (ServiceAccountRecord, error) {
	if id == uuid.Nil {
		return ServiceAccountRecord{}, ErrServiceAccountNotFound
	}
	var row serviceAccount
	dbConn, err := p.queries(ctx)
	if err != nil {
		return ServiceAccountRecord{}, err
	}
	err = dbConn.NewSelect().Model(&row).Where("id = ?", id).Scan(ctx)
	return recordResult("load global service account", row.ServiceAccountRecord, err, ErrServiceAccountNotFound, ErrServiceAccountConflict)
}

func (p *Pool) ListGlobalServiceAccounts(ctx context.Context, search string, limit, offset int) ([]ServiceAccountRecord, int64, error) {
	items := make([]ServiceAccountRecord, 0)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, 0, err
	}
	query := dbConn.NewSelect().Model((*serviceAccount)(nil))
	total, err := p.matchAny(query, search, "name", "description").
		Order("created_at DESC", "id DESC").Limit(int64(limit)).Offset(int64(offset)).ScanAndCount(ctx, &items)
	if err != nil {
		return nil, 0, queryError("list global service accounts", err)
	}
	return items, total, nil
}

func (p *Pool) UpdateGlobalServiceAccount(ctx context.Context, account ServiceAccountRecord) (ServiceAccountRecord, error) {
	var row serviceAccount
	dbConn, err := p.queries(ctx)
	if err != nil {
		return ServiceAccountRecord{}, err
	}
	err = dbConn.NewUpdate().Model(&row).Where("id = ?", account.ID).
		Set("name = ?", account.Name).Set("description = ?", account.Description).
		Set("updated_at = ?", p.dbTime(account.UpdatedAt)).Returning("?Columns").Scan(ctx)
	return recordResult("update global service account", row.ServiceAccountRecord, err, ErrServiceAccountNotFound, ErrServiceAccountConflict)
}

func (p *Pool) SetGlobalServiceAccountStatus(ctx context.Context, id uuid.UUID, status string, disabledAt *time.Time) (ServiceAccountRecord, error) {
	var row serviceAccount
	err := p.setCredentialOwnerStatus(ctx, &row, "service_account_id", id, status, disabledAt)
	return recordResult("update global service account status", row.ServiceAccountRecord, err, ErrServiceAccountNotFound, ErrServiceAccountConflict)
}

func (p *Pool) DeleteGlobalServiceAccount(ctx context.Context, id uuid.UUID) error {
	var row serviceAccount
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	err = dbConn.NewDelete().Model(&row).Where("id = ?", id).Returning("id").Scan(ctx)
	_, err = recordResult("delete global service account", row.ID, err, ErrServiceAccountNotFound, ErrServiceAccountConflict)
	return err
}
