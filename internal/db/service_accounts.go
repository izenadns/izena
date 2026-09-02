package db

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db/sqlc"
	"github.com/jackc/pgx/v5"
)

var (
	ErrServiceAccountNotFound = errors.New("service account not found")
	ErrServiceAccountConflict = errors.New("service account conflicts with existing state")
)

// ServiceAccountRecord is the project-owned representation of a machine
// identity. Its authorization role is held in OpenFGA, not in this record.
type ServiceAccountRecord struct {
	ID          uuid.UUID
	Name        string
	Description string
	Status      string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	DisabledAt  *time.Time
}

func (p *Pool) CreateGlobalServiceAccount(ctx context.Context, account ServiceAccountRecord) (ServiceAccountRecord, error) {
	if account.ID == uuid.Nil {
		return ServiceAccountRecord{}, ErrServiceAccountNotFound
	}
	created, err := p.queries(ctx).CreateGlobalServiceAccount(ctx, sqlc.CreateGlobalServiceAccountParams{
		ID: uuidParam(account.ID), Name: account.Name, Description: account.Description, Status: account.Status,
		CreatedAt: timestamptz(account.CreatedAt), UpdatedAt: timestamptz(account.UpdatedAt), DisabledAt: nullableTimestamptz(account.DisabledAt),
	})
	if err != nil {
		kind := ErrQuery
		if isUniqueViolation(err) {
			kind = ErrServiceAccountConflict
		}
		return ServiceAccountRecord{}, &Error{Operation: "create global service account", Kind: kind, cause: err}
	}
	return serviceAccountRecord(created), nil
}

func (p *Pool) GlobalServiceAccountByID(ctx context.Context, id uuid.UUID) (ServiceAccountRecord, error) {
	if id == uuid.Nil {
		return ServiceAccountRecord{}, ErrServiceAccountNotFound
	}
	account, err := p.queries(ctx).GetGlobalServiceAccountByID(ctx, uuidParam(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ServiceAccountRecord{}, ErrServiceAccountNotFound
	}
	if err != nil {
		return ServiceAccountRecord{}, &Error{Operation: "load global service account", Kind: ErrQuery, cause: err}
	}
	return serviceAccountRecord(account), nil
}

func (p *Pool) ListGlobalServiceAccounts(ctx context.Context, search string, limit, offset int) ([]ServiceAccountRecord, int64, error) {
	rows, err := p.queries(ctx).ListGlobalServiceAccounts(ctx, sqlc.ListGlobalServiceAccountsParams{Column1: search, Limit: int32(limit), Offset: int32(offset)}) //nolint:gosec // service layer bounds pagination
	if err != nil {
		return nil, 0, &Error{Operation: "list global service accounts", Kind: ErrQuery, cause: err}
	}
	items := make([]ServiceAccountRecord, 0, len(rows))
	for _, row := range rows {
		items = append(items, serviceAccountRecord(row))
	}
	total, err := p.CountGlobalServiceAccounts(ctx, search)
	if err != nil {
		return nil, 0, err
	}
	return items, total, nil
}

func (p *Pool) CountGlobalServiceAccounts(ctx context.Context, search string) (int64, error) {
	total, err := p.queries(ctx).CountGlobalServiceAccounts(ctx, search)
	if err != nil {
		return 0, &Error{Operation: "count global service accounts", Kind: ErrQuery, cause: err}
	}
	return total, nil
}

func (p *Pool) UpdateGlobalServiceAccount(ctx context.Context, account ServiceAccountRecord) (ServiceAccountRecord, error) {
	updated, err := p.queries(ctx).UpdateGlobalServiceAccount(ctx, sqlc.UpdateGlobalServiceAccountParams{
		ID: uuidParam(account.ID), Name: account.Name, Description: account.Description, UpdatedAt: timestamptz(account.UpdatedAt),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return ServiceAccountRecord{}, ErrServiceAccountNotFound
	}
	if err != nil {
		kind := ErrQuery
		if isUniqueViolation(err) {
			kind = ErrServiceAccountConflict
		}
		return ServiceAccountRecord{}, &Error{Operation: "update global service account", Kind: kind, cause: err}
	}
	return serviceAccountRecord(updated), nil
}

func (p *Pool) SetGlobalServiceAccountStatus(ctx context.Context, id uuid.UUID, status string, disabledAt *time.Time) (ServiceAccountRecord, error) {
	updated, err := p.queries(ctx).SetGlobalServiceAccountStatus(ctx, sqlc.SetGlobalServiceAccountStatusParams{ID: uuidParam(id), Status: status, DisabledAt: nullableTimestamptz(disabledAt), UpdatedAt: timestamptz(time.Now())})
	if errors.Is(err, pgx.ErrNoRows) {
		return ServiceAccountRecord{}, ErrServiceAccountNotFound
	}
	if err != nil {
		return ServiceAccountRecord{}, &Error{Operation: "update global service account status", Kind: ErrQuery, cause: err}
	}
	return serviceAccountRecord(sqlc.IzenaServiceAccount(updated)), nil
}

func (p *Pool) DeleteGlobalServiceAccount(ctx context.Context, id uuid.UUID) error {
	deleted, err := p.queries(ctx).DeleteGlobalServiceAccount(ctx, uuidParam(id))
	if err != nil {
		return &Error{Operation: "delete global service account", Kind: ErrQuery, cause: err}
	}
	if deleted == 0 {
		return ErrServiceAccountNotFound
	}
	return nil
}

func serviceAccountRecord(value sqlc.IzenaServiceAccount) ServiceAccountRecord {
	return ServiceAccountRecord{
		ID: uuidFromParam(value.ID), Name: value.Name, Description: value.Description, Status: value.Status,
		CreatedAt: value.CreatedAt.Time, UpdatedAt: value.UpdatedAt.Time, DisabledAt: nullableTime(value.DisabledAt),
	}
}
