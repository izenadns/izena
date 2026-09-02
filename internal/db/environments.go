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

// EnvironmentRecord is the project-owned representation of an Izena environment.
type EnvironmentRecord struct {
	ID        uuid.UUID
	Name      string
	CreatedAt time.Time
	UpdatedAt time.Time
}

func (p *Pool) EnvironmentByID(ctx context.Context, id uuid.UUID) (EnvironmentRecord, error) {
	environment, err := p.queries(ctx).GetEnvironmentByID(ctx, uuidParam(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return EnvironmentRecord{}, ErrEnvironmentNotFound
	}
	if err != nil {
		return EnvironmentRecord{}, &Error{Operation: "load environment", Kind: ErrQuery, cause: err}
	}
	return environmentRecord(environment), nil
}

func (p *Pool) ListEnvironments(ctx context.Context, search string, allowedIDs []uuid.UUID, limit, offset int) ([]EnvironmentRecord, int64, error) {
	var ids []pgtype.UUID
	if allowedIDs != nil {
		ids = make([]pgtype.UUID, len(allowedIDs))
		for i, id := range allowedIDs {
			ids[i] = uuidParam(id)
		}
	}
	rows, err := p.queries(ctx).ListEnvironments(ctx, sqlc.ListEnvironmentsParams{Limit: int32(limit), Offset: int32(offset), EnvironmentIds: ids, Search: search}) //nolint:gosec // pagination bounds are validated by the environment service
	if err != nil {
		return nil, 0, &Error{Operation: "list environments", Kind: ErrQuery, cause: err}
	}
	items := make([]EnvironmentRecord, 0, len(rows))
	for _, row := range rows {
		items = append(items, environmentRecord(row))
	}
	total, err := p.queries(ctx).CountVisibleEnvironments(ctx, sqlc.CountVisibleEnvironmentsParams{EnvironmentIds: ids, Search: search})
	if err != nil {
		return nil, 0, &Error{Operation: "count environments", Kind: ErrQuery, cause: err}
	}
	return items, total, nil
}

func (p *Pool) CountEnvironments(ctx context.Context) (int64, error) {
	count, err := p.queries(ctx).CountEnvironments(ctx)
	if err != nil {
		return 0, &Error{Operation: "count environments", Kind: ErrQuery, cause: err}
	}
	return count, nil
}

func (p *Pool) UpdateEnvironment(ctx context.Context, environment EnvironmentRecord) (EnvironmentRecord, error) {
	updated, err := p.queries(ctx).UpdateEnvironment(ctx, sqlc.UpdateEnvironmentParams{
		ID: uuidParam(environment.ID), Name: environment.Name,
		UpdatedAt: timestamptz(environment.UpdatedAt),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return EnvironmentRecord{}, ErrEnvironmentNotFound
	}
	if err != nil {
		return EnvironmentRecord{}, &Error{Operation: "update environment", Kind: ErrQuery, cause: err}
	}
	return environmentRecord(updated), nil
}

func (p *Pool) DeleteEnvironment(ctx context.Context, id uuid.UUID) error {
	deleted, err := p.queries(ctx).DeleteEnvironment(ctx, uuidParam(id))
	if err != nil {
		return &Error{Operation: "delete environment", Kind: ErrQuery, cause: err}
	}
	if deleted == 0 {
		return ErrEnvironmentNotFound
	}
	return nil
}

func (p *Pool) EnvironmentHasServers(ctx context.Context, id uuid.UUID) (bool, error) {
	hasServers, err := p.queries(ctx).EnvironmentHasServers(ctx, uuidParam(id))
	if err != nil {
		return false, &Error{Operation: "check environment servers", Kind: ErrQuery, cause: err}
	}
	return hasServers, nil
}

func (p *Pool) CreateEnvironment(ctx context.Context, environment EnvironmentRecord) (EnvironmentRecord, error) {
	if environment.ID == uuid.Nil {
		return EnvironmentRecord{}, ErrEnvironmentNotFound
	}
	created, err := p.queries(ctx).CreateEnvironment(ctx, sqlc.CreateEnvironmentParams{
		ID:        uuidParam(environment.ID),
		Name:      environment.Name,
		CreatedAt: timestamptz(environment.CreatedAt),
		UpdatedAt: timestamptz(environment.UpdatedAt),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return EnvironmentRecord{}, ErrEnvironmentIDConflict
	}
	if err != nil {
		return EnvironmentRecord{}, &Error{Operation: "create environment", Kind: ErrQuery, cause: err}
	}
	return environmentRecord(created), nil
}

func environmentRecord(environment sqlc.IzenaEnvironment) EnvironmentRecord {
	return EnvironmentRecord{ID: uuidFromParam(environment.ID), Name: environment.Name, CreatedAt: environment.CreatedAt.Time, UpdatedAt: environment.UpdatedAt.Time}
}

var (
	ErrEnvironmentNotFound   = errors.New("environment not found")
	ErrEnvironmentIDConflict = errors.New("environment id already exists")
)
