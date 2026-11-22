package db

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

type EnvironmentRecord struct {
	ID        uuid.UUID
	Name      string
	CreatedAt time.Time
	UpdatedAt time.Time
}

type environmentRow struct {
	bun.BaseModel `bun:"table:environments,alias:e"`
	EnvironmentRecord
}

var (
	ErrEnvironmentNotFound   = errors.New("environment not found")
	ErrEnvironmentIDConflict = errors.New("environment id already exists")
)

func (p *Pool) EnvironmentByID(ctx context.Context, id uuid.UUID) (EnvironmentRecord, error) {
	var record EnvironmentRecord
	dbConn, err := p.queries(ctx)
	if err != nil {
		return EnvironmentRecord{}, err
	}
	err = dbConn.NewSelect().Model((*environmentRow)(nil)).Where("id = ?", id).Scan(ctx, &record)
	return environmentResult("load environment", record, err)
}

func (p *Pool) ListEnvironments(ctx context.Context, search string, allowedIDs []uuid.UUID, limit, offset int) ([]EnvironmentRecord, int64, error) {
	items := make([]EnvironmentRecord, 0)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, 0, err
	}
	query := p.matchAny(dbConn.NewSelect().Model((*environmentRow)(nil)), search, "name")
	if allowedIDs != nil {
		query.Where("id IN (?)", bun.List(allowedIDs))
	}
	total, err := query.Order("id").Limit(int64(limit)).Offset(int64(offset)).ScanAndCount(ctx, &items)
	if err != nil {
		return nil, 0, queryError("list environments", err)
	}
	return items, total, nil
}

func (p *Pool) CountEnvironments(ctx context.Context) (int64, error) {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return 0, err
	}
	count, err := dbConn.NewSelect().Model((*environmentRow)(nil)).Count(ctx)
	return count, queryError("count environments", err)
}

func (p *Pool) UpdateEnvironment(ctx context.Context, record EnvironmentRecord) (EnvironmentRecord, error) {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return EnvironmentRecord{}, err
	}
	err = dbConn.NewUpdate().Model((*environmentRow)(nil)).
		Set("name = ?", record.Name).Set("updated_at = ?", p.dbTime(record.UpdatedAt)).
		Where("id = ?", record.ID).Returning("?Columns").Scan(ctx, &record)
	return environmentResult("update environment", record, err)
}

func (p *Pool) DeleteEnvironment(ctx context.Context, id uuid.UUID) error {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	result, err := dbConn.NewDelete().Model((*environmentRow)(nil)).Where("id = ?", id).Exec(ctx)
	if err != nil {
		return queryError("delete environment", err)
	}
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return ErrEnvironmentNotFound
	}
	return queryError("delete environment", err)
}

func (p *Pool) EnvironmentHasServers(ctx context.Context, id uuid.UUID) (bool, error) {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return false, err
	}
	exists, err := dbConn.NewSelect().Table("servers").Where("environment_id = ?", id).Exists(ctx)
	return exists, queryError("check environment servers", err)
}

func (p *Pool) CreateEnvironment(ctx context.Context, record EnvironmentRecord) (EnvironmentRecord, error) {
	if record.ID == uuid.Nil {
		return EnvironmentRecord{}, ErrEnvironmentNotFound
	}
	// An ID collision leaves the transaction usable so the caller can retry.
	dbConn, err := p.queries(ctx)
	if err != nil {
		return EnvironmentRecord{}, err
	}
	err = dbConn.NewInsert().Model(&environmentRow{EnvironmentRecord: record}).
		Value("created_at", "?", p.dbTime(record.CreatedAt)).
		Value("updated_at", "?", p.dbTime(record.UpdatedAt)).
		On("CONFLICT (id) DO NOTHING").Returning("?Columns").Scan(ctx, &record)
	if errors.Is(err, sql.ErrNoRows) {
		return EnvironmentRecord{}, ErrEnvironmentIDConflict
	}
	return environmentResult("create environment", record, err)
}

func environmentResult(operation string, row EnvironmentRecord, err error) (EnvironmentRecord, error) {
	if errors.Is(err, sql.ErrNoRows) {
		return EnvironmentRecord{}, ErrEnvironmentNotFound
	}
	if err != nil {
		return EnvironmentRecord{}, queryError(operation, err)
	}
	return row, nil
}
