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
	ErrGroupNotFound = errors.New("group not found")
	ErrGroupConflict = errors.New("group conflicts with existing state")
)

type GroupRecord struct {
	ID          uuid.UUID
	Name        string
	Description string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type groupRow struct {
	bun.BaseModel `bun:"table:groups,alias:g"`
	GroupRecord
}

type GroupPage struct {
	Items []GroupRecord
	Total int64
}

func (p *Pool) CreateGroup(ctx context.Context, record GroupRecord) (GroupRecord, error) {
	if record.ID == uuid.Nil {
		return GroupRecord{}, ErrGroupNotFound
	}
	dbConn, err := p.queries(ctx)
	if err != nil {
		return GroupRecord{}, err
	}
	err = dbConn.NewInsert().Model(&groupRow{GroupRecord: record}).
		Value("created_at", "?", p.dbTime(record.CreatedAt)).
		Value("updated_at", "?", p.dbTime(record.UpdatedAt)).
		Returning("?Columns").Scan(ctx, &record)
	return groupResult("create group", record, err)
}

func (p *Pool) GroupByID(ctx context.Context, id uuid.UUID) (GroupRecord, error) {
	if id == uuid.Nil {
		return GroupRecord{}, ErrGroupNotFound
	}
	var record GroupRecord
	dbConn, err := p.queries(ctx)
	if err != nil {
		return GroupRecord{}, err
	}
	err = dbConn.NewSelect().Model((*groupRow)(nil)).Where("id = ?", id).Scan(ctx, &record)
	return groupResult("load group", record, err)
}

func (p *Pool) ListGroups(ctx context.Context, search string, limit, offset int) (GroupPage, error) {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return GroupPage{}, err
	}
	query := p.matchAny(dbConn.NewSelect().Model((*groupRow)(nil)), search, "name", "description")
	items := make([]GroupRecord, 0)
	total, err := query.Order("created_at DESC", "id DESC").Limit(int64(limit)).Offset(int64(offset)).ScanAndCount(ctx, &items)
	if err != nil {
		return GroupPage{}, queryError("list groups", err)
	}
	return GroupPage{Items: items, Total: total}, nil
}

func (p *Pool) UpdateGroup(ctx context.Context, record GroupRecord) (GroupRecord, error) {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return GroupRecord{}, err
	}
	err = dbConn.NewUpdate().Model((*groupRow)(nil)).
		Set("name = ?", record.Name).Set("description = ?", record.Description).
		Set("updated_at = ?", p.dbTime(record.UpdatedAt)).
		Where("id = ?", record.ID).Returning("?Columns").Scan(ctx, &record)
	return groupResult("update group", record, err)
}

func (p *Pool) DeleteGroup(ctx context.Context, id uuid.UUID) error {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	result, err := dbConn.NewDelete().Model((*groupRow)(nil)).Where("id = ?", id).Exec(ctx)
	if err != nil {
		return queryError("delete group", err)
	}
	count, err := result.RowsAffected()
	if err == nil && count == 0 {
		return ErrGroupNotFound
	}
	return queryError("delete group", err)
}

func groupResult(operation string, row GroupRecord, err error) (GroupRecord, error) {
	if errors.Is(err, sql.ErrNoRows) {
		return GroupRecord{}, ErrGroupNotFound
	}
	if err != nil {
		err = queryError(operation, err)
		if isUniqueViolation(err) {
			err = NewError(operation, ErrGroupConflict, err)
		}
		return GroupRecord{}, err
	}
	return row, nil
}
