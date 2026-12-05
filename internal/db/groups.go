package db

import (
	"context"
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
	ID                uuid.UUID
	Name              string
	Description       string
	DirectoryProvider string
	DirectoryGroup    string
	CreatedAt         time.Time
	UpdatedAt         time.Time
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
	return recordResult("create group", record, err, ErrGroupNotFound, ErrGroupConflict)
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
	return recordResult("load group", record, err, ErrGroupNotFound, ErrGroupConflict)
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

// DirectoryGroupIDs matches memberships against administrator-created group mappings.
func (p *Pool) DirectoryGroupIDs(ctx context.Context, provider string, memberships []string) ([]uuid.UUID, error) {
	if provider == "" || len(memberships) == 0 {
		return nil, nil
	}
	queries, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	var ids []uuid.UUID
	err = queries.NewSelect().Model((*groupRow)(nil)).Column("id").
		Where("directory_provider = ? AND directory_group IN (?)", provider, bun.List(memberships)).Scan(ctx, &ids)
	return ids, queryError("match directory groups", err)
}

// DirectoryGroupsWithoutSources resolves mappings that can no longer be refreshed.
func (p *Pool) DirectoryGroupsWithoutSources(ctx context.Context, providers []string) ([]uuid.UUID, error) {
	queries, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	query := queries.NewSelect().Model((*groupRow)(nil)).Column("id").Where("directory_provider <> ''")
	if len(providers) > 0 {
		query.Where("directory_provider NOT IN (?)", bun.List(providers))
	}
	var ids []uuid.UUID
	err = query.Scan(ctx, &ids)
	return ids, queryError("find groups without directory sources", err)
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
	return recordResult("update group", record, err, ErrGroupNotFound, ErrGroupConflict)
}

func (p *Pool) DeleteGroup(ctx context.Context, id uuid.UUID) error {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	var deleted uuid.UUID
	err = dbConn.NewDelete().Model((*groupRow)(nil)).Where("id = ?", id).Returning("id").Scan(ctx, &deleted)
	_, err = recordResult("delete group", deleted, err, ErrGroupNotFound, nil)
	return err
}
