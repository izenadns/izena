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

type GroupPage struct {
	Items []GroupRecord
	Total int64
}

func (p *Pool) CreateGroup(ctx context.Context, group GroupRecord) (GroupRecord, error) {
	if group.ID == uuid.Nil {
		return GroupRecord{}, ErrGroupNotFound
	}
	created, err := p.queries(ctx).CreateGroup(ctx, sqlc.CreateGroupParams{
		ID: uuidParam(group.ID), Name: group.Name, Description: group.Description,
		CreatedAt: timestamptz(group.CreatedAt), UpdatedAt: timestamptz(group.UpdatedAt),
	})
	if err != nil {
		kind := ErrQuery
		if isUniqueViolation(err) {
			kind = ErrGroupConflict
		}
		return GroupRecord{}, &Error{Operation: "create group", Kind: kind, cause: err}
	}
	return groupRecord(created), nil
}

func (p *Pool) GroupByID(ctx context.Context, id uuid.UUID) (GroupRecord, error) {
	if id == uuid.Nil {
		return GroupRecord{}, ErrGroupNotFound
	}
	group, err := p.queries(ctx).GetGroupByID(ctx, uuidParam(id))
	if errors.Is(err, pgx.ErrNoRows) {
		return GroupRecord{}, ErrGroupNotFound
	}
	if err != nil {
		return GroupRecord{}, &Error{Operation: "load group", Kind: ErrQuery, cause: err}
	}
	return groupRecord(group), nil
}

func (p *Pool) ListGroups(ctx context.Context, search string, limit, offset int) (GroupPage, error) {
	rows, err := p.queries(ctx).ListGroups(ctx, sqlc.ListGroupsParams{Column1: search, Limit: int32(limit), Offset: int32(offset)}) //nolint:gosec // service layer bounds pagination
	if err != nil {
		return GroupPage{}, &Error{Operation: "list groups", Kind: ErrQuery, cause: err}
	}
	items := make([]GroupRecord, 0, len(rows))
	for _, row := range rows {
		items = append(items, groupRecord(row))
	}
	total, err := p.queries(ctx).CountGroups(ctx, search)
	if err != nil {
		return GroupPage{}, &Error{Operation: "count groups", Kind: ErrQuery, cause: err}
	}
	return GroupPage{Items: items, Total: total}, nil
}

func (p *Pool) UpdateGroup(ctx context.Context, group GroupRecord) (GroupRecord, error) {
	updated, err := p.queries(ctx).UpdateGroup(ctx, sqlc.UpdateGroupParams{
		ID: uuidParam(group.ID), Name: group.Name, Description: group.Description,
		UpdatedAt: timestamptz(group.UpdatedAt),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return GroupRecord{}, ErrGroupNotFound
	}
	if err != nil {
		kind := ErrQuery
		if isUniqueViolation(err) {
			kind = ErrGroupConflict
		}
		return GroupRecord{}, &Error{Operation: "update group", Kind: kind, cause: err}
	}
	return groupRecord(updated), nil
}

func (p *Pool) DeleteGroup(ctx context.Context, id uuid.UUID) error {
	deleted, err := p.queries(ctx).DeleteGroup(ctx, uuidParam(id))
	if err != nil {
		return &Error{Operation: "delete group", Kind: ErrQuery, cause: err}
	}
	if deleted == 0 {
		return ErrGroupNotFound
	}
	return nil
}

func groupRecord(value sqlc.IzenaGroup) GroupRecord {
	return GroupRecord{ID: uuidFromParam(value.ID), Name: value.Name, Description: value.Description, CreatedAt: value.CreatedAt.Time, UpdatedAt: value.UpdatedAt.Time}
}
