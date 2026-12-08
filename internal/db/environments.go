package db

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/uptrace/bun"
	"modernc.org/sqlite"
	sqlitelib "modernc.org/sqlite/lib"
)

// EnvironmentTargets is nil for unrestricted access. Otherwise only listed
// registrations are visible. A nil zone set selects the whole registration.
type EnvironmentTargets map[uuid.UUID]map[string]bool

func (t EnvironmentTargets) WholeServer(id uuid.UUID) bool {
	zones, ok := t[id]
	return t == nil || ok && zones == nil
}

func (t EnvironmentTargets) Allows(server uuid.UUID, zone string) bool {
	return t.WholeServer(server) || t[server][zone]
}

func (t EnvironmentTargets) ServerIDs() []uuid.UUID {
	if t == nil {
		return nil
	}
	ids := slices.AppendSeq(make([]uuid.UUID, 0, len(t)), maps.Keys(t))
	slices.SortFunc(ids, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	return ids
}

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
	ErrEnvironmentNotFound     = errors.New("environment not found")
	ErrEnvironmentIDConflict   = errors.New("environment id already exists")
	ErrEnvironmentDependencies = errors.New("environment has dependent resources")
	ErrInvalidEnvironment      = errors.New("invalid environment persistence input")
)

func (p *Pool) EnvironmentByID(ctx context.Context, id uuid.UUID) (EnvironmentRecord, error) {
	var record EnvironmentRecord
	dbConn, err := p.queries(ctx)
	if err != nil {
		return EnvironmentRecord{}, err
	}
	err = dbConn.NewSelect().Model((*environmentRow)(nil)).Where("id = ?", id).Scan(ctx, &record)
	return recordResult("load environment", record, err, ErrEnvironmentNotFound, nil)
}

// ListEnvironments includes scoped ancestors only if the registered server
// still belongs to the authorized environment. Filter before counting or paging.
func (p *Pool) ListEnvironments(ctx context.Context, search string, allowedIDs []uuid.UUID, scoped []ServerRegistration, limit, offset int) ([]EnvironmentRecord, int64, error) {
	items := make([]EnvironmentRecord, 0)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, 0, err
	}
	query := p.matchAny(dbConn.NewSelect().Model((*environmentRow)(nil)), search, "name")
	if len(scoped) != 0 {
		paths := make([][]uuid.UUID, 0, len(scoped))
		for _, registration := range scoped {
			paths = append(paths, []uuid.UUID{registration.EnvironmentID, registration.ID})
		}
		ancestors := dbConn.NewSelect().Table("servers").Column("environment_id").
			Where("(environment_id, id) IN ?", bun.Tuple(paths))
		query.WhereGroup(" AND ", func(query *bun.SelectQuery) *bun.SelectQuery {
			return query.Where("e.id IN (?)", bun.List(allowedIDs)).WhereOr("e.id IN (?)", ancestors)
		})
	} else if allowedIDs != nil {
		query.Where("e.id IN (?)", bun.List(allowedIDs))
	}
	total, err := query.Order("id").Limit(int64(limit)).Offset(int64(offset)).ScanAndCount(ctx, &items)
	if err != nil {
		return nil, 0, queryError("list environments", err)
	}
	return items, total, nil
}

// ListEnvironmentBatch uses an exclusive primary-key cursor for a full census.
func (p *Pool) ListEnvironmentBatch(ctx context.Context, after uuid.UUID, limit int) ([]EnvironmentRecord, error) {
	if limit <= 0 || limit > 128 {
		return nil, ErrInvalidEnvironment
	}
	records := make([]EnvironmentRecord, 0)
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	err = dbConn.NewSelect().Model((*environmentRow)(nil)).Where("id > ?", after).Order("id").Limit(int64(limit)).Scan(ctx, &records)
	if err != nil {
		return nil, queryError("list environment batch", err)
	}
	return records, nil
}

func (p *Pool) UpdateEnvironment(ctx context.Context, record EnvironmentRecord) (EnvironmentRecord, error) {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return EnvironmentRecord{}, err
	}
	err = dbConn.NewUpdate().Model((*environmentRow)(nil)).
		Set("name = ?", record.Name).Set("updated_at = ?", p.dbTime(record.UpdatedAt)).
		Where("id = ?", record.ID).Returning("?Columns").Scan(ctx, &record)
	return recordResult("update environment", record, err, ErrEnvironmentNotFound, nil)
}

func (p *Pool) DeleteEnvironment(ctx context.Context, id uuid.UUID) error {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	var deleted uuid.UUID
	err = dbConn.NewDelete().Model((*environmentRow)(nil)).Where("id = ?", id).Returning("id").Scan(ctx, &deleted)
	var pg *pgconn.PgError
	var lite *sqlite.Error
	// SQLite implements the servers foreign key's ON DELETE RESTRICT with a trigger.
	if errors.As(err, &pg) && pg.Code == "23503" && pg.ConstraintName == "servers_environment_id_fkey" ||
		errors.As(err, &lite) && lite.Code() == sqlitelib.SQLITE_CONSTRAINT_TRIGGER {
		return ErrEnvironmentDependencies
	}
	_, err = recordResult("delete environment", deleted, err, ErrEnvironmentNotFound, nil)
	return err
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
	return recordResult("create environment", record, err, ErrEnvironmentNotFound, nil)
}
