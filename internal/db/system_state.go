package db

import (
	"context"

	"github.com/uptrace/bun"
)

// LoadStates reads non-secret infrastructure markers in one snapshot.
func (p *Pool) LoadStates(ctx context.Context, keys ...string) (map[string][]byte, error) {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	var rows []struct {
		Key   string
		Value []byte
	}
	if err := dbConn.NewSelect().Table("system_state").Where("key IN (?)", bun.List(keys)).Scan(ctx, &rows); err != nil {
		return nil, queryError("load system state", err)
	}
	values := make(map[string][]byte, len(rows))
	for _, row := range rows {
		values[row.Key] = row.Value
	}
	return values, nil
}

// SaveState stores a small non-secret value used by embedded infrastructure.
func (p *Pool) SaveState(ctx context.Context, key string, value []byte) error {
	dbConn, err := p.queries(ctx)
	if err != nil {
		return err
	}
	_, err = dbConn.NewInsert().Table("system_state").Model(&map[string]any{"key": key, "value": value}).
		On("CONFLICT (key) DO UPDATE").Set("value = EXCLUDED.value").Exec(ctx)
	return queryError("save system state", err)
}

// Application rows are published atomically with bootstrap completion.
// A valid retry can have reservations but cannot have published rows.
const bootstrapData = `exists(select 1 from users)
	or exists(select 1 from service_accounts)
	or exists(select 1 from groups)
	or exists(select 1 from environments)`

func (p *Pool) HasBootstrapData(ctx context.Context) (bool, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return false, err
	}
	var exists bool
	err = q.NewRaw("select "+bootstrapData).Scan(ctx, &exists)
	return exists, queryError("check existing bootstrap data", err)
}

// HasInstallationState includes reservations made before the first publication.
func (p *Pool) HasInstallationState(ctx context.Context) (bool, error) {
	q, err := p.queries(ctx)
	if err != nil {
		return false, err
	}
	var exists bool
	// Lock waiters can publish transient coordination hints during bootstrap.
	state := q.NewSelect().Table("system_state").ColumnExpr("1").
		Where("key <> 'resource.exclusive_until'")
	err = q.NewRaw("select "+bootstrapData+`
  or exists(?)
  or exists(select 1 from audit_events)`, state).Scan(ctx, &exists)
	return exists, queryError("check existing installation", err)
}
