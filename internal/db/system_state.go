package db

import (
	"context"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// BootstrapConflicts reports unexpected identities and environments by category.
func (p *Pool) BootstrapConflicts(ctx context.Context, userID, serviceAccountID, environmentID uuid.UUID) (otherIdentities, otherEnvironments bool, err error) {
	queries, err := p.queries(ctx)
	if err != nil {
		return false, false, err
	}
	users := queries.NewSelect().Table("users").ColumnExpr("1").Where("? OR id <> ?", userID == uuid.Nil, userID)
	accounts := queries.NewSelect().Table("service_accounts").ColumnExpr("1").Where("? OR id <> ?", serviceAccountID == uuid.Nil, serviceAccountID)
	environments := queries.NewSelect().Table("environments").ColumnExpr("1").Where("? OR id <> ?", environmentID == uuid.Nil, environmentID)
	err = queries.NewSelect().ColumnExpr("EXISTS (?) OR EXISTS (?)", users, accounts).
		ColumnExpr("EXISTS (?)", environments).Scan(ctx, &otherIdentities, &otherEnvironments)
	return otherIdentities, otherEnvironments, queryError("check existing bootstrap data", err)
}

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
