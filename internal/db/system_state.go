package db

import (
	"context"
	"database/sql"
	"errors"
)

var ErrSystemStateNotFound = errors.New("system state value not found")

// LoadState reads a small non-secret value used by embedded infrastructure.
func (p *Pool) LoadState(ctx context.Context, key string) ([]byte, error) {
	var value []byte
	dbConn, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	err = dbConn.NewSelect().Table("system_state").Column("value").Where("key = ?", key).Scan(ctx, &value)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSystemStateNotFound
	}
	return value, queryError("load system state", err)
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
