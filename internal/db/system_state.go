package db

import (
	"context"
	"errors"

	"github.com/izenadns/izena/internal/db/sqlc"
	"github.com/jackc/pgx/v5"
)

var ErrSystemStateNotFound = errors.New("system state value not found")

// LoadState reads a small non-secret value used by embedded infrastructure.
// The generated query remains private to this package.
func (p *Pool) LoadState(ctx context.Context, key string) ([]byte, error) {
	value, err := p.queries(ctx).GetSystemState(ctx, key)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrSystemStateNotFound
	}
	if err != nil {
		return nil, &Error{Operation: "load system state", Kind: ErrQuery, cause: err}
	}
	return value, nil
}

// SaveState stores a small non-secret value used by embedded infrastructure.
func (p *Pool) SaveState(ctx context.Context, key string, value []byte) error {
	err := p.queries(ctx).UpsertSystemState(ctx, sqlc.UpsertSystemStateParams{
		Key: key, Value: value,
	})
	if err != nil {
		return &Error{Operation: "save system state", Kind: ErrQuery, cause: err}
	}
	return nil
}
