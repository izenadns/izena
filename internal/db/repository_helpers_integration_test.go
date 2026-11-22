//go:build integration

package db_test

import (
	"context"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
)

func startRepositoryPool(t *testing.T, databaseURL string) *db.Pool {
	t.Helper()
	const startup = 20 * time.Second
	pool, err := db.NewPool(databaseURL, config.DatabaseConfig{
		MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: startup, QueryTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close(context.Background()) })
	if err := pool.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	return pool
}
