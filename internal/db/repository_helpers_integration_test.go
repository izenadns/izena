//go:build integration

package db_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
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

func repository(t *testing.T) *db.Pool {
	t.Helper()
	return startRepositoryPool(t, os.Getenv("IZENA_TEST_DATABASE_URL"))
}

// PostgreSQL replicas use independent pools. SQLite has one directory owner.
func replicaPools(t *testing.T) (*db.Pool, *db.Pool) {
	t.Helper()
	url := os.Getenv("IZENA_TEST_DATABASE_URL")
	location, err := connection.ParseURL(url)
	if err != nil {
		t.Fatal(err)
	}
	engine := location.Engine
	first := startRepositoryPool(t, url)
	if engine == connection.PostgreSQL {
		return first, startRepositoryPool(t, url)
	}
	return first, first
}

// Wait for the competing PostgreSQL transaction to reach the held lock.
func waitForBlockedPeer(ctx context.Context, tx *db.Transaction) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	const blocked = "SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))"
	for {
		var waiting bool
		if err := tx.QueryRow(ctx, blocked).Scan(&waiting); err != nil || waiting {
			return err
		}
		time.Sleep(10 * time.Millisecond)
	}
}
