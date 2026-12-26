//go:build integration

package db_test

import (
	"context"
	"testing"
	"time"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/migrate"

	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/dbtest"
)

func repository(t *testing.T) *db.Pool {
	t.Helper()
	return dbtest.Open(t, db.TestDatabaseURL(t), 4)
}

// Shared database engines can open independent replica pools.
func replicaPools(t *testing.T) (*db.Pool, *db.Pool) {
	t.Helper()
	url, engine := db.TestDatabase(t)
	first := dbtest.Open(t, url, 4)
	if engine == connection.PostgreSQL {
		return first, dbtest.Open(t, url, 4)
	}
	return first, first
}

// Keep the package's installation intact while testing startup with no
// application revisions. Initialize Bun's tables so tests can block writes.
func emptyMigrationSchema(t *testing.T) (*db.Pool, *bun.DB) {
	t.Helper()
	p := dbtest.Open(t, db.PostgreSQLTestURL(t), 4)
	q := bun.NewDB(p.SQLDB(t), pgdialect.New())
	if _, err := q.ExecContext(t.Context(), "alter schema izena_app rename to previous_installation; create schema izena_app"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := q.ExecContext(ctx, "drop schema izena_app cascade; alter schema previous_installation rename to izena_app"); err != nil {
			t.Error(err)
		}
	})
	if err := migrate.NewMigrator(q, migrate.NewMigrations()).Init(t.Context()); err != nil {
		t.Fatal(err)
	}
	return p, q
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
