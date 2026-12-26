//go:build integration

package db_test

import (
	"errors"
	"testing"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/sqlitedialect"
	"github.com/uptrace/bun/migrate"

	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/dbtest"
)

func TestMigrationRollsBackWhenHistoryWriteFailsSQLite(t *testing.T) {
	if _, engine := db.TestDatabase(t); engine != connection.SQLite {
		t.Skip("requires SQLite")
	}
	ctx := t.Context()
	pool := dbtest.Start(t, "file://"+t.TempDir(), 4)
	q := bun.NewDB(pool.SQLDB(t), sqlitedialect.New())
	if err := migrate.NewMigrator(q, migrate.NewMigrations()).Init(ctx); err != nil {
		t.Fatal(err)
	}
	// Suppress the insert without returning a SQL error.
	if _, err := pool.SQLDB(t).ExecContext(ctx, `CREATE TRIGGER reject_marker BEFORE INSERT ON bun_migrations
        WHEN new.name = '0003'
        BEGIN SELECT RAISE(IGNORE); END`); err != nil {
		t.Fatal(err)
	}
	if err := pool.Migrate(ctx); !errors.Is(err, db.ErrMigration) {
		t.Fatalf("history failure: %v", err)
	}
	const countTables = "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name IN ('sessions','login_states','authentication_admission')"
	var count int
	if err := pool.QueryRow(ctx, countTables).Scan(&count); err != nil || count != 0 {
		t.Fatalf("unrecorded schema changes: %d, %v", count, err)
	}
	if _, err := pool.SQLDB(t).ExecContext(ctx, "DROP TRIGGER reject_marker"); err != nil {
		t.Fatal(err)
	}
	if err := pool.Migrate(ctx); err != nil {
		t.Fatalf("retry after rollback: %v", err)
	}
	if err := pool.QueryRow(ctx, "SELECT COUNT(*) FROM bun_migrations WHERE name='0003'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("recorded %d markers after retry: %v", count, err)
	}
	if err := pool.QueryRow(ctx, countTables).Scan(&count); err != nil || count != 3 {
		t.Fatalf("restored %d tables after retry: %v", count, err)
	}
}

func TestRiverUsesApplicationSchemaSQLite(t *testing.T) {
	if _, engine := db.TestDatabase(t); engine != connection.SQLite {
		t.Skip("requires SQLite")
	}
	pool := repository(t)
	ctx := t.Context()
	if err := pool.Migrate(ctx); err != nil {
		t.Fatalf("repeat startup: %v", err)
	}
	var ready bool
	const query = "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'river_job')"
	if err := pool.QueryRow(ctx, query).Scan(&ready); err != nil || !ready {
		t.Fatalf("River job table missing after startup: ready=%t err=%v", ready, err)
	}
}
