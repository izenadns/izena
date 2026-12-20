//go:build integration

// Package dbtest opens the real application database for integration tests.
package dbtest

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Start leaves schema initialization to migration tests.
func Start(t *testing.T, url string, maxConns int) *db.Pool {
	t.Helper()
	pool, err := db.NewPool(url, config.DatabaseConfig{
		MaxConns: maxConns, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(t.Context()), 5*time.Second)
		defer cancel()
		if err := pool.Close(ctx); err != nil {
			t.Errorf("close integration pool: %v", err)
		}
	})
	return pool
}

func Open(t *testing.T, url string, maxConns int) *db.Pool {
	t.Helper()
	pool := Start(t, url, maxConns)
	if err := pool.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	return pool
}

// OpenSQL gives the test an independent session for arranging deadlines or
// checking committed state without borrowing a slot from the application.
func OpenSQL(t *testing.T, url string) *sql.DB {
	t.Helper()
	location, err := connection.ParseURL(url)
	if err != nil {
		t.Fatal(err)
	}
	var database *sql.DB
	if location.Engine == connection.SQLite {
		database, err = connection.Open(t.Context(), location.Directory, connection.ApplicationFile)
		if err != nil {
			t.Fatal("open SQLite application database")
		}
	} else {
		cfg, err := pgx.ParseConfig(url)
		if err != nil {
			t.Fatal("configure PostgreSQL application database")
		}
		cfg.RuntimeParams["search_path"] = "izena"
		database = stdlib.OpenDB(*cfg)
	}
	t.Cleanup(func() { _ = database.Close() })
	return database
}
