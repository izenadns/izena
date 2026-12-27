//go:build integration

// Package dbtest opens the real application database for integration tests.
package dbtest

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
)

// Start leaves schema initialization to migration tests.
func Start(t *testing.T, url string, maxConns int) *db.Pool {
	t.Helper()
	return start(t, url, maxConns, false)
}

func start(t *testing.T, url string, maxConns int, withParents bool) *db.Pool {
	t.Helper()
	pool, err := db.NewPool(url, config.DatabaseConfig{
		MaxConns: maxConns, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if withParents {
		pool.UseTestParents()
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
	return open(t, url, maxConns, false)
}

// OpenWithParents adds an isolated, typed resource catalog to the test pool.
func OpenWithParents(t *testing.T, url string, maxConns int) *db.Pool {
	t.Helper()
	pool := open(t, url, maxConns, true)
	pool.CreateTestParents(t)
	return pool
}

func open(t *testing.T, url string, maxConns int, withParents bool) *db.Pool {
	t.Helper()
	pool := start(t, url, maxConns, withParents)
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
	database := openSQL(t, location)
	t.Cleanup(func() { _ = database.Close() })
	return database
}

func openPostgres(t *testing.T, url string) *sql.DB {
	t.Helper()
	cfg, err := pgx.ParseConfig(url)
	if err != nil {
		t.Fatal("configure PostgreSQL application database")
	}
	cfg.RuntimeParams["search_path"] = "izena_app"
	return stdlib.OpenDB(*cfg)
}
