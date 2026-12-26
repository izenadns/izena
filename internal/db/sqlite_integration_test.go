//go:build integration

package db_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
)

func TestSQLiteDirectoryOwnership(t *testing.T) {
	if _, engine := db.TestDatabase(t); engine != connection.SQLite {
		t.Skip("requires SQLite")
	}
	ctx := t.Context()
	location := url.URL{Scheme: "file", Path: t.TempDir()}
	cfg := config.DatabaseConfig{StartupTimeout: time.Second, QueryTimeout: time.Second}
	first, err := db.NewPool(location.String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = first.Close(context.Background()) })
	second, err := db.NewPool(location.String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.Start(ctx); !errors.Is(err, db.ErrDirectoryInUse) || !errors.Is(err, db.ErrStartup) {
		t.Fatalf("second process could open the same directory: %v", err)
	}
	if err := first.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := second.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = second.Close(context.Background()) })
}
