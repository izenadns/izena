//go:build integration

package dex

import (
	"errors"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/izenadns/izena/internal/db"
)

func TestPostgresDefaultSchema(t *testing.T) {
	db.PostgreSQLTestURL(t)
	ctx := t.Context()
	url := os.Getenv("IZENA_TEST_BOOTSTRAP_DATABASE_URL")
	if url == "" {
		t.Fatal("missing bootstrap database URL. Run dev/test-integration.sh")
	}
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal("connect to bootstrap database")
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, "create schema dex_prior"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PGOPTIONS", "-c search_path=dex_prior")
	open, _, err := storageFor(url, 10*time.Second, slog.Default())
	if err != nil {
		t.Fatal(err)
	}
	if store, err := open(ctx); !errors.Is(err, ErrDefaultSchema) {
		if store != nil {
			_ = store.Close()
		}
		t.Fatalf("accepted a non-public schema: %v", err)
	}
}
