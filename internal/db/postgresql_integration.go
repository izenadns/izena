//go:build integration

package db

import (
	"os"
	"regexp"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/izenadns/izena/internal/db/connection"
)

// TestDatabase selects the integration fixture and refuses PostgreSQL
// connections outside the disposable database created by dev/test-integration.sh.
func TestDatabase(t *testing.T) (string, connection.Engine) {
	t.Helper()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	location, err := connection.ParseURL(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	if location.Engine != connection.PostgreSQL {
		return databaseURL, location.Engine
	}
	name := os.Getenv("IZENA_TEST_DB")
	cfg, err := pgx.ParseConfig(databaseURL)
	if err != nil || !regexp.MustCompile(`^izena_[0-9a-f]{24}$`).MatchString(name) ||
		cfg.Database != name || cfg.Host != "127.0.0.1" || cfg.User != "izena" || len(cfg.Fallbacks) != 0 {
		t.Fatal("expected a disposable loopback database from dev/test-integration.sh")
	}
	return databaseURL, location.Engine
}

func TestDatabaseURL(t *testing.T) string {
	t.Helper()
	databaseURL, _ := TestDatabase(t)
	return databaseURL
}

// PostgreSQLTestURL selects tests that need PostgreSQL sessions.
func PostgreSQLTestURL(t *testing.T) string {
	t.Helper()
	databaseURL, engine := TestDatabase(t)
	if engine != connection.PostgreSQL {
		t.Skip("requires PostgreSQL")
	}
	return databaseURL
}
