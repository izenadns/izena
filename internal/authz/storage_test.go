package authz

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openfga/openfga/pkg/storage/memory"
)

func newMemoryStorage(ctx context.Context) (*Storage, error) {
	return newStorage(memory.New(memory.WithMaxTuplesPerWrite(maxAtomicRelationshipWrites)), ctx)
}

func TestDatabaseURLWithSchemaPreservesConnectionAndAddsSearchPath(t *testing.T) {
	got, err := databaseURLWithSchema("postgres://user:password@example.test/izena?sslmode=verify-full")
	if err != nil {
		t.Fatalf("databaseURLWithSchema() error = %v", err)
	}
	if got == "" || !strings.Contains(got, "user") || !strings.Contains(got, "password") || !strings.Contains(got, "example.test") || !strings.Contains(got, "search_path") {
		t.Fatalf("databaseURLWithSchema() = %q, missing expected components", got)
	}
	config, err := pgxpool.ParseConfig(got)
	if err != nil {
		t.Fatalf("pgxpool.ParseConfig() error = %v", err)
	}
	if want := "-c search_path=openfga"; config.ConnConfig.RuntimeParams["options"] != want {
		t.Fatalf("options runtime parameter = %q, want %q", config.ConnConfig.RuntimeParams["options"], want)
	}
}

func TestDatabaseURLWithSchemaRejectsNonPostgresURL(t *testing.T) {
	_, err := databaseURLWithSchema("sqlite://file.db")
	if !errors.Is(err, ErrInvalidDatabaseURL) {
		t.Fatalf("databaseURLWithSchema() error = %v, want ErrInvalidDatabaseURL", err)
	}
}
