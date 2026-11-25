package authz

import (
	"net/url"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/openfga/openfga/pkg/storage/memory"
)

func newMemoryStorage() (*RelationshipAdapter, error) {
	return newStorage(memory.New(memory.WithMaxTuplesPerWrite(maxEmbeddedRequestItems)))
}

func TestDatabaseURLWithSchemaPreservesConnectionAndAddsSearchPath(t *testing.T) {
	const databaseURL = "postgres://user@example.test/izena?sslmode=verify-full&search_path=public&options=-c%20statement_timeout%3D5000&application_name=a+b&"
	parsed, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	config, err := pgxpool.ParseConfig(databaseURLWithSchema(*parsed))
	if err != nil {
		t.Fatalf("pgxpool.ParseConfig() error = %v", err)
	}
	if want := "openfga"; config.ConnConfig.RuntimeParams["search_path"] != want {
		t.Fatalf("search_path runtime parameter = %q, want %q", config.ConnConfig.RuntimeParams["search_path"], want)
	}
	if want := "-c statement_timeout=5000"; config.ConnConfig.RuntimeParams["options"] != want {
		t.Fatalf("options runtime parameter = %q, want %q", config.ConnConfig.RuntimeParams["options"], want)
	}
	if want := "a+b"; config.ConnConfig.RuntimeParams["application_name"] != want {
		t.Fatalf("application_name runtime parameter = %q, want %q", config.ConnConfig.RuntimeParams["application_name"], want)
	}
}
