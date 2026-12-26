//go:build integration

package dbtest

import (
	"database/sql"
	"testing"

	"github.com/izenadns/izena/internal/db/connection"
)

func openSQL(t *testing.T, location connection.Location) *sql.DB {
	t.Helper()
	if location.Engine == connection.SQLite {
		database, err := connection.Open(t.Context(), location.Directory, connection.ApplicationFile)
		if err != nil {
			t.Fatal("open SQLite application database")
		}
		return database
	}
	return openPostgres(t, location.PostgresURL.String())
}
