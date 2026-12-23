package authz

import (
	"context"
	"database/sql"
	"net/url"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/openfga/openfga/assets"
	"github.com/openfga/openfga/pkg/storage/postgres"
	"github.com/openfga/openfga/pkg/storage/sqlcommon"
	"github.com/pressly/goose/v3"
)

const openFGASchema = "openfga"

// openPostgresStorage runs schema setup under the caller's startup lock.
func openPostgresStorage(ctx context.Context, schemaURL string, startupTimeout time.Duration) (*RelationshipAdapter, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	database, err := sql.Open("pgx", schemaURL)
	if err != nil {
		return nil, ErrMigration
	}
	if _, err = database.ExecContext(ctx, "create schema if not exists "+openFGASchema); err == nil {
		err = applyMigrations(ctx, database, goose.DialectPostgres, assets.PostgresMigrationDir)
	}
	if closeErr := database.Close(); err != nil || closeErr != nil {
		return nil, ErrMigration
	}

	datastore, err := postgres.New(schemaURL, sqlcommon.NewConfig(
		// The default pgx pool grows with host CPU count on every replica.
		sqlcommon.WithMaxOpenConns(8),
		sqlcommon.WithMaxTuplesPerWrite(maxEmbeddedRequestItems),
		sqlcommon.WithPingTimeout(min(5*time.Second, startupTimeout)),
		sqlcommon.WithPingRetryMaxElapsedTime(startupTimeout),
	))
	if err != nil {
		return nil, ErrUnavailable
	}
	return newStorage(datastore)
}

func databaseURLWithSchema(databaseURL url.URL) string {
	if databaseURL.RawQuery != "" && !strings.HasSuffix(databaseURL.RawQuery, "&") {
		databaseURL.RawQuery += "&"
	}
	// pgx uses the last occurrence and preserves literal plus signs in connection options.
	databaseURL.RawQuery += "search_path=" + openFGASchema
	return databaseURL.String()
}
