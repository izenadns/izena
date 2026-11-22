package authz

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/openfga/openfga/assets"
	"github.com/openfga/openfga/pkg/storage/postgres"
	"github.com/openfga/openfga/pkg/storage/sqlcommon"
	"github.com/pressly/goose/v3"
)

const (
	openFGASchema      = "openfga"
	defaultPingTimeout = 5 * time.Second
)

// openPostgresStorage runs schema setup under the caller's startup lock.
// The embedded OpenFGA server uses the separate, long-lived runtime context.
func openPostgresStorage(ctx, runtimeCtx context.Context, databaseURL string, startupTimeout time.Duration) (*Storage, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, ErrInvalidDatabaseURL
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	schemaURL, err := databaseURLWithSchema(databaseURL)
	if err != nil {
		return nil, err
	}
	if err := runMigrations(ctx, schemaURL); err != nil {
		return nil, err
	}

	datastore, err := postgres.New(schemaURL, sqlcommon.NewConfig(
		sqlcommon.WithMaxTuplesPerWrite(maxAtomicRelationshipWrites),
		sqlcommon.WithPingTimeout(min(defaultPingTimeout, startupTimeout)),
		sqlcommon.WithPingRetryMaxElapsedTime(startupTimeout),
	))
	if err != nil {
		return nil, fmt.Errorf("%w: initialize datastore", ErrUnavailable)
	}
	result, err := newStorage(datastore, runtimeCtx)
	if err != nil {
		datastore.Close()
		return nil, err
	}
	return result, nil
}

func runMigrations(ctx context.Context, databaseURL string) (err error) {
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return ErrMigration
	}
	defer func() {
		if closeErr := database.Close(); err == nil && closeErr != nil {
			err = ErrMigration
		}
	}()
	if _, err := database.ExecContext(ctx, `create schema if not exists "openfga"`); err != nil {
		return fmt.Errorf("%w: create schema", ErrMigration)
	}
	if err := applyMigrations(ctx, database, goose.DialectPostgres, assets.PostgresMigrationDir); err != nil {
		return ErrMigration
	}
	return nil
}

func databaseURLWithSchema(databaseURL string) (string, error) {
	parsed, err := url.Parse(databaseURL)
	if err != nil || parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" || parsed.Host == "" {
		return "", ErrInvalidDatabaseURL
	}
	query := parsed.Query()
	options := strings.TrimSpace(query.Get("options"))
	searchPath := "-c search_path=" + openFGASchema
	if options != "" {
		options += " "
	}
	query.Set("options", options+searchPath)
	// pgx treats '+' as a literal character in PostgreSQL URI query values,
	// unlike net/url.ParseQuery. Encode spaces as %20 so the resulting options
	// value remains a valid libpq-style "-c search_path=..." argument.
	parsed.RawQuery = strings.ReplaceAll(query.Encode(), "+", "%20")
	return parsed.String(), nil
}
