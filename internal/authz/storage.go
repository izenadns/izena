package authz

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/openfga/openfga/assets"
	openfgaserver "github.com/openfga/openfga/pkg/server"
	"github.com/openfga/openfga/pkg/storage"
	"github.com/openfga/openfga/pkg/storage/postgres"
	"github.com/openfga/openfga/pkg/storage/sqlcommon"
	"github.com/pressly/goose/v3"
)

const (
	openFGASchema      = "openfga"
	defaultPingTimeout = 5 * time.Second
	// Replacing a full group can remove and add maxGroupMembers members
	// in one atomic write. Keep the datastore budget aligned with that contract.
	maxAtomicRelationshipWrites = 2 * maxGroupMembers
)

var (
	ErrInvalidDatabaseURL = errors.New("invalid authorization database URL")
	ErrMigration          = errors.New("authorization storage migration failed")
	ErrUnavailable        = errors.New("authorization storage is unavailable")
)

// Storage owns the embedded OpenFGA server and datastore. OpenFGA's types are
// intentionally kept behind this package boundary; application code consumes
// the typed adapter in adapter.go instead of the upstream API.
type Storage struct {
	server *openfgaserver.Server
	store  storage.OpenFGADatastore

	closeOnce sync.Once
}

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
	if err := ensureSchema(ctx, databaseURL, startupTimeout); err != nil {
		return nil, fmt.Errorf("%w: create schema", ErrMigration)
	}
	if err := runMigrations(ctx, schemaURL, startupTimeout); err != nil {
		return nil, fmt.Errorf("%w", ErrMigration)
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

func runMigrations(ctx context.Context, databaseURL string, timeout time.Duration) (err error) {
	migrationContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := database.Close(); err == nil {
			err = closeErr
		}
	}()
	if err := database.PingContext(migrationContext); err != nil {
		return err
	}

	postgresMigrations, err := fs.Sub(assets.EmbedMigrations, assets.PostgresMigrationDir)
	if err != nil {
		return err
	}
	provider, err := goose.NewProvider(
		goose.DialectPostgres,
		database,
		postgresMigrations,
		goose.WithDisableGlobalRegistry(true),
	)
	if err != nil {
		return err
	}
	_, err = provider.Up(migrationContext)
	return err
}

func newStorage(datastore storage.OpenFGADatastore, ctx context.Context) (*Storage, error) {
	if datastore == nil {
		return nil, ErrUnavailable
	}
	backend, err := openfgaserver.NewServerWithOpts(
		openfgaserver.WithDatastore(datastore),
		openfgaserver.WithContext(ctx),
		openfgaserver.WithContextPropagationToDatastore(true),
		// Complete discovery is bounded by the caller's context.
		openfgaserver.WithListObjectsMaxResults(0),
		openfgaserver.WithListObjectsDeadline(0),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: initialize server", ErrUnavailable)
	}
	return &Storage{server: backend, store: datastore}, nil
}

// Ready reports whether the embedded datastore is ready for authorization
// traffic. A false result is never treated as ready by callers.
func (s *Storage) Ready(ctx context.Context) (bool, error) {
	if s == nil || s.server == nil {
		return false, ErrUnavailable
	}
	ready, err := s.server.IsReady(ctx)
	if err != nil {
		return false, fmt.Errorf("%w", ErrUnavailable)
	}
	return ready, nil
}

// close releases the embedded server once.
func (s *Storage) close() {
	if s != nil && s.server != nil {
		s.closeOnce.Do(s.server.Close)
	}
}

func ensureSchema(ctx context.Context, databaseURL string, timeout time.Duration) error {
	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return ErrInvalidDatabaseURL
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return err
	}
	defer pool.Close()
	queryCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, err = pool.Exec(queryCtx, `create schema if not exists "openfga"`)
	return err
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
