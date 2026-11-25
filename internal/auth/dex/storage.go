// Package dex contains the embedded Dex boundary. Dex-specific types and
// storage details must remain inside this package.
package dex

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/izenadns/izena/internal/db/connection"

	"entgo.io/ent/dialect"
	entsql "entgo.io/ent/dialect/sql"
	dexstorage "github.com/dexidp/dex/storage"
	dexclient "github.com/dexidp/dex/storage/ent/client"
	dexdb "github.com/dexidp/dex/storage/ent/db"
	dexsql "github.com/dexidp/dex/storage/sql"
)

var (
	ErrInvalidDatabaseURL = errors.New("invalid dex database URL")
	ErrStorageStartup     = errors.New("dex storage startup failed")
	ErrStorageClosed      = errors.New("dex storage is closed")
)

// dexLifecycleError preserves cancellation without exposing dependency text
// that can contain database connection details.
func dexLifecycleError(kind, cause error) error {
	switch {
	case cause == nil:
		return nil
	case errors.Is(cause, context.Canceled):
		return errors.Join(kind, context.Canceled)
	case errors.Is(cause, context.DeadlineExceeded):
		return errors.Join(kind, context.DeadlineExceeded)
	default:
		return kind
	}
}

type storageOpener func(context.Context) (dexstorage.Storage, error)

// authenticationGC lets the issuer schedule cleanup of Izena's browser metadata
// alongside Dex's own sweep. Closing joins any in-flight metadata cleanup.
type authenticationGC struct {
	dexstorage.Storage
	mu      sync.Mutex
	cleanup func(context.Context, time.Time) error
}

func (s *authenticationGC) GarbageCollect(ctx context.Context, now time.Time) (dexstorage.GCResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return dexstorage.GCResult{}, err
	}
	cleanupErr := s.cleanup(ctx, now)
	result, err := s.Storage.GarbageCollect(ctx, now)
	return result, errors.Join(cleanupErr, err)
}

func (s *authenticationGC) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Storage.Close()
}

// Dex runs its own storage migrations when the runtime opens the backend.
func storageFor(databaseURL string, startupTimeout time.Duration, logger *slog.Logger) (storageOpener, error) {
	location, err := connection.ParseURL(databaseURL)
	if err != nil {
		return nil, ErrInvalidDatabaseURL
	}
	if location.Engine == connection.SQLite {
		return func(ctx context.Context) (dexstorage.Storage, error) { return openSQLite(ctx, location.Directory) }, nil
	}
	settings, err := postgresConfig(location.PostgresURL, startupTimeout)
	if err != nil {
		return nil, err
	}
	// Dex runs PostgreSQL migrations synchronously. The startup lock stays
	// held until its native opener returns, even if the context is canceled.
	return func(context.Context) (dexstorage.Storage, error) { return settings.Open(logger) }, nil
}

func postgresConfig(parsed *url.URL, startupTimeout time.Duration) (*dexsql.Postgres, error) {
	if parsed.Hostname() == "" {
		return nil, ErrInvalidDatabaseURL
	}
	database := strings.TrimPrefix(parsed.Path, "/")
	if database == "" || strings.Contains(database, "/") {
		return nil, ErrInvalidDatabaseURL
	}
	port, err := strconv.ParseUint(parsed.Port(), 10, 16)
	if parsed.Port() != "" && (err != nil || port == 0) {
		return nil, ErrInvalidDatabaseURL
	}
	password, _ := parsed.User.Password()
	settings := parsed.Query()
	connectionTimeout := max(1, int((startupTimeout+time.Second-1)/time.Second))
	return &dexsql.Postgres{
		NetworkDB: dexsql.NetworkDB{
			Database:          database,
			User:              parsed.User.Username(),
			Password:          password,
			Host:              parsed.Hostname(),
			Port:              uint16(port), //nolint:gosec // ParseUint checked the 16-bit range.
			ConnectionTimeout: connectionTimeout,
		},
		SSL: dexsql.SSL{
			Mode:   settings.Get("sslmode"),
			CAFile: settings.Get("sslrootcert"),
		},
	}, nil
}

// Build Dex's storage client with its own schema and hashing configuration,
// supplying the SQLite driver through Ent's public database/sql adapter.
func openSQLite(ctx context.Context, directory string) (dexstorage.Storage, error) {
	pool, err := connection.Open(ctx, directory, connection.DexFile)
	if err != nil {
		return nil, err
	}
	driver := entsql.OpenDB(dialect.SQLite, pool)
	store := dexclient.NewDatabase(
		dexclient.WithClient(dexdb.NewClient(dexdb.Driver(driver))),
		dexclient.WithHasher(sha256.New),
	)
	if err := store.Schema().Create(ctx); err != nil {
		_ = store.Close()
		return nil, err
	}
	return store, nil
}
