package dex

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"time"

	dexstorage "github.com/dexidp/dex/storage"
	dexsql "github.com/dexidp/dex/storage/sql"
	"github.com/jackc/pgx/v5"

	"github.com/izenadns/izena/internal/db/connection"
)

const maxOpenConns = 5

var (
	ErrInvalidDatabaseURL = errors.New("invalid dex database URL")
	ErrDefaultSchema      = errors.New("a separate public schema is required for Dex")
	ErrStorageStartup     = errors.New("dex storage startup failed")
	ErrStorageClosed      = errors.New("dex storage is closed")
)

// dexLifecycleError preserves cancellation without exposing dependency text
// that can contain database connection details.
func dexLifecycleError(kind, cause error) error {
	switch {
	case cause == nil:
		return nil
	case errors.Is(cause, ErrDefaultSchema):
		return errors.Join(kind, ErrDefaultSchema)
	case errors.Is(cause, context.Canceled):
		return errors.Join(kind, context.Canceled)
	case errors.Is(cause, context.DeadlineExceeded):
		return errors.Join(kind, context.DeadlineExceeded)
	default:
		return kind
	}
}

type storageOpener func(context.Context) (dexstorage.Storage, error)

// Dex runs its own storage migrations when the runtime opens the backend.
func storageFor(databaseURL string, startupTimeout time.Duration, logger *slog.Logger) (storageOpener, bool, error) {
	location, err := connection.ParseURL(databaseURL)
	if err != nil {
		return nil, false, ErrInvalidDatabaseURL
	}
	return storageEngine(location, startupTimeout, logger)
}

func postgresOpener(location *url.URL, startupTimeout time.Duration, logger *slog.Logger) (storageOpener, error) {
	settings, err := postgresConfig(location)
	if err != nil {
		return nil, err
	}
	// The native migrations are synchronous. Keep the installation lock
	// until the opener returns, even if the startup context is canceled.
	return func(ctx context.Context) (dexstorage.Storage, error) {
		if err := checkDefaultSchema(ctx, location.String()); err != nil {
			return nil, err
		}
		cfg := *settings
		cfg.ConnectionTimeout = postgresConnectionTimeout(ctx, startupTimeout)
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return cfg.Open(logger)
	}, nil
}

// Dex takes whole seconds and treats zero as no timeout. The installation
// lock may already have consumed part of the startup budget.
func postgresConnectionTimeout(ctx context.Context, limit time.Duration) int {
	if deadline, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(deadline))
	}
	return max(1, int((limit+time.Second-1)/time.Second))
}

func postgresConfig(parsed *url.URL) (*dexsql.Postgres, error) {
	port, err := strconv.ParseUint(parsed.Port(), 10, 16)
	if parsed.Port() != "" && (err != nil || port == 0) {
		return nil, ErrInvalidDatabaseURL
	}
	password, _ := parsed.User.Password()
	settings := parsed.Query()
	return &dexsql.Postgres{
		NetworkDB: dexsql.NetworkDB{
			Database:     strings.TrimPrefix(parsed.Path, "/"),
			User:         parsed.User.Username(),
			Password:     password,
			Host:         parsed.Hostname(),
			Port:         uint16(port), //nolint:gosec // ParseUint checked the 16-bit range.
			MaxOpenConns: maxOpenConns,
		},
		SSL: dexsql.SSL{
			Mode:     settings.Get("sslmode"),
			CAFile:   settings.Get("sslrootcert"),
			CertFile: settings.Get("sslcert"),
			KeyFile:  settings.Get("sslkey"),
		},
	}, nil
}

// PostgreSQL ignores absent schemas in a role's search path. Once both owned
// schemas exist, check the default on a connection without pool overrides.
func checkDefaultSchema(ctx context.Context, databaseURL string) error {
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		return errors.Join(ErrStorageStartup, ctx.Err())
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = conn.Close(closeCtx)
	}()
	var allowed bool
	if err := conn.QueryRow(ctx, "select coalesce(current_schema() = 'public', false)").Scan(&allowed); err != nil {
		return errors.Join(ErrStorageStartup, ctx.Err())
	}
	if !allowed {
		return ErrDefaultSchema
	}
	return nil
}
