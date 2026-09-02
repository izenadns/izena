package migrations

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/izenadns/izena/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/tern/v2/migrate"
)

var (
	ErrNoPool       = errors.New("database pool is unavailable")
	ErrMigration    = errors.New("database migration failed")
	ErrFutureSchema = errors.New("database schema is newer than this binary")
)

// Runner applies the embedded Izena migrations while holding the shared startup
// advisory lock on a dedicated pool connection.
type Runner struct {
	pool           *db.Pool
	startupTimeout time.Duration
}

// NewRunnerWithTimeout configures the maximum time spent acquiring the
// migration lock and applying migrations when the caller has not supplied a
// shorter deadline.
func NewRunnerWithTimeout(pool *db.Pool, startupTimeout time.Duration) *Runner {
	return &Runner{pool: pool, startupTimeout: startupTimeout}
}

func (r *Runner) Start(ctx context.Context) error {
	return r.Run(ctx)
}

func (r *Runner) Close(context.Context) error {
	return nil
}

func (r *Runner) Run(ctx context.Context) error {
	runContext, cancel := context.WithTimeout(ctx, r.startupTimeout)
	defer cancel()
	if r.pool == nil {
		return db.NewError("acquire migration lock", ErrNoPool, nil)
	}
	err := r.pool.WithAdvisoryLockConnection(runContext, AdvisoryLockKey, func(raw *pgx.Conn) error {
		if _, err := raw.Exec(runContext, "create schema if not exists izena"); err != nil {
			return db.NewError("create application schema", ErrMigration, err)
		}
		migrator, err := migrate.NewMigrator(runContext, raw, VersionTable)
		if err != nil {
			return db.NewError("initialize migrations", ErrMigration, err)
		}
		if err := migrator.LoadMigrations(FS); err != nil {
			return db.NewError("load migrations", ErrMigration, err)
		}

		currentVersion, err := migrator.GetCurrentVersion(runContext)
		if err != nil {
			return db.NewError("inspect schema version", ErrMigration, err)
		}
		if currentVersion > 0 && len(migrator.Migrations) < int(currentVersion) {
			return db.NewError("inspect schema version", ErrFutureSchema, fmt.Errorf("version %d exceeds %d migrations", currentVersion, len(migrator.Migrations)))
		}
		if err := migrator.Migrate(runContext); err != nil {
			return db.NewError("apply migrations", ErrMigration, err)
		}
		return nil
	})
	if errors.Is(err, db.ErrQuery) || errors.Is(err, db.ErrClosed) {
		return db.NewError("acquire migration lock", ErrMigration, err)
	}
	return err
}
