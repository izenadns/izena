package db

import (
	"context"
	"embed"
	"errors"
	"io/fs"

	"github.com/izenadns/izena/internal/locking"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/migrate"
)

//go:embed migrations/*/*.sql
var migrationsFS embed.FS

func (p *Pool) Migrate(ctx context.Context) error {
	if p.transaction(ctx) != nil {
		return NewError("apply migrations", ErrMigration, nil)
	}
	// PostgreSQL startup reserves one connection for the advisory lock.
	if p.engine == enginePostgres && p.config.MaxConns < 2 {
		return NewError("apply migrations", ErrInvalidConfig, nil)
	}
	ctx, cancel := context.WithTimeout(ctx, p.startupTimeout)
	defer cancel()
	return p.WithLock(ctx, locking.MembershipMutationLockKey, func(ctx context.Context) error {
		err := p.migrate(ctx)
		if errors.Is(err, ErrFutureSchema) {
			return NewError("inspect schema version", ErrFutureSchema, nil)
		}
		if err != nil {
			return NewError("apply migrations", ErrMigration, err)
		}
		return nil
	})
}

func (p *Pool) migrate(ctx context.Context) error {
	database, err := p.connection()
	if err != nil {
		return err
	}
	directory := "sqlite"
	if p.engine == enginePostgres {
		directory = "postgresql"
		if _, err := database.ExecContext(ctx, "create schema if not exists izena"); err != nil {
			return err
		}
	}
	files, err := fs.Sub(migrationsFS, "migrations/"+directory)
	if err != nil {
		return err
	}
	migrations := migrate.NewMigrations()
	if err := migrations.Discover(files); err != nil {
		return err
	}
	// Migrations share the pool and use the startup deadline, without the
	// request query timeout hook.
	startupDB := bun.NewDB(database.DB, database.Dialect())
	migrator := migrate.NewMigrator(startupDB, migrations, migrate.WithMarkAppliedOnSuccess(true))
	if err := migrator.Init(ctx); err != nil {
		return err
	}
	applied, err := migrator.AppliedMigrations(ctx)
	if err != nil {
		return err
	}
	latest := migrations.Sorted()
	for _, revision := range applied {
		if revision.Name > latest[len(latest)-1].Name {
			return ErrFutureSchema
		}
	}
	_, err = migrator.Migrate(ctx)
	return err
}
