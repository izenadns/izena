package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"embed"
	"errors"
	"io/fs"
	"slices"
	"sync/atomic"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/migrate"

	"github.com/izenadns/izena/internal/locking"
)

//go:embed migrations/*/*.sql
var migrationsFS embed.FS

// Bun and River take *sql.DB. A size-one handle alone could reconnect
// after losing the session lock and continue migrating without ownership.
type migrationConnector struct {
	driver.Connector
	used atomic.Bool
}

func (c *migrationConnector) Connect(ctx context.Context) (driver.Conn, error) {
	if c.used.Swap(true) {
		return nil, ErrClosed
	}
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	// Retire the startup session on close, releasing its advisory lock.
	if err := markLockOwner(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (p *Pool) Migrate(ctx context.Context) error {
	if p.transaction(ctx) != nil || p.lockScope(ctx) != nil {
		return NewError("apply migrations", ErrMigration, nil)
	}
	ctx, cancel := p.StartupContext(ctx)
	defer cancel()
	err := p.migrateSchema(ctx, p)
	if errors.Is(err, ErrFutureSchema) {
		return NewError("inspect schema version", ErrFutureSchema, nil)
	}
	if err != nil {
		return NewError("apply migrations", ErrMigration, err)
	}
	return nil
}

func (postgresDriver) migrateSchema(ctx context.Context, p *Pool) error {
	p.mu.Lock()
	pool, db := p.postgres, p.database
	p.mu.Unlock()
	if pool == nil {
		return ErrClosed
	}
	session := sql.OpenDB(&migrationConnector{Connector: stdlib.GetPoolConnector(pool)})
	session.SetMaxOpenConns(1)
	defer func() { _ = session.Close() }()
	if _, err := session.ExecContext(ctx, "set idle_session_timeout = 0"); err != nil {
		return err
	}
	if err := waitForMutationLock(ctx, func() (bool, error) {
		attempt, cancel := p.QueryContext(ctx)
		defer cancel()
		var acquired bool
		err := session.QueryRowContext(attempt, tryMutationLock, locking.MembershipMutationLockKey).Scan(&acquired)
		return acquired, err
	}); err != nil {
		return err
	}

	if _, err := session.ExecContext(ctx, "create schema if not exists "+schemaName); err != nil {
		return err
	}
	return p.migrate(ctx, bun.NewDB(session, db.Dialect()), "postgresql")
}

func (p *Pool) migrate(ctx context.Context, startupDB *bun.DB, directory string) error {
	files, err := fs.Sub(migrationsFS, "migrations/"+directory)
	if err != nil {
		return err
	}
	migrations := migrate.NewMigrations()
	if err := migrations.Discover(files); err != nil {
		return err
	}
	// Bun's Migrate writes history separately after committing a SQL file.
	// Use its transaction hook so the DDL and marker commit together.
	record := func(ctx context.Context, conn bun.IConn, revision *migrate.Migration) error {
		var name string
		if err := startupDB.NewInsert().Conn(conn).Model(revision).ModelTableExpr("bun_migrations").
			Returning("name").Scan(ctx, &name); err != nil {
			return err
		}
		if name != revision.Name {
			return ErrMigration
		}
		return nil
	}
	migrator := migrate.NewMigrator(startupDB, migrations, migrate.AfterMigration(record))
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
	groupID := applied.LastGroupID() + 1
	for _, revision := range latest {
		if slices.ContainsFunc(applied, func(m migrate.Migration) bool { return m.Name == revision.Name }) {
			continue
		}
		revision.GroupID = groupID
		if err := revision.Up(ctx, migrator, &revision); err != nil {
			return err
		}
	}
	return p.migrateRiver(ctx, startupDB.DB)
}
