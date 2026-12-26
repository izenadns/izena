package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river/riverdriver"
	"github.com/riverqueue/river/riverdriver/riversqlite"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/sqlitedialect"
	"github.com/uptrace/bun/schema"
	"modernc.org/sqlite"
	sqlitelib "modernc.org/sqlite/lib"

	"github.com/izenadns/izena/internal/db/connection"
)

const engineSQLite = connection.SQLite

var ErrDirectoryInUse = fmt.Errorf("%w: %w", ErrStartup, connection.ErrDirectoryInUse)

type sqliteDriver struct {
	sqliteExpressions
	directory   string
	activeLocks sync.WaitGroup
}

func (d *sqliteDriver) start(ctx context.Context, p *Pool) error {
	lock, err := connection.LockDirectory(d.directory)
	if err != nil {
		kind := ErrStartup
		if errors.Is(err, connection.ErrDirectoryInUse) {
			kind = ErrDirectoryInUse
		}
		return NewError("lock SQLite directory", kind, err)
	}
	database, err := connection.Open(ctx, d.directory, connection.ApplicationFile)
	if err != nil {
		lock()
		return NewError("open SQLite", ErrStartup, err)
	}
	db := p.bunDB(database)
	p.database = db
	p.closeStorage = func(ctx context.Context, done chan struct{}) {
		p.closeSessions(ctx, done)
		_ = db.Close()
		// A lock callback can outlive its last database connection.
		d.activeLocks.Wait()
		lock()
	}
	return nil
}

func (d *sqliteDriver) acquireLock(ctx context.Context, p *Pool, _ lockRequest) (*bun.Conn, func(), error) {
	p.mu.Lock()
	if p.database == nil {
		p.mu.Unlock()
		return nil, nil, NewError("acquire lock", ErrClosed, nil)
	}
	d.activeLocks.Add(1)
	p.mu.Unlock()
	release, err := p.lockLocal(ctx)
	if err != nil {
		d.activeLocks.Done()
		return nil, nil, err
	}
	return nil, func() {
		release()
		d.activeLocks.Done()
	}, nil
}

func (*sqliteDriver) lockedTransaction(ctx context.Context, p *Pool) (*bun.Conn, func(), error) {
	deadline, cancel := p.QueryContext(ctx)
	defer cancel()
	release, err := p.lockLocal(deadline)
	if err != nil {
		return nil, nil, err
	}
	conn, err := p.checkout(deadline)
	if err != nil {
		release()
		return nil, nil, err
	}
	return conn, func() {
		p.release(conn)
		release()
	}, nil
}

func (p *Pool) lockLocal(ctx context.Context) (func(), error) {
	select {
	case p.mutationWriter <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-p.mutationWriter
			return nil, queryError("acquire lock", err)
		}
		return func() { <-p.mutationWriter }, nil
	case <-ctx.Done():
		return nil, queryError("acquire lock", ctx.Err())
	}
}

func (*sqliteDriver) migrateSchema(ctx context.Context, p *Pool) error {
	return p.Lock(ctx, func(ctx context.Context) error {
		db, err := p.connection()
		if err != nil {
			return err
		}
		return p.migrate(ctx, bun.NewDB(db.DB, db.Dialect()), "sqlite")
	})
}

func (*sqliteDriver) dialect() schema.Dialect { return sqlitedialect.New() }

func (*sqliteDriver) riverDriver(database *sql.DB, _ *pgxpool.Pool) riverdriver.Driver[*sql.Tx] {
	return riversqlite.New(database)
}

func sqliteUniqueConstraint(err error) bool {
	var lite *sqlite.Error
	return errors.As(err, &lite) && (lite.Code() == sqlitelib.SQLITE_CONSTRAINT_UNIQUE || lite.Code() == sqlitelib.SQLITE_CONSTRAINT_PRIMARYKEY)
}

func (*sqliteDriver) environmentDependency(err error) bool {
	var lite *sqlite.Error
	// SQLite implements ON DELETE RESTRICT with a trigger.
	return errors.As(err, &lite) && lite.Code() == sqlitelib.SQLITE_CONSTRAINT_TRIGGER
}
