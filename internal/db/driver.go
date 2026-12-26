package db

import (
	"context"
	"database/sql"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river/riverdriver"
	"github.com/riverqueue/river/riverdriver/riverdatabasesql"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/schema"
)

type databaseDriver interface {
	sqlExpressions
	environmentDependency(error) bool
	start(context.Context, *Pool) error
	acquireLock(context.Context, *Pool, lockRequest) (*bun.Conn, func(), error)
	lockedTransaction(context.Context, *Pool) (*bun.Conn, func(), error)
	migrateSchema(context.Context, *Pool) error
	dialect() schema.Dialect
	riverDriver(*sql.DB, *pgxpool.Pool) riverdriver.Driver[*sql.Tx]
}

type postgresDriver struct{ postgresExpressions }

func (postgresDriver) dialect() schema.Dialect { return pgdialect.New() }

func (postgresDriver) riverDriver(database *sql.DB, listener *pgxpool.Pool) riverdriver.Driver[*sql.Tx] {
	if listener == nil {
		return riverdatabasesql.New(database)
	}
	return riverdatabasesql.NewWithPgxListener(database, listener)
}

func (postgresDriver) environmentDependency(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23503"
}

func uniqueConstraint(err error) bool {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code == "23505"
	}
	return localUniqueConstraint != nil && localUniqueConstraint(err)
}
