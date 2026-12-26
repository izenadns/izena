package db

import (
	"context"
	"database/sql"
	"errors"

	"github.com/izenadns/izena/internal/db/connection"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/dialect/sqlitedialect"
	"github.com/uptrace/bun/schema"
	"modernc.org/sqlite"
	sqlitelib "modernc.org/sqlite/lib"
)

const (
	engineSQLite   = connection.SQLite
	enginePostgres = connection.PostgreSQL
)

func dialectFor(engine connection.Engine) schema.Dialect {
	if engine == enginePostgres {
		return pgdialect.New()
	}
	return sqlitedialect.New()
}

func (p *Pool) bunDB(database *sql.DB) *bun.DB {
	return bun.NewDB(database, dialectFor(p.engine)).WithQueryHook(queryDeadline{p})
}

func (p *Pool) queries(ctx context.Context) (bun.IDB, error) {
	if tx := p.transaction(ctx); tx != nil {
		return tx.sql, nil
	}
	if scope := p.lockScope(ctx); scope != nil && scope.connection != nil {
		return scope.connection, nil
	}
	return p.connection()
}

// boundQueries bypasses Bun's SQL interpolation for sensitive values, using
// the same connection or transaction selected for Bun queries.
func (p *Pool) boundQueries(ctx context.Context) (bun.IConn, error) {
	query, err := p.queries(ctx)
	if err != nil {
		return nil, err
	}
	switch query := query.(type) {
	case bun.Tx:
		return query.Tx, nil
	case *bun.Conn:
		return query.Conn, nil
	case *bun.DB:
		return query.DB, nil
	default:
		return nil, ErrClosed
	}
}

func (p *Pool) execBound(ctx context.Context, statement string, args ...any) error {
	conn, err := p.boundQueries(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := p.QueryContext(ctx)
	defer cancel()
	_, err = conn.ExecContext(ctx, statement, args...)
	return err
}

func (p *Pool) scanBound(ctx context.Context, statement string, args []any, dest ...any) error {
	conn, err := p.boundQueries(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := p.QueryContext(ctx)
	defer cancel()
	return conn.QueryRowContext(ctx, statement, args...).Scan(dest...)
}

type queryDeadline struct{ pool *Pool }

func (h queryDeadline) BeforeQuery(ctx context.Context, event *bun.QueryEvent) context.Context {
	// Builders include row scanning in the query hook lifetime. The application
	// gives its pinned transactions a separate lifetime for audit finalization.
	if event.IQuery == nil {
		return ctx
	}
	ctx, cancel := h.pool.QueryContext(ctx)
	event.Stash = map[any]any{h: cancel}
	return ctx
}

func (h queryDeadline) AfterQuery(_ context.Context, event *bun.QueryEvent) {
	if cancel, ok := event.Stash[h].(context.CancelFunc); ok {
		cancel()
	}
}

func queryError(operation string, err error) error {
	var pg *pgconn.PgError
	var lite *sqlite.Error
	switch {
	case errors.As(err, &pg) && pg.Code == "23505":
		err = ErrUnique
	case errors.As(err, &lite) && (lite.Code() == sqlitelib.SQLITE_CONSTRAINT_UNIQUE || lite.Code() == sqlitelib.SQLITE_CONSTRAINT_PRIMARYKEY):
		err = ErrUnique
	case errors.Is(err, sql.ErrConnDone), errors.Is(err, ErrClosed):
		return NewError(operation, ErrClosed, nil)
	}
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return sql.ErrNoRows
	}
	return NewError(operation, ErrQuery, err)
}

// recordResult classifies a failed row scan and discards any partial result.
func recordResult[T any](operation string, record T, err, notFound, conflict error) (T, error) {
	if err == nil {
		return record, nil
	}
	var zero T
	if errors.Is(err, sql.ErrNoRows) {
		return zero, notFound
	}
	err = queryError(operation, err)
	if conflict != nil && errors.Is(err, ErrUnique) {
		err = NewError(operation, conflict, err)
	}
	return zero, err
}
