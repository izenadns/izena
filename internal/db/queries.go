package db

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/izenadns/izena/internal/db/sqlc"
	"github.com/izenadns/izena/internal/requestcontext"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var _ sqlc.DBTX = (*Pool)(nil)

type transactionContextKey struct{}
type advisoryConnectionKey struct{}

type advisoryConnection struct {
	pool *Pool
	conn *pgx.Conn
}

// WithTransaction carries a project-owned PostgreSQL transaction through
// application services. Pool-backed repositories automatically reuse it,
// while callers that do not provide one continue to use the pool normally.
func WithTransaction(ctx context.Context, tx *Transaction) context.Context {
	if tx == nil {
		return ctx
	}
	return context.WithValue(ctx, transactionContextKey{}, tx)
}

func transactionFromContext(ctx context.Context) (*Transaction, bool) {
	tx, ok := ctx.Value(transactionContextKey{}).(*Transaction)
	return tx, ok
}

func (p *Pool) queries(ctx context.Context) *sqlc.Queries {
	if tx, ok := transactionFromContext(ctx); ok && tx != nil && tx.pool == p {
		return sqlc.New(tx)
	}
	return sqlc.New(p)
}

func (p *Pool) advisorySession(ctx context.Context) *pgx.Conn {
	if lock, ok := ctx.Value(advisoryConnectionKey{}).(advisoryConnection); ok && lock.pool == p {
		return lock.conn
	}
	return nil
}

func (p *Pool) executor(ctx context.Context, operation string) (sqlc.DBTX, error) {
	if conn := p.advisorySession(ctx); conn != nil {
		return conn, nil
	}
	pool, err := p.activePool(operation)
	return pool, err
}

func (p *Pool) Exec(ctx context.Context, query string, arguments ...interface{}) (pgconn.CommandTag, error) {
	executor, err := p.executor(ctx, "exec")
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	queryContext, cancel := p.QueryContext(ctx)
	defer cancel()
	tag, err := executor.Exec(queryContext, query, arguments...)
	if err != nil {
		return tag, &Error{Operation: "exec", Kind: ErrQuery, cause: err}
	}
	return tag, nil
}

func (p *Pool) Query(ctx context.Context, query string, args ...interface{}) (pgx.Rows, error) {
	executor, err := p.executor(ctx, "query")
	if err != nil {
		return nil, err
	}
	queryContext, cancel := p.QueryContext(ctx)
	rows, err := executor.Query(queryContext, query, args...)
	if err != nil {
		cancel()
		return nil, &Error{Operation: "query", Kind: ErrQuery, cause: err}
	}
	return &rowsWithCancel{Rows: rows, cancel: cancel}, nil
}

func (p *Pool) QueryRow(ctx context.Context, query string, args ...interface{}) pgx.Row {
	executor, err := p.executor(ctx, "query row")
	if err != nil {
		return errorRow{err: err}
	}
	queryContext, cancel := p.QueryContext(ctx)
	return &rowWithCancel{Row: executor.QueryRow(queryContext, query, args...), cancel: cancel}
}

// Transaction is the project-owned transaction boundary. It intentionally
// exposes only the operations required by generated queries, keeping the raw
// pgx connection and driver-specific escape hatches private to this package.
type Transaction struct {
	tx             pgx.Tx
	pool           *Pool
	conn           *pgxpool.Conn // nil if the surrounding advisory lock owns the connection
	sessionLockKey *int64
	stateMu        sync.Mutex
	done           bool
}

var _ sqlc.DBTX = (*Transaction)(nil)

func (p *Pool) Begin(ctx context.Context) (*Transaction, error) {
	queryContext, cancel := p.QueryContext(ctx)
	defer cancel()
	if conn := p.advisorySession(ctx); conn != nil {
		tx, err := conn.Begin(queryContext)
		if err != nil {
			return nil, &Error{Operation: "begin transaction", Kind: ErrQuery, cause: err}
		}
		return &Transaction{tx: tx, pool: p}, nil
	}
	pool, err := p.activePool("begin transaction")
	if err != nil {
		return nil, err
	}
	conn, err := pool.Acquire(queryContext)
	if err != nil {
		return nil, &Error{Operation: "begin transaction", Kind: ErrQuery, cause: err}
	}
	tx, err := conn.Begin(queryContext)
	if err != nil {
		conn.Release()
		return nil, &Error{Operation: "begin transaction", Kind: ErrQuery, cause: err}
	}
	transaction := &Transaction{tx: tx, pool: p, conn: conn}
	p.connectionsMu.Lock()
	p.transactions[transaction] = struct{}{}
	p.connectionsMu.Unlock()
	return transaction, nil
}

// BeginWithAdvisoryLock acquires a session advisory lock without pinning a
// pool connection while waiting, then starts the transaction on that same
// connection. The lock remains held until Commit or Rollback releases it.
func (p *Pool) BeginWithAdvisoryLock(ctx context.Context, key int64) (*Transaction, error) {
	conn, err := p.acquireSessionAdvisoryLockConnection(ctx, key)
	if err != nil {
		return nil, err
	}
	queryContext, cancel := p.QueryContext(ctx)
	defer cancel()
	tx, err := conn.Begin(queryContext)
	if err != nil {
		discardPoolConnection(ctx, conn)
		return nil, &Error{Operation: "begin transaction", Kind: ErrQuery, cause: err}
	}
	transaction := &Transaction{tx: tx, pool: p, conn: conn, sessionLockKey: &key}
	p.connectionsMu.Lock()
	p.transactions[transaction] = struct{}{}
	p.connectionsMu.Unlock()
	return transaction, nil
}

func (tx *Transaction) Commit(ctx context.Context) error {
	queryContext, cancel := tx.pool.QueryContext(ctx)
	defer cancel()
	err := tx.tx.Commit(queryContext)
	tx.finish(queryContext)
	if err != nil {
		return &Error{Operation: "commit transaction", Kind: ErrQuery, cause: err}
	}
	return nil
}

func (tx *Transaction) Rollback(ctx context.Context) error {
	queryContext, cancel := requestcontext.Cleanup(ctx, tx.pool.queryTimeout)
	defer cancel()
	err := tx.tx.Rollback(queryContext)
	tx.finish(queryContext)
	if err != nil {
		return &Error{Operation: "rollback transaction", Kind: ErrQuery, cause: err}
	}
	return nil
}

func (tx *Transaction) hasSessionAdvisoryLock(key int64) bool {
	return tx != nil && tx.sessionLockKey != nil && *tx.sessionLockKey == key
}

func (tx *Transaction) finish(ctx context.Context) {
	tx.stateMu.Lock()
	if tx.done {
		tx.stateMu.Unlock()
		return
	}
	tx.done = true
	conn := tx.conn
	tx.stateMu.Unlock()
	if conn == nil {
		return
	}
	tx.pool.unregisterTransaction(tx)
	if tx.sessionLockKey != nil {
		if err := unlockSessionAdvisoryLock(ctx, conn.Conn(), *tx.sessionLockKey); err != nil {
			discardPoolConnection(ctx, conn)
			return
		}
	}
	conn.Release()
}

func (tx *Transaction) forceClose() {
	tx.stateMu.Lock()
	if tx.done {
		tx.stateMu.Unlock()
		return
	}
	tx.done = true
	conn := tx.conn
	tx.stateMu.Unlock()
	tx.pool.unregisterTransaction(tx)
	raw := conn.Hijack()
	closeContext, cancel := context.WithTimeout(context.Background(), time.Second)
	_ = raw.Close(closeContext)
	cancel()
}

func (tx *Transaction) Exec(ctx context.Context, query string, args ...interface{}) (pgconn.CommandTag, error) {
	queryContext, cancel := tx.pool.QueryContext(ctx)
	defer cancel()
	tag, err := tx.tx.Exec(queryContext, query, args...)
	if err != nil {
		return tag, &Error{Operation: "transaction exec", Kind: ErrQuery, cause: err}
	}
	return tag, nil
}

func (tx *Transaction) Query(ctx context.Context, query string, args ...interface{}) (pgx.Rows, error) {
	queryContext, cancel := tx.pool.QueryContext(ctx)
	rows, err := tx.tx.Query(queryContext, query, args...)
	if err != nil {
		cancel()
		return nil, &Error{Operation: "transaction query", Kind: ErrQuery, cause: err}
	}
	return &rowsWithCancel{Rows: rows, cancel: cancel}, nil
}

func (tx *Transaction) QueryRow(ctx context.Context, query string, args ...interface{}) pgx.Row {
	queryContext, cancel := tx.pool.QueryContext(ctx)
	return &rowWithCancel{Row: tx.tx.QueryRow(queryContext, query, args...), cancel: cancel}
}

type rowWithCancel struct {
	pgx.Row
	cancel context.CancelFunc
}

func (row *rowWithCancel) Scan(dest ...interface{}) error {
	defer row.cancel()
	if err := row.Row.Scan(dest...); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return pgx.ErrNoRows
		}
		return &Error{Operation: "query row", Kind: ErrQuery, cause: err}
	}
	return nil
}

type rowsWithCancel struct {
	pgx.Rows
	cancel context.CancelFunc
	once   sync.Once
}

func (rows *rowsWithCancel) release() {
	rows.once.Do(rows.cancel)
}

func (rows *rowsWithCancel) Close() {
	rows.Rows.Close()
	rows.release()
}

func (rows *rowsWithCancel) Next() bool {
	next := rows.Rows.Next()
	if !next {
		rows.release()
	}
	return next
}

func (rows *rowsWithCancel) Err() error {
	if err := rows.Rows.Err(); err != nil {
		return &Error{Operation: "query rows", Kind: ErrQuery, cause: err}
	}
	return nil
}

func (rows *rowsWithCancel) Scan(dest ...interface{}) error {
	if err := rows.Rows.Scan(dest...); err != nil {
		return &Error{Operation: "query rows", Kind: ErrQuery, cause: err}
	}
	return nil
}

func (rows *rowsWithCancel) Values() ([]interface{}, error) {
	values, err := rows.Rows.Values()
	if err != nil {
		return nil, &Error{Operation: "query rows", Kind: ErrQuery, cause: err}
	}
	return values, nil
}

type errorRow struct {
	err error
}

func (row errorRow) Scan(...interface{}) error {
	return row.err
}
