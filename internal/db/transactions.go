package db

import (
	"context"
	"database/sql"
	"sync"

	"github.com/izenadns/izena/internal/db/connection"
	"github.com/uptrace/bun"
)

type transactionKey struct{}

type Transaction struct {
	pool    *Pool
	sql     bun.Tx
	release func()
	cancel  context.CancelFunc
	locked  bool
	mu      sync.Mutex
	done    bool
}

func WithTransaction(ctx context.Context, tx *Transaction) context.Context {
	if tx == nil {
		return ctx
	}
	return context.WithValue(ctx, transactionKey{}, tx)
}

func (p *Pool) transaction(ctx context.Context) *Transaction {
	tx, _ := ctx.Value(transactionKey{}).(*Transaction)
	if tx != nil && tx.pool == p {
		return tx
	}
	return nil
}

func (p *Pool) Begin(ctx context.Context) (*Transaction, error) {
	return p.begin(ctx, false)
}

// BeginLocked acquires the mutation lock before opening the transaction.
func (p *Pool) BeginLocked(ctx context.Context) (*Transaction, error) {
	return p.begin(ctx, true)
}

func (p *Pool) begin(ctx context.Context, locked bool) (*Transaction, error) {
	conn, release, err := p.transactionConnection(ctx, locked)
	if err != nil {
		return nil, err
	}
	// Audit finalization owns transaction completion even if the request is canceled.
	lifetime, cancel := context.WithCancel(context.WithoutCancel(ctx))
	begin, cancelBegin := p.QueryContext(ctx)
	interrupt := context.AfterFunc(begin, cancel)
	raw, err := conn.BeginTx(lifetime, nil)
	interrupt()
	if begin.Err() != nil {
		err = begin.Err()
	}
	cancelBegin()
	if err != nil {
		if raw.Tx != nil {
			_ = raw.Rollback()
		}
		cancel()
		release()
		return nil, queryError("begin transaction", err)
	}
	tx := &Transaction{pool: p, sql: raw, release: release, cancel: cancel, locked: locked}
	p.mu.Lock()
	if p.database == nil {
		p.mu.Unlock()
		_ = raw.Rollback()
		cancel()
		release()
		return nil, NewError("begin transaction", ErrClosed, nil)
	}
	p.transactions[tx] = struct{}{}
	p.mu.Unlock()
	return tx, nil
}

func (p *Pool) transactionConnection(ctx context.Context, locked bool) (*bun.Conn, func(), error) {
	scope := p.lockScope(ctx)
	if p.transaction(ctx) != nil || locked && scope != nil && scope.shared {
		return nil, nil, ErrInvalidLock
	}
	if p.engine == connection.PostgreSQL {
		if scope != nil {
			return scope.connection, func() {}, nil
		}
		if locked {
			return p.advisoryLock(ctx, lockRequest{})
		}
	}
	deadline, cancel := p.QueryContext(ctx)
	defer cancel()
	releaseLock := func() {}
	if p.engine == connection.SQLite && locked && scope == nil {
		release, err := p.lockSQLite(deadline)
		if err != nil {
			return nil, nil, err
		}
		releaseLock = release
	}
	conn, err := p.checkout(deadline)
	if err != nil {
		releaseLock()
		return nil, nil, err
	}
	return conn, func() {
		p.release(conn)
		releaseLock()
	}, nil
}

func (p *Pool) checkout(ctx context.Context) (*bun.Conn, error) {
	database, err := p.connection()
	if err != nil {
		return nil, err
	}
	conn, err := database.Conn(ctx)
	if err != nil {
		return nil, queryError("get connection", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.database != database {
		_ = conn.Close()
		return nil, NewError("get connection", ErrClosed, nil)
	}
	p.sessions[&conn] = struct{}{}
	return &conn, nil
}

func (p *Pool) release(conn *bun.Conn) {
	_ = conn.Close()
	p.mu.Lock()
	delete(p.sessions, conn)
	p.mu.Unlock()
}

func (tx *Transaction) complete(ctx context.Context, commit bool) error {
	tx.mu.Lock()
	if tx.done {
		tx.mu.Unlock()
		return queryError("complete transaction", sql.ErrTxDone)
	}
	tx.done = true
	tx.mu.Unlock()

	defer func() {
		tx.release()
		tx.pool.mu.Lock()
		delete(tx.pool.transactions, tx)
		tx.pool.mu.Unlock()
	}()
	defer tx.cancel()
	if !commit || ctx.Err() != nil {
		cleanup, cancel := tx.pool.QueryContext(context.WithoutCancel(ctx))
		defer cancel()
		stop := context.AfterFunc(cleanup, tx.cancel)
		defer stop()
		err := tx.sql.Rollback()
		if commit {
			return queryError("commit transaction", ctx.Err())
		}
		return queryError("rollback transaction", err)
	}
	deadline, cancel := tx.pool.QueryContext(ctx)
	defer cancel()
	stop := context.AfterFunc(deadline, tx.cancel)
	defer stop()
	err := tx.sql.Commit()
	if err != nil && deadline.Err() != nil {
		err = deadline.Err()
	}
	return queryError("commit transaction", err)
}

func (tx *Transaction) Commit(ctx context.Context) error   { return tx.complete(ctx, true) }
func (tx *Transaction) Rollback(ctx context.Context) error { return tx.complete(ctx, false) }

// InTransaction runs a mutation in the current transaction or starts one on
// the caller's pinned connection. Only the outermost call commits.
func (p *Pool) InTransaction(ctx context.Context, run func(context.Context) error) error {
	if p.transaction(ctx) != nil {
		return run(ctx)
	}
	tx, err := p.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := run(WithTransaction(ctx, tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
