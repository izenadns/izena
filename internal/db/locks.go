package db

import (
	"context"
	"database/sql/driver"
	"log/slog"
	"sync"
	"time"

	"github.com/izenadns/izena/internal/db/connection"
	"github.com/uptrace/bun"

	"github.com/jackc/pgx/v5/stdlib"
)

type lockKey struct{}

type heldLock struct {
	pool       *Pool
	key        int64
	connection *bun.Conn
	parent     *heldLock
}

func (p *Pool) lockScope(ctx context.Context) *heldLock {
	for scope, _ := ctx.Value(lockKey{}).(*heldLock); scope != nil; scope = scope.parent {
		if scope.pool == p {
			return scope
		}
	}
	return nil
}

func (p *Pool) holdsLock(ctx context.Context, key int64) bool {
	for scope := p.lockScope(ctx); scope != nil; scope = scope.parent {
		if scope.pool == p && scope.key == key {
			return true
		}
	}
	return false
}

func (p *Pool) WithLock(ctx context.Context, key int64, run func(context.Context) error) error {
	if run == nil {
		return NewError("acquire lock", ErrInvalidLock, nil)
	}
	if p.holdsLock(ctx, key) {
		return run(ctx)
	}
	if tx := p.transaction(ctx); tx != nil {
		tx.mu.Lock()
		done := tx.done
		tx.mu.Unlock()
		if done {
			return NewError("reenter transaction lock", ErrClosed, nil)
		}
		// New locks must be acquired before taking a transaction connection.
		if tx.lockKey == nil || *tx.lockKey != key {
			return NewError("reenter transaction lock", ErrInvalidLock, nil)
		}
		return run(ctx)
	}
	parent, _ := ctx.Value(lockKey{}).(*heldLock)
	scope := &heldLock{pool: p, key: key, parent: parent}
	if p.engine == connection.PostgreSQL {
		conn, release, err := p.advisoryLock(ctx, key)
		if err != nil {
			return err
		}
		defer release()
		scope.connection = conn
	} else {
		p.mu.Lock()
		if p.database == nil {
			p.mu.Unlock()
			return NewError("acquire lock", ErrClosed, nil)
		}
		p.sqliteCallbacks.Add(1)
		p.mu.Unlock()
		defer p.sqliteCallbacks.Done()
		release, err := p.locks.acquire(ctx, key)
		if err != nil {
			return err
		}
		defer release()
	}
	return run(context.WithValue(ctx, lockKey{}, scope))
}

func (p *Pool) advisoryLock(ctx context.Context, key int64) (*bun.Conn, func(), error) {
	if scope := p.lockScope(ctx); scope != nil {
		conn := scope.connection
		deadline, cancel := p.QueryContext(ctx)
		defer cancel()
		if _, err := conn.Conn.ExecContext(deadline, "select pg_advisory_lock($1)", key); err != nil {
			discardConnection(conn)
			return nil, nil, queryError("acquire advisory lock", err)
		}
		return conn, func() { unlockAdvisory(ctx, conn, key) }, nil
	}
	// A waiter returns its pool slot between attempts.
	for delay := 5 * time.Millisecond; ; delay = min(2*delay, 100*time.Millisecond) {
		attempt, cancel := p.QueryContext(ctx)
		conn, err := p.checkout(attempt)
		if err != nil {
			cancel()
			return nil, nil, err
		}
		var acquired bool
		err = conn.Conn.QueryRowContext(attempt, "select pg_try_advisory_lock($1)", key).Scan(&acquired)
		cancel()
		if err != nil {
			discardConnection(conn)
			p.release(conn)
			return nil, nil, queryError("acquire advisory lock", err)
		}
		if acquired {
			return conn, func() {
				unlockAdvisory(ctx, conn, key)
				p.release(conn)
			}, nil
		}
		p.release(conn)
		if err := wait(ctx, delay); err != nil {
			return nil, nil, queryError("acquire advisory lock", err)
		}
	}
}

func unlockAdvisory(ctx context.Context, conn *bun.Conn, key int64) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	var released bool
	if err := conn.Conn.QueryRowContext(cleanup, "select pg_advisory_unlock($1)", key).Scan(&released); err != nil || !released {
		slog.ErrorContext(ctx, "database advisory lock release failed", "lock_key", key)
		discardConnection(conn)
	}
}

func discardConnection(conn *bun.Conn) {
	_ = conn.Raw(func(raw any) error {
		if pg, ok := raw.(*stdlib.Conn); ok {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = pg.Conn().Close(ctx)
		}
		return driver.ErrBadConn
	})
}

type keyedLocks struct {
	mu      sync.Mutex
	entries map[int64]*lockEntry
}

type lockEntry struct {
	gate  chan struct{}
	users int
}

func (locks *keyedLocks) acquire(ctx context.Context, key int64) (func(), error) {
	locks.mu.Lock()
	entry := locks.entries[key]
	if entry == nil {
		entry = &lockEntry{gate: make(chan struct{}, 1)}
		locks.entries[key] = entry
	}
	entry.users++
	locks.mu.Unlock()
	drop := func() {
		locks.mu.Lock()
		defer locks.mu.Unlock()
		entry.users--
		if entry.users == 0 {
			delete(locks.entries, key)
		}
	}
	select {
	case entry.gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-entry.gate
			drop()
			return nil, queryError("acquire lock", err)
		}
		return func() {
			<-entry.gate
			drop()
		}, nil
	case <-ctx.Done():
		drop()
		return nil, queryError("acquire lock", ctx.Err())
	}
}
