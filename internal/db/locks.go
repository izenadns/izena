package db

import (
	"context"
	"database/sql/driver"
	"log/slog"
	"time"

	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/locking"
	"github.com/uptrace/bun"

	"github.com/jackc/pgx/v5/stdlib"
)

type lockKey struct{ pool *Pool }

type heldLock struct{ connection *bun.Conn }

func (p *Pool) lockScope(ctx context.Context) *heldLock {
	scope, _ := ctx.Value(lockKey{p}).(*heldLock)
	return scope
}

// Lock serializes application mutations and allows reentry by the lock holder.
func (p *Pool) Lock(ctx context.Context, run func(context.Context) error) error {
	if run == nil {
		return NewError("acquire lock", ErrInvalidLock, nil)
	}
	if p.lockScope(ctx) != nil {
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
		if !tx.locked {
			return NewError("reenter transaction lock", ErrInvalidLock, nil)
		}
		return run(locking.WithMutationLock(ctx))
	}
	scope := &heldLock{}
	if p.engine == connection.PostgreSQL {
		conn, release, err := p.advisoryLock(ctx)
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
		release, err := p.lockSQLite(ctx)
		if err != nil {
			return err
		}
		defer release()
	}
	return run(locking.WithMutationLock(context.WithValue(ctx, lockKey{p}, scope)))
}

func (p *Pool) advisoryLock(ctx context.Context) (*bun.Conn, func(), error) {
	// A waiter returns its pool slot between attempts.
	for delay := 5 * time.Millisecond; ; delay = min(2*delay, 100*time.Millisecond) {
		attempt, cancel := p.QueryContext(ctx)
		conn, err := p.checkout(attempt)
		if err != nil {
			cancel()
			return nil, nil, err
		}
		var acquired bool
		err = conn.Conn.QueryRowContext(attempt, "select pg_try_advisory_lock($1)", locking.MembershipMutationLockKey).Scan(&acquired)
		cancel()
		if err != nil {
			discardConnection(conn)
			p.release(conn)
			return nil, nil, queryError("acquire advisory lock", err)
		}
		if acquired {
			return conn, func() {
				unlockAdvisory(ctx, conn)
				p.release(conn)
			}, nil
		}
		p.release(conn)
		if err := wait(ctx, delay); err != nil {
			return nil, nil, queryError("acquire advisory lock", err)
		}
	}
}

func unlockAdvisory(ctx context.Context, conn *bun.Conn) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	var released bool
	if err := conn.Conn.QueryRowContext(cleanup, "select pg_advisory_unlock($1)", locking.MembershipMutationLockKey).Scan(&released); err != nil || !released {
		slog.ErrorContext(ctx, "database advisory lock release failed", "lock_key", locking.MembershipMutationLockKey)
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

func (p *Pool) lockSQLite(ctx context.Context) (func(), error) {
	select {
	case p.sqliteLock <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-p.sqliteLock
			return nil, queryError("acquire lock", err)
		}
		return func() { <-p.sqliteLock }, nil
	case <-ctx.Done():
		return nil, queryError("acquire lock", ctx.Err())
	}
}
