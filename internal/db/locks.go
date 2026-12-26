package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/uptrace/bun"

	"github.com/izenadns/izena/internal/locking"
)

// database/sql can discard its wrapper and return a still-locked pgx
// session before deferred cleanup runs. Only lend it again after a
// confirmed miss or the last successful unlock.
const lockMarker = "izena:advisory"

func reusableSession(conn *pgx.Conn) bool {
	return conn.PgConn().CustomData()[lockMarker] == nil
}

func markLockOwner(raw any) error {
	conn, ok := raw.(*stdlib.Conn)
	if !ok {
		return driver.ErrBadConn
	}
	conn.Conn().PgConn().CustomData()[lockMarker] = true
	return nil
}

func clearLockOwner(raw any) error {
	conn, ok := raw.(*stdlib.Conn)
	if !ok {
		return driver.ErrBadConn
	}
	delete(conn.Conn().PgConn().CustomData(), lockMarker)
	return nil
}

type lockKey struct{ pool *Pool }

type lockRequest struct {
	shared    bool
	parentID  uuid.UUID
	slots     chan struct{}
	itemKey   string
	targetKey func(*advisorySession, context.Context) ([2]int32, error)
}

type heldLock struct {
	lockRequest
	connection *bun.Conn
}

func (p *Pool) lockScope(ctx context.Context) *heldLock {
	scope, _ := ctx.Value(lockKey{p}).(*heldLock)
	return scope
}

// Lock excludes every writer. Nested callbacks reuse the pinned session.
func (p *Pool) Lock(ctx context.Context, run func(context.Context) error) error {
	return p.lock(ctx, lockRequest{}, run)
}

// LockAdmission protects authorization without reserving a target.
func (p *Pool) LockAdmission(ctx context.Context, run func(context.Context) error) error {
	return p.lock(ctx, lockRequest{shared: true}, run)
}

func (p *Pool) lock(ctx context.Context, request lockRequest, run func(context.Context) error) error {
	if run == nil {
		return NewError("acquire lock", ErrInvalidLock, nil)
	}
	tx := p.transaction(ctx)
	if tx != nil {
		tx.mu.Lock()
		done := tx.done
		tx.mu.Unlock()
		if done {
			return NewError("reenter transaction lock", ErrClosed, nil)
		}
	}
	if scope := p.lockScope(ctx); scope != nil {
		if scope.shared && (!request.shared || scope.parentID != request.parentID || scope.itemKey != request.itemKey) {
			return ErrInvalidLock
		}
		return run(ctx)
	}
	if tx != nil {
		// New locks must be acquired before taking a transaction connection.
		if !tx.locked {
			return NewError("reenter transaction lock", ErrInvalidLock, nil)
		}
		return run(locking.WithMutationLock(ctx))
	}
	conn, release, err := p.acquireLock(ctx, p, request)
	if err != nil {
		return err
	}
	defer release()
	scope := &heldLock{lockRequest: request, connection: conn}
	ctx = context.WithValue(ctx, lockKey{p}, scope)
	if !request.shared || request.parentID != uuid.Nil {
		ctx = locking.WithMutationLock(ctx)
	}
	if request.parentID != uuid.Nil && scope.connection != nil {
		watched, stop := p.watchTargetLock(ctx, scope.connection.Conn)
		defer stop()
		return run(watched)
	}
	return run(ctx)
}

// PostgreSQL can drop an idle advisory-lock session during a slow write.
// Check only the pinned session of targeted writes.
func (p *Pool) watchTargetLock(parent context.Context, conn *sql.Conn) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				err := conn.Raw(func(raw any) error {
					pg := raw.(*stdlib.Conn).Conn().PgConn()
					if ctx.Err() != nil || pg.IsBusy() || pg.TxStatus() != 'I' {
						return nil
					}
					// Ping the pinned connection directly. The stdlib wrapper
					// releases it on error before the lock owner can clean up.
					probe, stop := context.WithTimeout(parent, min(time.Second, p.queryTimeout))
					defer stop()
					return pg.Ping(probe)
				})
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, func() { cancel(); <-done }
}

func (postgresDriver) acquireLock(ctx context.Context, p *Pool, request lockRequest) (*bun.Conn, func(), error) {
	if request.shared {
		return p.advisoryLock(ctx, request)
	}
	// Only one caller per replica needs to compete for the same exclusive
	// PostgreSQL lock. Queue the rest before they check out a connection.
	select {
	case p.mutationWriter <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, queryError("acquire advisory lock", ctx.Err())
	}
	conn, release, err := p.advisoryLock(ctx, request)
	if err != nil {
		<-p.mutationWriter
		return nil, nil, err
	}
	return conn, func() {
		release()
		<-p.mutationWriter
	}, nil
}

const tryMutationLock = "SELECT pg_try_advisory_lock($1)"

// A blocking advisory lock can keep a snapshot alive while a concurrent
// index build is waiting for older snapshots. End each attempt before waiting.
func waitForMutationLock(ctx context.Context, try func() (bool, error)) error {
	for delay := 5 * time.Millisecond; ; delay = min(2*delay, 100*time.Millisecond) {
		acquired, err := try()
		if err != nil {
			return queryError("acquire advisory lock", err)
		}
		if acquired {
			return nil
		}
		if err := wait(ctx, delay/2+rand.N(delay/2)); err != nil { //nolint:gosec // contention jitter only
			return queryError("acquire advisory lock", err)
		}
	}
}

func (p *Pool) advisoryLock(ctx context.Context, request lockRequest) (*bun.Conn, func(), error) {
	var renew time.Time
	var owner *bun.Conn
	var done func()
	err := waitForMutationLock(ctx, func() (bool, error) {
		if request.slots != nil {
			select {
			case request.slots <- struct{}{}:
			case <-ctx.Done():
				return false, ctx.Err()
			}
		}
		attempt, cancel := p.QueryContext(ctx)
		defer cancel()
		conn, err := p.checkout(attempt)
		lock := advisorySession{lockRequest: request, conn: conn}
		var acquired bool
		if err == nil {
			err = conn.Raw(markLockOwner)
		}
		if err == nil {
			acquired, err = lock.try(attempt, &renew)
			if err == nil && !lock.membership {
				err = conn.Raw(clearLockOwner)
			}
		}
		if err == nil && acquired && request.parentID == uuid.Nil {
			// Native stores can use their own connections for longer than the
			// role's idle limit. Targeted writes have an active session watcher.
			_, err = conn.Conn.ExecContext(attempt, "set idle_session_timeout = 0")
			lock.restoreTimeout = err == nil
		}
		release := func() {
			if conn != nil {
				lock.unlock(ctx)
				p.release(conn)
			}
			if request.slots != nil {
				<-request.slots
			}
		}
		if err != nil {
			// A lost query response may hide a successful acquisition.
			if conn != nil && !lock.missingTarget {
				discardConnection(conn)
				lock.membership = false
			}
			release()
			return false, err
		}
		if acquired {
			owner, done = conn, release
			return true, nil
		}
		// Drop both the membership lock and the pool slot between attempts.
		release()
		return false, nil
	})
	return owner, done, err
}

type advisorySession struct {
	lockRequest
	conn           *bun.Conn
	membership     bool
	restoreTimeout bool
	missingTarget  bool
	target         *[2]int32
}

func (s advisorySession) unlock(ctx context.Context) {
	if !s.membership {
		return
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	unlock := func(query string, args ...any) (bool, error) {
		var released bool
		err := s.conn.Conn.QueryRowContext(cleanup, query, args...).Scan(&released)
		return released, err
	}
	membership := "SELECT pg_advisory_unlock($1)"
	if s.shared {
		membership = "SELECT pg_advisory_unlock_shared($1)"
	}
	var err error
	released := true
	if s.target != nil {
		released, err = unlock("SELECT pg_advisory_unlock($1, $2)", s.target[0], s.target[1])
	}
	if err == nil && released {
		released, err = unlock(membership, locking.MembershipMutationLockKey)
	}
	if errors.Is(err, sql.ErrConnDone) {
		// The driver already passed the marked session to the pool for disposal.
		return
	}
	if err == nil && released && s.restoreTimeout {
		_, err = s.conn.Conn.ExecContext(cleanup, "reset idle_session_timeout")
	}
	if err != nil || !released || s.conn.Raw(clearLockOwner) != nil {
		slog.ErrorContext(ctx, "database advisory lock release failed")
		discardConnection(s.conn)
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
