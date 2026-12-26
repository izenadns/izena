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
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/locking"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/uptrace/bun"
)

type lockKey struct{ pool *Pool }

type lockRequest struct {
	shared  bool
	server  uuid.UUID
	zoneKey string
}

type heldLock struct {
	lockRequest
	connection *bun.Conn
}

func (p *Pool) lockScope(ctx context.Context) *heldLock {
	scope, _ := ctx.Value(lockKey{p}).(*heldLock)
	return scope
}

// Lock excludes every writer, including DNS workers using shared membership.
func (p *Pool) Lock(ctx context.Context, run func(context.Context) error) error {
	return p.lock(ctx, lockRequest{}, run)
}

// LockDNSAdmission protects preflight and enqueue without reserving a target.
func (p *Pool) LockDNSAdmission(ctx context.Context, run func(context.Context) error) error {
	return p.lock(ctx, lockRequest{shared: true}, run)
}

// DNSWriteCapacity is the number of independent writes that can hold
// locks on this pool. SQLite serializes all writers.
func (p *Pool) DNSWriteCapacity() int {
	return max(1, cap(p.dnsWriters))
}

// LockDNS protects an existing-zone operation against revocation and competing
// writes to the same zone through any registration. Zone lifecycle uses Lock.
func (p *Pool) LockDNS(ctx context.Context, server uuid.UUID, zoneKey string, run func(context.Context) error) error {
	if server == uuid.Nil {
		return ErrInvalidLock
	}
	return p.lock(ctx, lockRequest{shared: zoneKey != "", server: server, zoneKey: zoneKey}, run)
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
		if scope.shared && scope.lockRequest != request {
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
	scope := &heldLock{lockRequest: request}
	if p.engine == connection.PostgreSQL {
		conn, release, err := p.advisoryLock(ctx, request)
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
	ctx = context.WithValue(ctx, lockKey{p}, scope)
	if !request.shared || request.server != uuid.Nil {
		ctx = locking.WithMutationLock(ctx)
	}
	if request.server != uuid.Nil && scope.connection != nil {
		watched, stop := p.watchDNSLock(ctx, scope.connection.Conn)
		defer stop()
		return run(watched)
	}
	return run(ctx)
}

func (p *Pool) advisoryLock(ctx context.Context, request lockRequest) (*bun.Conn, func(), error) {
	var renew time.Time
	for delay := 5 * time.Millisecond; ; delay = min(2*delay, 100*time.Millisecond) {
		if request.server != uuid.Nil {
			select {
			case p.dnsWriters <- struct{}{}:
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		}
		attempt, cancel := p.QueryContext(ctx)
		conn, err := p.checkout(attempt)
		lock := advisorySession{lockRequest: request, conn: conn}
		var acquired bool
		if err == nil {
			acquired, err = lock.try(attempt, &renew)
		}
		cancel()
		release := func() {
			if conn != nil {
				lock.unlock(ctx)
				p.release(conn)
			}
			if request.server != uuid.Nil {
				<-p.dnsWriters
			}
		}
		if err != nil {
			// A lost query response may hide a successful acquisition.
			if conn != nil && !errors.Is(err, ErrServerNotFound) {
				discardConnection(conn)
				lock.membership = false
			}
			release()
			return nil, nil, queryError("acquire advisory lock", err)
		}
		if acquired {
			return conn, release, nil
		}
		// Drop both the membership lock and the pool slot between attempts.
		release()
		if err := wait(ctx, delay/2+rand.N(delay/2)); err != nil { //nolint:gosec // contention jitter only
			return nil, nil, queryError("acquire advisory lock", err)
		}
	}
}

type advisorySession struct {
	lockRequest
	conn       *bun.Conn
	membership bool
	target     *[2]int32
}

func (s *advisorySession) try(ctx context.Context, renew *time.Time) (bool, error) {
	conn := s.conn.Conn
	if s.shared {
		acquired, err := s.tryShared(ctx)
		if err != nil || acquired || s.server == uuid.Nil {
			return acquired, err
		}
	} else {
		// Migrations acquire this same lock before system_state exists.
		var ready bool
		err := conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1), to_regclass('system_state') IS NOT NULL", locking.MembershipMutationLockKey).Scan(&s.membership, &ready)
		if err != nil || !ready {
			return s.membership, err
		}
		if s.membership {
			if !renew.IsZero() {
				_, err = conn.ExecContext(ctx, "DELETE FROM system_state WHERE key = 'dns.exclusive_until'")
			}
			return true, err
		}
	}

	if time.Now().Before(*renew) {
		return false, nil
	}
	var err error
	if !s.shared {
		// Give exclusive waiters a turn under sustained DNS traffic. This
		// hint expires on the database clock if the waiter disappears.
		_, err = conn.ExecContext(ctx, `INSERT INTO system_state (key, value)
			VALUES ('dns.exclusive_until', int8send((extract(epoch FROM clock_timestamp()) * 1000000)::bigint + 500000))
			ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`)
	}
	*renew = time.Now().Add(150 * time.Millisecond)
	return false, err
}

func (s *advisorySession) tryShared(ctx context.Context) (bool, error) {
	conn := s.conn.Conn
	err := conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock_shared($1)", locking.MembershipMutationLockKey).Scan(&s.membership)
	if err != nil || !s.membership {
		return false, err
	}
	var yield bool
	err = conn.QueryRowContext(ctx, `SELECT EXISTS (SELECT FROM system_state
		WHERE key = 'dns.exclusive_until' AND value > int8send((extract(epoch FROM clock_timestamp()) * 1000000)::bigint))`).Scan(&yield)
	if err != nil || yield || s.server == uuid.Nil {
		return !yield, err
	}
	var provider, target string
	err = conn.QueryRowContext(ctx, "SELECT provider_id, target_key FROM servers WHERE id = $1 AND target_key <> ''", s.server).Scan(&provider, &target)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrServerNotFound
	}
	if err != nil {
		return false, err
	}
	key := locking.DNSZoneKey(provider, target, s.zoneKey)
	var acquired bool
	err = conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1, $2)", key[0], key[1]).Scan(&acquired)
	if acquired {
		s.target = &key
	}
	return acquired, err
}

func (s advisorySession) unlock(ctx context.Context) {
	if !s.membership {
		return
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()
	unlock := func(query string, args ...any) bool {
		var released bool
		return s.conn.Conn.QueryRowContext(cleanup, query, args...).Scan(&released) == nil && released
	}
	membership := "SELECT pg_advisory_unlock($1)"
	if s.shared {
		membership = "SELECT pg_advisory_unlock_shared($1)"
	}
	if s.target != nil && !unlock("SELECT pg_advisory_unlock($1, $2)", s.target[0], s.target[1]) || !unlock(membership, locking.MembershipMutationLockKey) {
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
