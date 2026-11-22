//go:build integration

package db

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/uptrace/bun"

	"github.com/izenadns/izena/internal/config"

	"github.com/jackc/pgx/v5"
)

func TestPoolCloseRespectsCallerDeadlineWithCheckedOutConnection(t *testing.T) {
	databaseURL := integrationDatabaseURL(t)
	p, err := NewPool(databaseURL, config.DatabaseConfig{
		MaxConns:        2,
		MinConns:        1,
		ConnMaxLifetime: time.Minute,
		ConnMaxIdleTime: time.Minute,
		StartupTimeout:  10 * time.Second,
		QueryTimeout:    time.Second,
	})
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	conn, err := acquirePoolTestConnection(p, context.Background())
	if err != nil {
		t.Fatalf("Acquire() error = %v", err)
	}
	tx, err := p.Begin(context.Background())
	if err != nil {
		conn.release()
		t.Fatalf("Begin() error = %v", err)
	}
	closeContext, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := p.Close(closeContext); !errors.Is(err, ErrClosed) {
		t.Fatalf("Close() error = %v, want ErrClosed", err)
	}
	waitContext, waitCancel := context.WithTimeout(context.Background(), time.Second)
	defer waitCancel()
	if err := p.Close(waitContext); err != nil {
		t.Fatalf("pool close did not finish after the deadline forced connection cleanup: %v", err)
	}
	conn.release()
	_ = tx.Rollback(context.Background())
}

func TestWithAdvisoryLockPreservesCallbackResultWhenReleaseFails(t *testing.T) {
	p, err := NewPool(integrationDatabaseURL(t), config.DatabaseConfig{
		MaxConns: 2, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 10 * time.Second, QueryTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := p.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close(ctx) }()

	const key int64 = 0x495A454E46
	if err := p.WithLock(ctx, key, func(lockContext context.Context) error {
		var ownsLock bool
		err := p.QueryRow(lockContext, `select exists (
			select 1 from pg_locks where locktype = 'advisory' and pid = pg_backend_pid()
		)`).Scan(&ownsLock)
		if err == nil && !ownsLock {
			t.Error("guarded SQL ran on a session without the advisory lock")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("mutation failed")
	for _, expected := range []error{nil, failure} {
		err := p.WithLock(ctx, key, func(lockContext context.Context) error {
			// Simulate loss of the dedicated connection at the end of the callback.
			lockConn := p.lockScope(lockContext).connection
			if lockConn == nil {
				t.Fatal("missing advisory lock connection")
			}
			discardConnection(lockConn)
			return expected
		})
		if err != expected {
			t.Errorf("callback result %v became %v", expected, err)
		}
	}

	checkContext, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := p.WithLock(checkContext, key, func(context.Context) error { return nil }); err != nil {
		t.Fatalf("reacquire advisory lock: %v", err)
	}
}

func TestWithAdvisoryLockKeepsTransactionOnOwningSession(t *testing.T) {
	p, err := NewPool(integrationDatabaseURL(t), config.DatabaseConfig{
		MaxConns: 1, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 10 * time.Second, QueryTimeout: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if err := p.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Close(ctx) }()

	const key int64 = 0x495A454E47
	for _, finish := range []func(*Transaction, context.Context) error{(*Transaction).Commit, (*Transaction).Rollback} {
		err := p.WithLock(ctx, key, func(ctx context.Context) error {
			tx, err := p.Begin(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback(ctx) }()

			var ownsLock bool
			const checkLock = `select exists (
				select 1 from pg_locks where locktype = 'advisory' and pid = pg_backend_pid()
			)`
			if err := tx.QueryRow(ctx, checkLock).Scan(&ownsLock); err != nil || !ownsLock {
				t.Fatalf("transaction owns advisory lock = %t, error = %v", ownsLock, err)
			}
			if err := finish(tx, ctx); err != nil {
				return err
			}
			if err := p.QueryRow(ctx, checkLock).Scan(&ownsLock); err != nil || !ownsLock {
				t.Fatalf("outer session retains advisory lock = %t, error = %v", ownsLock, err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestBeginWithAdvisoryLockWaitsWithoutPinningAndReusesLockConnection(t *testing.T) {
	databaseURL := integrationDatabaseURL(t)
	p, err := NewPool(databaseURL, config.DatabaseConfig{
		MaxConns: 2, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 10 * time.Second, QueryTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer func() { _ = p.Close(context.Background()) }()

	const key int64 = 0x495A454E44
	holder, err := acquirePoolTestConnection(p, context.Background())
	if err != nil {
		t.Fatalf("acquire test connection error = %v", err)
	}
	if err := holder.withRaw(func(raw *pgx.Conn) error {
		_, err := raw.Exec(context.Background(), "select pg_advisory_lock($1)", key)
		return err
	}); err != nil {
		holder.release()
		t.Fatalf("hold advisory lock: %v", err)
	}
	pool := p.postgres
	acquireCount := pool.Stat().AcquireCount()

	waiterContext, cancelWaiter := context.WithTimeout(context.Background(), time.Second)
	defer cancelWaiter()
	waiterDone := make(chan error, 1)
	waiterReady := make(chan struct{})
	allowCommit := make(chan struct{}, 1)
	releaseCommit := func() {
		select {
		case allowCommit <- struct{}{}:
		default:
		}
	}
	go func() {
		tx, err := p.BeginLocked(waiterContext, key)
		if err != nil {
			waiterDone <- err
			return
		}
		txContext := WithTransaction(waiterContext, tx)
		err = p.WithLock(txContext, key, func(lockContext context.Context) error {
			_, execErr := tx.Exec(lockContext, "select 1")
			return execErr
		})
		if err == nil {
			close(waiterReady)
			<-allowCommit
			err = tx.Commit(waiterContext)
		} else {
			_ = tx.Rollback(context.Background())
		}
		waiterDone <- err
	}()

	// Wait until the waiter has reached the database acquisition path. The
	// holder keeps the key unavailable, so a try-lock implementation will
	// release this connection before its next attempt while a blocking lock
	// implementation would keep it pinned.
	waitContext, cancelWait := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancelWait()
	waitTicker := time.NewTicker(5 * time.Millisecond)
	defer waitTicker.Stop()
	for pool.Stat().AcquireCount() < acquireCount+1 {
		select {
		case err := <-waiterDone:
			holder.release()
			releaseCommit()
			t.Fatalf("waiting transactional advisory lock: %v", err)
		case <-waitContext.Done():
			holder.release()
			releaseCommit()
			t.Fatal("transactional advisory waiter did not reach the database")
		case <-waitTicker.C:
		}
	}

	// A waiting transactional mutation must not consume the other application
	// connection while the holder is still doing its work.
	queryContext, cancelQuery := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancelQuery()
	var one int
	if err := p.QueryRow(queryContext, "select 1").Scan(&one); err != nil {
		holder.release()
		releaseCommit()
		t.Fatalf("application query blocked by transactional advisory waiter: %v", err)
	}
	if one != 1 {
		holder.release()
		releaseCommit()
		t.Fatalf("application query result = %d, want 1", one)
	}
	if err := holder.withRaw(func(raw *pgx.Conn) error {
		_, err := raw.Exec(context.Background(), "select pg_advisory_unlock($1)", key)
		return err
	}); err != nil {
		holder.release()
		releaseCommit()
		t.Fatalf("release held advisory lock: %v", err)
	}
	holder.release()
	select {
	case <-waiterReady:
	case err := <-waiterDone:
		releaseCommit()
		t.Fatalf("waiting transactional advisory lock: %v", err)
	case <-time.After(time.Second):
		releaseCommit()
		t.Fatal("transactional advisory waiter did not acquire the lock after release")
	}

	// The session lock must survive the callback and remain held until the
	// transaction commits. A second connection must not acquire it yet.
	probe, err := acquirePoolTestConnection(p, context.Background())
	if err != nil {
		releaseCommit()
		t.Fatalf("acquire test connection probe: %v", err)
	}
	var acquired bool
	if err := probe.withRaw(func(raw *pgx.Conn) error {
		return raw.QueryRow(context.Background(), "select pg_try_advisory_lock($1)", key).Scan(&acquired)
	}); err != nil {
		probe.release()
		releaseCommit()
		t.Fatalf("probe advisory lock before commit: %v", err)
	}
	if acquired {
		_ = probe.withRaw(func(raw *pgx.Conn) error {
			_, unlockErr := raw.Exec(context.Background(), "select pg_advisory_unlock($1)", key)
			return unlockErr
		})
		probe.release()
		releaseCommit()
		t.Fatal("advisory lock was released before transaction completion")
	}
	releaseCommit()
	select {
	case err := <-waiterDone:
		if err != nil {
			t.Fatalf("waiting transactional advisory lock: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("transactional advisory waiter did not finish after lock release")
	}
	if err := probe.withRaw(func(raw *pgx.Conn) error {
		return raw.QueryRow(context.Background(), "select pg_try_advisory_lock($1)", key).Scan(&acquired)
	}); err != nil {
		probe.release()
		t.Fatalf("probe advisory lock after commit: %v", err)
	}
	if !acquired {
		probe.release()
		t.Fatal("advisory lock remained held after transaction completion")
	}
	if err := probe.withRaw(func(raw *pgx.Conn) error {
		_, err := raw.Exec(context.Background(), "select pg_advisory_unlock($1)", key)
		return err
	}); err != nil {
		probe.release()
		t.Fatalf("release probe advisory lock: %v", err)
	}
	probe.release()
}

func TestBeginWithAdvisoryLockRespectsQueryTimeoutWhenPoolIsExhausted(t *testing.T) {
	databaseURL := integrationDatabaseURL(t)
	p, err := NewPool(databaseURL, config.DatabaseConfig{
		MaxConns: 1, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 10 * time.Second, QueryTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer func() { _ = p.Close(context.Background()) }()

	holder, err := acquirePoolTestConnection(p, context.Background())
	if err != nil {
		t.Fatalf("acquire test connection error = %v", err)
	}
	defer holder.release()

	started := time.Now()
	_, err = p.BeginLocked(context.Background(), 0x495A454E46)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("BeginWithAdvisoryLock() error = %v, want context deadline exceeded", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("BeginWithAdvisoryLock() took %s, want it bounded by the query timeout", elapsed)
	}
}

func TestWithAdvisoryLockWaiterDoesNotPinApplicationPool(t *testing.T) {
	databaseURL := integrationDatabaseURL(t)
	p, err := NewPool(databaseURL, config.DatabaseConfig{
		MaxConns: 2, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 10 * time.Second, QueryTimeout: time.Second,
	})
	if err != nil {
		t.Fatalf("NewPool() error = %v", err)
	}
	if err := p.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer func() { _ = p.Close(context.Background()) }()

	const key int64 = 0x495A454E43
	holder, err := acquirePoolTestConnection(p, context.Background())
	if err != nil {
		t.Fatalf("acquire test connection error = %v", err)
	}
	if err := holder.withRaw(func(raw *pgx.Conn) error {
		_, err := raw.Exec(context.Background(), "select pg_advisory_lock($1)", key)
		return err
	}); err != nil {
		holder.release()
		t.Fatalf("hold advisory lock: %v", err)
	}

	waiterContext, cancelWaiter := context.WithTimeout(context.Background(), time.Second)
	defer cancelWaiter()
	waiterDone := make(chan error, 1)
	go func() {
		waiterDone <- p.WithLock(waiterContext, key, func(context.Context) error { return nil })
	}()

	// Give the waiter time to reach the lock acquisition path. The held
	// connection below makes the legacy blocking implementation occupy the
	// second pool slot, while the try-lock implementation releases it.
	time.Sleep(50 * time.Millisecond)
	queryContext, cancelQuery := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancelQuery()
	var one int
	if err := p.QueryRow(queryContext, "select 1").Scan(&one); err != nil {
		holder.release()
		t.Fatalf("application query blocked by advisory waiter: %v", err)
	}
	if one != 1 {
		holder.release()
		t.Fatalf("application query result = %d, want 1", one)
	}
	if err := holder.withRaw(func(raw *pgx.Conn) error {
		_, err := raw.Exec(context.Background(), "select pg_advisory_unlock($1)", key)
		return err
	}); err != nil {
		holder.release()
		t.Fatalf("release held advisory lock: %v", err)
	}
	holder.release()
	select {
	case err := <-waiterDone:
		if err != nil {
			t.Fatalf("waiting advisory lock: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("advisory waiter did not finish after lock release")
	}
}

func acquirePoolTestConnection(p *Pool, ctx context.Context) (testConnection, error) {
	conn, err := p.checkout(ctx)
	return testConnection{p, conn}, err
}

type testConnection struct {
	pool *Pool
	conn *bun.Conn
}

func (c testConnection) release() { c.pool.release(c.conn) }

func (c testConnection) withRaw(fn func(*pgx.Conn) error) error {
	return c.conn.Raw(func(raw any) error { return fn(raw.(*stdlib.Conn).Conn()) })
}
