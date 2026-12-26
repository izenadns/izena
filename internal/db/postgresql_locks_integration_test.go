//go:build integration

package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/izenadns/izena/internal/locking"
)

func TestPoolCloseReclaimsPinnedSessionsAfterDeadline(t *testing.T) {
	p := postgresTestPool(t, 2, time.Second)
	conn, err := p.checkout(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer p.release(conn)
	tx, err := p.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	short, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	if err := p.Close(short); !errors.Is(err, ErrClosed) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close with active transaction: %v", err)
	}
	wait, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	if err := p.Close(wait); err != nil {
		t.Fatalf("failed to reclaim checked out session and transaction: %v", err)
	}
}

const ownsAdvisoryLock = "exists (select 1 from pg_locks where locktype = 'advisory' and granted and pid = pg_backend_pid())"

func TestWithAdvisoryLockPreservesCallbackResultWhenReleaseFails(t *testing.T) {
	p := postgresTestPool(t, 2, time.Second)
	ctx := t.Context()
	failure := errors.New("mutation failed")
	for _, expected := range []error{nil, failure} {
		err := p.Lock(ctx, func(lockContext context.Context) error {
			// Simulate loss of the dedicated connection at the end of the callback.
			lockConn := p.lockScope(lockContext).connection
			if lockConn == nil {
				t.Fatal("missing advisory lock connection")
			}
			discardConnection(lockConn)
			return expected
		})
		if err != expected { //nolint:errorlint // Cleanup must return the exact callback result.
			t.Errorf("callback result %v became %v", expected, err)
		}
	}

	// A canceled query can discard the SQL wrapper while pgx still owns
	// the session. Reacquiring on that session would incorrectly succeed.
	if err := p.Lock(ctx, func(ctx context.Context) error {
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		return p.execBound(canceled, "select 1")
	}); err == nil {
		t.Fatal("canceled query succeeded")
	}
	requirePeerCanLock(t)
}

func requirePeerCanLock(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	peer, err := pgx.Connect(ctx, PostgreSQLTestURL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = peer.Close(ctx) }()
	if _, err := peer.Exec(ctx, "SELECT pg_advisory_lock($1)", locking.MembershipMutationLockKey); err != nil {
		t.Fatalf("peer could not acquire advisory lock: %v", err)
	}
}

func TestBlockedAdmissionLeavesCapacityForOtherQueries(t *testing.T) {
	p := postgresTestPool(t, 4, 2*time.Second)
	if err := p.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tx, err := p.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// Two independent writers can wait on this uncommitted counter in the
	// four-connection test pool. The next contender must queue locally.
	const writers = 2
	bucket := sha256.Sum256([]byte(uuid.NewString()))
	pinned := WithTransaction(ctx, tx)
	if ok, _, err := p.TakeAuthenticationAdmission(pinned, bucket[:], 1); err != nil || !ok {
		t.Fatal("seed admission", err)
	}
	before := p.postgres.Stat().AcquireCount()
	done := make(chan error, writers)
	for range writers {
		go func() {
			ok, _, err := p.TakeAuthenticationAdmission(ctx, bucket[:], writers)
			if !ok && err == nil {
				err = errors.New("rolled-back counter consumed an attempt")
			}
			done <- err
		}()
	}
	for p.postgres.Stat().AcquireCount()-before < writers {
		select {
		case err := <-done:
			t.Fatalf("upsert did not wait for the pending counter: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	before = p.postgres.Stat().AcquireCount()
	wait, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	if ok, _, err := p.TakeAuthenticationAdmission(wait, bucket[:], 1); ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued request: allowed=%v, err=%v", ok, err)
	}
	// The transaction holding the row must still be able to make progress.
	if _, _, err := p.TakeAuthenticationAdmission(pinned, bucket[:], 1); err != nil {
		t.Fatal("transaction queued behind its own waiter", err)
	}
	if n := p.postgres.Stat().AcquireCount() - before; n != 0 {
		t.Fatalf("queued admission borrowed %d connections", n)
	}
	if err := p.Ping(ctx); err != nil {
		t.Fatal("readiness blocked by admission", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	for range writers {
		if err := <-done; err != nil {
			t.Fatal("waiting upsert failed", err)
		}
	}
	if err := p.execBound(ctx, "delete from authentication_admission where bucket = $1", bucket[:]); err != nil {
		t.Fatal(err)
	}
}

func TestMutationLockRestoresIdleTimeout(t *testing.T) {
	// Give every physical session a non-zero startup default. The lock owner
	// can be idle while the native stores work on their own connections.
	location, err := url.Parse(PostgreSQLTestURL(t))
	if err != nil {
		t.Fatal("invalid integration database URL")
	}
	options := location.Query()
	options.Set("idle_session_timeout", "45s")
	location.RawQuery = options.Encode()
	t.Setenv("IZENA_TEST_DATABASE_URL", location.String())
	p := postgresTestPool(t, 2, time.Second)
	const setting = "SELECT setting::int FROM pg_settings WHERE name = 'idle_session_timeout'"
	if err := p.Lock(t.Context(), func(ctx context.Context) error {
		var timeout int
		if err := p.scanBound(ctx, setting, nil, &timeout); err != nil || timeout != 0 {
			t.Fatalf("idle timeout on lock session = %d, error = %v", timeout, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		conn, err := p.checkout(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer p.release(conn)
		var timeout int
		if err := conn.Conn.QueryRowContext(t.Context(), setting).Scan(&timeout); err != nil || timeout != 45000 {
			t.Fatalf("idle timeout after release = %d, error = %v", timeout, err)
		}
	}
}

func TestLocalMutationWaitsBeforeCheckout(t *testing.T) {
	p := postgresTestPool(t, 2, 100*time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	err := p.Lock(ctx, func(context.Context) error {
		before := p.postgres.Stat().AcquireCount()
		wait, stop := context.WithTimeout(ctx, 100*time.Millisecond)
		defer stop()
		err := p.Lock(wait, func(context.Context) error { return errors.New("competing mutation ran") })
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("local contender: %v", err)
		}
		if n := p.postgres.Stat().AcquireCount() - before; n != 0 {
			t.Fatalf("local contender borrowed %d connections", n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Lock(ctx, func(context.Context) error { return nil }); err != nil {
		t.Fatalf("next local mutation: %v", err)
	}
}

func TestLocalWriterWaitsBeforeCheckout(t *testing.T) {
	p := postgresTestPool(t, 2, 100*time.Millisecond)
	slots := make(chan struct{}, 1)
	slots <- struct{}{}
	before := p.postgres.Stat().AcquireCount()
	// Waiting for local capacity uses the caller deadline, not the SQL timeout.
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	err := p.lock(ctx, lockRequest{shared: true, slots: slots}, func(context.Context) error { return errors.New("competing writer ran") })
	if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() == nil || p.postgres.Stat().AcquireCount() != before {
		t.Fatalf("writer did not wait for local capacity before checkout: %v", err)
	}
}

func TestLockKeepsQueriesOnOwningSession(t *testing.T) {
	p := postgresTestPool(t, 2, time.Second)
	check := func(ctx context.Context) {
		t.Helper()
		q, err := p.queries(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var locked bool
		if err := q.NewSelect().ColumnExpr(ownsAdvisoryLock).Scan(ctx, &locked); err != nil || !locked {
			t.Fatal("Bun query lost the mutation lock", err)
		}
		if err := p.scanBound(ctx, "select "+ownsAdvisoryLock, nil, &locked); err != nil || !locked {
			t.Fatal("bound query lost the mutation lock", err)
		}
	}
	wait, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	nestedErr := errors.New("nested mutation")
	err := p.Lock(wait, func(ctx context.Context) error {
		check(ctx)
		for _, finish := range []func(*Transaction, context.Context) error{(*Transaction).Commit, (*Transaction).Rollback} {
			tx, err := p.Begin(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback(ctx) }()
			check(WithTransaction(ctx, tx))
			if err := finish(tx, ctx); err != nil {
				return err
			}
			check(ctx)
		}
		return p.Lock(ctx, func(nested context.Context) error {
			if p.lockScope(nested) != p.lockScope(ctx) {
				t.Fatal("nested mutation changed the owning session")
			}
			check(nested)
			return nestedErr
		})
	})
	if !errors.Is(err, nestedErr) {
		t.Fatalf("nested mutation returned %v, want %v", err, nestedErr)
	}
}

func TestAdvisoryWaitersLeaveTheOtherPoolSlotAvailable(t *testing.T) {
	p := postgresTestPool(t, 2, time.Second)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	peer := postgresTestPool(t, 2, time.Second)
	// One session owns the lock. Once the waiter has tried the other
	// session, an unrelated query must still be able to borrow it.
	checkWaiter := func(p *Pool, before int64) {
		t.Helper()
		probe, stop := context.WithTimeout(ctx, time.Second)
		defer stop()
		for p.postgres.Stat().AcquireCount() == before {
			if probe.Err() != nil {
				t.Fatal("waiter did not reach PostgreSQL")
			}
			time.Sleep(time.Millisecond)
		}
		var acquired bool
		if err := p.scanBound(probe, "select pg_try_advisory_lock($1)", []any{locking.MembershipMutationLockKey}, &acquired); err != nil || acquired {
			t.Fatalf("peer could not query or lock was released early: acquired=%t, err=%v", acquired, err)
		}
	}

	done := make(chan error, 1)
	var tx *Transaction
	if err := p.Lock(ctx, func(context.Context) error {
		before := peer.postgres.Stat().AcquireCount()
		go func() {
			var err error
			tx, err = peer.BeginLocked(ctx)
			done <- err
		}()
		checkWaiter(peer, before)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := peer.Lock(WithTransaction(ctx, tx), func(locked context.Context) error {
		var owns bool
		if err := peer.scanBound(locked, "select "+ownsAdvisoryLock, nil, &owns); err != nil || !owns {
			t.Fatalf("transaction does not own the lock: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Returning from the nested callback must leave the transaction in control.
	before := p.postgres.Stat().AcquireCount()
	go func() { done <- p.Lock(ctx, func(context.Context) error { return nil }) }()
	checkWaiter(p, before)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("lock was not released at commit: %v", err)
	}
	requirePeerCanLock(t)
}

func TestBeginLockedRespectsQueryTimeoutWhenPoolIsExhausted(t *testing.T) {
	p := postgresTestPool(t, 1, 50*time.Millisecond)
	holder, err := p.checkout(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer p.release(holder)

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, err = p.BeginLocked(ctx); !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Fatalf("expected the query timeout before the caller deadline, got %v", err)
	}
}

func TestSessionActivityQueuesAndRespectsRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p := postgresTestPool(t, 4, 2*time.Second)
	if err := p.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	peer := postgresTestPool(t, 4, 2*time.Second)
	id := uuid.New()
	email := id.String() + "@example.test"
	user := UserRecord{ID: id, Email: email, NormalizedEmail: email, DisplayName: "Local operator", Status: "active", IdentityProvider: "local"}
	if _, err := p.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.DeleteUser(ctx, user.ID) }()
	randomHash := func() []byte {
		b := make([]byte, 32)
		rand.Read(b)
		return b
	}
	bind := func() SessionRecord {
		t.Helper()
		s := SessionRecord{UserID: user.ID, DexSessionID: uuid.NewString(),
			CSRFSecret: randomHash(), BrowserFlowHash: randomHash(), ExpiresAt: time.Now().Add(time.Hour)}
		if err := p.CreateSession(ctx, s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	active, other := bind(), bind()
	unexpected := func() error { return errors.New("competing renewal ran") }
	renew := func() error { return nil }

	t.Run("a canceled renewal holds only its own binding until Dex returns", func(t *testing.T) {
		request, cancelRequest := context.WithCancel(ctx)
		defer cancelRequest()
		err := p.LockSessionActivity(request, active.DexSessionID, func() error {
			cancelRequest() // Dex can still be writing after the request ends.
			bounded, end := context.WithTimeout(ctx, time.Second)
			defer end()
			for _, replica := range []*Pool{p, peer} {
				if err := replica.LockSessionActivity(bounded, other.DexSessionID, renew); err != nil {
					t.Fatalf("unrelated renewal blocked: %v", err)
				}
			}
			wait, stop := context.WithTimeout(ctx, 100*time.Millisecond)
			defer stop()
			if err := peer.LockSessionActivity(wait, active.DexSessionID, unexpected); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("concurrent renewal of the same session: %v", err)
			}
			short, finish := context.WithTimeout(ctx, 100*time.Millisecond)
			defer finish()
			if err := peer.LogoutBrowserFlow(short, active.BrowserFlowHash); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("active binding was not protected: %v", err)
			}
			return nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled renewal: %v", err)
		}
		if err := peer.LockSessionActivity(ctx, active.DexSessionID, renew); err != nil {
			t.Fatalf("binding still locked after return: %v", err)
		}
	})

	t.Run("stalled Dex write releases ordering but retains its own binding", func(t *testing.T) {
		stalled := postgresTestPool(t, 4, 400*time.Millisecond)
		err := stalled.LockSessionActivity(ctx, active.DexSessionID, func() error {
			// Normally two Dex writes must not overlap, even on different replicas.
			wait, stop := context.WithTimeout(ctx, 100*time.Millisecond)
			defer stop()
			if err := peer.LockSessionActivity(wait, other.DexSessionID, unexpected); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("unrelated renewal was not ordered: %v", err)
			}
			// Dex still has not returned, but the query budget must eventually
			// let the other session through without releasing our binding.
			bounded, end := context.WithTimeout(ctx, 1500*time.Millisecond)
			defer end()
			if err := peer.LockSessionActivity(bounded, other.DexSessionID, renew); err != nil {
				t.Fatalf("unrelated renewal remained blocked: %v", err)
			}
			short, finish := context.WithTimeout(ctx, 100*time.Millisecond)
			defer finish()
			if err := peer.LockSessionActivity(short, active.DexSessionID, unexpected); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("same binding renewed during a stalled write: %v", err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := peer.LockSessionActivity(ctx, active.DexSessionID, renew); err != nil {
			t.Fatalf("binding still locked after return: %v", err)
		}
	})

	t.Run("additional local writers wait before checking out connections", func(t *testing.T) {
		request, cancelRequest := context.WithCancel(ctx)
		defer cancelRequest()
		err := p.LockSessionActivity(request, active.DexSessionID, func() error {
			cancelRequest() // Both slots remain in use until their callbacks return.
			return p.LockSessionActivity(ctx, other.DexSessionID, func() error {
				before := p.postgres.Stat().AcquireCount()
				wait, stop := context.WithTimeout(ctx, 100*time.Millisecond)
				defer stop()
				if err := p.LockSessionActivity(wait, active.DexSessionID, unexpected); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("local contender: %v", err)
				}
				if p.postgres.Stat().AcquireCount() != before {
					t.Fatal("local activity contender checked out another connection")
				}
				return nil
			})
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled renewal: %v", err)
		}
	})
}
