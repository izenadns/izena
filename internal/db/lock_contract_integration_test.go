//go:build integration

package db_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/locking"
)

func TestLockContract(t *testing.T) {
	pool := repository(t)
	ctx := t.Context()
	t.Run("an ordinary transaction cannot acquire the mutation lock", func(t *testing.T) {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		txCtx := db.WithTransaction(ctx, tx)
		if err := pool.Lock(txCtx, func(context.Context) error { return nil }); !errors.Is(err, db.ErrInvalidLock) {
			t.Fatalf("acquiring the lock in an ordinary transaction returned %v", err)
		}
		if err := pool.LockDNSAdmission(txCtx, func(context.Context) error { return nil }); !errors.Is(err, db.ErrInvalidLock) {
			t.Fatalf("admitting DNS work in an ordinary transaction returned %v", err)
		}
		if nested, err := pool.Begin(txCtx); !errors.Is(err, db.ErrInvalidLock) {
			if nested != nil {
				_ = nested.Rollback(ctx)
			}
			t.Fatalf("starting an independent transaction within a transaction returned %v", err)
		}
		if _, err := pool.BeginLocked(txCtx); !errors.Is(err, db.ErrInvalidLock) {
			t.Fatalf("acquiring an exclusive transaction inside an ordinary one returned %v", err)
		}
	})
	t.Run("nested callbacks can reenter the lock", func(t *testing.T) {
		wait, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if err := pool.Lock(wait, func(held context.Context) error {
			if !locking.MutationLockHeld(held) {
				t.Error("lock callback has no mutation lock marker")
			}
			return pool.Lock(held, func(context.Context) error { return nil })
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a callback can begin a locked transaction", func(t *testing.T) {
		wait, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if err := pool.Lock(wait, func(held context.Context) error {
			tx, err := pool.BeginLocked(held)
			if err != nil {
				return err
			}
			if err := tx.Rollback(held); err != nil {
				return err
			}
			txCtx := db.WithTransaction(held, tx)
			if err := pool.Lock(txCtx, func(context.Context) error {
				t.Fatal("ran a callback using the completed transaction")
				return nil
			}); !errors.Is(err, db.ErrClosed) {
				t.Fatalf("reentering a rolled-back transaction under an outer lock returned %v", err)
			}
			return pool.Lock(held, func(context.Context) error { return nil })
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("transaction reenters its lock until rollback", func(t *testing.T) {
		tx, err := pool.BeginLocked(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
		txContext := db.WithTransaction(ctx, tx)
		if err := pool.Lock(txContext, func(held context.Context) error {
			if !locking.MutationLockHeld(held) {
				t.Error("locked transaction callback has no mutation lock marker")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		wait, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		if err := pool.Lock(wait, func(context.Context) error { return nil }); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waiting for transaction lock returned %v", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if err := pool.Lock(txContext, func(context.Context) error { return nil }); !errors.Is(err, db.ErrClosed) {
			t.Fatalf("reentering the lock after rollback returned %v", err)
		}
		if err := pool.Lock(ctx, func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
	})
}

func TestDNSTargetLocks(t *testing.T) {
	url, engine := db.TestDatabase(t)
	p := dbtest.Open(t, url, 4)
	first := registerForWork(t, p, "test", "one")
	other := registerForWork(t, p, "test", "two")
	alias := registerForWork(t, p, "test", "one")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	nop := func(context.Context) error { return nil }
	if engine == connection.SQLite {
		err := p.LockDNS(ctx, first.ID, "red", func(context.Context) error {
			wait, stop := context.WithTimeout(ctx, 80*time.Millisecond)
			defer stop()
			return p.LockDNS(wait, other.ID, "red", nop)
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("SQLite allowed a second writer: %v", err)
		}
		return
	}
	peer := dbtest.Open(t, url, 4)
	if err := p.LockDNS(ctx, first.ID, "red", func(held context.Context) error {
		if !locking.MutationLockHeld(held) {
			t.Fatal("no mutation slot reserved")
		}
		if err := p.LockDNS(held, first.ID, "red", nop); err != nil {
			t.Fatal(err)
		}
		if err := p.LockDNS(held, other.ID, "red", nop); !errors.Is(err, db.ErrInvalidLock) {
			t.Fatalf("switched targets: %v", err)
		}
		if err := p.Lock(held, nop); !errors.Is(err, db.ErrInvalidLock) {
			t.Fatalf("upgraded to exclusive: %v", err)
		}
		if _, err := p.BeginLocked(held); !errors.Is(err, db.ErrInvalidLock) {
			t.Fatalf("upgraded in a transaction: %v", err)
		}
		if err := peer.LockDNS(ctx, other.ID, "red", nop); err != nil {
			t.Fatalf("independent target blocked: %v", err)
		}
		if err := peer.LockDNS(ctx, alias.ID, "blue", nop); err != nil {
			t.Fatalf("independent zone on same store blocked: %v", err)
		}
		wait, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		done := make(chan error, 1)
		go func() {
			done <- peer.LockDNS(wait, alias.ID, "red", nop)
		}()
		select {
		case err := <-done:
			t.Fatalf("same target in another environment did not wait: %v", err)
		case <-time.After(120 * time.Millisecond):
		}
		stop()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled request waited for the zone lock: %v", err)
		}
		// An exclusive waiter should stop new writes while this one drains.
		wait, stop = context.WithTimeout(ctx, 100*time.Millisecond)
		defer stop()
		if err := peer.Lock(wait, nop); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("exclusive operation ran alongside DNS: %v", err)
		}
		wait, stop = context.WithTimeout(ctx, 60*time.Millisecond)
		defer stop()
		if err := peer.LockDNS(wait, other.ID, "red", nop); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("new write ignored exclusive priority: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := peer.LockDNS(ctx, alias.ID, "red", nop); err != nil {
		t.Fatalf("cancelled waiter or finished writer left a lock behind: %v", err)
	}
}
