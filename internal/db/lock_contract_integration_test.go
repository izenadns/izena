//go:build integration

package db_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/db"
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
		if err := pool.LockAdmission(txCtx, func(context.Context) error { return nil }); !errors.Is(err, db.ErrInvalidLock) {
			t.Fatalf("admitting a read in an ordinary transaction returned %v", err)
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
	t.Run("shared admission cannot upgrade to exclusive", func(t *testing.T) {
		if err := pool.LockAdmission(ctx, func(held context.Context) error {
			if err := pool.Lock(held, func(context.Context) error { return nil }); !errors.Is(err, db.ErrInvalidLock) {
				t.Fatalf("upgraded to exclusive: %v", err)
			}
			if _, err := pool.BeginLocked(held); !errors.Is(err, db.ErrInvalidLock) {
				t.Fatalf("upgraded in a transaction: %v", err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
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

func TestExclusiveWaiterPausesNewAdmissions(t *testing.T) {
	pool, peer := replicaPools(t)
	if pool == peer {
		t.Skip("requires independent replica pools")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	nop := func(context.Context) error { return nil }
	if err := pool.LockAdmission(ctx, func(context.Context) error {
		if err := peer.LockAdmission(ctx, nop); err != nil {
			return err
		}
		wait, stop := context.WithTimeout(ctx, 150*time.Millisecond)
		defer stop()
		if err := peer.Lock(wait, nop); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("exclusive operation ran alongside admission: %v", err)
		}
		probe, end := context.WithTimeout(ctx, 80*time.Millisecond)
		defer end()
		if err := peer.LockAdmission(probe, nop); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("new admission ignored exclusive priority: %v", err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := peer.LockAdmission(ctx, nop); err != nil {
		t.Fatalf("admission did not recover: %v", err)
	}
}
