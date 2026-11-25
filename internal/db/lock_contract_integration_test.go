//go:build integration

package db_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
)

func TestLockContract(t *testing.T) {
	pool := startRepositoryPool(t, os.Getenv("IZENA_TEST_DATABASE_URL"))
	ctx := t.Context()
	t.Run("an ordinary transaction cannot acquire the mutation lock", func(t *testing.T) {
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := pool.Lock(db.WithTransaction(ctx, tx), func(context.Context) error { return nil }); !errors.Is(err, db.ErrInvalidLock) {
			t.Fatalf("acquiring the lock in an ordinary transaction returned %v", err)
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
			return tx.Rollback(held)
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
