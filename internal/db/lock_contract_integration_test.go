//go:build integration

package db_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/db"
)

func TestLockContract(t *testing.T) {
	pool := startRepositoryPool(t, os.Getenv("IZENA_TEST_DATABASE_URL"))
	ctx := t.Context()
	const first, other int64 = 17, 18
	t.Run("distinct keys proceed independently", func(t *testing.T) {
		err := pool.WithLock(ctx, first, func(context.Context) error {
			wait, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			return pool.WithLock(wait, other, func(context.Context) error { return nil })
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	t.Run("nested callbacks can reacquire the same key", func(t *testing.T) {
		wait, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if err := pool.WithLock(wait, first, func(held context.Context) error {
			return pool.WithLock(held, first, func(context.Context) error { return nil })
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a callback can begin a transaction with its held key", func(t *testing.T) {
		wait, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if err := pool.WithLock(wait, first, func(held context.Context) error {
			tx, err := pool.BeginLocked(held, first)
			if err != nil {
				return err
			}
			return tx.Rollback(held)
		}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("transaction reenters its lock until rollback", func(t *testing.T) {
		tx, err := pool.BeginLocked(ctx, first)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
		txContext := db.WithTransaction(ctx, tx)
		if err := pool.WithLock(txContext, first, func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if err := pool.WithLock(txContext, other, func(context.Context) error { return nil }); !errors.Is(err, db.ErrInvalidLock) {
			t.Fatalf("acquiring a new lock in the transaction returned %v", err)
		}
		wait, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		if err := pool.WithLock(wait, first, func(context.Context) error { return nil }); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("waiting for transaction lock returned %v", err)
		}
		if err := tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if err := pool.WithLock(ctx, first, func(context.Context) error { return nil }); err != nil {
			t.Fatal(err)
		}
	})
}
