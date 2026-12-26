//go:build integration

package db_test

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestProviderAdmissionShared(t *testing.T) {
	first, second := replicaPools(t)
	if first != second {
		t.Run("delayed debit", func(t *testing.T) {
			ctx := t.Context()
			key := uuid.NewString()
			tx, err := first.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, "INSERT INTO provider_admission (bucket) VALUES (?)", key); err != nil {
				_ = tx.Rollback(ctx)
				t.Fatal(err)
			}
			// A debit waiting on the uncommitted row must start its debt at release.
			done := make(chan error, 1)
			go func() {
				time.Sleep(350 * time.Millisecond)
				done <- tx.Commit(ctx)
			}()
			const interval = 250 * time.Millisecond
			wait, _, err := second.AdmitProvider(ctx, key, interval, 1)
			if commitErr := <-done; commitErr != nil || err != nil || wait != 0 {
				t.Fatalf("first debit: %v, %v, commit %v", wait, err, commitErr)
			}
			if wait, _, err := first.AdmitProvider(ctx, key, interval, 1); err != nil || wait <= 0 {
				t.Fatalf("missing refill after contention: %v, %v", wait, err)
			}
		})
	}
	key := uuid.NewString()
	var accepted atomic.Int32
	var wg sync.WaitGroup
	ctx := t.Context()
	for i := range 16 {
		pool := []*db.Pool{first, second}[i%2]
		wg.Go(func() {
			wait, blocked, err := pool.AdmitProvider(ctx, key, 10*time.Second, 4)
			if err != nil || blocked {
				t.Errorf("admission: %v, blocked=%t", err, blocked)
			} else if wait == 0 {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if accepted.Load() != 4 {
		t.Fatalf("shared burst = %d", accepted.Load())
	}
	now, err := first.DatabaseTime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if delay, err := first.BlockProvider(ctx, key, 0, now.Add(time.Minute)); err != nil || delay < 50*time.Second || delay > time.Minute {
		t.Fatalf("absolute cooldown = %v, %v", delay, err)
	}
	if delay, err := second.BlockProvider(ctx, key, time.Second, time.Time{}); err != nil || delay < 50*time.Second {
		t.Fatalf("shortened cooldown = %v, %v", delay, err)
	}
	wait, blocked, err := second.AdmitProvider(ctx, key, 10*time.Second, 4)
	if err != nil || !blocked || wait < 50*time.Second {
		t.Fatalf("cooldown %v %v %v", wait, blocked, err)
	}
	if wait, _, err := second.AdmitProvider(ctx, key+"other", time.Second, 1); err != nil || wait != 0 {
		t.Fatalf("unrelated origin %v %v", wait, err)
	}
	if _, err := first.Exec(ctx, "UPDATE provider_admission SET next_at = ? WHERE bucket = ?", now.Add(-2*time.Hour).UnixMicro(), key+"other"); err != nil {
		t.Fatal(err)
	}
	if err := second.ExpireProviderBudgets(ctx); err != nil {
		t.Fatal(err)
	}
	var remaining string
	var count int
	if err := first.QueryRow(ctx, "SELECT count(*), min(bucket) FROM provider_admission WHERE bucket IN (?, ?)", key, key+"other").Scan(&count, &remaining); err != nil || count != 1 || remaining != key {
		t.Fatalf("remaining budgets = %d, %q, %v", count, remaining, err)
	}
}
