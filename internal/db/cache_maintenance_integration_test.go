//go:build integration

package db_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/izenadns/izena/internal/db"
)

func TestCacheMaintenanceReservesOneSlotPerJob(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	pool := repository(t)
	name := "cache_" + uuid.NewString()
	workers := river.NewWorkers()
	const capacity = 128
	started := make(chan int, capacity)
	release := make(chan struct{})
	river.AddWorker(workers, river.WorkFunc(func(ctx context.Context, job *river.Job[referenceArgs]) error {
		started <- job.MaxAttempts
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}))
	var attempts atomic.Int32
	queue := db.NewJobQueue(pool, river.Config{
		Hooks: []rivertype.Hook{river.HookInsertBeginFunc(func(context.Context, *rivertype.JobInsertParams) error {
			attempts.Add(1)
			return nil
		})},
		Workers: workers, Queues: map[string]river.QueueConfig{name: {MaxWorkers: 1}},
		FetchCooldown: time.Millisecond,
	})
	args := referenceArgs{uuid.NewString()}
	submit := func(ctx context.Context) error {
		_, err := queue.SubmitCacheMaintenance(ctx, name, args)
		return err
	}
	if err := submit(ctx); !errors.Is(err, db.ErrInvalidLock) {
		t.Fatalf("submission before startup: %v", err)
	}
	if err := queue.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		if err := queue.Close(t.Context()); err != nil {
			t.Error(err)
		}
	}()
	if err := pool.InTransaction(ctx, submit); !errors.Is(err, db.ErrInvalidLock) {
		t.Fatalf("submission inside a transaction: %v", err)
	}
	if err := pool.Lock(ctx, submit); !errors.Is(err, db.ErrInvalidLock) {
		t.Fatalf("submission inside a lock: %v", err)
	}

	if ok, err := queue.SubmitCacheMaintenance(ctx, "invalid queue", args); err == nil || ok {
		t.Fatalf("invalid queue: accepted=%t err=%v", ok, err)
	}

	waitForJob := func() {
		t.Helper()
		select {
		case attempts := <-started:
			if attempts != 1 {
				t.Fatalf("maintenance max attempts = %d, want 1", attempts)
			}
		case <-ctx.Done():
			t.Fatal("accepted cache work did not start")
		}
	}
	accept := func(job referenceArgs) {
		t.Helper()
		if ok, err := queue.SubmitCacheMaintenance(ctx, name, job); err != nil || !ok {
			t.Fatalf("submit cache maintenance: accepted=%t err=%v", ok, err)
		}
	}

	// A running job occupies one slot. Its duplicate must succeed without
	// consuming a second slot.
	accept(args)
	waitForJob()
	accept(args)
	for range capacity - 1 {
		accept(referenceArgs{uuid.NewString()})
	}
	before := attempts.Load()
	rejected := referenceArgs{uuid.NewString()}
	if ok, err := queue.SubmitCacheMaintenance(ctx, name, rejected); err != nil || ok {
		t.Fatalf("full queue: accepted=%t err=%v", ok, err)
	}
	if attempts.Load() != before {
		t.Fatal("full queue attempted an insertion")
	}
	close(release)
	for range capacity - 1 {
		waitForJob()
	}
	// Drain flushes River's batched completions before the capacity check.
	if err := queue.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	accept(rejected)
	if attempts.Load() != before+1 {
		t.Fatal("recovered queue did not attempt exactly one insertion")
	}
}
