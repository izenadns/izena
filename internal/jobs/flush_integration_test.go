//go:build integration

package jobs

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/requestcontext"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

type flushEndpoints struct {
	id      uuid.UUID
	members []uuid.UUID
	sends   chan uuid.UUID
	hold    chan struct{}
}

func (s *flushEndpoints) FlushMembers(ctx context.Context, id uuid.UUID, revision int64) ([]uuid.UUID, error) {
	if !requestcontext.IsBackgroundWork(ctx) || s.id != id || revision != 42 {
		return nil, errWork
	}
	return s.members, nil
}

func (s *flushEndpoints) FlushMember(ctx context.Context, id, member uuid.UUID, revision int64, apex string) error {
	if s.id != id || revision != 42 || apex != "private.example." || !slices.Contains(s.members, member) {
		return errWork
	}
	s.sends <- member
	if member == s.members[0] && s.hold != nil {
		select {
		case <-s.hold:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (s *flushEndpoints) expect(t *testing.T, want uuid.UUID) {
	t.Helper()
	select {
	case got := <-s.sends:
		if got != want {
			t.Fatalf("flushed %v, want %v", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("missing cache call")
	}
}

func TestFlushBatchesAcrossExecutors(t *testing.T) {
	databaseURL, engine := db.TestDatabase(t)
	count := 1
	if engine == connection.PostgreSQL {
		count = 3
	}
	provider := "test-" + uuid.NewString()
	service := &flushEndpoints{id: uuid.New(), members: []uuid.UUID{uuid.New(), uuid.New()}, sends: make(chan uuid.UUID, 12), hold: make(chan struct{})}
	key := jobKey(t)
	var attempts, jobs atomic.Int32
	var fail atomic.Bool
	fail.Store(true)
	var executors []*Queue
	var clock *db.Pool
	for range count {
		pool := dbtest.Open(t, databaseURL, 2)
		clock = pool
		sender := &Queue{key: key}
		workers := river.NewWorkers()
		river.AddWorker(workers, &flushWorker{pool: pool, key: key, servers: service, actionTimeout: 8 * time.Second})
		hook := river.HookInsertBeginFunc(func(_ context.Context, _ *rivertype.JobInsertParams) error {
			attempts.Add(1)
			if fail.Swap(false) {
				return errors.New("roll back this insertion")
			}
			return nil
		})
		tracker := river.WorkerMiddlewareFunc(func(ctx context.Context, _ *rivertype.JobRow, next func(context.Context) error) error {
			jobs.Add(1)
			return next(ctx)
		})
		sender.JobQueue = db.NewJobQueue(pool, river.Config{
			Workers: workers, Queues: map[string]river.QueueConfig{queueName("flush", provider): {MaxWorkers: 1}},
			Hooks: []rivertype.Hook{hook}, Middleware: []rivertype.Middleware{tracker},
		})
		if err := sender.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer func() { _ = sender.Close(t.Context()) }()
		executors = append(executors, sender)
	}
	first := executors[0]
	completed, err := clock.DatabaseTime(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	submit := func(w *Queue, stamp time.Time) {
		w.EnqueueFlush(t.Context(), provider, service.id, 42, "private.example.", stamp)
	}
	submit(first, completed) // forced rollback
	var burst sync.WaitGroup
	for i := range 100 {
		burst.Go(func() { submit(executors[i%count], completed) })
	}
	burst.Wait()
	if got := int(attempts.Load()); got != count+1 {
		t.Fatalf("100 completions + rollback: attempts=%d, want %d", got, count+1)
	}
	service.expect(t, service.members[0])
	now, err := clock.DatabaseTime(t.Context())
	if err != nil || now.Before(completed.Truncate(flushInterval).Add(flushInterval)) {
		t.Fatal("flushed before the database interval ended")
	}
	// Losing the local set can add a submission, never another River job.
	restarted := &Queue{key: key, JobQueue: first.JobQueue}
	submit(restarted, completed)
	if got := int(attempts.Load()); got != count+2 {
		t.Fatalf("restart insertion attempts=%d", got)
	}
	submit(first, now)
	// A delayed submission for the old window cannot displace the new one.
	submit(first, completed)
	submit(first, now)
	close(service.hold)
	remaining := []uuid.UUID{service.members[1], service.members[0], service.members[1]}
	for range 3 {
		select {
		case id := <-service.sends:
			i := slices.Index(remaining, id)
			if i < 0 {
				t.Fatal("unexpected member or duplicate cache work")
			}
			remaining = slices.Delete(remaining, i, i+1)
		case <-time.After(5 * time.Second):
			t.Fatal("missing follow-up job")
		}
	}
	if jobs.Load() != 2 || int(attempts.Load()) != count+4 {
		t.Fatalf("executors=%d attempts=%d jobs=%d", count, attempts.Load(), jobs.Load())
	}
}

func TestFlushDeadlineAndRevision(t *testing.T) {
	pool, key := dbtest.Open(t, db.TestDatabaseURL(t), 2), jobKey(t)
	service := &flushEndpoints{id: uuid.New(), members: []uuid.UUID{uuid.New(), uuid.New()}, sends: make(chan uuid.UUID, 4), hold: make(chan struct{})}
	worker := &flushWorker{pool: pool, key: key, servers: service, actionTimeout: time.Second}
	scope := flushScope{Provider: "test", Apex: "private.example."}
	work := func(age time.Duration, revision int64) error {
		now, err := pool.DatabaseTime(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		args, err := scope.seal(key, service.id, revision, now.Add(-age))
		if err != nil {
			t.Fatal(err)
		}
		return worker.Work(t.Context(), &river.Job[flushArgs]{
			JobRow: &rivertype.JobRow{Queue: queueName("flush", scope.Provider)}, Args: args,
		})
	}
	if err := work(2*time.Second, 42); err != nil {
		t.Fatal(err)
	}
	if err := work(flushInterval, 41); err == nil || len(service.sends) > 0 {
		t.Fatal("expired or superseded job contacted an endpoint")
	}
	if err := work(0, 42); err != nil {
		t.Fatal(err)
	}
	service.expect(t, service.members[0])
	service.expect(t, service.members[1])
}

func TestFlushBacklogIncludesRunningAndRecovers(t *testing.T) {
	pool, key := dbtest.Open(t, db.TestDatabaseURL(t), 2), jobKey(t)
	provider, id := "test-"+uuid.NewString(), uuid.New()
	service := &flushEndpoints{id: id, members: []uuid.UUID{uuid.New(), uuid.New()}, sends: make(chan uuid.UUID, 4), hold: make(chan struct{})}
	sender := &Queue{key: key}
	workers := river.NewWorkers()
	river.AddWorker(workers, &flushWorker{pool: pool, key: key, servers: service, actionTimeout: 30 * time.Second})
	// Hold the first real call. The rest of the jobs are test-only queue
	// load and can be acknowledged as soon as the first one finishes.
	var processed atomic.Int32
	drained := make(chan struct{})
	release := river.WorkerMiddlewareFunc(func(ctx context.Context, _ *rivertype.JobRow, next func(context.Context) error) error {
		switch processed.Add(1) {
		case 1:
			return next(ctx)
		case 128:
			close(drained)
		}
		return nil
	})
	var attempts atomic.Int32
	insert := river.HookInsertBeginFunc(func(context.Context, *rivertype.JobInsertParams) error {
		attempts.Add(1)
		return nil
	})
	queue := queueName("flush", provider)
	sender.JobQueue = db.NewJobQueue(pool, river.Config{
		Workers: workers, Queues: map[string]river.QueueConfig{queue: {MaxWorkers: 1}},
		FetchCooldown: time.Millisecond, Middleware: []rivertype.Middleware{release}, Hooks: []rivertype.Hook{insert},
	})
	if err := sender.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sender.Close(t.Context()) }()
	now, err := pool.DatabaseTime(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	sender.EnqueueFlush(t.Context(), provider, id, 42, "private.example.", now)
	service.expect(t, service.members[0])
	submit := func(i int) bool {
		before := attempts.Load()
		sender.EnqueueFlush(t.Context(), provider, id, 42, fmt.Sprintf("zone-%d.example.", i), now)
		return attempts.Load() == before+1
	}
	for i := 1; i < 128; i++ {
		if !submit(i) {
			t.Fatalf("capacity exhausted after %d jobs", i)
		}
	}
	if submit(128) {
		t.Fatal("running job did not count against the budget")
	}
	close(service.hold)
	select {
	case <-drained:
	case <-time.After(15 * time.Second):
		t.Fatal("queue did not recover")
	}
	// Middleware runs before River commits its batched completion updates.
	// Drain the consumer so the next submission observes the freed capacity.
	if err := sender.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !submit(128) {
		t.Fatal("drop suppressed a later submission")
	}
}
