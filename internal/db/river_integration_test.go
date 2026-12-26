//go:build integration

package db_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/uptrace/bun"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
)

func TestMigrationRollsBackWhenHistoryWriteFails(t *testing.T) {
	p, q := emptyMigrationSchema(t)
	ctx := t.Context()
	// A trigger can suppress an insert without returning a PostgreSQL error.
	if _, err := q.ExecContext(ctx, `create function skip_marker() returns trigger language plpgsql as $$
		begin return null; end $$;
		create trigger interrupt_history before insert on bun_migrations
		for each row when (new.name = '0002') execute function skip_marker()`); err != nil {
		t.Fatal(err)
	}
	assertRollback := func() {
		t.Helper()
		if err := p.Migrate(ctx); !errors.Is(err, db.ErrMigration) {
			t.Fatalf("expected migration failure: %v", err)
		}
		var consistent bool
		if err := q.QueryRowContext(ctx, `select
			to_regclass('system_state') is not null and to_regclass('users') is null
			and (select count(*) = 1 and min(name) = '0001' from bun_migrations)`).Scan(&consistent); err != nil || !consistent {
			t.Fatalf("schema and history diverged: %v", err)
		}
	}
	assertRollback()
	// A different revision name must also abort the whole transaction.
	if _, err := q.ExecContext(ctx, `create or replace function skip_marker() returns trigger language plpgsql as $$
		begin new.name := '9999'; return new; end $$`); err != nil {
		t.Fatal(err)
	}
	assertRollback()
	if _, err := q.ExecContext(ctx, "drop trigger interrupt_history on bun_migrations"); err != nil {
		t.Fatal(err)
	}
	if err := p.Migrate(ctx); err != nil {
		t.Fatal("retry after failed marker", err)
	}
	var applied bool
	if err := q.QueryRowContext(ctx, `select to_regclass('users') is not null
		and (select count(*) = 1 from bun_migrations where name = '0002')`).Scan(&applied); err != nil || !applied {
		t.Fatal("retry did not apply the schema and record revision 0002 exactly once", err)
	}
	if _, err := q.ExecContext(ctx, "INSERT INTO bun_migrations(name, group_id, migrated_at) VALUES ('9999', 99, CURRENT_TIMESTAMP)"); err != nil {
		t.Fatal(err)
	}
	if err := p.Migrate(ctx); !errors.Is(err, db.ErrFutureSchema) {
		t.Fatalf("unexpected result with newer application schema: %v", err)
	}
}

func TestMigrationSessionOwnsLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	pool := dbtest.Open(t, db.PostgreSQLTestURL(t), 4)
	for _, table := range []string{"bun_migrations", "river_migration"} {
		t.Run(table, func(t *testing.T) {
			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, "LOCK TABLE ? IN ACCESS EXCLUSIVE MODE", bun.Ident(table)); err != nil {
				t.Fatal(err)
			}

			done := make(chan error, 1)
			go func() { done <- pool.Migrate(ctx) }()
			if err := waitForBlockedPeer(ctx, tx); err != nil {
				t.Fatal(err)
			}
			var ownsLock bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory'
        AND granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&ownsLock); err != nil || !ownsLock {
				t.Errorf("migration backend does not own its lock: %v", err)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRiverUsesApplicationSchema(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Open(t, db.PostgreSQLTestURL(t), 4)
	if err := pool.Migrate(ctx); err != nil {
		t.Fatalf("repeat startup: %v", err)
	}
	var ready bool
	query := "SELECT current_schema() = 'izena_app' AND to_regclass('izena_app.river_job') IS NOT NULL AND to_regclass('public.river_job') IS NULL"
	if err := pool.QueryRow(ctx, query).Scan(&ready); err != nil || !ready {
		t.Fatalf("River job table missing from application schema after startup: ready=%t err=%v", ready, err)
	}
}

type referenceArgs struct {
	Key string `json:"key"`
}

func (referenceArgs) Kind() string { return "test_state_reference" }

type referenceWorker struct {
	river.WorkerDefaults[referenceArgs]
	pool *db.Pool
	seen chan string
}

func (w *referenceWorker) Work(ctx context.Context, job *river.Job[referenceArgs]) error {
	state, err := w.pool.LoadStates(ctx, job.Args.Key)
	if err != nil {
		return errors.New("state query failed")
	}
	select {
	case w.seen <- string(state[job.Args.Key]):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestRiverRejectsNewerMigrations(t *testing.T) {
	p := repository(t)
	q := p.SQLDB(t)
	ctx := t.Context()
	if _, err := q.ExecContext(ctx, "insert into river_migration (line,version) values ('main',9999)"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = q.ExecContext(ctx, "delete from river_migration where version=9999") }()
	if err := p.Migrate(ctx); !errors.Is(err, db.ErrMigration) {
		t.Fatalf("unknown River migration: %v", err)
	}
}

// River's startup ping uses the underlying SQL pool directly. Occupying all
// slots must not turn its synchronous initial check into an unbounded wait.
func TestRiverStartupDeadlineWithExhaustedPool(t *testing.T) {
	ctx := t.Context()
	pool, err := db.NewPool(db.TestDatabaseURL(t), config.DatabaseConfig{
		MaxConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: time.Second, QueryTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Close(ctx) }()
	sqlDB := pool.SQLDB(t)
	sqlDB.SetMaxOpenConns(1)
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	workers := river.NewWorkers()
	river.AddWorker(workers, &referenceWorker{pool: pool})
	queue := db.NewJobQueue(pool, river.Config{Workers: workers, Queues: map[string]river.QueueConfig{"test": {MaxWorkers: 1}}})
	// Only the startup budget should expire before the caller or query timeout.
	outer, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := queue.Start(outer); !errors.Is(err, db.ErrStartup) || !errors.Is(err, context.DeadlineExceeded) || outer.Err() != nil {
		t.Errorf("worker startup did not respect its own budget: %v", err)
	}
	if err := queue.Close(outer); err != nil {
		t.Fatalf("close after failed startup: %v", err)
	}
}

func TestRiverEnqueueUsesApplicationTransaction(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	pool := repository(t)
	queueName := "test_" + uuid.NewString()
	workers := river.NewWorkers()
	seen := make(chan string, 2)
	river.AddWorker(workers, &referenceWorker{pool: pool, seen: seen})
	queue := db.NewJobQueue(pool, river.Config{Workers: workers, Queues: map[string]river.QueueConfig{queueName: {MaxWorkers: 1}}})
	if err := queue.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := queue.Close(ctx); err != nil {
			t.Error(err)
		}
	}()
	opts := river.InsertOpts{Queue: queueName, MaxAttempts: 1}
	if _, err := queue.Insert(ctx, referenceArgs{}, opts); !errors.Is(err, db.ErrInvalidLock) {
		t.Fatalf("unguarded enqueue: %v", err)
	}
	for _, commit := range []bool{false, true} {
		tx, err := pool.BeginLocked(ctx)
		if err != nil {
			t.Fatal(err)
		}
		txContext := db.WithTransaction(ctx, tx)
		key := uuid.NewString()
		if err := pool.SaveState(txContext, key, []byte(key)); err != nil {
			t.Fatal(err)
		}
		id, err := queue.Insert(txContext, referenceArgs{key}, opts)
		if err != nil {
			t.Fatal(err)
		}
		if waiting, err := queue.Waiting(txContext, id); err != nil || !waiting {
			t.Fatalf("new job missing from its own transaction: waiting=%t, err=%v", waiting, err)
		}
		if !commit {
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		select {
		case value := <-seen:
			if value != key {
				t.Fatal("worker observed uncommitted state")
			}
		case <-ctx.Done():
			t.Fatal("committed job not processed")
		}
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT COUNT(*) FROM river_job WHERE queue = ?", queueName).Scan(&n); err != nil || n != 1 {
		t.Fatalf("expected one job, got %d: %v", n, err)
	}
}

func TestRiverDrainCancelsAndJoinsActiveWork(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	p := repository(t)
	started, finished := make(chan struct{}), make(chan error, 1)
	workers := river.NewWorkers()
	var queue *db.JobQueue
	river.AddWorker(workers, river.WorkFunc(func(parent context.Context, _ *river.Job[referenceArgs]) error {
		work, stop := queue.UntilDrain(parent)
		defer stop()
		close(started)
		<-work.Done()
		finished <- parent.Err()
		return work.Err()
	}))
	name := "drain_" + uuid.NewString()
	queue = db.NewJobQueue(p, river.Config{Workers: workers, Queues: map[string]river.QueueConfig{name: {MaxWorkers: 1}}})
	if err := queue.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = queue.Close(ctx) }()
	if err := p.InTransaction(ctx, func(tx context.Context) error {
		_, err := queue.Insert(tx, referenceArgs{Key: uuid.NewString()}, river.InsertOpts{Queue: name, MaxAttempts: 1})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("job was not claimed")
	}
	drain, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	if err := queue.Drain(drain); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("drain canceled the underlying River worker: %v", err)
		}
	default:
		t.Fatal("drain returned with an active job")
	}
}
