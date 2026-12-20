//go:build integration

package db_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/riverqueue/river"
)

func TestAuditIndexesMatchFilters(t *testing.T) {
	ctx := t.Context()
	dsn := os.Getenv("IZENA_TEST_DATABASE_URL")
	pool := dbtest.Open(t, dsn, 4)
	location, err := connection.ParseURL(dsn)
	if err != nil {
		t.Fatal(err)
	}
	query := "SELECT sql FROM sqlite_schema WHERE type = 'index' AND tbl_name = 'audit_events' AND name = ?"
	if location.Engine == connection.PostgreSQL {
		query = "SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND tablename = 'audit_events' AND indexname = ?"
	}
	for name, columns := range map[string]string{
		"audit_events_created_idx":       "(created_at desc, id desc)",
		"audit_events_census_counts_idx": "(environment_id, action, resource_type, status)",
		"audit_events_scope_created_idx": "(environment_id, server_id, zone_id, created_at desc, id desc)",
	} {
		var definition string
		if err := pool.QueryRow(ctx, query, name).Scan(&definition); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.HasSuffix(strings.ToLower(definition), columns) {
			t.Errorf("unexpected definition for %s: %s", name, definition)
		}
	}
}

func TestCoordinationMigrationCanResumeAfterSchemaCommit(t *testing.T) {
	ctx := t.Context()
	dsn := os.Getenv("IZENA_TEST_DATABASE_URL")
	pool := dbtest.Open(t, dsn, 4)
	location, err := connection.ParseURL(dsn)
	if err != nil {
		t.Fatal(err)
	}
	dir := "sqlite"
	if location.Engine == connection.PostgreSQL {
		dir = "postgresql"
	}
	revision, err := os.ReadFile(filepath.Join("migrations", dir, "0009_dns_coordination.tx.up.sql"))
	if err != nil {
		t.Fatal(err)
	}
	row := registerForWork(t, pool, "upgrade", uuid.NewString())
	tx, err := pool.SQLDB(t).BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	// A pre-upgrade registration has no work records. Bun can commit the
	// script and then lose the acknowledgement before marking it applied.
	if _, err := tx.ExecContext(ctx, "DELETE FROM server_work WHERE server_id = $1", row.ID); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := tx.ExecContext(ctx, string(revision)); err != nil {
			t.Fatal(err)
		}
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM server_work WHERE server_id = $1 AND due_at = 0 AND generation = 1", row.ID).Scan(&count); err != nil || count != 2 {
			t.Fatalf("backfilled %d schedules: %v", count, err)
		}
	}
}

func TestRiverUsesApplicationSchema(t *testing.T) {
	ctx := t.Context()
	dsn := os.Getenv("IZENA_TEST_DATABASE_URL")
	pool := dbtest.Open(t, dsn, 4)
	if err := pool.Migrate(ctx); err != nil {
		t.Fatalf("repeat startup: %v", err)
	}
	location, err := connection.ParseURL(dsn)
	if err != nil {
		t.Fatal(err)
	}
	var ready bool
	query := "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'river_job')"
	if location.Engine == connection.PostgreSQL {
		query = "SELECT current_schema() = 'izena' AND to_regclass('izena.river_job') IS NOT NULL AND to_regclass('public.river_job') IS NULL"
	}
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

func TestRiverEnqueueUsesApplicationTransaction(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	pool := dbtest.Open(t, os.Getenv("IZENA_TEST_DATABASE_URL"), 4)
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
		if _, err := queue.Insert(txContext, referenceArgs{key}, opts); err != nil {
			t.Fatal(err)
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
