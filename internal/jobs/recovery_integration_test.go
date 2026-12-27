//go:build integration

package jobs

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/server"
)

type interruptedInventory struct {
	*testProvider
}

func (interruptedInventory) ReadServerInventory(context.Context, db.ServerRecord, server.InventoryProgress) (server.ServerInventory, error) {
	// Leave a claimed River job, an unexpired work lease and no report.
	// An orderly shutdown would exercise a different recovery path.
	os.Exit(23)
	return server.ServerInventory{}, nil
}

func TestScheduledWorkAfterWorkerExit(t *testing.T) {
	const child = "IZENA_TEST_EXIT_AT_INVENTORY"
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	if value := os.Getenv(child); value != "" {
		id := uuid.MustParse(value)
		pool := dbtest.Open(t, db.TestDatabaseURL(t), 2)
		now, err := pool.DatabaseTime(ctx)
		if err != nil {
			t.Fatal(err)
		}
		env, err := pool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: uuid.New(), Name: uuid.NewString(), CreatedAt: now, UpdatedAt: now})
		if err != nil {
			t.Fatal(err)
		}
		record, err := pool.CreateServer(ctx, db.ServerRecord{ID: id, EnvironmentID: env.ID, Name: "primary", ProviderID: "test-" + value,
			TargetKey: "host", CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now})
		if err != nil {
			t.Fatal(err)
		}
		queue := NewDNS(pool, interruptedInventory{&testProvider{t: t}}, census.NewReports(pool, jobKey(t)), Config{Providers: []string{record.ProviderID}, HealthTimeout: time.Second})
		if err := queue.Start(ctx); err != nil {
			t.Fatal(err)
		}
		<-ctx.Done()
		t.Fatal("worker never started inventory")
	}

	id := uuid.New()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(ctx, executable, "-test.run=^TestScheduledWorkAfterWorkerExit$") //nolint:gosec // Re-exec only this test binary with a literal test name.
	command.Env = append(os.Environ(), child+"="+id.String())
	var exit *exec.ExitError
	if err := command.Run(); !errors.As(err, &exit) || exit.ExitCode() != 23 {
		t.Fatalf("worker did not exit inside the provider walk: %v", err)
	}

	// Reopen only after exit. Even this failure test runs one process per
	// SQLite directory. On PostgreSQL the new client must also win election.
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 2)
	record, err := pool.ServerByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.DeleteEnvironment(t.Context(), record.EnvironmentID) }()
	defer func() { _ = pool.DeleteServer(t.Context(), record.EnvironmentID, record.ID) }()
	before, err := pool.ReadInventory(ctx, record.EnvironmentID, nil, 0)
	if err != nil || len(before.Servers) != 1 || before.Servers[0].JobID != 0 {
		t.Fatalf("unexpected publication after worker exit: %v", err)
	}
	service := &testProvider{t: t}
	queue := NewDNS(pool, service, census.NewReports(pool, jobKey(t)), Config{Providers: []string{record.ProviderID}, HealthTimeout: time.Second})
	if err := queue.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := queue.Close(ctx); err != nil {
			t.Error(err)
		}
	}()
	for ctx.Err() == nil {
		view, err := pool.ReadInventory(ctx, record.EnvironmentID, nil, 0)
		if err != nil || len(view.Servers) != 1 {
			t.Fatalf("read registration: %v", err)
		}
		if r := view.Servers[0]; r.JobID > 0 {
			elapsed := time.UnixMicro(r.ObservedAt).Sub(record.CreatedAt)
			if elapsed < db.WorkLease || service.reads.Load() != 1 {
				t.Fatalf("invalid recovery after %s, walks=%d", elapsed, service.reads.Load())
			}
			t.Logf("published one replacement %s after registration", elapsed)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("abandoned inventory did not recover")
}
