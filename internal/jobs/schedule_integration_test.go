//go:build integration

package jobs

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"

	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
)

type drainArgs struct{}

func (drainArgs) Kind() string { return "test_scheduled_drain" }

func TestMaintenanceSurvivesLeaderLoss(t *testing.T) {
	const childFlag = "IZENA_TEST_MAINTENANCE_CHILD"
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	databaseURL := db.PostgreSQLTestURL(t)
	if os.Getenv(childFlag) == "1" {
		pool := dbtest.Open(t, databaseURL, 2)
		queue := New(pool, nil)
		if err := queue.Start(ctx); err != nil {
			t.Fatal(err)
		}
		fmt.Println("started")
		// The parent terminates this test process without a River resignation.
		_, _ = io.Copy(io.Discard, os.Stdin)
		return
	}
	pool := dbtest.Open(t, databaseURL, 2)
	probe, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = probe.Close(ctx) }()
	latest := func() int64 {
		t.Helper()
		var id int64
		if err := probe.QueryRow(ctx, "select coalesce(max(id),0) from izena_app.river_job").Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	initial := latest()
	// A full pass must enqueue a continuation without waiting for the next tick.
	seed := func(n int) {
		t.Helper()
		_, err := probe.Exec(ctx, `insert into izena_app.login_states (state_hash,browser_flow_hash,return_path,expires_at)
			select sha256(('maintenance-' || i)::bytea), sha256('maintenance'::bytea), '/', now() - interval '1 minute'
			from generate_series(1,$1::integer) as i`, n)
		if err != nil {
			t.Fatal(err)
		}
	}
	seed(257)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(ctx, executable, "-test.run=^TestMaintenanceSurvivesLeaderLoss$") //nolint:gosec // Re-exec only this test binary with a literal test name.
	child.Env = append(os.Environ(), childFlag+"=1")
	child.Stderr = os.Stderr
	control, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = control.Close() }()
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	scanner := bufio.NewScanner(output)
	if !scanner.Scan() || scanner.Text() != "started" {
		t.Fatal("leader did not start")
	}

	waitForSweep := func(previous string, after int64, minimum int) string {
		t.Helper()
		for {
			var leader string
			var pending, completed int
			err := probe.QueryRow(ctx, `select
				coalesce((select leader_id from izena_app.river_leader where expires_at>now() limit 1),''),
				(select count(*) from izena_app.login_states where browser_flow_hash = sha256('maintenance'::bytea)),
				(select count(*) from izena_app.river_job where kind=$1 and state='completed' and id > $2)`, authenticationArgs{}.Kind(), after).Scan(&leader, &pending, &completed)
			if err != nil {
				t.Fatal(err)
			}
			if leader != "" && leader != previous && pending == 0 && completed >= minimum {
				return leader
			}
			select {
			case <-ctx.Done():
				t.Fatalf("maintenance stalled with %d pending rows and %d completed jobs", pending, completed)
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	original := waitForSweep("", initial, 2)
	// Two ticks alone must not satisfy the continuation check. River marks
	// periodic jobs in metadata, while the transactional enqueue has no marker.
	var continued bool
	err = probe.QueryRow(ctx, `select exists(select 1 from izena_app.river_job
		where kind=$1 and state='completed' and id > $2 and not (metadata ? 'periodic'))`, authenticationArgs{}.Kind(), initial).Scan(&continued)
	if err != nil || !continued {
		t.Fatal("missing transactionally queued continuation", err)
	}
	// RunOnStart and the continuation have both finished. Verify the interval
	// triggers a new pass without relying on another leadership change.
	after := latest()
	seed(1)
	if leader := waitForSweep("", after, 1); leader != original {
		t.Fatal("steady-state sweep required a leadership change")
	}
	const slots = 2
	started := make(chan struct{}, slots)
	queue := New(pool, nil, func(config *river.Config) []string {
		config.Queues[drainArgs{}.Kind()] = river.QueueConfig{MaxWorkers: slots}
		river.AddWorker(config.Workers, river.WorkFunc(func(ctx context.Context, _ *river.Job[drainArgs]) error {
			started <- struct{}{}
			<-ctx.Done()
			return ctx.Err()
		}))
		return []string{drainArgs{}.Kind()}
	})
	if err := queue.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := queue.Close(ctx); err != nil {
			t.Error(err)
		}
	}()
	if !queue.Ready(ctx) {
		t.Fatal("second consumer unavailable")
	}
	if err := child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := child.Wait(); err == nil {
		t.Fatal("leader unexpectedly completed")
	}
	// A second queue must run its configured slots without blocking cleanup.
	if err := pool.InTransaction(ctx, func(ctx context.Context) error {
		for range slots {
			if _, err := queue.Insert(ctx, drainArgs{}, river.InsertOpts{Queue: drainArgs{}.Kind(), MaxAttempts: 1}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for range slots {
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("scheduled work did not run concurrently")
		}
	}
	after = latest()
	seed(1)
	waitForSweep(original, after, 1)
	drain, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	if err := queue.Drain(drain); err != nil {
		t.Fatal(err)
	}
	if queue.Ready(ctx) {
		t.Fatal("drained consumer reported ready")
	}
}
