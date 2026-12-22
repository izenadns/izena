//go:build integration

package jobs

import (
	"bufio"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/providerlimit"
	"github.com/izenadns/izena/internal/requestcontext"
	"github.com/izenadns/izena/internal/secrets"
	"github.com/izenadns/izena/internal/server"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

func jobKey(t *testing.T) secrets.MasterKey {
	t.Helper()
	var raw [secrets.MasterKeySize]byte
	rand.Read(raw[:])
	key, err := secrets.NewMasterKey(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	return key
}

type testProvider struct {
	t      *testing.T
	reads  atomic.Int32
	probes atomic.Int32
}

func (p *testProvider) ReadServerInventory(ctx context.Context, _ db.ServerRecord) (server.ServerInventory, error) {
	if !requestcontext.IsBackgroundWork(ctx) {
		p.t.Error("inventory used an interactive slot")
	}
	p.reads.Add(1)
	return server.ServerInventory{RecordModel: "records", Zones: []server.InventoryZone{{ID: "opaque", Kind: "Native", DNSSEC: server.DNSSECUnsigned}}}, nil
}

func (p *testProvider) ProbeHealth(ctx context.Context, _ db.ServerRecord, _ time.Duration) server.TestResult {
	if !requestcontext.IsBackgroundWork(ctx) {
		p.t.Error("probe used an interactive slot")
	}
	p.probes.Add(1)
	return server.TestResult{Status: "passed"}
}

func (*testProvider) PersistHealth(context.Context, db.ServerRecord, server.TestResult) error {
	return nil
}

func startPool(t *testing.T) *db.Pool {
	t.Helper()
	return dbtest.Open(t, db.TestDatabaseURL(t), 2)
}

func scheduledServer(t *testing.T, pool *db.Pool) db.ServerRecord {
	t.Helper()
	ctx := t.Context()
	now := time.Now().UTC()
	env, err := pool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: uuid.New(), Name: uuid.NewString(), CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteEnvironment(context.WithoutCancel(ctx), env.ID) })
	record, err := pool.CreateServer(ctx, db.ServerRecord{ID: uuid.New(), Name: "primary", EnvironmentID: env.ID, ProviderID: "long-connector-name-" + uuid.NewString(), TargetKey: "host", CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.DeleteServer(context.WithoutCancel(ctx), env.ID, record.ID) })
	return record
}

type deferredProvider struct{ *testProvider }

func (p deferredProvider) ReadServerInventory(context.Context, db.ServerRecord) (server.ServerInventory, error) {
	p.reads.Add(1)
	return server.ServerInventory{}, &providerlimit.Deferred{RetryAfter: time.Minute, Upstream: true}
}

func (p deferredProvider) ProbeHealth(context.Context, db.ServerRecord, time.Duration) server.TestResult {
	p.probes.Add(1)
	return server.TestResult{Deferred: &providerlimit.Deferred{RetryAfter: time.Minute}}
}

func (p deferredProvider) PersistHealth(context.Context, db.ServerRecord, server.TestResult) error {
	p.t.Fatal("deferred probe changed health")
	return nil
}

func TestThrottledWorkDefersWithoutPublishing(t *testing.T) {
	ctx := t.Context()
	pool := startPool(t)
	s := scheduledServer(t, pool)
	provider := deferredProvider{&testProvider{t: t}}
	w := serverWorker{pool: pool, service: provider}
	for _, kind := range []db.WorkKind{db.InventoryWork, db.HealthWork} {
		if err := pool.ReserveServerWork(ctx, kind, s.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) { return 42, nil }); err != nil {
			t.Fatal(err)
		}
		if err := w.Work(ctx, &river.Job[serverArgs]{JobRow: &rivertype.JobRow{ID: 42, Queue: queueName(kind, s.ProviderID)}, Args: serverArgs{ID: s.ID, Work: kind}}); err != nil {
			t.Fatal(err)
		}
		attempt := db.ServerAttempt{ServerID: s.ID, Kind: kind, JobID: 42, Generation: 1}
		if renewed, err := pool.RenewServerWork(ctx, attempt); err != nil || renewed {
			t.Fatalf("throttled %s retained its lease: %v, %v", kind, renewed, err)
		}
		if err := pool.ReserveServerWork(ctx, kind, s.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) {
			t.Fatal("retried during cooldown")
			return 43, nil
		}); err != nil {
			t.Fatal(err)
		}
	}

	view, err := pool.ReadCensus(ctx, s.EnvironmentID, nil, 0)
	if provider.reads.Load() != 1 || provider.probes.Load() != 1 || err != nil || len(view.Servers) != 1 || view.Servers[0].Failures != 0 || view.Servers[0].ObservedAt != 0 {
		t.Fatalf("deferral changed census or did not run: %v", err)
	}
}

type blockedInventory struct {
	*testProvider
	shutdown context.CancelFunc
}

func (p blockedInventory) ReadServerInventory(ctx context.Context, _ db.ServerRecord) (server.ServerInventory, error) {
	p.reads.Add(1)
	if p.shutdown != nil {
		p.shutdown()
	}
	<-ctx.Done()
	return server.ServerInventory{}, ctx.Err()
}

func TestInventoryTimeoutRecordsFailureUnlessShuttingDown(t *testing.T) {
	ctx := t.Context()
	pool := startPool(t)
	for _, shutdown := range []bool{false, true} {
		s := scheduledServer(t, pool)
		if err := pool.ReserveServerWork(ctx, db.InventoryWork, s.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) { return 42, nil }); err != nil {
			t.Fatal(err)
		}
		job := &river.Job[serverArgs]{JobRow: &rivertype.JobRow{ID: 42, Queue: queueName(db.InventoryWork, s.ProviderID)}, Args: serverArgs{ID: s.ID, Work: db.InventoryWork}}
		run, cancel := context.WithTimeout(ctx, time.Second)
		provider := blockedInventory{testProvider: &testProvider{t: t}}
		want := 1
		if shutdown {
			want = 0
			provider.shutdown = cancel
		}
		w := serverWorker{pool: pool, service: provider}
		err := w.Work(run, job)
		cancel()
		if provider.reads.Load() != 1 || (err == nil) != shutdown {
			t.Fatalf("shutdown=%v, reads=%d, worker error=%v", shutdown, provider.reads.Load(), err)
		}
		view, err := pool.ReadCensus(ctx, s.EnvironmentID, nil, 0)
		if err != nil || len(view.Servers) != 1 || view.Servers[0].Failures != want {
			t.Fatalf("shutdown=%v, expected %d stored failures: %v", shutdown, want, err)
		}
	}
}

func TestScheduledWorkSharedAcrossClients(t *testing.T) {
	ctx := t.Context()
	first := startPool(t)
	pools := []*db.Pool{first}
	if _, engine := db.TestDatabase(t); engine == connection.PostgreSQL {
		pools = append(pools, startPool(t))
	}
	record := scheduledServer(t, first)
	var raw [secrets.MasterKeySize]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	key, err := secrets.NewMasterKey(raw[:])
	if err != nil {
		t.Fatal(err)
	}
	service := &testProvider{t: t}
	for _, pool := range pools {
		queue := New(pool, service, census.NewReports(pool, key, false), Config{Providers: []string{record.ProviderID}, HealthTimeout: time.Second})
		if err := queue.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := queue.Close(ctx); err != nil {
				t.Error(err)
			}
		}()
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		view, err := pools[len(pools)-1].ReadCensus(ctx, record.EnvironmentID, nil, 20)
		if err != nil {
			t.Fatal(err)
		}
		if len(view.Servers) == 1 && view.Servers[0].JobID > 0 && service.probes.Load() > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("work did not complete, probes=%d reads=%d", service.probes.Load(), service.reads.Load())
		}
		time.Sleep(25 * time.Millisecond)
	}
	// A second tick must not repeat either operation before its own due time.
	time.Sleep(sweepInterval + time.Second)
	if service.probes.Load() != 1 || service.reads.Load() != 1 {
		t.Fatalf("duplicate calls: probes=%d reads=%d", service.probes.Load(), service.reads.Load())
	}
}

func TestMaintenanceSurvivesLeaderLoss(t *testing.T) {
	const childFlag = "IZENA_TEST_MAINTENANCE_CHILD"
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	databaseURL := db.PostgreSQLTestURL(t)
	if os.Getenv(childFlag) == "1" {
		pool := dbtest.Open(t, databaseURL, 2)
		queue := New(pool, nil, nil, Config{})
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
		if err := probe.QueryRow(ctx, "select coalesce(max(id),0) from izena.river_job").Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	initial := latest()
	// A full pass must enqueue a continuation without waiting for the next tick.
	seed := func(n int) {
		t.Helper()
		_, err := probe.Exec(ctx, `insert into izena.login_states (state_hash,browser_flow_hash,return_path,expires_at)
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
				coalesce((select leader_id from izena.river_leader where expires_at>now() limit 1),''),
				(select count(*) from izena.login_states where browser_flow_hash = sha256('maintenance'::bytea)),
				(select count(*) from izena.river_job where kind=$1 and state='completed' and id > $2)`, authenticationArgs{}.Kind(), after).Scan(&leader, &pending, &completed)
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
	err = probe.QueryRow(ctx, `select exists(select 1 from izena.river_job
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
	queue := New(pool, nil, nil, Config{})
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
	after = latest()
	seed(1)
	waitForSweep(original, after, 1)
	if err := queue.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if queue.Ready(ctx) {
		t.Fatal("drained consumer reported ready")
	}
}
