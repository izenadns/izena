//go:build integration

package jobs

import (
	"context"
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
	"github.com/izenadns/izena/internal/server"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
)

type testProvider struct {
	flushService
	t      *testing.T
	reads  atomic.Int32
	probes atomic.Int32
}

func (p *testProvider) ReadServerInventory(ctx context.Context, _ db.ServerRecord, progress server.InventoryProgress) (server.ServerInventory, error) {
	if !requestcontext.IsBackgroundWork(ctx) {
		p.t.Error("inventory used an interactive slot")
	}
	p.reads.Add(1)
	listing := server.ServerInventory{RecordModel: "records", Zones: []server.InventoryZone{{ID: "opaque", Kind: "Native", DNSSEC: server.DNSSECUnsigned}}}
	_, err := progress.Checkpoint(&listing)
	return listing, err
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

func scheduledJob(t *testing.T, pool *db.Pool, s db.ServerRecord, kind db.WorkKind) *river.Job[serverArgs] {
	t.Helper()
	if err := pool.ReserveServerWork(t.Context(), kind, s.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) { return 42, nil }); err != nil {
		t.Fatal(err)
	}
	return &river.Job[serverArgs]{
		JobRow: &rivertype.JobRow{ID: 42, Queue: QueueName(string(kind), s.ProviderID)},
		Args:   serverArgs{ID: s.ID, Work: kind},
	}
}

type conflictingInventory struct{ *testProvider }

func (conflictingInventory) ReadServerInventory(_ context.Context, _ db.ServerRecord, progress server.InventoryProgress) (server.ServerInventory, error) {
	listing := server.ServerInventory{RecordModel: "records", Zones: []server.InventoryZone{{ID: "blue"}, {ID: "red"}}}
	if _, err := progress.Checkpoint(&listing); err != nil {
		return server.ServerInventory{}, err
	}
	if err := progress.SerialChanged("blue"); err != nil {
		return server.ServerInventory{}, err
	}
	return server.ServerInventory{}, &server.InventoryConflict{ID: "red"}
}

func TestInventoryWithdrawsSerialBeforeRemovalEndsOwnership(t *testing.T) {
	pool, key := dbtest.Open(t, db.TestDatabaseURL(t), 2), jobKey(t)
	s := scheduledServer(t, pool)
	w := serverWorker{pool: pool, service: conflictingInventory{&testProvider{t: t}}, reports: census.NewReports(pool, key)}
	if err := w.Work(t.Context(), scheduledJob(t, pool, s, db.InventoryWork)); err != nil {
		t.Fatal(err)
	}
	rows, err := pool.ReadServerReports(t.Context(), uuid.Nil, []uuid.UUID{s.ID})
	if err != nil || len(rows) != 1 {
		t.Fatalf("checkpoint rows = %d, %v", len(rows), err)
	}
	blue, _ := server.ZoneKey(key, "blue")
	red, _ := server.ZoneKey(key, "red")
	if marks := rows[0].Marks; marks[blue].Revision == 0 || marks[blue].Withdrawn || !marks[red].Withdrawn {
		t.Fatal("a later removal must preserve the earlier count-only withdrawal")
	}
	if err := pool.ReserveServerWork(t.Context(), db.InventoryWork, s.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) {
		t.Fatal("an inconsistent listing started a second walk during cooldown")
		return 0, nil
	}); err != nil {
		t.Fatal(err)
	}
}

type deferredProvider struct{ *testProvider }

func (p deferredProvider) ReadServerInventory(context.Context, db.ServerRecord, server.InventoryProgress) (server.ServerInventory, error) {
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
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 2)
	s := scheduledServer(t, pool)
	provider := deferredProvider{&testProvider{t: t}}
	w := serverWorker{pool: pool, service: provider}
	for _, kind := range []db.WorkKind{db.InventoryWork, db.HealthWork} {
		job := scheduledJob(t, pool, s, kind)
		if err := w.Work(ctx, job); err != nil {
			t.Fatal(err)
		}
		attempt := db.ServerAttempt{ServerID: s.ID, Kind: kind, JobID: job.ID, Revision: 1}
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

	view, err := pool.ReadInventory(ctx, s.EnvironmentID, nil, 0)
	if provider.reads.Load() != 1 || provider.probes.Load() != 1 || err != nil || len(view.Servers) != 1 || view.Servers[0].Failures != 0 || view.Servers[0].ObservedAt != 0 {
		t.Fatalf("deferral changed census or did not run: %v", err)
	}
}

type mixedHealth struct {
	*testProvider
	persisted bool
}

func (*mixedHealth) ProbeHealth(ctx context.Context, r db.ServerRecord, _ time.Duration) server.TestResult {
	// A lengthy sweep can use its whole read budget after these observations.
	<-ctx.Done()
	return server.TestResult{
		Status: "passed", Members: []server.MemberHealth{{ID: r.ID, Status: "passed"}, {ID: uuid.New()}, {ID: uuid.New()}},
		Deferred: &providerlimit.Deferred{RetryAfter: time.Hour, Upstream: true},
	}
}

func (p *mixedHealth) PersistHealth(ctx context.Context, _ db.ServerRecord, result server.TestResult) error {
	p.persisted = result.Members[0].Status == "passed"
	return ctx.Err()
}

func TestDeferredPeerDoesNotDelayHealthyPeers(t *testing.T) {
	ctx := t.Context()
	databaseURL := db.TestDatabaseURL(t)
	pool := dbtest.Open(t, databaseURL, 2)
	record := scheduledServer(t, pool)
	provider := &mixedHealth{testProvider: &testProvider{t: t}}
	w := serverWorker{pool: pool, service: provider}
	job := scheduledJob(t, pool, record, db.HealthWork)
	run, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if err := w.Work(run, job); err != nil {
		t.Fatal(err)
	}
	// Inspect this registration's actual next deadline without waiting a minute.
	deadlines := dbtest.OpenSQL(t, databaseURL)
	var retry, due int64
	now, err := pool.DatabaseTime(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = deadlines.QueryRowContext(ctx, "SELECT retry_at, due_at FROM server_work WHERE kind = 'health' AND server_id = $1", record.ID).Scan(&retry, &due)
	if err != nil || !provider.persisted || max(retry, due) > now.Add(server.DefaultHealthCheckInterval).UnixMicro() || due <= now.UnixMicro() {
		t.Fatalf("healthy peer persisted=%t, next probe in %v, error=%v", provider.persisted, time.Duration(max(retry, due)-now.UnixMicro())*time.Microsecond, err)
	}
}

type blockedInventory struct {
	*testProvider
	shutdown context.CancelFunc
	stopped  chan struct{}
}

func (p blockedInventory) ReadServerInventory(ctx context.Context, _ db.ServerRecord, _ server.InventoryProgress) (server.ServerInventory, error) {
	p.reads.Add(1)
	if p.shutdown != nil {
		p.shutdown()
	}
	<-ctx.Done()
	if p.stopped != nil {
		close(p.stopped)
	}
	return server.ServerInventory{}, ctx.Err()
}

func TestDrainCancelsInventory(t *testing.T) {
	pool, key := dbtest.Open(t, db.TestDatabaseURL(t), 2), jobKey(t)
	record := scheduledServer(t, pool)
	started := make(chan struct{})
	provider := blockedInventory{testProvider: &testProvider{t: t}, shutdown: func() { close(started) }, stopped: make(chan struct{})}
	queue := NewDNS(pool, provider, census.NewReports(pool, key), Config{Providers: []string{record.ProviderID}, Key: key, HealthTimeout: time.Second})
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer func() { _ = queue.Close(t.Context()) }()
	defer cancel()
	if err := queue.Start(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("inventory did not start")
	}
	grace, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	if err := queue.Drain(grace); err != nil {
		t.Fatal(err)
	}
	select {
	case <-provider.stopped:
	default:
		t.Fatal("drain returned with inventory still running")
	}
	view, err := pool.ReadInventory(grace, record.EnvironmentID, nil, 0)
	if err != nil || len(view.Servers) != 1 || view.Servers[0].ObservedAt != 0 || view.Servers[0].Failures != 0 {
		t.Fatalf("cancelled inventory published, recorded failure or exhausted cleanup time: %v", err)
	}
}

func TestInventoryTimeoutRecordsFailureUnlessShuttingDown(t *testing.T) {
	ctx := t.Context()
	pool := dbtest.Open(t, db.TestDatabaseURL(t), 2)
	for _, shutdown := range []bool{false, true} {
		s := scheduledServer(t, pool)
		job := scheduledJob(t, pool, s, db.InventoryWork)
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
		view, err := pool.ReadInventory(ctx, s.EnvironmentID, nil, 0)
		if err != nil || len(view.Servers) != 1 || view.Servers[0].Failures != want {
			t.Fatalf("shutdown=%v, expected %d stored failures: %v", shutdown, want, err)
		}
	}
}

func TestScheduledWorkSharedAcrossClients(t *testing.T) {
	ctx := t.Context()
	databaseURL, engine := db.TestDatabase(t)
	first := dbtest.Open(t, databaseURL, 2)
	pools := []*db.Pool{first}
	if engine == connection.PostgreSQL {
		pools = append(pools, dbtest.Open(t, databaseURL, 2))
	}
	record := scheduledServer(t, first)
	key := jobKey(t)
	service := &testProvider{t: t}
	for _, pool := range pools {
		queue := NewDNS(pool, service, census.NewReports(pool, key), Config{Providers: []string{record.ProviderID}, HealthTimeout: time.Second})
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
		view, err := pools[len(pools)-1].ReadInventory(ctx, record.EnvironmentID, nil, 20)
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
