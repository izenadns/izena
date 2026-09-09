package server

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/pdns"
)

type healthClient struct {
	serverTestClient
	probe func(context.Context) (pdns.Profile, error)
}

func healthProbeFunc(probe func(context.Context) (pdns.Profile, error)) Client {
	return &healthClient{probe: probe}
}
func (f *healthClient) Probe(ctx context.Context) (pdns.Profile, error) { return f.probe(ctx) }

type concurrentHealthStore struct {
	*serverTestStore
	mu sync.Mutex
}

func (s *concurrentHealthStore) PDNSServerByID(ctx context.Context, id uuid.UUID) (db.PDNSServerRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.serverTestStore.PDNSServerByID(ctx, id)
}
func (s *concurrentHealthStore) UpdatePDNSServerDiagnostics(ctx context.Context, record db.PDNSServerRecord, expected db.PDNSServerDiagnosticsRevision) (db.PDNSServerRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return db.PDNSServerRecord{}, err
	}
	return s.serverTestStore.UpdatePDNSServerDiagnostics(ctx, record, expected)
}

func newHealthFixture(t *testing.T, count int) (*Service, *concurrentHealthStore, []db.PDNSServerRecord) {
	t.Helper()
	store := &concurrentHealthStore{serverTestStore: &serverTestStore{}}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	records := make([]db.PDNSServerRecord, 0, count)
	for index := range count {
		created, err := service.Create(context.Background(), authz.User("user"), uuid.New(), CreateInput{Name: uuid.NewString(), BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "request-only-value"})
		if err != nil {
			t.Fatal(err)
		}
		record := store.records[created.ID]
		record.ID = uuid.MustParse(fmt.Sprintf("00000000-0000-4000-8000-%012x", index+1))
		delete(store.records, created.ID)
		store.records[record.ID] = record
		records = append(records, record)
	}
	// Re-encrypt for the stable test UUIDs: credential AAD includes connection ID.
	for index := range records {
		envelope, err := service.masterKey.Encrypt([]byte("request-only-value"), serverAAD(records[index].ID))
		if err != nil {
			t.Fatal(err)
		}
		records[index].APIKeyVersion, records[index].APIKeyNonce, records[index].APIKeyCiphertext = int16(envelope.Version), envelope.Nonce, envelope.Ciphertext
		store.records[records[index].ID] = records[index]
	}
	return service, store, records
}

func TestSlowHealthProbesDoNotStarveLaterHealthyServers(t *testing.T) {
	service, _, records := newHealthFixture(t, 40)
	release, recovered := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	var active, maximum atomic.Int32
	service.clients = ClientFactoryFunc(func(config pdns.Config) (Client, error) {
		id, err := uuid.Parse(config.ConnectionID)
		if err != nil {
			return nil, err
		}
		return healthProbeFunc(func(ctx context.Context) (pdns.Profile, error) {
			count := active.Add(1)
			defer active.Add(-1)
			for old := maximum.Load(); old < count && !maximum.CompareAndSwap(old, count); old = maximum.Load() {
			}
			if id[15] <= 7 {
				select {
				case <-release:
				case <-ctx.Done():
					return pdns.Profile{}, ctx.Err()
				}
			}
			if id[15] == 40 {
				close(recovered)
			}
			return pdns.Profile{DaemonType: "Authoritative", Version: "5.0.0"}, nil
		}), nil
	})
	monitor, err := NewHealthMonitor(service, healthServerLister{records: records}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { monitor.checkOnce(ctx); close(done) }()
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }); cancel(); <-done })
	select {
	case <-recovered:
	case <-time.After(time.Second):
		t.Fatal("later healthy server was starved behind slow probes")
	}
	if maximum.Load() > 8 {
		t.Fatalf("health probe concurrency = %d, want <=8", maximum.Load())
	}
	releaseOnce.Do(func() { close(release) })
	<-done
}

func TestProbeTimeoutPersistsDiagnosticsWithAnIndependentBudget(t *testing.T) {
	service, store, records := newHealthFixture(t, 1)
	service.clients = ClientFactoryFunc(func(pdns.Config) (Client, error) {
		return healthProbeFunc(func(ctx context.Context) (pdns.Profile, error) {
			<-ctx.Done()
			return pdns.Profile{}, &pdns.Error{Kind: pdns.ErrTimeout}
		}), nil
	})
	monitor, err := NewHealthMonitor(service, healthServerLister{records: records}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	monitor.options.ProbeTimeout = time.Millisecond
	monitor.options.SweepTimeout = time.Second
	if monitor.checkOnce(context.Background()) {
		t.Fatal("completed timeout was incorrectly left pending")
	}
	current := store.records[records[0].ID]
	if current.LastTestStatus == nil || *current.LastTestStatus != "failed" || current.LastTestCode == nil || *current.LastTestCode != "timeout" {
		t.Fatal("probe deadline prevented diagnostic persistence")
	}
}

func TestInterruptedSweepResumesWithoutPublishingSpuriousFailures(t *testing.T) {
	service, store, records := newHealthFixture(t, 3)
	service.clients = ClientFactoryFunc(func(config pdns.Config) (Client, error) {
		return healthProbeFunc(func(ctx context.Context) (pdns.Profile, error) {
			if config.ConnectionID == records[0].ID.String() {
				return pdns.Profile{DaemonType: "Authoritative", Version: "5.0.0"}, nil
			}
			<-ctx.Done()
			return pdns.Profile{}, &pdns.Error{Kind: pdns.ErrTimeout}
		}), nil
	})
	monitor, err := NewHealthMonitor(service, healthServerLister{records: records}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	monitor.options.Concurrency = 1
	monitor.options.SweepTimeout = 50 * time.Millisecond
	monitor.options.ProbeTimeout = time.Second
	if !monitor.checkOnce(context.Background()) {
		t.Fatal("interrupted sweep did not retain unfinished work")
	}
	for _, record := range records {
		if *store.records[record.ID].LastTestStatus != "passed" {
			t.Fatal("sweep deadline published a false server failure")
		}
	}
	var checked []string
	service.clients = ClientFactoryFunc(func(config pdns.Config) (Client, error) {
		checked = append(checked, config.ConnectionID)
		return &periodicClient{}, nil
	})
	monitor.options.SweepTimeout = time.Second
	if monitor.checkOnce(context.Background()) {
		t.Fatal("completed resumed sweep still reports unfinished work")
	}
	if len(checked) != 2 || checked[0] != records[1].ID.String() {
		t.Fatal("resumed sweep skipped its interrupted server")
	}
}

func TestHealthMonitorCloseCancelsAllWorkersWithoutPublishingFailures(t *testing.T) {
	service, store, records := newHealthFixture(t, 12)
	before := store.diagnostics
	entered := make(chan struct{}, 8)
	service.clients = ClientFactoryFunc(func(pdns.Config) (Client, error) {
		return healthProbeFunc(func(ctx context.Context) (pdns.Profile, error) {
			entered <- struct{}{}
			<-ctx.Done()
			return pdns.Profile{}, &pdns.Error{Kind: pdns.ErrTimeout}
		}), nil
	})
	monitor, err := NewHealthMonitor(service, healthServerLister{records: records}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := monitor.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = monitor.Close(ctx)
	})
	for range 8 {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("health workers did not enter their probes")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := monitor.Close(ctx); err != nil {
		t.Fatalf("health worker shutdown = %v", err)
	}
	if store.diagnostics != before {
		t.Fatal("monitor shutdown published failed diagnostics")
	}
}

func TestStaleBackgroundProbeDoesNotUndoANewerSuccessfulRecheck(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	created, err := service.Create(context.Background(), authz.User("user"), uuid.New(), CreateInput{Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "request-only-value"})
	if err != nil {
		t.Fatal(err)
	}
	old := store.records[created.ID]
	current := old
	checkedAt := old.LastTestedAt.Add(time.Minute)
	current.LastTestStatus, current.LastTestCode, current.LastTestedAt, current.UpdatedAt = stringPointer("passed"), stringPointer("ok"), &checkedAt, checkedAt
	store.records[created.ID] = current
	service.clients = ClientFactoryFunc(func(pdns.Config) (Client, error) {
		return healthProbeFunc(func(context.Context) (pdns.Profile, error) {
			return pdns.Profile{}, &pdns.Error{Kind: pdns.ErrTimeout}
		}), nil
	})
	monitor, err := NewHealthMonitor(service, healthServerLister{records: []db.PDNSServerRecord{old}}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	monitor.checkOnce(context.Background())
	actual := store.records[created.ID]
	if actual.LastTestStatus == nil || *actual.LastTestStatus != "passed" || !actual.LastTestedAt.Equal(checkedAt) || !actual.UpdatedAt.Equal(checkedAt) {
		t.Fatal("stale background failure replaced newer recheck diagnostics or metadata timestamp")
	}
}

func TestHealthCursorHandlesDeletedServersAndWrapsWithoutMutatingTheInventory(t *testing.T) {
	service, _, records := newHealthFixture(t, 3)
	inventory := []db.PDNSServerRecord{records[2], records[1]}
	var checked []string
	service.clients = ClientFactoryFunc(func(config pdns.Config) (Client, error) {
		checked = append(checked, config.ConnectionID)
		return &periodicClient{}, nil
	})
	monitor, err := NewHealthMonitor(service, healthServerLister{records: inventory}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	monitor.options.Concurrency = 1
	monitor.cursor = records[0].ID // previously completed connection was deleted
	for range 2 {
		checked = nil
		if monitor.checkOnce(context.Background()) || monitor.cursor != uuid.Nil || !slices.Equal(checked, []string{records[1].ID.String(), records[2].ID.String()}) {
			t.Fatal("keyset cursor skipped remaining connections or failed to wrap")
		}
	}
	if inventory[0].ID != records[2].ID {
		t.Fatal("health scheduling mutated the lister inventory")
	}
	monitor.lister = healthServerLister{}
	monitor.cursor = records[2].ID
	checked = nil
	if monitor.checkOnce(context.Background()) || monitor.cursor != uuid.Nil || len(checked) != 0 {
		t.Fatal("empty inventory produced health work or retained a stale cursor")
	}
}

func TestHealthMonitorPreservesConfiguredRequestTimeout(t *testing.T) {
	service, _, records := newHealthFixture(t, 1)
	service.clientTimeout = 2 * time.Minute
	monitor, err := NewHealthMonitor(service, healthServerLister{records: records}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if monitor.options.ProbeTimeout != service.clientTimeout || monitor.options.SweepTimeout <= service.clientTimeout+monitor.options.PersistenceTimeout {
		t.Fatal("background monitoring shortened the configured connection deadline")
	}
}

func TestHealthMonitorBoundsOneInventoryBatchAndContinuesToTheNext(t *testing.T) {
	service, _, records := newHealthFixture(t, 130)
	checked := []string{}
	service.clients = ClientFactoryFunc(func(config pdns.Config) (Client, error) {
		checked = append(checked, config.ConnectionID)
		return &periodicClient{}, nil
	})
	monitor, err := NewHealthMonitor(service, healthServerLister{records: records}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	monitor.options.Concurrency = 1
	if !monitor.checkOnce(context.Background()) || len(checked) != 128 {
		t.Fatalf("first health batch checked %d records, want 128 and continuation", len(checked))
	}
	if monitor.checkOnce(context.Background()) || len(checked) != 130 {
		t.Fatalf("second health batch total = %d, want 130 and a completed cycle", len(checked))
	}
}
