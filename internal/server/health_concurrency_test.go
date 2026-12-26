package server

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type healthClient struct {
	serverTestClient
	probe func(context.Context) (connector.Profile, error)
}

func healthProbeFunc(probe func(context.Context) (connector.Profile, error)) connector.Client {
	return &healthClient{probe: probe}
}
func (f *healthClient) Probe(ctx context.Context) (connector.Profile, error) { return f.probe(ctx) }

func TestScheduledProbesGiveSkippedPeersTheNextTurn(t *testing.T) {
	first, second := uuid.New(), uuid.New()
	record := db.ServerRecord{ProviderID: "fixture-rrsets", StorageConfirmed: true, Members: []db.ServerEndpoint{
		{ID: first, TargetKey: "a", LastTestStatus: new("failed")},
		{ID: second, TargetKey: "b", LastTestStatus: new("passed")},
	}}
	service := newServerTestService(t, &serverTestStore{}, serverTestAuthorizer{}, &serverTestRelationships{},
		testProvider(func(cfg connector.ConnectionConfig) (connector.Client, error) {
			return healthProbeFunc(func(ctx context.Context) (connector.Profile, error) {
				if cfg.ConnectionID == first.String() {
					select {
					case <-time.After(31 * time.Second):
						return connector.Profile{}, nil
					case <-ctx.Done():
						return connector.Profile{}, connector.ErrTimeout
					}
				}
				<-ctx.Done()
				return connector.Profile{}, connector.ErrTimeout
			}), nil
		}))
	synctest.Test(t, func(t *testing.T) {
		for i, want := range []string{"validation_pending", "timeout"} {
			ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
			result := service.ProbeHealth(ctx, record, 45*time.Second)
			cancel()
			record = recordWithTestResult(record, result, time.Now())
			if record.Members[i].Eligible() || dereferenceString(record.Members[i].LastTestCode) != want {
				t.Fatalf("sweep %d did not record %s", i+1, want)
			}
			if i == 0 && (!record.IsRouteEligible(second) || record.Members[1].LastTestedAt != nil) {
				t.Fatal("incomplete probe changed the later route")
			}
		}
	})
}

type catalogProbe struct {
	serverTestClient
	stall bool
}

func (c *catalogProbe) Probe(ctx context.Context) (connector.Profile, error) {
	// All three probes fit in one minute even though their individual
	// timeout budgets would not.
	time.Sleep(16 * time.Second)
	return c.serverTestClient.Probe(ctx)
}

func (c catalogProbe) Capabilities(ctx context.Context) (connector.ServerCapabilities, error) {
	if c.stall {
		<-ctx.Done()
		return connector.ServerCapabilities{}, connector.ErrTimeout
	}
	return connector.ServerCapabilities{ZoneKinds: []connector.ZoneKindOption{{ID: "Native"}}, RecordTypes: []string{"A"}, RecordModel: connector.RecordModelRRsets}, nil
}

func TestInterruptedCatalogComparisonCannotReadmitAPeer(t *testing.T) {
	first, returning, last := uuid.New(), uuid.New(), uuid.New()
	stalled := true
	record := db.ServerRecord{ProviderID: "fixture-rrsets", StorageConfirmed: true, Members: []db.ServerEndpoint{
		{ID: first, TargetKey: "a", LastTestStatus: new("passed")},
		{ID: returning, TargetKey: "b", LastTestStatus: new("failed")},
		{ID: last, TargetKey: "c", LastTestStatus: new("passed")},
	}}
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{},
		testProvider(func(cfg connector.ConnectionConfig) (connector.Client, error) {
			return &catalogProbe{stall: stalled && cfg.ConnectionID == last.String()}, nil
		}))
	synctest.Test(t, func(t *testing.T) {
		sweep := func(r db.ServerRecord) TestResult {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			return service.ProbeHealth(ctx, r, 35*time.Second)
		}
		partial := sweep(record)
		updated := recordWithTestResult(record, partial, time.Now())
		if !updated.IsRouteEligible(first) || !updated.IsRouteEligible(last) || updated.IsRouteEligible(returning) {
			t.Fatal("an incomplete comparison changed the trusted routes")
		}
		if updated.Members[0].LastTestedAt == nil || updated.Members[2].LastTestedAt != nil {
			t.Fatal("the catalog timeout discarded a completed check or recorded an unfinished one")
		}
		// The unfinished member goes first this time. No catalog completes.
		if err := service.PersistHealth(t.Context(), updated, sweep(updated)); err != nil || store.diagnostics != 0 {
			t.Fatalf("interrupted comparison advanced diagnostics: %v", err)
		}
		suspended := db.ServerRecord{Members: []db.ServerEndpoint{
			{LastTestCode: new("storage_mismatch"), LastTestStatus: new("failed")},
			{LastTestStatus: new("passed")},
		}}
		if err := service.PersistHealth(t.Context(), suspended, decideHealth(suspended, []memberCheck{{}, {}})); err != nil || store.diagnostics != 0 {
			t.Fatalf("suspended routes were recorded as new observations: %v", err)
		}
		stalled = false
		if !recordWithTestResult(updated, sweep(updated), time.Now()).IsRouteEligible(returning) {
			t.Fatal("a complete matching comparison did not recover the route")
		}
	})
}

func TestProbeTimeoutPersistsDiagnosticsWithAnIndependentBudget(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	created, err := service.Create(t.Context(), authz.User(uuid.New()), uuid.New(), fixtureCreate("primary", "https://dns.example.test", "localhost", uuid.NewString()))
	if err != nil {
		t.Fatal(err)
	}
	record := store.records[created.ID]
	service.registry = registryWithTestProvider(t, testProvider(func(connector.ConnectionConfig) (connector.Client, error) {
		return healthProbeFunc(func(ctx context.Context) (connector.Profile, error) {
			<-ctx.Done()
			return connector.Profile{}, &connector.Error{Kind: connector.ErrTimeout}
		}), nil
	}))
	result := service.ProbeHealth(t.Context(), record, time.Millisecond)
	if err := service.PersistHealth(t.Context(), record, result); err != nil {
		t.Fatal(err)
	}
	current := store.records[record.ID]
	if current.LastTestStatus == nil || *current.LastTestStatus != "failed" || current.LastTestCode == nil || *current.LastTestCode != "timeout" {
		t.Fatal("probe deadline prevented diagnostic persistence")
	}
}

func TestStaleBackgroundProbeDoesNotUndoANewerSuccessfulRecheck(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	created, err := service.Create(context.Background(), authz.User(uuid.New()), uuid.New(), fixtureCreate("primary", "https://dns.example.test", "localhost", "request-only-value"))
	if err != nil {
		t.Fatal(err)
	}
	old := store.records[created.ID]
	current := old
	checkedAt := old.LastTestedAt.Add(time.Minute)
	current.LastTestStatus, current.LastTestCode, current.LastTestedAt, current.UpdatedAt = stringPointer("passed"), stringPointer("ok"), &checkedAt, checkedAt
	store.records[created.ID] = current
	service.registry = registryWithTestProvider(t, testProvider(func(connector.ConnectionConfig) (connector.Client, error) {
		return healthProbeFunc(func(context.Context) (connector.Profile, error) {
			return connector.Profile{}, &connector.Error{Kind: connector.ErrTimeout}
		}), nil
	}))
	if err := service.PersistHealth(t.Context(), old, service.ProbeHealth(t.Context(), old, time.Second)); err != nil {
		t.Fatal(err)
	}
	actual := store.records[created.ID]
	if actual.LastTestStatus == nil || *actual.LastTestStatus != "passed" || !actual.LastTestedAt.Equal(checkedAt) || !actual.UpdatedAt.Equal(checkedAt) {
		t.Fatal("stale background failure replaced newer recheck diagnostics or metadata timestamp")
	}
}
