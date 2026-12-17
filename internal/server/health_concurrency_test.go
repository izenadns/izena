package server

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
)

type healthClient struct {
	serverTestClient
	probe func(context.Context) (connector.Profile, error)
}

func healthProbeFunc(probe func(context.Context) (connector.Profile, error)) connector.Client {
	return &healthClient{probe: probe}
}
func (f *healthClient) Probe(ctx context.Context) (connector.Profile, error) { return f.probe(ctx) }

func TestProbeTimeoutPersistsDiagnosticsWithAnIndependentBudget(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	created, err := service.Create(t.Context(), authz.User(uuid.New()), uuid.New(), powerDNSCreate("primary", "https://dns.example.test", "localhost", uuid.NewString()))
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
	created, err := service.Create(context.Background(), authz.User(uuid.New()), uuid.New(), powerDNSCreate("primary", "https://dns.example.test", "localhost", "request-only-value"))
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
