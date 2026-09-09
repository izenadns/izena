package server

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/pdns"
)

type healthServerLister struct {
	records []db.PDNSServerRecord
	err     error
}

type periodicClient struct {
	serverTestClient
	calls atomic.Int32
}

func (c *periodicClient) Probe(context.Context) (pdns.Profile, error) {
	c.calls.Add(1)
	return pdns.Profile{DaemonType: "Authoritative", Version: "5.0.0"}, nil
}

func (l healthServerLister) ListPDNSServerHealthBatch(_ context.Context, after uuid.UUID, limit int) ([]db.PDNSServerRecord, error) {
	ordered := slices.Clone(l.records)
	slices.SortFunc(ordered, func(a, b db.PDNSServerRecord) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	result := make([]db.PDNSServerRecord, 0, min(limit, len(ordered)))
	for _, record := range ordered {
		if bytes.Compare(record.ID[:], after[:]) > 0 && len(result) < limit {
			result = append(result, record)
		}
	}
	return result, l.err
}

func TestHealthMonitorChecksEveryConfiguredServer(t *testing.T) {
	store := &serverTestStore{}
	probe := &serverTestClient{profile: pdns.Profile{DaemonType: "Authoritative", Version: "5.0.0"}}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{}, serverTestClientFactory{client: probe})
	created, err := service.Create(context.Background(), authz.User("user"), uuid.New(), CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	updatedAt := store.records[created.ID].UpdatedAt

	monitor, err := NewHealthMonitor(service, healthServerLister{records: []db.PDNSServerRecord{store.records[created.ID]}}, time.Minute)
	if err != nil {
		t.Fatalf("NewHealthMonitor() error = %v", err)
	}
	monitor.checkOnce(context.Background())
	if probe.calls != 2 || store.diagnostics != 1 {
		t.Fatalf("health check calls=%d diagnostics=%d, want two probes and one diagnostic update", probe.calls, store.diagnostics)
	}
	if !store.records[created.ID].UpdatedAt.Equal(updatedAt) {
		t.Fatal("background health check changed the server configuration revision")
	}
}

func TestHealthMonitorLogsAndContinuesWhenListingFails(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	monitor, err := NewHealthMonitor(service, healthServerLister{err: errors.New("database unavailable")}, time.Minute)
	if err != nil {
		t.Fatalf("NewHealthMonitor() error = %v", err)
	}
	monitor.checkOnce(context.Background())
}

func TestHealthMonitorMarksUnavailableCredentialsAsFailed(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	created, err := service.Create(context.Background(), authz.User("user"), uuid.New(), CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	record := store.records[created.ID]
	record.APIKeyVersion++
	monitor, err := NewHealthMonitor(service, healthServerLister{records: []db.PDNSServerRecord{record}}, time.Minute)
	if err != nil {
		t.Fatalf("NewHealthMonitor() error = %v", err)
	}
	monitor.checkOnce(context.Background())
	updated := store.records[created.ID]
	if updated.LastTestStatus == nil || *updated.LastTestStatus != "failed" {
		t.Fatalf("last test status = %v, want failed", updated.LastTestStatus)
	}
	if updated.LastTestCode == nil || *updated.LastTestCode != "invalid_server" {
		t.Fatalf("last test code = %v, want invalid_server", updated.LastTestCode)
	}
}

func TestHealthMonitorRunsImmediatelyAndOnInterval(t *testing.T) {
	store := &serverTestStore{}
	probe := &periodicClient{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{}, serverTestClientFactory{client: probe})
	created, err := service.Create(context.Background(), authz.User("user"), uuid.New(), CreateInput{
		Name: "primary", BaseURL: "https://dns.example.test", ServerID: "localhost", APIKey: "secret",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	monitor, err := NewHealthMonitor(service, healthServerLister{records: []db.PDNSServerRecord{store.records[created.ID]}}, 5*time.Millisecond)
	if err != nil {
		t.Fatalf("NewHealthMonitor() error = %v", err)
	}
	if err := monitor.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	for probe.calls.Load() < 3 {
		select {
		case <-deadline.C:
			t.Fatalf("probe calls = %d, want immediate check plus interval check", probe.calls.Load())
		default:
			time.Sleep(time.Millisecond)
		}
	}
	if err := monitor.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
}

func TestNewHealthMonitorRejectsInvalidDependencies(t *testing.T) {
	if _, err := NewHealthMonitor(nil, healthServerLister{}, time.Minute); !errors.Is(err, ErrInvalidHealthMonitor) {
		t.Fatalf("nil service error = %v, want ErrInvalidHealthMonitor", err)
	}
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	if _, err := NewHealthMonitor(service, nil, time.Minute); !errors.Is(err, ErrInvalidHealthMonitor) {
		t.Fatalf("nil lister error = %v, want ErrInvalidHealthMonitor", err)
	}
	if _, err := NewHealthMonitor(service, healthServerLister{}, 0); !errors.Is(err, ErrInvalidHealthMonitor) {
		t.Fatalf("zero interval error = %v, want ErrInvalidHealthMonitor", err)
	}
}
