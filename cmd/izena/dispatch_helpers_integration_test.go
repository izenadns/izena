//go:build integration

package main

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/connection"
	"github.com/izenadns/izena/internal/jobs"
)

type stubDNS struct {
	connector.Client
	probeFail      atomic.Bool
	writes         atomic.Int32
	reads          atomic.Int64
	onZone         func(context.Context, *connector.Zone)
	readback       bool
	onList         func(context.Context) error
	onCapabilities func(context.Context) error
}

func (*stubDNS) Describe() connector.Description {
	return connector.Description{
		ID:   "fixture.dns",
		Name: "Fixture DNS",
		ConnectionFields: []connector.ConnectionField{
			{Key: "endpoint", URL: true, Required: true},
			{Key: "token", Secret: true, Required: true, Editable: true},
		},
	}
}

func (*stubDNS) PrepareSettings(_ context.Context, settings map[string]string) (connector.PreparedSettings, error) {
	base := strings.TrimSpace(settings["endpoint"])
	if base == "" {
		return connector.PreparedSettings{}, connector.ErrInvalidServerURL
	}
	return connector.PreparedSettings{
		Settings:  map[string]string{"endpoint": base},
		TargetKey: base,
	}, nil
}

func (p *stubDNS) Connect(connector.ConnectionConfig) (connector.Client, error) {
	return p, nil
}

func (p *stubDNS) Probe(context.Context) (connector.Profile, error) {
	if p.probeFail.Load() {
		return connector.Profile{}, connector.ErrUnavailable
	}
	return connector.Profile{DaemonType: "authoritative", Version: "5.0.0"}, nil
}

func (p *stubDNS) Capabilities(ctx context.Context) (connector.ServerCapabilities, error) {
	if p.onCapabilities != nil {
		if err := p.onCapabilities(ctx); err != nil {
			return connector.ServerCapabilities{}, err
		}
	}
	return connector.ServerCapabilities{Provider: "fixture.dns", RecordModel: connector.RecordModelRRsets}, nil
}

func (p *stubDNS) ListZonesPage(ctx context.Context, _ connector.PageInput) (connector.Page[connector.ZoneMetadata], error) {
	if p.onList != nil {
		if err := p.onList(ctx); err != nil {
			return connector.Page[connector.ZoneMetadata]{}, err
		}
	}
	signed := true
	return connector.Page[connector.ZoneMetadata]{
		Items: []connector.ZoneMetadata{{ID: "example.test.", Name: "example.test.", Kind: "Native", DNSSEC: &signed}},
	}, nil
}

func (p *stubDNS) GetZone(ctx context.Context, id string) (connector.Zone, error) {
	zone := connector.Zone{
		ID:           id,
		Name:         id,
		Serial:       new(p.reads.Add(1)),
		Kind:         "Native",
		Capabilities: &connector.ZoneCapabilities{RecordModel: connector.RecordModelRRsets},
		RRsets: []connector.RRset{
			{Name: id, Type: "SOA", TTL: 3600, Records: []connector.Record{{Content: "ns1.example.test. hostmaster.example.test. 1 3600 600 86400 60"}}},
			{Name: id, Type: "A", TTL: 300, Records: []connector.Record{{Content: "192.0.2.1"}, {Content: "192.0.2.2"}}},
		},
		PublishedRRsets: []connector.PublishedRRset{
			{Name: id, Type: "DNSKEY", Records: []string{"257 3 13 key-material"}},
		},
	}
	if p.onZone != nil {
		p.onZone(ctx, &zone)
	}
	return zone, ctx.Err()
}

func (*stubDNS) CheckZoneExists(_ context.Context, id string) error {
	if id == "example.test." || id == "new.test." {
		return nil
	}
	return connector.ErrNotFound
}

func (p *stubDNS) SetDNSSEC(context.Context, string, bool) error {
	p.writes.Add(1)
	return nil
}

func (p *stubDNS) GetDNSSEC(context.Context, string) (connector.DNSSEC, error) {
	if p.readback {
		return connector.DNSSEC{Enabled: true}, nil
	}
	return connector.DNSSEC{}, connector.ErrUnavailable
}

func dispatchTarget(t *testing.T, f *environmentHTTPFixture, provider connector.Provider) (db.ServerRecord, string) {
	t.Helper()
	ctx, now := f.ctx, time.Now().UTC()
	env, err := f.pool.CreateEnvironment(ctx, db.EnvironmentRecord{ID: uuid.New(), Name: uuid.NewString(), CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.pool.DeleteEnvironment(ctx, env.ID); err != nil && !errors.Is(err, db.ErrEnvironmentNotFound) {
			t.Errorf("delete dispatch environment: %v", err)
		}
	})
	record, err := f.pool.CreateServer(ctx, db.ServerRecord{
		ID: uuid.New(), EnvironmentID: env.ID, Name: "primary", ProviderID: provider.Describe().ID,
		TargetKey: uuid.NewString(), CreatedAt: now, UpdatedAt: now, ConfigurationUpdatedAt: now,
		LastTestStatus: new("passed"), LastTestCode: new("ok"), DiscoveredDaemonType: new("authoritative"), LastTestedAt: &now,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := f.pool.DeleteServer(ctx, env.ID, record.ID); err != nil && !errors.Is(err, db.ErrServerNotFound) {
			t.Errorf("delete dispatch server: %v", err)
		}
	})
	return record, "/api/v1/environments/" + env.ID.String() + "/servers/" + record.ID.String()
}

// These dispatch fixtures deliberately interrupt local execution.
// Supply a condition for the fresh registration before injecting the fault.
func dispatchCondition(t *testing.T, f *environmentHTTPFixture, row db.ServerRecord, id string) string {
	t.Helper()
	version, err := f.serverService.ZoneContext(row, id, "")
	if err != nil {
		t.Fatal(err)
	}
	return version
}

func expireDispatch(t *testing.T, f *environmentHTTPFixture, id uuid.UUID) {
	t.Helper()
	if _, err := f.auditDB.ExecContext(f.ctx, "UPDATE dns_dispatch_targets SET deadline = 0 WHERE id IN (SELECT id FROM audit_events WHERE server_id = $1)", id); err != nil {
		t.Fatal(err)
	}
}

func peerFixture(t *testing.T, f *environmentHTTPFixture, provider connector.Provider) *environmentHTTPFixture {
	t.Helper()
	_, engine := db.TestDatabase(t)
	if engine == connection.PostgreSQL {
		return newEnvironmentHTTPFixture(t, provider)
	}
	return f
}

func startBackground(t *testing.T, f *environmentHTTPFixture, provider connector.Provider) {
	t.Helper()
	queue := jobs.New(f.pool, f.serverService, f.reports, jobs.Config{
		Providers: []string{provider.Describe().ID}, Key: f.workKey, HealthTimeout: time.Second, ActionTimeout: time.Minute,
	})
	if err := queue.Start(f.ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
		defer cancel()
		if err := queue.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	f.zoneOptions.Flush = queue.EnqueueFlush
	f.serve(t)
}
