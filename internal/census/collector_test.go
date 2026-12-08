package census

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/server"
)

type censusLists struct {
	environments []db.EnvironmentRecord
	servers      []db.ServerRecord
	audits       []db.AuditEventCount
	auditDays    []db.DailyAuditEventCount
	reads        []uuid.UUID
	mu           sync.Mutex
}

func (l *censusLists) ListEnvironmentBatch(context.Context, uuid.UUID, int) ([]db.EnvironmentRecord, error) {
	return l.environments, nil
}

func (l *censusLists) ListServerBatch(context.Context, uuid.UUID, int) ([]db.ServerRecord, error) {
	return l.servers, nil
}

func (l *censusLists) CountAuditEvents(context.Context) ([]db.AuditEventCount, error) {
	return l.audits, nil
}

func (l *censusLists) CountDailyAuditEvents(context.Context, time.Time) ([]db.DailyAuditEventCount, error) {
	return l.auditDays, nil
}

func (l *censusLists) ReadServerInventory(_ context.Context, record db.ServerRecord) (server.ServerInventory, error) {
	l.mu.Lock()
	l.reads = append(l.reads, record.ID)
	l.mu.Unlock()
	if record.Name == "unread" {
		return server.ServerInventory{}, errInvalidCollector
	}
	return server.ServerInventory{
		Zones:   []server.InventoryZone{{ID: "zone", Name: "example.test.", Kind: "Native", DNSSEC: server.DNSSECSigned}},
		Records: []server.InventoryRecord{{ZoneID: "zone", ZoneName: "example.test.", Model: "rrsets", Type: "A", Count: 3}},
	}, nil
}

type pacedLists struct {
	*censusLists
}

func (l pacedLists) ReadServerInventory(ctx context.Context, record db.ServerRecord) (server.ServerInventory, error) {
	if record.Name == "hung" {
		return server.ServerInventory{}, context.DeadlineExceeded
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < time.Minute {
		return server.ServerInventory{}, context.DeadlineExceeded
	}
	return l.censusLists.ReadServerInventory(ctx, record)
}

func TestCollectorPublishesASlowServerRead(t *testing.T) {
	passed := "passed"
	environmentID := uuid.New()
	primary, hung := uuid.New(), uuid.New()
	lists := pacedLists{censusLists: &censusLists{
		environments: []db.EnvironmentRecord{{ID: environmentID, Name: "Production"}},
		servers: []db.ServerRecord{
			{ID: primary, EnvironmentID: environmentID, Name: "primary", ProviderID: "powerdns", LastTestStatus: &passed},
			{ID: hung, EnvironmentID: environmentID, Name: "hung", ProviderID: "powerdns", LastTestStatus: &passed},
		},
	}}
	collector, err := New(lists.censusLists, lists.censusLists, lists, lists.censusLists, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, ok := collector.collect(context.Background(), time.Now())
	if !ok {
		t.Fatal("census pass was discarded")
	}
	if len(snapshot.Zones) != 1 || snapshot.Zones[0].ServerID != primary {
		t.Fatalf("zones = %+v", snapshot.Zones)
	}
	for _, item := range snapshot.Servers {
		switch item.ID {
		case primary:
			if !item.ZonesRead || item.Incomplete {
				t.Fatalf("slow server = %+v", item)
			}
		case hung:
			if item.ZonesRead || !item.Incomplete {
				t.Fatalf("hung server = %+v", item)
			}
		}
	}
}

func TestCollectorPublishesAFilterableSnapshot(t *testing.T) {
	passed, failed := "passed", "failed"
	timeoutCode := "timeout"
	environmentID, otherID := uuid.New(), uuid.New()
	reachable, down, broken := uuid.New(), uuid.New(), uuid.New()
	daemon := "authoritative"
	lists := &censusLists{
		environments: []db.EnvironmentRecord{{ID: environmentID, Name: "Production"}, {ID: otherID, Name: "Sandbox"}},
		servers: []db.ServerRecord{
			{ID: reachable, EnvironmentID: environmentID, Name: "primary", ProviderID: "powerdns", LastTestStatus: &passed, DiscoveredDaemonType: &daemon},
			{ID: down, EnvironmentID: environmentID, Name: "down", ProviderID: "powerdns", LastTestStatus: &failed, LastTestCode: &timeoutCode},
			{ID: broken, EnvironmentID: otherID, Name: "unread", ProviderID: "cloudflare", LastTestStatus: &passed},
		},
		audits:    []db.AuditEventCount{{EnvironmentID: &environmentID, Action: "zone.create", ResourceType: "zone", Status: "succeeded", Count: 4}},
		auditDays: []db.DailyAuditEventCount{{EnvironmentID: &environmentID, Day: "2026-12-07", Status: "succeeded", Count: 4}},
	}
	collector, err := New(lists, lists, lists, lists, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, ok := collector.collect(context.Background(), time.Now())
	if !ok {
		t.Fatal("census pass was discarded")
	}
	lists.mu.Lock()
	reads := len(lists.reads)
	lists.mu.Unlock()
	if len(snapshot.Environments) != 2 || len(snapshot.Servers) != 3 || reads != 2 {
		t.Fatalf("snapshot environments=%d servers=%d reads=%d", len(snapshot.Environments), len(snapshot.Servers), reads)
	}
	view := snapshot.ForEnvironment(environmentID)
	if len(view.Environments) != 1 || view.Environments[0].Name != "Production" || len(view.Servers) != 2 || len(view.Audit) != 1 {
		t.Fatalf("environment view = %+v", view)
	}
	if len(view.Zones) != 1 || view.Zones[0].ZoneName != "example.test." || view.Zones[0].ServerID != reachable ||
		view.Zones[0].ServerName != "primary" || view.Zones[0].EnvironmentName != "Production" ||
		len(view.Records) != 1 || view.Records[0].ZoneName != "example.test." || view.Records[0].Count != 3 {
		t.Fatalf("estate = zones %+v records %+v", view.Zones, view.Records)
	}
	if view.Audit[0].EnvironmentName != "Production" {
		t.Fatalf("audit = %+v", view.Audit)
	}
	if len(view.AuditDays) != 1 || view.AuditDays[0].Day != "2026-12-07" || view.AuditDays[0].Count != 4 {
		t.Fatalf("audit days = %+v", view.AuditDays)
	}
	for _, item := range snapshot.Servers {
		if item.ID == down && (item.TestStatus != "failed" || item.TestCode != "timeout" || item.ZonesRead || item.Incomplete) {
			t.Fatalf("failed server = %+v", item)
		}
		if item.ID == reachable && (!item.ZonesRead || item.Incomplete || item.DaemonType != "authoritative" || item.TestStatus != "passed") {
			t.Fatalf("reachable server = %+v", item)
		}
		if item.ID == broken && (item.ZonesRead || !item.Incomplete) {
			t.Fatalf("unread server = %+v", item)
		}
	}
	if empty := snapshot.ForEnvironment(uuid.Nil); len(empty.Environments) != 0 || len(empty.AuditDays) != 0 || len(empty.Audit) != 0 {
		t.Fatalf("ForEnvironment(uuid.Nil) = %+v, want empty view", empty)
	}
}

func TestCompactAuditDaysCollapsesDetachedServersAndNonLiveZones(t *testing.T) {
	envID := uuid.New()
	liveReadServer := uuid.New()
	liveUnreadServer := uuid.New()
	detachedServer := uuid.New()
	spoof1, spoof2, liveZone, offlineZone := "spoof-1.test.", "spoof-2.test.", "live.test.", "offline.test."

	compacted := compactAuditDays(
		[]db.DailyAuditEventCount{
			{EnvironmentID: nil, ResourceType: "user", Day: "2026-12-07", Status: "succeeded", Count: 9},
			{EnvironmentID: &envID, ServerID: &detachedServer, ZoneID: &spoof1, ResourceType: "zone", Day: "2026-12-07", Status: "succeeded", Count: 2},
			{EnvironmentID: &envID, ServerID: &liveReadServer, ZoneID: &spoof1, ResourceType: "zone", Day: "2026-12-07", Status: "failed", Count: 3},
			{EnvironmentID: &envID, ServerID: &liveReadServer, ZoneID: &spoof2, ResourceType: "zone", Day: "2026-12-07", Status: "failed", Count: 4},
			{EnvironmentID: &envID, ServerID: &liveReadServer, ZoneID: &liveZone, ResourceType: "rrset", Day: "2026-12-07", Status: "succeeded", Count: 5},
			{EnvironmentID: &envID, ServerID: &liveUnreadServer, ZoneID: &offlineZone, ResourceType: "rrset", Day: "2026-12-07", Status: "succeeded", Count: 6},
		},
		map[uuid.UUID]string{envID: "Production"},
		[]Server{
			{ID: liveReadServer, EnvironmentID: envID, ZonesRead: true},
			{ID: liveUnreadServer, EnvironmentID: envID, ZonesRead: false},
		},
		[]Zone{{EnvironmentID: envID, ServerID: liveReadServer, ZoneID: liveZone}},
	)
	if len(compacted) != 4 {
		t.Fatalf("compacted len = %d, want 4: %+v", len(compacted), compacted)
	}
	var total int64
	for _, item := range compacted {
		total += item.Count
		if item.ZoneID == spoof1 || item.ZoneID == spoof2 || item.ServerID == detachedServer {
			t.Fatalf("unexpected uncompacted spoofed/detached key: %+v", item)
		}
	}
	if total != 20 {
		t.Fatalf("compacted total = %d, want 20", total)
	}
}
