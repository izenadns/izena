package census

import (
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
)

func TestCompactAuditDaysCollapsesDetachedServersAndNonLiveZones(t *testing.T) {
	envID := uuid.New()
	liveReadServer := uuid.New()
	liveUnreadServer := uuid.New()
	detachedServer := uuid.New()
	spoof1, spoof2, liveZone, offlineZone := "spoof-1.test.", "spoof-2.test.", "live.test.", "offline.test."

	compacted := compactAuditDays(
		[]db.DailyAuditEventCount{
			{EnvironmentID: nil, ResourceType: "user", Day: "2026-12-07", Status: "succeeded", Count: 9},
			{EnvironmentID: new(uuid.New()), ResourceType: "environment", Day: "2026-12-07", Status: "failed", Count: 100},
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

func TestCompactAuditCountsRetainsDeletedAndSystemBuckets(t *testing.T) {
	live := uuid.New()
	counts := compactAuditCounts([]db.AuditEventCount{
		{EnvironmentID: &live, Action: "server.test", Status: "succeeded", Count: 5},
		{EnvironmentID: new(uuid.New()), Action: "zone.update", Status: "failed", Count: 3},
		{EnvironmentID: new(uuid.New()), Action: "zone.update", Status: "failed", Count: 2},
		{Action: "user.create", Status: "succeeded", Count: 1},
	}, map[uuid.UUID]string{live: "production"})
	if len(counts) != 3 || counts[0].EnvironmentName != "none" || counts[1].EnvironmentName != "unknown" || counts[1].Count != 5 || counts[2].EnvironmentID != live {
		t.Fatalf("unexpected audit buckets: %+v", counts)
	}
}
