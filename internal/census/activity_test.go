package census

import (
	"slices"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/db"
)

func TestAuditActivityUsesUTCAndGroupsWritesByResource(t *testing.T) {
	snapshot := Snapshot{
		AsOf: time.Date(2026, 12, 8, 1, 0, 0, 0, time.FixedZone("east", 3*60*60)),
		auditDays: []db.DailyAuditEventCount{
			{ResourceType: "environment", Day: "2026-12-07", Status: "succeeded", Count: 7},
			{ResourceType: "environment", Day: "2026-12-07", Status: "failed", Count: 2},
			{ResourceType: "GRANT", Day: "2026-11-28", Status: "succeeded", Count: 3},
		},
	}
	days, resources := summarizeAudit(snapshot)
	if len(days) != AuditWindowDays {
		t.Fatalf("audit_activity length = %d, want %d", len(days), AuditWindowDays)
	}
	today := days[AuditWindowDays-1]
	if today.Day.Format("2006-01-02") != "2026-12-07" || today.Succeeded != 7 || today.Failed != 2 || today.Total != 9 {
		t.Fatalf("today audit = %+v", today)
	}
	if days[0].Total != 0 || days[0].Day.Format(time.DateOnly) != "2026-11-18" {
		t.Fatalf("first activity day = %+v", days[0])
	}
	if !slices.Equal(resources, []BucketCount{{Key: "environment", Count: 9}, {Key: "access", Count: 3}}) {
		t.Fatalf("audit_by_resource = %+v", resources)
	}
}
