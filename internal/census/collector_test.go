package census

import (
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/db"
)

func TestCompactAuditCountsRetainsDeletedAndSystemBuckets(t *testing.T) {
	live := uuid.New()
	counts := compactAuditCounts([]db.AuditEventCount{
		{EnvironmentID: &live, Action: "environment.create", Status: "succeeded", Count: 5},
		{EnvironmentID: new(uuid.New()), Action: "environment.update", Status: "failed", Count: 3},
		{EnvironmentID: new(uuid.New()), Action: "environment.update", Status: "failed", Count: 2},
		{Action: "user.create", Status: "succeeded", Count: 1},
	}, map[uuid.UUID]string{live: "production"})
	want := []AuditCount{
		{EnvironmentID: live, EnvironmentName: "production", Action: "environment.create", Status: "succeeded", Count: 5},
		{EnvironmentName: "unknown", Action: "environment.update", Status: "failed", Count: 5},
		{EnvironmentName: "none", Action: "user.create", Status: "succeeded", Count: 1},
	}
	if len(counts) != len(want) {
		t.Fatalf("unexpected audit buckets: %+v", counts)
	}
	for _, bucket := range want {
		if !slices.Contains(counts, bucket) {
			t.Errorf("missing bucket %+v", bucket)
		}
	}
}
