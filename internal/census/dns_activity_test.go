package census

import (
	"slices"
	"testing"
)

func TestDNSActivityGroupsRecordModels(t *testing.T) {
	counts := make(map[string]int64)
	for kind, n := range map[string]int64{"rrset": 7, "record": 2, "zone": 3, "server": 2, "dnssec": 1} {
		counts[normalizeAuditResourceKey(kind)] += n
	}
	if got := sortedBuckets(counts); !slices.Equal(got, []BucketCount{{"records", 9}, {"zones", 3}, {"servers", 2}, {"dnssec", 1}}) {
		t.Fatalf("DNS activity = %+v", got)
	}
}
