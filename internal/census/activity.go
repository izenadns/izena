package census

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// BucketCount pairs a normalized category key with its observed count.
type BucketCount struct {
	Key   string
	Count int64
}

// AuditDaySummary holds administrative event counts for one UTC calendar day.
type AuditDaySummary struct {
	Day       time.Time
	Succeeded int64
	Failed    int64
	Started   int64
	Total     int64
}

func sortedBuckets(counts map[string]int64) []BucketCount {
	out := make([]BucketCount, 0, len(counts))
	for key, count := range counts {
		if count <= 0 {
			continue
		}
		out = append(out, BucketCount{Key: key, Count: count})
	}
	slices.SortFunc(out, func(a, b BucketCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Key, b.Key))
	})
	return out
}

func summarizeAudit(view Snapshot) ([]AuditDaySummary, []BucketCount) {
	endDay := view.AsOf.UTC().Truncate(24 * time.Hour)
	byDay := make(map[string]AuditDaySummary, AuditWindowDays)
	byResource := make(map[string]int64)
	for _, item := range view.auditDays {
		entry := byDay[item.Day]
		switch item.Status {
		case "succeeded":
			entry.Succeeded += item.Count
		case "failed":
			entry.Failed += item.Count
		case "started":
			entry.Started += item.Count
		default:
			continue
		}
		byDay[item.Day] = entry
		byResource[normalizeAuditResourceKey(item.ResourceType)] += item.Count
	}
	days := make([]AuditDaySummary, 0, AuditWindowDays)
	for offset := AuditWindowDays - 1; offset >= 0; offset-- {
		day := endDay.AddDate(0, 0, -offset)
		key := day.Format(time.DateOnly)
		entry := byDay[key]
		entry.Day = day
		entry.Total = entry.Succeeded + entry.Failed + entry.Started
		days = append(days, entry)
	}
	return days, sortedBuckets(byResource)
}

func normalizeAuditResourceKey(resourceType string) string {
	switch strings.ToLower(strings.TrimSpace(resourceType)) {
	case "rrset", "record":
		return "records"
	case "zone":
		return "zones"
	case "dnssec":
		return "dnssec"
	case "server":
		return "servers"
	case "grant":
		return "access"
	case "environment":
		return "environment"
	default:
		return "other"
	}
}
