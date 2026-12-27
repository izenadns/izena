package census

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/izenadns/izena/internal/db"
)

// ServerSummary summarizes one configured server in the census.
type ServerSummary struct {
	Server
	ZoneCount      *int64
	RecordCount    *int64
	InventoryState string
}

// ZoneSummary summarizes observed zones, signing coverage, providers, and zone kinds.
type ZoneSummary struct {
	Complete   bool
	DNSSEC     DNSSECSummary
	ByProvider []BucketCount
	ByKind     []BucketCount
}

// DNSSECSummary counts observed zones by signing state.
type DNSSECSummary struct {
	Signed   int64
	Unsigned int64
	Unknown  int64
}

// RecordSummary summarizes observed records or RRsets across readable servers.
type RecordSummary struct {
	Complete bool
	Models   []string
	ByType   []BucketCount
}

func summarizeScopedEnvironment(view Snapshot, environmentID uuid.UUID, scope db.EnvironmentTargets) InventorySummary {
	asOf := view.AsOf
	var collectedAt *time.Time
	var pending bool

	resolved := resolve(view, environmentID, scope)
	var dnssec DNSSECSummary
	providerCounts := make(map[string]int64)
	kindCounts := make(map[string]int64)
	typeCounts := make(map[string]int64)
	for _, copy := range resolved.zones {
		zone := copy.observation(DNSSECUnknown)
		if zone.Counts != nil {
			resolved.servers[zone.ServerID].records += zone.Counts.RecordCount()
		}
		if copy.primary() != copy.Zone {
			continue
		}
		if zone.Counts != nil {
			for typ, count := range zone.Counts.RecordsByType {
				typeCounts[normalizeRecordType(typ)] += count
			}
		}
		switch zone.DNSSEC {
		case DNSSECSigned:
			dnssec.Signed++
		case DNSSECUnsigned:
			dnssec.Unsigned++
		default:
			dnssec.Unknown++
		}
		providerCounts[zone.Provider]++
		kindCounts[normalizeBucketKey(zone.Kind)]++
	}

	modelsSet := make(map[string]struct{})
	servers := make([]ServerSummary, 0, len(resolved.servers))
	recordsComplete := !resolved.incomplete
	for _, item := range resolved.servers {
		if item.RecordModel != "" {
			modelsSet[item.RecordModel] = struct{}{}
		}
		summary := ServerSummary{Server: item.Server, InventoryState: inventoryState(item.Server, asOf)}
		pending = pending || item.Pending
		if !item.ObservedAt.IsZero() {
			observed := item.ObservedAt.UTC()
			if collectedAt == nil || observed.Before(*collectedAt) {
				collectedAt = &observed
			}
		}
		if item.ZonesRead && !item.catalogGap {
			summary.ZoneCount = &item.zones
		}
		if item.Incomplete {
			recordsComplete = false
		} else {
			summary.RecordCount = &item.records
		}
		servers = append(servers, summary)
	}
	if scope != nil && len(servers) == 0 {
		// A registration can disappear between scope resolution and the read.
		return InventorySummary{}
	}
	slices.SortFunc(servers, func(a, b ServerSummary) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID.String(), b.ID.String()))
	})

	return InventorySummary{
		ExpiresAt: view.expiresAt, CollectedAt: collectedAt,
		RefreshPending: pending,
		Servers:        servers,
		Zones:          ZoneSummary{Complete: !resolved.incomplete, DNSSEC: dnssec, ByProvider: sortedBuckets(providerCounts), ByKind: sortedBuckets(kindCounts)},
		Records:        RecordSummary{Complete: recordsComplete, Models: slices.Sorted(maps.Keys(modelsSet)), ByType: sortedBuckets(typeCounts)},
	}
}

func inventoryState(item Server, now time.Time) string {
	switch {
	case item.Pending:
		return "pending"
	case !item.ZonesRead:
		return "unavailable"
	case !item.ObservedAt.IsZero() && now.Sub(item.ObservedAt) >= 15*time.Minute:
		return "stale"
	case item.Incomplete:
		return "partial"
	default:
		return "current"
	}
}

func normalizeBucketKey(raw string) string {
	normalized := strings.ToLower(strings.TrimSpace(raw))
	if normalized == "" {
		return "unknown"
	}
	return normalized
}

func normalizeRecordType(typ string) string {
	trimmed := strings.TrimSpace(typ)
	if trimmed == "" || strings.EqualFold(trimmed, "unknown") {
		return "unknown"
	}
	return strings.ToUpper(trimmed)
}
