package census

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

// ErrUnavailable reports that census dependencies could not satisfy a read.
var ErrUnavailable = errors.New("census service unavailable")

// Source loads only the registrations included in this authorized view.
type Source interface {
	readEnvironment(context.Context, uuid.UUID, *censusScope) (Snapshot, error)
}

// EnvironmentLookup verifies live environment and server registrations.
type EnvironmentLookup interface {
	EnvironmentByID(context.Context, uuid.UUID) (db.EnvironmentRecord, error)
	ServerParents(context.Context, []uuid.UUID) (map[uuid.UUID]uuid.UUID, error)
}

// EnvironmentPathLister resolves scoped viewer paths within an environment.
type EnvironmentPathLister interface {
	ListEnvironmentPaths(context.Context, authz.Principal, uuid.UUID, ...authz.Relation) (map[authz.Resource]authz.Relation, error)
}

// Authorizer enforces whole-environment or server/zone-scoped read access.
type Authorizer interface {
	AuthorizeEnvironmentView(context.Context, authz.Principal, uuid.UUID, authz.EnvironmentPathLister) (authz.EnvironmentReadScope, error)
	CheckBrowser(context.Context, uuid.UUID) error
}

// censusScope restricts an environment census projection to authorized servers and zones.
// A nil censusScope denotes whole-environment access; an empty non-nil censusScope matches nothing.
type censusScope struct {
	// Each visible server occurs once. True grants all of its zones.
	servers map[uuid.UUID]bool
	zones   map[authz.ZoneTarget]bool
}

func (s *censusScope) allows(serverID uuid.UUID, zoneID string) bool {
	return s == nil || s.servers[serverID] || s.zones[authz.ZoneTarget{ServerID: serverID, ZoneID: zoneID}]
}

// Service authorizes and summarizes environment slices from the platform census.
type Service struct {
	source     Source
	store      EnvironmentLookup
	authorizer Authorizer
	paths      EnvironmentPathLister
}

func NewService(source Source, store EnvironmentLookup, authorizer Authorizer, paths EnvironmentPathLister) (*Service, error) {
	if source == nil || store == nil || authorizer == nil || paths == nil {
		return nil, ErrUnavailable
	}
	return &Service{source: source, store: store, authorizer: authorizer, paths: paths}, nil
}

// EnvironmentSummary is the bounded overview projection of one environment's census.
type EnvironmentSummary struct {
	CollectedAt     *time.Time
	RefreshPending  bool
	Servers         []ServerSummary
	Zones           ZoneSummary
	Records         RecordSummary
	AuditActivity   []AuditDaySummary
	AuditByResource []BucketCount
}

// ServerSummary summarizes one configured server in the census.
type ServerSummary struct {
	ID             uuid.UUID
	Name           string
	Provider       string
	TestStatus     string
	TestCode       string
	ZonesRead      bool
	Incomplete     bool
	ZoneCount      *int64
	RecordCount    *int64
	RecordModel    string
	ObservedAt     *time.Time
	InventoryState string
	RefreshFailed  bool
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

// BucketCount pairs a normalized category key with its observed count.
type BucketCount struct {
	Key   string
	Count int64
}

// RecordSummary summarizes observed records or RRsets across readable servers.
type RecordSummary struct {
	Complete bool
	Models   []string
	ByType   []TypeCount
}

// TypeCount pairs a normalized DNS record type with its observed count.
type TypeCount struct {
	Type  string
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

// Environment authorizes whole-environment or server/zone-scoped viewer access
// and summarizes the eligible reports for that scope.
func (s *Service) Environment(ctx context.Context, actor authz.Principal, environmentID uuid.UUID) (EnvironmentSummary, error) {
	readScope, err := s.authorizer.AuthorizeEnvironmentView(ctx, actor, environmentID, s.paths.ListEnvironmentPaths)
	if errors.Is(err, authz.ErrInvalidResource) {
		return EnvironmentSummary{}, authz.ErrNotFound
	} else if err != nil {
		return EnvironmentSummary{}, err
	}
	if environmentID == uuid.Nil {
		return EnvironmentSummary{}, authz.ErrNotFound
	}
	var scope *censusScope
	if !readScope.Unrestricted {
		scope, err = s.resolveScope(ctx, environmentID, readScope.Paths)
		if err != nil {
			return EnvironmentSummary{}, err
		}
	}
	if _, err := s.store.EnvironmentByID(ctx, environmentID); errors.Is(err, db.ErrEnvironmentNotFound) {
		return EnvironmentSummary{}, authz.ErrNotFound
	} else if err != nil {
		return EnvironmentSummary{}, errors.Join(ErrUnavailable, err)
	}
	snapshot, err := s.source.readEnvironment(ctx, environmentID, scope)
	if err != nil {
		return EnvironmentSummary{}, errors.Join(ErrUnavailable, err)
	}
	summary := summarizeScopedEnvironment(snapshot, environmentID, scope)
	if actor.CredentialID == uuid.Nil {
		if err := s.authorizer.CheckBrowser(ctx, actor.ID); err != nil {
			return EnvironmentSummary{}, err
		}
	}
	current, err := s.authorizer.AuthorizeEnvironmentView(authz.FreshRead(ctx), actor, environmentID, s.paths.ListEnvironmentPaths)
	if err != nil {
		return EnvironmentSummary{}, err
	}
	if !current.Unrestricted && (readScope.Unrestricted || !maps.Equal(readScope.Paths, current.Paths)) {
		return EnvironmentSummary{}, authz.ErrForbidden
	}
	return summary, nil
}

func (s *Service) resolveScope(ctx context.Context, environmentID uuid.UUID, paths map[authz.Resource]authz.Relation) (*censusScope, error) {
	candidateSet := make(map[uuid.UUID]struct{}, len(paths))
	for path := range paths {
		if path.ServerID != uuid.Nil {
			candidateSet[path.ServerID] = struct{}{}
		}
	}
	if len(candidateSet) == 0 {
		return nil, authz.ErrForbidden
	}
	parents, err := s.store.ServerParents(ctx, slices.Collect(maps.Keys(candidateSet)))
	if err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	scope := &censusScope{servers: make(map[uuid.UUID]bool), zones: make(map[authz.ZoneTarget]bool)}
	for path := range paths {
		if path.Kind == authz.ResourceServer && parents[path.ServerID] == environmentID {
			scope.servers[path.ServerID] = true
		}
	}
	for path := range paths {
		if path.Kind == authz.ResourceZone && parents[path.ServerID] == environmentID && !scope.servers[path.ServerID] {
			scope.servers[path.ServerID] = false
			scope.zones[path.ZoneTarget] = true
		}
	}
	if len(scope.servers) == 0 {
		return nil, authz.ErrForbidden
	}
	return scope, nil
}

func uncollectedSummary() EnvironmentSummary {
	return EnvironmentSummary{
		Servers:         []ServerSummary{},
		Zones:           ZoneSummary{Complete: false, ByProvider: []BucketCount{}, ByKind: []BucketCount{}},
		Records:         RecordSummary{Complete: false, Models: []string{}, ByType: []TypeCount{}},
		AuditActivity:   []AuditDaySummary{},
		AuditByResource: []BucketCount{},
	}
}

func summarizeScopedEnvironment(view Snapshot, environmentID uuid.UUID, scope *censusScope) EnvironmentSummary {
	if environmentID == uuid.Nil || !containsEnvironment(view.Environments, environmentID) {
		return uncollectedSummary()
	}
	asOf := view.AsOf
	var collectedAt *time.Time
	var pending bool

	incomplete := make(map[uuid.UUID]bool)
	zonesPerServer := make(map[uuid.UUID]int64, len(view.Servers))
	selected := make(map[uuid.UUID]int64)
	if scope != nil {
		for target := range scope.zones {
			selected[target.ServerID]++
		}
	}
	var dnssec DNSSECSummary
	providerCounts := make(map[string]int64)
	kindCounts := make(map[string]int64)
	for _, zone := range view.Zones {
		if zone.EnvironmentID != environmentID || !scope.allows(zone.ServerID, zone.ZoneID) {
			continue
		}
		if zone.RecordsIncomplete {
			incomplete[zone.ServerID] = true
		}
		zonesPerServer[zone.ServerID]++
		switch zone.DNSSEC {
		case DNSSECSigned:
			dnssec.Signed++
		case DNSSECUnsigned:
			dnssec.Unsigned++
		default:
			dnssec.Unknown++
		}
		providerCounts[normalizeBucketKey(zone.Provider)]++
		kindCounts[normalizeBucketKey(zone.Kind)]++
	}

	recordsPerServer := make(map[uuid.UUID]int64, len(view.Servers))
	typeCounts := make(map[string]int64)
	modelsSet := make(map[string]struct{})
	for _, record := range view.Records {
		if record.EnvironmentID != environmentID || record.Model != "records" || !scope.allows(record.ServerID, record.ZoneID) {
			continue
		}
		recordsPerServer[record.ServerID] += record.Count
		typeCounts[normalizeRecordType(record.Type)] += record.Count
	}

	servers := make([]ServerSummary, 0, len(view.Servers))
	zonesComplete := true
	recordsComplete := true
	for _, item := range view.Servers {
		if item.EnvironmentID != environmentID {
			continue
		}
		if scope != nil {
			whole, visible := scope.servers[item.ID]
			if !visible {
				continue
			}
			if !whole && item.ZonesRead {
				// A pending observation may predate a grant or token scope.
				// Only report totals if it covers the selected zones.
				item.ZonesRead = !item.Pending || zonesPerServer[item.ID] == selected[item.ID]
				item.Incomplete = !item.ZonesRead || incomplete[item.ID]
				if !item.ZonesRead && zonesPerServer[item.ID] == 0 {
					item.ObservedAt = time.Time{}
					item.RefreshFailed = false
				}
			}
		}
		recordModel := item.RecordModel
		if recordModel != "" {
			modelsSet[recordModel] = struct{}{}
		}
		summary := ServerSummary{
			ID:             item.ID,
			Name:           item.Name,
			Provider:       item.Provider,
			TestStatus:     item.TestStatus,
			TestCode:       item.TestCode,
			ZonesRead:      item.ZonesRead,
			Incomplete:     item.Incomplete,
			RecordModel:    recordModel,
			InventoryState: inventoryState(item, asOf),
			RefreshFailed:  item.RefreshFailed,
		}
		pending = pending || item.Pending
		if !item.ObservedAt.IsZero() {
			observed := item.ObservedAt.UTC()
			summary.ObservedAt = &observed
			if collectedAt == nil || observed.Before(*collectedAt) {
				collectedAt = &observed
			}
		}
		if item.ZonesRead {
			count := zonesPerServer[item.ID]
			summary.ZoneCount = &count
		} else {
			zonesComplete = false
		}
		if item.ZonesRead && !item.Incomplete {
			count := recordsPerServer[item.ID]
			summary.RecordCount = &count
		} else {
			recordsComplete = false
		}
		servers = append(servers, summary)
	}
	if scope != nil && len(servers) == 0 {
		// A registration can disappear between scope resolution and the read.
		return uncollectedSummary()
	}
	slices.SortFunc(servers, func(a, b ServerSummary) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID.String(), b.ID.String()))
	})

	byProvider := sortedBuckets(providerCounts)
	byKind := sortedBuckets(kindCounts)

	byType := make([]TypeCount, 0, len(typeCounts))
	for typ, count := range typeCounts {
		byType = append(byType, TypeCount{Type: typ, Count: count})
	}
	slices.SortFunc(byType, func(a, b TypeCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Type, b.Type))
	})

	models := slices.Collect(maps.Keys(modelsSet))
	slices.Sort(models)

	activity, resources := summarizeAudit(view, environmentID, scope)
	return EnvironmentSummary{
		CollectedAt:     collectedAt,
		RefreshPending:  pending,
		Servers:         servers,
		Zones:           ZoneSummary{Complete: zonesComplete, DNSSEC: dnssec, ByProvider: byProvider, ByKind: byKind},
		Records:         RecordSummary{Complete: recordsComplete, Models: models, ByType: byType},
		AuditActivity:   activity,
		AuditByResource: resources,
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

func containsEnvironment(environments []Environment, id uuid.UUID) bool {
	for _, environment := range environments {
		if environment.ID == id {
			return true
		}
	}
	return false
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

func summarizeAudit(view Snapshot, environmentID uuid.UUID, scope *censusScope) ([]AuditDaySummary, []BucketCount) {
	endDay := view.AsOf.UTC().Truncate(24 * time.Hour)
	startKey := endDay.AddDate(0, 0, -(AuditWindowDays - 1)).Format(time.DateOnly)
	endKey := endDay.Format(time.DateOnly)
	byDay := make(map[string]AuditDaySummary, AuditWindowDays)
	byResource := make(map[string]int64)
	for _, item := range view.AuditDays {
		if item.EnvironmentID != environmentID || !scope.allows(item.ServerID, item.ZoneID) ||
			item.Count <= 0 || item.Day < startKey || item.Day > endKey {
			continue
		}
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
