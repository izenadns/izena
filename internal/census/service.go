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

// Source returns the latest completed platform census pass.
type Source interface {
	Snapshot() (Snapshot, bool)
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
}

// censusScope restricts an environment census projection to authorized servers and zones.
// A nil censusScope denotes whole-environment access; an empty non-nil censusScope matches nothing.
type censusScope struct {
	Servers []uuid.UUID
	Zones   []authz.ZoneTarget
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
		return nil, errInvalidCollector
	}
	return &Service{source: source, store: store, authorizer: authorizer, paths: paths}, nil
}

// EnvironmentSummary is the bounded overview projection of one environment's census.
type EnvironmentSummary struct {
	CollectedAt     *time.Time
	Servers         []ServerSummary
	Zones           ZoneSummary
	Records         RecordSummary
	AuditActivity   []AuditDaySummary
	AuditByResource []BucketCount
}

// ServerSummary summarizes one configured server in the census.
type ServerSummary struct {
	ID          uuid.UUID
	Name        string
	Provider    string
	TestStatus  string
	TestCode    string
	ZonesRead   bool
	Incomplete  bool
	ZoneCount   *int64
	RecordCount *int64
	RecordModel string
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
// and summarizes the latest completed census pass for that scope.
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
	snapshot, ok := s.source.Snapshot()
	return summarizeScopedEnvironment(snapshot, ok, environmentID, scope), nil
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
	serverSet := make(map[uuid.UUID]struct{})
	for path := range paths {
		if path.Kind == authz.ResourceServer && parents[path.ServerID] == environmentID {
			serverSet[path.ServerID] = struct{}{}
		}
	}
	zoneSet := make(map[authz.ZoneTarget]struct{})
	for path := range paths {
		if path.Kind != authz.ResourceZone || parents[path.ServerID] != environmentID {
			continue
		}
		if _, wholeServer := serverSet[path.ServerID]; !wholeServer {
			zoneSet[path.ZoneTarget] = struct{}{}
		}
	}
	if len(serverSet) == 0 && len(zoneSet) == 0 {
		return nil, authz.ErrForbidden
	}
	return &censusScope{
		Servers: slices.Collect(maps.Keys(serverSet)),
		Zones:   slices.Collect(maps.Keys(zoneSet)),
	}, nil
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

func summarizeScopedEnvironment(snapshot Snapshot, ok bool, environmentID uuid.UUID, scope *censusScope) EnvironmentSummary {
	if !ok || !containsEnvironment(snapshot.Environments, environmentID) {
		return uncollectedSummary()
	}
	view := filterEnvironmentSnapshot(snapshot.ForEnvironment(environmentID), scope)
	if scope != nil && len(view.Servers) == 0 {
		// Scoped access requires at least one live server or zone grant in this
		// environment (verified by resolveScope). An empty filtered server slice
		// means the granted server was registered after CollectedAt and has not
		// yet been observed by a census pass.
		return uncollectedSummary()
	}
	collectedAt := view.CollectedAt.UTC()

	providerByServer := make(map[uuid.UUID]string, len(view.Servers))
	for _, item := range view.Servers {
		providerByServer[item.ID] = item.Provider
	}

	zonesPerServer := make(map[uuid.UUID]int64, len(view.Servers))
	var dnssec DNSSECSummary
	providerCounts := make(map[string]int64)
	kindCounts := make(map[string]int64)
	for _, zone := range view.Zones {
		zonesPerServer[zone.ServerID]++
		switch zone.DNSSEC {
		case DNSSECSigned:
			dnssec.Signed++
		case DNSSECUnsigned:
			dnssec.Unsigned++
		default:
			dnssec.Unknown++
		}
		provider := strings.TrimSpace(zone.Provider)
		if provider == "" {
			provider = providerByServer[zone.ServerID]
		}
		providerCounts[normalizeBucketKey(provider)]++
		kindCounts[normalizeBucketKey(zone.Kind)]++
	}

	recordsPerServer := make(map[uuid.UUID]int64, len(view.Servers))
	modelPerServer := make(map[uuid.UUID]string, len(view.Servers))
	typeCounts := make(map[string]int64)
	modelsSet := make(map[string]struct{})
	for _, record := range view.Records {
		model := strings.TrimSpace(record.Model)
		if model == "rrsets" {
			modelPerServer[record.ServerID] = "rrsets"
			continue
		}
		if model == "records" {
			recordsPerServer[record.ServerID] += record.Count
			typeCounts[normalizeRecordType(record.Type)] += record.Count
			if modelPerServer[record.ServerID] == "" {
				modelPerServer[record.ServerID] = "records"
			}
		}
	}

	servers := make([]ServerSummary, 0, len(view.Servers))
	zonesComplete := true
	recordsComplete := true
	for _, item := range view.Servers {
		recordModel := strings.TrimSpace(item.RecordModel)
		if recordModel == "" {
			recordModel = modelPerServer[item.ID]
		}
		if recordModel != "" {
			modelsSet[recordModel] = struct{}{}
		}
		summary := ServerSummary{
			ID:          item.ID,
			Name:        item.Name,
			Provider:    item.Provider,
			TestStatus:  item.TestStatus,
			TestCode:    item.TestCode,
			ZonesRead:   item.ZonesRead,
			Incomplete:  item.Incomplete,
			RecordModel: recordModel,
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

	return EnvironmentSummary{
		CollectedAt:     &collectedAt,
		Servers:         servers,
		Zones:           ZoneSummary{Complete: zonesComplete, DNSSEC: dnssec, ByProvider: byProvider, ByKind: byKind},
		Records:         RecordSummary{Complete: recordsComplete, Models: models, ByType: byType},
		AuditActivity:   buildAuditActivity(collectedAt, view.AuditDays),
		AuditByResource: buildAuditByResource(collectedAt, view.AuditDays),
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

func filterEnvironmentSnapshot(view Snapshot, scope *censusScope) Snapshot {
	if scope == nil {
		return view
	}
	wholeServers := make(map[uuid.UUID]struct{}, len(scope.Servers))
	visibleServers := make(map[uuid.UUID]struct{}, len(scope.Servers)+len(scope.Zones))
	for _, id := range scope.Servers {
		wholeServers[id] = struct{}{}
		visibleServers[id] = struct{}{}
	}
	zones := make(map[authz.ZoneTarget]struct{}, len(scope.Zones))
	for _, target := range scope.Zones {
		zones[target] = struct{}{}
		visibleServers[target.ServerID] = struct{}{}
	}
	zoneVisible := func(serverID uuid.UUID, zoneID string) bool {
		if _, ok := wholeServers[serverID]; ok {
			return true
		}
		_, ok := zones[authz.ZoneTarget{ServerID: serverID, ZoneID: zoneID}]
		return ok
	}
	auditVisible := func(serverID uuid.UUID, zoneID string) bool {
		if serverID == uuid.Nil {
			return false
		}
		if _, ok := wholeServers[serverID]; ok {
			return true
		}
		if zoneID == "" {
			return false
		}
		_, ok := zones[authz.ZoneTarget{ServerID: serverID, ZoneID: zoneID}]
		return ok
	}

	filtered := Snapshot{
		CollectedAt:  view.CollectedAt,
		Duration:     view.Duration,
		Environments: view.Environments,
		Servers:      make([]Server, 0, len(view.Servers)),
		Zones:        make([]Zone, 0, len(view.Zones)),
		Records:      make([]RecordCount, 0, len(view.Records)),
		AuditDays:    make([]AuditDayCount, 0, len(view.AuditDays)),
	}
	zoneIncompleteByServer := make(map[uuid.UUID]bool)
	for _, item := range view.Zones {
		if zoneVisible(item.ServerID, item.ZoneID) {
			filtered.Zones = append(filtered.Zones, item)
			if item.RecordsIncomplete {
				zoneIncompleteByServer[item.ServerID] = true
			}
		}
	}
	for _, item := range view.Servers {
		if _, ok := visibleServers[item.ID]; ok {
			if _, whole := wholeServers[item.ID]; !whole && item.ZonesRead {
				item.Incomplete = zoneIncompleteByServer[item.ID]
			}
			filtered.Servers = append(filtered.Servers, item)
		}
	}
	for _, item := range view.Records {
		if zoneVisible(item.ServerID, item.ZoneID) {
			filtered.Records = append(filtered.Records, item)
		}
	}
	for _, item := range view.AuditDays {
		if auditVisible(item.ServerID, item.ZoneID) {
			filtered.AuditDays = append(filtered.AuditDays, item)
		}
	}
	return filtered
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

func buildAuditActivity(collectedAt time.Time, counts []AuditDayCount) []AuditDaySummary {
	byDay := make(map[string]AuditDaySummary, len(counts))
	for _, item := range counts {
		entry := byDay[item.Day]
		switch item.Status {
		case "succeeded":
			entry.Succeeded += item.Count
		case "failed":
			entry.Failed += item.Count
		case "started":
			entry.Started += item.Count
		}
		byDay[item.Day] = entry
	}
	endDay := collectedAt.UTC().Truncate(24 * time.Hour)
	days := make([]AuditDaySummary, 0, AuditWindowDays)
	for offset := AuditWindowDays - 1; offset >= 0; offset-- {
		day := endDay.AddDate(0, 0, -offset)
		key := day.Format("2006-01-02")
		entry := byDay[key]
		entry.Day = day
		entry.Total = entry.Succeeded + entry.Failed + entry.Started
		days = append(days, entry)
	}
	return days
}

func buildAuditByResource(collectedAt time.Time, counts []AuditDayCount) []BucketCount {
	endDay := collectedAt.UTC().Truncate(24 * time.Hour)
	startKey := endDay.AddDate(0, 0, -(AuditWindowDays - 1)).Format("2006-01-02")
	endKey := endDay.Format("2006-01-02")

	byResource := make(map[string]int64)
	for _, item := range counts {
		if item.Count <= 0 || item.Day < startKey || item.Day > endKey {
			continue
		}
		switch item.Status {
		case "succeeded", "failed", "started":
			byResource[normalizeAuditResourceKey(item.ResourceType)] += item.Count
		}
	}

	out := make([]BucketCount, 0, len(byResource))
	for key, count := range byResource {
		out = append(out, BucketCount{Key: key, Count: count})
	}
	slices.SortFunc(out, func(a, b BucketCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Key, b.Key))
	})
	return out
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
