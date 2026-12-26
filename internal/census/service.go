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
	"github.com/izenadns/izena/internal/locking"
)

// ErrUnavailable reports that census dependencies could not satisfy a read.
var ErrUnavailable = errors.New("census service unavailable")

// Source loads only the registrations included in this authorized view.
type Source interface {
	readEnvironment(context.Context, uuid.UUID, db.EnvironmentTargets, int) (Snapshot, error)
}

// EnvironmentLookup verifies live environment and server registrations.
type EnvironmentLookup interface {
	RequestZoneRefresh(context.Context, uuid.UUID, []uuid.UUID) error
	EnvironmentByID(context.Context, uuid.UUID) (db.EnvironmentRecord, error)
	ServerParents(context.Context, []uuid.UUID) (map[uuid.UUID]uuid.UUID, error)
}

// Authorizer enforces whole-environment or server/zone-scoped read access.
type Authorizer interface {
	AuthorizeEnvironmentView(context.Context, authz.Principal, uuid.UUID, authz.EnvironmentPathLister) (authz.EnvironmentReadScope, error)
	CheckBrowser(context.Context, uuid.UUID) error
}

// Service authorizes and summarizes environment slices from the platform census.
type Service struct {
	source     Source
	store      EnvironmentLookup
	authorizer Authorizer
	paths      authz.EnvironmentPathLister
	locker     locking.Locker
}

func NewService(source Source, store EnvironmentLookup, authorizer Authorizer, paths authz.EnvironmentPathLister, locker locking.Locker) (*Service, error) {
	if source == nil || store == nil || authorizer == nil || paths == nil || locker == nil {
		return nil, ErrUnavailable
	}
	return &Service{source: source, store: store, authorizer: authorizer, paths: paths, locker: locker}, nil
}

// EnvironmentSummary is the bounded overview projection of one environment's census.
type EnvironmentSummary struct {
	ExpiresAt       *time.Time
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

// Environment authorizes whole-environment or server/zone-scoped viewer access
// and summarizes the eligible reports for that scope.
func (s *Service) Environment(ctx context.Context, actor authz.Principal, environmentID uuid.UUID) (EnvironmentSummary, error) {
	return authorizedView(ctx, s, actor, environmentID, AuditWindowDays, func(view Snapshot, scope db.EnvironmentTargets) (EnvironmentSummary, error) {
		return summarizeScopedEnvironment(view, environmentID, scope), nil
	})
}

func (s *Service) environmentScope(ctx context.Context, actor authz.Principal, environmentID uuid.UUID) (db.EnvironmentTargets, authz.EnvironmentReadScope, error) {
	readScope, err := s.authorizer.AuthorizeEnvironmentView(ctx, actor, environmentID, s.paths)
	if errors.Is(err, authz.ErrInvalidResource) {
		return nil, readScope, authz.ErrNotFound
	} else if err != nil {
		return nil, readScope, err
	}
	if environmentID == uuid.Nil {
		return nil, readScope, authz.ErrNotFound
	}
	scope, err := readScope.Resolve(ctx, environmentID, s.store.ServerParents)
	if errors.Is(err, authz.ErrForbidden) {
		return nil, readScope, err
	}
	if err != nil {
		return nil, readScope, errors.Join(ErrUnavailable, err)
	}
	return scope, readScope, nil
}

func (s *Service) confirmScope(ctx context.Context, actor authz.Principal, environmentID uuid.UUID, readScope authz.EnvironmentReadScope) error {
	if actor.CredentialID == uuid.Nil {
		if err := s.authorizer.CheckBrowser(ctx, actor.ID); err != nil {
			return err
		}
	}
	current, err := s.authorizer.AuthorizeEnvironmentView(authz.FreshRead(ctx), actor, environmentID, s.paths)
	if err != nil {
		return err
	}
	if !current.Unrestricted && (readScope.Unrestricted || !maps.Equal(readScope.Paths, current.Paths)) {
		return authz.ErrForbidden
	}
	return nil
}

// Deliver only a projection verified against the caller's current access and
// the same participating registrations, listeners and publication identities.
func authorizedView[T any](ctx context.Context, s *Service, actor authz.Principal, environmentID uuid.UUID, days int, project func(Snapshot, db.EnvironmentTargets) (T, error)) (T, error) {
	var zero T
	scope, initial, err := s.environmentScope(ctx, actor, environmentID)
	if err != nil {
		return zero, err
	}
	snapshot, err := s.source.readEnvironment(ctx, environmentID, scope, days)
	if err != nil {
		return zero, errors.Join(ErrUnavailable, err)
	}
	if len(snapshot.Environments) == 0 {
		return zero, authz.ErrNotFound
	}
	result, err := project(snapshot, scope)
	if err != nil {
		return zero, err
	}
	if err := s.confirmScope(ctx, actor, environmentID, initial); err != nil {
		return zero, err
	}
	return result, nil
}

func summarizeScopedEnvironment(view Snapshot, environmentID uuid.UUID, scope db.EnvironmentTargets) EnvironmentSummary {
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
		return EnvironmentSummary{}
	}
	slices.SortFunc(servers, func(a, b ServerSummary) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID.String(), b.ID.String()))
	})

	activity, resources := summarizeAudit(view)
	return EnvironmentSummary{
		ExpiresAt: view.expiresAt, CollectedAt: collectedAt,
		RefreshPending:  pending,
		Servers:         servers,
		Zones:           ZoneSummary{Complete: !resolved.incomplete, DNSSEC: dnssec, ByProvider: sortedBuckets(providerCounts), ByKind: sortedBuckets(kindCounts)},
		Records:         RecordSummary{Complete: recordsComplete, Models: slices.Sorted(maps.Keys(modelsSet)), ByType: sortedBuckets(typeCounts)},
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
