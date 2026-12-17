package census

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

type staticSource struct {
	snapshot Snapshot
	ok       bool
}

func (s staticSource) readEnvironment(context.Context, uuid.UUID, *censusScope) (Snapshot, error) {
	if !s.ok {
		return Snapshot{}, nil
	}
	return s.snapshot, nil
}

type fakeEnvironmentLookup struct {
	exists  map[uuid.UUID]bool
	parents map[uuid.UUID]uuid.UUID
	err     error
}

func (f fakeEnvironmentLookup) EnvironmentByID(_ context.Context, id uuid.UUID) (db.EnvironmentRecord, error) {
	if f.err != nil {
		return db.EnvironmentRecord{}, f.err
	}
	if !f.exists[id] {
		return db.EnvironmentRecord{}, db.ErrEnvironmentNotFound
	}
	return db.EnvironmentRecord{ID: id, Name: "Production"}, nil
}

func (f fakeEnvironmentLookup) ServerParents(_ context.Context, ids []uuid.UUID) (map[uuid.UUID]uuid.UUID, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := make(map[uuid.UUID]uuid.UUID, len(ids))
	for _, id := range ids {
		if parent, ok := f.parents[id]; ok {
			out[id] = parent
		}
	}
	return out, nil
}

type fakeAuthorizer struct {
	scope authz.EnvironmentReadScope
	err   error
}

func (fakeAuthorizer) CheckBrowser(context.Context, uuid.UUID) error { return nil }

func (f fakeAuthorizer) AuthorizeEnvironmentView(ctx context.Context, principal authz.Principal, environmentID uuid.UUID, listPaths authz.EnvironmentPathLister) (authz.EnvironmentReadScope, error) {
	if f.err != nil {
		return authz.EnvironmentReadScope{}, f.err
	}
	if f.scope.Unrestricted || len(f.scope.Paths) > 0 {
		return f.scope, nil
	}
	if listPaths != nil {
		paths, err := listPaths(ctx, principal, environmentID, authz.RelationViewer)
		if err != nil {
			return authz.EnvironmentReadScope{}, err
		}
		if len(paths) > 0 {
			return authz.EnvironmentReadScope{Paths: paths}, nil
		}
	}
	return authz.EnvironmentReadScope{Unrestricted: true}, nil
}

type fakePathLister struct {
	paths map[authz.Resource]authz.Relation
	err   error
}

func (f fakePathLister) ListEnvironmentPaths(context.Context, authz.Principal, uuid.UUID, ...authz.Relation) (map[authz.Resource]authz.Relation, error) {
	return f.paths, f.err
}

func TestServiceAuthorizesAndSummarizesEnvironment(t *testing.T) {
	environmentID := uuid.New()
	otherEnvironmentID := uuid.New()
	primaryID, secondaryID, emptyProviderID := uuid.New(), uuid.New(), uuid.New()
	collectedAt := time.Date(2026, time.December, 7, 19, 0, 0, 0, time.UTC)

	snapshot := Snapshot{
		AsOf: collectedAt.Add(time.Minute),

		Environments: []Environment{
			{ID: environmentID, Name: "Production"},
			{ID: otherEnvironmentID, Name: "Staging"},
		},
		Servers: []Server{
			{
				ID: primaryID, EnvironmentID: environmentID, Name: "Bilbo primary",
				Provider: "powerdns-authoritative", DaemonType: "authoritative", RecordModel: "rrsets",
				TestStatus: "passed", TestCode: "ok",
				ZonesRead: true, Incomplete: false, ObservedAt: collectedAt,
			},
			{
				ID: secondaryID, EnvironmentID: environmentID, Name: "Gasteiz edge",
				Provider: "cloudflare", DaemonType: "unknown", RecordModel: "records",
				TestStatus: "passed", TestCode: "ok",
				ZonesRead: true, Incomplete: false, ObservedAt: collectedAt,
			},
			{
				ID: emptyProviderID, EnvironmentID: environmentID, Name: "Zero zone server",
				Provider: "idle-provider", DaemonType: "unknown",
				TestStatus: "passed", TestCode: "ok", RecordModel: "records",
				ZonesRead: true, Incomplete: false, ObservedAt: collectedAt,
			},
		},
		Zones: []Zone{
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "z1", ZoneName: "example.test.", Provider: "powerdns-authoritative", Kind: "Native", DNSSEC: DNSSECSigned},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "z2", ZoneName: "corp.test.", Provider: "powerdns-authoritative", Kind: "Primary", DNSSEC: DNSSECUnsigned},
			{EnvironmentID: environmentID, ServerID: secondaryID, ZoneID: "z3", ZoneName: "edge.test.", Provider: "cloudflare", Kind: "primary", DNSSEC: DNSSECSigned},
			{EnvironmentID: otherEnvironmentID, ServerID: uuid.New(), ZoneID: "z4", ZoneName: "staging.test.", Provider: "powerdns-authoritative", Kind: "Native", DNSSEC: DNSSECSigned},
		},
		Records: []RecordCount{
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "z1", Model: "rrsets", Type: "A", Count: 3},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "z1", Model: "records", Type: "A", Count: 10},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "z1", Model: "rrsets", Type: "TXT", Count: 2},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "z1", Model: "records", Type: "TXT", Count: 4},
			{EnvironmentID: environmentID, ServerID: secondaryID, ZoneID: "z3", Model: "records", Type: "a", Count: 5},
			{EnvironmentID: otherEnvironmentID, ServerID: uuid.New(), ZoneID: "z4", Model: "records", Type: "AAAA", Count: 99},
		},
		AuditDays: []AuditDayCount{
			{EnvironmentID: environmentID, ResourceType: "rrset", Day: "2026-12-07", Status: "succeeded", Count: 7},
			{EnvironmentID: environmentID, ResourceType: "record", Day: "2026-12-07", Status: "failed", Count: 2},
			{EnvironmentID: environmentID, ResourceType: "grant", Day: "2026-11-28", Status: "succeeded", Count: 3},
			{EnvironmentID: environmentID, ResourceType: "zone", Day: "2026-11-01", Status: "succeeded", Count: 9},
			{EnvironmentID: otherEnvironmentID, ResourceType: "rrset", Day: "2026-12-07", Status: "succeeded", Count: 50},
		},
	}

	service, err := NewService(
		staticSource{snapshot: snapshot, ok: true},
		fakeEnvironmentLookup{exists: map[uuid.UUID]bool{environmentID: true}},
		fakeAuthorizer{},
		fakePathLister{},
	)
	if err != nil {
		t.Fatal(err)
	}

	summary, err := service.Environment(context.Background(), authz.User(uuid.New()), environmentID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.CollectedAt == nil || !summary.CollectedAt.Equal(collectedAt) {
		t.Fatalf("collected_at = %v, want %v", summary.CollectedAt, collectedAt)
	}
	if !summary.Zones.Complete {
		t.Fatalf("zones = %+v", summary.Zones)
	}
	if summary.Zones.DNSSEC != (DNSSECSummary{Signed: 2, Unsigned: 1, Unknown: 0}) {
		t.Fatalf("dnssec = %+v", summary.Zones.DNSSEC)
	}
	if len(summary.Zones.ByProvider) != 2 || summary.Zones.ByProvider[0] != (BucketCount{Key: "powerdns-authoritative", Count: 2}) || summary.Zones.ByProvider[1] != (BucketCount{Key: "cloudflare", Count: 1}) {
		t.Fatalf("by_provider = %+v", summary.Zones.ByProvider)
	}
	if len(summary.Zones.ByKind) != 2 || summary.Zones.ByKind[0] != (BucketCount{Key: "primary", Count: 2}) || summary.Zones.ByKind[1] != (BucketCount{Key: "native", Count: 1}) {
		t.Fatalf("by_kind = %+v", summary.Zones.ByKind)
	}
	if !summary.Records.Complete {
		t.Fatalf("records = %+v", summary.Records)
	}
	if len(summary.Records.Models) != 2 || summary.Records.Models[0] != "records" || summary.Records.Models[1] != "rrsets" {
		t.Fatalf("models = %+v", summary.Records.Models)
	}
	if len(summary.Servers) != 3 || summary.Servers[0].RecordModel != "rrsets" || summary.Servers[1].RecordModel != "records" {
		t.Fatalf("server record models = %+v", summary.Servers)
	}
	if summary.Servers[0].RecordCount == nil || *summary.Servers[0].RecordCount != 14 {
		t.Fatalf("primary server record_count = %v, want 14 (expanded records, excluding rrset series)", summary.Servers[0].RecordCount)
	}
	if len(summary.Records.ByType) != 2 || summary.Records.ByType[0] != (TypeCount{Type: "A", Count: 15}) || summary.Records.ByType[1] != (TypeCount{Type: "TXT", Count: 4}) {
		t.Fatalf("by_type = %+v", summary.Records.ByType)
	}
	if len(summary.AuditActivity) != AuditWindowDays {
		t.Fatalf("audit_activity length = %d, want %d", len(summary.AuditActivity), AuditWindowDays)
	}
	today := summary.AuditActivity[AuditWindowDays-1]
	if today.Day.Format("2006-01-02") != "2026-12-07" || today.Succeeded != 7 || today.Failed != 2 || today.Total != 9 {
		t.Fatalf("today audit = %+v", today)
	}
	if len(summary.AuditByResource) != 2 || summary.AuditByResource[0] != (BucketCount{Key: "records", Count: 9}) || summary.AuditByResource[1] != (BucketCount{Key: "access", Count: 3}) {
		t.Fatalf("audit_by_resource = %+v", summary.AuditByResource)
	}
}

func TestSummarizeEnvironmentMarksIncompleteReads(t *testing.T) {
	environmentID := uuid.New()
	healthyID, failedID := uuid.New(), uuid.New()
	snapshot := Snapshot{
		AsOf:         time.Date(2026, time.December, 7, 19, 0, 0, 0, time.UTC),
		Environments: []Environment{{ID: environmentID, Name: "Production"}},
		Servers: []Server{
			{ID: healthyID, EnvironmentID: environmentID, Name: "Alpha", TestStatus: "passed", ZonesRead: true, Incomplete: true},
			{ID: failedID, EnvironmentID: environmentID, Name: "Beta", TestStatus: "failed", TestCode: "timeout", ZonesRead: false},
		},
		Zones:   []Zone{{EnvironmentID: environmentID, ServerID: healthyID, ZoneID: "z1", Kind: "Native", DNSSEC: DNSSECUnknown}},
		Records: []RecordCount{{EnvironmentID: environmentID, ServerID: healthyID, ZoneID: "z1", Model: "rrsets", Type: "A", Count: 4}},
	}

	summary := summarizeScopedEnvironment(snapshot, environmentID, nil)
	if summary.Zones.Complete {
		t.Fatalf("expected incomplete zone summary: %+v", summary.Zones)
	}
	if summary.Records.Complete {
		t.Fatalf("expected incomplete record summary: %+v", summary.Records)
	}
	if summary.Servers[0].ZoneCount == nil || *summary.Servers[0].ZoneCount != 1 || summary.Servers[0].RecordCount != nil {
		t.Fatalf("alpha server counts = %+v", summary.Servers[0])
	}
	if summary.Servers[1].ZoneCount != nil || summary.Servers[1].RecordCount != nil {
		t.Fatalf("beta server counts = %+v", summary.Servers[1])
	}
}

func TestServiceAuthorizationAndPendingStates(t *testing.T) {
	environmentID := uuid.New()
	actor := authz.User(uuid.New())

	denied, _ := NewService(staticSource{}, fakeEnvironmentLookup{exists: map[uuid.UUID]bool{environmentID: true}}, fakeAuthorizer{err: authz.ErrForbidden}, fakePathLister{})
	if _, err := denied.Environment(context.Background(), actor, environmentID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("denied error = %v, want forbidden", err)
	}

	missing, _ := NewService(staticSource{}, fakeEnvironmentLookup{exists: map[uuid.UUID]bool{}}, fakeAuthorizer{}, fakePathLister{})
	if _, err := missing.Environment(context.Background(), actor, environmentID); !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("missing error = %v, want not found", err)
	}
	if _, err := missing.Environment(context.Background(), actor, uuid.Nil); !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("nil id error = %v, want not found", err)
	}

	pending, _ := NewService(staticSource{ok: false}, fakeEnvironmentLookup{exists: map[uuid.UUID]bool{environmentID: true}}, fakeAuthorizer{}, fakePathLister{})
	summary, err := pending.Environment(context.Background(), actor, environmentID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.CollectedAt != nil || len(summary.Servers) != 0 || len(summary.AuditActivity) != 0 || summary.Zones.Complete || summary.Records.Complete {
		t.Fatalf("pending summary = %+v", summary)
	}
}

func TestServiceSummarizesScopedZonesAndServersWithoutCrossZoneDisclosure(t *testing.T) {
	environmentID := uuid.New()
	primaryID, secondaryID, detachedID := uuid.New(), uuid.New(), uuid.New()
	collectedAt := time.Date(2026, time.December, 7, 19, 0, 0, 0, time.UTC)

	snapshot := Snapshot{
		AsOf:         collectedAt,
		Environments: []Environment{{ID: environmentID, Name: "Production"}},
		Servers: []Server{
			{
				ID: primaryID, EnvironmentID: environmentID, Name: "Bilbo primary",
				Provider: "powerdns-authoritative", TestStatus: "passed", TestCode: "ok",
				RecordModel: "rrsets", ZonesRead: true, Incomplete: true, ObservedAt: collectedAt,
			},
			{
				ID: secondaryID, EnvironmentID: environmentID, Name: "Gasteiz edge",
				Provider: "powerdns-authoritative", TestStatus: "failed", TestCode: "timeout",
				RecordModel: "rrsets", ZonesRead: false, Incomplete: false,
			},
		},
		Zones: []Zone{
			{EnvironmentID: uuid.New(), ServerID: primaryID, ZoneID: "allowed.test.", RecordsIncomplete: true},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "allowed.test.", ZoneName: "allowed.test.", Provider: "powerdns-authoritative", Kind: "Native", DNSSEC: DNSSECSigned, RecordsIncomplete: false},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "hidden.test.", ZoneName: "hidden.test.", Provider: "powerdns-authoritative", Kind: "Secondary", DNSSEC: DNSSECUnsigned, RecordsIncomplete: true},
			{EnvironmentID: environmentID, ServerID: secondaryID, ZoneID: "other.test.", ZoneName: "other.test.", Provider: "powerdns-authoritative", Kind: "Primary", DNSSEC: DNSSECSigned},
		},
		Records: []RecordCount{
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "allowed.test.", Model: "rrsets", Type: "A", Count: 3},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "allowed.test.", Model: "records", Type: "A", Count: 10},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "allowed.test.", Model: "rrsets", Type: "TXT", Count: 2},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "allowed.test.", Model: "records", Type: "TXT", Count: 4},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "hidden.test.", Model: "rrsets", Type: "AAAA", Count: 8},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "hidden.test.", Model: "records", Type: "AAAA", Count: 25},
		},
		AuditDays: []AuditDayCount{
			{EnvironmentID: environmentID, ResourceType: "grant", Day: "2026-12-07", Status: "succeeded", Count: 11},
			{EnvironmentID: environmentID, ServerID: primaryID, ResourceType: "server", Day: "2026-12-07", Status: "succeeded", Count: 5},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "allowed.test.", ResourceType: "rrset", Day: "2026-12-07", Status: "succeeded", Count: 3},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "allowed.test.", ResourceType: "dnssec", Day: "2026-12-07", Status: "failed", Count: 1},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "hidden.test.", ResourceType: "rrset", Day: "2026-12-07", Status: "succeeded", Count: 19},
			{EnvironmentID: environmentID, ServerID: secondaryID, ZoneID: "other.test.", ResourceType: "zone", Day: "2026-12-07", Status: "succeeded", Count: 8},
		},
	}

	lookup := fakeEnvironmentLookup{
		exists:  map[uuid.UUID]bool{environmentID: true},
		parents: map[uuid.UUID]uuid.UUID{primaryID: environmentID, secondaryID: environmentID},
	}
	zonePaths := fakePathLister{
		paths: map[authz.Resource]authz.Relation{
			authz.Zone(environmentID, authz.ZoneTarget{ServerID: primaryID, ZoneID: "allowed.test."}): authz.RelationViewer,
		},
	}
	service, err := NewService(staticSource{snapshot: snapshot, ok: true}, lookup, fakeAuthorizer{}, zonePaths)
	if err != nil {
		t.Fatal(err)
	}
	summary, err := service.Environment(t.Context(), authz.User(uuid.New()), environmentID)
	if err != nil {
		t.Fatal(err)
	}
	if len(summary.Servers) != 1 || summary.Servers[0].ID != primaryID {
		t.Fatalf("scoped servers = %+v, want only primary", summary.Servers)
	}
	if summary.Servers[0].ZoneCount == nil || *summary.Servers[0].ZoneCount != 1 || summary.Servers[0].RecordCount == nil || *summary.Servers[0].RecordCount != 14 {
		t.Fatalf("scoped server counts = %+v, want 1 zone and 14 records", summary.Servers[0])
	}
	if !summary.Zones.Complete || summary.Zones.DNSSEC != (DNSSECSummary{Signed: 1}) ||
		len(summary.Zones.ByProvider) != 1 || summary.Zones.ByProvider[0] != (BucketCount{Key: "powerdns-authoritative", Count: 1}) ||
		len(summary.Zones.ByKind) != 1 || summary.Zones.ByKind[0] != (BucketCount{Key: "native", Count: 1}) {
		t.Fatalf("scoped zones = %+v", summary.Zones)
	}
	if !summary.Records.Complete || len(summary.Records.ByType) != 2 || summary.Records.ByType[0] != (TypeCount{Type: "A", Count: 10}) || summary.Records.ByType[1] != (TypeCount{Type: "TXT", Count: 4}) {
		t.Fatalf("scoped records = %+v", summary.Records)
	}
	today := summary.AuditActivity[AuditWindowDays-1]
	if today.Succeeded != 3 || today.Failed != 1 || today.Total != 4 {
		t.Fatalf("scoped audit today = %+v, want 3 succeeded and 1 failed", today)
	}
	if len(summary.AuditByResource) != 2 || summary.AuditByResource[0] != (BucketCount{Key: "records", Count: 3}) || summary.AuditByResource[1] != (BucketCount{Key: "dnssec", Count: 1}) {
		t.Fatalf("scoped audit_by_resource = %+v", summary.AuditByResource)
	}

	// Whole-server scope includes server-level and all zone-level writes on primaryID, excluding environment-level and secondaryID.
	serverPaths := fakePathLister{
		paths: map[authz.Resource]authz.Relation{
			authz.Server(environmentID, primaryID): authz.RelationViewer,
		},
	}
	serverService, err := NewService(staticSource{snapshot: snapshot, ok: true}, lookup, fakeAuthorizer{}, serverPaths)
	if err != nil {
		t.Fatal(err)
	}
	serverSummary, err := serverService.Environment(t.Context(), authz.User(uuid.New()), environmentID)
	if err != nil {
		t.Fatal(err)
	}
	serverToday := serverSummary.AuditActivity[AuditWindowDays-1]
	if serverToday.Succeeded != 27 || serverToday.Failed != 1 || serverToday.Total != 28 {
		t.Fatalf("server-scoped audit today = %+v, want 27 succeeded and 1 failed", serverToday)
	}
	if !serverSummary.Servers[0].Incomplete || serverSummary.Servers[0].RecordCount != nil || serverSummary.Records.Complete {
		t.Fatalf("whole-server summary must retain incomplete record status from hidden.test.: %+v / %+v", serverSummary.Servers[0], serverSummary.Records)
	}

	// A missing registration leaves the scoped summary uncollected.
	uncollectedID := uuid.New()
	uncollectedLookup := fakeEnvironmentLookup{
		exists:  map[uuid.UUID]bool{environmentID: true},
		parents: map[uuid.UUID]uuid.UUID{uncollectedID: environmentID},
	}
	uncollectedPaths := fakePathLister{
		paths: map[authz.Resource]authz.Relation{
			authz.Server(environmentID, uncollectedID): authz.RelationViewer,
		},
	}
	uncollectedService, err := NewService(staticSource{snapshot: snapshot, ok: true}, uncollectedLookup, fakeAuthorizer{}, uncollectedPaths)
	if err != nil {
		t.Fatal(err)
	}
	uncollectedSummary, err := uncollectedService.Environment(t.Context(), authz.User(uuid.New()), environmentID)
	if err != nil {
		t.Fatal(err)
	}
	if uncollectedSummary.CollectedAt != nil || len(uncollectedSummary.Servers) != 0 || uncollectedSummary.Zones.Complete || uncollectedSummary.Records.Complete {
		t.Fatalf("uncollected scoped summary = %+v, want pending uncollected state", uncollectedSummary)
	}

	// Detached server grants fail closed.
	detachedPaths := fakePathLister{
		paths: map[authz.Resource]authz.Relation{
			authz.Zone(environmentID, authz.ZoneTarget{ServerID: detachedID, ZoneID: "allowed.test."}): authz.RelationViewer,
		},
	}
	detachedService, err := NewService(staticSource{snapshot: snapshot, ok: true}, lookup, fakeAuthorizer{}, detachedPaths)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := detachedService.Environment(t.Context(), authz.User(uuid.New()), environmentID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("detached scope error = %v, want forbidden", err)
	}
}

type changingAuthority struct {
	fakeAuthorizer
	after authz.EnvironmentReadScope
	calls int
}

func (a *changingAuthority) AuthorizeEnvironmentView(_ context.Context, _ authz.Principal, _ uuid.UUID, _ authz.EnvironmentPathLister) (authz.EnvironmentReadScope, error) {
	a.calls++
	if a.calls == 1 {
		return a.scope, nil
	}
	return a.after, nil
}

func TestCensusWithholdsResultsWhenAccessNarrowsDuringRead(t *testing.T) {
	env, id := uuid.New(), uuid.New()
	checker := &changingAuthority{fakeAuthorizer: fakeAuthorizer{scope: authz.EnvironmentReadScope{Unrestricted: true}},
		after: authz.EnvironmentReadScope{Paths: map[authz.Resource]authz.Relation{authz.Server(env, id): authz.RelationViewer}}}
	s, err := NewService(staticSource{snapshot: Snapshot{Environments: []Environment{{ID: env}}, Servers: []Server{{EnvironmentID: env, ID: uuid.New()}}}, ok: true},
		fakeEnvironmentLookup{exists: map[uuid.UUID]bool{env: true}}, checker, fakePathLister{})
	if err != nil {
		t.Fatal(err)
	}
	view, err := s.Environment(t.Context(), authz.User(uuid.New()), env)
	if !errors.Is(err, authz.ErrForbidden) || len(view.Servers) > 0 || checker.calls != 2 {
		t.Fatal("returned an observation after access narrowed")
	}
}
