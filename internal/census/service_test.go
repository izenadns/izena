package census

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/server"
)

type immediateLocker struct{}

func (immediateLocker) Lock(ctx context.Context, run func(context.Context) error) error {
	return run(ctx)
}

type staticSource struct {
	snapshot Snapshot
	onRead   func()
}

func (s staticSource) readEnvironment(context.Context, uuid.UUID, db.EnvironmentTargets, int) (Snapshot, error) {
	if s.onRead != nil {
		s.onRead()
	}
	return s.snapshot, nil
}

type fakeEnvironmentLookup struct {
	env     uuid.UUID
	parents map[uuid.UUID]uuid.UUID
}

func (f fakeEnvironmentLookup) EnvironmentByID(_ context.Context, id uuid.UUID) (db.EnvironmentRecord, error) {
	if f.env != id {
		return db.EnvironmentRecord{}, db.ErrEnvironmentNotFound
	}
	return db.EnvironmentRecord{ID: id}, nil
}

func (f fakeEnvironmentLookup) ServerParents(_ context.Context, ids []uuid.UUID) (map[uuid.UUID]uuid.UUID, error) {
	out := make(map[uuid.UUID]uuid.UUID, len(ids))
	for _, id := range ids {
		out[id] = f.parents[id]
	}
	return out, nil
}

type fakeAuthorizer struct{}

func (fakeAuthorizer) CheckBrowser(context.Context, uuid.UUID) error { return nil }

func (fakeAuthorizer) AuthorizeEnvironmentView(ctx context.Context, principal authz.Principal, env uuid.UUID, list authz.EnvironmentPathLister) (authz.EnvironmentReadScope, error) {
	paths, err := list(ctx, principal, env, authz.RelationViewer)
	return authz.EnvironmentReadScope{Unrestricted: len(paths) == 0, Paths: paths}, err
}

type fakePathLister map[authz.Resource]authz.Relation

func (f fakePathLister) ListEnvironmentPaths(context.Context, authz.Principal, uuid.UUID, ...authz.Relation) (map[authz.Resource]authz.Relation, error) {
	return f, nil
}

func TestEnvironmentSummaryCountsExpandedRecords(t *testing.T) {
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
			{ID: primaryID, EnvironmentID: environmentID, storage: primaryID.String(), Provider: "fixture", Name: "Alpha", RecordModel: "rrsets", ZonesRead: true, ObservedAt: collectedAt},
			{ID: secondaryID, EnvironmentID: environmentID, storage: secondaryID.String(), Provider: "fixture", Name: "Beta", RecordModel: "records", ZonesRead: true, ObservedAt: collectedAt},
			{ID: emptyProviderID, EnvironmentID: environmentID, storage: emptyProviderID.String(), Provider: "fixture", Name: "Zero", RecordModel: "records", ZonesRead: true, ObservedAt: collectedAt},
		},
		Zones: []Zone{
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "z1", identity: server.ZoneIdentity{Object: "z1"}, ZoneName: "example.test.", Provider: "fixture-rrsets", Kind: "Native", DNSSEC: DNSSECSigned, Counts: &server.ObservedZoneCounts{ZoneCounts: server.ZoneCounts{RRsetsByType: map[string]int64{"A": 3, "TXT": 2}, RecordsByType: map[string]int64{"A": 10, "TXT": 4}}}},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "z2", identity: server.ZoneIdentity{Object: "z2"}, ZoneName: "corp.test.", Provider: "fixture-rrsets", Kind: "Primary", DNSSEC: DNSSECUnsigned, Counts: &server.ObservedZoneCounts{}},
			{EnvironmentID: environmentID, ServerID: secondaryID, ZoneID: "z3", identity: server.ZoneIdentity{Object: "z3"}, ZoneName: "edge.test.", Provider: "fixture-records", Kind: "primary", DNSSEC: DNSSECSigned, Counts: &server.ObservedZoneCounts{ZoneCounts: server.ZoneCounts{RecordsByType: map[string]int64{"a": 5}}}},
			{EnvironmentID: otherEnvironmentID, ServerID: uuid.New(), ZoneID: "z4", ZoneName: "staging.test.", Provider: "fixture-rrsets", Kind: "Native", DNSSEC: DNSSECSigned, Counts: &server.ObservedZoneCounts{ZoneCounts: server.ZoneCounts{RecordsByType: map[string]int64{"AAAA": 99}}}},
		},
	}

	summary := summarizeScopedEnvironment(snapshot, environmentID, nil)
	if summary.CollectedAt == nil || !summary.CollectedAt.Equal(collectedAt) {
		t.Fatalf("collected_at = %v, want %v", summary.CollectedAt, collectedAt)
	}
	if !summary.Zones.Complete || summary.Zones.DNSSEC != (DNSSECSummary{Signed: 2, Unsigned: 1}) ||
		!slices.Equal(summary.Zones.ByProvider, []BucketCount{{Key: "fixture-rrsets", Count: 2}, {Key: "fixture-records", Count: 1}}) ||
		!slices.Equal(summary.Zones.ByKind, []BucketCount{{Key: "primary", Count: 2}, {Key: "native", Count: 1}}) {
		t.Fatalf("unexpected zone breakdown: %+v", summary.Zones)
	}
	if !summary.Records.Complete || !slices.Equal(summary.Records.Models, []string{"records", "rrsets"}) ||
		!slices.Equal(summary.Records.ByType, []BucketCount{{Key: "A", Count: 15}, {Key: "TXT", Count: 4}}) {
		t.Fatalf("unexpected record breakdown: %+v", summary.Records)
	}
	if len(summary.Servers) != 3 || summary.Servers[0].RecordModel != "rrsets" || summary.Servers[1].RecordModel != "records" {
		t.Fatalf("server record models = %+v", summary.Servers)
	}
	if summary.Servers[0].RecordCount == nil || *summary.Servers[0].RecordCount != 14 {
		t.Fatalf("primary server record_count = %v, want 14 (expanded records, excluding rrset series)", summary.Servers[0].RecordCount)
	}
}

func TestSummarizeEnvironmentMarksIncompleteReads(t *testing.T) {
	environmentID := uuid.New()
	healthyID, failedID := uuid.New(), uuid.New()
	snapshot := Snapshot{
		AsOf:         time.Date(2026, time.December, 7, 19, 0, 0, 0, time.UTC),
		Environments: []Environment{{ID: environmentID, Name: "Production"}},
		Servers: []Server{
			{ID: healthyID, EnvironmentID: environmentID, storage: healthyID.String(), Provider: "fixture", Name: "Alpha", TestStatus: "passed", ZonesRead: true, Incomplete: true},
			{ID: failedID, EnvironmentID: environmentID, Name: "Beta", TestStatus: "failed", TestCode: "timeout", ZonesRead: false},
		},
		Zones: []Zone{{EnvironmentID: environmentID, ServerID: healthyID, ZoneID: "z1", identity: server.ZoneIdentity{Object: "z1"}, Kind: "Native", DNSSEC: DNSSECUnknown}},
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

func TestEnvironmentPendingFirstCollection(t *testing.T) {
	env := uuid.New()
	snapshot := Snapshot{
		Environments: []Environment{{ID: env}},
		Servers:      []Server{{EnvironmentID: env, ID: uuid.New(), Pending: true}},
	}
	s, err := NewService(staticSource{snapshot: snapshot}, fakeEnvironmentLookup{env: env}, fakeAuthorizer{}, fakePathLister{}.ListEnvironmentPaths, immediateLocker{})
	if err != nil {
		t.Fatal(err)
	}
	actor := authz.User(uuid.New())
	if _, err := s.Environment(t.Context(), actor, uuid.Nil); !errors.Is(err, authz.ErrNotFound) {
		t.Fatalf("nil environment: %v", err)
	}
	summary, err := s.Environment(t.Context(), actor, env)
	if err != nil {
		t.Fatal(err)
	}
	if !summary.RefreshPending || summary.CollectedAt != nil || len(summary.Servers) != 1 || summary.Servers[0].InventoryState != "pending" || summary.Zones.Complete || summary.Records.Complete {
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
			{ID: primaryID, EnvironmentID: environmentID, storage: primaryID.String(), Provider: "fixture", RecordModel: "rrsets", ZonesRead: true, Incomplete: true, ObservedAt: collectedAt},
			{ID: secondaryID, EnvironmentID: environmentID, TestStatus: "failed"},
		},
		Zones: []Zone{
			{EnvironmentID: uuid.New(), ServerID: primaryID, ZoneID: "allowed.test."},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "allowed.test.", identity: server.ZoneIdentity{Object: "allowed.test."}, ZoneName: "allowed.test.", Provider: "fixture-rrsets", Kind: "Native", DNSSEC: DNSSECSigned, Counts: &server.ObservedZoneCounts{ZoneCounts: server.ZoneCounts{RRsetsByType: map[string]int64{"A": 3, "TXT": 2}, RecordsByType: map[string]int64{"A": 10, "TXT": 4}}}},
			{EnvironmentID: environmentID, ServerID: primaryID, ZoneID: "hidden.test.", identity: server.ZoneIdentity{Object: "hidden.test."}, ZoneName: "hidden.test.", Provider: "fixture-rrsets", Kind: "Secondary", DNSSEC: DNSSECUnsigned, Counts: &server.ObservedZoneCounts{ZoneCounts: server.ZoneCounts{RRsetsByType: map[string]int64{"AAAA": 8}, RecordsByType: map[string]int64{"AAAA": 25}}}},
			{EnvironmentID: environmentID, ServerID: secondaryID, ZoneID: "other.test.", identity: server.ZoneIdentity{Object: "other.test."}, ZoneName: "other.test.", Provider: "fixture-rrsets", Kind: "Primary", DNSSEC: DNSSECSigned},
		},
	}

	lookup := fakeEnvironmentLookup{
		env:     environmentID,
		parents: map[uuid.UUID]uuid.UUID{primaryID: environmentID, secondaryID: environmentID, detachedID: environmentID},
	}
	paths := fakePathLister{}
	service, err := NewService(staticSource{snapshot: snapshot}, lookup, fakeAuthorizer{}, paths.ListEnvironmentPaths, immediateLocker{})
	if err != nil {
		t.Fatal(err)
	}
	actor := authz.User(uuid.New())
	read := func(grants ...authz.Resource) EnvironmentSummary {
		t.Helper()
		clear(paths)
		for _, grant := range grants {
			paths[grant] = authz.RelationViewer
		}
		result, err := service.Environment(t.Context(), actor, environmentID)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	summary := read(authz.Zone(environmentID, authz.ZoneTarget{ServerID: primaryID, ZoneID: "allowed.test."}))
	if len(summary.Servers) != 1 || summary.Servers[0].ID != primaryID || summary.CollectedAt != nil {
		t.Fatalf("scoped servers = %+v, want only primary", summary.Servers)
	}
	if summary.Servers[0].ZoneCount == nil || *summary.Servers[0].ZoneCount != 1 || summary.Servers[0].RecordCount == nil || *summary.Servers[0].RecordCount != 14 {
		t.Fatalf("scoped server counts = %+v, want 1 zone and 14 records", summary.Servers[0])
	}
	if !summary.Zones.Complete || summary.Zones.DNSSEC != (DNSSECSummary{Signed: 1}) ||
		!slices.Equal(summary.Zones.ByProvider, []BucketCount{{Key: "fixture-rrsets", Count: 1}}) ||
		!slices.Equal(summary.Zones.ByKind, []BucketCount{{Key: "native", Count: 1}}) {
		t.Fatalf("scoped zones = %+v", summary.Zones)
	}
	if !summary.Records.Complete || !slices.Equal(summary.Records.ByType, []BucketCount{{Key: "A", Count: 10}, {Key: "TXT", Count: 4}}) {
		t.Fatalf("scoped records = %+v", summary.Records)
	}
	// The other registration disappeared after the grant was resolved.
	serverSummary := read(authz.Server(environmentID, primaryID), authz.Server(environmentID, detachedID))
	if !serverSummary.Servers[0].Incomplete || serverSummary.Servers[0].RecordCount != nil || serverSummary.Records.Complete {
		t.Fatalf("whole-server summary must retain incomplete record status from hidden.test.: %+v / %+v", serverSummary.Servers[0], serverSummary.Records)
	}

	// A missing registration leaves the scoped summary uncollected.
	uncollectedSummary := read(authz.Server(environmentID, detachedID))
	if uncollectedSummary.CollectedAt != nil || len(uncollectedSummary.Servers) != 0 || uncollectedSummary.Zones.Complete || uncollectedSummary.Records.Complete {
		t.Fatalf("uncollected scoped summary = %+v, want pending uncollected state", uncollectedSummary)
	}

	// Detached server grants fail closed.
	clear(paths)
	paths[authz.Zone(environmentID, authz.ZoneTarget{ServerID: uuid.New(), ZoneID: "allowed.test."})] = authz.RelationViewer
	if _, err := service.Environment(t.Context(), actor, environmentID); !errors.Is(err, authz.ErrForbidden) {
		t.Fatalf("detached scope error = %v, want forbidden", err)
	}
}

func TestCensusWithholdsResultsWhenAccessNarrowsDuringRead(t *testing.T) {
	snapshot := mixedDirectory()
	env := snapshot.Environments[0].ID
	paths := fakePathLister{}
	source := staticSource{snapshot: snapshot, onRead: func() {
		paths[authz.Server(env, snapshot.Servers[0].ID)] = authz.RelationViewer
	}}
	s, err := NewService(source, fakeEnvironmentLookup{env: env}, fakeAuthorizer{}, paths.ListEnvironmentPaths, immediateLocker{})
	if err != nil {
		t.Fatal(err)
	}
	actor := authz.User(uuid.New())
	view, err := s.Environment(t.Context(), actor, env)
	if !errors.Is(err, authz.ErrForbidden) || len(view.Servers) > 0 {
		t.Fatal("returned an overview after access narrowed")
	}
	clear(paths)
	page, err := s.Directory(t.Context(), actor, env, DirectoryQuery{})
	if !errors.Is(err, authz.ErrForbidden) || len(page.Rows) > 0 {
		t.Fatal("returned directory rows after access narrowed")
	}
}

func (fakeEnvironmentLookup) RequestZoneRefresh(context.Context, uuid.UUID, []uuid.UUID) error {
	return nil
}
