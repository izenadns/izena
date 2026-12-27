package server

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/providerlimit"
)

func TestReadCannotSpanExclusionAndReadmission(t *testing.T) {
	store := &serverTestStore{}
	service, r := testZoneReader(t, store, &zoneReadClient{}, serverTestAuthorizer{})
	record := store.records[r.Parent.ID]
	record.StorageConfirmed, record.LastTestStatus = true, new("passed")
	record.Members = []db.ServerEndpoint{record.Endpoint()}
	_, err := readMember(t.Context(), service, record, uuid.Nil, func(uuid.UUID, connector.Client) (string, error) {
		current := record
		for _, status := range []string{"failed", "passed"} {
			observed := TestResult{Status: status, Members: []MemberHealth{{ID: record.ID, Status: status}}}
			current = recordWithTestResult(current, observed, time.Now())
		}
		store.records[record.ID] = current
		return "obsolete response", nil
	})
	if !errors.Is(err, ErrServerChanged) {
		t.Fatalf("read returned after route was re-admitted: %v", err)
	}
}

func TestBackgroundProbePreservesConfigurationTime(t *testing.T) {
	store := &serverTestStore{}
	probe := &serverTestClient{profile: connector.Profile{DaemonType: "Authoritative", Version: "5.0.0"}}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{}, testProviderForClient(probe))
	created, err := service.Create(context.Background(), authz.User(uuid.New()), uuid.New(), fixtureCreate("primary", "https://dns.example.test", "localhost", "secret"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	updatedAt := store.records[created.ID].UpdatedAt

	record := store.records[created.ID]
	if err := service.PersistHealth(t.Context(), record, service.ProbeHealth(t.Context(), record, time.Second)); err != nil {
		t.Fatal(err)
	}
	if probe.calls != 2 || store.diagnostics != 1 {
		t.Fatalf("health check calls=%d diagnostics=%d, want two probes and one diagnostic update", probe.calls, store.diagnostics)
	}
	if !store.records[created.ID].UpdatedAt.Equal(updatedAt) {
		t.Fatal("background health check changed the server configuration revision")
	}
}

func TestBackgroundProbeMarksUnavailableCredentialsAsFailed(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	created, err := service.Create(context.Background(), authz.User(uuid.New()), uuid.New(), fixtureCreate("primary", "https://dns.example.test", "localhost", "secret"))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	record := store.records[created.ID]
	credential := record.EncryptedSecrets["api_key"]
	credential.Version++
	record.EncryptedSecrets["api_key"] = credential
	if err := service.PersistHealth(t.Context(), record, service.ProbeHealth(t.Context(), record, time.Second)); err != nil {
		t.Fatal(err)
	}
	updated := store.records[created.ID]
	if updated.LastTestStatus == nil || *updated.LastTestStatus != "failed" {
		t.Fatalf("last test status = %v, want failed", updated.LastTestStatus)
	}
	if updated.LastTestCode == nil || *updated.LastTestCode != "invalid_server" {
		t.Fatalf("last test code = %v, want invalid_server", updated.LastTestCode)
	}
}

func TestAdmissionNeedsIndependentEvidence(t *testing.T) {
	passed := TestResult{Status: "passed", Code: stringPointer("ok")}
	healthy := memberCheck{TestResult: passed, signature: "current"}
	divergent := memberCheck{TestResult: passed, signature: "other"}
	survivor := healthy
	survivor.survivor = true
	delayed := memberCheck{TestResult: TestResult{Deferred: &providerlimit.Deferred{RetryAfter: time.Minute}}}
	offline := memberCheck{TestResult: failedProbeResult(connector.ErrUnavailable)}
	for _, test := range []struct {
		name                  string
		first, second         memberCheck
		wantFirst, wantSecond bool
		conflict              bool
	}{
		{"no survivor", healthy, divergent, false, false, true},
		{"matching", healthy, healthy, true, true, false},
		{"trusted survivor", survivor, divergent, true, false, false},
		{"one return", healthy, offline, true, false, false},
		{"unchecked", healthy, delayed, false, false, false},
		{"reachable but unauthorized", healthy, memberCheck{TestResult: failedProbeResult(connector.ErrAuthentication)}, false, false, false},
		{"deferred with survivor", survivor, delayed, true, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			for _, reverse := range []bool{false, true} {
				checks := []memberCheck{test.first, test.second}
				want := []bool{test.wantFirst, test.wantSecond}
				if reverse {
					slices.Reverse(checks)
					slices.Reverse(want)
				}
				r := db.ServerRecord{StorageConfirmed: true, Members: []db.ServerEndpoint{{ID: uuid.New()}, {ID: uuid.New()}}}
				got := decideHealth(r, checks)
				updated := recordWithTestResult(r, got, time.Now())
				if test.conflict != got.StorageConflict {
					t.Fatal("incorrect storage conflict disposition")
				}
				if test.second.Deferred != nil && got.Deferred != test.second.Deferred {
					t.Fatal("lost retry floor")
				}
				for i, m := range r.Members {
					if ok := updated.IsRouteEligible(m.ID); ok != want[i] {
						t.Fatalf("reverse=%t member %d eligible=%t", reverse, i, ok)
					}
				}
			}
		})
	}
}

func TestIncompleteComparisonPreservesKnownMismatch(t *testing.T) {
	healthy, rejected := uuid.New(), uuid.New()
	r := db.ServerRecord{StorageConfirmed: true, Members: []db.ServerEndpoint{
		{ID: healthy, LastTestStatus: new("passed"), LastTestCode: new("ok")},
		{ID: rejected, LastTestStatus: new("failed"), LastTestCode: new("storage_mismatch")},
	}}
	floor := &providerlimit.Deferred{RetryAfter: time.Minute}
	for _, peer := range []TestResult{{Status: "passed"}, failedProbeResult(connector.ErrUnavailable)} {
		result := decideHealth(r, []memberCheck{
			{TestResult: TestResult{Deferred: floor}, survivor: true},
			{TestResult: peer, signature: "unverified"},
		})
		updated := recordWithTestResult(r, result, time.Now())
		if result.Deferred != floor || result.Status != "passed" || !updated.IsRouteEligible(healthy) ||
			updated.IsRouteEligible(rejected) || !updated.StorageMismatch() {
			t.Fatalf("deferral discarded the survivor, conflict or retry floor: %+v", result)
		}
	}
	// Two probes passed, but a third exhausted the sweep before comparison.
	r.Members = append(r.Members, db.ServerEndpoint{ID: uuid.New(), LastTestStatus: new("passed")})
	pass := TestResult{Status: "passed"}
	partial := decideHealth(r, []memberCheck{{TestResult: pass, survivor: true}, {TestResult: pass}, {survivor: true}})
	updated := recordWithTestResult(r, partial, time.Now())
	lost := memberCheck{TestResult: TestResult{Status: "failed", TransportLost: true}, survivor: true}
	alone := decideHealth(updated, []memberCheck{lost, {TestResult: pass, signature: "unverified"}, lost})
	if !updated.StorageMismatch() || recordWithTestResult(updated, alone, time.Now()).IsRouteEligible(rejected) {
		t.Fatal("an incomplete comparison let a mismatched endpoint become the only route")
	}
}

func TestHealthKeepsIndependentLossAcrossCatalogChange(t *testing.T) {
	row := db.ServerRecord{ID: uuid.New(), TargetKey: "lost", StorageConfirmed: true, LastTestStatus: new("passed")}
	row.Members = []db.ServerEndpoint{row.Endpoint(),
		{ID: uuid.New(), TargetKey: "live", LastTestStatus: new("passed")},
		{ID: uuid.New(), TargetKey: "returning", LastTestStatus: new("failed")},
	}
	store := &serverTestStore{records: map[uuid.UUID]db.ServerRecord{row.ID: row}, inventory: db.InventoryRevision{ServerID: row.ID, Revision: 2}}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	result := TestResult{Status: "passed", Code: new("ok"), CatalogRevision: &db.InventoryRevision{ServerID: row.ID, Revision: 1},
		Members: []MemberHealth{
			{ID: row.ID, TransportLost: true, Status: "failed", Code: new("unavailable")},
			{ID: row.Members[1].ID, Status: "passed", Code: new("ok")},
			{ID: row.Members[2].ID, Status: "failed", Code: new("storage_mismatch")},
		}}
	if err := service.PersistHealth(t.Context(), row, result); err != nil {
		t.Fatal(err)
	}
	current := store.records[row.ID]
	if current.StorageMismatch() || current.IsRouteEligible(row.ID) ||
		!current.IsRouteEligible(row.Members[1].ID) || current.IsRouteEligible(row.Members[2].ID) {
		t.Fatal("only the independent transport failure should affect routing")
	}
}

func TestLocalSaturationPreservesMemberHealth(t *testing.T) {
	r := db.ServerRecord{ID: uuid.New(), ProviderID: "fixture-rrsets", StorageConfirmed: true, LastTestStatus: new("passed")}
	r.Members = []db.ServerEndpoint{r.Endpoint()}
	store := &serverTestStore{records: map[uuid.UUID]db.ServerRecord{r.ID: r}}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	for range cap(service.pending) {
		service.pending <- struct{}{}
	}
	if err := service.validateMembers(t.Context(), authz.User(uuid.New()), r, r.Members); err == nil || !store.records[r.ID].IsRouteEligible(r.ID) || store.diagnostics != 0 {
		t.Fatalf("local admission changed endpoint health: %v", err)
	}
}

func TestMembershipComparisonPreservesUncheckedSurvivor(t *testing.T) {
	untested := db.ServerEndpoint{ID: uuid.New(), LastTestStatus: new("passed"), LastTestCode: new("ok")}
	r := db.ServerRecord{StorageConfirmed: true, Members: []db.ServerEndpoint{{ID: uuid.New()}, {ID: uuid.New()}, untested}}
	result := decideHealth(r, []memberCheck{
		{TestResult: TestResult{Status: "passed"}, signature: "first"},
		{TestResult: TestResult{Status: "passed"}, signature: "second"},
		{survivor: true},
	})
	updated := recordWithTestResult(r, result, time.Now())
	if routes := updated.EligibleEndpoints(); len(routes) != 1 || routes[0].ID != untested.ID ||
		updated.Members[2].LastTestedAt != nil || !updated.StorageMismatch() {
		t.Fatal("disagreement between returning members superseded the unchecked survivor")
	}
}

func TestSharedManualProbeWithDeferredPeer(t *testing.T) {
	r := db.ServerRecord{ID: uuid.New(), EnvironmentID: uuid.New(), ProviderID: "fixture-rrsets",
		StorageConfirmed: true, LastTestStatus: new("passed"), TargetKey: "a"}
	selectedID := uuid.New()
	r.Members = []db.ServerEndpoint{r.Endpoint(), {ID: selectedID, TargetKey: "b", LastTestStatus: new("passed")}}
	store := &serverTestStore{records: map[uuid.UUID]db.ServerRecord{r.ID: r}}
	selected := &serverTestClient{}
	deferred := &providerlimit.Deferred{RetryAfter: time.Minute}
	provider := testProvider(func(config connector.ConnectionConfig) (connector.Client, error) {
		if config.ConnectionID == r.ID.String() {
			return &serverTestClient{err: deferred}, nil
		}
		return selected, nil
	})
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{}, provider)
	actor := authz.User(uuid.New())

	if got, err := service.Test(t.Context(), actor, r.EnvironmentID, r.ID, &selectedID); err != nil || got.Status != "passed" {
		t.Fatalf("peer quota masked a successful probe: %s %v", got.Status, err)
	}
	selected.err = connector.ErrUnavailable
	_, err := service.Test(t.Context(), actor, r.EnvironmentID, r.ID, &selectedID)
	if retry, ok := errors.AsType[*providerlimit.Deferred](err); !ok || retry.RetryAfter != time.Minute {
		t.Fatalf("missing peer deferral after a failed probe: %v", err)
	}
	if routes := store.records[r.ID].EligibleEndpoints(); len(routes) != 1 || routes[0].ID != r.ID {
		t.Fatal("partial check must exclude only the failed member")
	}
}

func TestEndpointProbeRequiresCurrentOwnerAndTarget(t *testing.T) {
	r := db.ServerRecord{ID: uuid.New(), EnvironmentID: uuid.New(), ProviderID: "fixture-rrsets",
		StorageConfirmed: true, LastTestStatus: new("passed"), TargetKey: "a"}
	r.Members = []db.ServerEndpoint{r.Endpoint()}
	store := &serverTestStore{records: map[uuid.UUID]db.ServerRecord{r.ID: r}}
	service := newServerTestService(t, store, serverTestAuthorizer{manageErr: authz.ErrForbidden}, &serverTestRelationships{})
	actor := authz.User(uuid.New())
	if _, err := service.Test(t.Context(), actor, r.EnvironmentID, r.ID, &r.ID); !errors.Is(err, authz.ErrForbidden) || store.diagnostics != 0 {
		t.Fatal("server administrator received endpoint diagnostics")
	}
	if _, err := service.Test(t.Context(), actor, r.EnvironmentID, r.ID, nil); err != nil {
		t.Fatal(err)
	}
	service.authorizer = serverTestAuthorizer{}
	service.locker = serverTestLocker{before: func() {
		r.ConfigurationUpdatedAt = time.Now().UTC()
		store.records[r.ID] = r
	}}
	if _, err := service.Test(t.Context(), actor, r.EnvironmentID, r.ID, &r.ID); !errors.Is(err, ErrServerChanged) || store.diagnostics != 1 {
		t.Fatalf("reported a test against the replacement configuration: %v", err)
	}
}

func TestSharedManualTestRacingIdenticalHealthCheck(t *testing.T) {
	store := &serverTestStore{}
	service := newServerTestService(t, store, serverTestAuthorizer{}, &serverTestRelationships{})
	before := db.ServerRecord{ID: uuid.New(), EnvironmentID: uuid.New(), StorageConfirmed: true, LastTestStatus: new("passed"), LastTestCode: new("ok")}
	before.Members = []db.ServerEndpoint{before.Endpoint()}
	result := TestResult{Status: "passed", Code: new("ok"), Members: []MemberHealth{{ID: before.ID, Status: "passed", Code: new("ok")}}}
	current := recordWithTestResult(before, result, time.Now())
	store.records = map[uuid.UUID]db.ServerRecord{before.ID: current}
	got, err := service.persistTestResultAt(t.Context(), before, result, true)
	if err != nil || got.Status != "passed" {
		t.Fatalf("identical concurrent success was rejected: %+v %v", got, err)
	}
	current.Members[0].LastTestStatus = new("failed")
	got, err = service.persistTestResultAt(t.Context(), before, result, true)
	if err != nil || got.Status != "failed" || store.records[before.ID].IsRouteEligible(before.ID) {
		t.Fatal("manual test overwrote newer peer failure")
	}
}
