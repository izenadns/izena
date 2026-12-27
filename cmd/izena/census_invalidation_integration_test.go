//go:build integration

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/server"
)

func TestGrantOutsidePendingInventory(t *testing.T) {
	provider := &stubDNS{}
	f := newDNSHTTPFixture(t, provider)
	row, _ := dispatchTarget(t, f, provider)
	attempt := dbtest.ClaimInventory(t, f.pool, row, 17)
	inventory := server.ServerInventory{RecordModel: "rrsets", Zones: []server.InventoryZone{{ID: "example.test.", Name: "example.test.", Counts: &server.ZoneCounts{RecordsByType: map[string]int64{}, RRsetsByType: map[string]int64{}}}}}
	checkpoint, err := f.reports.Checkpoint(f.ctx, &attempt, row.ConfigurationUpdatedAt, &inventory)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.reports.Publish(f.ctx, attempt, inventory, checkpoint); err != nil {
		t.Fatal(err)
	}
	// A catalog change has invalidated the revision. The next walk is still pending.
	if _, err := f.auditDB.ExecContext(f.ctx, "UPDATE server_work SET revision = revision + 1 WHERE server_id = $1 AND kind = 'inventory'", row.ID); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/environments/" + row.EnvironmentID.String()
	viewer := authz.User(f.member.ID)
	body := fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"viewer","scope":"selected_items","targets":[{"parent":{"kind":"dns.server","id":%q},"item_id":"new.test."}]}`, f.member.ID, row.ID)
	apiResponse(t, f.do(http.MethodPost, base+"/grants", body), http.StatusCreated)
	if rows, err := f.pool.ReadInventory(f.ctx, row.EnvironmentID, nil, 0); err != nil || len(rows.Servers) != 1 || rows.Servers[0].JobID != 17 || !rows.Servers[0].RefreshPending {
		t.Fatal("grant did not schedule a new listing while preserving unrelated observations")
	}
	for _, zone := range []string{"new.test.", "example.test."} {
		if _, err := f.dependencies.Audits.Writer().Record(f.ctx, audit.Input{
			Actor: f.adminPrincipal, RequestID: uuid.NewString(), Action: audit.ActionRRsetReplace, ResourceType: "rrset",
			EnvironmentID: &row.EnvironmentID, Parent: new(db.ServerParent(row.ID)), ItemID: zone,
		}, audit.StatusSucceeded, ""); err != nil {
			t.Fatal(err)
		}
	}
	history := decodeResponse[api.AuditPage](t, apiResponse(t, f.doAs(viewer, http.MethodGet, base+"/audit-events", ""), http.StatusOK))
	if len(history.Items) != 1 || history.Items[0].ItemId == nil || *history.Items[0].ItemId != "new.test." {
		t.Fatal("expected only the granted zone's write in audit history")
	}
	res := f.doAs(viewer, http.MethodGet, base+"/census", "")
	response := apiResponse(t, res, http.StatusOK)
	view := decodeResponse[api.EnvironmentCensus](t, response)
	if raw := decodeResponse[struct {
		Inventory map[string]json.RawMessage `json:"inventory"`
	}](t, response); string(raw.Inventory["collected_at"]) != "null" {
		t.Fatal("selected-zone access must return a null collection time")
	}
	var writes int64
	for _, day := range view.AuditActivity {
		writes += day.Total
	}
	if writes != 1 || !slices.Equal(view.AuditByResource, []api.EnvironmentCensusCount{{Key: "records", Count: 1}}) {
		t.Fatalf("charts disagree with granted history: %d writes, buckets %v", writes, view.AuditByResource)
	}
	if view.Inventory.RefreshPending || len(view.Inventory.Servers) != 1 || view.Inventory.Servers[0].ZoneCount != nil || view.Inventory.Servers[0].RecordCount != nil || view.Inventory.Zones.Complete || view.Inventory.Records.Complete {
		t.Fatal("a newly granted zone absent from the pending inventory was reported as measured")
	}
	page := decodeResponse[api.ListEnvironmentZones200JSONResponse](t, apiResponse(t, f.doAs(viewer, http.MethodGet, base+"/zones", ""), http.StatusOK))
	if page.Complete || page.RefreshPending || len(page.Items) != 0 {
		t.Fatal("directory disclosed a hidden row or registration progress")
	}
	apiResponse(t, f.doAs(viewer, http.MethodPost, base+"/zones/refresh", ""), http.StatusForbidden)
	accepted := f.do(http.MethodPost, base+"/zones/refresh", "")
	if accepted.Code != http.StatusAccepted || accepted.Body.Len() != 0 {
		t.Fatalf("expected empty refresh acceptance, got %d with %d bytes", accepted.Code, accepted.Body.Len())
	}
}

func TestHTTPMutationsInvalidateCensusAfterAuditAndCommit(t *testing.T) {
	provider := &stubDNS{}
	fixture := newDNSHTTPFixture(t, provider)
	startBackground(t, fixture, provider)

	const environments = "/api/v1/environments"
	createEnv := fixture.do(http.MethodPost, environments, `{"name":"Census Prod"}`)
	envID := decodeResponse[api.Environment](t, apiResponse(t, createEnv, http.StatusCreated)).Id
	t.Cleanup(func() { _ = fixture.pool.DeleteEnvironment(fixture.ctx, envID) })
	base := environments + "/" + envID.String()
	created := fixture.do(http.MethodPost, base+"/servers", `{
		"name":"primary",
		"connection":{"provider":"fixture.dns","settings":{"endpoint":"https://dns.example.test"},"secrets":{"token":"secret-1"}}
	}`)
	serverID := decodeResponse[api.Server](t, apiResponse(t, created, http.StatusCreated)).Id
	t.Cleanup(func() { _ = fixture.pool.DeleteServer(fixture.ctx, envID, serverID) })
	path := base + "/servers/" + serverID.String()
	checkRevision := func(want int) {
		t.Helper()
		var value int
		err := fixture.auditDB.QueryRowContext(fixture.ctx, "SELECT revision FROM server_work WHERE kind = 'inventory' AND server_id = $1", serverID).Scan(&value)
		if err != nil || value != want {
			t.Fatalf("inventory revision = %d, want %d, error %v", value, want, err)
		}
	}
	checkRevision(1)
	apiResponse(t, fixture.do(http.MethodPatch, path, `{"name":"primary-eu"}`), http.StatusOK)
	checkRevision(1)
	apiResponse(t, fixture.do(http.MethodPatch, path, `{
		"connection":{"provider":"fixture.dns","secrets":{"token":"secret-2"}}
	}`), http.StatusOK)
	// Rotation clears diagnostics. The first successful background probe
	// invalidates inventory once more, independently of the manual test.
	// Each job below starts due (due_at = 0). Wait for the worker's commit
	// instead of authenticating and rendering the dashboard on every poll.
	waitForWork := func(kind db.WorkKind) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
			var finished bool
			if err := fixture.auditDB.QueryRowContext(fixture.ctx, "SELECT due_at > 0 AND job_id = 0 FROM server_work WHERE server_id = $1 AND kind = $2", serverID, kind).Scan(&finished); err != nil {
				t.Fatal(err)
			}
			if finished {
				return
			}
		}
		t.Fatalf("%s worker did not finish", kind)
	}
	waitForWork(db.HealthWork)
	if record, err := fixture.pool.ServerByID(fixture.ctx, serverID); err != nil || record.LastTestStatus == nil || *record.LastTestStatus != "passed" {
		t.Fatalf("probe after rotation did not pass: %v", err)
	}
	checkRevision(3)
	denied := fixture.doAs(authz.User(fixture.member.ID), http.MethodPatch, path, `{
		"connection":{"provider":"fixture.dns","secrets":{"token":"unauthorized"}}
	}`)
	apiResponse(t, denied, http.StatusNotFound)
	checkRevision(3)
	apiResponse(t, fixture.do(http.MethodPost, path+"/test", ""), http.StatusOK)
	checkRevision(4)
	// A previous cycle can finish between initial health and the manual
	// probe. Make the next sample due regardless of which went first.
	if _, err := fixture.auditDB.ExecContext(fixture.ctx, "UPDATE server_work SET due_at=0 WHERE server_id=$1 AND kind='inventory'", serverID); err != nil {
		t.Fatal(err)
	}
	waitForWork(db.InventoryWork)
	readCensus := func() api.EnvironmentCensus {
		t.Helper()
		res := fixture.do(http.MethodGet, base+"/census", "")
		current := decodeResponse[api.EnvironmentCensus](t, apiResponse(t, res, http.StatusOK))
		if len(current.Inventory.Servers) != 1 {
			t.Fatalf("got %d servers in census, want one", len(current.Inventory.Servers))
		}
		return current
	}
	censusBody := readCensus()
	sample := censusBody.Inventory.Servers[0]
	if censusBody.Inventory.CollectedAt == nil || !sample.ZonesRead || sample.RecordCount == nil || *sample.RecordCount != 4 {
		t.Fatalf("expected dated sample with SOA, two A records and published DNSKEY: %+v", sample)
	}
	if model := sample.RecordModel; sample.ProviderName != provider.Describe().Name || model == nil || *model != "rrsets" ||
		!slices.Equal(censusBody.Inventory.Zones.ByProvider, []api.EnvironmentCensusCount{{Key: "fixture.dns", Count: 1}}) {
		t.Fatalf("wrong provider or record model: %v, %v", censusBody.Inventory.Zones.ByProvider, model)
	}
	if !slices.Equal(censusBody.Inventory.Records.ByType, []api.EnvironmentCensusRecordType{{Type: "A", Count: 2}, {Type: "DNSKEY", Count: 1}, {Type: "SOA", Count: 1}}) {
		t.Fatalf("unexpected DNS type breakdown: %v", censusBody.Inventory.Records.ByType)
	}
	zonesPath := path + "/zones"
	page := decodeResponse[api.ZonePage](t, apiResponse(t, fixture.do(http.MethodGet, zonesPath, ""), http.StatusOK))
	if len(page.Items) != 1 {
		t.Fatalf("unexpected zone count %d", len(page.Items))
	}
	row := page.Items[0]
	counts := row.ObservedCounts
	if counts == nil || counts.RecordCount != 4 || counts.RrsetCount == nil || *counts.RrsetCount != 3 ||
		counts.ObservedAt.IsZero() || !counts.ExpiresAt.After(counts.ObservedAt) || row.RecordCount != nil || row.RrsetCount != nil {
		t.Fatalf("expected observed counts only on zone list, got %+v", row)
	}
	zoneBody := decodeResponse[api.Zone](t, apiResponse(t, fixture.do(http.MethodGet, zonesPath+"/example.test.", ""), http.StatusOK))
	if zoneBody.ObservedCounts != nil || zoneBody.RecordCount == nil || *zoneBody.RecordCount != 4 || zoneBody.RrsetCount == nil || *zoneBody.RrsetCount != 3 {
		t.Fatalf("GET /zones detail counts = record_count:%v rrset_count:%v, want 4 and 3", zoneBody.RecordCount, zoneBody.RrsetCount)
	}
	// Creation, rename, rotation and the denied edit count. The probe doesn't.
	if !slices.Contains(censusBody.AuditByResource, api.EnvironmentCensusCount{Key: "servers", Count: 4}) {
		t.Fatalf("unexpected server write totals: %+v", censusBody.AuditByResource)
	}

	// Make one health probe due without waiting for a full minute.
	provider.probeFail.Store(true)
	if _, err := fixture.auditDB.ExecContext(fixture.ctx, "UPDATE server_work SET due_at = 0 WHERE server_id = $1 AND kind = 'health'", serverID); err != nil {
		t.Fatal(err)
	}
	waitForWork(db.HealthWork)
	failed := readCensus().Inventory.Servers[0]
	if failed.TestStatus != api.EnvironmentCensusServerTestStatusFailed || failed.ZonesRead || failed.RecordCount != nil || failed.InventoryState == nil || *failed.InventoryState != api.Unavailable {
		t.Fatal("a failed probe retained the previous inventory")
	}
	apiResponse(t, fixture.do(http.MethodDelete, path, ""), http.StatusNoContent)
}

func TestSigningMutationDuringInventory(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var walks atomic.Int32
	provider := &stubDNS{readback: true, onList: func(ctx context.Context) error {
		if walks.Add(1) == 1 {
			close(started)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-release:
			}
		}
		return nil
	}}
	f := newDNSHTTPFixture(t, provider)
	record, path := dispatchTarget(t, f, provider)
	startBackground(t, f, provider)
	resume := sync.OnceFunc(func() { close(release) })
	defer resume()
	select {
	case <-started:
	case <-time.After(15 * time.Second):
		t.Fatal("inventory did not start")
	}
	revisions := func() (string, string) {
		t.Helper()
		res := f.do(http.MethodGet, path, "")
		var item api.Server
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &item) != nil || item.ScopeRevision == nil || item.InventoryRevision == nil {
			t.Fatalf("read registration revisions: %d", res.Code)
		}
		return *item.ScopeRevision, *item.InventoryRevision
	}
	scope, inventory := revisions()
	expected := *decodeResponse[api.Zone](t, apiResponse(t, f.do(http.MethodGet, path+"/zones/example.test.", ""), http.StatusOK)).ZoneContext
	response := f.do(http.MethodPut, path+"/zones/example.test./dnssec", `{"enabled":true}`, expected)
	if response.Code != http.StatusOK {
		t.Fatalf("mutation during inventory: %d", response.Code)
	}
	if nextScope, nextInventory := revisions(); scope != nextScope || inventory == nextInventory {
		t.Fatal("DNS mutation must change only the inventory revision")
	}
	resume()
	deadline := time.Now().Add(20 * time.Second)
	for {
		view, err := f.pool.ReadInventory(f.ctx, record.EnvironmentID, nil, 0)
		if err != nil || len(view.Servers) != 1 {
			t.Fatalf("read inventory: %v", err)
		}
		if report := view.Servers[0].ServerReport; report.JobID != 0 {
			if report.Revision != 2 || walks.Load() != 2 || provider.writes.Load() != 1 {
				t.Fatalf("revision %d, walks %d, sends %d", report.Revision, walks.Load(), provider.writes.Load())
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("new inventory missing after %d walks", walks.Load())
		}
		time.Sleep(25 * time.Millisecond)
	}
}
