//go:build integration

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/server"
)

type stubCensusTestProvider struct {
	mu             sync.Mutex
	probeFail      bool
	writes         atomic.Int32
	reads          atomic.Int64
	onZone         func(context.Context, *connector.Zone)
	readback       bool
	onList         func(context.Context) error
	onCapabilities func(context.Context) error
}

func (*stubCensusTestProvider) Describe() connector.Description {
	return connector.Description{
		ID:   "fixture.dns",
		Name: "Fixture DNS",
		ConnectionFields: []connector.ConnectionField{
			{Key: "endpoint", URL: true, Required: true},
			{Key: "token", Secret: true, Required: true, Editable: true},
		},
	}
}

func (*stubCensusTestProvider) PrepareSettings(_ context.Context, settings map[string]string) (connector.PreparedSettings, error) {
	base := strings.TrimSpace(settings["endpoint"])
	if base == "" {
		return connector.PreparedSettings{}, connector.ErrInvalidServerURL
	}
	return connector.PreparedSettings{
		Settings:  map[string]string{"endpoint": base},
		TargetKey: base,
	}, nil
}

func (p *stubCensusTestProvider) Connect(connector.ConnectionConfig) (connector.Client, error) {
	return &stubCensusTestClient{provider: p}, nil
}

type stubCensusTestClient struct {
	connector.Client
	provider *stubCensusTestProvider
}

func (c *stubCensusTestClient) Probe(context.Context) (connector.Profile, error) {
	c.provider.mu.Lock()
	fail := c.provider.probeFail
	c.provider.mu.Unlock()
	if fail {
		return connector.Profile{}, connector.ErrUnavailable
	}
	return connector.Profile{DaemonType: "authoritative", Version: "5.0.0"}, nil
}

func (c *stubCensusTestClient) Capabilities(ctx context.Context) (connector.ServerCapabilities, error) {
	if c.provider.onCapabilities != nil {
		if err := c.provider.onCapabilities(ctx); err != nil {
			return connector.ServerCapabilities{}, err
		}
	}
	return connector.ServerCapabilities{Provider: "fixture.dns", RecordModel: connector.RecordModelRRsets}, nil
}

func (c *stubCensusTestClient) ListZonesPage(ctx context.Context, _ connector.PageInput) (connector.Page[connector.ZoneMetadata], error) {
	if c.provider.onList != nil {
		if err := c.provider.onList(ctx); err != nil {
			return connector.Page[connector.ZoneMetadata]{}, err
		}
	}
	signed := true
	return connector.Page[connector.ZoneMetadata]{
		Items: []connector.ZoneMetadata{{ID: "example.test.", Name: "example.test.", Kind: "Native", DNSSEC: &signed}},
	}, nil
}

func (c *stubCensusTestClient) GetZone(ctx context.Context, id string) (connector.Zone, error) {
	zone := connector.Zone{
		ID:           id,
		Name:         id,
		Serial:       new(c.provider.reads.Add(1)),
		Kind:         "Native",
		Capabilities: &connector.ZoneCapabilities{RecordModel: connector.RecordModelRRsets},
		RRsets: []connector.RRset{
			{Name: id, Type: "SOA", TTL: 3600, Records: []connector.Record{{Content: "ns1.example.test. hostmaster.example.test. 1 3600 600 86400 60"}}},
			{Name: id, Type: "A", TTL: 300, Records: []connector.Record{{Content: "192.0.2.1"}, {Content: "192.0.2.2"}}},
		},
		PublishedRRsets: []connector.PublishedRRset{
			{Name: id, Type: "DNSKEY", Records: []string{"257 3 13 key-material"}},
		},
	}
	if c.provider.onZone != nil {
		c.provider.onZone(ctx, &zone)
	}
	return zone, ctx.Err()
}

func (*stubCensusTestClient) CheckZoneExists(_ context.Context, id string) error {
	if id == "example.test." || id == "new.test." {
		return nil
	}
	return connector.ErrNotFound
}

func TestGrantOutsidePendingInventory(t *testing.T) {
	provider := &stubCensusTestProvider{}
	f := newEnvironmentHTTPFixture(t, provider)
	row, _ := dispatchTarget(t, f, provider)
	if err := f.pool.ReserveServerWork(f.ctx, db.InventoryWork, row.ProviderID, func(context.Context, uuid.UUID, int64) (int64, error) {
		return 17, nil
	}); err != nil {
		t.Fatal(err)
	}
	attempt, claimed, err := f.pool.ClaimServerWork(f.ctx, row.ID, db.InventoryWork, 17)
	if err != nil || !claimed {
		t.Fatalf("claim inventory: %v", err)
	}
	inventory := server.ServerInventory{RecordModel: "rrsets", Zones: []server.InventoryZone{{ID: "example.test.", Name: "example.test."}}}
	if err := f.reports.Publish(f.ctx, attempt, row.ConfigurationUpdatedAt, inventory); err != nil {
		t.Fatal(err)
	}
	// A record edit has invalidated the generation. The next walk is still pending.
	if _, err := f.auditDB.ExecContext(f.ctx, "UPDATE server_work SET generation = generation + 1 WHERE server_id = $1 AND kind = 'inventory'", row.ID); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/environments/" + row.EnvironmentID.String()
	body := fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"viewer","scope":"selected_zones","zone_targets":[{"server_id":%q,"zone_id":"new.test."}]}`, f.member.ID, row.ID)
	connectorResponse(t, f.do(http.MethodPost, base+"/grants", body), http.StatusCreated)
	if rows, err := f.pool.ReadGrantReports(f.ctx, row.EnvironmentID, []uuid.UUID{row.ID}); err != nil || len(rows) != 0 {
		t.Fatal("grant did not retire the incomplete observation")
	}
	res := f.doAs(authz.User(f.member.ID), http.MethodGet, base+"/census", "")
	view := decodeResponse[api.EnvironmentCensus](t, connectorResponse(t, res, http.StatusOK))
	if !view.RefreshPending || len(view.Servers) != 1 || view.Servers[0].ZoneCount != nil || view.Servers[0].RecordCount != nil || view.Zones.Complete || view.Records.Complete {
		t.Fatal("a newly granted zone absent from the pending inventory was reported as measured")
	}
}

func TestHTTPMutationsInvalidateCensusAfterAuditAndCommit(t *testing.T) {
	provider := &stubCensusTestProvider{}
	fixture := newEnvironmentHTTPFixture(t, provider)
	reports := fixture.reports
	startBackground(t, fixture, provider)

	// An unauthenticated mutation must be rejected before submission.
	for _, body := range []string{`{"name":""}`, `{"name":"Unauthorized"}`} {
		unauthReq := httptest.NewRequestWithContext(fixture.ctx, http.MethodPost, "http://izena.test/api/v1/environments", strings.NewReader(body))
		unauthReq.Header.Set("Origin", "http://izena.test")
		unauthReq.Header.Set("Content-Type", "application/json")
		unauthRes := httptest.NewRecorder()
		fixture.httpServer.Handler.ServeHTTP(unauthRes, unauthReq)
		if unauthRes.Code != http.StatusUnauthorized && unauthRes.Code != http.StatusBadRequest {
			t.Fatalf("unauthenticated status = %d for %s, want 400 or 401", unauthRes.Code, body)
		}
	}
	// Reject malformed input before applying a change.
	badCreate := fixture.do(http.MethodPost, "/api/v1/environments", `{}`)
	if badCreate.Code != http.StatusBadRequest {
		t.Fatalf("invalid create status = %d, want 400", badCreate.Code)
	}
	// The audit trail retains authenticated failures independently of inventory.
	createEnv := fixture.do(http.MethodPost, "/api/v1/environments", `{"name":"Census Prod"}`)
	if createEnv.Code != http.StatusCreated {
		t.Fatalf("create environment status = %d, body = %s", createEnv.Code, createEnv.Body.String())
	}
	var envPayload struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(createEnv.Body.Bytes(), &envPayload); err != nil {
		t.Fatal(err)
	}
	envID := uuid.MustParse(envPayload.ID)
	t.Cleanup(func() { _ = fixture.pool.DeleteEnvironment(fixture.ctx, envID) })
	fixture.assertAuditEvent(createEnv, audit.ActionEnvironmentCreate)
	updateEnv := fixture.do(http.MethodPatch, "/api/v1/environments/"+envID.String(), `{"name":"Census Prod EU"}`)
	if updateEnv.Code != http.StatusOK {
		t.Fatalf("update environment status = %d, body = %s", updateEnv.Code, updateEnv.Body.String())
	}
	fixture.assertAuditEvent(updateEnv, audit.ActionEnvironmentUpdate)
	view, err := fixture.pool.ReadCensus(fixture.ctx, envID, nil, census.AuditWindowDays)
	if err != nil || len(view.Environments) != 1 || view.Environments[0].Name != "Census Prod EU" {
		t.Fatal("census did not load the committed rename")
	}
	createSrv := fixture.do(http.MethodPost, "/api/v1/environments/"+envID.String()+"/servers", `{
		"name":"primary",
		"connection":{"provider":"fixture.dns","settings":{"endpoint":"https://dns.example.test"},"secrets":{"token":"secret-1"}}
	}`)
	if createSrv.Code != http.StatusCreated {
		t.Fatalf("create server status = %d, body = %s", createSrv.Code, createSrv.Body.String())
	}
	var srvPayload struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(createSrv.Body.Bytes(), &srvPayload); err != nil {
		t.Fatal(err)
	}
	serverID := uuid.MustParse(srvPayload.ID)
	t.Cleanup(func() { _ = fixture.pool.DeleteServer(fixture.ctx, envID, serverID) })
	checkGeneration := func(want int) {
		t.Helper()
		var value int
		err := fixture.auditDB.QueryRowContext(fixture.ctx, "SELECT generation FROM server_work WHERE kind = 'inventory' AND server_id = $1", serverID).Scan(&value)
		if err != nil || value != want {
			t.Fatalf("inventory generation = %d, want %d, error %v", value, want, err)
		}
	}
	checkGeneration(1)
	renameSrv := fixture.do(http.MethodPatch, "/api/v1/environments/"+envID.String()+"/servers/"+serverID.String(), `{"name":"primary-eu"}`)
	if renameSrv.Code != http.StatusOK {
		t.Fatalf("rename server status = %d, body = %s", renameSrv.Code, renameSrv.Body.String())
	}
	checkGeneration(1)
	rotateSrv := fixture.do(http.MethodPatch, "/api/v1/environments/"+envID.String()+"/servers/"+serverID.String(), `{
		"connection":{"provider":"fixture.dns","secrets":{"token":"secret-2"}}
	}`)
	if rotateSrv.Code != http.StatusOK {
		t.Fatalf("rotate server status = %d, body = %s", rotateSrv.Code, rotateSrv.Body.String())
	}
	// Rotation clears diagnostics. The first successful background probe
	// invalidates inventory once more, independently of the manual test.
	deadline := time.Now().Add(20 * time.Second)
	for {
		record, err := fixture.pool.ServerByID(fixture.ctx, serverID)
		if err != nil {
			t.Fatal(err)
		}
		if record.LastTestStatus != nil && *record.LastTestStatus == "passed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for a successful probe after rotation")
		}
		time.Sleep(50 * time.Millisecond)
	}
	checkGeneration(3)
	deniedUpdate := fixture.doAs(authz.User(fixture.member.ID), http.MethodPatch, "/api/v1/environments/"+envID.String()+"/servers/"+serverID.String(), `{
		"connection":{"provider":"fixture.dns","secrets":{"token":"unauthorized"}}
	}`)
	if deniedUpdate.Code != http.StatusNotFound {
		t.Fatalf("denied update status = %d, want 404", deniedUpdate.Code)
	}
	checkGeneration(3)
	testSrv := fixture.do(http.MethodPost, "/api/v1/environments/"+envID.String()+"/servers/"+serverID.String()+"/test", "")
	if testSrv.Code != http.StatusOK {
		t.Fatalf("test server status = %d, body = %s", testSrv.Code, testSrv.Body.String())
	}
	checkGeneration(4)
	var censusBody api.EnvironmentCensus
	deadline = time.Now().Add(20 * time.Second)
	for {
		res := fixture.do(http.MethodGet, "/api/v1/environments/"+envID.String()+"/census", "")
		if res.Code != http.StatusOK {
			t.Fatalf("GET /census status = %d, body = %s", res.Code, res.Body.String())
		}
		if err := json.Unmarshal(res.Body.Bytes(), &censusBody); err != nil {
			t.Fatal(err)
		}
		if censusBody.CollectedAt != nil && len(censusBody.Servers) == 1 && censusBody.Servers[0].ZonesRead {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for live /census snapshot: %+v", censusBody)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if censusBody.Servers[0].RecordCount == nil || *censusBody.Servers[0].RecordCount != 4 {
		t.Fatalf("census server record_count = %v, want 4 (SOA + 2 A + published DNSKEY)", censusBody.Servers[0].RecordCount)
	}
	var totalByType int64
	for _, item := range censusBody.Records.ByType {
		totalByType += item.Count
	}
	if totalByType != 4 {
		t.Fatalf("census records.by_type sum = %d (%+v), want 4", totalByType, censusBody.Records.ByType)
	}
	zonesPath := "/api/v1/environments/" + envID.String() + "/servers/" + serverID.String() + "/zones"
	list := fixture.do(http.MethodGet, zonesPath, "")
	var page api.ZonePage
	if err := json.Unmarshal(list.Body.Bytes(), &page); err != nil || list.Code != http.StatusOK || len(page.Items) != 1 {
		t.Fatalf("GET /zones status = %d, items = %d, error = %v", list.Code, len(page.Items), err)
	}
	row := page.Items[0]
	counts := row.ObservedCounts
	if counts == nil || counts.RecordCount != 4 || counts.RrsetCount == nil || *counts.RrsetCount != 3 ||
		counts.ObservedAt.IsZero() || !counts.ExpiresAt.After(counts.ObservedAt) || row.RecordCount != nil || row.RrsetCount != nil {
		t.Fatalf("expected observed counts only on zone list, got %+v", row)
	}
	zoneRes := fixture.do(http.MethodGet, zonesPath+"/example.test.", "")
	if zoneRes.Code != http.StatusOK {
		t.Fatalf("GET /zones/example.test. status = %d, body = %s", zoneRes.Code, zoneRes.Body.String())
	}
	var zoneBody api.Zone
	if err := json.Unmarshal(zoneRes.Body.Bytes(), &zoneBody); err != nil {
		t.Fatal(err)
	}
	if zoneBody.ObservedCounts != nil || zoneBody.RecordCount == nil || *zoneBody.RecordCount != 4 || zoneBody.RrsetCount == nil || *zoneBody.RrsetCount != 3 {
		t.Fatalf("GET /zones detail counts = record_count:%v rrset_count:%v, want 4 and 3", zoneBody.RecordCount, zoneBody.RrsetCount)
	}
	// Earlier we created 1 server, renamed 1 server, rotated 1 server, failed 1 server update, and ran 1 server.test.
	// server.test must NOT increment server resource writes beyond the 4 real server mutations!
	var foundServersBucket bool
	for _, item := range censusBody.AuditByResource {
		if item.Key == "servers" {
			foundServersBucket = true
			if item.Count != 4 {
				t.Fatalf("audit_by_resource[servers] = %d, want 4 (server.test excluded)", item.Count)
			}
		}
	}
	if !foundServersBucket {
		t.Fatalf("audit_by_resource missing servers bucket: %+v", censusBody.AuditByResource)
	}

	// Make one health probe due without waiting for a full minute.
	provider.mu.Lock()
	provider.probeFail = true
	provider.mu.Unlock()
	if _, err := fixture.auditDB.ExecContext(fixture.ctx, "UPDATE server_work SET due_at = 0 WHERE server_id = $1 AND kind = 'health'", serverID); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(20 * time.Second)
	for {
		res := fixture.do(http.MethodGet, "/api/v1/environments/"+envID.String()+"/census", "")
		censusBody = api.EnvironmentCensus{}
		if err := json.Unmarshal(res.Body.Bytes(), &censusBody); err != nil {
			t.Fatal(err)
		}
		if len(censusBody.Servers) == 1 && censusBody.Servers[0].TestStatus == api.EnvironmentCensusServerTestStatusFailed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for background probe transition in /census: %+v", censusBody.Servers)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if censusBody.Servers[0].ZonesRead || censusBody.Servers[0].RecordCount != nil || censusBody.Servers[0].InventoryState == nil || *censusBody.Servers[0].InventoryState != api.Unavailable {
		t.Fatal("a failed probe retained the previous inventory")
	}
	// Unverified random path UUIDs on failed mutations collapse into a single unknown-environment Audit bucket and zero AuditDays entries.
	var randomEnvIDs []uuid.UUID
	for range 25 {
		randID := uuid.New()
		randomEnvIDs = append(randomEnvIDs, randID)
		badPatch := fixture.do(http.MethodPatch, "/api/v1/environments/"+randID.String(), `{"name":42}`)
		if badPatch.Code != http.StatusBadRequest {
			t.Fatalf("malformed PATCH status = %d, want 400", badPatch.Code)
		}
	}
	publisher := census.NewPublisher(reports)
	if err := publisher.Start(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = publisher.Close(context.WithoutCancel(fixture.ctx)) })
	deadline = time.Now().Add(10 * time.Second)
	for {
		snap, ok := publisher.Snapshot()
		var unknownCount int64
		var leakedRandom bool
		for _, entry := range snap.Audit {
			if slices.Contains(randomEnvIDs, entry.EnvironmentID) {
				leakedRandom = true
			}
			if entry.EnvironmentID == uuid.Nil && entry.EnvironmentName == "unknown" && entry.Action == string(audit.ActionEnvironmentUpdate) {
				unknownCount = entry.Count
			}
		}
		if ok && !leakedRandom && unknownCount >= 25 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for collapsed unknown-environment audit counts: %+v", snap.Audit)
		}
		time.Sleep(10 * time.Millisecond)
	}

	delSrv := fixture.do(http.MethodDelete, "/api/v1/environments/"+envID.String()+"/servers/"+serverID.String(), "")
	if delSrv.Code != http.StatusNoContent {
		t.Fatalf("delete server status = %d, body = %s", delSrv.Code, delSrv.Body.String())
	}
}

func TestMutationDuringInventory(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var walks atomic.Int32
	provider := &stubCensusTestProvider{readback: true, onList: func(ctx context.Context) error {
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
	f := newEnvironmentHTTPFixture(t, provider)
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
	response := f.do(http.MethodPut, path+"/zones/example.test./dnssec", `{"enabled":true}`)
	if response.Code != http.StatusOK {
		t.Fatalf("mutation during inventory: %d", response.Code)
	}
	if nextScope, nextInventory := revisions(); scope != nextScope || inventory == nextInventory {
		t.Fatal("DNS mutation must change only the inventory revision")
	}
	resume()
	deadline := time.Now().Add(20 * time.Second)
	for {
		view, err := f.pool.ReadCensus(f.ctx, record.EnvironmentID, nil, 0)
		if err != nil || len(view.Servers) != 1 {
			t.Fatalf("read inventory: %v", err)
		}
		if report := view.Servers[0].ServerReport; report.JobID != 0 {
			if report.Generation != 2 || walks.Load() != 2 || provider.writes.Load() != 1 {
				t.Fatalf("generation %d, walks %d, sends %d", report.Generation, walks.Load(), provider.writes.Load())
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("new inventory missing after %d walks", walks.Load())
		}
		time.Sleep(25 * time.Millisecond)
	}
}
