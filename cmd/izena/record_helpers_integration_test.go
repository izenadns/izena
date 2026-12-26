//go:build integration

package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
)

const recordFixtureZoneID = "opaque/record-zone"

func TestIndividualRecordHTTP(t *testing.T) {
	provider := &individualRecordFixture{records: make(map[string]connector.IndividualRecord)}
	fixture := newEnvironmentHTTPFixture(t, provider)
	viewer := authz.User(fixture.member.ID)
	request := func(method, path, body string, expected int, version ...string) *httptest.ResponseRecorder {
		t.Helper()
		response := fixture.do(method, path, body, version...)
		if response.Code != expected {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, response.Code, expected, response.Body.String())
		}
		return response
	}
	environment := decodeResponse[api.Environment](t, request(http.MethodPost, "/api/v1/environments", `{"name":"Individual record fixture"}`, http.StatusCreated).Body.Bytes())
	environmentPath := "/api/v1/environments/" + environment.Id.String()
	t.Cleanup(func() { request(http.MethodDelete, environmentPath, "", http.StatusNoContent) })
	registration := decodeResponse[api.Server](t, request(http.MethodPost, environmentPath+"/servers", `{"name":"Individual records","connection":{"provider":"record-fixture"}}`, http.StatusCreated).Body.Bytes())
	serverPath := environmentPath + "/servers/" + registration.Id.String()
	t.Cleanup(func() { request(http.MethodDelete, serverPath, "", http.StatusNoContent) })
	zonePath := serverPath + "/zones/" + url.PathEscape(recordFixtureZoneID)
	readZone := func() api.Zone {
		t.Helper()
		return decodeResponse[api.Zone](t, apiResponse(t, fixture.cachedZone(fixture.adminPrincipal, zonePath), http.StatusOK))
	}
	discovery := decodeResponse[api.ServerCapabilities](t, request(http.MethodGet, serverPath+"/capabilities", "", http.StatusOK).Body.Bytes())
	if discovery.RecordModel == nil || *discovery.RecordModel != api.ServerCapabilitiesRecordModelRecords {
		t.Fatal("the API did not expose the individual record model")
	}
	zone := readZone()
	if zone.ZoneContext == nil || zone.Capabilities == nil || zone.Capabilities.WriteRecords == nil || !*zone.Capabilities.WriteRecords || zone.Records == nil || len(*zone.Records) != 0 || len(zone.Rrsets) != 0 {
		t.Fatal("empty individual record zone lost its record model")
	}
	input := func(content string) string {
		return fmt.Sprintf(`{"name":"www.example.test.","type":"A","ttl":300,"content":%q,"comments":[],"options":{"proxied":{"boolean":false}}}`, content)
	}
	create := func(content string) api.DNSRecord {
		t.Helper()
		response := request(http.MethodPost, zonePath+"/records", input(content), http.StatusCreated, "create."+*zone.ZoneContext)
		fixture.assertAuditEvent(response, audit.ActionRecordCreate)
		record := decodeResponse[api.DNSRecord](t, response.Body.Bytes())
		if record.ResourceVersion == nil || record.Id == "" || record.Name != "www.example.test." || record.Type != "A" || record.Content != content {
			t.Fatal("record creation lost the ID, owner, type or content")
		}
		return record
	}
	first, second := create("192.0.2.1"), create("192.0.2.2")
	if first.Id == second.Id {
		t.Fatal("duplicate owners did not keep independent record IDs")
	}
	request(http.MethodPost, environmentPath+"/grants", fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"viewer","scope":"all_zones"}`, viewer.ID), http.StatusCreated)
	if response := fixture.doAs(viewer, http.MethodGet, zonePath, ""); response.Code != http.StatusOK {
		t.Fatalf("viewer could not read the fixture zone: %d", response.Code)
	}
	firstPath := zonePath + "/records/" + url.PathEscape(first.Id)
	if denied := fixture.doAs(viewer, http.MethodDelete, firstPath, "", *first.ResourceVersion); denied.Code != http.StatusForbidden {
		t.Fatalf("viewer record deletion returned %d, want 403", denied.Code)
	}
	secondPath := zonePath + "/records/" + url.PathEscape(second.Id)
	update := request(http.MethodPut, secondPath, input("192.0.2.3"), http.StatusOK, *second.ResourceVersion)
	fixture.assertAuditEvent(update, audit.ActionRecordUpdate)
	updated := decodeResponse[api.DNSRecord](t, update.Body.Bytes())
	if updated.Id != second.Id || updated.Content != "192.0.2.3" {
		t.Fatal("the update did not keep the targeted record ID")
	}
	if updated.Options == nil || (*updated.Options)["proxied"].Boolean == nil || *(*updated.Options)["proxied"].Boolean {
		t.Fatal("record update lost an explicit false option")
	}
	both := readZone()
	if both.Records == nil || len(*both.Records) != 2 {
		t.Fatal("expected both records after updating the second")
	}
	contents := make(map[string]string)
	for _, record := range *both.Records {
		contents[record.Id] = record.Content
	}
	if contents[first.Id] != "192.0.2.1" || contents[second.Id] != "192.0.2.3" {
		t.Fatal("updating the second record changed its sibling or lost the update")
	}
	lists := provider.lists.Load()
	if warm := readZone(); lists == 0 || provider.lists.Load() != lists || !reflect.DeepEqual(warm.Records, both.Records) {
		t.Fatal("warm read lost record details or repeated the provider listing")
	}
	// Change the provider behind Izena. The rejected comparison alone must
	// retire the warm listing before any successful dispatch can clear it.
	provider.mu.Lock()
	external := provider.records[first.Id]
	external.Content = "192.0.2.5"
	provider.records[first.Id] = external
	provider.mu.Unlock()
	request(http.MethodPut, firstPath, input("192.0.2.6"), http.StatusPreconditionFailed, *first.ResourceVersion)
	fresh := readZone()
	if provider.lists.Load() != lists+1 || fresh.Records == nil || !slices.ContainsFunc(*fresh.Records, func(record api.DNSRecord) bool {
		return record.Id == first.Id && record.Content == external.Content
	}) {
		t.Fatal("stale edit did not expose the upstream change on the next read")
	}
	request(http.MethodPut, secondPath, input("192.0.2.4"), http.StatusPreconditionFailed, *second.ResourceVersion)
	request(http.MethodDelete, secondPath, "", http.StatusPreconditionFailed, *second.ResourceVersion)
	fixture.assertAuditEvent(request(http.MethodDelete, secondPath, "", http.StatusNoContent, *updated.ResourceVersion), audit.ActionRecordDelete)
	if zone := readZone(); zone.Records == nil || len(*zone.Records) != 1 || (*zone.Records)[0].Id != first.Id {
		t.Fatal("mutation by ID removed the other record with the same name and type")
	}
	history := request(http.MethodGet, environmentPath+"/audit-events?action=record.create", "", http.StatusOK)
	if strings.Contains(history.Body.String(), "192.0.2.") {
		t.Fatal("record content leaked to the audit history")
	}
	events := decodeResponse[api.AuditPage](t, history.Body.Bytes())
	ids := make(map[string]bool)
	for _, event := range events.Items {
		if event.ResourceId != nil && event.Status == "succeeded" {
			ids[*event.ResourceId] = true
		}
	}
	if len(events.Items) != 2 || !ids[first.Id] || !ids[second.Id] {
		t.Fatal("the public audit history lost the created record IDs")
	}
}

type individualRecordFixture struct {
	connector.Client
	lists   atomic.Int32
	mu      sync.Mutex
	records map[string]connector.IndividualRecord
}

func (*individualRecordFixture) Describe() connector.Description {
	return connector.Description{ID: "record-fixture", Name: "Record fixture"}
}

func (*individualRecordFixture) PrepareSettings(context.Context, map[string]string) (connector.PreparedSettings, error) {
	return connector.PreparedSettings{TargetKey: "fixture", Settings: map[string]string{}}, nil
}

func (f *individualRecordFixture) Connect(connector.ConnectionConfig) (connector.Client, error) {
	return f, nil
}

func (*individualRecordFixture) Probe(context.Context) (connector.Profile, error) {
	return connector.Profile{DaemonType: "Record fixture"}, nil
}

func (*individualRecordFixture) Capabilities(context.Context) (connector.ServerCapabilities, error) {
	return connector.ServerCapabilities{Provider: "record-fixture", RecordModel: connector.RecordModelIndividual}, nil
}

func (*individualRecordFixture) GetZone(context.Context, string) (connector.Zone, error) {
	return connector.Zone{ID: recordFixtureZoneID, Name: "example.test.", Kind: "full", Capabilities: &connector.ZoneCapabilities{RecordModel: connector.RecordModelIndividual, WriteRecords: true}}, nil
}

func (f *individualRecordFixture) ListRecords(context.Context, string) ([]connector.IndividualRecord, error) {
	f.lists.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	var records []connector.IndividualRecord
	for _, record := range f.records {
		records = append(records, record)
	}
	return records, nil
}

func (f *individualRecordFixture) GetRecord(_ context.Context, _, id string) (connector.IndividualRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if record, ok := f.records[id]; ok {
		return record, nil
	}
	return connector.IndividualRecord{}, connector.ErrNotFound
}

func (f *individualRecordFixture) CreateRecord(_ context.Context, _ string, input connector.IndividualRecordInput) (connector.IndividualRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	record := connector.IndividualRecord{ID: "record/" + uuid.NewString(), IndividualRecordInput: input}
	f.records[record.ID] = record
	return record, nil
}

func (f *individualRecordFixture) UpdateRecord(_ context.Context, _, id string, input connector.IndividualRecordInput) (connector.IndividualRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.records[id]; !exists {
		return connector.IndividualRecord{}, connector.ErrNotFound
	}
	record := connector.IndividualRecord{ID: id, IndividualRecordInput: input}
	f.records[id] = record
	return record, nil
}

func (f *individualRecordFixture) DeleteRecord(_ context.Context, _, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, exists := f.records[id]; !exists {
		return connector.ErrNotFound
	}
	delete(f.records, id)
	return nil
}
