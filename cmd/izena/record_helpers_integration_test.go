//go:build integration

package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
)

const recordFixtureZoneID = "opaque/record-zone"

func testIndividualRecordHTTP(t *testing.T, do func(string, string, string) *httptest.ResponseRecorder,
	doAs func(authz.Principal, string, string, string) *httptest.ResponseRecorder, viewer authz.Principal,
	assertAudit func(*httptest.ResponseRecorder, audit.Action),
) {
	t.Helper()
	request := func(method, path, body string, expected int) *httptest.ResponseRecorder {
		t.Helper()
		response := do(method, path, body)
		if response.Code != expected {
			t.Fatalf("%s %s returned %d, want %d: %s", method, path, response.Code, expected, response.Body.String())
		}
		return response
	}
	environment := decodeSQLiteResponse[api.Environment](t, request(http.MethodPost, "/api/v1/environments", `{"name":"Individual record fixture"}`, http.StatusCreated).Body.Bytes())
	environmentPath := "/api/v1/environments/" + environment.Id.String()
	t.Cleanup(func() { request(http.MethodDelete, environmentPath, "", http.StatusNoContent) })
	registration := decodeSQLiteResponse[api.Server](t, request(http.MethodPost, environmentPath+"/servers", `{"name":"Individual records","connection":{"provider":"record-fixture"}}`, http.StatusCreated).Body.Bytes())
	serverPath := environmentPath + "/servers/" + registration.Id.String()
	t.Cleanup(func() { request(http.MethodDelete, serverPath, "", http.StatusNoContent) })
	zonePath := serverPath + "/zones/" + url.PathEscape(recordFixtureZoneID)
	readZone := func() api.Zone {
		t.Helper()
		return decodeSQLiteResponse[api.Zone](t, request(http.MethodGet, zonePath, "", http.StatusOK).Body.Bytes())
	}
	if zone := readZone(); zone.Records == nil || len(*zone.Records) != 0 || len(zone.Rrsets) != 0 {
		t.Fatal("empty individual record zone lost its record model")
	}
	input := func(content string) string {
		return fmt.Sprintf(`{"name":"www.example.test.","type":"A","ttl":300,"content":%q,"comments":[],"options":{"proxied":{"boolean":false}}}`, content)
	}
	create := func(content string) api.DNSRecord {
		t.Helper()
		response := request(http.MethodPost, zonePath+"/records", input(content), http.StatusCreated)
		assertAudit(response, audit.ActionRecordCreate)
		return decodeSQLiteResponse[api.DNSRecord](t, response.Body.Bytes())
	}
	first, second := create("192.0.2.1"), create("192.0.2.2")
	if first.Id == second.Id || first.Name != second.Name {
		t.Fatal("duplicate owners did not keep independent record IDs")
	}
	request(http.MethodPost, environmentPath+"/grants", fmt.Sprintf(`{"principal_kind":"user","principal_id":%q,"role":"viewer","scope":"all_zones"}`, viewer.ID), http.StatusCreated)
	if response := doAs(viewer, http.MethodGet, zonePath, ""); response.Code != http.StatusOK {
		t.Fatalf("viewer could not read the fixture zone: %d", response.Code)
	}
	firstPath := zonePath + "/records/" + url.PathEscape(first.Id)
	if denied := doAs(viewer, http.MethodDelete, firstPath, ""); denied.Code != http.StatusForbidden {
		t.Fatalf("viewer record deletion returned %d, want 403", denied.Code)
	}
	secondPath := zonePath + "/records/" + url.PathEscape(second.Id)
	update := request(http.MethodPut, secondPath, input("192.0.2.3"), http.StatusOK)
	assertAudit(update, audit.ActionRecordUpdate)
	updated := decodeSQLiteResponse[api.DNSRecord](t, update.Body.Bytes())
	if updated.Id != second.Id || updated.Content != "192.0.2.3" {
		t.Fatal("the update did not keep the targeted record ID")
	}
	if updated.Options == nil || (*updated.Options)["proxied"].Boolean == nil || *(*updated.Options)["proxied"].Boolean {
		t.Fatal("record update lost an explicit false option")
	}
	assertAudit(request(http.MethodDelete, secondPath, "", http.StatusNoContent), audit.ActionRecordDelete)
	if zone := readZone(); zone.Records == nil || len(*zone.Records) != 1 || (*zone.Records)[0].Id != first.Id {
		t.Fatal("mutation by ID removed the other record with the same name and type")
	}
	history := request(http.MethodGet, environmentPath+"/audit-events?action=record.create", "", http.StatusOK)
	if strings.Contains(history.Body.String(), "192.0.2.") {
		t.Fatal("record content leaked to the audit history")
	}
	events := decodeSQLiteResponse[api.AuditPage](t, history.Body.Bytes())
	ids := make(map[string]bool)
	for _, event := range events.Items {
		if event.ResourceId != nil {
			ids[*event.ResourceId] = true
		}
	}
	if len(events.Items) != 2 || !ids[first.Id] || !ids[second.Id] {
		t.Fatal("the public audit history lost the created record IDs")
	}
}

type individualRecordFixture struct {
	connector.Client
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

func (*individualRecordFixture) GetZone(context.Context, string) (connector.Zone, error) {
	return connector.Zone{ID: recordFixtureZoneID, Name: "example.test.", Kind: "full", Capabilities: &connector.ZoneCapabilities{RecordModel: connector.RecordModelIndividual, WriteRecords: true}}, nil
}

func (f *individualRecordFixture) ListRecords(context.Context, string) ([]connector.IndividualRecord, error) {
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
