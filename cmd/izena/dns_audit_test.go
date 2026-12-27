package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dns"
)

func TestAuditInputKeepsParentAndTargetDNSIdentitiesDistinct(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	for _, test := range []struct {
		operation string
		params    map[string]string
		wantID    string
	}{
		{"createServer", map[string]string{"environment_id": environmentID.String()}, ""},
		{"notifyZone", map[string]string{"environment_id": environmentID.String(), "server_id": serverID.String(), "zone_id": "opaque=2Fzone."}, "opaque=2Fzone."},
		{"replaceRRset", map[string]string{"environment_id": environmentID.String(), "server_id": serverID.String(), "zone_id": "opaque=2Fzone."}, ""},
		{"createZone", map[string]string{"environment_id": environmentID.String(), "server_id": serverID.String()}, ""},
	} {
		t.Run(test.operation, func(t *testing.T) {
			policy, ok := auditPolicyForOperation(test.operation)
			if !ok {
				t.Fatal("operation has no audit policy")
			}
			input := resources.auditInputForOperation(policy, test.params)
			if input.ResourceID != test.wantID {
				t.Fatalf("resource ID = %q, want %q", input.ResourceID, test.wantID)
			}
			if expected := test.params["environment_id"]; expected != "" && (input.EnvironmentID == nil || input.EnvironmentID.String() != expected) {
				t.Fatalf("environment ID = %v, want %q", input.EnvironmentID, expected)
			}
			if expected := test.params["server_id"]; expected != "" && (input.Parent == nil || input.Parent.Kind != db.ServerKind || input.Parent.ID.String() != expected) {
				t.Fatalf("server ID = %v, want %q", input.Parent, expected)
			}
			if input.ItemID != test.params["zone_id"] {
				t.Fatalf("zone ID = %q, want %q", input.ItemID, test.params["zone_id"])
			}
		})
	}
}

func rejectedDNSWrite(t *testing.T, provider actionHandlerServerProvider, method, path, body, expected string, status int) (api.Problem, db.AuditEventRecord) {
	t.Helper()
	actorID, environmentID, serverID := uuid.New(), uuid.New(), uuid.New()
	store := &auditHTTPStore{parents: map[db.ParentRef]db.AuditParent{db.ServerParent(serverID): {EnvironmentID: environmentID}}}
	audits, _ := testHTTPAudits(t, store, true)
	zones, err := dns.NewService(provider, dns.Options{Dispatches: testDispatches{}, Audit: audits.Writer(), ZoneGrantCleaner: provider})
	if err != nil {
		t.Fatal(err)
	}
	handler := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{
		resourceHandlers: resourceHandlers{Zones: zones}, Audits: audits, Bearer: &testBearer{principal: authz.User(actorID)},
	}).Handler
	base := "/api/v1/environments/" + environmentID.String() + "/servers/" + serverID.String() + "/zones/"
	request := httptest.NewRequestWithContext(t.Context(), method, base+path, strings.NewReader(body))
	request.Header.Set("Izena-Expected-Version", expected)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer fixture")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != status || len(store.events) != 1 {
		t.Fatalf("HTTP %d, events %d, want HTTP %d and one event", response.Code, len(store.events), status)
	}
	event := store.events[0]
	if event.ActorID == nil || *event.ActorID != actorID || event.EnvironmentID == nil || *event.EnvironmentID != environmentID || event.Parent == nil || *event.Parent != db.ServerParent(serverID) {
		t.Fatal("audit event lost actor or parent references")
	}
	var problem api.Problem
	if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil {
		t.Fatal(err)
	}
	if event.Status != string(audit.StatusFailed) || event.ErrorCode == nil || *event.ErrorCode == "" {
		t.Fatalf("want a failed event with an error code, got %s", event.Status)
	}
	return problem, event
}

func TestAuditIdentifiesDeniedDNSWrites(t *testing.T) {
	const recordID = "12345678901234567890123456789012"
	for _, op := range []struct {
		method, suffix, body string
		action               audit.Action
		id, concealedCode    string
	}{
		{"PUT", "/rrsets", `{"name":"www.example.test.","type":"A","ttl":300,"records":[{"content":"192.0.2.1"}],"comments":[]}`, audit.ActionRRsetReplace, "www.example.test./A", "rrset_not_found"},
		{"DELETE", "/rrsets?name=www.example.test.&type=A", "", audit.ActionRRsetDelete, "www.example.test./A", ""},
		{"DELETE", "/records/" + recordID, "", audit.ActionRecordDelete, recordID, "record_not_found"},
		{"DELETE", "", "", audit.ActionZoneDelete, "opaque", ""},
		{"PATCH", "", `{"kind":"hosted"}`, audit.ActionZoneUpdate, "opaque", "server_not_found"},
	} {
		t.Run(string(op.action), func(t *testing.T) {
			_, event := rejectedDNSWrite(t, actionHandlerServerProvider{err: authz.ErrForbidden}, op.method, "opaque"+op.suffix, op.body, testZoneContext, http.StatusForbidden)
			if *event.ErrorCode != "forbidden" || event.Action != string(op.action) || event.ItemID == nil || *event.ItemID != "opaque" || event.ResourceID == nil || *event.ResourceID != op.id {
				t.Errorf("denied %s lost target %q", op.action, op.id)
			}
			if op.concealedCode != "" {
				problem, _ := rejectedDNSWrite(t, actionHandlerServerProvider{err: authz.ErrNotFound}, op.method, "opaque"+op.suffix, op.body, testZoneContext, http.StatusNotFound)
				if problem.Code != op.concealedCode {
					t.Errorf("concealed target returned %s, want %s", problem.Code, op.concealedCode)
				}
			}
			switch op.action {
			case audit.ActionRRsetReplace, audit.ActionRRsetDelete:
				var details map[string]string
				if err := json.Unmarshal(event.Details, &details); err != nil || details["rrset_name"] != "www.example.test." || details["rrset_type"] != "A" {
					t.Error("missing RRset identity")
				}
			case audit.ActionRecordDelete:
				var details map[string]string
				if err := json.Unmarshal(event.Details, &details); err != nil || details["record_id"] != recordID {
					t.Error("missing record ID")
				}
			}
		})
	}
}

func TestAuditRecordsRejectedDNSWritesWithPathContext(t *testing.T) {
	for _, test := range []struct {
		name, method, suffix, body, zoneID, resourceType, resourceID string
		wantZoneID                                                   string
	}{
		{"rrset", http.MethodPut, "/rrsets", `{"name":"www.example.test.","type":"A","ttl":"invalid","records":[]}`, "opaque=2Fzone.", "rrset", "", "opaque=2Fzone."},
		{"zone", http.MethodPatch, "", `{"kind":42}`, "opaque=2Fzone.", "zone", "opaque=2Fzone.", "opaque=2Fzone."},
		{"dnssec", http.MethodPut, "/dnssec", `{"enabled":"invalid"}`, "opaque=2Fzone.", "dnssec", "opaque=2Fzone.", "opaque=2Fzone."},
		{"escaped percent", http.MethodPatch, "", `{"kind":42}`, "literal%0A.example.", "zone", "literal%0A.example.", "literal%0A.example."},
		{"invalid utf8", http.MethodPatch, "", `{"kind":42}`, "zone\xffname", "zone", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, event := rejectedDNSWrite(t, actionHandlerServerProvider{}, test.method, url.PathEscape(test.zoneID)+test.suffix, test.body, testZoneContext, http.StatusBadRequest)
			zoneID, resourceID := "", ""
			if event.ItemID != nil {
				zoneID = *event.ItemID
			}
			if event.ResourceID != nil {
				resourceID = *event.ResourceID
			}
			if zoneID != test.wantZoneID || event.ResourceType != test.resourceType || resourceID != test.resourceID {
				t.Fatalf("zone %q, resource %s/%q; want zone %q, resource %s/%q", zoneID, event.ResourceType, resourceID, test.wantZoneID, test.resourceType, test.resourceID)
			}
			if *event.ErrorCode != "invalid_request" {
				t.Fatalf("audit outcome = %s/%v, want failed/invalid_request", event.Status, event.ErrorCode)
			}
		})
	}
}

type auditRRsetRejection struct {
	connector.ZoneMutator
	err error
}

func (m auditRRsetRejection) GetZone(_ context.Context, id string) (connector.Zone, error) {
	return connector.Zone{ID: id, RRsets: []connector.RRset{}, Capabilities: &connector.ZoneCapabilities{RecordModel: connector.RecordModelRRsets, WriteRRsets: true, RecordTypes: []string{"A"}}}, nil
}

func (m auditRRsetRejection) ReplaceRRset(context.Context, string, connector.RRsetReplaceInput) error {
	return m.err
}

func TestAuditKeepsPublicRRsetRejectionDetail(t *testing.T) {
	for _, test := range []struct {
		name, content, wantDetail string
		wantStatus                int
		connectorErr              error
	}{
		{
			name: "invalid A record", content: "not-an-address",
			wantDetail: "The RRset request is invalid", wantStatus: http.StatusBadRequest,
		},
		{
			name: "connector rejects record", content: "192.0.2.1",
			wantDetail: "An A record conflicts with a CNAME at this name.", wantStatus: http.StatusUnprocessableEntity,
			connectorErr: &connector.Error{
				Kind: connector.ErrValidation, StatusCode: 422,
				Detail: "An A record conflicts with a CNAME at this name.",
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			provider := actionHandlerServerProvider{mutator: auditRRsetRejection{err: test.connectorErr}}
			body := `{"name":"www.example.test.","type":"A","ttl":300,"records":[{"content":"` + test.content + `"}],"comments":[]}`
			problem, event := rejectedDNSWrite(t, provider, http.MethodPut, "example.test./rrsets", body, "create."+testZoneContext, test.wantStatus)
			var details map[string]string
			if err := json.Unmarshal(event.Details, &details); err != nil {
				t.Fatal(err)
			}
			if problem.Code != "invalid_rrset" || problem.Detail != test.wantDetail || details["error_detail"] != problem.Detail {
				t.Fatalf("API detail %q, audit detail %q, want %q in both", problem.Detail, details["error_detail"], test.wantDetail)
			}
		})
	}
}

func TestAuditCapturesFailedProbeDespiteSuccessfulHTTPStatus(t *testing.T) {
	for _, code := range []*string{nil, new("dns_provider_unavailable")} {
		store := &auditHTTPStore{}
		writer, err := audit.NewWriter(store)
		if err != nil {
			t.Fatal(err)
		}
		next := func(context.Context, http.ResponseWriter, *http.Request, any) (any, error) {
			return api.TestServer200JSONResponse{Status: api.ServerTestResultStatusFailed, Code: code}, nil
		}
		input := audit.Input{Actor: authz.User(uuid.New()), Parent: new(db.ServerParent(uuid.New())), Action: audit.ActionServerTest, ResourceType: "server", RequestID: uuid.NewString()}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
		if _, err := strictAuditStandalone(writer, next, t.Context(), httptest.NewRecorder(), req, nil, input); err != nil {
			t.Fatal(err)
		}
		want := "server_test_failed"
		if code != nil {
			want = *code
		}
		if len(store.events) != 1 || store.events[0].Status != string(audit.StatusFailed) || store.events[0].ErrorCode == nil || *store.events[0].ErrorCode != want {
			t.Fatalf("want one failed server test with code %q", want)
		}
		var details audit.Details
		if err := json.Unmarshal(store.events[0].Details, &details); err != nil || details["status"] != "failed" || (code != nil && details["test_code"] != *code) {
			t.Fatalf("missing probe status or diagnostic for %q: %v", want, err)
		}
	}
}

func TestCreatedServerAuditRetainsRegistrationAndProvider(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	item := createdAuditItem(t, audit.Input{Action: audit.ActionServerCreate, ResourceType: "server", EnvironmentID: &environmentID}, api.CreateServer201JSONResponse{Id: serverID, Name: "Primary DNS", Provider: "fixture"})
	if item.EnvironmentId == nil || *item.EnvironmentId != environmentID || item.Parent == nil || item.Parent.Id != serverID || item.Parent.Kind != db.ServerKind ||
		item.ParentName == nil || *item.ParentName != "Primary DNS" || item.Action != "server.create" || item.ResourceType != "server" ||
		item.Details["parent_provider"] != "fixture" || item.Details["parent_id"] != serverID.String() {
		t.Fatalf("server creation lost its scoped identity: %+v", item)
	}
}
