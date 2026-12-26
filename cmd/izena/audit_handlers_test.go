package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/serviceaccount"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

type auditHTTPChecker struct {
	allowed bool
}

func (auditHTTPChecker) AllowsBrowserPrincipal(context.Context, authz.Principal) bool {
	return true
}

func (c auditHTTPChecker) ResourceRole(_ context.Context, _ authz.Principal, _ authz.Resource, roles ...authz.Relation) (authz.Relation, error) {
	if c.allowed && len(roles) != 0 {
		return roles[0], nil
	}
	return "", nil
}

func (auditHTTPChecker) ListEnvironmentPaths(context.Context, authz.Principal, uuid.UUID, ...authz.Relation) (map[authz.Resource]authz.Relation, error) {
	return nil, nil
}

func unavailableTestCredential(context.Context, uuid.UUID, bool) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, authz.ErrAuthorizationStore
}

type auditHTTPStore struct {
	events       []db.AuditEventRecord
	finalizeErr  error
	lastFilter   *db.AuditEventFilter
	choiceFilter *db.AuditFilterChoiceFilter
	choices      []db.AuditFilterChoiceRecord
}

func (s *auditHTTPStore) BeginLocked(context.Context) (*db.Transaction, error) {
	return nil, audit.ErrAuditUnavailable
}
func (s *auditHTTPStore) EnvironmentByID(_ context.Context, id uuid.UUID) (db.EnvironmentRecord, error) {
	return db.EnvironmentRecord{ID: id}, nil
}
func (s *auditHTTPStore) ServerParents(context.Context, []uuid.UUID) (map[uuid.UUID]uuid.UUID, error) {
	return map[uuid.UUID]uuid.UUID{}, nil
}
func (s *auditHTTPStore) ServerByID(context.Context, uuid.UUID) (db.ServerRecord, error) {
	return db.ServerRecord{}, db.ErrServerNotFound
}
func (s *auditHTTPStore) UserByID(context.Context, uuid.UUID) (db.UserRecord, error) {
	return db.UserRecord{}, db.ErrUserNotFound
}
func (s *auditHTTPStore) GlobalServiceAccountByID(context.Context, uuid.UUID) (db.ServiceAccountRecord, error) {
	return db.ServiceAccountRecord{}, db.ErrServiceAccountNotFound
}
func (s *auditHTTPStore) GroupByID(context.Context, uuid.UUID) (db.GroupRecord, error) {
	return db.GroupRecord{}, db.ErrGroupNotFound
}

func (s *auditHTTPStore) ListAuditFilterChoices(_ context.Context, filter db.AuditFilterChoiceFilter) ([]db.AuditFilterChoiceRecord, error) {
	s.choiceFilter = &filter
	return s.choices, nil
}

func (s *auditHTTPStore) CreateAuditEvent(_ context.Context, event db.AuditEventRecord) (db.AuditEventRecord, error) {
	s.events = append(s.events, event)
	return event, nil
}

func (s *auditHTTPStore) FinalizeAuditEvent(_ context.Context, id uuid.UUID, finalization db.AuditEventFinalization) (db.AuditEventRecord, error) {
	if s.finalizeErr != nil {
		return db.AuditEventRecord{}, s.finalizeErr
	}
	for i := range s.events {
		event := &s.events[i]
		if event.ID == id && event.Status == "started" {
			err := event.ApplyFinalization(finalization)
			return *event, err
		}
	}
	return db.AuditEventRecord{}, db.ErrAuditEventNotFound
}
func (s *auditHTTPStore) ListAuditEvents(_ context.Context, filter db.AuditEventFilter) ([]db.AuditEventRecord, error) {
	s.lastFilter = &filter
	return s.events, nil
}

func TestListAuditEventsHandlerAppliesCursorAndFilters(t *testing.T) {
	environmentID, eventID, serverID := uuid.New(), uuid.New(), uuid.New()
	store := &auditHTTPStore{events: []db.AuditEventRecord{{ID: eventID, EnvironmentID: &environmentID, ServerID: &serverID, ActorKind: "user", Action: string(audit.ActionEnvironmentCreate), ResourceType: "environment", Status: string(audit.StatusSucceeded), RequestID: uuid.NewString(), Details: json.RawMessage(`{"environment_name":"Example"}`), CreatedAt: time.Now().UTC()}}}
	service, _ := testHTTPAudits(t, store, true)
	principalID := uuid.New()
	ctx := withRequestPrincipal(context.Background(), authz.User(principalID))
	action := api.AuditAction(audit.ActionEnvironmentCreate)
	server := api.AuditServerID(serverID)
	cursorTime, cursorID := time.Now().UTC(), uuid.New()
	cursor := audit.EncodeCursor(cursorTime, cursorID)
	response, err := (apiHandler{audits: service}).ListAuditEvents(ctx, api.ListAuditEventsRequestObject{EnvironmentId: api.EnvironmentId(environmentID), Params: api.ListAuditEventsParams{Cursor: &cursor, Action: &action, ServerId: &server}})
	if err != nil {
		t.Fatal(err)
	}
	page, ok := response.(api.ListAuditEvents200JSONResponse)
	if !ok || len(page.Items) != 1 || uuid.UUID(page.Items[0].Id) != eventID {
		t.Fatalf("response = %#v (%T), want one audit event", response, response)
	}
	if filter := store.lastFilter; filter == nil || filter.BeforeID == nil || *filter.BeforeID != cursorID || filter.BeforeTime == nil || !filter.BeforeTime.Equal(cursorTime) {
		t.Fatalf("audit cursor not forwarded: %+v", filter)
	}
	if store.lastFilter.ServerID == nil || *store.lastFilter.ServerID != serverID {
		t.Fatalf("audit filter server_id = %#v, want %s", store.lastFilter, serverID)
	}
}

func TestListAuditEventsHandlerDeniesCrossEnvironmentWithoutStoreRead(t *testing.T) {
	store := &auditHTTPStore{}
	service, _ := testHTTPAudits(t, store, false)
	ctx := withRequestPrincipal(context.Background(), authz.User(uuid.New()))
	_, err := (apiHandler{audits: service}).ListAuditEvents(ctx, api.ListAuditEventsRequestObject{EnvironmentId: api.EnvironmentId(uuid.New())})
	body := handlerProblem(t, err)
	if body.Status != 403 || store.lastFilter != nil {
		t.Fatalf("problem = %+v, unexpected filter = %v", body, store.lastFilter)
	}
}

func TestAuditInputKeepsParentAndTargetIdentitiesDistinct(t *testing.T) {
	accountID, tokenID := uuid.NewString(), uuid.NewString()
	for operation, target := range map[string]string{
		"createGlobalServiceAccountToken":  accountID,
		"disableGlobalServiceAccountToken": tokenID,
		"enableGlobalServiceAccountToken":  tokenID,
		"deleteGlobalServiceAccountToken":  tokenID,
	} {
		params := map[string]string{"service_account_id": accountID}
		if operation != "createGlobalServiceAccountToken" {
			params["token_id"] = tokenID
		}
		input := auditInputForOperation(mutationPolicies[operation], params)
		if input.ResourceID != target || input.Details["service_account_id"] != accountID {
			t.Errorf("%s input = %#v, want account %s and resource %s", operation, input, accountID, target)
		}
	}
	principalID := uuid.NewString()
	for _, kind := range []string{"user", "group", "service_account"} {
		input := auditInputForOperation(mutationPolicies["grantGlobalAdministrator"], map[string]string{"principal_kind": kind, "principal_id": principalID})
		if input.ResourceID != principalID || input.Details["principal_kind"] != kind {
			t.Errorf("grant input = %#v, want principal %s/%s", input, kind, principalID)
		}
	}
}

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
		{"notifyZone", map[string]string{"environment_id": environmentID.String(), "server_id": serverID.String(), "zone_id": strings.Repeat("界", 255)}, strings.Repeat("界", 255)},
	} {
		t.Run(test.operation, func(t *testing.T) {
			policy, ok := auditPolicyForOperation(test.operation)
			if !ok {
				t.Fatal("operation has no audit policy")
			}
			input := auditInputForOperation(policy, test.params)
			if input.ResourceID != test.wantID {
				t.Fatalf("resource ID = %q, want %q", input.ResourceID, test.wantID)
			}
			if expected := test.params["environment_id"]; expected != "" && (input.EnvironmentID == nil || input.EnvironmentID.String() != expected) {
				t.Fatalf("environment ID = %v, want %q", input.EnvironmentID, expected)
			}
			if expected := test.params["server_id"]; expected != "" && (input.ServerID == nil || input.ServerID.String() != expected) {
				t.Fatalf("server ID = %v, want %q", input.ServerID, expected)
			}
			if input.ZoneID != test.params["zone_id"] {
				t.Fatalf("zone ID = %q, want %q", input.ZoneID, test.params["zone_id"])
			}
		})
	}
}

func newAuditAuthorizer(t *testing.T, allowed bool) *authz.RequestAuthorizer {
	t.Helper()
	checker := auditHTTPChecker{allowed: allowed}
	authorizer, err := authz.NewRequestAuthorizer(checker.ResourceRole, checker.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	return authorizer
}

func testHTTPAudits(t *testing.T, store audit.QueryStore, allowed bool) (*audit.Service, *authz.RequestAuthorizer) {
	t.Helper()
	authorizer := newAuditAuthorizer(t, allowed)
	service, err := audit.NewService(store, authorizer, auditHTTPChecker{}.ListEnvironmentPaths)
	if err != nil {
		t.Fatal(err)
	}
	return service, authorizer
}

func rejectedDNSWrite(t *testing.T, provider actionHandlerServerProvider, method, path, body, expected string, status int) (api.Problem, db.AuditEventRecord) {
	t.Helper()
	actorID, environmentID, serverID := uuid.New(), uuid.New(), uuid.New()
	store := &auditReferenceStore{auditHTTPStore: &auditHTTPStore{}, environmentID: environmentID, serverID: serverID, serverPresent: true}
	audits, _ := testHTTPAudits(t, store, true)
	zones, err := dns.NewService(provider, dns.Options{Dispatches: testDispatches{}, Audit: audits.Writer(), ZoneGrantCleaner: provider})
	if err != nil {
		t.Fatal(err)
	}
	handler := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{
		Zones: zones, Audits: audits, Bearer: &testBearer{principal: authz.User(actorID)},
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
	if event.ActorID == nil || *event.ActorID != actorID || event.EnvironmentID == nil || *event.EnvironmentID != environmentID || event.ServerID == nil || *event.ServerID != serverID {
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
			if *event.ErrorCode != "forbidden" || event.Action != string(op.action) || event.ZoneID == nil || *event.ZoneID != "opaque" || event.ResourceID == nil || *event.ResourceID != op.id {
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
				if event.RRsetName == nil || *event.RRsetName != "www.example.test." || event.RRsetType == nil || *event.RRsetType != "A" {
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
		{"oversized zone", http.MethodPatch, "", `{"kind":42}`, strings.Repeat("z", 256), "zone", "", ""},
		{"control character", http.MethodPatch, "", `{"kind":42}`, "zone\nname", "zone", "", ""},
		{"invalid utf8", http.MethodPatch, "", `{"kind":42}`, "zone\xffname", "zone", "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, event := rejectedDNSWrite(t, actionHandlerServerProvider{}, test.method, url.PathEscape(test.zoneID)+test.suffix, test.body, testZoneContext, http.StatusBadRequest)
			zoneID, resourceID := "", ""
			if event.ZoneID != nil {
				zoneID = *event.ZoneID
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

func TestAuditMutationMiddlewareDoesNotDuplicateOwnedProviderEvent(t *testing.T) {
	store := &auditHTTPStore{}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	actorID := uuid.New()
	environmentID, serverID := uuid.New(), uuid.New()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/environments/"+environmentID.String()+"/servers/"+serverID.String()+"/zones/example.test./actions/notify", nil)
	request.Header.Set("Izena-Expected-Version", testZoneContext)
	next := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		marker := request.Context().Value(auditMiddlewareMarkerKey{}).(*auditMiddlewareMarker)
		marker.actor = authz.User(actorID)
		if _, err := writer.Record(request.Context(), audit.Input{
			EnvironmentID: &environmentID, ServerID: &serverID, Actor: authz.User(actorID),
			Action: audit.ActionZoneNotify, ResourceType: "zone", ResourceID: "example.test.", ZoneID: "example.test.",
			RequestID: uuid.NewString(),
		}, audit.StatusSucceeded, ""); err != nil {
			t.Fatalf("owned audit record = %v", err)
		}
		response.WriteHeader(http.StatusOK)
	})
	nextHandler := openAPIValidationMiddlewareWithSpec(next, loadOpenAPIContract())
	auditMutationMiddleware(nextHandler, writer, nil, nil).ServeHTTP(httptest.NewRecorder(), request)
	if len(store.events) != 1 {
		t.Fatalf("audit events = %d, want one owned provider event", len(store.events))
	}
}

type auditReferenceStore struct {
	*auditHTTPStore
	environmentID uuid.UUID
	serverID      uuid.UUID
	serverPresent bool
}

func (s *auditReferenceStore) EnvironmentByID(context.Context, uuid.UUID) (db.EnvironmentRecord, error) {
	return db.EnvironmentRecord{ID: s.environmentID}, nil
}

func (s *auditReferenceStore) ServerByID(context.Context, uuid.UUID) (db.ServerRecord, error) {
	if !s.serverPresent {
		return db.ServerRecord{}, db.ErrServerNotFound
	}
	return db.ServerRecord{ID: s.serverID, EnvironmentID: s.environmentID}, nil
}

func TestRecordAuditFailurePreservesDeletedServerID(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	store := &auditReferenceStore{auditHTTPStore: &auditHTTPStore{}, environmentID: environmentID, serverID: serverID, serverPresent: true}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	input := audit.Input{EnvironmentID: &environmentID, ServerID: &serverID, Actor: authz.User(uuid.New()), Action: audit.ActionServerUpdate, ResourceType: "server", RequestID: uuid.NewString()}
	event, err := writer.Record(context.Background(), input, audit.StatusStarted, "")
	if err != nil || event.ServerID == nil {
		t.Fatalf("initial event = %#v, %v; want server reference", event, err)
	}
	store.serverPresent = false
	store.events = nil
	recordAuditFailure(context.Background(), writer, input, "operation_failed")
	if len(store.events) != 1 {
		t.Fatalf("audit events = %d, want one failure event", len(store.events))
	}
	if store.events[0].ServerID == nil || *store.events[0].ServerID != serverID || store.events[0].EnvironmentID == nil || *store.events[0].EnvironmentID != environmentID {
		t.Fatalf("failure event references = environment %v, server %v; want the requested identifiers retained", store.events[0].EnvironmentID, store.events[0].ServerID)
	}
}

func TestAuditFinalizationDetailsCarriesCreatedResourceID(t *testing.T) {
	serverID := uuid.New()
	response := api.CreateServer201JSONResponse{Id: openapi_types.UUID(serverID), Name: "Primary DNS", Provider: "fixture-rrsets"}
	details := auditCompletion(audit.ActionServerCreate, response, authz.Principal{}).Details
	if details["server_id"] != serverID.String() || details["server_name"] != "Primary DNS" || details["server_provider"] != "fixture-rrsets" {
		t.Fatalf("details = %#v; want created server id", details)
	}
}

func TestAuditCompletionRetainsResolvedTarget(t *testing.T) {
	actor := authz.User(uuid.New())
	target := uuid.New()
	for _, test := range []struct {
		action   audit.Action
		response any
		id       string
		details  map[string]string
	}{
		{audit.ActionUserCreate, api.CreateUser201JSONResponse{Id: target, DisplayName: "Operator", Email: "operator@example.test"},
			target.String(), map[string]string{"user_id": target.String(), "user_name": "Operator", "user_email": "operator@example.test"}},
		{audit.ActionGlobalServiceAccountCreate, api.CreateGlobalServiceAccount201JSONResponse{Id: target, Name: "automation"},
			target.String(), map[string]string{"service_account_id": target.String(), "service_account_name": "automation"}},
		{audit.ActionGroupCreate, api.CreateGroup201JSONResponse{Id: target, Name: "Operators"},
			target.String(), map[string]string{"group_id": target.String(), "group_name": "Operators"}},
		{audit.ActionTokenCreate, api.CreateGlobalServiceAccountToken201JSONResponse{Id: target, ServiceAccountId: uuid.New()},
			"", map[string]string{"token_id": target.String()}},
		{audit.ActionTokenDisable, api.DisableGlobalServiceAccountToken200JSONResponse{Id: target, ServiceAccountId: uuid.New()},
			"", map[string]string{"token_id": target.String()}},
		{audit.ActionPersonalTokenCreate, api.CreatePersonalToken201JSONResponse{Id: target},
			target.String(), map[string]string{"token_id": target.String()}},
		{audit.ActionPasswordChange, nil, actor.ID.String(), map[string]string{"user_id": actor.ID.String()}},
	} {
		got := auditCompletion(test.action, test.response, actor)
		if got.ResourceID != test.id {
			t.Errorf("%s target = %q, want %s", test.action, got.ResourceID, test.id)
		}
		for key, want := range test.details {
			if got.Details[key] != want {
				t.Errorf("%s details[%q] = %q, want %q", test.action, key, got.Details[key], want)
			}
		}
	}
}

func TestAuditCompletionIdentifiesEnvironmentGrantPrincipal(t *testing.T) {
	userID := uuid.New()
	name := "Secret token operators"
	grant := api.EnvironmentGrant{
		PrincipalId: openapi_types.UUID(userID), PrincipalKind: "user", PrincipalName: &name,
	}
	for _, result := range []any{api.CreateEnvironmentGrant201JSONResponse(grant), api.UpdateEnvironmentGrant200JSONResponse(grant)} {
		details := auditCompletion(audit.ActionEnvironmentGrantUpdate, result, authz.Principal{}).Details
		if details["resource_name"] != name || details["user_name"] != name || details["user_id"] != userID.String() {
			t.Fatalf("grant details = %#v; want the principal's display name and public ID", details)
		}
	}
}

func TestAuditPagePreservesServerVocabulary(t *testing.T) {
	serverID := uuid.New()
	page := auditPage(audit.Page{Items: []audit.Event{{
		ID: uuid.New(), ActorKind: "system", Action: audit.Action("server.detach"), ResourceType: "server",
		ResourceID: serverID.String(), ServerID: &serverID, Details: audit.Details{"server_id": serverID.String(), "server_name": "Legacy DNS"},
		Status: audit.StatusSucceeded, RequestID: uuid.NewString(), CreatedAt: time.Now().UTC(),
	}}})
	if len(page.Items) != 1 {
		t.Fatalf("page = %#v; want one event", page)
	}
	event := page.Items[0]
	if event.Action != "server.detach" || event.ResourceType != "server" || event.ServerId == nil || uuid.UUID(*event.ServerId) != serverID {
		t.Fatalf("server event = %#v; want server vocabulary and id", event)
	}
	if event.Details["server_name"] != "Legacy DNS" {
		t.Fatalf("server details = %#v; want server_name snapshot", event.Details)
	}
}

func TestAuditPageExposesCreationScopeSnapshots(t *testing.T) {
	environmentID, serverID := uuid.New(), uuid.New()
	store := &auditHTTPStore{}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		action        audit.Action
		resourceType  string
		environmentID *uuid.UUID
		result        any
	}{
		{audit.ActionEnvironmentCreate, "environment", nil, api.CreateEnvironment201JSONResponse{Id: environmentID, Name: "Production"}},
		{audit.ActionServerCreate, "server", &environmentID, api.CreateServer201JSONResponse{Id: serverID, Name: "Primary DNS", Provider: "fixture-rrsets"}},
	} {
		handle, err := writer.Start(t.Context(), audit.Input{Actor: authz.Principal{Kind: authz.PrincipalSystem}, Action: test.action, ResourceType: test.resourceType, EnvironmentID: test.environmentID, RequestID: uuid.NewString()})
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.Finalize(t.Context(), handle, audit.StatusSucceeded, "", auditCompletion(test.action, test.result, authz.Principal{})); err != nil {
			t.Fatal(err)
		}
	}
	events := make([]audit.Event, 0, len(store.events))
	for _, record := range store.events {
		var details audit.Details
		if err := json.Unmarshal(record.Details, &details); err != nil {
			t.Fatal(err)
		}
		events = append(events, audit.Event{EnvironmentID: record.EnvironmentID, ServerID: record.ServerID, Details: details})
	}
	page := auditPage(audit.Page{Items: events})
	environment, server := page.Items[0], page.Items[1]
	if environment.EnvironmentId == nil || uuid.UUID(*environment.EnvironmentId) != environmentID || environment.EnvironmentName == nil || *environment.EnvironmentName != "Production" {
		t.Fatalf("created environment = %#v; want the finalized id and name", environment)
	}
	if environment.Details["environment_name"] != "Production" {
		t.Fatalf("environment details = %#v, want environment identity keys", environment.Details)
	}
	if server.EnvironmentId == nil || uuid.UUID(*server.EnvironmentId) != environmentID || server.ServerId == nil || uuid.UUID(*server.ServerId) != serverID || server.ServerName == nil || *server.ServerName != "Primary DNS" {
		t.Fatalf("created server = %#v; want its environment and finalized id and name", server)
	}
}

func TestAuditPageExposesFirstClassHumanIdentitySnapshots(t *testing.T) {
	accountID := uuid.New()
	page := auditPage(audit.Page{Items: []audit.Event{{
		ID: uuid.New(), ActorKind: "system", Action: audit.ActionGlobalServiceAccountCreate,
		ResourceType: "service_account", ResourceID: accountID.String(), Details: audit.Details{
			"service_account_id": accountID.String(), "service_account_name": "automation",
		}, Status: audit.StatusSucceeded, RequestID: uuid.NewString(), CreatedAt: time.Now().UTC(),
	}}})
	event := page.Items[0]
	if event.ServiceAccountName == nil || *event.ServiceAccountName != "automation" || event.ServiceAccountId == nil || uuid.UUID(*event.ServiceAccountId) != accountID {
		t.Fatalf("service-account snapshot = %#v/%#v, want first-class id and name", event.ServiceAccountId, event.ServiceAccountName)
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
		input := audit.Input{Actor: authz.User(uuid.New()), ServerID: new(uuid.New()), Action: audit.ActionServerTest, ResourceType: "server", RequestID: uuid.NewString()}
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

type auditGroupStore struct {
	group.Repository
	group.Relationships
	onCreate func(context.Context)
}

func (s auditGroupStore) CreateGroup(ctx context.Context, record db.GroupRecord) (db.GroupRecord, error) {
	if s.onCreate != nil {
		s.onCreate(ctx)
	}
	return record, nil
}

func (auditGroupStore) ListGroupMembers(context.Context, uuid.UUID) ([]authz.Principal, error) {
	return nil, nil
}

func (auditGroupStore) Lock(ctx context.Context, run func(context.Context) error) error {
	return run(ctx)
}

func TestAuditAuthenticatesMutationOnce(t *testing.T) {
	for _, test := range []struct {
		name, body, outcome, problem, auditCode string
		httpStatus                              int
		authErr                                 error
		deny                                    bool
	}{
		{"successful write", `{"name":"example"}`, "succeeded", "", "", http.StatusCreated, nil, false},
		{"authorization denied", `{"name":"example"}`, "failed", "forbidden", "forbidden", http.StatusForbidden, nil, true},
		{"unconfigured directory source", `{"name":"example","directory_source":{"provider":"oidc","group":"ops"}}`, "failed", "invalid_group", "invalid_request", http.StatusBadRequest, nil, false},
		{"early validation error", `{"name":42}`, "failed", "invalid_request", "invalid_request", http.StatusBadRequest, nil, false},
		{"authentication unavailable", `{"name":"example"}`, "", "dependency_unavailable", "", http.StatusServiceUnavailable, serviceaccount.ErrBearerUnavailable, false},
		{"authentication rejected", `{"name":"example"}`, "", "authentication_required", "", http.StatusUnauthorized, serviceaccount.ErrBearerAuthentication, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &auditHTTPStore{}
			service, checker := testHTTPAudits(t, store, !test.deny)
			groups, err := group.NewService(auditGroupStore{}, auditGroupStore{}, checker, auditGroupStore{})
			if err != nil {
				t.Fatal(err)
			}
			actorID := uuid.New()
			bearer := &testBearer{principal: authz.ServiceAccount(actorID), err: test.authErr}
			cfg := &config.Config{PublicURL: "https://app.example.test"}
			server := newHTTPServer(cfg, t.Context(), httpDependencies{Audits: service, Bearer: bearer, Groups: groups})
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.PublicURL+"/api/v1/groups", strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer "+uuid.NewString())
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			if bearer.calls != 1 {
				t.Fatalf("authentication calls = %d, want one", bearer.calls)
			}
			if test.problem != "" {
				assertProblem(t, response, test.httpStatus, test.problem)
			} else if response.Code != test.httpStatus {
				t.Fatalf("HTTP %d, want HTTP %d", response.Code, test.httpStatus)
			}
			if test.outcome == "" {
				if len(store.events) != 0 {
					t.Fatalf("unauthenticated request recorded %d events", len(store.events))
				}
				return
			}
			if len(store.events) != 1 {
				t.Fatalf("recorded %d audit events, want one", len(store.events))
			}
			event := store.events[0]
			if event.RequestID == "" || response.Header().Get(httpserver.RequestIDHeader) != event.RequestID {
				t.Fatal("audit event does not match the request ID returned to the caller")
			}
			if event.ActorID == nil || *event.ActorID != actorID || event.Action != string(audit.ActionGroupCreate) || event.Status != test.outcome {
				t.Fatalf("event = %#v, want group create by %s with status %s", event, actorID, test.outcome)
			}
			if test.outcome == "succeeded" {
				var created api.Group
				if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil {
					t.Fatal(err)
				}
				if event.ResourceID == nil || *event.ResourceID != created.Id.String() || !strings.Contains(string(event.Details), `"group_name":"example"`) {
					t.Fatal("group creation did not preserve the resulting ID and display name")
				}
			} else if event.ResourceID != nil {
				t.Fatal("failed creation recorded a resource that does not exist")
			}
			if test.auditCode != "" && (event.ErrorCode == nil || *event.ErrorCode != test.auditCode) {
				t.Fatalf("error code = %v, want %q", event.ErrorCode, test.auditCode)
			}
		})
	}
}

func TestBrowserOnlyRoutesRejectBearerWithoutRecordingAnActor(t *testing.T) {
	store := &auditHTTPStore{}
	service, _ := testHTTPAudits(t, store, true)
	bearer := &testBearer{principal: authz.ServiceAccount(uuid.New())}
	cfg := &config.Config{PublicURL: "https://app.example.test"}
	_, sessions := newSecurityTestBrowser(t, cfg.PublicURL)
	server := newHTTPServer(cfg, t.Context(), httpDependencies{Audits: service, Bearer: bearer, Sessions: sessions})
	for _, tt := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/session", "", http.StatusUnauthorized},
		{"POST", "/session/activity", "", http.StatusUnauthorized},
		{"GET", "/system/capabilities", "", http.StatusUnauthorized},
		{"GET", "/users/me/tokens", "", http.StatusUnauthorized},
		{"POST", "/users/me/tokens", `{"name":"CLI","grants":[{}]}`, http.StatusBadRequest},
		{"POST", "/users/me/tokens", `{"name":"CLI","grants":null}`, http.StatusBadRequest},
		{"POST", "/users/me/tokens", `{"name":"CLI","grants":[]}`, http.StatusUnauthorized},
		{"POST", "/users/me/password", `{"new_password":"` + uuid.NewString() + `"}`, http.StatusUnauthorized},
		{"POST", "/users/me/password", `{"new_password":42}`, http.StatusBadRequest},
	} {
		request := httptest.NewRequestWithContext(t.Context(), tt.method, cfg.PublicURL+"/api/v1"+tt.path, strings.NewReader(tt.body))
		if tt.body != "" {
			request.Header.Set("Content-Type", "application/json")
		}
		request.Header.Set("Authorization", "Bearer "+uuid.NewString())
		if tt.path == "/session" {
			// A browser-only operation must not fall back to a valid cookie.
			request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
		}
		response := httptest.NewRecorder()
		server.Handler.ServeHTTP(response, request)
		if tt.status == http.StatusUnauthorized {
			assertProblem(t, response, tt.status, "authentication_required")
		} else if response.Code != tt.status {
			t.Fatalf("%s %s returned HTTP %d, want %d", tt.method, tt.path, response.Code, tt.status)
		}
		if bearer.calls != 0 || len(store.events) != 0 {
			t.Fatalf("%s %s triggered %d bearer checks and %d audit events", tt.method, tt.path, bearer.calls, len(store.events))
		}
	}
}

func TestAuditBrowserMutationOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name, path, body string
		flowOnly         bool
		revokeErr        error
		status           int
		action           audit.Action
		outcome          audit.Status
		code             string
	}{
		{"authenticated CSRF denial", "/api/v1/groups", `{"name":"example"}`, false, nil, http.StatusForbidden, audit.ActionGroupCreate, audit.StatusFailed, "csrf_failed"},
		{"native cookie logout", "/auth/logout", "", false, nil, http.StatusSeeOther, audit.ActionSessionLogout, audit.StatusSucceeded, ""},
		{"flow-only logout with failed Dex revocation", "/auth/logout", "", true, errors.New("private authority failure"), http.StatusServiceUnavailable, audit.ActionSessionLogout, audit.StatusFailed, "dex_revocation_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{PublicURL: "https://app.example.test"}
			browser, sessions := newSecurityTestBrowser(t, cfg.PublicURL)
			browser.revokeErr = tc.revokeErr
			store := &auditHTTPStore{}
			service, _ := testHTTPAudits(t, store, true)
			server := newHTTPServer(cfg, t.Context(), httpDependencies{Sessions: sessions, Audits: service})
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.PublicURL+tc.path, strings.NewReader(tc.body))
			request.Header.Set("Origin", cfg.PublicURL)
			if tc.flowOnly {
				request.AddCookie(securitySessionCookie(browserFlowCookieName(cfg), securityBrowserFlow))
				denied := httptest.NewRecorder()
				server.Handler.ServeHTTP(denied, request)
				assertProblem(t, denied, http.StatusForbidden, "csrf_failed")
				if browser.revoked != "" {
					t.Fatal("logout invalidated local access or reached Dex without a verified CSRF token")
				}
			} else {
				request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
			}
			if tc.body != "" {
				request.Header.Set("Content-Type", "application/json")
			}
			if tc.action == audit.ActionSessionLogout {
				request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString(browser.binding.CSRFSecret))
			}
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			if tc.code != "" {
				assertProblem(t, response, tc.status, tc.code)
			} else if response.Code != tc.status || response.Header().Get("Location") != "/session/ended?reason=signed_out" {
				t.Fatalf("logout returned HTTP %d to %q, want a redirect to the signed-out confirmation", response.Code, response.Header().Get("Location"))
			}
			if len(store.events) != 1 {
				t.Fatalf("recorded %d audit events, want one", len(store.events))
			}
			event := store.events[0]
			if event.ActorID == nil || *event.ActorID != browser.user.ID || event.Action != string(tc.action) || event.Status != string(tc.outcome) {
				t.Fatalf("event = %#v, want %s %s by the authenticated user", event, tc.outcome, tc.action)
			}
			if tc.code != "" && (event.ErrorCode == nil || *event.ErrorCode != tc.code) {
				t.Fatalf("audit error = %v, want %s", event.ErrorCode, tc.code)
			}
			if tc.action == audit.ActionSessionLogout {
				if browser.revoked != browser.binding.DexSessionID {
					t.Fatal("logout must clear local access and revoke the bound session")
				}
				result := response.Result()
				defer func() { _ = result.Body.Close() }()
				cookies := result.Cookies()
				if len(cookies) != 1 || cookies[0].Name != sessions.CookieName() || cookies[0].MaxAge >= 0 {
					t.Fatal("logout failed to clear the native session cookie")
				}
				if _, err := sessions.Current(t.Context(), securityNativeProof, ""); !errors.Is(err, session.ErrSessionExpired) {
					t.Fatalf("old binding is still valid after logout: %v", err)
				}
			}
			if tc.revokeErr != nil {
				private := []byte(tc.revokeErr.Error())
				if bytes.Contains(response.Body.Bytes(), private) || bytes.Contains(event.Details, private) {
					t.Fatal("private authority error leaked to the caller or audit record")
				}
			}
		})
	}
}

func TestStrictAuditStandalonePreservesOperationResultOnFinalizationFailure(t *testing.T) {
	store := &auditHTTPStore{finalizeErr: errors.New("audit unavailable")}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	want := problemError(http.StatusNotFound, "not_found", "Resource not found")
	next := func(context.Context, http.ResponseWriter, *http.Request, any) (any, error) {
		return nil, want
	}
	request := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/api/v1/groups/"+uuid.NewString(), nil)
	got, err := strictAuditStandalone(writer, next, ctx, httptest.NewRecorder(), request, nil, audit.Input{
		Actor: authz.User(uuid.New()), Action: audit.ActionGroupDelete, ResourceType: "group", RequestID: uuid.NewString(),
	})
	if writer.FinalizationFailureCount() != 1 || !errors.Is(err, want) || got != nil || len(store.events) != 1 || store.events[0].Status != string(audit.StatusStarted) {
		t.Fatalf("expected the original response and one started event, got %#v / %#v", got, store.events)
	}
}
