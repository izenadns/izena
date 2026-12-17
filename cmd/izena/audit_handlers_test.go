package main

import (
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

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/serviceaccount"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

type auditHTTPChecker struct {
	allowed bool
	paths   map[authz.Resource]authz.Relation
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

func (c auditHTTPChecker) ListEnvironmentPaths(context.Context, authz.Principal, uuid.UUID, ...authz.Relation) (map[authz.Resource]authz.Relation, error) {
	return c.paths, nil
}

func unavailableTestCredential(context.Context, uuid.UUID, bool) (db.APITokenRecord, error) {
	return db.APITokenRecord{}, authz.ErrAuthorizationStore
}

type auditHTTPStore struct {
	events          []db.AuditEventRecord
	finalizeErr     error
	finalizedStatus string
	finalizedCode   *string
	finalizedDetail json.RawMessage
	lastFilter      *db.AuditEventFilter
	choiceFilter    *db.AuditFilterChoiceFilter
	choices         []db.AuditFilterChoiceRecord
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
	status, details, errorCode, completedAt := finalization.Status, finalization.Details, finalization.ErrorCode, finalization.CompletedAt
	if s.finalizeErr != nil {
		return db.AuditEventRecord{}, s.finalizeErr
	}
	for index := range s.events {
		if s.events[index].ID != id || s.events[index].Status != string(audit.StatusStarted) {
			continue
		}
		var merged map[string]string
		if err := json.Unmarshal(s.events[index].Details, &merged); err != nil {
			return db.AuditEventRecord{}, err
		}
		if err := json.Unmarshal(details, &merged); err != nil {
			return db.AuditEventRecord{}, err
		}
		value, err := json.Marshal(merged)
		if err != nil {
			return db.AuditEventRecord{}, err
		}
		s.events[index].Status, s.events[index].Details, s.events[index].ErrorCode, s.events[index].CompletedAt = status, value, errorCode, &completedAt
		s.finalizedStatus, s.finalizedCode, s.finalizedDetail = status, errorCode, value
		if s.events[index].EnvironmentID == nil {
			s.events[index].EnvironmentID = finalization.EnvironmentID
		}
		if s.events[index].ServerID == nil {
			s.events[index].ServerID = finalization.ServerID
		}
		if s.events[index].ZoneID == nil {
			s.events[index].ZoneID = finalization.ZoneID
		}
		return s.events[index], nil
	}
	return db.AuditEventRecord{}, db.ErrAuditEventNotFound
}
func (s *auditHTTPStore) ListAuditEvents(_ context.Context, filter db.AuditEventFilter) ([]db.AuditEventRecord, error) {
	s.copyFilter(filter)
	return s.events, nil
}

func (s *auditHTTPStore) copyFilter(filter db.AuditEventFilter) {
	s.lastFilter = &filter
}

func TestListAuditEventsHandlerAppliesCursorAndFilters(t *testing.T) {
	environmentID, eventID, serverID := uuid.New(), uuid.New(), uuid.New()
	store := &auditHTTPStore{events: []db.AuditEventRecord{{ID: eventID, EnvironmentID: &environmentID, ServerID: &serverID, ActorKind: "user", Action: string(audit.ActionEnvironmentCreate), ResourceType: "environment", Status: string(audit.StatusSucceeded), RequestID: uuid.NewString(), Details: json.RawMessage(`{"environment_name":"Example"}`), CreatedAt: time.Now().UTC()}}}
	checker, err := authz.NewRequestAuthorizer(auditHTTPChecker{allowed: true}.ResourceRole, auditHTTPChecker{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := audit.NewService(store, checker, auditHTTPChecker{}.ListEnvironmentPaths)
	if err != nil {
		t.Fatal(err)
	}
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
	checker, err := authz.NewRequestAuthorizer(auditHTTPChecker{allowed: false}.ResourceRole, auditHTTPChecker{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := audit.NewService(store, checker, auditHTTPChecker{}.ListEnvironmentPaths)
	if err != nil {
		t.Fatal(err)
	}
	ctx := withRequestPrincipal(context.Background(), authz.User(uuid.New()))
	_, err = (apiHandler{audits: service}).ListAuditEvents(ctx, api.ListAuditEventsRequestObject{EnvironmentId: api.EnvironmentId(uuid.New())})
	body := handlerProblem(t, err)
	if body.Status != 403 || len(store.events) != 0 {
		t.Fatalf("problem = %+v, store events = %d", body, len(store.events))
	}
}

func TestListSystemAuditEventsHandlerAllowsOnlySystemScope(t *testing.T) {
	store := &auditHTTPStore{events: []db.AuditEventRecord{{ID: uuid.New(), ActorKind: "user", Action: string(audit.ActionEnvironmentCreate), ResourceType: "environment", Status: string(audit.StatusSucceeded), RequestID: uuid.NewString(), Details: json.RawMessage(`{"environment_id":"` + uuid.NewString() + `"}`), CreatedAt: time.Now().UTC()}}}
	checker, err := authz.NewRequestAuthorizer(auditHTTPChecker{allowed: true}.ResourceRole, auditHTTPChecker{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := audit.NewService(store, checker, auditHTTPChecker{}.ListEnvironmentPaths)
	if err != nil {
		t.Fatal(err)
	}
	ctx := withRequestPrincipal(context.Background(), authz.User(uuid.New()))
	response, err := (apiHandler{audits: service}).ListSystemAuditEvents(ctx, api.ListSystemAuditEventsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	page, ok := response.(api.ListSystemAuditEvents200JSONResponse)
	if !ok || len(page.Items) != 1 {
		t.Fatalf("response = %#v (%T), want one audit event", response, response)
	}
	if store.lastFilter == nil || store.lastFilter.EnvironmentID != nil {
		t.Fatalf("system audit filter = %#v, want no environment restriction", store.lastFilter)
	}
}

func TestAuditInputKeepsParentAndTargetIdentitiesDistinct(t *testing.T) {
	environmentID, serverID, accountID, tokenID := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, test := range []struct {
		operation string
		params    map[string]string
		wantID    string
	}{
		{"createServer", map[string]string{"environment_id": environmentID.String()}, ""},
		{"createGlobalServiceAccountToken", map[string]string{"service_account_id": accountID.String()}, accountID.String()},
		{"deleteGlobalServiceAccountToken", map[string]string{"service_account_id": accountID.String(), "token_id": tokenID.String()}, tokenID.String()},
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
			if expected := test.params["service_account_id"]; expected != "" && input.Details["service_account_id"] != expected {
				t.Fatalf("token owner = %q, want %q", input.Details["service_account_id"], expected)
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
			environmentID, serverID := uuid.New(), uuid.New()
			store := &auditReferenceStore{auditHTTPStore: &auditHTTPStore{}, environmentID: environmentID, serverID: serverID, serverPresent: true}
			checker, err := authz.NewRequestAuthorizer(auditHTTPChecker{allowed: true}.ResourceRole, auditHTTPChecker{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
			if err != nil {
				t.Fatal(err)
			}
			audits, err := audit.NewService(store, checker, auditHTTPChecker{}.ListEnvironmentPaths)
			if err != nil {
				t.Fatal(err)
			}
			actorID := uuid.New()
			server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{Audits: audits, Bearer: securityTestBearer{principal: authz.User(actorID)}})
			path := "/api/v1/environments/" + environmentID.String() + "/servers/" + serverID.String() + "/zones/" + url.PathEscape(test.zoneID) + test.suffix
			request := httptest.NewRequestWithContext(t.Context(), test.method, path, strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer fixture")
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || len(store.events) != 1 {
				t.Fatalf("HTTP %d with %d audit events, want HTTP 400 with one event", response.Code, len(store.events))
			}
			event := store.events[0]
			if event.ActorID == nil || *event.ActorID != actorID || event.EnvironmentID == nil || *event.EnvironmentID != environmentID || event.ServerID == nil || *event.ServerID != serverID {
				t.Fatalf("audit event lost actor or parent references: %#v", event)
			}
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
			if event.Status != string(audit.StatusFailed) || event.ErrorCode == nil || *event.ErrorCode != "invalid_request" {
				t.Fatalf("audit outcome = %s/%v, want failed/invalid_request", event.Status, event.ErrorCode)
			}
		})
	}
}

type auditRRsetProvider struct {
	actionHandlerServerProvider
	mutator connector.ZoneMutator
}

func (p auditRRsetProvider) ClientForZoneMutation(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneMutator, error) {
	return p.mutator, nil
}

type auditRRsetRejection struct {
	connector.ZoneMutator
	err error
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
			environmentID, serverID := uuid.New(), uuid.New()
			store := &auditReferenceStore{auditHTTPStore: &auditHTTPStore{}, environmentID: environmentID, serverID: serverID, serverPresent: true}
			checker, err := authz.NewRequestAuthorizer(auditHTTPChecker{allowed: true}.ResourceRole, auditHTTPChecker{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
			if err != nil {
				t.Fatal(err)
			}
			audits, err := audit.NewService(store, checker, auditHTTPChecker{}.ListEnvironmentPaths)
			if err != nil {
				t.Fatal(err)
			}
			provider := auditRRsetProvider{mutator: auditRRsetRejection{err: test.connectorErr}}
			zones, err := dns.NewService(provider, dns.Options{Dispatches: testDispatches{}, Audit: audits.Writer(), ZoneGrantCleaner: provider})
			if err != nil {
				t.Fatal(err)
			}
			handler := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{
				Zones: zones, Audits: audits, Bearer: securityTestBearer{principal: authz.User(uuid.New())},
			}).Handler
			path := "/api/v1/environments/" + environmentID.String() + "/servers/" + serverID.String() + "/zones/example.test./rrsets"
			body := `{"name":"www.example.test.","type":"A","ttl":300,"records":[{"content":"` + test.content + `"}],"comments":[]}`
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPut, path, strings.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer fixture")
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.wantStatus || len(store.events) != 1 {
				t.Fatalf("HTTP %d, events %d, want HTTP %d and one event", response.Code, len(store.events), test.wantStatus)
			}
			var problem api.Problem
			if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil {
				t.Fatal(err)
			}
			var details map[string]string
			if err := json.Unmarshal(store.events[0].Details, &details); err != nil {
				t.Fatal(err)
			}
			if problem.Detail != test.wantDetail || details["error_detail"] != problem.Detail {
				t.Fatalf("API detail %q, audit detail %q, want %q in both", problem.Detail, details["error_detail"], test.wantDetail)
			}
		})
	}
}

func TestAuditMutationMiddlewareDoesNotDuplicateOwnedPowerDNSEvent(t *testing.T) {
	store := &auditHTTPStore{}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	actorID := uuid.New()
	environmentID, serverID := uuid.New(), uuid.New()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/environments/"+environmentID.String()+"/servers/"+serverID.String()+"/zones/example.test./actions/notify", nil)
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
		t.Fatalf("audit events = %d, want one owned PowerDNS event", len(store.events))
	}
}

func TestAuditPageUsesNullCursorOnTerminalPage(t *testing.T) {
	encoded, err := json.Marshal(auditPage(audit.Page{}))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"next_cursor":null`) {
		t.Fatalf("audit page = %s, want a null terminal cursor", encoded)
	}
	var response any
	if err := json.Unmarshal(encoded, &response); err != nil {
		t.Fatal(err)
	}
	schema := loadOpenAPIContract().Components.Schemas["AuditPage"].Value
	if err := schema.VisitJSON(response, openapi3.EnableJSONSchema2020()); err != nil {
		t.Fatalf("terminal audit page violates the OpenAPI 3.1 response contract: %v", err)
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
	response := api.CreateServer201JSONResponse{Id: openapi_types.UUID(serverID), Name: "Primary DNS", Provider: "powerdns-authoritative"}
	details := auditCompletion(audit.ActionServerCreate, response, authz.Principal{}).Details
	if details["server_id"] != serverID.String() || details["server_name"] != "Primary DNS" || details["server_provider"] != "powerdns-authoritative" {
		t.Fatalf("details = %#v; want created server id", details)
	}
}

func TestAuditFinalizationDetailsCarriesGlobalTokenID(t *testing.T) {
	tokenID, accountID := uuid.New(), uuid.New()
	response := api.CreateGlobalServiceAccountToken201JSONResponse{Id: openapi_types.UUID(tokenID), ServiceAccountId: openapi_types.UUID(accountID)}
	createDetails := auditCompletion(audit.ActionTokenCreate, response, authz.Principal{}).Details
	if createDetails["token_id"] != tokenID.String() {
		t.Fatalf("create details = %#v; want token id", createDetails)
	}
	disableResponse := api.DisableGlobalServiceAccountToken200JSONResponse{Id: openapi_types.UUID(tokenID), ServiceAccountId: openapi_types.UUID(accountID)}
	disableDetails := auditCompletion(audit.ActionTokenDisable, disableResponse, authz.Principal{}).Details
	if disableDetails["token_id"] != tokenID.String() {
		t.Fatalf("disable details = %#v; want token id", disableDetails)
	}
}

func TestAuditFinalizationDetailsCarriesCreatedHumanIdentity(t *testing.T) {
	userID, environmentID, accountID := uuid.New(), uuid.New(), uuid.New()
	user := api.CreateUser201JSONResponse{Id: openapi_types.UUID(userID), DisplayName: "Operator", Email: openapi_types.Email("operator@example.test")}
	if details := auditCompletion(audit.ActionUserCreate, user, authz.Principal{}).Details; details["user_name"] != "Operator" || details["user_email"] != "operator@example.test" {
		t.Fatalf("user details = %#v; want immutable user identity", details)
	}
	environment := api.CreateEnvironment201JSONResponse{Id: openapi_types.UUID(environmentID), Name: "Production"}
	if details := auditCompletion(audit.ActionEnvironmentCreate, environment, authz.Principal{}).Details; details["environment_name"] != "Production" {
		t.Fatalf("environment details = %#v; want immutable environment identity", details)
	}
	account := api.CreateGlobalServiceAccount201JSONResponse{Id: openapi_types.UUID(accountID), Name: "automation"}
	if details := auditCompletion(audit.ActionGlobalServiceAccountCreate, account, authz.Principal{}).Details; details["service_account_name"] != "automation" {
		t.Fatalf("global service account details = %#v; want immutable account identity", details)
	}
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
		{audit.ActionServerCreate, "server", &environmentID, api.CreateServer201JSONResponse{Id: serverID, Name: "Primary DNS", Provider: "powerdns-authoritative"}},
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
	if server.EnvironmentId == nil || uuid.UUID(*server.EnvironmentId) != environmentID || server.ServerId == nil || uuid.UUID(*server.ServerId) != serverID || server.ServerName == nil || *server.ServerName != "Primary DNS" {
		t.Fatalf("created server = %#v; want its environment and finalized id and name", server)
	}
}

func TestAuditPageExposesFirstClassHumanIdentitySnapshots(t *testing.T) {
	environmentID, accountID := uuid.New(), uuid.New()
	page := auditPage(audit.Page{Items: []audit.Event{{
		ID: uuid.New(), EnvironmentID: &environmentID, ActorKind: "system", Action: audit.ActionGlobalServiceAccountCreate,
		ResourceType: "service_account", ResourceID: accountID.String(), Details: audit.Details{
			"environment_name": "Production", "service_account_id": accountID.String(), "service_account_name": "automation",
		}, Status: audit.StatusSucceeded, RequestID: uuid.NewString(), CreatedAt: time.Now().UTC(),
	}}})
	event := page.Items[0]
	if event.EnvironmentId == nil || uuid.UUID(*event.EnvironmentId) != environmentID || event.EnvironmentName == nil || *event.EnvironmentName != "Production" {
		t.Fatalf("environment snapshot = %#v/%#v; want first-class id and name", event.EnvironmentId, event.EnvironmentName)
	}
	if event.Details["environment_name"] != "Production" {
		t.Fatalf("environment details = %#v; want environment identity keys", event.Details)
	}
	if event.ServiceAccountName == nil || *event.ServiceAccountName != "automation" || event.ServiceAccountId == nil || uuid.UUID(*event.ServiceAccountId) != accountID {
		t.Fatalf("service-account snapshot = %#v/%#v; want first-class id and name", event.ServiceAccountId, event.ServiceAccountName)
	}
}

func TestStrictAuditOutcomeMarksFailedServerProbe(t *testing.T) {
	code := "dns_provider_unavailable"
	result := api.TestServer200JSONResponse{
		Status: api.ServerTestResultStatusFailed,
		Code:   &code,
	}
	status, errorCode, _ := strictAuditOutcome(result, nil)
	if status != audit.StatusFailed || errorCode != code {
		t.Fatalf("strictAuditOutcome() = %q, %q; want failed, %q", status, errorCode, code)
	}
}

func TestStrictAuditOutcomeUsesFallbackForFailedServerProbeWithoutCode(t *testing.T) {
	result := api.TestServer200JSONResponse{Status: api.ServerTestResultStatusFailed}
	status, errorCode, _ := strictAuditOutcome(result, nil)
	if status != audit.StatusFailed || errorCode != "server_test_failed" {
		t.Fatalf("strictAuditOutcome() = %q, %q; want failed, server_test_failed", status, errorCode)
	}
}

func TestStrictAuditStandaloneFinalizesFailedServerProbe(t *testing.T) {
	store := &auditHTTPStore{}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	code := "dns_provider_unavailable"
	result := api.TestServer200JSONResponse{
		Status: api.ServerTestResultStatusFailed,
		Code:   &code,
	}
	next := func(context.Context, http.ResponseWriter, *http.Request, any) (any, error) {
		return result, nil
	}
	serverID := uuid.New()
	_, err = strictAuditStandalone(writer, next, context.Background(), httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/api/v1/environments/"+uuid.NewString()+"/servers/"+serverID.String()+"/test", nil), nil, audit.Input{Actor: authz.User(uuid.New()), ServerID: &serverID, Action: audit.ActionServerTest, ResourceType: "server", RequestID: uuid.NewString()})
	if err != nil {
		t.Fatalf("strictAuditStandalone() error = %v", err)
	}
	if store.finalizedStatus != string(audit.StatusFailed) || store.finalizedCode == nil || *store.finalizedCode != code {
		t.Fatalf("finalization = status %q, code %v; want failed, %q", store.finalizedStatus, store.finalizedCode, code)
	}
	if !strings.Contains(string(store.finalizedDetail), `"status":"failed"`) {
		t.Fatalf("finalization details = %s; want server test status", store.finalizedDetail)
	}
}

func TestAuditFinalizationDetailsCarriesServerTestDiagnostic(t *testing.T) {
	code := "dns_provider_unavailable"
	result := api.TestServer200JSONResponse{
		Status: api.ServerTestResultStatusFailed,
		Code:   &code,
	}
	details := auditCompletion(audit.ActionServerTest, result, authz.Principal{}).Details
	if details["status"] != "failed" || details["test_code"] != code {
		t.Fatalf("details = %#v; want failed server test diagnostic", details)
	}
}

type auditCountingBearer struct {
	principal authz.Principal
	err       error
	calls     int
}

func (a *auditCountingBearer) AuthenticateRequest(request *http.Request) (context.Context, authz.Principal, error) {
	a.calls++
	return request.Context(), a.principal, a.err
}

type auditEnvironmentCreator struct{ environmentService }

func (auditEnvironmentCreator) Create(_ context.Context, _ authz.Principal, name string) (environment.Environment, error) {
	return environment.Environment{ID: uuid.New(), Name: name}, nil
}

func TestAuditAuthenticatesMutationOnce(t *testing.T) {
	for _, test := range []struct {
		name, body, outcome, errorCode string
		httpStatus                     int
		authErr                        error
	}{
		{"successful write", `{"name":"example"}`, "succeeded", "", http.StatusCreated, nil},
		{"early validation error", `{"name":42}`, "failed", "invalid_request", http.StatusBadRequest, nil},
		{"authentication rejected", `{"name":"example"}`, "", "", http.StatusUnauthorized, serviceaccount.ErrBearerAuthentication},
	} {
		t.Run(test.name, func(t *testing.T) {
			store := &auditHTTPStore{}
			checker, err := authz.NewRequestAuthorizer(auditHTTPChecker{allowed: true}.ResourceRole, auditHTTPChecker{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
			if err != nil {
				t.Fatal(err)
			}
			service, err := audit.NewService(store, checker, auditHTTPChecker{}.ListEnvironmentPaths)
			if err != nil {
				t.Fatal(err)
			}
			actorID := uuid.New()
			bearer := &auditCountingBearer{principal: authz.ServiceAccount(actorID), err: test.authErr}
			cfg := &config.Config{PublicURL: "https://izena.example.test"}
			server := newHTTPServer(cfg, t.Context(), httpDependencies{Audits: service, Bearer: bearer, Environments: auditEnvironmentCreator{}})
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.PublicURL+"/api/v1/environments", strings.NewReader(test.body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer fixture")
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			if response.Code != test.httpStatus || bearer.calls != 1 {
				t.Fatalf("HTTP %d with %d authentication calls, want HTTP %d with one call", response.Code, bearer.calls, test.httpStatus)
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
			if event.ActorID == nil || *event.ActorID != actorID || event.Action != string(audit.ActionEnvironmentCreate) || event.Status != test.outcome {
				t.Fatalf("event = %#v, want environment create by %s with status %s", event, actorID, test.outcome)
			}
			if test.errorCode != "" && (event.ErrorCode == nil || *event.ErrorCode != test.errorCode) {
				t.Fatalf("error code = %v, want %q", event.ErrorCode, test.errorCode)
			}
		})
	}
}

func TestAuditRespectsBrowserOnlyAuthentication(t *testing.T) {
	for _, tt := range []struct {
		body   string
		status int
	}{
		{body: `{"new_password":"test-value"}`, status: http.StatusUnauthorized},
		{body: `{"new_password":42}`, status: http.StatusBadRequest},
	} {
		store := &auditHTTPStore{}
		checker, err := authz.NewRequestAuthorizer(auditHTTPChecker{allowed: true}.ResourceRole, auditHTTPChecker{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
		if err != nil {
			t.Fatal(err)
		}
		service, err := audit.NewService(store, checker, auditHTTPChecker{}.ListEnvironmentPaths)
		if err != nil {
			t.Fatal(err)
		}
		bearer := &auditCountingBearer{principal: authz.ServiceAccount(uuid.New())}
		cfg := &config.Config{PublicURL: "https://izena.example.test"}
		server := newHTTPServer(cfg, t.Context(), httpDependencies{Audits: service, Bearer: bearer})
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.PublicURL+"/api/v1/users/me/password", strings.NewReader(tt.body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer fixture")
		response := httptest.NewRecorder()
		server.Handler.ServeHTTP(response, request)
		if response.Code != tt.status || bearer.calls != 0 || len(store.events) != 0 {
			t.Fatalf("HTTP %d, %d bearer checks, %d audit events; want HTTP %d with no bearer attribution", response.Code, bearer.calls, len(store.events), tt.status)
		}
	}
}

func TestAuditRecordsAuthenticatedCSRFDenial(t *testing.T) {
	store := &auditHTTPStore{}
	checker, err := authz.NewRequestAuthorizer(auditHTTPChecker{allowed: true}.ResourceRole, auditHTTPChecker{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := audit.NewService(store, checker, auditHTTPChecker{}.ListEnvironmentPaths)
	if err != nil {
		t.Fatal(err)
	}
	sessions, user := newSecurityTestSessionWithPasswordGate(t, false)
	cfg := &config.Config{PublicURL: "https://izena.example.test"}
	server := newHTTPServer(cfg, t.Context(), httpDependencies{Audits: service, Sessions: sessions})
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.PublicURL+"/api/v1/environments", strings.NewReader(`{"name":"example"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", cfg.PublicURL)
	request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
	response := httptest.NewRecorder()
	server.Handler.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden || len(store.events) != 1 {
		t.Fatalf("missing CSRF returned HTTP %d with %d audit events, want HTTP 403 with one event", response.Code, len(store.events))
	}
	event := store.events[0]
	if event.Action != string(audit.ActionEnvironmentCreate) || event.Status != string(audit.StatusFailed) || event.ActorID == nil || *event.ActorID != user.ID || event.ErrorCode == nil || *event.ErrorCode != "csrf_failed" {
		t.Fatalf("audit event = %#v, want an authenticated CSRF failure", event)
	}
}

func TestAuditMutationMiddlewareRecordsLogout(t *testing.T) {
	store := &auditHTTPStore{}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	sessions, user := newSecurityTestSessionWithPasswordGate(t, false)
	cfg := &config.Config{PublicURL: "https://izena.example.test"}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.PublicURL+"/auth/logout", nil)
	request.Header.Set("Origin", cfg.PublicURL)
	request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
	request.AddCookie(securitySessionCookie(browserFlowCookieName(cfg), securityBrowserFlow))
	response := httptest.NewRecorder()
	auditMutationMiddleware(logoutHandler(cfg, sessions), writer, sessions, nil).ServeHTTP(response, request)
	if response.Code != http.StatusSeeOther || len(store.events) != 1 {
		t.Fatalf("logout returned HTTP %d with %d audit events, want HTTP 303 with one event", response.Code, len(store.events))
	}
	if response.Header().Get("Location") != "/session/ended?reason=signed_out" {
		t.Fatal("logout did not redirect to its signed-out confirmation")
	}
	event := store.events[0]
	if event.Action != string(audit.ActionSessionLogout) || event.Status != string(audit.StatusSucceeded) || event.ActorID == nil || *event.ActorID != user.ID {
		t.Fatalf("logout event = %#v; want successful authenticated logout", event)
	}
}

func TestLogoutReportsDexRevocationFailureAfterInvalidatingLocalAccess(t *testing.T) {
	store := &auditHTTPStore{}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	var revoked string
	sessions, user := newSecurityTestSessionWithAuthority(t, false, securityTestOIDC{revoke: func(id string) error {
		revoked = id
		return errors.New("private authority failure")
	}})
	cfg := &config.Config{PublicURL: "https://izena.example.test"}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.PublicURL+"/auth/logout", nil)
	request.Header.Set("Origin", cfg.PublicURL)
	request.AddCookie(securitySessionCookie(browserFlowCookieName(cfg), securityBrowserFlow))
	handler := logoutHandler(cfg, sessions)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusForbidden, "csrf_failed")
	if revoked != "" {
		t.Fatal("logout reached Dex without a verified CSRF token")
	}
	request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
	response = httptest.NewRecorder()
	auditMutationMiddleware(handler, writer, sessions, nil).ServeHTTP(response, request)
	if revoked != "test-native-session" {
		t.Fatal("logout did not revoke the native session recorded in the binding")
	}
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), `"dex_revocation_failed"`) || strings.Contains(response.Body.String(), "private authority failure") {
		t.Fatalf("logout response = %d %s; want sanitized Dex revocation failure", response.Code, response.Body.String())
	}
	result := response.Result()
	defer func() { _ = result.Body.Close() }()
	cookies := result.Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessions.CookieName() || cookies[0].MaxAge >= 0 {
		t.Fatal("logout failed to clear the native session cookie")
	}
	if _, err := sessions.Current(request.Context(), securityNativeProof, ""); !errors.Is(err, session.ErrSessionExpired) {
		t.Fatalf("old binding is still valid after logout: %v", err)
	}
	if len(store.events) != 1 {
		t.Fatalf("logout recorded %d audit events, want one", len(store.events))
	}
	event := store.events[0]
	if event.Action != string(audit.ActionSessionLogout) || event.Status != string(audit.StatusFailed) || event.ActorID == nil || *event.ActorID != user.ID || event.ErrorCode == nil || *event.ErrorCode != "dex_revocation_failed" {
		t.Fatalf("audit event = %#v; want authenticated Dex revocation failure", event)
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
	principal := authz.User(uuid.New())
	got, err := strictAuditStandalone(writer, next, ctx, httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodPatch, "/api/v1/environments/"+uuid.NewString(), nil), nil, audit.Input{Actor: principal, Action: audit.ActionEnvironmentDelete, ResourceType: "environment", RequestID: uuid.NewString()})
	if !errors.Is(err, want) || got != nil || len(store.events) != 1 || store.events[0].Status != string(audit.StatusStarted) {
		t.Fatalf("expected the original response and one started event, got %#v / %#v", got, store.events)
	}
}
