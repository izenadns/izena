package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
)

func TestSystemAuditReadsApplyCommonFilters(t *testing.T) {
	schemas := loadOpenAPIContract().Components.Schemas
	actorID := uuid.New()
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	to := from.Add(24 * time.Hour)
	query := "actor_kind=user&actor=" + actorID.String() + "&action=" + string(audit.ActionGroupCreate) +
		"&status=failed&resource_type=group&q=operator&limit=2&from=" + from.Format(time.RFC3339) + "&to=" + to.Format(time.RFC3339)
	for _, tc := range []struct {
		path, schema, label string
	}{
		{"/audit-events?", "AuditPage", "actor_name"},
		{"/audit-filter-choices?dimension=actor&", "AuditFilterChoicePage", "label"},
	} {
		t.Run(tc.schema, func(t *testing.T) {
			store := &auditHTTPStore{}
			service, _ := testHTTPAudits(t, store, true)
			now := from.Add(time.Hour)
			store.events = []db.AuditEventRecord{{
				ID: uuid.New(), ActorKind: "user", ActorID: &actorID, Action: string(audit.ActionGroupCreate),
				ResourceType: "group", Status: "failed", RequestID: uuid.NewString(), CreatedAt: now, CompletedAt: &now,
				Details: json.RawMessage(`{"actor_name":"Operator"}`),
			}}
			store.choices = []db.AuditFilterChoiceRecord{{Value: "user:" + actorID.String(), Name: "Operator"}}
			bearer := &testBearer{principal: authz.ServiceAccount(uuid.New())}
			cfg := &config.Config{PublicURL: "https://app.example.test"}
			server := newHTTPServer(cfg, t.Context(), httpDependencies{Audits: service, Bearer: bearer})
			readPage := func(query string) ([]any, *db.AuditEventFilter) {
				t.Helper()
				request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cfg.PublicURL+"/api/v1"+tc.path+query, nil)
				request.Header.Set("Authorization", "Bearer "+uuid.NewString())
				response := httptest.NewRecorder()
				before := bearer.calls
				server.Handler.ServeHTTP(response, request)
				if response.Code != http.StatusOK || bearer.calls != before+1 {
					t.Fatalf("HTTP %d, authentication calls %d, want HTTP 200 after one check", response.Code, bearer.calls-before)
				}
				var body map[string]any
				if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if err := schemas[tc.schema].Value.VisitJSON(body, openapi3.EnableJSONSchema2020()); err != nil {
					t.Fatalf("response violates the OpenAPI 3.1 contract: %v", err)
				}
				items, ok := body["items"].([]any)
				if !ok || body["next_cursor"] != nil {
					t.Fatalf("want an array and a null terminal cursor, got %v", body)
				}
				filter := store.lastFilter
				if tc.schema == "AuditFilterChoicePage" {
					if f := store.choiceFilter; f == nil || f.Dimension != "actor" || f.Limit != 3 {
						t.Fatalf("choice filter = %#v, want three candidate actors", f)
					}
					filter = &store.choiceFilter.Filter
				} else if filter == nil || filter.Limit != 3 {
					t.Fatalf("event filter = %#v, want three candidate events", filter)
				}
				return items, filter
			}
			items, filter := readPage(query)
			if len(items) != 1 {
				t.Fatalf("got %d results, want one", len(items))
			}
			if item, ok := items[0].(map[string]any); !ok || item[tc.label] != "Operator" {
				t.Fatalf("missing historical actor in %s: %v", tc.label, items[0])
			}
			if filter.EnvironmentID != nil || filter.ActorID == nil || *filter.ActorID != actorID || filter.ActorKind != "user" ||
				filter.Action != string(audit.ActionGroupCreate) || filter.Status != "failed" ||
				filter.ResourceType != "group" || filter.Query != "operator" ||
				filter.CreatedAfter == nil || !filter.CreatedAfter.Equal(from) || filter.CreatedBefore == nil || !filter.CreatedBefore.Equal(to) {
				t.Fatalf("lost a contextual audit filter in %#v", filter)
			}
			store.events, store.choices = nil, nil
			serverID := uuid.New()
			items, filter = readPage("actor_kind=system&limit=2&server_id=" + serverID.String())
			if filter.ActorKind != "system" || filter.ActorID != nil {
				t.Fatalf("system actor filter = %#v, want system without an ID", filter)
			}
			if filter.EnvironmentID != nil || filter.ServerID == nil || *filter.ServerID != serverID {
				t.Fatalf("system server filter lost: %+v", filter)
			}
			if len(items) != 0 {
				t.Fatal("empty results did not return an empty array")
			}
		})
	}
}

func TestSystemAuditReadsRejectInvalidFiltersAndUnauthorizedAccessBeforeStoreRead(t *testing.T) {
	for _, tc := range []struct {
		allowed bool
		query   string
		status  int
	}{
		{false, "status=failed", http.StatusForbidden},
		{true, "cursor=invalid", http.StatusBadRequest},
		{true, "actor_kind=user&actor=" + uuid.Nil.String(), http.StatusBadRequest},
		{true, "from=2026-01-02T00:00:00Z&to=2026-01-01T00:00:00Z", http.StatusBadRequest},
	} {
		store := &auditHTTPStore{}
		service, _ := testHTTPAudits(t, store, tc.allowed)
		bearer := &testBearer{principal: authz.ServiceAccount(uuid.New())}
		cfg := &config.Config{PublicURL: "https://app.example.test"}
		server := newHTTPServer(cfg, t.Context(), httpDependencies{Audits: service, Bearer: bearer})
		for _, path := range []string{"/audit-events?", "/audit-filter-choices?dimension=actor&"} {
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, cfg.PublicURL+"/api/v1"+path+tc.query, nil)
			request.Header.Set("Authorization", "Bearer "+uuid.NewString())
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			if response.Code != tc.status || store.lastFilter != nil || store.choiceFilter != nil {
				t.Errorf("GET %s%s returned HTTP %d, want HTTP %d without a history read", path, tc.query, response.Code, tc.status)
			}
		}
	}
}

func auditChoiceHandler(t *testing.T, allowed bool) (apiHandler, *auditHTTPStore, context.Context) {
	t.Helper()
	store := &auditHTTPStore{}
	service, _ := testHTTPAudits(t, store, allowed)
	ctx := withRequestPrincipal(t.Context(), authz.User(uuid.New()))
	return apiHandler{audits: service}, store, ctx
}

func TestAuditChoiceHandlersRetainScopeAndReturnTerminalNullCursor(t *testing.T) {
	handler, store, ctx := auditChoiceHandler(t, true)
	environmentID, serverID, actorID := uuid.New(), uuid.New(), uuid.New()
	kind := api.AuditActorKindUser
	actor, server := api.AuditActor(actorID), api.AuditServerID(serverID)
	store.choices = []db.AuditFilterChoiceRecord{{Value: "user:" + actorID.String(), Name: "Historical administrator"}}
	params := api.ListEnvironmentAuditFilterChoicesParams{Dimension: api.AuditFilterChoiceDimensionActor, Actor: &actor, ActorKind: &kind, ServerId: &server}
	response, err := handler.ListEnvironmentAuditFilterChoices(ctx, api.ListEnvironmentAuditFilterChoicesRequestObject{EnvironmentId: api.EnvironmentId(environmentID), Params: params})
	if err != nil {
		t.Fatal(err)
	}
	page, ok := response.(api.ListEnvironmentAuditFilterChoices200JSONResponse)
	if !ok || len(page.Items) != 1 || page.NextCursor != nil || store.choiceFilter == nil || store.choiceFilter.Filter.ActorKind != "user" || store.choiceFilter.Filter.ActorID == nil || *store.choiceFilter.Filter.ActorID != actorID || store.choiceFilter.Filter.ServerID == nil || *store.choiceFilter.Filter.ServerID != serverID || store.choiceFilter.Filter.EnvironmentID == nil || *store.choiceFilter.Filter.EnvironmentID != environmentID {
		t.Fatalf("environment choice scope/response incorrect: %T %+v", response, store.choiceFilter)
	}
	recorder := httptest.NewRecorder()
	if err := response.VisitListEnvironmentAuditFilterChoicesResponse(recorder); err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusOK || body["next_cursor"] != nil {
		t.Fatalf("terminal response did not serialize null cursor: %s", recorder.Body.String())
	}
	schema := loadOpenAPIContract().Components.Schemas["AuditFilterChoicePage"].Value
	if err := schema.VisitJSON(body, openapi3.EnableJSONSchema2020()); err != nil {
		t.Fatalf("terminal audit choices violate the OpenAPI 3.1 response contract: %v", err)
	}
}

func TestEnvironmentAuditHandlersRejectInvalidFiltersBeforeStoreRead(t *testing.T) {
	kind, unknown := api.AuditActorKindSystem, api.AuditActorKind("unknown")
	actor := api.AuditActor(uuid.New())
	handler, store, ctx := auditChoiceHandler(t, true)
	_, err := handler.ListAuditEvents(ctx, api.ListAuditEventsRequestObject{EnvironmentId: api.EnvironmentId(uuid.New()), Params: api.ListAuditEventsParams{ActorKind: &kind, Actor: &actor}})
	if body := handlerProblem(t, err); body.Status != 400 || body.Code != "invalid_audit_filter" || store.lastFilter != nil {
		t.Fatalf("system actor with UUID: problem = %+v, store = %+v", body, store.lastFilter)
	}
	cursor := api.AuditFilterChoiceCursor("not-a-choice-cursor")
	for name, params := range map[string]api.ListEnvironmentAuditFilterChoicesParams{
		"unknown dimension":  {Dimension: "unsupported"},
		"unknown actor kind": {Dimension: api.AuditFilterChoiceDimensionActor, ActorKind: &unknown},
		"system and UUID":    {Dimension: api.AuditFilterChoiceDimensionActor, ActorKind: &kind, Actor: &actor},
		"invalid cursor":     {Dimension: api.AuditFilterChoiceDimensionActor, Cursor: &cursor},
	} {
		t.Run(name, func(t *testing.T) {
			handler, store, ctx := auditChoiceHandler(t, true)
			_, err := handler.ListEnvironmentAuditFilterChoices(ctx, api.ListEnvironmentAuditFilterChoicesRequestObject{EnvironmentId: api.EnvironmentId(uuid.New()), Params: params})
			body := handlerProblem(t, err)
			if body.Status != 400 || body.Code != "invalid_audit_filter" || store.choiceFilter != nil {
				t.Fatalf("problem = %+v, store = %+v", body, store.choiceFilter)
			}
		})
	}
}

func TestAuditChoiceHandlersRequireAuthorization(t *testing.T) {
	handler, store, ctx := auditChoiceHandler(t, false)
	request := api.ListEnvironmentAuditFilterChoicesRequestObject{EnvironmentId: api.EnvironmentId(uuid.New()), Params: api.ListEnvironmentAuditFilterChoicesParams{Dimension: api.AuditFilterChoiceDimensionActor}}
	_, err := handler.ListEnvironmentAuditFilterChoices(ctx, request)
	body := handlerProblem(t, err)
	if body.Status != 403 || store.choiceFilter != nil {
		t.Fatalf("problem = %+v", body)
	}
}
