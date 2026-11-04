package main

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

func auditChoiceHandler(t *testing.T, allowed bool) (apiHandler, *auditHTTPStore, context.Context) {
	t.Helper()
	store := &auditHTTPStore{}
	authorizer, err := authz.NewRequestAuthorizer(auditHTTPChecker{allowed: allowed}, auditHTTPChecker{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	service, err := audit.NewService(store, authorizer)
	if err != nil {
		t.Fatal(err)
	}
	ctx := withRequestPrincipal(t.Context(), authz.User(uuid.NewString()))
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
	if recorder.Code != 200 || !strings.Contains(recorder.Body.String(), `"next_cursor":null`) {
		t.Fatalf("terminal response did not serialize null cursor: %s", recorder.Body.String())
	}
	var body any
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	schema := loadOpenAPIContract().Components.Schemas["AuditFilterChoicePage"].Value
	if err := schema.VisitJSON(body, openapi3.EnableJSONSchema2020()); err != nil {
		t.Fatalf("terminal audit choices violate the OpenAPI 3.1 response contract: %v", err)
	}
	_, err = handler.ListSystemAuditFilterChoices(ctx, api.ListSystemAuditFilterChoicesRequestObject{Params: api.ListSystemAuditFilterChoicesParams(params)})
	if err != nil || store.choiceFilter.Filter.EnvironmentID != nil || store.choiceFilter.Filter.ServerID == nil || *store.choiceFilter.Filter.ServerID != serverID {
		t.Fatalf("system server filter lost: %+v err=%v", store.choiceFilter, err)
	}
}

func TestAuditChoiceHandlersRejectInvalidFiltersBeforeStoreRead(t *testing.T) {
	kind, unknown := api.AuditActorKindSystem, api.AuditActorKind("unknown")
	actor := api.AuditActor(uuid.New())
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

func TestAuditChoiceHandlersRequireAuthenticationAndAuthorization(t *testing.T) {
	handler, store, ctx := auditChoiceHandler(t, false)
	request := api.ListEnvironmentAuditFilterChoicesRequestObject{EnvironmentId: api.EnvironmentId(uuid.New()), Params: api.ListEnvironmentAuditFilterChoicesParams{Dimension: api.AuditFilterChoiceDimensionActor}}
	_, err := handler.ListEnvironmentAuditFilterChoices(t.Context(), request)
	body := handlerProblem(t, err)
	if body.Status != 401 || store.choiceFilter != nil {
		t.Fatalf("problem = %+v", body)
	}
	_, err = handler.ListEnvironmentAuditFilterChoices(ctx, request)
	body = handlerProblem(t, err)
	if body.Status != 403 || store.choiceFilter != nil {
		t.Fatalf("problem = %+v", body)
	}

}

func TestExistingAuditListsAcceptActorKindAndSystemServerFilters(t *testing.T) {
	handler, store, ctx := auditChoiceHandler(t, true)
	kind := api.AuditActorKindSystem
	serverID := api.AuditServerID(uuid.New())
	if _, err := handler.ListSystemAuditEvents(ctx, api.ListSystemAuditEventsRequestObject{Params: api.ListSystemAuditEventsParams{ActorKind: &kind, ServerId: &serverID}}); err != nil {
		t.Fatal(err)
	}
	if store.lastFilter == nil || store.lastFilter.ActorKind != "system" || store.lastFilter.ActorID != nil || store.lastFilter.ServerID == nil || *store.lastFilter.ServerID != uuid.UUID(serverID) {
		t.Fatalf("system audit identity/server filter lost: %+v", store.lastFilter)
	}
	actor := api.AuditActor(uuid.New())
	_, err := handler.ListAuditEvents(ctx, api.ListAuditEventsRequestObject{EnvironmentId: api.EnvironmentId(uuid.New()), Params: api.ListAuditEventsParams{ActorKind: &kind, Actor: &actor}})
	body := handlerProblem(t, err)
	if body.Status != 400 || body.Code != "invalid_audit_filter" {
		t.Fatalf("problem = %+v", body)
	}

}
