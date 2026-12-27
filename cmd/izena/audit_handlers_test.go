package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/serviceaccount"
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
	parents      map[db.ParentRef]db.AuditParent
	events       []db.AuditEventRecord
	createErr    error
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
func (s *auditHTTPStore) ResourceParents(context.Context, []db.ParentRef) (map[db.ParentRef]uuid.UUID, error) {
	return nil, nil
}
func (s *auditHTTPStore) AuditParent(_ context.Context, parent db.ParentRef) (db.AuditParent, error) {
	return s.parents[parent], nil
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
	if s.createErr != nil {
		return db.AuditEventRecord{}, s.createErr
	}
	s.events = append(s.events, event)
	return event, nil
}

func (s *auditHTTPStore) FinalizeAuditEvent(_ context.Context, id uuid.UUID, finalization db.AuditEventFinalization) (db.AuditEventRecord, error) {
	if s.finalizeErr != nil {
		return db.AuditEventRecord{}, s.finalizeErr
	}
	return dbtest.FinalizeAuditEvent(s.events, id, finalization)
}
func (s *auditHTTPStore) ListAuditEvents(_ context.Context, filter db.AuditEventFilter) ([]db.AuditEventRecord, error) {
	s.lastFilter = &filter
	return s.events, nil
}

func TestRecordAuditFailureRetainsMissingParent(t *testing.T) {
	store := &auditHTTPStore{}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	env := uuid.New()
	parent := db.ParentRef{Kind: "fixture.parent", ID: uuid.New()}
	input := audit.Input{
		EnvironmentID: &env, Parent: &parent, Actor: authz.User(uuid.New()),
		Action: audit.ActionEnvironmentGrantUpdate, ResourceType: "grant", RequestID: uuid.NewString(),
	}
	recordAuditFailure(t.Context(), writer, input, "operation_failed")
	if len(store.events) != 1 {
		t.Fatalf("audit events = %d, want one failure event", len(store.events))
	}
	event := store.events[0]
	if event.Status != string(audit.StatusFailed) || event.Parent == nil || *event.Parent != parent || event.EnvironmentID == nil || *event.EnvironmentID != env {
		t.Fatal("failure lost the requested scope when the parent could no longer be resolved")
	}
}

func TestListAuditEventsHandlerAppliesCursorAndFilters(t *testing.T) {
	environmentID, eventID := uuid.New(), uuid.New()
	parent := db.ParentRef{Kind: "fixture", ID: uuid.New()}
	value := parent.Kind + ":" + parent.ID.String()
	store := &auditHTTPStore{events: []db.AuditEventRecord{{ID: eventID, EnvironmentID: &environmentID, Parent: &parent, ItemID: new("opaque/item"), ActorKind: "user", Action: string(audit.ActionEnvironmentCreate), ResourceType: "environment", Status: string(audit.StatusSucceeded), RequestID: uuid.NewString(), Details: json.RawMessage(`{"environment_name":"Example"}`), CreatedAt: time.Now().UTC()}}}
	service, _ := testHTTPAudits(t, store, true)
	principalID := uuid.New()
	ctx := withRequestPrincipal(context.Background(), authz.User(principalID))
	action := api.AuditAction(audit.ActionEnvironmentCreate)
	cursorTime, cursorID := time.Now().UTC(), uuid.New()
	cursor := audit.EncodeCursor(cursorTime, cursorID)
	response, err := (apiHandler{audits: service}).ListAuditEvents(ctx, api.ListAuditEventsRequestObject{EnvironmentId: api.EnvironmentId(environmentID), Params: api.ListAuditEventsParams{Cursor: &cursor, Action: &action, Parent: &value}})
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
	if store.lastFilter.Action != string(action) {
		t.Errorf("action filter = %q, want %q", store.lastFilter.Action, action)
	}
	if item := page.Items[0].ItemId; item == nil || *item != "opaque/item" {
		t.Errorf("item response = %v, want opaque/item", item)
	}
	if p := store.lastFilter.Parent; p == nil || *p != parent {
		t.Fatalf("parent filter = %#v, want %v", p, parent)
	}
	if p := page.Items[0].Parent; p == nil || p.Id != parent.ID || p.Kind != parent.Kind {
		t.Fatalf("parent response = %#v, want %v", p, parent)
	}
	if store.lastFilter.EnvironmentID == nil || *store.lastFilter.EnvironmentID != environmentID {
		t.Fatalf("audit filter environment_id = %#v, want %s", store.lastFilter, environmentID)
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
		input := resources.auditInputForOperation(mutationPolicies[operation], params)
		if input.ResourceID != target || input.Details["service_account_id"] != accountID {
			t.Errorf("%s input = %#v, want account %s and resource %s", operation, input, accountID, target)
		}
	}
	principalID := uuid.NewString()
	for _, kind := range []string{"user", "group", "service_account"} {
		input := resources.auditInputForOperation(mutationPolicies["grantGlobalAdministrator"], map[string]string{"principal_kind": kind, "principal_id": principalID})
		if input.ResourceID != principalID || input.Details["principal_kind"] != kind {
			t.Errorf("grant input = %#v, want principal %s/%s", input, kind, principalID)
		}
	}
}

func TestAuditPathPreservesOnlyValidOpaqueItems(t *testing.T) {
	routes := resourceRoutes{itemParameter: "item_id"}
	policy := auditMutationPolicy{ResourceIDParameter: "item_id"}
	for raw, want := range map[string]string{
		"opaque%2Fname%250A":     "opaque/name%0A",
		strings.Repeat("界", 255): strings.Repeat("界", 255),
		strings.Repeat("x", 256): "",
		"line%0Afeed":            "",
		"%ff":                    "",
	} {
		input := routes.auditInputForOperation(policy, map[string]string{"item_id": raw})
		if input.ItemID != want || input.ResourceID != want {
			t.Errorf("path %q yielded item %q, resource %q, want %q", raw, input.ItemID, input.ResourceID, want)
		}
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

func createdAuditItem(t *testing.T, input audit.Input, response any) api.AuditEvent {
	t.Helper()
	service, _ := testHTTPAudits(t, &auditHTTPStore{}, true)
	input.Actor = authz.Principal{Kind: authz.PrincipalSystem}
	input.RequestID = uuid.NewString()
	handle, err := service.Writer().Start(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	completion := auditCompletion(input.Action, response, input.Actor)
	if err := service.Writer().Finalize(t.Context(), handle, audit.StatusSucceeded, "", completion); err != nil {
		t.Fatal(err)
	}
	page, err := service.ListSystem(t.Context(), authz.User(uuid.New()), audit.Filter{})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("created audit items = %d, %v", len(page.Items), err)
	}
	return auditPage(page).Items[0]
}

func TestAuditPageExposesCreationScopeSnapshots(t *testing.T) {
	environmentID := uuid.New()
	environment := createdAuditItem(t, audit.Input{Action: audit.ActionEnvironmentCreate, ResourceType: "environment"}, api.CreateEnvironment201JSONResponse{Id: environmentID, Name: "Production"})
	if environment.EnvironmentId == nil || uuid.UUID(*environment.EnvironmentId) != environmentID || environment.EnvironmentName == nil || *environment.EnvironmentName != "Production" {
		t.Fatalf("created environment = %#v; want the finalized id and name", environment)
	}
	if environment.Details["environment_name"] != "Production" {
		t.Fatalf("environment details = %#v, want environment identity keys", environment.Details)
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
		{"authorization precedes provider availability", `{"name":"example","directory_source":{"provider":"oidc","group":"ops"}}`, "failed", "forbidden", "forbidden", http.StatusForbidden, nil, true},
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
			if test.httpStatus == http.StatusBadRequest {
				var problem api.Problem
				var details map[string]string
				if json.Unmarshal(response.Body.Bytes(), &problem) != nil || json.Unmarshal(event.Details, &details) != nil || problem.Detail == "" || details["error_detail"] != problem.Detail {
					t.Fatal("audit did not retain the public rejection detail")
				}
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

func TestUnconfirmedAccessChangesKeepTheirAuditOpen(t *testing.T) {
	lost := errors.Join(authz.ErrAuthorizationStore, authz.ErrWriteUnconfirmed)
	for _, test := range []struct {
		operation string
		err       error
	}{
		{"grantGlobalAdministrator", globalAdminError(lost, "grant")},
		{"replaceGroupMembers", groupError(errors.Join(lost, context.Canceled), "replace_members")},
		{"updateEnvironmentGrant", environmentGrantMutationError(lost, http.MethodPatch)},
		{"deleteEnvironment", deleteEnvironmentError(lost)},
	} {
		store := &auditHTTPStore{}
		writer, err := audit.NewWriter(store)
		if err != nil {
			t.Fatal(err)
		}
		policy, _ := auditPolicyForOperation(test.operation)
		marker := &auditMiddlewareMarker{policy: policy, actor: authz.User(uuid.New()), input: resources.auditInputForOperation(policy, nil)}
		ctx := context.WithValue(audit.WithRequestMarker(t.Context()), auditMiddlewareMarkerKey{}, marker)
		next := func(context.Context, http.ResponseWriter, *http.Request, any) (any, error) {
			return nil, test.err
		}
		_, err = strictAuditMiddleware(writer)(next, test.operation)(ctx, httptest.NewRecorder(), nil, nil)
		if problem := handlerProblem(t, err); problem.Status != 503 || problem.Code != "authorization_write_unconfirmed" {
			t.Fatalf("%s problem = %+v", test.operation, problem)
		}
		if !audit.RequestRecorded(ctx) || len(store.events) != 1 || store.events[0].Status != "started" ||
			store.events[0].CompletedAt != nil || store.events[0].ErrorCode != nil {
			t.Fatalf("%s expected one unfinished audit event, got %+v", test.operation, store.events)
		}
	}
}

func TestAuditMutationMiddlewareRecordsOwnedEventOnce(t *testing.T) {
	store := &auditHTTPStore{}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	actor, requestID := authz.User(uuid.New()), uuid.NewString()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodDelete, "/api/v1/groups/"+uuid.NewString(), nil)
	owner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		marker := ctx.Value(auditMiddlewareMarkerKey{}).(*auditMiddlewareMarker)
		marker.actor, marker.policy.DomainOwned = actor, true
		w.Header().Set(httpserver.RequestIDHeader, requestID)
		handle := func(ctx context.Context, _ http.ResponseWriter, _ *http.Request, _ any) (any, error) {
			return writer.Record(ctx, marker.input, audit.StatusSucceeded, "")
		}
		if _, err := strictAuditMiddleware(writer)(handle, "deleteGroup")(ctx, w, r, nil); err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	next := openAPIValidationMiddlewareWithSpec(owner, loadOpenAPIContract())
	auditMutationMiddleware(next, writer, nil, nil).ServeHTTP(httptest.NewRecorder(), request)
	if len(store.events) != 1 || store.events[0].RequestID != requestID || store.events[0].ActorID == nil || *store.events[0].ActorID != actor.ID {
		t.Fatalf("want one event carrying the actor and request ID, got %+v", store.events)
	}
}

func TestStrictAuditStandaloneFailuresBeforeAndAfterDispatch(t *testing.T) {
	store := &auditHTTPStore{createErr: errors.New("audit unavailable")}
	writer, err := audit.NewWriter(store)
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	input := audit.Input{
		Actor: authz.User(uuid.New()), Action: audit.ActionGroupDelete, ResourceType: "group", RequestID: uuid.NewString(),
	}
	want := problemError(http.StatusNotFound, "not_found", "Resource not found")
	calls := 0
	next := func(context.Context, http.ResponseWriter, *http.Request, any) (any, error) {
		calls++
		return nil, want
	}
	request := httptest.NewRequestWithContext(ctx, http.MethodDelete, "/api/v1/groups/"+uuid.NewString(), nil)
	if _, err := strictAuditStandalone(writer, next, ctx, httptest.NewRecorder(), request, nil, input); !errors.Is(err, audit.ErrAuditUnavailable) || calls != 0 || len(store.events) != 0 {
		t.Fatalf("failed audit start: %v, %d calls, %d events", err, calls, len(store.events))
	}
	store.finalizeErr, store.createErr = store.createErr, nil
	got, err := strictAuditStandalone(writer, next, ctx, httptest.NewRecorder(), request, nil, input)
	if calls != 1 || writer.FinalizationFailureCount() != 1 || !errors.Is(err, want) || got != nil || len(store.events) != 1 || store.events[0].Status != string(audit.StatusStarted) {
		t.Fatalf("expected the original response and one started event, got %#v / %#v", got, store.events)
	}
}
