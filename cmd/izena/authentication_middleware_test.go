package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/serviceaccount"
	tracesdk "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestStrictAuthenticationRequiresValidatedOperation(t *testing.T) {
	spec := loadOpenAPIContract()
	public := &routers.Route{Spec: spec, Operation: spec.Paths.Find("/system/version").Get}
	protected := &routers.Route{Spec: spec, Operation: spec.Paths.Find("/users").Get}
	empty := *protected.Operation
	empty.Security = &openapi3.SecurityRequirements{}
	for _, tc := range []struct {
		route     *routers.Route
		operation string
		public    bool
	}{
		{nil, "GetSystemVersion", false},
		{&routers.Route{}, "GetSystemVersion", false},
		{public, "GetSession", false},
		{&routers.Route{Spec: &openapi3.T{}, Operation: &openapi3.Operation{OperationID: "getOther"}}, "GetOther", false},
		{protected, "ListUsers", false},
		{&routers.Route{Spec: spec, Operation: &empty}, "ListUsers", false},
		{public, "GetSystemVersion", true},
	} {
		called := false
		wrapped := strictSessionMiddleware(nil, "", nil, nil)(func(context.Context, http.ResponseWriter, *http.Request, any) (any, error) {
			called = true
			return nil, nil
		}, tc.operation)
		ctx := context.WithValue(t.Context(), validatedRouteKey{}, tc.route)
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/v1/system/version", nil)
		_, err := wrapped(ctx, httptest.NewRecorder(), req, nil)
		if called != tc.public || (tc.public && err != nil) || (!tc.public && !errors.Is(err, httpserver.ErrAuthenticationRequired)) {
			t.Fatalf("operation %s, called %t, error %v", tc.operation, called, err)
		}
	}
}

func TestBrowserCredentialMustSatisfyEntireRequirement(t *testing.T) {
	browser := openapi3.SecurityRequirement{"browserSession": nil}
	both := openapi3.SecurityRequirement{"browserSession": nil, "other": nil}
	if allowsCredential(openapi3.SecurityRequirements{both}, "browserSession") ||
		!allowsCredential(openapi3.SecurityRequirements{both, browser}, "browserSession") {
		t.Fatal("credential alternatives must be evaluated independently")
	}
}

func TestAuthenticationSpanEndsBeforeApplicationWork(t *testing.T) {
	for _, test := range []struct {
		method, path, operation string
		bearer                  bool
	}{
		{http.MethodGet, "/api/v1/system/version", "GetSystemVersion", false},
		{http.MethodGet, "/api/v1/groups", "ListGroups", true},
		{http.MethodPost, "/api/v1/groups", "CreateGroup", true},
		{http.MethodPost, "/api/v1/environments/environment/servers/server/zones", "CreateZone", true},
	} {
		t.Run(test.operation, func(t *testing.T) {
			recorder := tracetest.NewSpanRecorder()
			provider := tracesdk.NewTracerProvider(tracesdk.WithSpanProcessor(recorder))
			t.Cleanup(func() { _ = provider.Shutdown(t.Context()) })
			tracer := provider.Tracer("test")
			ctx, inbound := tracer.Start(t.Context(), "http.request")
			defer inbound.End()
			state, ctx := observability.EnsureRequestState(ctx)
			marker := &auditMiddlewareMarker{}
			ctx = context.WithValue(ctx, auditMiddlewareMarkerKey{}, marker)
			request := matchedTestRequest(t, httptest.NewRequestWithContext(ctx, test.method, test.path, nil))
			principal := authz.ServiceAccount(uuid.New())
			var authentication trace.SpanContext
			bearer := deadlineBearer{authenticate: func(request *http.Request) (authz.Principal, error) {
				authentication = trace.SpanContextFromContext(request.Context())
				return principal, nil
			}}
			if test.bearer {
				request.Header.Set("Authorization", "Bearer "+uuid.NewString())
			}
			called := false
			next := func(ctx context.Context, _ http.ResponseWriter, request *http.Request, _ any) (any, error) {
				called = true
				ended := recorder.Ended()
				if test.bearer && (len(ended) != 1 || ended[0].Name() != "auth.authenticate") {
					t.Fatal("authentication span is still open during application work")
				}
				if !test.bearer && len(ended) != 0 {
					t.Fatal("public operation created an authentication span")
				}
				if !trace.SpanContextFromContext(ctx).Equal(inbound.SpanContext()) || !trace.SpanContextFromContext(request.Context()).Equal(inbound.SpanContext()) {
					t.Fatal("application work retained the authentication span as its parent")
				}
				if observability.RequestStateFromContext(ctx) != state || ctx.Value(auditMiddlewareMarkerKey{}) != marker {
					t.Fatal("authentication discarded request metadata")
				}
				if test.bearer {
					if _, ok := session.BrowserSessionFromContext(ctx); ok {
						t.Fatal("bearer request received browser session state")
					}
					got, ok := requestPrincipal(ctx)
					if !ok || got != principal || marker.actor != principal || !marker.authenticationAttempted {
						t.Fatal("authentication discarded the principal or audit attribution")
					}
					if !authentication.Equal(ended[0].SpanContext()) {
						t.Fatal("credential verification did not run inside the authentication span")
					}
				}
				return nil, nil
			}
			handler := strictSessionMiddleware(nil, "https://app.example.test", bearer, tracer)(next, test.operation)
			if _, err := handler(request.Context(), httptest.NewRecorder(), request, nil); err != nil {
				t.Fatal(err)
			}
			if !called {
				t.Fatal("authenticated request did not reach the application")
			}
		})
	}
}

func matchedTestRequest(t *testing.T, request *http.Request) *http.Request {
	t.Helper()
	router, err := gorillamux.NewRouter(loadOpenAPIContract())
	if err != nil {
		t.Fatal(err)
	}
	route, _, err := router.FindRoute(request)
	if err != nil {
		t.Fatal(err)
	}
	return request.WithContext(context.WithValue(request.Context(), validatedRouteKey{}, route))
}

func TestHTTPBudgetIncludesAuthentication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := time.Now()
		bearer := deadlineBearer{authenticate: func(request *http.Request) (authz.Principal, error) {
			deadline, ok := request.Context().Deadline()
			if !ok {
				t.Fatal("authentication started without the request work deadline")
			}
			if !deadline.Before(started.Add(59 * time.Second)) {
				t.Fatalf("authentication deadline = %v; no cleanup time reserved", deadline)
			}
			<-request.Context().Done()
			return authz.Principal{}, serviceaccount.ErrBearerUnavailable
		}}
		server := newHTTPServer(&config.Config{HTTP: config.HTTPConfig{WriteTimeout: time.Minute}}, context.Background(), httpDependencies{Bearer: bearer})
		request := httptest.NewRequestWithContext(context.Background(), http.MethodDelete, "/api/v1/system/administrators/user/"+uuid.Nil.String(), nil)
		request.Header.Set("Authorization", "Bearer "+uuid.NewString())
		response := httptest.NewRecorder()
		server.Handler.ServeHTTP(response, request)
		if response.Code != http.StatusServiceUnavailable || time.Since(started) >= time.Minute {
			t.Fatalf("authentication response = %d after %v", response.Code, time.Since(started))
		}
	})
}

func TestBearerAuthenticationFailuresUseDocumentedHTTPStatuses(t *testing.T) {
	_, sessions := newSecurityTestBrowser(t, "")
	for _, test := range []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{"empty principal", nil, http.StatusUnauthorized, "authentication_required"},
		{"invalid credential", serviceaccount.ErrBearerAuthentication, http.StatusUnauthorized, "authentication_required"},
		{"dependency unavailable", serviceaccount.ErrBearerUnavailable, http.StatusServiceUnavailable, "dependency_unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			bearer := &testBearer{err: test.err}
			server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{Sessions: sessions, Bearer: bearer})
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/users", nil)
			request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
			request.Header.Set("Authorization", "Bearer "+uuid.NewString())
			recorder := httptest.NewRecorder()
			server.Handler.ServeHTTP(recorder, request)
			assertProblem(t, recorder, test.status, test.code)
			if bearer.calls != 1 {
				t.Fatalf("bearer checks = %d, want one", bearer.calls)
			}
		})
	}
}

type httpBearerToken struct{ db.APITokenRecord }

func (b *httpBearerToken) MachineTokenID(context.Context, string) (uuid.UUID, error) {
	return b.ID, nil
}

func (b *httpBearerToken) ActiveAPIToken(_ context.Context, id uuid.UUID, _ bool) (db.APITokenRecord, error) {
	if b.ID != id || b.DisabledAt != nil {
		return db.APITokenRecord{}, db.ErrAPITokenNotFound
	}
	return b.APITokenRecord, nil
}

func TestBearerAuthenticationIsAppliedByGeneratedHTTPHandler(t *testing.T) {
	token := &httpBearerToken{APITokenRecord: db.APITokenRecord{ID: uuid.New(), ServiceAccountID: uuid.New(), Status: db.APITokenActive}}
	authorizer, err := authz.NewRequestAuthorizer(auditHTTPChecker{}.ResourceRole, allowsBrowserPrincipal, token.ActiveAPIToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	bearer, err := serviceaccount.NewBearerAuthenticator(authorizer, token)
	if err != nil {
		t.Fatal(err)
	}
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{Bearer: bearer})
	header := "Bearer " + uuid.NewString()
	check := func(method, path string, status int, code string) {
		t.Helper()
		request := httptest.NewRequestWithContext(t.Context(), method, path, nil)
		request.Header.Set("Authorization", header)
		recorder := httptest.NewRecorder()
		server.Handler.ServeHTTP(recorder, request)
		assertProblem(t, recorder, status, code)
	}
	check(http.MethodGet, "/api/v1/session", http.StatusUnauthorized, "authentication_required")
	// The invalid target is only examined after a successful bearer check.
	path := "/api/v1/system/administrators/user/" + uuid.Nil.String()
	check(http.MethodDelete, path, http.StatusBadRequest, "invalid_principal")
	disabled := time.Now().UTC()
	token.DisabledAt = &disabled
	check(http.MethodDelete, path, http.StatusUnauthorized, "authentication_required")
}
