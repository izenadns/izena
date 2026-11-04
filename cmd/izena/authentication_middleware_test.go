package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/serviceaccount"
	tracesdk "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestAuthenticationSpanEndsBeforeApplicationWork(t *testing.T) {
	for _, authenticated := range []bool{false, true} {
		name := "anonymous"
		if authenticated {
			name = "bearer"
		}
		t.Run(name, func(t *testing.T) {
			recorder := tracetest.NewSpanRecorder()
			provider := tracesdk.NewTracerProvider(tracesdk.WithSpanProcessor(recorder))
			t.Cleanup(func() { _ = provider.Shutdown(t.Context()) })
			tracer := provider.Tracer("test")
			ctx, inbound := tracer.Start(t.Context(), "http.request")
			defer inbound.End()
			state, ctx := observability.EnsureRequestState(ctx)
			marker := &auditMiddlewareMarker{}
			ctx = context.WithValue(ctx, auditMiddlewareMarkerKey{}, marker)
			request := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
			principal := authz.ServiceAccount(uuid.NewString())
			var authentication trace.SpanContext
			bearer := deadlineBearer{authenticate: func(request *http.Request) (authz.Principal, error) {
				authentication = trace.SpanContextFromContext(request.Context())
				return principal, nil
			}}
			if authenticated {
				request.Header.Set("Authorization", "Bearer "+uuid.NewString())
			}
			called := false
			next := func(ctx context.Context, _ http.ResponseWriter, request *http.Request, _ any) (any, error) {
				called = true
				ended := recorder.Ended()
				if authenticated && (len(ended) != 1 || ended[0].Name() != "auth.authenticate") {
					t.Fatal("authentication span is still open during application work")
				}
				if !authenticated && len(ended) != 0 {
					t.Fatal("public operation created an authentication span")
				}
				if !trace.SpanContextFromContext(ctx).Equal(inbound.SpanContext()) || !trace.SpanContextFromContext(request.Context()).Equal(inbound.SpanContext()) {
					t.Fatal("application work retained the authentication span as its parent")
				}
				if observability.RequestStateFromContext(ctx) != state || ctx.Value(auditMiddlewareMarkerKey{}) != marker {
					t.Fatal("authentication discarded request metadata")
				}
				if authenticated {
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
			policies := authenticationPolicies{"test": {bearer: authenticated}}
			handler := strictSessionMiddleware(policies, nil, "https://izena.example.test", bearer, tracer)(next, "Test")
			if _, err := handler(ctx, httptest.NewRecorder(), request, nil); err != nil {
				t.Fatal(err)
			}
			if !called {
				t.Fatal("authenticated request did not reach the application")
			}
		})
	}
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

func TestBearerAuthenticationIsAppliedByGeneratedHTTPHandler(t *testing.T) {
	accountID, tokenID := uuid.New(), uuid.New()
	plaintext := uuid.NewString()
	tokens := &httpBearerTokens{token: db.APITokenRecord{ID: tokenID, ServiceAccountID: accountID}}
	bearer, err := serviceaccount.NewBearerAuthenticator(tokens, httpCredentialAuthority{id: tokenID})
	if err != nil {
		t.Fatalf("NewBearerAuthenticator() error = %v", err)
	}
	server := newHTTPServer(&config.Config{}, context.Background(), httpDependencies{Bearer: bearer})

	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/session", nil)
	request.Header.Set("Authorization", "Bearer "+plaintext)
	recorder := httptest.NewRecorder()
	server.Handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("bearer /session status = %d, want browser-session rejection", recorder.Code)
	}

	request = httptest.NewRequestWithContext(context.Background(), http.MethodDelete, "/api/v1/system/administrators/user/"+uuid.Nil.String(), nil)
	request.Header.Set("Authorization", "Bearer "+plaintext)
	recorder = httptest.NewRecorder()
	server.Handler.ServeHTTP(recorder, request)
	var response api.Problem
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusBadRequest || response.Code != "invalid_principal" {
		t.Fatalf("active bearer status = %d, code = %q, want target validation after authentication", recorder.Code, response.Code)
	}

	disabledAt := time.Now().UTC()
	tokens.token.DisabledAt = &disabledAt
	recorder = httptest.NewRecorder()
	server.Handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("disabled bearer status = %d, want unauthorized", recorder.Code)
	}

}
