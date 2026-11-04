package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/environment"
)

func TestDeleteEnvironmentErrorMapsInvalidIdentifierToNotFound(t *testing.T) {
	body := handlerProblem(t, deleteEnvironmentError(environment.ErrEnvironmentInput))
	if body.Status != 404 || body.Code != "environment_not_found" {
		t.Fatalf("problem = %+v", body)
	}
}

func TestEnvironmentSearchRejectsInvalidUTF8BeforeDependencies(t *testing.T) {
	sessions, token, _ := newSecurityTestSessionWithPasswordGate(t, false)
	authorization := &authz.RelationshipAdapter{}
	authorizer, err := authz.NewRequestAuthorizer(authorization, auditHTTPChecker{}, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Invalid search text must be rejected even when dependencies are unavailable.
	environments, err := environment.NewEnvironmentService(&db.Pool{}, authorizer, authorization, securityTestLocker{})
	if err != nil {
		t.Fatal(err)
	}
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{Sessions: sessions, Environments: environments})
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/environments?search=a%FFb", nil)
	request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
	request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
	response := httptest.NewRecorder()
	server.Handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusBadRequest, "invalid_environment_query")
}
