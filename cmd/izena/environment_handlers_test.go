package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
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
	browser, sessions := newSecurityTestBrowser(t, "")
	authorization := &authz.RelationshipAdapter{}
	authorizer, err := authz.NewRequestAuthorizer(authorization.ResourceRole, auditHTTPChecker{}.AllowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Invalid search text must be rejected even when dependencies are unavailable.
	environments, err := environment.NewEnvironmentService(&db.Pool{}, authorizer, authorization, browser)
	if err != nil {
		t.Fatal(err)
	}
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{Sessions: sessions, Environments: environments})
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/environments?search=a%FFb", nil)
	request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
	response := httptest.NewRecorder()
	server.Handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusBadRequest, "invalid_environment_query")
}

type expiringEnvironmentReader struct {
	environmentService
	browser *securityTestBrowser
}

func (r expiringEnvironmentReader) List(context.Context, authz.Principal, string, int, int) (environment.EnvironmentPage, error) {
	r.browser.loggedOut = true
	return environment.EnvironmentPage{Items: []environment.Environment{{Name: "withheld"}}, Total: 1}, nil
}

func (r expiringEnvironmentReader) Get(context.Context, authz.Principal, uuid.UUID) (environment.Environment, error) {
	r.browser.loggedOut = true
	return environment.Environment{Name: "withheld"}, nil
}

func TestEnvironmentReadsDiscardResultsAfterSignOut(t *testing.T) {
	for _, path := range []string{"/api/v1/environments", "/api/v1/environments/" + uuid.NewString()} {
		browser, sessions := newSecurityTestBrowser(t, "")
		browser.onSession = func(activity bool) error {
			if activity {
				t.Error("environment read renewed the session")
			}
			return nil
		}
		server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{
			Sessions: sessions, Environments: expiringEnvironmentReader{browser: browser},
		})
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
		response := httptest.NewRecorder()
		server.Handler.ServeHTTP(response, request)
		assertProblem(t, response, http.StatusUnauthorized, "authentication_required")
		if !browser.loggedOut || strings.Contains(response.Body.String(), "withheld") || strings.Contains(response.Body.String(), `"total"`) {
			t.Fatalf("%s did not discard the result after sign-out", path)
		}
	}
}
