package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/buildinfo"
	"github.com/izenadns/izena/internal/config"
)

func TestVersionEndpoint(t *testing.T) {
	_, sessions := newSecurityTestBrowser(t, "")
	bearer := deadlineBearer{authenticate: func(*http.Request) (authz.Principal, error) {
		t.Fatal("public version endpoint attempted bearer authentication")
		return authz.Principal{}, nil
	}}
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{Sessions: sessions, Bearer: bearer})
	for _, header := range []string{"", "Bearer fixture"} {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/system/version", nil)
		request.Header.Set("Cookie", sessions.CookieName()+"=expired")
		if header != "" {
			request.Header.Set("Authorization", header)
		}
		recorder := httptest.NewRecorder()
		server.Handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d, want %d", recorder.Code, http.StatusOK)
		}
		if got := recorder.Header().Get("Content-Type"); got != "application/json" {
			t.Fatalf("content type = %q, want application/json", got)
		}
		var response map[string]string
		if err := json.NewDecoder(recorder.Body).Decode(&response); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		info := buildinfo.Current()
		if response["version"] != info.Version || response["commit"] != info.Commit || response["build_date"] != info.BuildDate {
			t.Fatalf("response = %v, want current build metadata", response)
		}
	}
}

func TestSystemCapabilitiesReflectCurrentGrant(t *testing.T) {
	browser, sessions := newSecurityTestBrowser(t, "")
	var checker auditHTTPChecker
	var checkErr error
	authorizer, err := authz.NewRequestAuthorizer(func(ctx context.Context, principal authz.Principal, resource authz.Resource, roles ...authz.Relation) (authz.Relation, error) {
		if principal != authz.User(browser.user.ID) || resource != authz.System() {
			t.Fatal("unexpected permission check")
		}
		if checkErr != nil {
			return "", checkErr
		}
		return checker.ResourceRole(ctx, principal, resource, roles...)
	}, allowsBrowserPrincipal, unavailableTestCredential, nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := apiHandler{authorizer: authorizer}
	if _, err := handler.GetSystemCapabilities(t.Context(), api.GetSystemCapabilitiesRequestObject{}); !errors.Is(err, session.ErrUnauthenticated) {
		t.Fatal("missing principal reached the permission check")
	}
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{
		Sessions: sessions, Users: newSessionTestUsers(t, browser), Authorizer: authorizer,
	})
	get := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
		recorder := httptest.NewRecorder()
		server.Handler.ServeHTTP(recorder, request)
		return recorder
	}
	for _, want := range []bool{false, true, false} {
		checker.allowed = want
		response := get("/api/v1/system/capabilities")
		var capability api.SystemCapabilities
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &capability) != nil || capability.IsSystemAdmin != want {
			t.Fatalf("capability = %+v (HTTP %d), want is_system_admin = %t", capability, response.Code, want)
		}
	}
	checkErr = authz.ErrAuthorizationStore
	if response := get("/api/v1/session"); response.Code != http.StatusOK {
		t.Fatalf("session verification failed during authorization outage: %d", response.Code)
	}
	assertProblem(t, get("/api/v1/system/capabilities"), http.StatusServiceUnavailable, "dependency_unavailable")
}
