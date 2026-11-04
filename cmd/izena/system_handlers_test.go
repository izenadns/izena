package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/buildinfo"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/serviceaccount"
)

func TestVersionEndpoint(t *testing.T) {
	server := newHTTPServer(&config.Config{}, context.Background(), httpDependencies{})
	recorder := httptest.NewRecorder()
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/system/version", nil)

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

type capabilityChecker struct {
	auditHTTPChecker
	err error
}

func (c capabilityChecker) Check(ctx context.Context, actor authz.Principal, role authz.Relation, resource authz.Resource) (bool, error) {
	if c.err != nil {
		return false, c.err
	}
	return c.auditHTTPChecker.Check(ctx, actor, role, resource)
}

func TestSystemCapabilitiesAreIndependentOfSessionVerification(t *testing.T) {
	for _, tc := range []struct {
		name   string
		admin  bool
		err    error
		status int
		code   string
	}{
		{name: "administrator", admin: true, status: http.StatusOK},
		{name: "member", status: http.StatusOK},
		{name: "authorization outage", err: authz.ErrAuthorizationStore, status: http.StatusServiceUnavailable, code: "dependency_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sessions, token, _ := newSecurityTestSessionWithPasswordGate(t, false)
			checker := capabilityChecker{auditHTTPChecker: auditHTTPChecker{allowed: tc.admin}, err: tc.err}
			authorizer, err := authz.NewRequestAuthorizer(checker, checker, unavailableTestCredential, nil)
			if err != nil {
				t.Fatal(err)
			}
			server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{
				Sessions: sessions, Users: newSessionTestUsers(t), Authorizer: authorizer,
			})
			get := func(path string) *httptest.ResponseRecorder {
				request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
				request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
				request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
				response := httptest.NewRecorder()
				server.Handler.ServeHTTP(response, request)
				return response
			}
			if response := get("/api/v1/session"); response.Code != http.StatusOK {
				t.Fatalf("session response = %d: %s", response.Code, response.Body)
			}
			response := get("/api/v1/system/capabilities")
			if tc.code != "" {
				assertProblem(t, response, tc.status, tc.code)
				return
			}
			var capability api.SystemCapabilities
			if response.Code != tc.status {
				t.Fatalf("capability response = %d: %s", response.Code, response.Body)
			}
			if err := json.NewDecoder(response.Body).Decode(&capability); err != nil {
				t.Fatal(err)
			}
			if capability.IsSystemAdmin != tc.admin {
				t.Fatalf("is_system_admin = %v, want %v", capability.IsSystemAdmin, tc.admin)
			}
		})
	}
}

func TestVersionEndpointIgnoresBrowserAndBearerCredentials(t *testing.T) {
	sessions, token, _ := newSecurityTestSession(t)
	bearer := deadlineBearer{authenticate: func(*http.Request) (authz.Principal, error) {
		return authz.Principal{}, serviceaccount.ErrBearerUnavailable
	}}
	server := newHTTPServer(&config.Config{}, t.Context(), httpDependencies{Sessions: sessions, Bearer: bearer})
	for _, header := range []string{"", "Bearer fixture"} {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/system/version", nil)
		request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
		request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
		if header != "" {
			request.Header.Set("Authorization", header)
		}
		recorder := httptest.NewRecorder()
		server.Handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK {
			t.Errorf("version with Authorization %q returned %d, want 200", header, recorder.Code)
		}
	}
}
