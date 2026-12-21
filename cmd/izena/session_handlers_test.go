package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
)

func TestPasswordChangeGateAndActivity(t *testing.T) {
	const origin = "https://app.example.test"
	browser, sessions := newSecurityTestBrowser(t, origin)
	browser.user.MustChangePassword = true
	checks, renewals := 0, 0
	var activityErr error
	browser.onSession = func(activity bool) error {
		checks++
		if activity {
			renewals++
			return activityErr
		}
		return nil
	}
	server := newHTTPServer(&config.Config{PublicURL: origin}, t.Context(), httpDependencies{
		Sessions: sessions, Users: newSessionTestUsers(t, browser),
		PasswordPolicy: passwordPolicyConfig{minLength: 16, maxLength: 48},
	})
	csrf := base64.RawURLEncoding.EncodeToString(browser.binding.CSRFSecret)
	cookie := securitySessionCookie(sessions.CookieName(), securityNativeProof)
	get := func(path string) *httptest.ResponseRecorder {
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, origin+path, nil)
		request.AddCookie(cookie)
		response := httptest.NewRecorder()
		server.Handler.ServeHTTP(response, request)
		return response
	}
	response := get("/api/v1/session")
	var current api.Session
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &current) != nil ||
		current.UserId != browser.user.ID || !current.PasswordChangeRequired || current.CsrfToken != csrf ||
		current.PasswordPolicy.MinLength != 16 || current.PasswordPolicy.MaxLength != 48 {
		t.Fatal("session lost the signed-in user, password gate or configured policy")
	}
	assertProblem(t, get("/api/v1/users"), 403, "password_change_required")
	assertProblem(t, get("/api/v1/environments"), 403, "password_change_required")
	if renewals != 0 {
		t.Fatal("a passive request renewed the session")
	}
	for _, test := range []struct {
		name, source, token string
		status              int
		code                string
		err                 error
	}{
		{"missing native proof", origin, csrf, 401, "authentication_required", nil},
		{"missing CSRF", origin, "", 403, "csrf_failed", nil},
		{"cross origin", "https://other.example.test", csrf, 403, "csrf_failed", nil},
		{"activity during password change", origin, csrf, 200, "", nil},
		{"activity unavailable", origin, csrf, 503, "authentication_unavailable", session.ErrActivityUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			checks, renewals, activityErr = 0, 0, test.err
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/api/v1/session/activity", nil)
			if test.status != http.StatusUnauthorized {
				request.AddCookie(cookie)
			}
			request.Header.Set("Origin", test.source)
			request.Header.Set(session.CSRFHeaderName, test.token)
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			if test.code != "" {
				assertProblem(t, response, test.status, test.code)
			} else if response.Code != test.status {
				t.Fatalf("activity status = %d, want %d", response.Code, test.status)
			}
			if checks > 1 || renewals > 1 || (checks == 1) != (test.status != http.StatusUnauthorized) || (renewals == 1) != (test.status == http.StatusOK || test.err != nil) {
				t.Fatalf("checks = %d, renewal attempts = %d", checks, renewals)
			}
		})
	}
}

func TestGetSessionRejectsBearerPrincipal(t *testing.T) {
	handler := apiHandler{}
	ctx := withRequestPrincipal(t.Context(), authz.ServiceAccount(uuid.New()))
	_, err := handler.GetSession(ctx, api.GetSessionRequestObject{})
	body := handlerProblem(t, err)
	if body.Status != 401 || body.Code != "authentication_required" {
		t.Fatalf("problem = %+v", body)
	}
}

func TestPasswordChangeRejectsStaleSession(t *testing.T) {
	const origin = "https://app.example.test"
	browser, sessions := newSecurityTestBrowser(t, origin)
	browser.user.MustChangePassword = true
	var underLockErr error
	locked, revalidated := false, false
	browser.onLock = func(context.Context) { locked = true }
	browser.onSession = func(activity bool) error {
		if activity {
			t.Fatal("password change extended the idle deadline")
		}
		if locked {
			revalidated = true
			return underLockErr
		}
		return nil
	}
	locker := browserMutationLocker{locker: browser, sessions: sessions}
	server := newHTTPServer(&config.Config{PublicURL: origin}, t.Context(), httpDependencies{Sessions: sessions, Users: newSessionTestUsers(t, locker)})
	for _, test := range []struct {
		name, source string
		csrf         bool
		status       int
		code         string
		err          error
	}{
		{"missing CSRF", origin, false, 403, "csrf_failed", nil},
		{"cross origin", "https://other.example.test", true, 403, "csrf_failed", nil},
		{"expired under lock", origin, true, 401, "authentication_required", session.ErrSessionExpired},
		{"unavailable under lock", origin, true, 503, "password_change_failed", session.ErrOIDCProvider},
	} {
		t.Run(test.name, func(t *testing.T) {
			locked, revalidated, underLockErr = false, false, test.err
			payload, err := json.Marshal(api.PasswordChangeRequest{NewPassword: new(uuid.NewString())})
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/api/v1/users/me/password", bytes.NewReader(payload))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", test.source)
			request.Header.Set("X-Forwarded-Host", "app.example.test")
			request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
			if test.csrf {
				request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString(browser.binding.CSRFSecret))
			}
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			assertProblem(t, response, test.status, test.code)
			if locked != (test.err != nil) || revalidated != locked {
				t.Fatalf("lock taken = %t, session revalidated = %t", locked, revalidated)
			}
		})
	}
}
