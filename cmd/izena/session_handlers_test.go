package main

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
)

func TestGetSessionReportsPasswordPolicy(t *testing.T) {
	userID := uuid.New()
	browser := session.BrowserSession{
		User: db.UserRecord{
			IdentityProviderKind: "local",
			ID:                   userID,
			Email:                "admin@example.test",
			DisplayName:          "Admin",
			MustChangePassword:   true,
		},
		CSRFToken: "csrf-token",
	}
	ctx := session.WithBrowserSession(context.Background(), browser)
	handler := apiHandler{
		passwordPolicy: passwordPolicyConfig{minLength: 16, maxLength: 48},
		users:          newSessionTestUsers(t, securityTestLocker{}),
	}
	response, err := handler.GetSession(ctx, api.GetSessionRequestObject{})
	if err != nil {
		t.Fatalf("GetSession() error = %v", err)
	}
	sessionResponse, ok := response.(api.GetSession200JSONResponse)
	if !ok {
		t.Fatalf("GetSession() response = %T, want success response", response)
	}
	if !sessionResponse.PasswordChangeRequired {
		t.Fatal("session did not report the password change requirement")
	}
	if sessionResponse.PasswordPolicy.MinLength != 16 || sessionResponse.PasswordPolicy.MaxLength != 48 {
		t.Fatalf("password policy = %+v, want 16..48", sessionResponse.PasswordPolicy)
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
	locked, revalidated := false, false
	authority := mutationSessionAuthority{current: func(activity bool) error {
		if activity {
			t.Fatal("password change extended the idle deadline")
		}
		if locked {
			revalidated = true
			return session.ErrSessionExpired
		}
		return nil
	}}
	sessions, _ := newSecurityTestSessionWithAuthority(t, true, authority)
	locker := browserMutationLocker{locker: securityTestLocker{afterAcquire: func() { locked = true }}, sessions: sessions}
	const origin = "https://izena.example.test"
	server := newHTTPServer(&config.Config{PublicURL: origin}, t.Context(), httpDependencies{Sessions: sessions, Users: newSessionTestUsers(t, locker)})
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/api/v1/users/me/password", strings.NewReader(`{"new_password":"a replacement password"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", origin)
	request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
	request.AddCookie(securitySessionCookie(sessions.CookieName(), securityNativeProof))
	response := httptest.NewRecorder()
	server.Handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusUnauthorized, "authentication_required")
	if !revalidated {
		t.Fatal("password change did not revalidate the session under the mutation lock")
	}
}
