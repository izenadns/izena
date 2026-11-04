package main

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/identity"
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
		users:          newSessionTestUsers(t),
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
	ctx := withRequestPrincipal(t.Context(), authz.ServiceAccount(uuid.NewString()))
	_, err := handler.GetSession(ctx, api.GetSessionRequestObject{})
	body := handlerProblem(t, err)
	if body.Status != 401 || body.Code != "authentication_required" {
		t.Fatalf("problem = %+v", body)
	}
}

func TestPasswordChangeRevalidatesSessionForPolicyValidWhitespacePassword(t *testing.T) {
	passwords, err := dex.NewPasswordAdapter(&dex.Storage{}, 12, 72)
	if err != nil {
		t.Fatal(err)
	}
	change, err := identity.NewPasswordChangeService(struct{ identity.Users }{}, passwords, securityTestLocker{})
	if err != nil {
		t.Fatal(err)
	}
	userID := uuid.New()
	ctx := session.WithBrowserSession(t.Context(), session.BrowserSession{
		User: db.UserRecord{ID: userID},
	})
	password := "            "
	handler := apiHandler{passwordChange: change, sessions: &session.Service{}}
	_, err = handler.ChangeMyPassword(ctx, api.ChangeMyPasswordRequestObject{
		Body: &api.ChangeMyPasswordJSONRequestBody{NewPassword: &password},
	})
	problem := handlerProblem(t, err)
	if problem.Status != 401 || problem.Code != "authentication_required" {
		t.Fatalf("password change problem = %+v; want stale session rejection after password validation", problem)
	}
}
