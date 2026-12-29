//go:build integration

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/dbtest"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/locking"
)

func testCrossReplicaAuthentication(t *testing.T, ctx context.Context, browser integrationBrowser, email, password, newPassword string) {
	t.Helper()
	const activity = "/api/v1/session/activity"
	const capabilities = "/api/v1/system/capabilities"
	const returnTo = "/identities?tab=groups#members"
	browser.request(http.MethodPost, activity, nil, "", http.StatusUnauthorized)
	if browser.loginWithReturnTo(email, password, returnTo) != "/session/password-change?redirect="+url.QueryEscape(returnTo) {
		t.Fatal("password change lost the original destination")
	}
	initial := browser.session()
	if string(initial.Email) != email || initial.UserId == uuid.Nil || initial.CsrfToken == "" || !initial.PasswordChangeRequired || initial.IdentityProvider != "local" {
		t.Fatal("expected a local bootstrap session requiring a password change")
	}
	cookies := map[string]bool{}
	for _, cookie := range browser.client.Jar.Cookies(browser.origin) {
		cookies[cookie.Name] = true
	}
	if !cookies["__Host-izena_session"] || !cookies["__Host-izena_browser_flow"] {
		t.Fatal("HTTPS sign-in did not set both host cookies")
	}
	denied := decodeResponse[api.Problem](t, browser.request(http.MethodGet, capabilities, nil, "", http.StatusForbidden))
	if denied.Code != "password_change_required" {
		t.Fatal("temporary password did not restrict administrative access")
	}
	browser.request(http.MethodPost, "/api/v1/users/me/password", api.PasswordChangeRequest{NewPassword: &password}, initial.CsrfToken, http.StatusBadRequest)
	if !browser.session().PasswordChangeRequired {
		t.Fatal("reusing the temporary password cleared the required change")
	}
	browser.request(http.MethodPost, "/api/v1/users/me/password", api.PasswordChangeRequest{NewPassword: &newPassword}, initial.CsrfToken, http.StatusNoContent)
	session := browser.session()
	if session.PasswordChangeRequired || session.UserId != initial.UserId || session.CsrfToken != initial.CsrfToken {
		t.Fatal("password change did not retain the current session")
	}
	if !decodeResponse[api.SystemCapabilities](t, browser.request(http.MethodGet, capabilities, nil, "", http.StatusOK)).IsSystemAdmin {
		t.Fatal("bootstrap administrator is missing the system grant")
	}
	t.Run("managed local password", func(t *testing.T) {
		admin := browser
		admin.t = t
		const users = "/api/v1/users"
		input := api.UserCreateRequest{Email: "managed@example.test", DisplayName: "Managed", IdentityProvider: "local", Password: new(uuid.NewString())}
		user := decodeResponse[api.User](t, admin.request(http.MethodPost, users, input, session.CsrfToken, http.StatusCreated))
		if user.Id == uuid.Nil || user.Email != input.Email || user.DisplayName != input.DisplayName || user.Status != "active" || !user.MustChangePassword {
			t.Fatal("created user did not match the requested local identity")
		}
		target := users + "/" + user.Id.String()
		reset := uuid.NewString()
		admin.request(http.MethodPost, target+"/password", api.PasswordResetRequest{Password: &reset}, session.CsrfToken, http.StatusNoContent)
		events := decodeResponse[api.AuditPage](t, admin.request(http.MethodGet, "/api/v1/audit-events?action=user.reset_password&status=succeeded", nil, "", http.StatusOK))
		if len(events.Items) != 1 || events.Items[0].ResourceId == nil || *events.Items[0].ResourceId != user.Id.String() {
			t.Fatal("password reset audit did not identify the managed user")
		}
		managed := newIntegrationBrowser(t, admin.origin.String())
		managed.client.Transport = admin.client.Transport
		managed.login(string(input.Email), reset)
		bound := managed.session()
		if bound.UserId != user.Id || !bound.PasswordChangeRequired {
			t.Fatal("reset did not require a change by the managed user")
		}
		managed.request(http.MethodPost, "/api/v1/users/me/password", api.PasswordChangeRequest{NewPassword: &reset}, bound.CsrfToken, http.StatusBadRequest)
		admin.request(http.MethodDelete, target, nil, session.CsrfToken, http.StatusNoContent)
	})
	testAPICredentials(t, ctx, browser.client, browser.origin.String(), session)

	for _, path := range []string{activity, "/auth/logout"} {
		browser.request(http.MethodPost, path, nil, "", http.StatusForbidden)
		req := browser.newRequest(http.MethodPost, path, "", session.CsrfToken, nil)
		req.Header.Set("Origin", "https://other.example.test")
		res, err := browser.client.Do(req)
		if err != nil {
			t.Fatal("cross-origin request failed")
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("cross-origin %s returned HTTP %d", path, res.StatusCode)
		}
	}
	browser.request(http.MethodPost, activity, nil, "wrong", http.StatusForbidden)
	for header, value := range map[string]string{"X-CSRF-Token": session.CsrfToken, "Authorization": "Bearer unsupported"} {
		req := browser.newRequest(http.MethodPost, activity, "", session.CsrfToken, nil)
		req.Header.Add(header, value)
		res, err := browser.client.Do(req)
		if err != nil {
			t.Fatal("activity request failed")
		}
		var problem api.Problem
		err = json.NewDecoder(res.Body).Decode(&problem)
		_ = res.Body.Close()
		if header == "X-CSRF-Token" && (err != nil || res.StatusCode != http.StatusForbidden || problem.Code != "csrf_failed") {
			t.Fatal("ambiguous token did not fail CSRF validation")
		}
		if header == "Authorization" && res.StatusCode != http.StatusUnauthorized {
			t.Fatal("cookie-only operation accepted mixed credentials")
		}
	}
	if session.IdleExpiresAt.IsZero() || session.AbsoluteExpiresAt.IsZero() || !reflect.DeepEqual(browser.session(), session) {
		t.Fatal("passive checks or rejected activity changed the session")
	}
	pending := browser.do(http.MethodGet, "/auth/login", "", "", nil)
	_ = pending.Body.Close()
	if pending.StatusCode != http.StatusFound || pending.Header.Get("Set-Cookie") != "" {
		t.Fatal("login replaced the existing browser flow")
	}
	logout := browser.do(http.MethodPost, "/auth/logout", "", session.CsrfToken, nil)
	_ = logout.Body.Close()
	if logout.StatusCode != http.StatusSeeOther || logout.Header.Get("Location") != "/session/ended?reason=signed_out" {
		t.Fatal("logout did not end on the signed-out route")
	}
	browser.request(http.MethodGet, "/api/v1/session", nil, "", http.StatusUnauthorized)
	browser.request(http.MethodGet, capabilities, nil, "", http.StatusUnauthorized)
}

func testBlockedNativeLogout(t *testing.T, ctx context.Context, browser integrationBrowser, databaseURL string) {
	t.Helper()
	database := dbtest.OpenSQL(t, databaseURL)
	checkBrowserRows := func(wantSessions, wantStates int) {
		t.Helper()
		var sessions, pending int
		err := database.QueryRowContext(ctx, `select (select count(*) from sessions),
			(select count(*) from login_states)`).Scan(&sessions, &pending)
		if err != nil || sessions != wantSessions || pending != wantStates {
			t.Fatalf("application sessions=%d pending=%d, want %d/%d: %v", sessions, pending, wantSessions, wantStates, err)
		}
	}
	session := browser.session()
	checkBrowserRows(1, 0)
	browser.request(http.MethodGet, "/auth/login", nil, "", http.StatusFound)
	checkBrowserRows(1, 1)
	// Allow native reads but block writes until the test role's lock timeout.
	block, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = block.Rollback() }()
	if _, err := block.ExecContext(ctx, "lock table public.auth_session in share mode"); err != nil {
		t.Fatal(err)
	}
	activity := browser.request(http.MethodPost, "/api/v1/session/activity", nil, session.CsrfToken, http.StatusServiceUnavailable)
	if decodeResponse[api.Problem](t, activity).Code != "authentication_unavailable" || !reflect.DeepEqual(browser.session(), session) {
		t.Fatal("a failed native update changed the session or returned the wrong error")
	}
	res := browser.do(http.MethodPost, "/auth/logout", "", session.CsrfToken, nil)
	defer func() { _ = res.Body.Close() }()
	var released, native bool
	err = block.QueryRowContext(ctx, `select pg_try_advisory_xact_lock($1),
		exists (select from public.auth_session)`, locking.MembershipMutationLockKey).Scan(&released, &native)
	if err != nil || !released || !native {
		t.Fatal("blocked revocation did not leave the native row and release the mutation lock", err)
	}
	if err := block.Rollback(); err != nil {
		t.Fatal(err)
	}
	var problem api.Problem
	if res.StatusCode != http.StatusServiceUnavailable || json.NewDecoder(res.Body).Decode(&problem) != nil ||
		problem.Code != "dex_revocation_failed" || problem.RequestId == "" || problem.RequestId != res.Header.Get(httpserver.RequestIDHeader) {
		t.Fatal("partial sign-out did not report the native failure")
	}
	// Cookie removal on its own would conceal a surviving application binding.
	checkBrowserRows(0, 0)
	if remaining := browser.client.Jar.Cookies(browser.origin); len(remaining) != 1 || remaining[0].Name != "__Host-izena_browser_flow" {
		t.Fatal("browser retained a native session after partial sign-out")
	}
	browser.request(http.MethodGet, "/api/v1/session", nil, "", http.StatusUnauthorized)
}
