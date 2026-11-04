package main

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/config"
)

func TestPasswordChangeRedirectPreservesReturnPath(t *testing.T) {
	redirect := passwordChangeRedirectPath("/environments/environment-a/access#users")
	parsed, err := url.Parse(redirect)
	if err != nil {
		t.Fatalf("passwordChangeRedirectPath() produced invalid URL: %v", err)
	}
	if got, want := parsed.Path, "/session/password-change"; got != want {
		t.Fatalf("redirect path = %q, want %q", got, want)
	}
	if got, want := parsed.Query().Get("redirect"), "/environments/environment-a/access#users"; got != want {
		t.Fatalf("redirect server = %q, want %q", got, want)
	}
}

func TestLogoutInvalidatesLocalBindingWhenDexIsUnavailable(t *testing.T) {
	authority := &unavailableLogoutAuthority{}
	sessions, token, _ := newSecurityTestSessionWithAuthority(t, false, authority)
	cfg := &config.Config{PublicURL: "https://izena.example.test"}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, cfg.PublicURL+"/auth/logout", nil)
	request.Header.Set("Origin", cfg.PublicURL)
	request.AddCookie(securitySessionCookie(sessions.CookieName(), token))
	request.AddCookie(securitySessionCookie(session.DexCookieName, "native-session-proof"))
	handler := logoutHandler(cfg, sessions)

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusForbidden, "csrf_failed")
	if authority.revoked != "" {
		t.Fatal("logout reached Dex without a verified CSRF token")
	}

	request.Header.Set(session.CSRFHeaderName, base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("c", 32))))
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusServiceUnavailable, "dex_revocation_failed")
	if authority.revoked != "test-native-session" {
		t.Fatal("logout did not revoke the native session recorded in the binding")
	}

	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	assertProblem(t, response, http.StatusUnauthorized, "authentication_required")
}

type unavailableLogoutAuthority struct {
	revoked string
}

func (*unavailableLogoutAuthority) CurrentSession(context.Context, string, bool) (session.AuthoritySession, error) {
	return session.AuthoritySession{}, session.ErrOIDCProvider
}

func (a *unavailableLogoutAuthority) RevokeBrowserSession(_ context.Context, id string) error {
	a.revoked = id
	return session.ErrOIDCProvider
}
