//go:build integration

package identity_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"

	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/secrets"
	"golang.org/x/oauth2"
)

type integrationSystemAuthorizer struct{}

func (integrationSystemAuthorizer) RequireGlobalAdministrator(context.Context, authz.Principal) error {
	return nil
}

func TestUserServiceUsesDatabaseAndDexStorage(t *testing.T) {
	ctx := context.Background()
	databaseURL := os.Getenv("IZENA_TEST_DATABASE_URL")
	p, err := db.NewPool(databaseURL, config.DatabaseConfig{
		MaxConns: 4, MinConns: 1, ConnMaxLifetime: time.Minute, ConnMaxIdleTime: time.Minute,
		StartupTimeout: 20 * time.Second, QueryTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("db.NewPool() error = %v", err)
	}
	if err := p.Start(ctx); err != nil {
		t.Fatalf("db.Pool.Start() error = %v", err)
	}
	t.Cleanup(func() { _ = p.Close(ctx) })
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("migrations.Run() error = %v", err)
	}

	var key [secrets.MasterKeySize]byte
	rand.Read(key[:])
	masterKey, err := secrets.NewMasterKey(key[:])
	clear(key[:])
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := dex.NewRuntime(databaseURL, 20*time.Second, p, "https://izena.example.test", masterKey, config.IdentityProvidersConfig{}, config.SessionConfig{
		IdleTimeout: time.Hour, AbsoluteTimeout: 12 * time.Hour, PasswordMinLength: 12, PasswordMaxLength: 72,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := issuer.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = issuer.Close(ctx) })
	providers := issuer.EnabledProviders()
	directory, err := identity.NewDirectory(p, providers)
	if err != nil {
		t.Fatalf("identity.NewDirectory() error = %v", err)
	}
	credentialRevoker, err := identity.NewCredentialRevoker(p, issuer)
	if err != nil {
		t.Fatal(err)
	}
	service, err := identity.NewUserService(p, issuer, integrationSystemAuthorizer{}, integrationUserRelationships{}, credentialRevoker, providers, p)
	if err != nil {
		t.Fatalf("identity.NewUserService() error = %v", err)
	}

	uniqueID := uuid.New()
	oldEmail := fmt.Sprintf("%s@example.test", uniqueID)
	oldPassword := []byte("correct horse battery staple")
	newPassword := []byte("another correct battery staple")

	t.Run("enable requires the matching Dex password binding", func(t *testing.T) {
		userID := uuid.New()
		email := userID.String() + "@example.test"
		_, err := p.CreateUser(t.Context(), db.UserRecord{
			ID: userID, Email: email, NormalizedEmail: email, DisplayName: "Activation test",
			Status: "disabled", IdentityProvider: "local", IdentityProviderKind: "local",
		})
		if err != nil {
			t.Fatal(err)
		}
		binding := identity.LocalIdentity{UserID: userID, Email: email}
		t.Cleanup(func() {
			_ = issuer.Delete(ctx, binding)
			_ = p.DeleteUser(ctx, userID)
		})
		actor := authz.User(uuid.New())
		if _, err := service.Enable(t.Context(), actor, userID); !errors.Is(err, identity.ErrUserProvisioning) {
			t.Fatalf("Enable without password binding = %v, want provisioning error", err)
		}
		retained, err := p.UserByID(t.Context(), userID)
		if err != nil || retained.Status != "disabled" {
			t.Fatalf("user without password binding = %q, %v; want disabled", retained.Status, err)
		}
		if err := issuer.Create(t.Context(), binding, oldPassword); err != nil {
			t.Fatal(err)
		}
		active, err := service.Enable(t.Context(), actor, userID)
		if err != nil || active.Status != "active" {
			t.Fatalf("Enable with matching password binding = %q, %v; want active", active.Status, err)
		}
	})

	created, err := service.CreateWithProvider(ctx, authz.User(uuid.New()), oldEmail, "Integration user", "local", oldPassword)
	if err != nil {
		t.Fatalf("UserService.CreateWithProvider() error = %v", err)
	}
	if created.ID == uuid.Nil || !created.MustChangePassword {
		t.Fatalf("created user = %+v, want an active temporary-password user", created)
	}
	t.Cleanup(func() {
		_ = p.DeleteUser(ctx, created.ID)
	})
	authenticate := nativePasswordAuthentication(t, issuer, created.ID)
	if id, _, _ := authenticate(oldEmail, oldPassword); id == "" {
		t.Fatal("created password was rejected by native Dex login")
	}

	updated, err := service.UpdateDisplayName(ctx, authz.User(uuid.New()), created.ID, "Updated profile")
	if err != nil || updated.DisplayName != "Updated profile" || updated.Email != oldEmail {
		t.Fatalf("display name update changed the login binding or failed: %v", err)
	}
	projected, err := directory.ResolveIdentity(ctx, claims.Identity{
		AccountID: created.ID.String(), Issuer: "https://izena.example.test/" + uniqueID.String(),
		ConnectorID: "local", ProviderKind: "local",
	})
	if err != nil || projected.DisplayName != updated.DisplayName || projected.Email != oldEmail {
		t.Fatalf("delayed callback undid a local profile change: %v", err)
	}
	staleID, staleProof, _ := authenticate(oldEmail, oldPassword)
	if staleID == "" {
		t.Fatal("profile change invalidated the native Dex login")
	}

	flowHash := sha256.Sum256([]byte(staleID))
	now := time.Now().UTC()
	if err := p.CreateSession(ctx, db.SessionRecord{DexSessionID: staleID, UserID: created.ID, CSRFSecret: make([]byte, 32), ExpiresAt: now.Add(2 * time.Hour), BrowserFlowHash: flowHash[:]}); err != nil {
		t.Fatal(err)
	}
	if err := service.ResetPassword(ctx, authz.User(uuid.New()), created.ID, newPassword); err != nil {
		t.Fatalf("UserService.ResetPassword() error = %v", err)
	}
	if _, _, err := p.SessionBinding(ctx, staleID, nil); !errors.Is(err, db.ErrSessionNotFound) {
		t.Fatalf("browser binding after reset = %v, want absent", err)
	}
	if _, err := issuer.CurrentSession(ctx, staleProof, nil); !errors.Is(err, session.ErrSessionExpired) {
		t.Fatalf("native session after reset = %v, want expired", err)
	}
	reset, err := p.UserByID(ctx, created.ID)
	if err != nil || !reset.MustChangePassword {
		t.Fatal("reset did not require the temporary password to be changed")
	}
	if _, _, status := authenticate(oldEmail, oldPassword); status != http.StatusUnauthorized {
		t.Fatal("old password still authenticates after reset")
	}
	replacementID, replacementProof, _ := authenticate(oldEmail, newPassword)
	if replacementID == "" {
		t.Fatal("replacement password was rejected by native Dex login")
	}

	nativeID := uuid.NewString()
	sessionTime := time.Now().UTC()
	if err := p.CreateSession(ctx, db.SessionRecord{
		DexSessionID: nativeID, UserID: created.ID, CSRFSecret: []byte("integration-csrf-secret"),
		ExpiresAt:       sessionTime.Add(2 * time.Hour),
		BrowserFlowHash: flowHash[:],
	}); err != nil {
		t.Fatalf("CreateSession() error = %v", err)
	}
	if _, err := p.SetUserStatus(ctx, created.ID, "disabled", &sessionTime); err != nil {
		t.Fatalf("SetStatus(disabled) error = %v", err)
	}
	if _, _, status := authenticate(oldEmail, newPassword); status != http.StatusInternalServerError {
		t.Fatalf("native sign-in for a disabled directory account returned %d", status)
	}
	location, err := issuer.AuthorizationURL(t.Context(), uuid.NewString(), uuid.NewString(), oauth2.GenerateVerifier())
	if err != nil {
		t.Fatal(err)
	}
	handler, err := issuer.Handler()
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, location, nil)
	request.AddCookie(&http.Cookie{Name: session.BrowserCookieName(location), Value: replacementProof})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusFound || !strings.HasPrefix(response.Header().Get("Location"), "/auth/local/login?") {
		t.Fatal("native SSO accepted a session for a disabled directory account")
	}
	if _, err := service.Enable(ctx, authz.User(uuid.New()), created.ID); err != nil {
		t.Fatalf("UserService.Enable() error = %v", err)
	}
	if _, _, err := p.SessionBinding(ctx, nativeID, nil); !errors.Is(err, db.ErrSessionNotFound) {
		t.Fatalf("stale session lookup after re-enable = %v, want db.ErrSessionNotFound", err)
	}
	if id, _, _ := authenticate(oldEmail, newPassword); id == "" {
		t.Fatal("re-enabled directory account could not sign in")
	}
}

// Use the normal Dex HTTP flow and verified code exchange so persistence
// integration does not require an alternate production password verifier.
func nativePasswordAuthentication(t *testing.T, runtime *dex.Runtime, userID uuid.UUID) func(string, []byte) (string, string, int) {
	t.Helper()
	handler, err := runtime.Handler()
	if err != nil {
		t.Fatal(err)
	}
	return func(email string, password []byte) (string, string, int) {
		t.Helper()
		verifier, nonce := oauth2.GenerateVerifier(), uuid.NewString()
		location, err := runtime.AuthorizationURL(t.Context(), uuid.NewString(), nonce, verifier)
		if err != nil {
			t.Fatal(err)
		}
		authorization, err := url.Parse(location)
		if err != nil {
			t.Fatal("invalid native authorization location")
		}
		authorization.Path = "/auth/local"
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequestWithContext(t.Context(), http.MethodGet, authorization.String(), nil))
		if response.Code != http.StatusFound {
			t.Fatalf("native login initialization returned %d", response.Code)
		}
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, response.Header().Get("Location"), strings.NewReader(url.Values{"login": {email}, "password": {string(password)}}.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		response = httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusSeeOther {
			if response.Header().Get("Set-Cookie") != "" {
				t.Fatal("rejected password published a native session cookie")
			}
			return "", "", response.Code
		}
		cookies := response.Result().Cookies()
		for redirects := 0; redirects < 4; redirects++ {
			if response.Code != http.StatusSeeOther && response.Code != http.StatusFound {
				t.Fatalf("native login completion returned %d", response.Code)
			}
			next, err := url.Parse(response.Header().Get("Location"))
			if err != nil {
				t.Fatal("invalid native login redirect")
			}
			if next.Path == "/auth/callback" {
				login, err := runtime.Exchange(t.Context(), next.Query().Get("code"), verifier, nonce)
				if err != nil || login.Identity.AccountID != userID.String() || login.SessionID == "" {
					t.Fatal("native login did not produce the expected verified identity")
				}
				cookie, err := request.Cookie(session.BrowserCookieName(location))
				if err != nil {
					t.Fatal("native login did not publish session proof")
				}
				return login.SessionID, cookie.Value, http.StatusSeeOther
			}
			request = httptest.NewRequestWithContext(t.Context(), http.MethodGet, next.String(), nil)
			for _, cookie := range cookies {
				request.AddCookie(cookie)
			}
			response = httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			cookies = append(cookies, response.Result().Cookies()...)
		}
		t.Fatal("native login exceeded expected redirects")
		return "", "", 0
	}
}

type integrationUserRelationships struct{ identity.UserRelationships }
