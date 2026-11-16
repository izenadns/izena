//go:build integration

package identity_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/auth/dex"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/db/migrations"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/locking"
	"golang.org/x/oauth2"
)

type integrationSystemAuthorizer struct{}

type scheduledPasswordLocker struct {
	locking.Locker
	before func()
}

func (l scheduledPasswordLocker) Lock(ctx context.Context, fn func(context.Context) error) error {
	return l.Locker.Lock(ctx, func(lockContext context.Context) error {
		l.before()
		return fn(lockContext)
	})
}

type waitingPasswordLocker struct {
	locking.Locker
	waiting chan struct{}
}

func (l waitingPasswordLocker) Lock(ctx context.Context, fn func(context.Context) error) error {
	close(l.waiting)
	return l.Locker.Lock(ctx, fn)
}

func (integrationSystemAuthorizer) RequireGlobalAdministrator(context.Context, authz.Principal) error {
	return nil
}

type integrationUserRevoker struct{ *db.Pool }

func (r integrationUserRevoker) RevokeBrowserSessions(ctx context.Context, user db.UserRecord) error {
	return r.DeleteUserSessions(ctx, user.ID)
}

func (integrationUserRevoker) DeleteUserCredentials(context.Context, db.UserRecord) error {
	return identity.ErrUserProvisioning
}

func TestUserServiceUsesPostgreSQLAndDexStorage(t *testing.T) {
	ctx := context.Background()
	p, err := db.NewPool(integrationDatabaseURL(t), config.DatabaseConfig{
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
	if err := migrations.NewRunnerWithTimeout(p, 20*time.Second).Run(ctx); err != nil {
		t.Fatalf("migrations.Run() error = %v", err)
	}

	storage, err := dex.NewStorage(integrationDatabaseURL(t), 20*time.Second, slog.Default())
	if err != nil {
		t.Fatalf("dex.NewStorage() error = %v", err)
	}
	issuer, err := dex.NewRuntime(storage, p, "https://izena.example.test", slog.Default(), config.IdentityProvidersConfig{}, config.SessionConfig{IdleTimeout: time.Hour, AbsoluteTimeout: 12 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if err := issuer.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = issuer.Close(ctx) })
	passwords, err := dex.NewPasswordAdapter(storage, 12, 72)
	if err != nil {
		t.Fatalf("dex.NewPasswordAdapter() error = %v", err)
	}
	providers := issuer.EnabledProviders()
	directory, err := identity.NewDirectory(p, providers)
	if err != nil {
		t.Fatalf("identity.NewDirectory() error = %v", err)
	}
	mutationLocker, err := locking.NewPostgresLocker(p)
	if err != nil {
		t.Fatal(err)
	}
	service, err := identity.NewUserService(p, passwords, integrationSystemAuthorizer{}, integrationUserRelationships{}, integrationUserRevoker{p}, providers, mutationLocker)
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
		binding := identity.LocalIdentity{UserID: userID.String(), Email: email}
		t.Cleanup(func() {
			_ = passwords.Delete(ctx, binding)
			_ = p.DeleteUser(ctx, userID)
		})
		actor := authz.User(uuid.NewString())
		if _, err := service.Enable(t.Context(), actor, userID); !errors.Is(err, identity.ErrUserProvisioning) {
			t.Fatalf("Enable without password binding = %v, want provisioning error", err)
		}
		retained, err := p.UserByID(t.Context(), userID)
		if err != nil || retained.Status != "disabled" {
			t.Fatalf("user without password binding = %q, %v; want disabled", retained.Status, err)
		}
		if err := passwords.Create(t.Context(), binding, oldPassword); err != nil {
			t.Fatal(err)
		}
		active, err := service.Enable(t.Context(), actor, userID)
		if err != nil || active.Status != "active" {
			t.Fatalf("Enable with matching password binding = %q, %v; want active", active.Status, err)
		}
	})

	created, err := service.CreateWithProvider(ctx, authz.User(uuid.New().String()), oldEmail, "Integration user", "local", oldPassword)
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
	credentialRevoker, err := identity.NewCredentialRevoker(p, issuer)
	if err != nil {
		t.Fatal(err)
	}
	if !authenticate(oldEmail, oldPassword) {
		t.Fatal("created password was rejected by native Dex login")
	}

	updated, err := service.UpdateDisplayName(ctx, authz.User(uuid.New().String()), created.ID, "Updated profile")
	if err != nil || updated.DisplayName != "Updated profile" || updated.Email != oldEmail {
		t.Fatalf("display name update changed the login binding or failed: %v", err)
	}
	projected, err := directory.ResolveIdentity(ctx, claims.Identity{
		UserID: created.ID, Issuer: "https://izena.example.test/" + uniqueID.String(),
		Subject: "local-subject", ConnectorID: "local",
	})
	if err != nil || projected.DisplayName != updated.DisplayName || projected.Email != oldEmail {
		t.Fatalf("delayed callback undid a local profile change: %v", err)
	}
	if !authenticate(oldEmail, oldPassword) {
		t.Fatal("profile change invalidated the native Dex login")
	}

	// A browser request was authenticated before reset and is waiting to change
	// the password. It must revalidate its original session after winning the
	// same real PostgreSQL lock, rather than clearing the reset gate.
	staleHash := sha256.Sum256([]byte(uniqueID.String()))
	now := time.Now().UTC()
	generation, err := p.EnsureBrowserFlow(ctx, staleHash[:], now)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.CreateSessionForBrowserFlow(ctx, db.SessionRecord{TokenHash: staleHash[:], UserID: created.ID, CSRFSecret: make([]byte, 32), ExpiresAt: now.Add(2 * time.Hour), BrowserFlowHash: staleHash[:]}, generation); err != nil {
		t.Fatal(err)
	}
	waiting := make(chan struct{})
	change, err := identity.NewPasswordChangeService(p, passwords, waitingPasswordLocker{Locker: mutationLocker, waiting: waiting})
	if err != nil {
		t.Fatal(err)
	}
	changeResult := make(chan error, 1)
	resetLocker := scheduledPasswordLocker{Locker: mutationLocker, before: func() {
		go func() {
			changeResult <- change.Change(ctx, []byte("stale attacker replacement"), func(checkContext context.Context) (db.UserRecord, error) {
				_, user, err := p.SessionByTokenHash(checkContext, staleHash[:])
				return user, err
			})
		}()
		<-waiting
	}}
	service, err = identity.NewUserService(p, passwords, integrationSystemAuthorizer{}, integrationUserRelationships{}, credentialRevoker, []identity.Provider{{ID: "local", Kind: "local"}}, resetLocker)
	if err != nil {
		t.Fatal(err)
	}

	if err := service.ResetPassword(ctx, authz.User(uuid.New().String()), created.ID, newPassword); err != nil {
		t.Fatalf("UserService.ResetPassword() error = %v", err)
	}
	if err := <-changeResult; !errors.Is(err, db.ErrSessionNotFound) {
		t.Fatalf("stale password request after reset: %v", err)
	}
	unchanged, err := p.UserByID(ctx, created.ID)
	if err != nil || !unchanged.MustChangePassword {
		t.Fatal("stale request cleared the reset gate")
	}
	if authenticate(oldEmail, oldPassword) {
		t.Fatal("old password still authenticates after reset")
	}
	if !authenticate(oldEmail, newPassword) {
		t.Fatal("replacement password was rejected by native Dex login")
	}

	lifecycleService, err := identity.NewUserService(p, passwords, integrationSystemAuthorizer{}, integrationUserRelationships{}, credentialRevoker, []identity.Provider{{ID: "local", Kind: "local"}}, mutationLocker)
	if err != nil {
		t.Fatalf("identity.NewUserService() error = %v", err)
	}
	sessionTokenHash := sha256.Sum256([]byte("integration-stale-session"))
	sessionTime := time.Now().UTC()
	if err := p.CreateSessionForBrowserFlow(ctx, db.SessionRecord{
		TokenHash: sessionTokenHash[:], UserID: created.ID, CSRFSecret: []byte("integration-csrf-secret"),
		ExpiresAt:       sessionTime.Add(2 * time.Hour),
		BrowserFlowHash: staleHash[:],
	}, generation); err != nil {
		t.Fatalf("CreateSessionForBrowserFlow() error = %v", err)
	}
	if _, err := p.SetUserStatus(ctx, created.ID, "disabled", &sessionTime); err != nil {
		t.Fatalf("SetStatus(disabled) error = %v", err)
	}
	if _, err := lifecycleService.Enable(ctx, authz.User(uuid.New().String()), created.ID); err != nil {
		t.Fatalf("UserService.Enable() error = %v", err)
	}
	if _, _, err := p.SessionByTokenHash(ctx, sessionTokenHash[:]); !errors.Is(err, db.ErrSessionNotFound) {
		t.Fatalf("stale session lookup after re-enable = %v, want db.ErrSessionNotFound", err)
	}
}

// Use the normal Dex HTTP flow and verified code exchange so persistence
// integration does not require an alternate production password verifier.
func nativePasswordAuthentication(t *testing.T, runtime *dex.Runtime, userID uuid.UUID) func(string, []byte) bool {
	t.Helper()
	handler, err := runtime.Handler()
	if err != nil {
		t.Fatal(err)
	}
	oidc, err := runtime.OIDCClient()
	if err != nil {
		t.Fatal(err)
	}
	return func(email string, password []byte) bool {
		t.Helper()
		verifier, nonce := oauth2.GenerateVerifier(), uuid.NewString()
		location, err := oidc.AuthorizationURL(t.Context(), uuid.NewString(), nonce, verifier)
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
		if response.Code == http.StatusUnauthorized {
			return false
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
				login, err := oidc.Exchange(t.Context(), next.Query().Get("code"), verifier, nonce)
				if err != nil || login.Identity.UserID != userID || login.SessionID == "" {
					t.Fatal("native login did not produce the expected verified identity")
				}
				return true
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
		return false
	}
}

type integrationUserRelationships struct{ identity.UserRelationships }
