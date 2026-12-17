package dex

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	dexsession "github.com/dexidp/dex/server/session"
	dexstorage "github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/db"
)

func TestRevokeIdentitySessionsMatchesTheProviderAccount(t *testing.T) {
	ctx := t.Context()
	store := memory.New(slog.Default())
	t.Cleanup(func() { _ = store.Close() })
	issuer := &Runtime{issuerURL: "https://izena.example.test"}
	issuer.active.Store(&runningIssuer{store: store})
	userID := uuid.New()
	browsers := []struct {
		id, user, connector string
		deletedBy           string
	}{
		{"first-browser", userID.String(), "corporate", "federated"},
		{"second-browser", userID.String(), "corporate", "federated"},
		{"other-connector", userID.String(), "directory", ""},
		{"other-user", "colleague", "corporate", ""},
		{"local-browser", userID.String(), "local", "local"},
		{"other-local-user", uuid.NewString(), "local", ""},
	}
	for _, browser := range browsers {
		native := dexstorage.AuthSession{ID: browser.id, UserID: browser.user, ConnectorID: browser.connector}
		if err := store.CreateAuthSession(ctx, native); err != nil {
			t.Fatal(err)
		}
	}
	key := claims.UpstreamKey(issuer.issuerURL, "corporate", userID.String())
	for _, phase := range []struct {
		name string
		user db.UserRecord
	}{
		{"federated", db.UserRecord{IdentityProvider: "corporate", UpstreamKey: key[:]}},
		{"local", db.UserRecord{IdentityProvider: "local", ID: userID}},
	} {
		for range 2 {
			if err := issuer.RevokeIdentitySessions(ctx, phase.user); err != nil {
				t.Fatal(err)
			}
		}
		for _, browser := range browsers {
			_, err := store.GetAuthSession(ctx, browser.id)
			deleted := browser.deletedBy == "federated" || browser.deletedBy == phase.name
			if deleted && !errors.Is(err, dexstorage.ErrNotFound) || !deleted && err != nil {
				t.Fatalf("%s revocation, browser %q: want deleted=%t, lookup returned %v", phase.name, browser.id, deleted, err)
			}
		}
	}
}

func TestNativeBrowserSessionLimits(t *testing.T) {
	for _, scenario := range []struct {
		name     string
		activity bool
		expires  time.Duration
	}{
		{name: "passive checks leave the idle deadline", expires: time.Minute},
		{name: "activity extends idle but not absolute lifetime", activity: true, expires: 2 * time.Minute},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			ctx := t.Context()
			start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			now := start
			manager := &dexsession.Manager{
				Storage: memory.New(slog.Default()),
				Config:  &dexsession.Config{CookieName: session.BrowserCookieName("https://izena.example.test"), CookieEncryptionKey: make([]byte, 32), ValidIfNotUsedFor: time.Minute, AbsoluteLifetime: 2 * time.Minute},
				Now:     func() time.Time { return now }, Logger: slog.Default(),
			}
			request := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://izena.example.test/auth", nil)
			response := httptest.NewRecorder()
			if err := manager.CreateOrUpdateAuthSession(ctx, request, response, dexstorage.AuthRequest{
				ClientID: clientID, ConnectorID: "local", Claims: dexstorage.Claims{UserID: "user"},
			}, false); err != nil {
				t.Fatal(err)
			}
			cookie := response.Result().Cookies()[0]
			request.AddCookie(cookie)
			id, _, ok := manager.ParseCookie(request)
			if !ok {
				t.Fatal("missing native session proof")
			}
			issuer := &Runtime{application: memoryLocker{}}
			issuer.active.Store(&runningIssuer{sessionManager: manager})
			expectedIdle := start.Add(time.Minute)
			now = start.Add(20 * time.Second)
			if _, err := issuer.CurrentSession(ctx, cookie.Value, func(string) (bool, error) {
				return false, session.ErrUnauthenticated
			}); !errors.Is(err, session.ErrUnauthenticated) {
				t.Fatal("validation ignored the binding rejection", err)
			}
			for elapsed := 40 * time.Second; elapsed < scenario.expires; elapsed += 40 * time.Second {
				now = start.Add(elapsed)
				if scenario.activity {
					expectedIdle = now.Add(time.Minute)
				}
				current, err := issuer.CurrentSession(ctx, cookie.Value, func(id string) (bool, error) {
					return scenario.activity, nil
				})
				if err != nil || !current.IdleExpiresAt.Equal(expectedIdle) || !current.AbsoluteExpiresAt.Equal(start.Add(2*time.Minute)) {
					t.Fatalf("unexpected native deadline after %v: %+v (%v)", elapsed, current, err)
				}
			}
			for _, activity := range []bool{true, false} {
				now = start.Add(scenario.expires - time.Nanosecond)
				if _, err := issuer.CurrentSession(ctx, cookie.Value, func(string) (bool, error) {
					now = start.Add(scenario.expires)
					return activity, nil
				}); !errors.Is(err, session.ErrSessionExpired) {
					t.Fatalf("session expired during validation with activity=%t: %v", activity, err)
				}
				if _, err := issuer.CurrentSession(ctx, cookie.Value, func(string) (bool, error) { return activity, nil }); !errors.Is(err, session.ErrSessionExpired) {
					t.Fatalf("expiry was bypassed with activity=%t: %v", activity, err)
				}
			}
			stored, err := manager.Storage.GetAuthSession(ctx, id)
			state := stored.ClientStates[clientID]
			if err != nil || !stored.IdleExpiry.Equal(expectedIdle) || state == nil || !state.LastTokenIssuedAt.IsZero() {
				t.Fatal("the expired request changed the session, or activity recorded a token issuance", err)
			}
		})
	}
}
