package dex

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	dexstorage "github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/db"
)

type unavailableSessions struct{ dexstorage.Storage }

func (unavailableSessions) GetAuthSession(context.Context, string) (dexstorage.AuthSession, error) {
	return dexstorage.AuthSession{}, errors.New("private storage failure")
}

func TestNativeBrowserSessionLimits(t *testing.T) {
	issuer := newTestIssuer(t)
	ctx := t.Context()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := start
	manager := &issuer.currentIssuer().sessions
	manager.Now = func() time.Time { return now }
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://app.example.test/auth", nil)
	w := httptest.NewRecorder()
	if err := manager.CreateOrUpdateAuthSession(ctx, req, w, dexstorage.AuthRequest{
		ClientID: clientID, ConnectorID: "local", Claims: dexstorage.Claims{UserID: "owner"},
	}, false); err != nil {
		t.Fatal(err)
	}
	cookie := w.Result().Cookies()[0]
	req.AddCookie(cookie)
	id, secret, ok := manager.ParseCookie(req)
	if !ok {
		t.Fatal("missing native session proof")
	}
	manager.Storage = unavailableSessions{issuer.currentIssuer().store}
	if _, err := issuer.CurrentSession(ctx, cookie.Value, nil); !errors.Is(err, session.ErrOIDCProvider) {
		t.Fatalf("lookup outage reported as %v", err)
	}
	manager.Storage = issuer.currentIssuer().store
	// The deadline can pass between verifying a cookie and applying the update.
	expiresDuringCheck := func(deadline time.Time) {
		t.Helper()
		for _, activity := range []bool{false, true} {
			now = deadline.Add(-time.Nanosecond)
			_, err := issuer.CurrentSession(ctx, cookie.Value, func(session.AuthoritySession) (bool, error) {
				now = deadline
				return activity, nil
			})
			if !errors.Is(err, session.ErrSessionExpired) {
				t.Fatalf("accepted expiry during binding check (activity=%t): %v", activity, err)
			}
		}
	}
	expiresDuringCheck(manager.IdleExpiry(start))
	absolute := start.Add(manager.Config.AbsoluteLifetime)
	now = start.Add(30 * time.Minute)
	canceled, cancel := context.WithCancel(ctx)
	_, err := issuer.CurrentSession(canceled, cookie.Value, func(session.AuthoritySession) (bool, error) {
		cancel()
		return true, nil
	})
	if !errors.Is(err, session.ErrActivityUnavailable) {
		t.Fatal("accepted canceled activity")
	}
	passive, err := issuer.CurrentSession(ctx, cookie.Value, nil)
	if err != nil || !passive.IdleExpiresAt.Equal(manager.IdleExpiry(start)) {
		t.Fatal("rejected activity changed the idle deadline")
	}
	var last time.Time
	for ; now.Before(absolute); now = now.Add(30 * time.Minute) {
		current, err := issuer.CurrentSession(ctx, cookie.Value, func(verified session.AuthoritySession) (bool, error) {
			return verified.ID == id && verified.AccountID == "owner", nil
		})
		if err != nil || !current.IdleExpiresAt.Equal(manager.IdleExpiry(now)) || !current.AbsoluteExpiresAt.Equal(absolute) {
			t.Fatalf("unexpected native lifetime after %v: %v", now.Sub(start), err)
		}
		last = now
	}
	expiresDuringCheck(absolute)
	stored, err := manager.Storage.GetAuthSession(ctx, id)
	state := stored.ClientStates[clientID]
	if err != nil || stored.Secret != secret || !stored.LastActivity.Equal(last) || !stored.IdleExpiry.Equal(manager.IdleExpiry(last)) ||
		state == nil || !state.LastActivity.Equal(last) || !state.AuthenticatedAt.Equal(start) || !state.LastTokenIssuedAt.IsZero() {
		t.Fatal("activity changed proof, authentication or token issuance, or accepted expired input", err)
	}

	now = last.Add(time.Minute)
	// If another request replaced this proof while the binding was
	// being checked, the stale activity must not renew its successor.
	_, err = issuer.CurrentSession(ctx, cookie.Value, func(session.AuthoritySession) (bool, error) {
		return true, manager.Storage.UpdateAuthSession(ctx, id, func(current dexstorage.AuthSession) (dexstorage.AuthSession, error) {
			current.Secret = dexstorage.NewID()
			return current, nil
		})
	})
	if !errors.Is(err, session.ErrSessionExpired) {
		t.Fatalf("activity accepted a changed proof: %v", err)
	}
}

type stalledSessionStore struct {
	dexstorage.Storage
	entered chan struct{}
	release chan struct{}
}

func (s stalledSessionStore) GetAuthSession(context.Context, string) (dexstorage.AuthSession, error) {
	s.entered <- struct{}{}
	<-s.release
	return dexstorage.AuthSession{}, dexstorage.ErrNotFound
}

func TestCancelledSessionReadRetainsItsSlotUntilStorageReturns(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := stalledSessionStore{entered: make(chan struct{}, 2), release: make(chan struct{})}
		defer close(store.release)
		reads := make(chan struct{}, 1)
		for range 2 {
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() {
				probe := sessionValidationStorage{Storage: store, reads: reads}
				_, err := probe.GetAuthSession(ctx, "fixture")
				done <- err
			}()
			synctest.Wait()
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("read returned %v", err)
			}
		}
		if len(store.entered) != 1 {
			t.Fatalf("started %d simultaneous reads with one slot", len(store.entered))
		}
		store.release <- struct{}{}
		synctest.Wait()
		if len(reads) != 0 {
			t.Fatal("lookup did not release its slot when storage returned")
		}
	})
}

func TestRevokeIdentitySessionsMatchesTheProviderAccount(t *testing.T) {
	ctx := t.Context()
	store := memory.New(slog.Default())
	t.Cleanup(func() { _ = store.Close() })
	issuer := &Runtime{issuerURL: "https://app.example.test"}
	issuer.active.Store(&runningIssuer{store: store})
	userID := uuid.New()
	browsers := []struct {
		id, user, connector string
		deletedBy           string
	}{
		{"first-browser", userID.String(), "oidc", "federated"},
		{"second-browser", userID.String(), "oidc", "federated"},
		{"other-connector", userID.String(), "ldap", ""},
		{"other-user", "colleague", "oidc", ""},
		{"local-browser", userID.String(), "local", "local"},
		{"other-local-user", uuid.NewString(), "local", ""},
	}
	for _, browser := range browsers {
		native := dexstorage.AuthSession{ID: browser.id, UserID: browser.user, ConnectorID: browser.connector}
		if err := store.CreateAuthSession(ctx, native); err != nil {
			t.Fatal(err)
		}
	}
	key := claims.UpstreamKey(issuer.issuerURL, "oidc", userID.String())
	for _, phase := range []struct {
		name string
		user db.UserRecord
	}{
		{"federated", db.UserRecord{IdentityProvider: "oidc", UpstreamKey: key[:]}},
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
