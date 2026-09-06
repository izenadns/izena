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
)

func TestRevokeIdentitySessionsMatchesTheProviderAccount(t *testing.T) {
	ctx := t.Context()
	issuer := newMemoryIssuer(t)
	if err := issuer.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = issuer.Close(ctx) })
	store, err := issuer.storage.storeBackend()
	if err != nil {
		t.Fatal(err)
	}
	userID := uuid.New()
	for _, native := range []dexstorage.AuthSession{
		{ID: "first-browser", UserID: userID.String(), ConnectorID: "corporate"},
		{ID: "second-browser", UserID: userID.String(), ConnectorID: "corporate"},
		{ID: "other-connector", UserID: userID.String(), ConnectorID: "directory"},
		{ID: "other-user", UserID: "colleague", ConnectorID: "corporate"},
		{ID: "local-browser", UserID: userID.String(), ConnectorID: "local"},
		{ID: "other-local-user", UserID: uuid.NewString(), ConnectorID: "local"},
	} {
		if err := store.CreateAuthSession(ctx, native); err != nil {
			t.Fatal(err)
		}
	}
	key := claims.UpstreamKey(issuer.IssuerURL(), "corporate", userID.String())
	for range 2 {
		if err := issuer.RevokeIdentitySessions(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"first-browser", "second-browser"} {
		if _, err := store.GetAuthSession(ctx, id); !errors.Is(err, dexstorage.ErrNotFound) {
			t.Fatalf("revoked session %q remains: %v", id, err)
		}
	}
	if _, err := store.GetAuthSession(ctx, "local-browser"); err != nil {
		t.Fatalf("federated revocation removed the local session: %v", err)
	}
	for range 2 {
		if err := issuer.RevokeLocalUserSessions(ctx, userID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.GetAuthSession(ctx, "local-browser"); !errors.Is(err, dexstorage.ErrNotFound) {
		t.Fatalf("revoked local session remains: %v", err)
	}
	for _, id := range []string{"other-connector", "other-user", "other-local-user"} {
		if _, err := store.GetAuthSession(ctx, id); err != nil {
			t.Fatalf("unrelated session %q was removed: %v", id, err)
		}
	}
}

func TestNativeBrowserSessionIDStaysWithItsIdentity(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	manager := &dexsession.Manager{
		Storage: memory.New(slog.Default()),
		Config:  &dexsession.Config{CookieName: session.DexCookieName, CookieEncryptionKey: make([]byte, 32), ValidIfNotUsedFor: time.Minute, AbsoluteLifetime: time.Hour},
		Now:     func() time.Time { return now }, Logger: slog.Default(),
	}
	authority := &browserSessionAuthority{manager: manager, locker: memoryLocker{}}
	signIn := func(cookie *http.Cookie, user, connector string) (*http.Cookie, session.AuthoritySession) {
		t.Helper()
		request := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://izena.example.test/auth", nil)
		if cookie != nil {
			request.AddCookie(cookie)
		}
		response := httptest.NewRecorder()
		if err := manager.CreateOrUpdateAuthSession(ctx, request, response, dexstorage.AuthRequest{
			ClientID: clientID, ConnectorID: connector, Claims: dexstorage.Claims{UserID: user},
		}, false); err != nil {
			t.Fatal(err)
		}
		cookies := response.Result().Cookies()
		if len(cookies) != 1 {
			t.Fatalf("issued %d session cookies, want one", len(cookies))
		}
		native, err := authority.current(ctx, cookies[0].Value, false)
		if err != nil {
			t.Fatal(err)
		}
		return cookies[0], native
	}
	firstCookie, first := signIn(nil, "first", "local")
	currentCookie, same := signIn(firstCookie, "first", "local")
	if same.ID != first.ID || same.Subject != first.Subject {
		t.Fatal("Dex changed the session binding for the same identity")
	}
	nextCookie, next := signIn(currentCookie, "second", "local")
	_, federated := signIn(nextCookie, "second", "oidc")
	if next.ID == first.ID || next.Subject == first.Subject || federated.ID == next.ID || federated.Subject == next.Subject {
		t.Fatal("Dex reused the session binding after the user or connector changed")
	}
	if _, err := authority.current(ctx, firstCookie.Value, false); !errors.Is(err, session.ErrSessionExpired) {
		t.Fatalf("superseded session remains valid: %v", err)
	}
}

func TestNativeBrowserSessionActivityAndMaximumLifetime(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := start
	manager := &dexsession.Manager{
		Storage: memory.New(slog.Default()),
		Config:  &dexsession.Config{CookieName: session.DexCookieName, CookieEncryptionKey: make([]byte, 32), ValidIfNotUsedFor: time.Minute, AbsoluteLifetime: 5 * time.Minute},
		Now:     func() time.Time { return now }, Logger: slog.Default(),
	}
	native := dexstorage.AuthSession{
		ID: dexstorage.NewID(), Secret: dexstorage.NewID(), UserID: "user", ConnectorID: "local",
		ClientStates: map[string]*dexstorage.ClientAuthState{clientID: {AuthenticatedAt: start, LastActivity: start}},
		CreatedAt:    start, LastActivity: start, IdleExpiry: start.Add(time.Minute), AbsoluteExpiry: start.Add(5 * time.Minute),
	}
	if err := manager.Storage.CreateAuthSession(t.Context(), native); err != nil {
		t.Fatal(err)
	}
	writer := httptest.NewRecorder()
	manager.SetCookie(writer, native.ID, native.Secret, false)
	proof := writer.Result().Cookies()[0].Value
	authority := &browserSessionAuthority{manager: manager, locker: memoryLocker{}}
	now = start.Add(40 * time.Second)
	passive, err := authority.current(t.Context(), proof, false)
	if err != nil || !passive.IdleExpiresAt.Equal(native.IdleExpiry) {
		t.Fatal("a passive check extended or rejected the native session", err)
	}
	active, err := authority.current(t.Context(), proof, true)
	if err != nil || !active.IdleExpiresAt.Equal(now.Add(time.Minute)) {
		t.Fatal("activity did not extend the native idle deadline", err)
	}
	if !active.AbsoluteExpiresAt.Equal(native.AbsoluteExpiry) {
		t.Fatal("activity moved the absolute deadline")
	}
	for elapsed := 80 * time.Second; elapsed < 5*time.Minute; elapsed += 40 * time.Second {
		now = start.Add(elapsed)
		if _, err := authority.current(t.Context(), proof, true); err != nil {
			t.Fatal("active browsing lost its native session", err)
		}
	}
	now = native.AbsoluteExpiry
	if _, err := authority.current(t.Context(), proof, true); !errors.Is(err, session.ErrSessionExpired) {
		t.Fatal("activity revived an absolutely expired session", err)
	}
}

func TestNativeBrowserSessionPassiveChecksDoNotPreventIdleExpiry(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := start
	manager := &dexsession.Manager{Storage: memory.New(slog.Default()), Config: &dexsession.Config{CookieName: session.DexCookieName, CookieEncryptionKey: make([]byte, 32), ValidIfNotUsedFor: time.Minute}, Now: func() time.Time { return now }, Logger: slog.Default()}
	native := dexstorage.AuthSession{ID: dexstorage.NewID(), Secret: dexstorage.NewID(), UserID: "user", ConnectorID: "local", ClientStates: map[string]*dexstorage.ClientAuthState{clientID: {}}, CreatedAt: start, LastActivity: start, IdleExpiry: start.Add(time.Minute), AbsoluteExpiry: start.Add(time.Hour)}
	if err := manager.Storage.CreateAuthSession(t.Context(), native); err != nil {
		t.Fatal(err)
	}
	writer := httptest.NewRecorder()
	manager.SetCookie(writer, native.ID, native.Secret, false)
	proof := writer.Result().Cookies()[0].Value
	authority := &browserSessionAuthority{manager: manager, locker: memoryLocker{}}
	for _, offset := range []time.Duration{20, 40} {
		now = start.Add(offset * time.Second)
		if _, err := authority.current(t.Context(), proof, false); err != nil {
			t.Fatal(err)
		}
	}
	now = native.IdleExpiry
	for _, active := range []bool{false, true} {
		if _, err := authority.current(t.Context(), proof, active); !errors.Is(err, session.ErrSessionExpired) {
			t.Fatal("idle expiry was bypassed", err)
		}
	}
	stored, err := manager.Storage.GetAuthSession(t.Context(), native.ID)
	if err != nil || !stored.IdleExpiry.Equal(native.IdleExpiry) {
		t.Fatal("an expired session was extended", err)
	}
	if _, err := authority.current(t.Context(), proof+"tampered", true); !errors.Is(err, session.ErrSessionExpired) {
		t.Fatal("a forged native cookie was accepted", err)
	}
}
