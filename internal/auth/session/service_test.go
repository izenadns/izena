package session

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/db"
	"golang.org/x/oauth2"
)

const testBrowserFlow = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

type fakeOIDC struct {
	nonce           string
	verifier        string
	identity        claims.Identity
	validationError error
	native          AuthoritySession
	ended           bool
}

func (f *fakeOIDC) AuthorizationURL(_ context.Context, state, nonce, verifier string) (string, error) {
	f.nonce, f.verifier = nonce, verifier
	return "https://dex.example.test/auth?state=" + url.QueryEscape(state), nil
}

func (f *fakeOIDC) Exchange(_ context.Context, _, verifier, nonce string) (OIDCLogin, error) {
	if nonce != f.nonce || verifier != f.verifier {
		return OIDCLogin{}, errors.New("login proof mismatch")
	}
	if f.ended {
		f.validationError = nil
		f.native = AuthoritySession{}
		f.ended = false
	}
	return OIDCLogin{Identity: f.identity, SessionID: "native-session"}, nil
}

func (f *fakeOIDC) CurrentSession(_ context.Context, proof string, bind func(string) (bool, error)) (AuthoritySession, error) {
	if f.validationError != nil {
		return AuthoritySession{}, f.validationError
	}
	if proof != "native-session-proof" {
		return AuthoritySession{}, ErrSessionExpired
	}
	if f.native.ID == "" {
		now := time.Now().UTC()
		f.native = AuthoritySession{ID: "native-session", Provider: f.identity.Provider, AccountID: f.identity.AccountID,
			IdleExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(12 * time.Hour)}
	}
	if bind != nil {
		if _, err := bind(f.native.ID); err != nil {
			return AuthoritySession{}, err
		}
	}
	return f.native, nil
}
func (f *fakeOIDC) RevokeBrowserSession(_ context.Context, id string) error {
	if id != f.native.ID {
		return ErrUnauthenticated
	}
	f.validationError = ErrSessionExpired
	f.ended = true
	return nil
}

type fakeStore struct {
	states   map[string]db.LoginStateRecord
	sessions map[string]db.SessionRecord
	user     db.UserRecord
	err      error
}

func (f *fakeStore) CreateLoginState(_ context.Context, value db.LoginStateRecord) error {
	f.states[string(value.StateHash)] = value
	return nil
}

func (f *fakeStore) ConsumeLoginState(_ context.Context, hash, flowHash []byte, now time.Time) (string, error) {
	value, ok := f.states[string(hash)]
	if !ok || !value.ExpiresAt.After(now) || !bytes.Equal(value.BrowserFlowHash, flowHash) {
		return "", db.ErrLoginStateNotFound
	}
	delete(f.states, string(hash))
	return value.ReturnPath, nil
}

func (f *fakeStore) CreateSession(_ context.Context, value db.SessionRecord) error {
	value.CSRFSecret = bytes.Clone(value.CSRFSecret)
	f.sessions[value.DexSessionID] = value
	return nil
}

func (f *fakeStore) LogoutBrowserFlow(_ context.Context, flowHash []byte) error {
	for key, value := range f.states {
		if bytes.Equal(value.BrowserFlowHash, flowHash) {
			delete(f.states, key)
		}
	}
	for key, value := range f.sessions {
		if bytes.Equal(value.BrowserFlowHash, flowHash) {
			delete(f.sessions, key)
		}
	}
	return nil
}

func (f *fakeStore) SessionBinding(_ context.Context, id string, flowHash []byte) (db.SessionBinding, db.UserRecord, error) {
	if f.err != nil {
		return db.SessionBinding{}, db.UserRecord{}, f.err
	}
	value, ok := f.sessions[id]
	if !ok && flowHash != nil {
		for _, candidate := range f.sessions {
			if bytes.Equal(candidate.BrowserFlowHash, flowHash) {
				value, ok = candidate, true
				break
			}
		}
	}
	if !ok || f.user.Status != "active" {
		return db.SessionBinding{}, db.UserRecord{}, db.ErrSessionNotFound
	}
	return db.SessionBinding{CSRFSecret: value.CSRFSecret, DexSessionID: value.DexSessionID, BrowserFlowHash: value.BrowserFlowHash}, f.user, nil
}

func (f *fakeStore) ResolveIdentity(context.Context, claims.Identity) (db.UserRecord, error) {
	return f.user, nil
}

func newTestService(t *testing.T, oidc *fakeOIDC) (*Service, *fakeStore) {
	t.Helper()
	userID := uuid.New()
	if oidc.identity.Provider == "" {
		oidc.identity.Provider = "local"
		oidc.identity.Issuer = "https://dex.example.test/auth"
		oidc.identity.AccountID = cmp.Or(oidc.identity.AccountID, userID.String())
		userID = uuid.MustParse(oidc.identity.AccountID)
	}
	store := &fakeStore{
		states:   map[string]db.LoginStateRecord{},
		sessions: map[string]db.SessionRecord{},
		user:     db.UserRecord{ID: userID, Email: "admin@example.test", DisplayName: "Admin", Status: "active"},
	}
	service, err := NewService(store, store, oidc, Config{AdmissionLocker: &fakeAdmissionLocker{}, LoginStateTimeout: time.Minute, CookieName: "izena_session"})
	if err != nil {
		t.Fatal(err)
	}
	return service, store
}

func beginTestLogin(t *testing.T, service *Service, returnPath string) string {
	t.Helper()
	location, err := service.BeginLogin(t.Context(), testBrowserFlow, returnPath)
	if err != nil {
		t.Fatal(err)
	}
	authorization, err := url.Parse(location)
	if err != nil || authorization.Query().Get("state") == "" {
		t.Fatal("authorization URL did not contain OAuth state")
	}
	return authorization.Query().Get("state")
}

func signIn(t *testing.T, service *Service) {
	t.Helper()
	state := beginTestLogin(t, service, "/")
	if _, err := service.CompleteLogin(t.Context(), state, "code", testBrowserFlow, "native-session-proof"); err != nil {
		t.Fatal(err)
	}
}

func TestCompleteLoginUsesProjectedFederatedIdentity(t *testing.T) {
	oidc := &fakeOIDC{identity: claims.Identity{Issuer: "https://izena.example/auth", Provider: "oidc", AccountID: "not-a-uuid"}}
	service, store := newTestService(t, oidc)
	signIn(t, service)
	stored := store.sessions[oidc.native.ID]
	if stored.UserID != store.user.ID {
		t.Fatal("session did not use the projected principal")
	}
	if len(store.sessions) != 1 {
		t.Fatal("expected exactly one session")
	}
}

func TestCompleteLoginRequiresTheSameConnectorAccount(t *testing.T) {
	for _, native := range []AuthoritySession{
		{ID: "another-session", Provider: "oidc", AccountID: "account"},
		{ID: "native-session", Provider: "ldap", AccountID: "account"},
		{ID: "native-session", Provider: "oidc", AccountID: "other-account"},
	} {
		authority := &fakeOIDC{
			identity: claims.Identity{Provider: "oidc", AccountID: "account"},
			native:   native,
		}
		service, store := newTestService(t, authority)
		state := beginTestLogin(t, service, "/")
		if _, err := service.CompleteLogin(t.Context(), state, "code", testBrowserFlow, "native-session-proof"); !errors.Is(err, ErrUnauthenticated) || len(store.sessions) != 0 {
			t.Fatalf("callback bound a different connector account: %v", err)
		}
	}
}

func TestBeginLoginRejectsExternalReturnPath(t *testing.T) {
	service, _ := newTestService(t, &fakeOIDC{})
	if _, err := service.BeginLogin(context.Background(), testBrowserFlow, "https://evil.example/"); !errors.Is(err, ErrInvalidReturnPath) {
		t.Fatalf("BeginLogin() error = %v, want ErrInvalidReturnPath", err)
	}
}

func TestValidateReturnPathRejectsBrowserExternalBackslash(t *testing.T) {
	for _, value := range []string{`/\evil.example`, `/%5cevil.example`} {
		if _, err := ValidateReturnPath(value); !errors.Is(err, ErrInvalidReturnPath) {
			t.Errorf("ValidateReturnPath(%q) error = %v, want ErrInvalidReturnPath", value, err)
		}
	}
}

func TestValidateReturnPathPreservesLocalRouteState(t *testing.T) {
	for value, want := range map[string]string{
		"/session/ended?reason=signed_out":      "/",
		"/session/password-change?redirect=%2F": "/",
		"/auth/login?return_to=%2Fdns":          "/",
		"/%61uth/login":                         "/",
		"/%73ession/ended":                      "/",
		"/session":                              "/",
		"/auth":                                 "/",
		"/zones/../session/ended":               "/",
		"/zones/%2e%2e/session/password-change": "/",
		"/zones/../auth/login":                  "/",
		"/sessions":                             "/sessions",
		"/zones?tab=records":                    "/zones?tab=records",
		"/zones/example.com.#rrset":             "/zones/example.com.#rrset",
		"/zones/example.com.#rrset%20details":   "/zones/example.com.#rrset%20details",
	} {
		got, err := ValidateReturnPath(value)
		if err != nil {
			t.Fatalf("ValidateReturnPath(%q) error = %v", value, err)
		}
		if got != want {
			t.Fatalf("ValidateReturnPath(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestLoginStateBindsPKCEToTheBrowserAndIsConsumedOnce(t *testing.T) {
	oidc := &fakeOIDC{identity: claims.Identity{}}
	service, store := newTestService(t, oidc)
	previousState := beginTestLogin(t, service, "/")
	previousVerifier := oidc.verifier
	state := beginTestLogin(t, service, "/zones")
	stateHash := sha256.Sum256([]byte(state))
	challenge := sha256.Sum256([]byte(oidc.verifier))
	if _, stored := store.states[string(stateHash[:])]; !stored || state == previousState || oidc.verifier == previousVerifier ||
		len(oidc.verifier) != base64.RawURLEncoding.EncodedLen(32) || state == oidc.verifier || state == base64.RawURLEncoding.EncodeToString(challenge[:]) {
		t.Fatal("each authorization attempt must have its own OAuth state and PKCE verifier")
	}
	result, err := service.CompleteLogin(t.Context(), state, "authorization-code", testBrowserFlow, "native-session-proof")
	if err != nil {
		t.Fatal(err)
	}
	if result.ReturnPath != "/zones" || len(store.sessions) != 1 {
		t.Fatal("login did not issue a session at the requested return path")
	}
	if _, err := service.CompleteLogin(t.Context(), state, "authorization-code", testBrowserFlow, "native-session-proof"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("replay error = %v, want ErrInvalidState", err)
	}
}

func TestCurrentRejectsExpiredAndLogoutRevokes(t *testing.T) {
	oidc := &fakeOIDC{identity: claims.Identity{}}
	service, store := newTestService(t, oidc)
	if _, err := service.Current(t.Context(), "native-session-proof", ""); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("native session without callback binding was accepted: %v", err)
	}
	signIn(t, service)
	principal, err := service.Current(t.Context(), "native-session-proof", "")
	if err != nil {
		t.Fatal(err)
	}
	if principal.User.ID != store.user.ID || principal.CSRFToken == "" || len(store.sessions) != 1 {
		t.Fatal("the browser binding did not return its user and CSRF token")
	}
	if !CheckCSRF(principal, principal.CSRFToken) || CheckCSRF(principal, "wrong") {
		t.Fatal("CSRF comparison did not enforce the session secret")
	}
	if _, err := service.Logout(t.Context(), "native-session-proof", testBrowserFlow, "bad csrf"); !errors.Is(err, ErrCSRF) {
		t.Fatalf("active flow did not report invalid CSRF: %v", err)
	}
	if _, err := service.Logout(t.Context(), "", oauth2.GenerateVerifier(), principal.CSRFToken); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("logout accepted a different browser flow: %v", err)
	}
	if _, err := service.Logout(t.Context(), "native-session-proof", "", principal.CSRFToken); err != nil {
		t.Fatal(err)
	}
	if !oidc.ended {
		t.Fatal("logout did not revoke the verified native session")
	}
	if _, err := service.Current(t.Context(), "native-session-proof", ""); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("Current() after logout = %v, want ErrSessionExpired", err)
	}
}

func TestLogoutRejectsPendingLoginAndAllowsANewLogin(t *testing.T) {
	service, _ := newTestService(t, &fakeOIDC{})
	signIn(t, service)
	principal, err := service.Current(t.Context(), "native-session-proof", "")
	if err != nil {
		t.Fatal(err)
	}

	pendingState := beginTestLogin(t, service, "/")
	locker := &fakeAdmissionLocker{}
	locker.before = func() {
		locker.before = nil
		if _, err := service.Logout(t.Context(), "", testBrowserFlow, principal.CSRFToken); err != nil {
			t.Fatal(err)
		}
	}
	service.cfg.AdmissionLocker = locker
	if _, err := service.CompleteLogin(t.Context(), pendingState, "code", testBrowserFlow, "native-session-proof"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("callback started before logout = %v, want ErrInvalidState", err)
	}

	nextState := beginTestLogin(t, service, "/")
	if _, err := service.CompleteLogin(t.Context(), nextState, "code", testBrowserFlow, "native-session-proof"); err != nil {
		t.Fatalf("login started after logout = %v", err)
	}
}

func TestCompleteLoginRequiresBrowserBinding(t *testing.T) {
	oidc := &fakeOIDC{identity: claims.Identity{AccountID: uuid.NewString()}}
	service, store := newTestService(t, oidc)
	state := beginTestLogin(t, service, "/")
	if _, err := service.CompleteLogin(t.Context(), state, "code", oauth2.GenerateVerifier(), "native-session-proof"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("CompleteLogin() with a different browser flow = %v, want ErrInvalidState", err)
	}
	if len(store.states) != 1 {
		t.Fatal("invalid browser flow consumed login state")
	}
	if _, err := service.CompleteLogin(t.Context(), state, "code", testBrowserFlow, "native-session-proof"); err != nil {
		t.Fatalf("CompleteLogin() with the original binding = %v", err)
	}
}

// The hook models a competing mutation that wins the lock first.
type fakeAdmissionLocker struct{ before func() }

func (l *fakeAdmissionLocker) Lock(ctx context.Context, fn func(context.Context) error) error {
	if l.before != nil {
		l.before()
	}
	return fn(ctx)
}

func TestCompleteLoginRejectsAuthorityRevokedBeforeAdmission(t *testing.T) {
	id := uuid.New()
	oidc := &fakeOIDC{identity: claims.Identity{AccountID: id.String()}}
	service, store := newTestService(t, oidc)
	service.cfg.AdmissionLocker = &fakeAdmissionLocker{before: func() { oidc.validationError = errors.New("native session revoked by reset") }}
	state := beginTestLogin(t, service, "/")
	if _, err := service.CompleteLogin(t.Context(), state, "code", testBrowserFlow, "native-session-proof"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("revoked callback admitted: %v", err)
	}
	if len(store.sessions) != 0 {
		t.Fatal("stale callback published an application session")
	}
}

func TestRevalidateRejectsOriginalSessionAfterRevocation(t *testing.T) {
	id := uuid.New()
	oidc := &fakeOIDC{identity: claims.Identity{AccountID: id.String()}}
	service, store := newTestService(t, oidc)
	signIn(t, service)
	principal, err := service.Current(t.Context(), "native-session-proof", "")
	if err != nil {
		t.Fatal(err)
	}
	store.user.Email = "updated@example.test"
	read := WithBrowserSession(t.Context(), principal)
	if err := service.CheckBrowser(read, principal.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := VerifiedBrowserUser(read, true); ok {
		t.Fatal("passive read obtained a mutation proof")
	}
	if err := service.CheckBrowser(read, uuid.New()); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("passive read switched principals")
	}
	if current, err := service.Revalidate(t.Context(), principal); err != nil || current.User.ID != principal.User.ID || current.User.Email != store.user.Email {
		t.Fatalf("Revalidate() = %v, %v; want the current bound user", current.User.Email, err)
	}
	if _, err := service.Logout(t.Context(), "native-session-proof", testBrowserFlow, principal.CSRFToken); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Revalidate(t.Context(), principal); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("revoked original session still valid: %v", err)
	}
	if err := service.CheckBrowser(read, principal.User.ID); !errors.Is(err, ErrSessionExpired) {
		t.Fatal("passive read survived logout")
	}
}
