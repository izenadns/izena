package session

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/auth/claims"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/secrets"
)

const testBrowserFlow = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

type fakeOIDC struct {
	state, nonce    string
	identity        claims.Identity
	validationCalls int
	validationError error
	now             func() time.Time
	native          AuthoritySession
	ended           bool
}

func (f *fakeOIDC) AuthorizationURL(_ context.Context, state, nonce, _ string) (string, error) {
	f.state, f.nonce = state, nonce
	return "https://dex.example.test/auth?state=" + url.QueryEscape(state), nil
}

func (f *fakeOIDC) Exchange(_ context.Context, _, _, nonce string) (OIDCLogin, error) {
	if nonce != f.nonce {
		return OIDCLogin{}, errors.New("nonce mismatch")
	}
	if f.ended {
		f.validationError = nil
		f.native = AuthoritySession{}
		f.ended = false
	}
	identity := f.identity
	if identity.ConnectorID == "local" && identity.UserID != uuid.Nil {
		identity.Issuer = "https://dex.example.test/auth"
		identity.Subject = "local-subject:" + identity.UserID.String()
	}
	return OIDCLogin{Identity: identity, SessionID: "native-session"}, nil
}

func (f *fakeOIDC) CurrentSession(_ context.Context, proof string, activity bool) (AuthoritySession, error) {
	f.validationCalls++
	if f.validationError != nil {
		return AuthoritySession{}, f.validationError
	}
	if proof != "native-session-proof" {
		return AuthoritySession{}, ErrSessionExpired
	}
	if f.native.ID == "" {
		subject := f.identity.Subject
		if f.identity.ConnectorID == "local" && f.identity.UserID != uuid.Nil {
			subject = "local-subject:" + f.identity.UserID.String()
		}
		f.native = AuthoritySession{ID: "native-session", Subject: subject, IdleExpiresAt: f.now().Add(time.Hour), AbsoluteExpiresAt: f.now().Add(12 * time.Hour)}
	}
	if !f.native.IdleExpiresAt.After(f.now()) || !f.native.AbsoluteExpiresAt.After(f.now()) {
		return AuthoritySession{}, ErrSessionExpired
	}
	if activity {
		f.native.IdleExpiresAt = f.now().Add(time.Hour)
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

type fakeStates struct {
	values     map[string]db.LoginStateRecord
	generation int64
}

func (f *fakeStates) EnsureBrowserFlow(context.Context, []byte, time.Time) (int64, error) {
	return f.generation, nil
}

func (f *fakeStates) CreateLoginState(_ context.Context, value db.LoginStateRecord) error {
	f.values[string(value.StateHash)] = value
	return nil
}

func (f *fakeStates) ConsumeLoginState(_ context.Context, hash, bindingHash, flowHash []byte, now time.Time) (db.PendingLogin, error) {
	value, ok := f.values[string(hash)]
	if !ok || !value.ExpiresAt.After(now) || !bytes.Equal(value.BindingHash, bindingHash) || !bytes.Equal(value.BrowserFlowHash, flowHash) {
		return db.PendingLogin{}, db.ErrLoginStateNotFound
	}
	delete(f.values, string(hash))
	return db.PendingLogin{
		Nonce: value.Nonce, PKCEVerifierCiphertext: value.PKCEVerifierCiphertext,
		PKCEVerifierNonce: value.PKCEVerifierNonce, ReturnPath: value.ReturnPath,
		FlowGeneration: value.FlowGeneration,
	}, nil
}

type fakeSessions struct {
	user   db.UserRecord
	err    error
	values map[string]db.SessionRecord
	states *fakeStates
}

func (f *fakeSessions) CreateSessionForBrowserFlow(_ context.Context, value db.SessionRecord, generation int64) error {
	if f.states == nil || generation != f.states.generation {
		return db.ErrBrowserFlowChanged
	}
	f.values[string(value.TokenHash)] = value
	return nil
}

func (f *fakeSessions) LogoutBrowserFlow(_ context.Context, flowHash []byte, _ time.Time) error {
	if f.states != nil {
		f.states.generation++
	}
	for key, value := range f.values {
		if string(value.BrowserFlowHash) == string(flowHash) {
			delete(f.values, key)
		}
	}
	return nil
}

func (f *fakeSessions) SessionByTokenHash(_ context.Context, hash []byte) (db.SessionBinding, db.UserRecord, error) {
	if f.err != nil {
		return db.SessionBinding{}, db.UserRecord{}, f.err
	}
	value, ok := f.values[string(hash)]
	if !ok || f.user.Status != "active" {
		return db.SessionBinding{}, db.UserRecord{}, db.ErrSessionNotFound
	}
	return db.SessionBinding{CSRFSecret: value.CSRFSecret, DexSessionID: value.DexSessionID, BrowserFlowHash: value.BrowserFlowHash}, f.user, nil
}

type fakeUsers struct {
	user db.UserRecord
}

func setTestUser(service *Service, user db.UserRecord) {
	service.users = fakeUsers{user: user}
	service.sessions.(*fakeSessions).user = user
}

func (f fakeUsers) ResolveIdentity(context.Context, claims.Identity) (db.UserRecord, error) {
	return f.user, nil
}

func newTestService(t *testing.T, oidc *fakeOIDC) (*Service, *fakeStates, *fakeSessions) {
	t.Helper()
	key, err := secrets.NewMasterKey([]byte(strings.Repeat("k", secrets.MasterKeySize)))
	if err != nil {
		t.Fatal(err)
	}
	states := &fakeStates{values: map[string]db.LoginStateRecord{}}
	sessions := &fakeSessions{values: map[string]db.SessionRecord{}, states: states}
	user := db.UserRecord{ID: uuid.New(), Email: "admin@example.test", DisplayName: "Admin", Status: "active"}
	sessions.user = user
	if oidc.identity.ConnectorID == "" {
		oidc.identity.ConnectorID = "local"
	}
	service, err := NewService(states, sessions, fakeUsers{user: user}, key, oidc, Config{AdmissionLocker: &fakeAdmissionLocker{}, Authority: oidc, LoginStateTimeout: time.Minute, CookieName: "izena_session"})
	if err != nil {
		t.Fatal(err)
	}
	service.clock = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	oidc.now = func() time.Time { return service.now() }
	return service, states, sessions
}

func TestCompleteLoginCannotResolveExternalClaimsAsALocalUUID(t *testing.T) {
	userID := uuid.New()
	oidc := &fakeOIDC{identity: claims.Identity{UserID: userID, ConnectorID: "corporate", ProviderKind: "oidc", UpstreamID: userID.String()}}
	service, _, sessions := newTestService(t, oidc)
	setTestUser(service, db.UserRecord{ID: userID, Status: "active"})
	start, err := service.BeginLogin(t.Context(), testBrowserFlow, "/")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CompleteLogin(t.Context(), oidc.state, "code", start.Binding, testBrowserFlow, "native-session-proof"); !errors.Is(err, ErrLoginFailed) {
		t.Fatal("external connector claims reached the local UUID resolver")
	}
	if len(sessions.values) != 0 {
		t.Fatal("a cross-provider identity collision created a session")
	}
}

func TestCompleteLoginUsesProjectedFederatedIdentity(t *testing.T) {
	oidc := &fakeOIDC{identity: claims.Identity{Issuer: "https://izena.example/auth", Subject: "opaque-dex-subject", ConnectorID: "corporate", ProviderKind: "oidc", UpstreamID: "not-a-uuid"}}
	service, _, sessions := newTestService(t, oidc)
	projectedID := uuid.New()
	setTestUser(service, db.UserRecord{ID: projectedID, Status: "active"})
	start, err := service.BeginLogin(t.Context(), testBrowserFlow, "/")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CompleteLogin(t.Context(), oidc.state, "code", start.Binding, testBrowserFlow, "native-session-proof"); err != nil {
		t.Fatalf("verified federated identity could not create a session: %v", err)
	}
	for _, stored := range sessions.values {
		if stored.UserID != projectedID {
			t.Fatal("session did not use the projected principal")
		}
	}
	if len(sessions.values) != 1 {
		t.Fatal("expected exactly one session")
	}
}

func TestBeginLoginRejectsExternalReturnPath(t *testing.T) {
	service, _, _ := newTestService(t, &fakeOIDC{})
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

func TestLoginStateIsEncryptedAndConsumedOnce(t *testing.T) {
	oidc := &fakeOIDC{identity: claims.Identity{}}
	service, states, sessions := newTestService(t, oidc)
	start, err := service.BeginLogin(context.Background(), testBrowserFlow, "/zones")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(start.URL, "verifier") || start.Binding == "" || len(states.values) != 1 {
		t.Fatalf("login state was exposed or not stored: %+v", start)
	}
	state := oidc.state
	stateBinding := sha256.Sum256([]byte(state))
	if start.Binding == base64.RawURLEncoding.EncodeToString(stateBinding[:]) {
		t.Fatal("browser binding must be independent from public OIDC state")
	}
	bindingHash := sha256.Sum256([]byte(start.Binding))
	stateHash := sha256.Sum256([]byte(state))
	pending := states.values[string(stateHash[:])]
	if !bytes.Equal(pending.BindingHash, bindingHash[:]) {
		t.Fatal("stored browser binding hash does not match the returned binding")
	}
	oidc.identity.UserID = uuid.MustParse("11111111-1111-1111-1111-111111111111")
	// Use the same user ID as the fake reader.
	setTestUser(service, db.UserRecord{ID: oidc.identity.UserID, Email: "admin@example.test", DisplayName: "Admin", Status: "active"})
	result, err := service.CompleteLogin(context.Background(), state, "authorization-code", start.Binding, testBrowserFlow, "native-session-proof")
	if err != nil {
		t.Fatal(err)
	}
	if result.ReturnPath != "/zones" || result.Token == "" || len(sessions.values) != 1 {
		t.Fatalf("unexpected login result: %+v", result)
	}
	if _, err := service.CompleteLogin(context.Background(), state, "authorization-code", start.Binding, testBrowserFlow, "native-session-proof"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("replay error = %v, want ErrInvalidState", err)
	}
}

func TestCurrentRejectsExpiredAndLogoutRevokes(t *testing.T) {
	oidc := &fakeOIDC{identity: claims.Identity{}}
	service, _, sessions := newTestService(t, oidc)
	service.cfg.CookieName = "session"
	if _, err := service.Current(context.Background(), "not-a-token", "native-session-proof"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("Current() error = %v", err)
	}
	userID := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	setTestUser(service, db.UserRecord{ID: userID, Email: "admin@example.test", DisplayName: "Admin", Status: "active"})
	oidc.identity.UserID = userID
	start, err := service.BeginLogin(context.Background(), testBrowserFlow, "/")
	if err != nil {
		t.Fatal(err)
	}
	state := oidc.state
	result, err := service.CompleteLogin(context.Background(), state, "code", start.Binding, testBrowserFlow, "native-session-proof")
	if err != nil {
		t.Fatal(err)
	}
	principal, err := service.Current(context.Background(), result.Token, "native-session-proof")
	if err != nil {
		t.Fatal(err)
	}
	if principal.User.ID != userID || principal.CSRFToken == "" || len(sessions.values) != 1 {
		t.Fatalf("unexpected principal: %+v", principal)
	}
	if !CheckCSRF(principal, principal.CSRFToken) || CheckCSRF(principal, "wrong") {
		t.Fatal("CSRF comparison did not enforce the session secret")
	}
	if _, err := service.Logout(context.Background(), result.Token, principal.CSRFToken); err != nil {
		t.Fatal(err)
	}
	if !oidc.ended {
		t.Fatal("logout did not revoke the verified native session")
	}
	if _, err := service.Current(context.Background(), result.Token, "native-session-proof"); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("Current() after logout = %v, want ErrSessionExpired", err)
	}
}

func TestLogoutRejectsPendingLoginAndAllowsANewLogin(t *testing.T) {
	userID := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	identity := claims.Identity{UserID: userID}
	service, _, _ := newTestService(t, &fakeOIDC{identity: identity})
	setTestUser(service, db.UserRecord{ID: userID, Email: "admin@example.test", DisplayName: "Admin", Status: "active"})

	firstStart, err := service.BeginLogin(context.Background(), testBrowserFlow, "/")
	if err != nil {
		t.Fatal(err)
	}
	firstLogin, err := service.CompleteLogin(context.Background(), service.oidc.(*fakeOIDC).state, "code", firstStart.Binding, testBrowserFlow, "native-session-proof")
	if err != nil {
		t.Fatal(err)
	}
	principal, err := service.Current(context.Background(), firstLogin.Token, "native-session-proof")
	if err != nil {
		t.Fatal(err)
	}

	pendingStart, err := service.BeginLogin(context.Background(), testBrowserFlow, "/")
	if err != nil {
		t.Fatal(err)
	}
	pendingState := service.oidc.(*fakeOIDC).state
	if _, err := service.Logout(context.Background(), firstLogin.Token, principal.CSRFToken); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CompleteLogin(context.Background(), pendingState, "code", pendingStart.Binding, testBrowserFlow, "native-session-proof"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("callback started before logout = %v, want ErrInvalidState", err)
	}

	nextStart, err := service.BeginLogin(context.Background(), testBrowserFlow, "/")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CompleteLogin(context.Background(), service.oidc.(*fakeOIDC).state, "code", nextStart.Binding, testBrowserFlow, "native-session-proof"); err != nil {
		t.Fatalf("login started after logout = %v", err)
	}
}

func TestCompleteLoginRequiresBrowserBinding(t *testing.T) {
	oidc := &fakeOIDC{}
	service, _, _ := newTestService(t, oidc)
	start, err := service.BeginLogin(context.Background(), testBrowserFlow, "/")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CompleteLogin(context.Background(), oidc.state, "code", "wrong-binding", testBrowserFlow, "native-session-proof"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("CompleteLogin() error = %v, want ErrInvalidState", err)
	}
	if len(service.states.(*fakeStates).values) != 1 {
		t.Fatal("invalid browser binding consumed login state")
	}
	if _, err := service.CompleteLogin(context.Background(), oidc.state, "code", start.Binding, randomEncoded(stateBytes), "native-session-proof"); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("CompleteLogin() with a different browser flow = %v, want ErrInvalidState", err)
	}
	if len(service.states.(*fakeStates).values) != 1 {
		t.Fatal("invalid browser flow consumed login state")
	}
	if _, err := service.CompleteLogin(context.Background(), oidc.state, "code", start.Binding, testBrowserFlow, "native-session-proof"); !errors.Is(err, ErrLoginFailed) {
		t.Fatalf("CompleteLogin() with unconfigured identity = %v, want ErrLoginFailed", err)
	}
}

// The hook models a reset that wins the lock after code exchange but before
// application-session admission.
type fakeAdmissionLocker struct{ before func() }

func (l *fakeAdmissionLocker) Lock(ctx context.Context, fn func(context.Context) error) error {
	if l.before != nil {
		l.before()
	}
	return fn(ctx)
}

func TestCompleteLoginRejectsAuthorityRevokedBeforeAdmission(t *testing.T) {
	id := uuid.New()
	oidc := &fakeOIDC{identity: claims.Identity{UserID: id}}
	service, _, sessions := newTestService(t, oidc)
	service.cfg.AdmissionLocker = &fakeAdmissionLocker{before: func() { oidc.validationError = errors.New("native session revoked by reset") }}
	start, err := service.BeginLogin(t.Context(), testBrowserFlow, "/")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CompleteLogin(t.Context(), oidc.state, "code", start.Binding, testBrowserFlow, "native-session-proof"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("revoked callback admitted: %v", err)
	}
	if len(sessions.values) != 0 {
		t.Fatal("stale callback published an application session")
	}
}

func TestRevalidateRejectsOriginalSessionAfterRevocation(t *testing.T) {
	id := uuid.New()
	oidc := &fakeOIDC{identity: claims.Identity{UserID: id}}
	service, _, sessions := newTestService(t, oidc)
	start, err := service.BeginLogin(t.Context(), testBrowserFlow, "/")
	if err != nil {
		t.Fatal(err)
	}
	login, err := service.CompleteLogin(t.Context(), oidc.state, "code", start.Binding, testBrowserFlow, "native-session-proof")
	if err != nil {
		t.Fatal(err)
	}
	principal, err := service.Current(t.Context(), login.Token, "native-session-proof")
	if err != nil {
		t.Fatal(err)
	}
	sessions.user.Email = "updated@example.test"
	if user, err := service.Revalidate(t.Context(), principal); err != nil || user.ID != principal.User.ID || user.Email != sessions.user.Email {
		t.Fatalf("Revalidate() = %v, %v; want the current bound user", user.Email, err)
	}
	if _, err := service.Logout(t.Context(), login.Token, principal.CSRFToken); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Revalidate(t.Context(), principal); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("revoked original session still valid: %v", err)
	}
}
