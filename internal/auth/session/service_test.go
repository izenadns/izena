package session

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/db"
	"golang.org/x/oauth2"
)

const testOwnerID = "9a7f809c-ddcd-42d2-8eac-0d09b85b5518"

type testStore struct {
	bindingError error
	owner        db.UserRecord
	state        db.LoginStateRecord
	binding      db.SessionRecord
	before       func()
	locked       bool
}

func (s *testStore) ResolveIdentity(_ context.Context, _ claims.Identity) (db.UserRecord, error) {
	if !s.locked {
		return db.UserRecord{}, errors.New("identity projection outside login lock")
	}
	return s.owner, nil
}

func (s *testStore) Lock(ctx context.Context, run func(context.Context) error) error {
	if before := s.before; before != nil {
		s.before = nil
		before()
	}
	s.locked = true
	defer func() { s.locked = false }()
	return run(ctx)
}

func (s *testStore) CreateLoginState(_ context.Context, state db.LoginStateRecord) error {
	s.state = state
	return nil
}

func (s *testStore) ConsumeLoginState(_ context.Context, state, flow []byte, now time.Time) (string, error) {
	if !bytes.Equal(state, s.state.StateHash) || !bytes.Equal(flow, s.state.BrowserFlowHash) || !s.state.ExpiresAt.After(now) {
		return "", db.ErrLoginStateNotFound
	}
	path := s.state.ReturnPath
	s.state = db.LoginStateRecord{}
	return path, nil
}

func (s *testStore) CreateSession(_ context.Context, record db.SessionRecord) error {
	if !s.locked {
		return errors.New("session creation outside login lock")
	}
	record.CSRFSecret = slices.Clone(record.CSRFSecret)
	s.binding = record
	return nil
}

func (s *testStore) SessionBinding(_ context.Context, id string, flow []byte) (db.SessionBinding, db.UserRecord, error) {
	if s.bindingError != nil {
		return db.SessionBinding{}, db.UserRecord{}, s.bindingError
	}
	if s.binding.DexSessionID == "" || id != s.binding.DexSessionID && !bytes.Equal(flow, s.binding.BrowserFlowHash) {
		return db.SessionBinding{}, db.UserRecord{}, db.ErrSessionNotFound
	}
	return db.SessionBinding{DexSessionID: s.binding.DexSessionID, CSRFSecret: s.binding.CSRFSecret, BrowserFlowHash: s.binding.BrowserFlowHash}, s.owner, nil
}

func (s *testStore) LogoutBrowserFlow(_ context.Context, flow []byte) error {
	if bytes.Equal(s.state.BrowserFlowHash, flow) {
		s.state = db.LoginStateRecord{}
	}
	if bytes.Equal(s.binding.BrowserFlowHash, flow) {
		s.binding = db.SessionRecord{}
	}
	return nil
}

type testAuthority struct {
	validationError          error
	identity                 claims.Identity
	native                   AuthoritySession
	renewals                 int
	nonce, verifier, revoked string
}

func (a *testAuthority) AuthorizationURL(_ context.Context, state, nonce, verifier string) (string, error) {
	a.nonce, a.verifier = nonce, verifier
	return state, nil
}

func (a *testAuthority) Exchange(_ context.Context, _, verifier, nonce string) (OIDCLogin, error) {
	if verifier != a.verifier || nonce != a.nonce {
		return OIDCLogin{}, ErrUnauthenticated
	}
	return OIDCLogin{SessionID: "original", Identity: a.identity}, nil
}

func (a *testAuthority) CurrentSession(_ context.Context, _ string, bind func(AuthoritySession) (bool, error)) (AuthoritySession, error) {
	if a.validationError != nil {
		return AuthoritySession{}, a.validationError
	}
	if bind != nil {
		activity, err := bind(a.native)
		if err != nil {
			return AuthoritySession{}, err
		}
		if activity {
			a.renewals++
			a.native.IdleExpiresAt = a.native.IdleExpiresAt.Add(time.Minute)
		}
	}
	return a.native, nil
}

func (a *testAuthority) RevokeBrowserSession(_ context.Context, id string) error {
	a.revoked = id
	return nil
}

func testService(t *testing.T) (*Service, *testStore, *testAuthority) {
	store := &testStore{owner: db.UserRecord{ID: uuid.MustParse(testOwnerID), Email: "owner@example.test", NormalizedEmail: "owner@example.test", IdentityProvider: "local", Status: "active"}}
	identity := claims.Identity{Issuer: "https://app.example.test", Provider: "local", AccountID: testOwnerID, Email: store.owner.Email, EmailVerified: true}
	issuer := &testAuthority{identity: identity, native: AuthoritySession{
		ID: "original", Issuer: identity.Issuer, Provider: identity.Provider, AccountID: testOwnerID, IdleExpiresAt: time.Now().Add(time.Hour), AbsoluteExpiresAt: time.Now().Add(2 * time.Hour),
	}}
	t.Helper()
	service, err := NewService(store, store, issuer, Config{AdmissionLocker: store, LoginStateTimeout: 3 * time.Minute, CookieName: BrowserCookieName("https://app.example.test")})
	if err != nil {
		t.Fatal(err)
	}
	return service, store, issuer
}

func signIn(t *testing.T, service *Service) string {
	t.Helper()
	flow := oauth2.GenerateVerifier()
	login, err := service.BeginLogin(t.Context(), flow, "/")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CompleteLogin(t.Context(), login, "code", flow, "cookie"); err != nil {
		t.Fatal(err)
	}
	return flow
}

func TestLoginUsesOneTimeStateAndPerAttemptPKCE(t *testing.T) {
	service, store, issuer := testService(t)
	ctx := t.Context()
	for _, invalid := range []string{"", "invalid"} {
		if _, err := service.BeginLogin(ctx, invalid, "/"); !errors.Is(err, ErrInvalidState) || store.state.StateHash != nil {
			t.Fatal("login created state before browser initialization")
		}
	}
	flow := oauth2.GenerateVerifier()
	first, err := service.BeginLogin(ctx, flow, "/")
	if err != nil {
		t.Fatal(err)
	}
	firstVerifier := issuer.verifier
	before := time.Now()
	next, err := service.BeginLogin(ctx, flow, "/")
	challenge := sha256.Sum256([]byte(issuer.verifier))
	if err != nil || next == first || firstVerifier == issuer.verifier ||
		len(issuer.verifier) != base64.RawURLEncoding.EncodedLen(secretBytes) || next == issuer.verifier || next == base64.RawURLEncoding.EncodeToString(challenge[:]) {
		t.Fatal("a second attempt must reuse only the browser flow")
	}
	hash := sha256.Sum256([]byte(next))
	if !bytes.Equal(store.state.StateHash, hash[:]) || issuer.nonce != base64.RawURLEncoding.EncodeToString(hash[:]) ||
		store.state.ExpiresAt.Before(before.Add(3*time.Minute)) || store.state.ExpiresAt.After(time.Now().Add(3*time.Minute)) {
		t.Fatal("incorrect login state or lifetime")
	}
	complete := func(flow string) error {
		_, err := service.CompleteLogin(ctx, next, "code", flow, "cookie")
		return err
	}
	if !errors.Is(complete(oauth2.GenerateVerifier()), ErrUnauthenticated) {
		t.Fatal("different browser completed the login")
	}
	if err := complete(flow); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(complete(flow), ErrUnauthenticated) {
		t.Fatal("consumed state was accepted twice")
	}
	if !store.binding.ExpiresAt.Equal(issuer.native.AbsoluteExpiresAt) || len(store.binding.CSRFSecret) != secretBytes ||
		bytes.Equal(store.binding.CSRFSecret, make([]byte, secretBytes)) {
		t.Fatal("binding lost native lifetime or CSRF secret")
	}
}

func TestCallbackRequiresSameNativeSessionAndOwner(t *testing.T) {
	service, store, issuer := testService(t)
	ctx := t.Context()
	for _, mismatch := range []struct{ id, userID string }{{"another", testOwnerID}, {"original", "another"}} {
		flow := oauth2.GenerateVerifier()
		login, err := service.BeginLogin(ctx, flow, "/")
		if err != nil {
			t.Fatal(err)
		}
		issuer.native.ID, issuer.native.AccountID = mismatch.id, mismatch.userID
		_, err = service.CompleteLogin(ctx, login, "code", flow, "cookie")
		if !errors.Is(err, ErrUnauthenticated) || store.binding.DexSessionID != "" || store.state.StateHash != nil {
			t.Fatal("mismatched callback must consume the state without publishing a binding")
		}
	}
}

func TestCompleteLoginRejectsAuthorityRevokedBeforeAdmission(t *testing.T) {
	service, store, issuer := testService(t)
	flow := oauth2.GenerateVerifier()
	state, err := service.BeginLogin(t.Context(), flow, "/")
	if err != nil {
		t.Fatal(err)
	}
	store.before = func() { issuer.validationError = ErrSessionExpired }
	if _, err := service.CompleteLogin(t.Context(), state, "code", flow, "cookie"); !errors.Is(err, ErrSessionExpired) || store.binding.DexSessionID != "" {
		t.Fatalf("revoked callback admitted: %v", err)
	}
}

func TestCurrentRequiresMatchingLiveBinding(t *testing.T) {
	service, _, issuer := testService(t)
	ctx := t.Context()
	if _, err := service.Current(ctx, "cookie", ""); !errors.Is(err, ErrSessionExpired) {
		t.Fatal("native cookie alone granted a session")
	}
	signIn(t, service)
	current, err := service.Current(ctx, "cookie", "")
	if err != nil || current.CSRFToken == "" || !current.IdleExpiresAt.Equal(issuer.native.IdleExpiresAt) ||
		!current.AbsoluteExpiresAt.Equal(issuer.native.AbsoluteExpiresAt) {
		t.Fatal("session lost its token or native lifetime")
	}
	if _, err := service.Current(ctx, "cookie", "wrong"); err != nil || issuer.renewals != 0 {
		t.Fatal("passive lookup or invalid CSRF token requested renewal")
	}
	renewed, err := service.Current(ctx, "cookie", current.CSRFToken)
	if err != nil || issuer.renewals != 1 || !renewed.IdleExpiresAt.After(current.IdleExpiresAt) ||
		!renewed.AbsoluteExpiresAt.Equal(current.AbsoluteExpiresAt) || renewed.CSRFToken != current.CSRFToken {
		t.Fatal("explicit activity did not return the renewed lifetime")
	}
	original := issuer.native
	for _, change := range []func(*AuthoritySession){
		func(n *AuthoritySession) { n.AccountID = "another" },
		func(n *AuthoritySession) { n.IdleExpiresAt = time.Now() },
		func(n *AuthoritySession) { n.AbsoluteExpiresAt = time.Now() },
	} {
		issuer.native = original
		change(&issuer.native)
		if _, err := service.Current(ctx, "cookie", current.CSRFToken); !errors.Is(err, ErrUnauthenticated) || issuer.renewals != 1 {
			t.Fatal("accepted a mismatched or expired session")
		}
	}
}

func TestLogoutWinsBeforePendingCallback(t *testing.T) {
	service, store, issuer := testService(t)
	ctx := t.Context()
	flow := signIn(t, service)
	browser, err := service.Current(ctx, "cookie", "")
	if err != nil {
		t.Fatal(err)
	}
	pending, err := service.BeginLogin(ctx, flow, "/")
	if err != nil {
		t.Fatal(err)
	}
	// The second tab replaced the native cookie before finishing its login.
	issuer.native.ID = "pending"
	if _, err := service.Logout(ctx, "replacement", flow, "wrong"); !errors.Is(err, ErrCSRF) {
		t.Fatal("flow fallback did not require the binding's CSRF secret")
	}
	if issuer.revoked != "" || store.binding.DexSessionID == "" || store.state.StateHash == nil {
		t.Fatal("rejected logout changed the active or pending login")
	}
	store.before = func() {
		if _, err := service.Logout(ctx, "replacement", flow, browser.CSRFToken); err != nil {
			t.Fatal(err)
		}
		// Even a callback carrying the original proof must now lack state.
		issuer.native.ID = "original"
	}
	if _, err := service.CompleteLogin(ctx, pending, "code", flow, "cookie"); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("pending callback completed after logout")
	}
	if issuer.revoked != "original" || store.binding.DexSessionID != "" || store.state.StateHash != nil {
		t.Fatal("logout did not remove the original binding and pending state")
	}
	signIn(t, service)
}

func TestBrowserMutationRequiresLiveRevalidation(t *testing.T) {
	service, store, issuer := testService(t)
	signIn(t, service)
	ctx := t.Context()
	browser, err := service.Current(ctx, "cookie", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := VerifiedBrowserUser(WithBrowserSession(ctx, BrowserSession{User: browser.User}), false); ok {
		t.Fatal("unverified identity was admitted")
	}
	request := WithBrowserSession(ctx, browser)
	if err := service.CheckBrowser(request, browser.User.ID); err != nil {
		t.Fatal(err)
	}
	if err := service.CheckBrowser(request, uuid.New()); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("passive read switched principals")
	}
	if _, ok := VerifiedBrowserUser(request, true); ok {
		t.Fatal("ordinary browser read admitted a mutation")
	}
	store.owner.MustChangePassword = true
	if err := service.CheckRead(request, browser); !errors.Is(err, ErrPasswordChangeRequired) {
		t.Fatalf("read after password reset returned %v", err)
	}
	if err := service.CheckBrowser(request, browser.User.ID); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("principal check after password reset returned %v", err)
	}
	store.owner.MustChangePassword = false
	scope, cancel := context.WithCancel(request)
	defer cancel()
	checked, err := service.Revalidate(scope, browser)
	if err != nil || issuer.renewals != 0 {
		t.Fatal("revalidation must be passive", err)
	}
	active := WithBrowserSession(request, checked)
	if user, ok := VerifiedBrowserUser(active, true); !ok || user.ID != browser.User.ID {
		t.Fatal("valid mutation was rejected")
	}
	cancel()
	if _, ok := VerifiedBrowserUser(active, true); ok {
		t.Fatal("expired lock scope admitted a mutation")
	}
	store.binding.CSRFSecret[0] ^= 1
	if _, err := service.Revalidate(ctx, browser); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("replaced binding admitted a mutation", err)
	}
	if err := service.CheckBrowser(request, browser.User.ID); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal("passive read accepted a replaced binding")
	}
	store.binding = db.SessionRecord{}
	if _, err := service.Revalidate(ctx, browser); !errors.Is(err, ErrSessionExpired) {
		t.Fatal("signed-out user admitted a mutation", err)
	}
}

func TestBeginLoginRejectsExternalReturnPaths(t *testing.T) {
	service, store, _ := testService(t)
	for _, path := range []string{"https://other.example.test", "//other.example.test", "/%2fother.example.test/", "%2Ftokens", "/%5cother.example.test", "/\\other.example.test", "relative"} {
		if _, err := service.BeginLogin(t.Context(), oauth2.GenerateVerifier(), path); !errors.Is(err, ErrInvalidReturnPath) || store.state.StateHash != nil {
			t.Errorf("accepted unsafe return path %q", path)
		}
	}
}

func TestValidateReturnPathPreservesLocalRoutesAndExcludesServerPaths(t *testing.T) {
	for value, want := range map[string]string{
		"":                                      "/",
		"/session/ended?reason=signed_out":      "/",
		"/session/password-change?redirect=%2F": "/",
		"/auth/login?return_to=%2Ftokens":       "/",
		"/%61uth/login":                         "/",
		"/%73ession/ended":                      "/",
		"/session":                              "/",
		"/auth":                                 "/",
		"/identities/../session/ended":          "/",
		"/identities/%2e%2e/session/password-change": "/",
		"/identities/../auth/login":                  "/",
		"/tokens/%2e%2e/token/introspect":            "/",
		"/%74oken":                                   "/",
		"/callback":                                  "/",
		"/logout":                                    "/",
		"/api/v1/session":                            "/",
		"/tokens":                                    "/tokens",
		"/sessions":                                  "/sessions",
		"/identities?tab=users":                      "/identities?tab=users",
		"/identities#members":                        "/identities#members",
		"/identities#page%202":                       "/identities#page%202",
	} {
		got, err := ValidateReturnPath(value)
		if err != nil || got != want {
			t.Errorf("ValidateReturnPath(%q) = %q, %v, want %q", value, got, err, want)
		}
	}
}

func TestFirstLoginPreservesReturnPathAndPasswordGate(t *testing.T) {
	service, store, _ := testService(t)
	store.owner.MustChangePassword = true
	ctx := t.Context()
	flow := oauth2.GenerateVerifier()
	const returnPath = "/identities?tab=groups#members"
	state, err := service.BeginLogin(ctx, flow, returnPath)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.CompleteLogin(ctx, state, "code", flow, "cookie")
	if err != nil || !result.MustChangePassword || result.ReturnPath != returnPath {
		t.Fatalf("callback lost the password gate or destination: %v", err)
	}
	browser, err := service.Current(ctx, "cookie", "")
	if err != nil || !browser.User.MustChangePassword {
		t.Fatal("browser did not receive password requirement")
	}
	store.owner.MustChangePassword = false
	current, err := service.Revalidate(ctx, browser)
	if err != nil || current.User.MustChangePassword {
		t.Fatal("browser did not observe a successful password change")
	}
}

func TestFederatedLoginProjectsIdentityBeforePublishingMemberships(t *testing.T) {
	for _, test := range []string{"verified", "sync failure", "unverified", "wrong connector", "wrong issuer", "another subject", "disabled"} {
		t.Run(test, func(t *testing.T) {
			service, store, issuer := testService(t)
			ctx := t.Context()
			issuer.identity.Provider, issuer.native.Provider = "oidc", "oidc"
			issuer.identity.AccountID, issuer.native.AccountID = "External-ID", "External-ID"
			issuer.identity.Groups = []string{"engineering", "support"}
			key := claims.UpstreamKey(issuer.identity.Issuer, "oidc", issuer.identity.AccountID)
			store.owner.IdentityProvider, store.owner.UpstreamKey = "oidc", key[:]
			switch test {
			case "unverified":
				issuer.identity.EmailVerified = false
			case "wrong connector":
				issuer.native.Provider = "ldap"
			case "wrong issuer":
				issuer.native.Issuer = "https://other.example.test"
			case "another subject":
				issuer.native.AccountID = "other"
			case "disabled":
				store.owner.Status = "disabled"
			}
			calls := 0
			service.cfg.SyncDirectoryGroups = func(_ context.Context, user db.UserRecord, groups []string) error {
				calls++
				if !store.locked || store.binding.DexSessionID != "" || user.ID != store.owner.ID || !slices.Equal(groups, issuer.identity.Groups) {
					t.Fatal("directory sync lost identity, group claims, or ordering")
				}
				if test == "sync failure" {
					return errors.New("private upstream error")
				}
				return nil
			}
			flow := oauth2.GenerateVerifier()
			state, err := service.BeginLogin(ctx, flow, "/tokens")
			if err != nil {
				t.Fatal(err)
			}
			result, err := service.CompleteLogin(ctx, state, "code", flow, "cookie")
			if test != "verified" {
				want, count := ErrUnauthenticated, 0
				if test == "sync failure" {
					want, count = ErrOIDCProvider, 1
				}
				if !errors.Is(err, want) || calls != count || result != (LoginResult{}) || store.binding.DexSessionID != "" || store.state.StateHash != nil {
					t.Fatalf("unexpected failed admission: calls=%d, err=%v", calls, err)
				}
				return
			}
			if err != nil || calls != 1 || store.binding.UserID != store.owner.ID || result.ReturnPath != "/tokens" {
				t.Fatal("federated login failed to bind the projected user", err)
			}
			browser, err := service.Current(ctx, "cookie", "")
			if err != nil || browser.User.ID != store.owner.ID {
				t.Fatal("session did not return directory user", err)
			}
			store.owner.Email, store.owner.NormalizedEmail = "current@example.test", "current@example.test"
			store.owner.DisplayName = "Current profile"
			updated, err := service.Revalidate(ctx, browser)
			if err != nil || updated.User.ID != browser.User.ID || updated.User.Email != store.owner.Email || updated.User.DisplayName != store.owner.DisplayName {
				t.Fatal("revalidation failed to forward the current directory identity", err)
			}
			original := issuer.native
			for _, change := range []func(*AuthoritySession){
				func(n *AuthoritySession) { n.Provider = "ldap" },
				func(n *AuthoritySession) { n.AccountID = "external-id" },
				func(n *AuthoritySession) { n.Issuer = "https://other.example.test" },
				func(_ *AuthoritySession) { store.owner.Status = "disabled" },
			} {
				issuer.native = original
				change(&issuer.native)
				if _, err := service.Current(ctx, "cookie", browser.CSRFToken); !errors.Is(err, ErrUnauthenticated) || issuer.renewals != 0 {
					t.Fatal("renewed a binding after its identity changed")
				}
			}
		})
	}
}
