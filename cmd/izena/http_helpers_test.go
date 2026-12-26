package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena-connector-interface/connector"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/server"
)

type actionHandlerServerProvider struct {
	err     error
	mutator connector.ZoneMutator
}

const (
	securityNativeProof = "native-session-proof"
	securityBrowserFlow = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

type securityTestBrowser struct {
	session.Store
	session.IdentityResolver
	session.BrowserAuthority
	user      db.UserRecord
	binding   db.SessionBinding
	native    map[string]session.AuthoritySession
	onLock    func(context.Context)
	onSession func(activity bool) error
	loginPath string
	loggedOut bool
	revoked   string
	revokeErr error
}

func (*securityTestBrowser) AuthorizationURL(_ context.Context, state, _, _ string) (string, error) {
	return "https://dex.example.test/auth?state=" + url.QueryEscape(state), nil
}

func (b *securityTestBrowser) CreateLoginState(_ context.Context, state db.LoginStateRecord) error {
	b.loginPath = state.ReturnPath
	return nil
}

func (b *securityTestBrowser) LockDNSAdmission(ctx context.Context, apply func(context.Context) error) error {
	return b.Lock(ctx, apply)
}

func (b *securityTestBrowser) Lock(ctx context.Context, apply func(context.Context) error) error {
	if b.onLock != nil {
		b.onLock(ctx)
	}
	return apply(ctx)
}

func (b *securityTestBrowser) CurrentSession(_ context.Context, proof string, bind func(string) (bool, error)) (session.AuthoritySession, error) {
	native, ok := b.native[proof]
	if !ok {
		return session.AuthoritySession{}, session.ErrSessionExpired
	}
	if bind != nil {
		activity, err := bind(native.ID)
		if err != nil {
			return session.AuthoritySession{}, err
		}
		if b.onSession != nil {
			return native, b.onSession(activity)
		}
	}
	return native, nil
}

func (b *securityTestBrowser) SessionBinding(_ context.Context, id string, flowHash []byte) (db.SessionBinding, db.UserRecord, error) {
	if b.loggedOut || b.binding.DexSessionID != id && (flowHash == nil || !bytes.Equal(flowHash, b.binding.BrowserFlowHash)) {
		return db.SessionBinding{}, db.UserRecord{}, db.ErrSessionNotFound
	}
	return b.binding, b.user, nil
}

func (b *securityTestBrowser) LogoutBrowserFlow(_ context.Context, hash []byte) error {
	if bytes.Equal(hash, b.binding.BrowserFlowHash) {
		b.loggedOut = true
	}
	return nil
}

func (b *securityTestBrowser) RevokeBrowserSession(_ context.Context, id string) error {
	b.revoked = id
	return b.revokeErr
}

func newSecurityTestBrowser(t *testing.T, publicURL string) (*securityTestBrowser, *session.Service) {
	t.Helper()
	flowHash := sha256.Sum256(make([]byte, 32))
	browser := &securityTestBrowser{
		user:    db.UserRecord{ID: uuid.New(), Email: "admin@example.test", DisplayName: "Admin", IdentityProvider: "local", Status: "active"},
		binding: db.SessionBinding{DexSessionID: uuid.NewString(), BrowserFlowHash: flowHash[:], CSRFSecret: make([]byte, 32)},
	}
	rand.Read(browser.binding.CSRFSecret)
	now := time.Now().UTC()
	browser.native = map[string]session.AuthoritySession{securityNativeProof: {
		ID: browser.binding.DexSessionID, AccountID: browser.user.ID.String(), Provider: browser.user.IdentityProvider,
		IdleExpiresAt: now.Add(time.Hour), AbsoluteExpiresAt: now.Add(2 * time.Hour),
	}}
	sessions, err := session.NewService(browser, browser, browser, session.Config{
		AdmissionLocker: browser, LoginStateTimeout: time.Minute, CookieName: session.BrowserCookieName(publicURL),
	})
	if err != nil {
		t.Fatal(err)
	}
	return browser, sessions
}

func securitySessionCookie(name, value string) *http.Cookie {
	return &http.Cookie{Name: name, Value: value, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

type testBearer struct {
	principal authz.Principal
	err       error
	calls     int
}

func (a *testBearer) AuthenticateRequest(request *http.Request) (context.Context, authz.Principal, error) {
	a.calls++
	return request.Context(), a.principal, a.err
}

type deadlineBearer struct {
	authenticate func(*http.Request) (authz.Principal, error)
}

func (b deadlineBearer) AuthenticateRequest(request *http.Request) (context.Context, authz.Principal, error) {
	principal, err := b.authenticate(request)
	return request.Context(), principal, err
}

func newSessionTestUsers(t *testing.T, locker locking.Locker) *identity.UserService {
	t.Helper()
	users, err := identity.NewUserService(
		struct{ identity.Repository }{},
		struct{ identity.PasswordManager }{},
		struct{ identity.SystemAuthorizer }{},
		struct{ identity.UserRelationships }{},
		struct{ identity.UserCredentialRevoker }{},
		[]string{"local"},
		locker,
	)
	if err != nil {
		t.Fatal(err)
	}
	return users
}

func (p actionHandlerServerProvider) WithZoneWrite(ctx context.Context, _ authz.Principal, env, id uuid.UUID, zone string, _ authz.Relation, run func(context.Context, server.WriteTarget) error) error {
	if p.err != nil {
		return p.err
	}
	return run(ctx, server.WriteTarget{Record: db.ServerRecord{ID: id, EnvironmentID: env}, ZoneKey: zone, Binding: testZoneContext,
		Client: func(db.ServerEndpoint) (connector.ZoneMutator, error) { return p.mutator, nil },
	})
}
func (actionHandlerServerProvider) MarkTransportLoss(context.Context, db.ServerRecord, uuid.UUID) error {
	return nil
}
func (actionHandlerServerProvider) InvalidateZoneReads(context.Context, uuid.UUID, string) {}

func (actionHandlerServerProvider) GetZoneSettings(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.ZoneSettings, error) {
	return connector.ZoneSettings{}, connector.ErrUnsupported
}

func (p actionHandlerServerProvider) GetDNSSEC(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (connector.DNSSEC, error) {
	return connector.DNSSEC{}, p.err
}

func (p actionHandlerServerProvider) GetZone(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string, bool) (server.Zone, error) {
	return server.Zone{}, p.err
}

func (p actionHandlerServerProvider) GetZoneMetadata(context.Context, authz.Principal, uuid.UUID, uuid.UUID, string) (server.Zone, error) {
	return server.Zone{}, p.err
}

func (p actionHandlerServerProvider) ListZones(context.Context, authz.Principal, uuid.UUID, uuid.UUID, connector.PageInput) (server.ZonePage, error) {
	return server.ZonePage{}, p.err
}

func (p actionHandlerServerProvider) Lock(ctx context.Context, fn func(context.Context) error) error {
	return fn(ctx)
}

func (p actionHandlerServerProvider) DeleteResourceGrants(context.Context, ...authz.Resource) (bool, error) {
	return false, nil
}

// Exercise the error writer used by the strict HTTP handler, including its public body.
func handlerProblem(t *testing.T, err error) api.Problem {
	t.Helper()
	if err == nil {
		t.Fatal("expected a handler failure")
	}
	recorder := httptest.NewRecorder()
	httpserver.WriteError(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/example", nil), err)
	var body api.Problem
	if decodeErr := json.Unmarshal(recorder.Body.Bytes(), &body); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if body.Status != recorder.Code || body.RequestId == "" {
		t.Fatalf("invalid problem response: %+v", body)
	}
	return body
}

func assertProblem(t *testing.T, recorder *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var problem api.Problem
	if recorder.Code != status || recorder.Header().Get("Content-Type") != "application/problem+json" ||
		json.Unmarshal(recorder.Body.Bytes(), &problem) != nil || problem.Status != status ||
		problem.Code != code || problem.RequestId == "" || problem.RequestId != recorder.Header().Get(httpserver.RequestIDHeader) {
		t.Fatalf("got HTTP %d/%q, want correlated HTTP %d/%s problem", recorder.Code, problem.Code, status, code)
	}
}
