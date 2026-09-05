// Package session owns the browser OIDC flow and server-side sessions.
// External handlers depend on this package's ports rather than Dex, SQLC, or
// database implementation details.
package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/secrets"
)

const (
	stateBytes        = 32
	sessionBytes      = 32
	csrfBytes         = 32
	pkceVerifierBytes = 32
	stateAAD          = "izena:oidc:pkce-verifier:v1"
	CSRFHeaderName    = "X-CSRF-Token"
	DexCookieName     = "izena_dex"
)

var (
	ErrInvalidReturnPath = errors.New("invalid login return path")
	ErrInvalidState      = errors.New("invalid login state")
	ErrLoginFailed       = errors.New("login failed")
	ErrUnauthenticated   = errors.New("unauthenticated")
	ErrSessionExpired    = errors.New("session expired")
	ErrCSRF              = errors.New("csrf validation failed")
	ErrDexRevocation     = errors.New("dex session revocation failed")
)

type loginFailure struct {
	stage string
	cause error
}

func (e *loginFailure) Error() string { return e.cause.Error() }
func (e *loginFailure) Unwrap() error { return e.cause }

// LoginFailureStage returns a safe diagnostic category without exposing state,
// authorization codes, tokens, identity claims, or provider error details.
func LoginFailureStage(err error) string {
	var failure *loginFailure
	if errors.As(err, &failure) {
		return failure.stage
	}
	return ""
}

func failLogin(stage string, cause error) error {
	return &loginFailure{stage: stage, cause: cause}
}

// LoginStateStore persists one-time OIDC state without exposing SQLC models.
type LoginStateStore interface {
	EnsureBrowserFlow(context.Context, []byte, time.Time) (int64, error)
	CreateLoginState(context.Context, db.LoginStateRecord) error
	ConsumeLoginState(ctx context.Context, stateHash, bindingHash, flowHash []byte, now time.Time) (db.PendingLogin, error)
}

// SessionStore persists only hashes and server-side session metadata.
type SessionStore interface {
	SessionByTokenHash(context.Context, []byte) (db.SessionBinding, db.UserRecord, error)
	CreateSessionForBrowserFlow(context.Context, db.SessionRecord, int64) error
	LogoutBrowserFlow(context.Context, []byte, time.Time) error
}

// IdentityResolver maps a verified identity to its application user.
type IdentityResolver interface {
	ResolveIdentity(context.Context, claims.Identity) (db.UserRecord, error)
}

type Config struct {
	AdmissionLocker   locking.Locker
	Authority         BrowserAuthority
	LoginStateTimeout time.Duration
	CookieName        string
}

type Service struct {
	states   LoginStateStore
	sessions SessionStore
	users    IdentityResolver
	key      secrets.MasterKey
	oidc     OIDCClient
	cfg      Config
	clock    func() time.Time
}

func NewService(states LoginStateStore, sessions SessionStore, users IdentityResolver, key secrets.MasterKey, oidc OIDCClient, cfg Config) (*Service, error) {
	if states == nil || sessions == nil || users == nil || oidc == nil || cfg.Authority == nil || cfg.AdmissionLocker == nil || cfg.LoginStateTimeout <= 0 || cfg.CookieName == "" {
		return nil, errors.New("invalid session service")
	}
	return &Service{states: states, sessions: sessions, users: users, key: key, oidc: oidc, cfg: cfg, clock: func() time.Time { return time.Now().UTC() }}, nil
}

// LoginStart contains the authorization URL and a browser-only binding for
// the callback. The binding is an independent random value and must be kept
// in an HttpOnly cookie by the transport.
type LoginStart struct {
	URL     string
	Binding string
}

// BeginLogin creates durable, one-time OIDC state and returns the Dex
// authorization URL plus a browser binding. Only a local return URL is
// accepted; its query and fragment are preserved for browser route state.
func (s *Service) BeginLogin(ctx context.Context, browserFlow, returnPath string) (LoginStart, error) {
	flowHash, ok := browserFlowHash(browserFlow)
	if !ok {
		return LoginStart{}, ErrLoginFailed
	}
	returnPath, err := ValidateReturnPath(returnPath)
	if err != nil {
		return LoginStart{}, err
	}
	state := randomEncoded(stateBytes)
	nonceBytes := randomBytes(stateBytes)
	verifier := randomEncoded(pkceVerifierBytes)
	envelope, err := s.key.Encrypt([]byte(verifier), []byte(stateAAD))
	if err != nil {
		return LoginStart{}, ErrLoginFailed
	}
	now := s.now()
	generation, err := s.states.EnsureBrowserFlow(ctx, flowHash, now)
	if err != nil {
		return LoginStart{}, ErrLoginFailed
	}
	hash := sha256.Sum256([]byte(state))
	binding := randomEncoded(stateBytes)
	bindingHash := sha256.Sum256([]byte(binding))
	if err := s.states.CreateLoginState(ctx, db.LoginStateRecord{
		StateHash: hash[:], Nonce: nonceBytes, PKCEVerifierCiphertext: envelope.Ciphertext,
		PKCEVerifierNonce: envelope.Nonce, ReturnPath: returnPath,
		BindingHash:     bindingHash[:],
		BrowserFlowHash: flowHash, FlowGeneration: generation,
		ExpiresAt: now.Add(s.cfg.LoginStateTimeout),
	}); err != nil {
		return LoginStart{}, ErrLoginFailed
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	location, err := s.oidc.AuthorizationURL(ctx, state, nonce, verifier)
	if err != nil {
		return LoginStart{}, ErrLoginFailed
	}
	return LoginStart{URL: location, Binding: binding}, nil
}

// CompleteLogin atomically consumes state before exchanging the code. A
// replay therefore cannot create a second session even if the provider call
// is retried. The browser binding must match the state initiated in the same
// browser; this prevents an attacker from forwarding their callback to a
// victim and planting the attacker's session.
func (s *Service) CompleteLogin(ctx context.Context, rawState, code, binding, browserFlow, nativeCookie string) (LoginResult, error) {
	if rawState == "" || code == "" || binding == "" {
		return LoginResult{}, failLogin("invalid_callback", ErrLoginFailed)
	}
	flowHash, ok := browserFlowHash(browserFlow)
	if !ok {
		return LoginResult{}, failLogin("browser_flow", ErrInvalidState)
	}
	if _, err := decodeEncoded(rawState, stateBytes); err != nil {
		return LoginResult{}, failLogin("invalid_state", ErrInvalidState)
	}
	hash := sha256.Sum256([]byte(rawState))
	bindingHash := sha256.Sum256([]byte(binding))
	pending, err := s.states.ConsumeLoginState(ctx, hash[:], bindingHash[:], flowHash, s.now())
	if err != nil {
		if errors.Is(err, db.ErrLoginStateNotFound) {
			return LoginResult{}, failLogin("state_rejected", ErrInvalidState)
		}
		return LoginResult{}, failLogin("state_storage", ErrLoginFailed)
	}
	verifierBytes, err := s.key.Decrypt(secrets.Envelope{Version: secrets.CurrentEnvelopeVersion, Nonce: pending.PKCEVerifierNonce, Ciphertext: pending.PKCEVerifierCiphertext}, []byte(stateAAD))
	if err != nil {
		return LoginResult{}, failLogin("proof_decryption", ErrLoginFailed)
	}
	login, err := s.oidc.Exchange(ctx, code, string(verifierBytes), base64.RawURLEncoding.EncodeToString(pending.Nonce))
	clear(verifierBytes)
	identity := login.Identity
	if err != nil || !identity.Valid() || login.SessionID == "" {
		return LoginResult{}, failLogin("provider_exchange_or_claims", ErrLoginFailed)
	}
	var result LoginResult
	finish := func(lockContext context.Context) error {
		var err error
		result, err = s.completeIdentityLogin(lockContext, pending, flowHash, login, nativeCookie)
		return err
	}
	err = s.cfg.AdmissionLocker.Lock(ctx, finish)
	return result, err
}

func (s *Service) completeIdentityLogin(ctx context.Context, pending db.PendingLogin, flowHash []byte, login OIDCLogin, nativeCookie string) (LoginResult, error) {
	identity := login.Identity
	// Bind the verified OIDC identity to this browser's live native session.
	// Recheck under the reset lock before admitting an application binding.
	native, err := s.cfg.Authority.CurrentSession(ctx, nativeCookie, false)
	if err != nil || native.ID != login.SessionID || native.Subject != identity.Subject {
		return LoginResult{}, failLogin("session_authority", ErrUnauthenticated)
	}
	user, err := s.users.ResolveIdentity(ctx, identity)
	if err != nil || user.Status != "active" {
		return LoginResult{}, failLogin("identity_rejected", ErrUnauthenticated)
	}
	token := randomBytes(sessionBytes)
	csrf := randomBytes(csrfBytes)
	tokenHash := sha256.Sum256(token)
	err = s.sessions.CreateSessionForBrowserFlow(ctx, db.SessionRecord{
		TokenHash: tokenHash[:], UserID: user.ID, CSRFSecret: csrf,
		ExpiresAt:       native.AbsoluteExpiresAt,
		DexSessionID:    native.ID,
		BrowserFlowHash: flowHash,
	}, pending.FlowGeneration)
	if err != nil {
		clear(token)
		clear(csrf)
		if errors.Is(err, db.ErrBrowserFlowChanged) {
			return LoginResult{}, failLogin("browser_flow_changed", ErrInvalidState)
		}
		return LoginResult{}, failLogin("session_storage", ErrLoginFailed)
	}
	return LoginResult{
		Token: base64.RawURLEncoding.EncodeToString(token), ReturnPath: pending.ReturnPath,
		ExpiresAt: native.AbsoluteExpiresAt, MustChangePassword: user.MustChangePassword,
	}, nil
}

type LoginResult struct {
	ExpiresAt          time.Time
	Token              string
	ReturnPath         string
	MustChangePassword bool
}

type BrowserSession struct {
	nativeProof      secrets.Secret
	sessionTokenHash secrets.Secret
	User             db.UserRecord
	CSRFToken        string
	Lifetime         AuthoritySession
}

type browserSessionContextKey struct{}

func BrowserSessionFromContext(ctx context.Context) (BrowserSession, bool) {
	browser, ok := ctx.Value(browserSessionContextKey{}).(BrowserSession)
	return browser, ok
}

func WithBrowserSession(ctx context.Context, browser BrowserSession) context.Context {
	return context.WithValue(ctx, browserSessionContextKey{}, browser)
}

func (s *Service) Current(ctx context.Context, token, nativeCookie string) (BrowserSession, error) {
	hash, err := hashSessionToken(token)
	if err != nil {
		return BrowserSession{}, err
	}
	verified, err := s.verifyBinding(ctx, hash[:], nativeCookie, false)
	if err != nil {
		return BrowserSession{}, err
	}
	return BrowserSession{
		nativeProof:      secrets.NewSecret([]byte(nativeCookie)),
		sessionTokenHash: secrets.NewSecret(hash[:]),
		User:             verified.user,
		CSRFToken:        base64.RawURLEncoding.EncodeToString(verified.binding.CSRFSecret),
		Lifetime:         verified.lifetime,
	}, nil
}

// Revalidate returns the current user bound to the original browser session.
// The caller holds the identity-mutation lock to exclude concurrent resets.
func (s *Service) Revalidate(ctx context.Context, browser BrowserSession) (db.UserRecord, error) {
	current, err := s.verifyBrowser(ctx, browser, false)
	if err != nil {
		return db.UserRecord{}, err
	}
	if current.lifetime.ID != browser.Lifetime.ID || current.user.ID != browser.User.ID {
		return db.UserRecord{}, ErrUnauthenticated
	}
	return current.user, nil
}

type verifiedBinding struct {
	binding  db.SessionBinding
	user     db.UserRecord
	lifetime AuthoritySession
}

func (s *Service) verifyBrowser(ctx context.Context, browser BrowserSession, activity bool) (verifiedBinding, error) {
	hash := browser.sessionTokenHash.Bytes()
	defer clear(hash)
	if len(hash) != sha256.Size {
		return verifiedBinding{}, ErrUnauthenticated
	}
	return s.verifyBinding(ctx, hash, string(browser.nativeProof.Bytes()), activity)
}

func (s *Service) verifyBinding(ctx context.Context, hash []byte, nativeCookie string, activity bool) (verifiedBinding, error) {
	binding, user, err := s.loadBinding(ctx, hash)
	if err != nil {
		return verifiedBinding{}, err
	}
	native, err := s.cfg.Authority.CurrentSession(ctx, nativeCookie, activity)
	if err != nil {
		return verifiedBinding{}, err
	}
	if native.ID != binding.DexSessionID {
		return verifiedBinding{}, ErrUnauthenticated
	}
	return verifiedBinding{binding: binding, user: user, lifetime: native}, nil
}

func (s *Service) loadBinding(ctx context.Context, hash []byte) (db.SessionBinding, db.UserRecord, error) {
	binding, user, err := s.sessions.SessionByTokenHash(ctx, hash)
	if errors.Is(err, db.ErrSessionNotFound) {
		return db.SessionBinding{}, db.UserRecord{}, ErrSessionExpired
	}
	if err != nil {
		return db.SessionBinding{}, db.UserRecord{}, ErrOIDCProvider
	}
	return binding, user, nil
}

// RecordActivity extends only the canonical Dex idle deadline. Authentication
// checks and background reads never imply user activity.
func (s *Service) RecordActivity(ctx context.Context, browser BrowserSession) (AuthoritySession, error) {
	current, err := s.verifyBrowser(ctx, browser, true)
	return current.lifetime, err
}

// Logout accepts a CSRF-verified local binding to invalidate the browser flow.
// The binding already records the native session that this browser can revoke.
func (s *Service) Logout(ctx context.Context, token, csrf string) (db.UserRecord, error) {
	hash, err := hashSessionToken(token)
	if err != nil {
		return db.UserRecord{}, err
	}
	binding, user, err := s.loadBinding(ctx, hash[:])
	if err != nil {
		return db.UserRecord{}, err
	}
	if !validCSRF(base64.RawURLEncoding.EncodeToString(binding.CSRFSecret), csrf) {
		return db.UserRecord{}, ErrCSRF
	}
	if binding.DexSessionID == "" || len(binding.BrowserFlowHash) != sha256.Size {
		return db.UserRecord{}, ErrUnauthenticated
	}
	if err := s.sessions.LogoutBrowserFlow(ctx, binding.BrowserFlowHash, s.now()); err != nil {
		return user, err
	}
	if err := s.cfg.Authority.RevokeBrowserSession(ctx, binding.DexSessionID); err != nil {
		return user, ErrDexRevocation
	}
	return user, nil
}

func (s *Service) LogoutRequest(r *http.Request) (db.UserRecord, error) {
	if r == nil {
		return db.UserRecord{}, ErrUnauthenticated
	}
	return s.Logout(r.Context(), s.bindingCookie(r), r.Header.Get(CSRFHeaderName))
}

func (s *Service) CookieName() string {
	return s.cfg.CookieName
}

// LoginStateTimeout is the server-side lifetime of the browser binding.
func (s *Service) LoginStateTimeout() time.Duration {
	return s.cfg.LoginStateTimeout
}

func browserFlowHash(value string) ([]byte, bool) {
	decoded, err := decodeEncoded(value, stateBytes)
	if err != nil {
		return nil, false
	}
	hash := sha256.Sum256(decoded)
	clear(decoded)
	return hash[:], true
}

func hashSessionToken(token string) ([sha256.Size]byte, error) {
	decoded, err := decodeEncoded(token, sessionBytes)
	if err != nil {
		return [sha256.Size]byte{}, ErrUnauthenticated
	}
	defer clear(decoded)
	return sha256.Sum256(decoded), nil
}

func (s *Service) bindingCookie(r *http.Request) string {
	cookie, err := r.Cookie(s.cfg.CookieName)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// AuthenticateRequest loads the browser session from its cookies.
func (s *Service) AuthenticateRequest(r *http.Request) (BrowserSession, error) {
	if r == nil {
		return BrowserSession{}, ErrUnauthenticated
	}
	nativeCookie, err := r.Cookie(DexCookieName)
	if err != nil {
		return BrowserSession{}, ErrUnauthenticated
	}
	return s.Current(r.Context(), s.bindingCookie(r), nativeCookie.Value)
}

func CheckCSRF(browser BrowserSession, supplied string) bool {
	return validCSRF(browser.CSRFToken, supplied)
}

func ValidateReturnPath(value string) (string, error) {
	if value == "" {
		return "/", nil
	}
	parsed, err := url.Parse(value)
	// Browsers normalize backslashes to slashes while resolving HTTP(S) URLs.
	// Reject them after URL parsing as well as in the raw value so a path such
	// as /%5cevil.example cannot become a scheme-relative redirect.
	if err != nil || strings.Contains(value, "\\") || strings.Contains(parsed.Path, "\\") || parsed.IsAbs() || parsed.Host != "" || parsed.User != nil || !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") {
		return "", ErrInvalidReturnPath
	}

	// Authentication endpoints are transitions, never signed-in destinations.
	// In particular, an expired/logout page must not be revisited after login.
	pathname := path.Clean(parsed.Path)
	for _, prefix := range []string{"/auth", "/session"} {
		if pathname == prefix || strings.HasPrefix(pathname, prefix+"/") {
			return "/", nil
		}
	}
	returnPath := parsed.EscapedPath()
	if parsed.RawQuery != "" {
		returnPath += "?" + parsed.RawQuery
	}
	if parsed.Fragment != "" {
		returnPath += "#" + parsed.EscapedFragment()
	}
	return returnPath, nil
}

func randomEncoded(size int) string {
	value := randomBytes(size)
	defer clear(value)
	return base64.RawURLEncoding.EncodeToString(value)
}

func randomBytes(size int) []byte {
	value := make([]byte, size)
	rand.Read(value)
	return value
}

func (s *Service) now() time.Time {
	return s.clock().UTC()
}

func decodeEncoded(value string, size int) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != size {
		return nil, ErrInvalidState
	}
	return decoded, nil
}

func validCSRF(expected, supplied string) bool {
	if expected == "" || supplied == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(supplied)) == 1
}
