// Package session owns the browser OIDC flow and server-side sessions.
// Its interfaces keep Dex and database implementation details out of handlers.
package session

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/secrets"
	"golang.org/x/oauth2"
)

const (
	secretBytes    = 32
	CSRFHeaderName = "X-CSRF-Token"
)

func BrowserCookieName(publicURL string) string {
	if strings.HasPrefix(strings.ToLower(publicURL), "https://") {
		return "__Host-izena_session"
	}
	return "izena_session"
}

var (
	ErrInvalidReturnPath = errors.New("invalid login return path")
	ErrInvalidState      = errors.New("invalid login state")
	ErrLoginFailed       = errors.New("login failed")
	ErrUnauthenticated   = errors.New("unauthenticated")
	ErrSessionExpired    = errors.New("session expired")
	ErrCSRF              = errors.New("csrf validation failed")
	ErrDexRevocation     = errors.New("dex session revocation failed")
)

// Store persists one-time OIDC state and the application's browser bindings.
type Store interface {
	CreateLoginState(context.Context, db.LoginStateRecord) error
	ConsumeLoginState(ctx context.Context, stateHash, flowHash []byte, now time.Time) (string, error)
	SessionBinding(ctx context.Context, id string, flowHash []byte) (db.SessionBinding, db.UserRecord, error)
	CreateSession(context.Context, db.SessionRecord) error
	LogoutBrowserFlow(context.Context, []byte) error
}

// IdentityResolver maps a verified identity to its application user.
type IdentityResolver interface {
	ResolveIdentity(context.Context, claims.Identity) (db.UserRecord, error)
}

type Config struct {
	AdmissionLocker     locking.Locker
	LoginStateTimeout   time.Duration
	CookieName          string
	SyncDirectoryGroups func(context.Context, db.UserRecord, []string) error
}

type Service struct {
	store     Store
	users     IdentityResolver
	authority BrowserAuthority
	cfg       Config
}

func NewService(store Store, users IdentityResolver, authority BrowserAuthority, cfg Config) (*Service, error) {
	if store == nil || users == nil || authority == nil || cfg.AdmissionLocker == nil || cfg.LoginStateTimeout <= 0 || cfg.CookieName == "" {
		return nil, errors.New("invalid session service")
	}
	return &Service{store: store, users: users, authority: authority, cfg: cfg}, nil
}

// BeginLogin creates durable, one-time OIDC state and returns the Dex
// authorization URL. The browser flow supplies the secret for PKCE.
func (s *Service) BeginLogin(ctx context.Context, browserFlow, returnPath string) (string, error) {
	flow := decodeBrowserFlow(browserFlow)
	if flow == nil {
		return "", ErrInvalidState
	}
	defer clear(flow)
	returnPath, err := ValidateReturnPath(returnPath)
	if err != nil {
		return "", err
	}
	state := oauth2.GenerateVerifier()
	flowHash := sha256.Sum256(flow)
	stateHash := sha256.Sum256([]byte(state))
	location, err := s.authority.AuthorizationURL(ctx, state, base64.RawURLEncoding.EncodeToString(stateHash[:]), loginVerifier(flow, state))
	if err != nil {
		return "", ErrLoginFailed
	}
	if err := s.store.CreateLoginState(ctx, db.LoginStateRecord{
		StateHash: stateHash[:], ReturnPath: returnPath,
		BrowserFlowHash: flowHash[:], ExpiresAt: time.Now().UTC().Add(s.cfg.LoginStateTimeout),
	}); err != nil {
		return "", ErrLoginFailed
	}
	return location, nil
}

// CompleteLogin consumes state for the initiating browser before exchanging
// the code with the same per-attempt PKCE verifier.
func (s *Service) CompleteLogin(ctx context.Context, state, code, browserFlow, nativeCookie string) (LoginResult, error) {
	if state == "" || code == "" {
		return LoginResult{}, ErrLoginFailed
	}
	flow := decodeBrowserFlow(browserFlow)
	defer clear(flow)
	if flow == nil || len(state) != base64.RawURLEncoding.EncodedLen(secretBytes) {
		return LoginResult{}, ErrInvalidState
	}
	flowHash := sha256.Sum256(flow)
	stateHash := sha256.Sum256([]byte(state))
	var result LoginResult
	// Consume the callback under the same lock as logout and credential resets.
	err := s.cfg.AdmissionLocker.Lock(ctx, func(ctx context.Context) error {
		returnPath, err := s.store.ConsumeLoginState(ctx, stateHash[:], flowHash[:], time.Now().UTC())
		if errors.Is(err, db.ErrLoginStateNotFound) {
			return ErrInvalidState
		}
		if err != nil {
			return ErrLoginFailed
		}
		login, err := s.authority.Exchange(ctx, code, loginVerifier(flow, state), base64.RawURLEncoding.EncodeToString(stateHash[:]))
		if err != nil || login.Identity.AccountID == "" {
			return ErrLoginFailed
		}
		identity := login.Identity
		// Bind the verified OIDC identity to this browser's live native session.
		native, err := s.authority.CurrentSession(ctx, nativeCookie, nil)
		if err != nil || native.ID != login.SessionID || native.Provider != identity.Provider || native.AccountID != identity.AccountID {
			return ErrUnauthenticated
		}
		user, err := s.users.ResolveIdentity(ctx, identity)
		if err != nil || user.Status != "active" {
			return ErrUnauthenticated
		}
		if s.cfg.SyncDirectoryGroups != nil {
			if err := s.cfg.SyncDirectoryGroups(ctx, user, identity.Groups); err != nil {
				return ErrLoginFailed
			}
		}
		csrf := make([]byte, secretBytes)
		rand.Read(csrf)
		defer clear(csrf)
		if err := s.store.CreateSession(ctx, db.SessionRecord{
			UserID: user.ID, CSRFSecret: csrf, DexSessionID: native.ID,
			ExpiresAt: native.AbsoluteExpiresAt, BrowserFlowHash: flowHash[:],
		}); err != nil {
			return ErrLoginFailed
		}
		result = LoginResult{ReturnPath: returnPath, MustChangePassword: user.MustChangePassword}
		return nil
	})
	return result, err
}

type LoginResult struct {
	ReturnPath         string
	MustChangePassword bool
}

type BrowserSession struct {
	nativeProof       secrets.Secret
	revalidation      context.Context
	User              db.UserRecord
	CSRFToken         string
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
}

type browserSessionContextKey struct{}

func BrowserSessionFromContext(ctx context.Context) (BrowserSession, bool) {
	browser, ok := ctx.Value(browserSessionContextKey{}).(BrowserSession)
	return browser, ok
}

func WithBrowserSession(ctx context.Context, browser BrowserSession) context.Context {
	return context.WithValue(ctx, browserSessionContextKey{}, browser)
}

// VerifiedBrowserUser returns the active user bound to a verified browser request.
// Mutations require a verified binding inside the active lock scope.
func VerifiedBrowserUser(ctx context.Context, requireRevalidation bool) (db.UserRecord, bool) {
	browser, ok := BrowserSessionFromContext(ctx)
	if !ok || browser.nativeProof.IsZero() || browser.User.ID == uuid.Nil || browser.User.Status != "active" || ctx.Err() != nil ||
		requireRevalidation && (browser.revalidation == nil || browser.revalidation.Err() != nil) {
		return db.UserRecord{}, false
	}
	return browser.User, true
}

// Current validates the browser binding. Only the explicit, same-origin
// activity operation supplies a CSRF token for renewal.
func (s *Service) Current(ctx context.Context, nativeCookie, activityCSRF string) (BrowserSession, error) {
	var browser BrowserSession
	native, err := s.authority.CurrentSession(ctx, nativeCookie, func(id string) (bool, error) {
		binding, user, err := s.store.SessionBinding(ctx, id, nil)
		if errors.Is(err, db.ErrSessionNotFound) {
			return false, ErrSessionExpired
		}
		if err != nil {
			return false, ErrOIDCProvider
		}
		browser.User = user
		browser.CSRFToken = base64.RawURLEncoding.EncodeToString(binding.CSRFSecret)
		return validCSRF(browser.CSRFToken, activityCSRF), nil
	})
	if err != nil {
		return BrowserSession{}, err
	}
	browser.nativeProof = secrets.NewSecret([]byte(nativeCookie))
	browser.IdleExpiresAt, browser.AbsoluteExpiresAt = native.IdleExpiresAt, native.AbsoluteExpiresAt
	return browser, nil
}

// Revalidate refreshes the browser binding and Dex's native session.
// The caller holds the identity-mutation lock to exclude concurrent resets.
func (s *Service) Revalidate(ctx context.Context, browser BrowserSession) (BrowserSession, error) {
	current, err := s.Recheck(ctx, browser)
	if err != nil {
		return BrowserSession{}, err
	}
	current.revalidation = ctx
	return current, nil
}

// CheckBrowser confirms that the same principal can still receive a read.
// It neither renews idle time nor grants mutation authority.
func (s *Service) CheckBrowser(ctx context.Context, id uuid.UUID) error {
	browser, ok := BrowserSessionFromContext(ctx)
	if !ok || id == uuid.Nil || browser.User.ID != id {
		return ErrUnauthenticated
	}
	current, err := s.Recheck(ctx, browser)
	if err != nil {
		return err
	}
	if current.User.Status != "active" || current.User.MustChangePassword {
		return ErrUnauthenticated
	}
	return nil
}

func (s *Service) Recheck(ctx context.Context, browser BrowserSession) (BrowserSession, error) {
	if browser.nativeProof.IsZero() {
		return BrowserSession{}, ErrUnauthenticated
	}
	proof := browser.nativeProof.Bytes()
	defer clear(proof)
	current, err := s.Current(ctx, string(proof), "")
	if err != nil {
		return BrowserSession{}, err
	}
	if current.User.ID != browser.User.ID {
		return BrowserSession{}, ErrUnauthenticated
	}
	return current, nil
}

// Logout uses the browser flow when another tab replaced the Dex cookie with
// one from a pending login. Either lookup still requires the binding's CSRF secret.
func (s *Service) Logout(ctx context.Context, nativeCookie, browserFlow, csrf string) (db.UserRecord, error) {
	flowHash := hashEncoded(browserFlow)
	if flowHash == nil && nativeCookie == "" {
		return db.UserRecord{}, ErrUnauthenticated
	}
	var user db.UserRecord
	err := s.cfg.AdmissionLocker.Lock(ctx, func(ctx context.Context) error {
		native, err := s.authority.CurrentSession(ctx, nativeCookie, nil)
		if flowHash == nil && errors.Is(err, ErrOIDCProvider) {
			return err
		}
		binding, owner, err := s.store.SessionBinding(ctx, native.ID, flowHash)
		if errors.Is(err, db.ErrSessionNotFound) {
			return ErrSessionExpired
		}
		if err != nil {
			return ErrOIDCProvider
		}
		if !validCSRF(base64.RawURLEncoding.EncodeToString(binding.CSRFSecret), csrf) {
			return ErrCSRF
		}
		user = owner
		if err := s.store.LogoutBrowserFlow(ctx, binding.BrowserFlowHash); err != nil {
			return err
		}
		if err := s.authority.RevokeBrowserSession(ctx, binding.DexSessionID); err != nil {
			return ErrDexRevocation
		}
		return nil
	})
	return user, err
}

func (s *Service) CookieName() string {
	return s.cfg.CookieName
}

func hashEncoded(value string) []byte {
	decoded := decodeBrowserFlow(value)
	if decoded == nil {
		return nil
	}
	hash := sha256.Sum256(decoded)
	clear(decoded)
	return hash[:]
}

func decodeBrowserFlow(value string) []byte {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != secretBytes {
		return nil
	}
	return decoded
}

func ValidBrowserFlow(value string) bool {
	flow := decodeBrowserFlow(value)
	clear(flow)
	return flow != nil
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
	parsed.ForceQuery = false
	return parsed.String(), nil
}

func loginVerifier(flow []byte, state string) string {
	mac := hmac.New(sha256.New, flow)
	_, _ = mac.Write([]byte("izena:oidc:pkce:" + state))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func validCSRF(expected, supplied string) bool {
	return expected != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(supplied)) == 1
}
