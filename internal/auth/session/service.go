// Package session binds a completed OIDC exchange to a native browser session.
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
	ErrInvalidReturnPath      = errors.New("invalid login return path")
	ErrInvalidState           = errors.New("invalid login state")
	ErrLoginFailed            = errors.New("login failed")
	ErrUnauthenticated        = errors.New("unauthenticated")
	ErrPasswordChangeRequired = errors.New("password_change_required")
	ErrSessionExpired         = errors.New("session expired")
	ErrCSRF                   = errors.New("csrf validation failed")
	ErrDexRevocation          = errors.New("dex session revocation failed")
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

func (s *Service) CookieName() string {
	return s.cfg.CookieName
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

// VerifiedBrowserUser returns the user bound to a verified browser request.
// Mutations require a verified binding inside the active lock scope.
func VerifiedBrowserUser(ctx context.Context, requireRevalidation bool) (db.UserRecord, bool) {
	browser, ok := BrowserSessionFromContext(ctx)
	if !ok || browser.nativeProof.IsZero() || browser.User.ID == uuid.Nil || browser.User.Status != "active" || ctx.Err() != nil ||
		requireRevalidation && (browser.revalidation == nil || browser.revalidation.Err() != nil) {
		return db.UserRecord{}, false
	}
	return browser.User, true
}

func ValidBrowserFlow(value string) bool {
	flow := decodeBrowserFlow(value)
	clear(flow)
	return flow != nil
}

// BeginLogin only binds state after the browser has returned its shared
// cookie. Each attempt has independent one-time state and a PKCE verifier.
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
	stateHash := sha256.Sum256([]byte(state))
	flowHash := sha256.Sum256(flow)
	location, err := s.authority.AuthorizationURL(ctx, state, base64.RawURLEncoding.EncodeToString(stateHash[:]), loginVerifier(flow, state))
	if err != nil {
		return "", ErrOIDCProvider
	}
	if err := s.store.CreateLoginState(ctx, db.LoginStateRecord{
		StateHash: stateHash[:], ReturnPath: returnPath, BrowserFlowHash: flowHash[:], ExpiresAt: time.Now().UTC().Add(s.cfg.LoginStateTimeout),
	}); err != nil {
		return "", ErrOIDCProvider
	}
	return location, nil
}

type LoginResult struct {
	ReturnPath         string
	MustChangePassword bool
}

// CompleteLogin consumes login state, projects a verified identity and
// synchronizes directory memberships under the same lock as logout and resets.
func (s *Service) CompleteLogin(ctx context.Context, state, code, browserFlow, cookie string) (LoginResult, error) {
	flow := decodeBrowserFlow(browserFlow)
	defer clear(flow)
	if len(state) != base64.RawURLEncoding.EncodedLen(secretBytes) || flow == nil || code == "" || cookie == "" {
		return LoginResult{}, ErrUnauthenticated
	}
	stateHash := sha256.Sum256([]byte(state))
	flowHash := sha256.Sum256(flow)
	var result LoginResult
	err := s.cfg.AdmissionLocker.Lock(ctx, func(ctx context.Context) error {
		returnPath, err := s.store.ConsumeLoginState(ctx, stateHash[:], flowHash[:], time.Now().UTC())
		if err != nil {
			return err
		}
		login, err := s.authority.Exchange(ctx, code, loginVerifier(flow, state), base64.RawURLEncoding.EncodeToString(stateHash[:]))
		identity := login.Identity
		if err != nil || !identity.Valid() || identity.Email == "" || !identity.EmailVerified {
			return ErrUnauthenticated
		}
		native, err := s.authority.CurrentSession(ctx, cookie, nil)
		if err != nil {
			return err
		}
		if login.SessionID != native.ID || native.Issuer != identity.Issuer || native.Provider != identity.Provider ||
			native.AccountID != identity.AccountID || !native.ValidAt(time.Now()) {
			return ErrUnauthenticated
		}
		user, err := s.users.ResolveIdentity(ctx, identity)
		if err != nil || !native.owns(user) || user.NormalizedEmail != strings.ToLower(identity.Email) {
			return ErrUnauthenticated
		}
		if s.cfg.SyncDirectoryGroups != nil {
			if err := s.cfg.SyncDirectoryGroups(ctx, user, identity.Groups); err != nil {
				return ErrOIDCProvider
			}
		}
		var csrf [secretBytes]byte
		rand.Read(csrf[:])
		defer clear(csrf[:])
		if err := s.store.CreateSession(ctx, db.SessionRecord{
			UserID: user.ID, DexSessionID: native.ID, CSRFSecret: csrf[:],
			BrowserFlowHash: flowHash[:], ExpiresAt: native.AbsoluteExpiresAt,
		}); err != nil {
			return err
		}
		result = LoginResult{ReturnPath: returnPath, MustChangePassword: user.MustChangePassword}
		return nil
	})
	if err != nil {
		return LoginResult{}, classify(err)
	}
	return result, nil
}

// Current validates the browser binding. Only the explicit, same-origin
// activity operation supplies a CSRF token for renewal.
func (s *Service) Current(ctx context.Context, cookie, activityCSRF string) (BrowserSession, error) {
	var browser BrowserSession
	native, err := s.authority.CurrentSession(ctx, cookie, func(verified AuthoritySession) (bool, error) {
		binding, user, err := s.store.SessionBinding(ctx, verified.ID, nil)
		if err != nil {
			return false, err
		}
		if binding.DexSessionID != verified.ID || !verified.owns(user) || !verified.ValidAt(time.Now()) {
			return false, ErrUnauthenticated
		}
		browser = BrowserSession{User: user, CSRFToken: base64.RawURLEncoding.EncodeToString(binding.CSRFSecret)}
		return CheckCSRF(browser, activityCSRF), nil
	})
	if err != nil {
		return BrowserSession{}, classify(err)
	}
	browser.nativeProof = secrets.NewSecret([]byte(cookie))
	browser.IdleExpiresAt, browser.AbsoluteExpiresAt = native.IdleExpiresAt, native.AbsoluteExpiresAt
	return browser, nil
}

// Revalidate refreshes the browser binding and Dex's native session.
// The caller holds the identity-mutation lock to exclude concurrent resets.
func (s *Service) Revalidate(ctx context.Context, browser BrowserSession) (BrowserSession, error) {
	current, err := s.recheck(ctx, browser)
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
	err := s.CheckRead(ctx, browser)
	if errors.Is(err, ErrPasswordChangeRequired) {
		return ErrUnauthenticated
	}
	return err
}

// CheckRead preserves the reason a verified browser cannot receive a read.
func (s *Service) CheckRead(ctx context.Context, browser BrowserSession) error {
	current, err := s.recheck(ctx, browser)
	if err != nil {
		return err
	}
	if current.User.MustChangePassword {
		return ErrPasswordChangeRequired
	}
	return nil
}

// recheck reads the current native session without renewing it or granting
// permission to mutate. Only Revalidate adds a lock-scoped proof.
func (s *Service) recheck(ctx context.Context, browser BrowserSession) (BrowserSession, error) {
	if browser.nativeProof.IsZero() {
		return BrowserSession{}, ErrUnauthenticated
	}
	proof := browser.nativeProof.Bytes()
	defer clear(proof)
	current, err := s.Current(ctx, string(proof), "")
	if err != nil {
		return BrowserSession{}, err
	}
	if current.User.ID != browser.User.ID || !CheckCSRF(current, browser.CSRFToken) {
		return BrowserSession{}, ErrUnauthenticated
	}
	return current, nil
}

func CheckCSRF(browser BrowserSession, supplied string) bool {
	return validCSRF(browser.CSRFToken, supplied)
}

func validCSRF(expected, supplied string) bool {
	return supplied != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(supplied)) == 1
}

// Logout can find the last completed binding by flow when another tab has
// replaced the native cookie. Only logout may use this fallback, with CSRF.
func (s *Service) Logout(ctx context.Context, cookie, browserFlow, csrf string) (db.UserRecord, error) {
	var user db.UserRecord
	flow := decodeBrowserFlow(browserFlow)
	var flowHash []byte
	if flow != nil {
		hash := sha256.Sum256(flow)
		clear(flow)
		flowHash = hash[:]
	} else if cookie == "" {
		return db.UserRecord{}, ErrUnauthenticated
	}
	err := s.cfg.AdmissionLocker.Lock(ctx, func(ctx context.Context) error {
		native, err := s.authority.CurrentSession(ctx, cookie, nil)
		if err != nil && flowHash == nil {
			return err
		}
		binding, owner, err := s.store.SessionBinding(ctx, native.ID, flowHash)
		if err != nil {
			return err
		}
		if !validCSRF(base64.RawURLEncoding.EncodeToString(binding.CSRFSecret), csrf) {
			return ErrCSRF
		}
		user = owner
		if err := s.store.LogoutBrowserFlow(ctx, binding.BrowserFlowHash); err != nil {
			return err
		}
		// The binding and pending callbacks are gone even on native failure.
		if err := s.authority.RevokeBrowserSession(ctx, binding.DexSessionID); err != nil {
			return ErrDexRevocation
		}
		return nil
	})
	return user, classify(err)
}

func classify(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrSessionExpired), errors.Is(err, db.ErrSessionNotFound):
		return ErrSessionExpired
	case errors.Is(err, ErrActivityUnavailable):
		return ErrActivityUnavailable
	case errors.Is(err, ErrUnauthenticated), errors.Is(err, db.ErrLoginStateNotFound):
		return ErrUnauthenticated
	case errors.Is(err, ErrCSRF):
		return ErrCSRF
	case errors.Is(err, ErrDexRevocation):
		return ErrDexRevocation
	default:
		return ErrOIDCProvider
	}
}

func decodeBrowserFlow(value string) []byte {
	if len(value) != base64.RawURLEncoding.EncodedLen(secretBytes) {
		return nil
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != secretBytes {
		return nil
	}
	return decoded
}

func ValidateReturnPath(value string) (string, error) {
	if value == "" {
		return "/", nil
	}
	parsed, err := url.Parse(value)
	// Browsers normalize backslashes to slashes while resolving HTTP(S) URLs.
	// Reject them after URL parsing as well as in the raw value so a path such
	// as /%5cevil.example cannot become a scheme-relative redirect.
	if err != nil || !strings.HasPrefix(value, "/") || strings.Contains(value, "\\") || strings.Contains(parsed.Path, "\\") || parsed.IsAbs() || parsed.Host != "" || parsed.User != nil || !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") {
		return "", ErrInvalidReturnPath
	}

	// Authentication endpoints are transitions, never signed-in destinations.
	// In particular, an expired/logout page must not be revisited after login.
	pathname := path.Clean(parsed.Path)
	for _, prefix := range []string{"/auth", "/session", "/token", "/callback", "/logout", "/approval", "/device", "/keys", "/userinfo", "/.well-known", "/api", "/health", "/healthz", "/readyz", "/debug", "/metrics", "/static", "/theme"} {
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
