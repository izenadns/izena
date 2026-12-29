package session

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/db"
)

var (
	ErrOIDCProvider        = errors.New("oidc provider unavailable")
	ErrActivityUnavailable = errors.New("session activity unavailable")
)

type OIDCLogin struct {
	Identity  claims.Identity
	SessionID string
}

// AuthoritySession carries the issuer's deadlines and original connector
// account. A binding has no independent authentication lifetime.
type AuthoritySession struct {
	ID                string
	Issuer            string
	Provider          string
	AccountID         string
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
}

func (s AuthoritySession) ValidAt(now time.Time) bool {
	return s.ID != "" && s.Provider != "" && claims.ValidKey(s.AccountID) &&
		s.IdleExpiresAt.After(now) && s.AbsoluteExpiresAt.After(now)
}

// Check the same stable account on every read, including the callback Dex
// invokes before renewing the session. A matching email alone is insufficient.
func (s AuthoritySession) owns(user db.UserRecord) bool {
	if user.ID == uuid.Nil || user.Status != "active" || user.IdentityProvider != s.Provider {
		return false
	}
	if s.Provider == "local" {
		return s.AccountID == user.ID.String()
	}
	if s.Provider != "oidc" && s.Provider != "ldap" || !claims.ValidKey(s.Issuer) {
		return false
	}
	key := claims.UpstreamKey(s.Issuer, s.Provider, s.AccountID)
	return bytes.Equal(user.UpstreamKey, key[:])
}

// BrowserAuthority verifies OIDC claims and owns the native browser session.
type BrowserAuthority interface {
	AuthorizationURL(ctx context.Context, state, nonce, verifier string) (string, error)
	Exchange(ctx context.Context, code, verifier, nonce string) (OIDCLogin, error)
	// CurrentSession accepts renewal only after bind verifies the native
	// identity and the caller's activity token. A nil bind is read-only.
	CurrentSession(ctx context.Context, proof string, bind func(AuthoritySession) (bool, error)) (AuthoritySession, error)
	RevokeBrowserSession(ctx context.Context, id string) error
}
