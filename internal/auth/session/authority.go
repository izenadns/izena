package session

import (
	"context"
	"errors"
	"time"

	"github.com/izenadns/izena/internal/auth/claims"
)

var (
	ErrOIDCProvider        = errors.New("oidc provider unavailable")
	ErrActivityUnavailable = errors.New("session activity unavailable")
)

type OIDCLogin struct {
	Identity  claims.Identity
	SessionID string
}

// AuthoritySession describes the canonical identity-provider session. Izena's
// browser binding has no independent authentication lifetime.
type AuthoritySession struct {
	ID                string
	ConnectorID       string
	AccountID         string
	IdleExpiresAt     time.Time
	AbsoluteExpiresAt time.Time
}

// BrowserAuthority verifies login claims and owns the native browser session.
type BrowserAuthority interface {
	AuthorizationURL(ctx context.Context, state, nonce, verifier string) (string, error)
	Exchange(ctx context.Context, code, verifier, nonce string) (OIDCLogin, error)
	// Activity is allowed only after the callback accepts the verified session ID.
	CurrentSession(ctx context.Context, proof string, bind func(string) (activity bool, err error)) (AuthoritySession, error)
	RevokeBrowserSession(context.Context, string) error
}
