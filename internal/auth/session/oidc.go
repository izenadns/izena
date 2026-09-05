package session

import (
	"context"
	"errors"

	"github.com/izenadns/izena/internal/auth/claims"
)

var (
	ErrOIDCProvider = errors.New("oidc provider unavailable")
	ErrOIDCIdentity = errors.New("invalid oidc identity")
)

// OIDCClient is the project-owned OIDC adapter. Implementations hide Dex and
// verify issuer, audience, signature, and nonce before returning an identity.
type OIDCClient interface {
	AuthorizationURL(ctx context.Context, state, nonce, verifier string) (string, error)
	Exchange(context.Context, string, string, string) (OIDCLogin, error)
}

type OIDCLogin struct {
	Identity  claims.Identity
	SessionID string
}
