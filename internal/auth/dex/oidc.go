package dex

import (
	"cmp"
	"context"
	"net/url"
	"slices"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/dexidp/dex/server/introspection"
	dexoauth "github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/izenadns/izena/internal/auth/claims"
	"github.com/izenadns/izena/internal/auth/session"
	"golang.org/x/oauth2"
)

func (r *Runtime) AuthorizationURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	current := r.currentIssuer()
	if ctx.Err() != nil || current == nil {
		return "", session.ErrOIDCProvider
	}
	options := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if len(r.DirectoryGroupProviders()) > 0 {
		// Dex checks max_age before reusing a session and preserves it when
		// the user switches from the password form to OIDC.
		options = append(options, oauth2.SetAuthURLParam("max_age", "0"))
	}
	return current.oidcConfig.AuthCodeURL(state, options...), nil
}

func (r *Runtime) Exchange(ctx context.Context, code, verifier, nonce string) (session.OIDCLogin, error) {
	current := r.currentIssuer()
	if current == nil || len(code) > dexTokenInputLimit {
		return session.OIDCLogin{}, session.ErrLoginFailed
	}
	var token tokens.Response
	if !postDex(ctx, current.server, dexTokenPath, url.Values{
		"grant_type": {dexoauth.GrantTypeAuthorizationCode}, "code": {code}, "code_verifier": {verifier},
		"client_id": {current.oidcConfig.ClientID}, "client_secret": {current.oidcConfig.ClientSecret},
		"redirect_uri": {current.oidcConfig.RedirectURL},
	}, &token) {
		return session.OIDCLogin{}, session.ErrLoginFailed
	}
	ctx, cancel := context.WithTimeout(ctx, backchannelTimeout)
	defer cancel()
	verified, err := current.idTokenVerifier.Verify(ctx, token.IDToken)
	if err != nil || ctx.Err() != nil || verified.Nonce != nonce {
		return session.OIDCLogin{}, session.ErrLoginFailed
	}
	var identityClaims introspection.IntrospectionExtra
	if err := verified.Claims(&identityClaims); err != nil || identityClaims.SessionID == "" || identityClaims.FederatedIDClaims == nil {
		return session.OIDCLogin{}, session.ErrLoginFailed
	}
	account := identityClaims.FederatedIDClaims
	var groups []string
	if slices.Contains(r.DirectoryGroupProviders(), account.ConnectorID) {
		// A later Dex sign-in can finish before this callback. Only apply the
		// signed groups if they still match Dex's latest provider assertion.
		latest, err := current.store.GetUserIdentity(ctx, account.UserID, account.ConnectorID)
		if err != nil || !slices.Equal(groupSet(latest.Claims.Groups), groupSet(identityClaims.Groups)) {
			return session.OIDCLogin{}, session.ErrLoginFailed
		}
		groups = slices.DeleteFunc(identityClaims.Groups, func(group string) bool { return !claims.ValidKey(group) })
	}
	identity := claims.Identity{
		Issuer: verified.Issuer, Provider: account.ConnectorID,
		AccountID: account.UserID,
		Email:     identityClaims.Email, EmailVerified: identityClaims.EmailVerified != nil && *identityClaims.EmailVerified,
		DisplayName: cmp.Or(identityClaims.Name, identityClaims.PreferredUsername),
		Groups:      groups,
	}
	return session.OIDCLogin{Identity: identity, SessionID: identityClaims.SessionID}, nil
}

func groupSet(groups []string) []string {
	sorted := slices.Clone(groups)
	slices.Sort(sorted)
	return slices.Compact(sorted)
}
