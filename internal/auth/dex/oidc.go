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

func (i *Runtime) AuthorizationURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	r := i.currentIssuer()
	if r == nil || ctx.Err() != nil {
		return "", session.ErrOIDCProvider
	}
	options := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if len(i.DirectoryGroupProviders()) > 0 {
		// Dex checks max_age before reusing a session and preserves it when
		// the user switches from the password form to OIDC.
		options = append(options, oauth2.SetAuthURLParam("max_age", "0"))
	}
	return r.client.AuthCodeURL(state, options...), nil
}

// Exchange keeps both the client secret and returned tokens inside the
// process. The caller must bind the result to the same live Dex session.
func (i *Runtime) Exchange(ctx context.Context, code, verifier, nonce string) (session.OIDCLogin, error) {
	r := i.currentIssuer()
	if r == nil || code == "" || len(code) > dexTokenInputLimit || verifier == "" || nonce == "" || ctx.Err() != nil {
		return session.OIDCLogin{}, session.ErrLoginFailed
	}
	ctx, cancel := context.WithTimeout(ctx, backchannelTimeout)
	defer cancel()
	var token tokens.Response
	if !postDex(ctx, r.server, dexTokenPath, url.Values{
		"grant_type": {dexoauth.GrantTypeAuthorizationCode},
		"code":       {code}, "code_verifier": {verifier},
		"client_id": {r.client.ClientID}, "client_secret": {r.client.ClientSecret},
		"redirect_uri": {r.client.RedirectURL},
	}, &token) {
		return session.OIDCLogin{}, session.ErrLoginFailed
	}
	verified, err := r.verifier.Verify(ctx, token.IDToken)
	if err != nil || ctx.Err() != nil || verified.Nonce != nonce {
		return session.OIDCLogin{}, session.ErrLoginFailed
	}
	var identityClaims introspection.IntrospectionExtra
	if err := verified.Claims(&identityClaims); err != nil || identityClaims.SessionID == "" || identityClaims.FederatedIDClaims == nil {
		return session.OIDCLogin{}, session.ErrLoginFailed
	}
	account := identityClaims.FederatedIDClaims
	if !slices.Contains(r.providers, account.ConnectorID) || identityClaims.Email == "" || identityClaims.EmailVerified == nil || !*identityClaims.EmailVerified {
		return session.OIDCLogin{}, session.ErrLoginFailed
	}
	var groups []string
	if slices.Contains(i.DirectoryGroupProviders(), account.ConnectorID) {
		// A later Dex sign-in can finish before this callback. Only apply the
		// signed groups if they still match Dex's latest provider assertion.
		latest, err := r.store.GetUserIdentity(ctx, account.UserID, account.ConnectorID)
		if err != nil || !slices.Equal(groupSet(latest.Claims.Groups), groupSet(identityClaims.Groups)) {
			return session.OIDCLogin{}, session.ErrLoginFailed
		}
		groups = slices.DeleteFunc(identityClaims.Groups, func(group string) bool { return !claims.ValidKey(group) })
	}
	identity := claims.Identity{
		Issuer: verified.Issuer, Provider: account.ConnectorID,
		AccountID: account.UserID,
		Email:     identityClaims.Email, EmailVerified: *identityClaims.EmailVerified,
		DisplayName: cmp.Or(identityClaims.Name, identityClaims.PreferredUsername),
		Groups:      groups,
	}
	if !identity.Valid() || ctx.Err() != nil {
		return session.OIDCLogin{}, session.ErrLoginFailed
	}
	return session.OIDCLogin{Identity: identity, SessionID: identityClaims.SessionID}, nil
}

func groupSet(groups []string) []string {
	sorted := slices.Clone(groups)
	slices.Sort(sorted)
	return slices.Compact(sorted)
}
