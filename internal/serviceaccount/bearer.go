package serviceaccount

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
)

var (
	ErrBearerAuthentication = errors.New("bearer authentication failed")
	ErrBearerUnavailable    = errors.New("bearer authentication unavailable")
)

type bearerAuthority interface {
	// MachineTokenID distinguishes rejected credentials from authority failures.
	MachineTokenID(context.Context, string) (uuid.UUID, error)
}

type BearerAuthenticator struct {
	authorizer *authz.RequestAuthorizer
	authority  bearerAuthority
}

func NewBearerAuthenticator(authorizer *authz.RequestAuthorizer, authority bearerAuthority) (*BearerAuthenticator, error) {
	if authorizer == nil || authority == nil {
		return nil, ErrBearerAuthentication
	}
	return &BearerAuthenticator{authorizer: authorizer, authority: authority}, nil
}

func (a *BearerAuthenticator) AuthenticateRequest(r *http.Request) (context.Context, authz.Principal, error) {
	if r == nil {
		return nil, authz.Principal{}, ErrBearerAuthentication
	}
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return nil, authz.Principal{}, ErrBearerAuthentication
	}
	fields := strings.Fields(values[0])
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
		return nil, authz.Principal{}, ErrBearerAuthentication
	}
	ctx := r.Context()
	id, err := a.authority.MachineTokenID(ctx, fields[1])
	switch {
	case errors.Is(err, ErrBearerAuthentication):
		return nil, authz.Principal{}, ErrBearerAuthentication
	case err != nil:
		return nil, authz.Principal{}, ErrBearerUnavailable
	}
	ctx, principal, err := a.authorizer.ResolveBearerCredential(ctx, id, r.Method == http.MethodGet || r.Method == http.MethodHead)
	switch {
	case errors.Is(err, authz.ErrForbidden):
		return nil, authz.Principal{}, ErrBearerAuthentication
	case err != nil:
		return nil, authz.Principal{}, ErrBearerUnavailable
	}
	return ctx, principal, nil
}
