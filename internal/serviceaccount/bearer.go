package serviceaccount

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
)

var (
	ErrBearerAuthentication = errors.New("bearer authentication failed")
	ErrBearerUnavailable    = errors.New("bearer authentication unavailable")
)

type bearerStore interface {
	ActiveAPIToken(context.Context, uuid.UUID) (db.APITokenRecord, error)
}

type bearerAuthority interface {
	// MachineTokenID distinguishes rejected credentials from authority failures.
	MachineTokenID(context.Context, string) (uuid.UUID, error)
}

type BearerAuthenticator struct {
	store     bearerStore
	authority bearerAuthority
}

func NewBearerAuthenticator(store bearerStore, authority bearerAuthority) (*BearerAuthenticator, error) {
	if store == nil || authority == nil {
		return nil, ErrBearerAuthentication
	}
	return &BearerAuthenticator{store: store, authority: authority}, nil
}

// authenticate resolves a validated machine or personal credential.
// Known credential rejections collapse to ErrBearerAuthentication; dependency
// failures return ErrBearerUnavailable without exposing their diagnostics.
func (a *BearerAuthenticator) authenticate(ctx context.Context, raw string) (db.APITokenRecord, error) {
	tokenID, err := a.authority.MachineTokenID(ctx, raw)
	if err != nil {
		if errors.Is(err, ErrBearerAuthentication) {
			return db.APITokenRecord{}, ErrBearerAuthentication
		}
		return db.APITokenRecord{}, ErrBearerUnavailable
	}
	token, err := a.store.ActiveAPIToken(ctx, tokenID)
	if err != nil {
		if errors.Is(err, db.ErrAPITokenNotFound) {
			return db.APITokenRecord{}, ErrBearerAuthentication
		}
		return db.APITokenRecord{}, ErrBearerUnavailable
	}
	return token, nil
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
	token, err := a.authenticate(ctx, fields[1])
	if err != nil {
		return nil, authz.Principal{}, err
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		ctx, principal, err := authz.WithReadCredential(ctx, token)
		if err != nil {
			return nil, authz.Principal{}, ErrBearerUnavailable
		}
		return ctx, principal, nil
	}
	return ctx, authz.CredentialPrincipal(token), nil
}
