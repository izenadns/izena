package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/access"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/census"
	"github.com/izenadns/izena/internal/dns"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/server"
	"github.com/izenadns/izena/internal/serviceaccount"
)

type passwordPolicyConfig struct {
	minLength int
	maxLength int
}

type environmentService interface {
	List(context.Context, authz.Principal, string, int, int) (environment.EnvironmentPage, error)
	Get(context.Context, authz.Principal, uuid.UUID) (environment.Environment, error)
	Create(context.Context, authz.Principal, string) (environment.Environment, error)
	Update(context.Context, authz.Principal, uuid.UUID, string) (environment.Environment, error)
	Delete(context.Context, authz.Principal, uuid.UUID) error
}

type environmentCensusService interface {
	Environment(context.Context, authz.Principal, uuid.UUID) (census.EnvironmentSummary, error)
}

type apiHandler struct {
	users          *identity.UserService
	servers        *server.Service
	zones          *dns.Service
	environments   environmentService
	census         environmentCensusService
	audits         *audit.Service
	globalAccounts *serviceaccount.GlobalService
	personalTokens *serviceaccount.PersonalTokenService
	groups         *group.Service
	access         *access.Service
	authorizer     *authz.RequestAuthorizer
	passwordPolicy passwordPolicyConfig
}

var _ api.StrictServerInterface = apiHandler{}

type requestPrincipalKey struct{}

func requestPrincipal(ctx context.Context) (authz.Principal, bool) {
	principal, ok := ctx.Value(requestPrincipalKey{}).(authz.Principal)
	return principal, ok
}

func withRequestPrincipal(ctx context.Context, principal authz.Principal) context.Context {
	return context.WithValue(ctx, requestPrincipalKey{}, principal)
}

func isForbidden(err error) bool { return errors.Is(err, authz.ErrForbidden) }

func optionalStringPointer[T ~string](value T) *T {
	if value == "" {
		return nil
	}
	return &value
}

func problemError(status int, code, detail string) *httpserver.ProblemError {
	return &httpserver.ProblemError{Status: status, Code: code, Detail: detail}
}

func retentionRemovalError(err, fallback error) error {
	switch {
	case errors.Is(err, authz.ErrLastOwner):
		return problemError(409, "last_owner", "The last environment owner cannot be removed")
	case errors.Is(err, authz.ErrLastGlobalAdmin):
		return problemError(409, "last_global_admin", "The last global administrator cannot be removed")
	default:
		return fallback
	}
}

// A mutation may fail browser authentication while it waits for its lock.
// Preserve that failure instead of reporting an operation-specific outage.
func preserveSessionError(err, fallback error) error {
	var sessionErr mutationSessionError
	if errors.As(err, &sessionErr) {
		return err
	}
	return fallback
}

// Preserve canonical input errors before an operation's unavailable fallback
// discards their domain classification.
func operationFallbackError(err error, code, detail string) error {
	if status, _, _ := httpserver.ClassifyError(err); status == http.StatusBadRequest {
		return err
	}
	return preserveSessionError(err, problemError(http.StatusServiceUnavailable, code, detail))
}
