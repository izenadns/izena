package main

import (
	"context"
	"errors"
	"net/http"
	"time"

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
	"github.com/izenadns/izena/internal/providerlimit"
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

type requestPrincipalKey struct{}

func requestPrincipal(ctx context.Context) (authz.Principal, bool) {
	principal, ok := ctx.Value(requestPrincipalKey{}).(authz.Principal)
	return principal, ok
}

func withRequestPrincipal(ctx context.Context, principal authz.Principal) context.Context {
	return context.WithValue(ctx, requestPrincipalKey{}, principal)
}

func principalFromGrant(kind api.PrincipalKind, id api.PrincipalId) (authz.Principal, error) {
	if id == uuid.Nil || !kind.Valid() {
		return authz.Principal{}, access.ErrInvalid
	}
	return authz.Principal{Kind: authz.PrincipalKind(kind), ID: id}, nil
}

func isForbidden(err error) bool { return errors.Is(err, authz.ErrForbidden) }

func stringValue[T ~string](value *T) string {
	if value == nil {
		return ""
	}
	return string(*value)
}

func intValue(value *int32) int {
	if value == nil {
		return 0
	}
	return int(*value)
}

func optionalStringPointer[T ~string](value T) *T {
	if value == "" {
		return nil
	}
	return &value
}

func problemError(status int, code, detail string) *httpserver.ProblemError {
	return &httpserver.ProblemError{Status: status, Code: code, Detail: detail}
}

// Keep session and provider deferral details when an operation would
// otherwise report a generic service outage.
func preserveSessionError(err, fallback error) error {
	var deferred *providerlimit.Deferred
	if errors.As(err, &deferred) {
		problem := problemError(503, "provider_busy", "The provider request was deferred. Try again later.")
		if deferred.Upstream {
			problem = problemError(429, "provider_rate_limited", "The DNS provider rate limit was reached. Try again later.")
		}
		problem.RetryAfter = max(1, int((deferred.RetryAfter-1)/time.Second)+1)
		return problem
	}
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
