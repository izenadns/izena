package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/httpserver"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/locking"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/serviceaccount"
	"go.opentelemetry.io/otel/trace"
)

type bearerRequestAuthenticator interface {
	AuthenticateRequest(*http.Request) (context.Context, authz.Principal, error)
}

type authenticationPolicy struct {
	browserSession bool
	bearer         bool
}

type authenticationPolicies map[string]authenticationPolicy

func buildAuthenticationPolicies(spec *openapi3.T) (authenticationPolicies, error) {
	if spec == nil || spec.Paths == nil {
		return nil, errors.New("OpenAPI contract has no paths")
	}
	policies := make(authenticationPolicies)
	for path, item := range spec.Paths.Map() {
		if item == nil {
			continue
		}
		for method, operation := range item.Operations() {
			if operation == nil || operation.OperationID == "" {
				return nil, fmt.Errorf("%s %s has no operationId", method, path)
			}
			requirements := operation.Security
			if requirements == nil {
				requirements = &spec.Security
			}
			var policy authenticationPolicy
			for _, requirement := range *requirements {
				_, binding := requirement["browserSession"]
				_, native := requirement["dexSession"]
				if len(requirement) == 2 && binding && native {
					policy.browserSession = true
					continue
				}
				if len(requirement) != 1 {
					return nil, fmt.Errorf("%s %s combines authentication schemes in one security requirement", method, path)
				}
				for scheme := range requirement {
					switch scheme {
					case "serviceAccountBearer":
						policy.bearer = true
					default:
						return nil, fmt.Errorf("%s %s uses unsupported authentication scheme %q", method, path, scheme)
					}
				}
			}
			policies[operationKey(operation.OperationID)] = policy
		}
	}
	return policies, nil
}

func operationKey(operationID string) string {
	if operationID == "" {
		return ""
	}
	return strings.ToLower(operationID[:1]) + operationID[1:]
}

func strictSessionMiddleware(policies authenticationPolicies, sessions *session.Service, publicURL string, bearer bearerRequestAuthenticator, tracer trace.Tracer) api.StrictMiddlewareFunc {
	return func(next api.StrictHandlerFunc, operationID string) api.StrictHandlerFunc {
		return func(ctx context.Context, writer http.ResponseWriter, request *http.Request, value any) (any, error) {
			authenticated, err := authenticateAPIRequest(ctx, request, operationID, policies, sessions, publicURL, bearer, tracer)
			if err != nil {
				return nil, err
			}
			authenticated = trace.ContextWithSpan(authenticated, trace.SpanFromContext(ctx))
			return next(authenticated, writer, request.WithContext(authenticated), value)
		}
	}
}

func authenticateAPIRequest(ctx context.Context, request *http.Request, operationID string, policies authenticationPolicies, sessions *session.Service, publicURL string, bearer bearerRequestAuthenticator, tracer trace.Tracer) (context.Context, error) {
	key := operationKey(operationID)
	policy, ok := policies[key]
	if !ok {
		return nil, httpserver.ErrAuthenticationRequired
	}
	if !policy.bearer && !policy.browserSession {
		return ctx, nil
	}
	if tracer != nil {
		var span trace.Span
		ctx, span = tracer.Start(ctx, "auth.authenticate")
		defer span.End()
	}
	marker, _ := ctx.Value(auditMiddlewareMarkerKey{}).(*auditMiddlewareMarker)
	if marker != nil {
		marker.authenticationAttempted = true
	}
	ctx, err := identifyAPIRequest(request.WithContext(ctx), policy, sessions, bearer)
	if err != nil {
		return nil, err
	}
	principal, _ := requestPrincipal(ctx)
	observability.SetPrincipal(ctx, string(principal.Kind), principal.ID)
	if marker != nil {
		marker.actor = principal
	}
	browser, isBrowser := session.BrowserSessionFromContext(ctx)
	if !isBrowser {
		return ctx, nil
	}
	if browser.User.MustChangePassword {
		switch key {
		case "getSession", "recordSessionActivity", "changeMyPassword":
		default:
			return nil, identity.ErrPasswordChangeRequired
		}
	}
	// Browser cookie mutations require both the per-session CSRF secret
	// and an origin derived from configured public URL, never request
	// forwarding headers.
	if unsafeMethod(request.Method) && (!session.CheckCSRF(browser, request.Header.Get(session.CSRFHeaderName)) || !httpserver.IsSameOrigin(request, publicURL)) {
		if marker != nil {
			marker.errorCode = "csrf_failed"
		}
		return nil, session.ErrCSRF
	}
	return ctx, nil
}

// identifyAPIRequest selects and verifies the operation's credential. Request
// gates such as CSRF run separately so early validation errors can be attributed.
func identifyAPIRequest(request *http.Request, policy authenticationPolicy, sessions *session.Service, bearer bearerRequestAuthenticator) (context.Context, error) {
	if len(request.Header.Values("Authorization")) > 0 {
		if !policy.bearer || bearer == nil {
			return nil, httpserver.ErrAuthenticationRequired
		}
		ctx, principal, err := bearer.AuthenticateRequest(request)
		if errors.Is(err, serviceaccount.ErrBearerUnavailable) {
			return nil, httpserver.ErrOperationUnavailable
		}
		if err != nil {
			return nil, httpserver.ErrAuthenticationRequired
		}
		return withRequestPrincipal(ctx, principal), nil
	}
	if !policy.browserSession || sessions == nil {
		return nil, httpserver.ErrAuthenticationRequired
	}
	browser, err := sessions.AuthenticateRequest(request)
	if errors.Is(err, session.ErrOIDCProvider) {
		return nil, httpserver.ErrOperationUnavailable
	}
	if err != nil {
		return nil, httpserver.ErrAuthenticationRequired
	}
	ctx := withRequestPrincipal(request.Context(), authz.User(browser.User.ID.String()))
	return session.WithBrowserSession(ctx, browser), nil
}

func unsafeMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

// browserMutationLocker checks the original session after waiting for account
// resets and other identity mutations to finish.
type browserMutationLocker struct {
	locker   locking.Locker
	sessions *session.Service
}

type mutationSessionError struct{ error }

func (e mutationSessionError) Unwrap() error { return e.error }

func (l browserMutationLocker) Lock(ctx context.Context, mutate func(context.Context) error) error {
	browser, ok := session.BrowserSessionFromContext(ctx)
	if !ok {
		return l.locker.Lock(ctx, mutate)
	}
	return l.locker.Lock(ctx, func(lockContext context.Context) error {
		user, err := l.sessions.Revalidate(lockContext, browser)
		if err != nil {
			return mutationSessionError{err}
		}
		if user.MustChangePassword {
			return mutationSessionError{identity.ErrPasswordChangeRequired}
		}
		return mutate(lockContext)
	})
}
