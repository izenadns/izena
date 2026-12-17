package main

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/routers"
	"github.com/google/uuid"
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

func strictSessionMiddleware(sessions *session.Service, publicURL string, bearer bearerRequestAuthenticator, tracer trace.Tracer) api.StrictMiddlewareFunc {
	return func(next api.StrictHandlerFunc, operationID string) api.StrictHandlerFunc {
		return func(ctx context.Context, writer http.ResponseWriter, request *http.Request, value any) (any, error) {
			route, _ := ctx.Value(validatedRouteKey{}).(*routers.Route)
			if route == nil || !strings.EqualFold(route.Operation.OperationID, operationID) {
				return nil, httpserver.ErrAuthenticationRequired
			}
			authenticated, err := authenticateAPIRequest(ctx, request, route, sessions, publicURL, bearer, tracer)
			if err != nil {
				return nil, err
			}
			authenticated = trace.ContextWithSpan(authenticated, trace.SpanFromContext(ctx))
			return next(authenticated, writer, request.WithContext(authenticated), value)
		}
	}
}

func authenticateAPIRequest(ctx context.Context, request *http.Request, route *routers.Route, sessions *session.Service, publicURL string, bearer bearerRequestAuthenticator, tracer trace.Tracer) (context.Context, error) {
	requirements := routeSecurity(route)
	if len(requirements) == 0 {
		if route.Operation.OperationID == "getSystemVersion" {
			return ctx, nil
		}
		return nil, httpserver.ErrAuthenticationRequired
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
	csrf := request.Header.Get(session.CSRFHeaderName)
	mutation := unsafeMethod(request.Method)
	sameOrigin := !mutation || httpserver.IsSameOrigin(request, publicURL)
	var activityCSRF string
	if route.Operation.OperationID == "recordSessionActivity" && request.Method == http.MethodPost && sameOrigin {
		activityCSRF = csrf
	}
	ctx, principal, err := identifyAPIRequest(request.WithContext(ctx), requirements, sessions, bearer, activityCSRF)
	if err != nil {
		return nil, err
	}
	ctx = withRequestPrincipal(ctx, principal)
	observability.SetPrincipal(ctx, string(principal.Kind), principal.ID.String())
	if marker != nil {
		marker.actor = principal
	}
	browser, isBrowser := session.BrowserSessionFromContext(ctx)
	if !isBrowser {
		return ctx, nil
	}
	if browser.User.MustChangePassword {
		switch route.Operation.OperationID {
		case "getSession", "recordSessionActivity", "changeMyPassword":
		default:
			return nil, identity.ErrPasswordChangeRequired
		}
	}
	// Browser cookie mutations require both the per-session CSRF secret
	// and an origin derived from configured public URL, never request
	// forwarding headers.
	if mutation && (!sameOrigin || !session.CheckCSRF(browser, csrf)) {
		if marker != nil {
			marker.errorCode = "csrf_failed"
		}
		return nil, session.ErrCSRF
	}
	return ctx, nil
}

// identifyAPIRequest verifies the credential. Only the explicit activity
// operation passes a same-origin CSRF token to let Dex extend its session.
func identifyAPIRequest(request *http.Request, requirements openapi3.SecurityRequirements, sessions *session.Service, bearer bearerRequestAuthenticator, activityCSRF string) (context.Context, authz.Principal, error) {
	if len(request.Header.Values("Authorization")) > 0 {
		if bearer == nil || !allowsCredential(requirements, "serviceAccountBearer") {
			return nil, authz.Principal{}, httpserver.ErrAuthenticationRequired
		}
		ctx, principal, err := bearer.AuthenticateRequest(request)
		if errors.Is(err, serviceaccount.ErrBearerUnavailable) {
			return nil, authz.Principal{}, httpserver.ErrOperationUnavailable
		}
		if err != nil || principal.ID == uuid.Nil {
			return nil, authz.Principal{}, httpserver.ErrAuthenticationRequired
		}
		return ctx, principal, nil
	}
	if sessions == nil || !allowsCredential(requirements, "browserSession") {
		return nil, authz.Principal{}, httpserver.ErrAuthenticationRequired
	}
	proof := requestCookieValue(request, sessions.CookieName())
	if proof == "" {
		return nil, authz.Principal{}, httpserver.ErrAuthenticationRequired
	}
	browser, err := sessions.Current(request.Context(), proof, activityCSRF)
	if errors.Is(err, session.ErrActivityUnavailable) {
		return nil, authz.Principal{}, err
	}
	if errors.Is(err, session.ErrOIDCProvider) {
		return nil, authz.Principal{}, httpserver.ErrOperationUnavailable
	}
	if err != nil {
		return nil, authz.Principal{}, httpserver.ErrAuthenticationRequired
	}
	return session.WithBrowserSession(request.Context(), browser), authz.User(browser.User.ID), nil
}

func allowsCredential(requirements openapi3.SecurityRequirements, scheme string) bool {
	for _, requirement := range requirements {
		if _, ok := requirement[scheme]; ok && len(requirement) == 1 {
			return true
		}
	}
	return false
}

func unsafeMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func allowsBrowserPrincipal(ctx context.Context, principal authz.Principal) bool {
	route, _ := ctx.Value(validatedRouteKey{}).(*routers.Route)
	user, ok := session.VerifiedBrowserUser(ctx, route == nil || unsafeMethod(route.Method))
	return ok && authz.User(user.ID) == principal
}

// browserMutationLocker checks the original session after waiting for account
// resets and other identity mutations to finish.
type browserMutationLocker struct {
	locker interface {
		locking.Locker
		LockDNSAdmission(context.Context, func(context.Context) error) error
	}
	sessions *session.Service
}

type mutationSessionError struct{ error }

func (e mutationSessionError) Unwrap() error { return e.error }

// DNS reads recheck the issuing session without renewing it. Unsafe routes
// need a fresh proof for authorization, even when the operation is a probe.
func (l browserMutationLocker) WithDNSAccess(ctx context.Context, actor authz.Principal, check func(context.Context) error) error {
	principal, ok := requestPrincipal(ctx)
	if !ok || principal != actor {
		return authz.ErrForbidden
	}
	ctx = authz.FreshRead(ctx)
	route, _ := ctx.Value(validatedRouteKey{}).(*routers.Route)
	if locking.MutationLockHeld(ctx) {
		return l.WithVerifiedSession(ctx, check)
	}
	if route == nil || unsafeMethod(route.Method) {
		return l.locker.LockDNSAdmission(ctx, func(ctx context.Context) error {
			return l.WithVerifiedSession(ctx, check)
		})
	}
	if actor.CredentialID == uuid.Nil {
		browser, ok := session.BrowserSessionFromContext(ctx)
		if !ok || authz.User(browser.User.ID) != actor {
			return authz.ErrForbidden
		}
		current, err := l.sessions.Recheck(ctx, browser)
		if err != nil {
			return mutationSessionError{err}
		}
		if current.User.MustChangePassword {
			return mutationSessionError{identity.ErrPasswordChangeRequired}
		}
		if current.User.Status != "active" {
			return authz.ErrForbidden
		}
	}
	return check(ctx)
}

func (l browserMutationLocker) Lock(ctx context.Context, mutate func(context.Context) error) error {
	return l.locker.Lock(ctx, func(ctx context.Context) error {
		return l.WithVerifiedSession(ctx, mutate)
	})
}

// WithVerifiedSession revalidates the original browser under the caller's
// membership lock. The proof expires as the callback returns.
func (l browserMutationLocker) WithVerifiedSession(ctx context.Context, mutate func(context.Context) error) error {
	browser, ok := session.BrowserSessionFromContext(ctx)
	if !ok {
		return mutate(ctx)
	}
	scope, cancel := context.WithCancel(ctx)
	defer cancel()
	browser, err := l.sessions.Revalidate(scope, browser)
	if err != nil {
		return mutationSessionError{err}
	}
	route, _ := scope.Value(validatedRouteKey{}).(*routers.Route)
	if browser.User.MustChangePassword && (route == nil || route.Operation == nil || route.Operation.OperationID != "changeMyPassword") {
		return mutationSessionError{identity.ErrPasswordChangeRequired}
	}
	return mutate(session.WithBrowserSession(scope, browser))
}
