package httpserver

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"

	"github.com/izenadns/izena/internal/auth/admission"
)

func AuthenticationAdmission(next http.Handler, limiter *admission.Limiter, trusted []netip.Prefix, loginError func(http.ResponseWriter, int)) http.Handler {
	if limiter == nil {
		return next
	}
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		kind := authenticationAdmissionKind(request.Method, request.URL.Path)
		if kind == 0 {
			next.ServeHTTP(writer, request)
			return
		}
		address, err := ClientAddress(request, trusted)
		if err != nil {
			WriteError(writer, request, &ProblemError{Status: http.StatusBadRequest, Code: "invalid_client_address", Detail: "Invalid client address"})
			return
		}
		release, retryAfter, err := limiter.Acquire(request.Context(), kind, address.String())
		if err != nil {
			writer.Header().Set("Cache-Control", "no-store")
			problem := ProblemError{Status: http.StatusServiceUnavailable, Code: "authentication_admission_unavailable", Detail: "Authentication is temporarily unavailable"}
			if errors.Is(err, admission.ErrLimited) {
				problem = ProblemError{
					Status: http.StatusTooManyRequests, Code: "authentication_rate_limited", Detail: "Too many authentication requests",
					RetryAfter: RetryAfterSeconds(retryAfter),
				}
			}
			if loginDocument(request, kind) {
				problem.prepare(writer, request)
				loginError(writer, problem.Status)
			} else {
				problem.write(writer, request)
			}
			return
		}
		defer release()
		next.ServeHTTP(writer, request)
	})
}

func loginDocument(request *http.Request, kind admission.Kind) bool {
	// POST /auth/login initializes the browser flow via fetch.
	if kind != admission.Login && request.URL.Path != "/auth/local/login" && request.URL.Path != "/auth/ldap/login" && request.URL.Path != "/approval" {
		return false
	}
	destination := request.Header.Get("Sec-Fetch-Dest")
	return destination == "document" || destination == "" && strings.Contains(request.Header.Get("Accept"), "text/html")
}

func authenticationAdmissionKind(method, path string) admission.Kind {
	// Keep logout available even when credential admission is exhausted.
	switch method + " " + path {
	case "GET /auth", "GET /auth/login", "GET /auth/local", "GET /auth/local/login", "GET /auth/callback", "GET /auth/oidc", "GET /auth/ldap", "GET /auth/ldap/login", "GET /callback", "GET /approval":
		return admission.Login
	case "POST /auth/login", "POST /auth/local/login", "POST /auth/ldap/login", "POST /token", "POST /token/introspect", "POST /approval", "GET /userinfo", "POST /userinfo":
		return admission.Credentials
	}
	return 0
}
