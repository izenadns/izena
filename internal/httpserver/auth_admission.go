package httpserver

import (
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/izenadns/izena/internal/auth/admission"
)

func AuthenticationAdmission(next http.Handler, limiter *admission.Limiter, trusted []netip.Prefix) http.Handler {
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
			if errors.Is(err, admission.ErrLimited) {
				writer.Header().Set("Retry-After", strconv.Itoa(max(1, int((retryAfter+time.Second-1)/time.Second))))
				WriteError(writer, request, &ProblemError{Status: http.StatusTooManyRequests, Code: "authentication_rate_limited", Detail: "Too many authentication requests"})
			} else {
				WriteError(writer, request, &ProblemError{Status: http.StatusServiceUnavailable, Code: "authentication_admission_unavailable", Detail: "Authentication is temporarily unavailable"})
			}
			return
		}
		defer release()
		next.ServeHTTP(writer, request)
	})
}

func authenticationAdmissionKind(method, path string) admission.Kind {
	// Authenticated logout must remain usable when admission is exhausted.
	// It does not create login transactions or verify credentials.
	if path == "/auth/logout" {
		return 0
	}
	if hasPathPrefix(path, "/token") {
		return admission.Credentials
	}
	if hasPathPrefix(path, "/auth") || hasPathPrefix(path, "/callback") || hasPathPrefix(path, "/approval") {
		if method == http.MethodGet || method == http.MethodHead {
			return admission.Login
		}
		return admission.Credentials
	}
	return 0
}
