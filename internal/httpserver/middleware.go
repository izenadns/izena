// Package httpserver contains transport middleware shared by the API and
// browser-facing routes. It deliberately knows nothing about application
// services; authentication and authorization remain composed by the caller.
package httpserver

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/environment"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/serviceaccount"
)

const (
	RequestIDHeader    = "X-Request-ID"
	maxRequestIDLength = 128
)

// ErrOperationUnavailable marks a temporarily unavailable operation.
var ErrOperationUnavailable = errors.New("api operation unavailable")

// ErrAuthenticationRequired marks an operation that requires authentication.
var ErrAuthenticationRequired = errors.New("authentication required")

// RequestID assigns every request a bounded, printable correlation ID and
// returns it in the response. A valid caller-provided value is retained so
// clients can correlate retries; malformed values are rejected before the
// request reaches an application handler. Problem responses use the same ID
// when they are written by the error handler.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		providedRequestID := request.Header.Get(RequestIDHeader)
		invalidRequestID := providedRequestID != "" && !validRequestID(providedRequestID)
		requestID := providedRequestID
		if requestID == "" || invalidRequestID {
			requestID = uuid.NewString()
		}
		writer.Header().Set(RequestIDHeader, requestID)
		state, requestContext := observability.EnsureRequestState(request.Context())
		state.SetRequestID(requestID)
		request = request.WithContext(requestContext)

		if invalidRequestID {
			WriteError(writer, request, &ProblemError{Status: http.StatusBadRequest, Code: "invalid_request_id", Detail: "Invalid request ID"})
			return
		}
		next.ServeHTTP(writer, request)
	})
}

func validRequestID(value string) bool {
	if len(value) == 0 || len(value) > maxRequestIDLength {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._:-", character) {
			continue
		}
		return false
	}
	return true
}

// ProblemError carries an explicitly classified transport failure. Dependency
// error text is never used as a public response.
type ProblemError struct {
	Status int
	Code   string
	Detail string
	Errors []api.ProblemError
}

func (e *ProblemError) Error() string { return e.Detail }

// WriteProblem writes the public RFC 9457-compatible error shape without
// exposing dependency error text. requestID is normally the value assigned by
// RequestID; accepting it explicitly also keeps early middleware failures safe.
func WriteProblem(writer http.ResponseWriter, status int, code, title, requestID string, fields ...api.ProblemError) {
	if requestID == "" {
		requestID = writer.Header().Get(RequestIDHeader)
	}
	if requestID == "" {
		requestID = uuid.NewString()
		writer.Header().Set(RequestIDHeader, requestID)
	}
	writer.Header().Set("Content-Type", "application/problem+json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(api.Problem{
		Type: "about:blank", Title: title, Status: status, Detail: title,
		Code: code, RequestId: requestID, Errors: append([]api.ProblemError{}, fields...),
	})
}

// WriteError serializes a classified failure with its correlation and field details.
func WriteError(writer http.ResponseWriter, request *http.Request, err error) {
	status, code, detail := ClassifyError(err)
	observability.SetErrorCode(request.Context(), code)
	audit.SetRequestErrorDetail(request.Context(), detail)
	var fields []api.ProblemError
	var problem *ProblemError
	if errors.As(err, &problem) {
		fields = problem.Errors
	}
	WriteProblem(writer, status, code, detail, observability.RequestIDFromContext(request.Context()), fields...)
}

// ClassifyError maps known domain/dependency errors to stable public classes.
// It intentionally returns generic text; dependency details are for logs, not
// clients.
func ClassifyError(err error) (status int, code, title string) {
	var problem *ProblemError
	if errors.As(err, &problem) {
		return problem.Status, problem.Code, problem.Detail
	}
	switch {
	case errors.Is(err, ErrAuthenticationRequired), errors.Is(err, session.ErrUnauthenticated), errors.Is(err, session.ErrSessionExpired):
		return http.StatusUnauthorized, "authentication_required", "Authentication required"
	case errors.Is(err, session.ErrOIDCProvider):
		return http.StatusServiceUnavailable, "authentication_unavailable", "Authentication is temporarily unavailable"
	case errors.Is(err, identity.ErrPasswordChangeRequired):
		return http.StatusForbidden, "password_change_required", "Password change required"
	case errors.Is(err, session.ErrCSRF):
		return http.StatusForbidden, "csrf_failed", "CSRF validation failed"
	case errors.Is(err, authz.ErrForbidden):
		return http.StatusForbidden, "forbidden", "Forbidden"
	case errors.Is(err, identity.ErrInvalidUserInput),
		errors.Is(err, environment.ErrInvalidEnvironment), errors.Is(err, environment.ErrEnvironmentInput),
		errors.Is(err, serviceaccount.ErrInvalidAPIToken), errors.Is(err, group.ErrInvalid):
		return http.StatusBadRequest, "invalid_request", "The request is invalid"
	case errors.Is(err, identity.ErrUserExists),
		errors.Is(err, authz.ErrLastOwner),
		errors.Is(err, environment.ErrEnvironmentDependencies),
		errors.Is(err, serviceaccount.ErrServiceAccountStatusConflict):
		return http.StatusConflict, "conflict", "The requested state conflicts with existing state"
	case errors.Is(err, authz.ErrNotFound),
		errors.Is(err, db.ErrAPITokenNotFound), errors.Is(err, identity.ErrUserNotFound),
		errors.Is(err, environment.ErrEnvironmentNotFound):
		return http.StatusNotFound, "not_found", "Resource not found"
	case errors.Is(err, db.ErrQuery), errors.Is(err, authz.ErrAuthorizationUnavailable), errors.Is(err, authz.ErrAuthorizationStore),
		errors.Is(err, ErrOperationUnavailable), errors.Is(err, audit.ErrAuditUnavailable):
		return http.StatusServiceUnavailable, "dependency_unavailable", "A required service is temporarily unavailable"
	default:
		return http.StatusInternalServerError, "internal_error", "Internal server error"
	}
}
