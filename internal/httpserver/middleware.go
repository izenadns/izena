// Package httpserver contains transport middleware shared by the API and
// browser-facing routes. The caller composes authentication and authorization.
package httpserver

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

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
		invalidRequestID := len(request.Header.Values(RequestIDHeader)) > 1 || providedRequestID != "" && !validRequestID(providedRequestID)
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

// RetryAfterSeconds rounds a delay up to at least one whole HTTP second.
func RetryAfterSeconds(delay time.Duration) int {
	return int((max(delay, 1)-1)/time.Second) + 1
}

// ProblemError carries an explicitly classified transport failure. Dependency
// error text is never used as a public response.
type ProblemError struct {
	GrantsRemoved bool
	RetryAfter    int
	Status        int
	Code          string
	Detail        string
	Errors        []api.ProblemError
}

func (e *ProblemError) Error() string { return e.Detail }

func (p ProblemError) prepare(writer http.ResponseWriter, request *http.Request) string {
	observability.SetErrorCode(request.Context(), p.Code)
	audit.SetRequestErrorDetail(request.Context(), p.Detail)
	requestID := observability.RequestIDFromContext(request.Context())
	if requestID == "" {
		requestID = writer.Header().Get(RequestIDHeader)
	}
	if requestID == "" {
		requestID = uuid.NewString()
		writer.Header().Set(RequestIDHeader, requestID)
	}
	if p.RetryAfter > 0 {
		writer.Header().Set("Retry-After", strconv.Itoa(p.RetryAfter))
	}
	return requestID
}

func (p ProblemError) write(writer http.ResponseWriter, request *http.Request) {
	requestID := p.prepare(writer, request)
	body := api.Problem{
		Type: "about:blank", Title: p.Detail, Status: p.Status, Detail: p.Detail,
		Code: p.Code, RequestId: requestID, Errors: append([]api.ProblemError{}, p.Errors...),
	}
	if p.GrantsRemoved {
		body.GrantsRemoved = &p.GrantsRemoved
	}
	writer.Header().Set("Content-Type", "application/problem+json")
	writer.WriteHeader(p.Status)
	_ = json.NewEncoder(writer).Encode(body)
}

// WriteError serializes a classified failure with its correlation and field details.
func WriteError(writer http.ResponseWriter, request *http.Request, err error) {
	var problem *ProblemError
	if !errors.As(err, &problem) {
		status, code, detail := ClassifyError(err)
		problem = &ProblemError{Status: status, Code: code, Detail: detail}
	}
	problem.write(writer, request)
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
	case errors.Is(err, session.ErrOIDCProvider), errors.Is(err, session.ErrActivityUnavailable):
		return http.StatusServiceUnavailable, "authentication_unavailable", "Authentication is temporarily unavailable"
	case errors.Is(err, session.ErrPasswordChangeRequired):
		return http.StatusForbidden, "password_change_required", "Change your password to continue"
	case errors.Is(err, session.ErrCSRF):
		return http.StatusForbidden, "csrf_failed", "CSRF validation failed"
	case errors.Is(err, authz.ErrForbidden):
		return http.StatusForbidden, "forbidden", "Forbidden"
	case errors.Is(err, authz.ErrWriteUnconfirmed):
		return http.StatusServiceUnavailable, "authorization_write_unconfirmed", "The access change may still take effect. Check current access before trying again."
	case errors.Is(err, identity.ErrInvalidUserInput),
		errors.Is(err, environment.ErrInvalidEnvironment), errors.Is(err, environment.ErrEnvironmentInput),
		errors.Is(err, serviceaccount.ErrInvalidAPIToken), errors.Is(err, group.ErrInvalid):
		return http.StatusBadRequest, "invalid_request", "Invalid request"
	case errors.Is(err, identity.ErrUserExists),
		errors.Is(err, authz.ErrLastOwner),
		errors.Is(err, environment.ErrEnvironmentDependencies),
		errors.Is(err, serviceaccount.ErrServiceAccountStatusConflict):
		return http.StatusConflict, "conflict", "The requested state conflicts with existing state"
	case errors.Is(err, authz.ErrNotFound),
		errors.Is(err, db.ErrAPITokenNotFound), errors.Is(err, identity.ErrUserNotFound),
		errors.Is(err, environment.ErrEnvironmentNotFound):
		return http.StatusNotFound, "not_found", "Resource not found"
	case errors.Is(err, db.ErrQuery), errors.Is(err, authz.ErrAuthorizationStore),
		errors.Is(err, ErrOperationUnavailable), errors.Is(err, audit.ErrAuditUnavailable):
		return http.StatusServiceUnavailable, "dependency_unavailable", "A required service is temporarily unavailable"
	default:
		return http.StatusInternalServerError, "internal_error", "Internal server error"
	}
}
