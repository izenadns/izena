package httpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/db"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/observability"
	"github.com/izenadns/izena/internal/requestcontext"
	"github.com/izenadns/izena/internal/serviceaccount"
)

func TestRequestIDGeneratesServerIDAndAddsItToProblems(t *testing.T) {
	for _, supplied := range []string{"", "caller-correlation"} {
		t.Run(supplied, func(t *testing.T) {
			field := "email"
			handler := RequestID(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				WriteError(writer, request, &ProblemError{Status: http.StatusBadRequest, Code: "email_required", Detail: "Provide an email address", Errors: []api.ProblemError{{Code: "required", Field: &field, Message: "Provide an email address"}}})
			}))
			request := httptest.NewRequestWithContext(t.Context(), http.MethodPatch, "/api/v1/example", nil)
			if supplied != "" {
				request.Header.Set(RequestIDHeader, supplied)
			}
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			var body api.Problem
			if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			requestID := recorder.Header().Get(RequestIDHeader)
			if !validRequestID(requestID) || body.RequestId != requestID || supplied != "" && requestID != supplied {
				t.Fatalf("request correlation = %q, body = %+v", requestID, body)
			}
			if recorder.Code != 400 || body.Status != 400 || body.Code != "email_required" || len(body.Errors) != 1 || body.Errors[0].Field == nil || *body.Errors[0].Field != field {
				t.Fatalf("problem = %+v", body)
			}
		})
	}
}

func TestRequestIDRejectsMalformedValues(t *testing.T) {
	for _, ids := range [][]string{{"bad request\n"}, {"first", "second"}} {
		called := false
		var output bytes.Buffer
		logger := slog.New(observability.NewContextHandler(slog.NewJSONHandler(&output, nil)))
		handler := observability.RequestLogger(logger, nil)(RequestID(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })))
		request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/health/live", nil)
		for _, id := range ids {
			request.Header.Add(RequestIDHeader, id)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)

		if called {
			t.Fatal("handler was called for malformed request ID")
		}
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", recorder.Code)
		}
		if recorder.Header().Get(RequestIDHeader) == "" {
			t.Fatal("malformed request did not receive a generated request ID")
		}
		if !strings.Contains(recorder.Body.String(), `"code":"invalid_request_id"`) {
			t.Fatalf("problem = %s, want invalid_request_id", recorder.Body.String())
		}
		var record map[string]any
		if err := json.Unmarshal(output.Bytes(), &record); err != nil {
			t.Fatal(err)
		}
		for key, want := range map[string]string{"error_code": "invalid_request_id", "request_id": recorder.Header().Get(RequestIDHeader)} {
			if record[key] != want {
				t.Errorf("completion log %s = %v, want %q", key, record[key], want)
			}
		}
	}
}

func TestClassifyErrorSanitizesKnownFailures(t *testing.T) {
	for _, test := range []struct {
		err    error
		status int
		code   string
	}{
		{session.ErrUnauthenticated, 401, "authentication_required"},
		{session.ErrSessionExpired, 401, "authentication_required"},
		{ErrAuthenticationRequired, 401, "authentication_required"},
		{session.ErrActivityUnavailable, 503, "authentication_unavailable"},
		{session.ErrCSRF, 403, "csrf_failed"},
		{identity.ErrPasswordChangeRequired, 403, "password_change_required"},
		{identity.ErrInvalidUserInput, 400, "invalid_request"},
		{group.ErrInvalid, 400, "invalid_request"},
		{identity.ErrInvalidUser, 500, "internal_error"},
		{identity.ErrUserExists, 409, "conflict"},
		{serviceaccount.ErrServiceAccountStatusConflict, 409, "conflict"},
		{ErrOperationUnavailable, 503, "dependency_unavailable"},
		{authz.ErrForbidden, 403, "forbidden"},
		{authz.ErrNotFound, 404, "not_found"},
		{identity.ErrUserNotFound, 404, "not_found"},
		{db.ErrAPITokenNotFound, 404, "not_found"},
		{serviceaccount.ErrInvalidAPIToken, 400, "invalid_request"},
		{session.ErrOIDCProvider, 503, "authentication_unavailable"},
		{authz.ErrAuthorizationStore, 503, "dependency_unavailable"},
		{errors.New("unknown"), 500, "internal_error"},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/v1/system/version", nil)
		WriteError(w, r, errors.Join(test.err, errors.New("private diagnostics")))
		var problem api.Problem
		if json.Unmarshal(w.Body.Bytes(), &problem) != nil || w.Code != test.status || problem.Status != test.status ||
			problem.Code != test.code || problem.Detail == "" || problem.Title == "" || strings.Contains(w.Body.String(), "private") ||
			w.Header().Get("Content-Type") != "application/problem+json" || problem.Errors == nil ||
			!validRequestID(problem.RequestId) || problem.RequestId != w.Header().Get(RequestIDHeader) {
			t.Fatalf("unexpected public classification for %v", test.err)
		}
	}
}

func TestRequestBudgetSharesDeadlineWithAuditCleanup(t *testing.T) {
	for _, test := range []struct {
		path          string
		timeout, work time.Duration
	}{
		{"/api/v1/groups", time.Minute, 50 * time.Second},
		{"/api/v1/users/me/tokens", 5 * time.Second, 2 * time.Second},
		{"/auth/logout", 5 * time.Second, 2 * time.Second},
		{"/auth/login", 5 * time.Second, 4 * time.Second},
	} {
		t.Run(test.path, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				next := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
					if deadline, ok := req.Context().Deadline(); !ok || time.Until(deadline) != test.work {
						t.Errorf("work deadline = %v, want %v from now", deadline, test.work)
					}
					cleanup, cancel := requestcontext.Cleanup(req.Context(), test.timeout)
					defer cancel()
					if deadline, ok := cleanup.Deadline(); !ok || time.Until(deadline) != test.timeout-time.Second {
						t.Errorf("cleanup deadline = %v, want a second left for the response", deadline)
					}
				})
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, test.path, nil)
				RequestBudget(next, test.timeout).ServeHTTP(httptest.NewRecorder(), req)
			})
		})
	}
}
