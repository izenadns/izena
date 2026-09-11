package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/izenadns/izena/internal/api"
	"github.com/izenadns/izena/internal/auth/session"
	"github.com/izenadns/izena/internal/authz"
	"github.com/izenadns/izena/internal/group"
	"github.com/izenadns/izena/internal/identity"
	"github.com/izenadns/izena/internal/observability"
)

func TestRequestIDGeneratesServerIDAndAddsItToProblems(t *testing.T) {
	for _, supplied := range []string{"", "caller-correlation"} {
		t.Run(supplied, func(t *testing.T) {
			field := "api_key"
			handler := RequestID(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				WriteError(writer, request, &ProblemError{Status: http.StatusBadRequest, Code: "server_api_key_required", Detail: "Provide an API key", Errors: []api.ProblemError{{Code: "required", Field: &field, Message: "Provide an API key"}}})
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
			if recorder.Code != 400 || body.Status != 400 || body.Code != "server_api_key_required" || len(body.Errors) != 1 || body.Errors[0].Field == nil || *body.Errors[0].Field != field {
				t.Fatalf("problem = %+v", body)
			}
		})
	}
}

func TestRequestIDRejectsMalformedValues(t *testing.T) {
	called := false
	var output bytes.Buffer
	logger := slog.New(observability.NewContextHandler(slog.NewJSONHandler(&output, nil)))
	handler := observability.RequestLogger(logger, nil)(RequestID(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })))
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/health/live", nil)
	request.Header.Set(RequestIDHeader, "bad request\n")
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

func TestClassifyErrorSanitizesKnownFailures(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		status int
		code   string
	}{
		{name: "user input", err: identity.ErrInvalidUserInput, status: http.StatusBadRequest, code: "invalid_request"},
		{name: "group input", err: group.ErrInvalid, status: http.StatusBadRequest, code: "invalid_request"},
		{name: "internal identity", err: identity.ErrInvalidUser, status: http.StatusInternalServerError, code: "internal_error"},
		{name: "csrf", err: session.ErrCSRF, status: http.StatusForbidden, code: "csrf_failed"},
		{name: "forbidden", err: authz.ErrForbidden, status: http.StatusForbidden, code: "forbidden"},
		{name: "wrapped database", err: errors.Join(errors.New("secret DSN"), authz.ErrAuthorizationUnavailable), status: http.StatusServiceUnavailable, code: "dependency_unavailable"},
		{name: "unavailable endpoint", err: ErrOperationUnavailable, status: http.StatusServiceUnavailable, code: "dependency_unavailable"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			status, code, title := ClassifyError(test.err)
			if status != test.status || code != test.code || title == "" {
				t.Fatalf("ClassifyError() = (%d, %q, %q), want (%d, %q, non-empty)", status, code, title, test.status, test.code)
			}
			if strings.Contains(title, "secret") {
				t.Fatal("classified title leaked dependency detail")
			}
		})
	}
}
