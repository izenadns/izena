package observability

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequestLoggerIncludesCorrelation(t *testing.T) {
	for _, test := range []struct {
		name    string
		respond func(http.ResponseWriter)
		status  int
	}{
		{"explicit status", func(w http.ResponseWriter) { w.WriteHeader(http.StatusNoContent) }, http.StatusNoContent},
		{"body only", func(w http.ResponseWriter) { _, _ = w.Write([]byte("ok")) }, http.StatusOK},
		{"empty response", func(http.ResponseWriter) {}, http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			logger := slog.New(NewContextHandler(slog.NewJSONHandler(&output, nil)))
			handler := RequestLogger(logger, nil)(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				state := RequestStateFromContext(request.Context())
				state.SetRequestID("request-123")
				SetPrincipal(request.Context(), "user", "user-123")
				state.SetScope("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222")
				SetErrorCode(request.Context(), "stable_code")
				test.respond(writer)
			}))
			request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/example/private-value", nil)
			handler.ServeHTTP(httptest.NewRecorder(), request)

			var record map[string]any
			if err := json.Unmarshal(output.Bytes(), &record); err != nil {
				t.Fatalf("log = %q: %v", output.String(), err)
			}
			for key, want := range map[string]string{
				"request_id": "request-123", "principal_kind": "user", "principal_id": "user-123",
				"environment_id": "11111111-1111-4111-8111-111111111111", "server_id": "22222222-2222-4222-8222-222222222222",
				"error_code": "stable_code", "http_method": "GET",
			} {
				if got := record[key]; got != want {
					t.Errorf("%s = %v, want %q", key, got, want)
				}
			}
			if record["http_status"] != float64(test.status) {
				t.Errorf("http_status = %v, want %d", record["http_status"], test.status)
			}
		})
	}
}

func TestRequestLoggerBoundsUnknownMethods(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	handler := RequestLogger(logger, nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	request := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
	request.Method = strings.Repeat("X", 4096)
	handler.ServeHTTP(httptest.NewRecorder(), request)

	var record map[string]any
	if err := json.Unmarshal(output.Bytes(), &record); err != nil {
		t.Fatalf("log = %q: %v", output.String(), err)
	}
	if record["http_method"] != "_OTHER" {
		t.Fatalf("http_method = %v, want _OTHER", record["http_method"])
	}
}

func TestContextHandlerPreservesAttributesAndCorrelationThroughGroups(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(NewContextHandler(slog.NewJSONHandler(&output, nil)))
	state, ctx := EnsureRequestState(t.Context())
	state.SetRequestID("request-123")
	logger.WithGroup("event").With("component", "http").InfoContext(ctx, "request completed", "enabled", false)
	var record map[string]any
	if err := json.Unmarshal(output.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	event, ok := record["event"].(map[string]any)
	if !ok || event["component"] != "http" || event["enabled"] != false || event["request_id"] != "request-123" {
		t.Fatalf("grouped event lost its explicit fields or correlation: %v", record)
	}
}
