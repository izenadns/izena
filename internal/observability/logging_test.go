package observability

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestRequestLoggerIncludesCorrelationAndSafeScope(t *testing.T) {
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
				state.SetPrincipal("user", "user-123")
				state.SetScope("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222")
				test.respond(writer)
			}))
			request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/api/v1/environments/environment-123/servers/server-123/zones", nil)
			handler.ServeHTTP(httptest.NewRecorder(), request)

			var record map[string]any
			if err := json.Unmarshal(output.Bytes(), &record); err != nil {
				t.Fatalf("log = %q: %v", output.String(), err)
			}
			for key, want := range map[string]string{
				"request_id": "request-123", "principal_kind": "user", "principal_id": "user-123",
				"environment_id": "11111111-1111-4111-8111-111111111111", "server_id": "22222222-2222-4222-8222-222222222222", "http_method": "GET",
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

func TestContextHandlerPreservesAttributesAndCorrelationThroughGroups(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(NewContextHandler(slog.NewJSONHandler(&output, nil)))
	state, ctx := EnsureRequestState(context.Background())
	state.SetRequestID("request-123")
	logger.WithGroup("event").With("token_id", "token-123").InfoContext(ctx, "token disabled", "enabled", false)
	var record map[string]any
	if err := json.Unmarshal(output.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	event, ok := record["event"].(map[string]any)
	if !ok || event["token_id"] != "token-123" || event["enabled"] != false || event["request_id"] != "request-123" {
		t.Fatalf("grouped event lost its explicit fields or correlation: %v", record)
	}
}

func TestRouteScopeUsesChiTemplate(t *testing.T) {
	router := chi.NewRouter()
	router.Use(RouteScope)
	var state *RequestState
	router.Get("/environments/{environmentId}/servers/{serverId}", http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		state = RequestStateFromContext(request.Context())
		writer.WriteHeader(http.StatusNoContent)
	}))
	router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/environments/environment-secret/servers/server-secret", nil))
	got := ""
	if state != nil {
		got = state.Route()
	}
	if got != "/environments/{environmentId}/servers/{serverId}" {
		t.Fatalf("route = %q, want chi template", got)
	}
}
