package observability

import (
	"bytes"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/izenadns/izena/internal/config"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestRequestSignalsUseTemplatesAndTraceContext(t *testing.T) {
	ctx := t.Context()
	telemetry := newPrometheusTelemetry(t)
	spans := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans), sdktrace.WithSampler(sdktrace.AlwaysSample()))
	defer func() { _ = provider.Shutdown(ctx) }()
	telemetry.tracer = provider.Tracer(instrumentationName)
	var logs bytes.Buffer
	logger := NewLogger(slog.NewJSONHandler(&logs, nil), slog.LevelInfo, telemetry)
	router := chi.NewRouter()
	router.Use(RouteScope)
	router.Get("/example/{id}", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	handler := telemetry.HTTPMiddleware(RequestLogger(logger, telemetry.Metrics())(router))
	matched := map[string]string{
		"http.request.method": "GET", "http.route": "/example/{id}", "url.scheme": "http",
		"http.response.status_code": "502", "error.type": "502",
	}
	for _, request := range []struct {
		method, path, name string
		status             codes.Code
		attrs              map[string]string
	}{
		{"GET", "/example/private-value?code=private-value", "GET /example/{id}", codes.Error, matched},
		{"GET", "/example/another", "GET /example/{id}", codes.Error, matched},
		{"GET", "/private-value", "GET", codes.Unset, map[string]string{
			"http.request.method": "GET", "http.response.status_code": "404", "url.scheme": "http",
		}},
		{"PROPFIND", "/private-value", "HTTP", codes.Unset, map[string]string{
			"http.request.method": "_OTHER", "http.response.status_code": "405", "url.scheme": "http",
		}},
	} {
		req := httptest.NewRequestWithContext(ctx, request.method, request.path, nil)
		req.Header.Set("Authorization", "private-value")
		handler.ServeHTTP(httptest.NewRecorder(), req)
		ended := spans.Ended()
		if len(ended) != 1 {
			t.Fatalf("recorded %d spans, want one per request", len(ended))
		}
		span := ended[0]
		attrs := make(map[string]string)
		for _, attribute := range span.Attributes() {
			attrs[string(attribute.Key)] = attribute.Value.String()
		}
		if span.Name() != request.name || span.SpanKind() != trace.SpanKindServer || span.Status().Code != request.status || !maps.Equal(attrs, request.attrs) {
			t.Errorf("server span %q status %v attributes %v, want %q with %v", span.Name(), span.Status().Code, attrs, request.name, request.attrs)
		}
		if !strings.Contains(logs.String(), span.SpanContext().TraceID().String()) {
			t.Error("request log lost the server trace ID")
		}
		spans.Reset()
	}
	metrics := scrape(t, telemetry)
	if strings.Contains(metrics+logs.String(), "private-value") {
		t.Fatal("private request input appeared in metrics or logs")
	}
	for _, sample := range []string{
		`http_server_request_duration_seconds_count{http_request_method="GET",http_response_status_code="502",http_route="/example/{id}",url_scheme="http"} 2`,
		`http_server_request_duration_seconds_count{http_request_method="GET",http_response_status_code="404",url_scheme="http"} 1`,
		`http_server_request_duration_seconds_count{http_request_method="_OTHER",http_response_status_code="405",url_scheme="http"} 1`,
	} {
		if !strings.Contains(metrics, sample) {
			t.Errorf("metrics missing %s", sample)
		}
	}
}

func TestTracingCorrelatesLocalSpansAndTrustsOnlyConfiguredPeers(t *testing.T) {
	const incoming = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parent = "00f067aa0ba902b7"
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(recorder),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.AlwaysSample())),
	)
	defer func() { _ = provider.Shutdown(t.Context()) }()
	telemetry := &Telemetry{tracer: provider.Tracer("test")}
	next := http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		span := trace.SpanContextFromContext(req.Context())
		state := RequestStateFromContext(req.Context()).snapshot()
		if !span.IsValid() || span.IsRemote() || state.traceID != span.TraceID().String() || state.spanID != span.SpanID().String() {
			t.Error("request state is not correlated with the local span")
		}
	})
	send := func(peer, flags string, trusted ...netip.Prefix) {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.RemoteAddr = peer
		req.Header.Set("traceparent", "00-"+incoming+"-"+parent+"-"+flags)
		telemetry.HTTPMiddleware(next, trusted...).ServeHTTP(httptest.NewRecorder(), req)
	}
	trusted := netip.MustParsePrefix("192.0.2.0/24")
	send("192.0.2.2:1234", "01", trusted)
	// An untrusted peer must not suppress sampling by clearing the sampled flag.
	send("198.51.100.2:1234", "00", trusted)
	send("192.0.2.2:1234", "00")
	spans := recorder.Ended()
	if len(spans) != 3 {
		t.Fatalf("got %d spans, want a trusted child and two independent roots", len(spans))
	}
	child := spans[0]
	if child.SpanContext().TraceID().String() != incoming || child.Parent().SpanID().String() != parent {
		t.Error("lost trusted parent")
	}
	for _, root := range spans[1:] {
		if root.SpanContext().TraceID().String() == incoming || root.Parent().IsValid() || len(root.Links()) != 1 || root.Links()[0].SpanContext.TraceID().String() != incoming {
			t.Error("expected a fresh root with a link to the untrusted trace")
		}
	}
}

func TestTracingExportDoesNotFollowRedirects(t *testing.T) {
	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		redirected.Add(1)
	}))
	defer target.Close()
	var gotHeader atomic.Bool
	var received atomic.Int32
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		gotHeader.Store(r.Header.Get("api-key") == "sentinel")
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer collector.Close()
	clearOTELEnv(t)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", collector.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "api-key=sentinel")
	var logs bytes.Buffer

	telemetry, err := NewTelemetry(t.Context(), config.TelemetryConfig{
		Traces: config.SignalConfig{Enabled: true, Protocol: "http/protobuf"},
	}, testBuild, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatalf("NewTelemetry() error = %v", err)
	}
	_, span := telemetry.Tracer().Start(t.Context(), "test")
	span.End()
	if err := telemetry.Shutdown(t.Context()); err != nil {
		t.Fatalf("telemetry shutdown error = %v", err)
	}
	if received.Load() == 0 || redirected.Load() != 0 || !gotHeader.Load() || !strings.Contains(logs.String(), "telemetry_failed") || strings.Contains(logs.String(), "sentinel") {
		t.Fatalf("collector requests = %d, redirect requests = %d, got expected header = %v", received.Load(), redirected.Load(), gotHeader.Load())
	}
}
