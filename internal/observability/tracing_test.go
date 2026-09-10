package observability

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/izenadns/izena/internal/config"
	"go.opentelemetry.io/otel/propagation"
	tracesdk "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestTracingDisabledDoesNotRequireCollector(t *testing.T) {
	tracing, err := NewTracing(context.Background(), config.TracingConfig{Enabled: false})
	if err != nil {
		t.Fatalf("NewTracing() error = %v", err)
	}
	if tracing == nil || tracing.Tracer() == nil {
		t.Fatal("disabled tracing did not provide a no-op tracer")
	}
	if span := trace.SpanFromContext(context.Background()); span.SpanContext().IsValid() {
		t.Fatal("disabled tracing installed an active span")
	}
	if err := tracing.Shutdown(context.Background()); err != nil {
		t.Fatalf("disabled tracing shutdown error = %v", err)
	}
}

func TestTracingRejectsCredentialBearingOrNonHTTPCollectorEndpoints(t *testing.T) {
	for _, endpoint := range []string{
		"https://user:password@collector.test",
		"https://collector.test/v1/traces?token=secret",
		"file:///tmp/traces",
	} {
		t.Run(endpoint, func(t *testing.T) {
			_, err := NewTracing(context.Background(), config.TracingConfig{
				Enabled:          true,
				ExporterEndpoint: endpoint,
				ExporterProtocol: "http/protobuf",
				SampleRatio:      1,
			})
			if err == nil {
				t.Fatal("credential-bearing or non-HTTP endpoint was accepted")
			}
		})
	}
}

func TestTracingMiddlewareStoresActiveSpanIDs(t *testing.T) {
	tracing, err := NewTracing(context.Background(), config.TracingConfig{Enabled: false})
	if err != nil {
		t.Fatalf("NewTracing() error = %v", err)
	}
	var got trace.SpanContext
	handler := tracing.HTTPMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		got = trace.SpanContextFromContext(request.Context())
	}))
	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil))
	if got.IsValid() {
		t.Fatal("no-op tracing middleware unexpectedly created a valid span")
	}
}

func TestTracingMiddlewarePropagatesInboundContextAndCorrelatesState(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := tracesdk.NewTracerProvider(
		tracesdk.WithSpanProcessor(recorder),
		tracesdk.WithSampler(tracesdk.AlwaysSample()),
	)
	tracing := &Tracing{provider: provider, tracer: provider.Tracer("test")}
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	traceID, err := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	if err != nil {
		t.Fatal(err)
	}
	parentID, err := trace.SpanIDFromHex("00f067aa0ba902b7")
	if err != nil {
		t.Fatal(err)
	}
	parent := trace.NewSpanContext(trace.SpanContextConfig{TraceID: traceID, SpanID: parentID, TraceFlags: trace.FlagsSampled, Remote: true})
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	propagation.TraceContext{}.Inject(trace.ContextWithRemoteSpanContext(context.Background(), parent), propagation.HeaderCarrier(request.Header))
	var gotState *RequestState
	var gotContext trace.SpanContext
	handler := tracing.HTTPMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		gotContext = trace.SpanContextFromContext(request.Context())
		gotState = RequestStateFromContext(request.Context())
	}))
	handler.ServeHTTP(httptest.NewRecorder(), request)

	if !gotContext.IsValid() || gotContext.TraceID() != traceID || gotContext.IsRemote() {
		t.Fatalf("inbound span context = %v, want local child on trace %s", gotContext, traceID)
	}
	stateTraceID, stateSpanID := "", ""
	if gotState != nil {
		snapshot := gotState.snapshot()
		stateTraceID, stateSpanID = snapshot.traceID, snapshot.spanID
	}
	if stateTraceID != traceID.String() || stateSpanID != gotContext.SpanID().String() {
		t.Fatalf("request state did not correlate active span: trace=%q span=%q", stateTraceID, stateSpanID)
	}
	spans := recorder.Ended()
	if len(spans) != 1 || spans[0].SpanContext().TraceID() != traceID || spans[0].Parent().SpanID() != parentID {
		t.Fatalf("recorded spans = %d, parent = %v; want one child of %s", len(spans), spans[0].Parent(), parentID)
	}
}

func TestHTTPTracingExportsProtobuf(t *testing.T) {
	for _, test := range []struct{ path, wantPath string }{
		{"", "/v1/traces"},
		{"/otlp", "/otlp/v1/traces"},
		{"/v1/traces/", "/v1/traces"},
	} {
		t.Run(test.path, func(t *testing.T) {
			var gotPath, gotType string
			var payload []byte
			collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath, gotType = r.URL.Path, r.Header.Get("Content-Type")
				payload, _ = io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "application/x-protobuf")
			}))
			defer collector.Close()
			tracing, err := NewTracing(context.Background(), config.TracingConfig{
				Enabled: true, ExporterEndpoint: collector.URL + test.path,
				ExporterProtocol: "http/protobuf", SampleRatio: 1,
			})
			if err != nil {
				t.Fatal(err)
			}
			_, span := tracing.Tracer().Start(context.Background(), "test")
			span.End()
			if err := tracing.Shutdown(context.Background()); err != nil {
				t.Fatal(err)
			}
			if gotPath != test.wantPath || gotType != "application/x-protobuf" || len(payload) == 0 {
				t.Fatalf("export = path %q, type %q, %d bytes", gotPath, gotType, len(payload))
			}
		})
	}
}
