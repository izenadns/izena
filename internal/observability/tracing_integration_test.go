//go:build integration

package observability

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	logpb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metricpb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracepb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	spanpb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"

	"github.com/izenadns/izena/internal/config"
)

const incomingTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"

type collectedSignals struct {
	mu      sync.Mutex
	logs    logpb.ExportLogsServiceRequest
	metrics metricpb.ExportMetricsServiceRequest
	traces  tracepb.ExportTraceServiceRequest
}

func (received *collectedSignals) collect(req any) (proto.Message, error) {
	received.mu.Lock()
	defer received.mu.Unlock()
	switch req := req.(type) {
	case *logpb.ExportLogsServiceRequest:
		proto.Merge(&received.logs, req)
		return &logpb.ExportLogsServiceResponse{}, nil
	case *metricpb.ExportMetricsServiceRequest:
		proto.Merge(&received.metrics, req)
		return &metricpb.ExportMetricsServiceResponse{}, nil
	case *tracepb.ExportTraceServiceRequest:
		proto.Merge(&received.traces, req)
		return &tracepb.ExportTraceServiceResponse{}, nil
	default:
		return nil, fmt.Errorf("unexpected export type %T", req)
	}
}

func TestOTLPGRPCFlushesSelectedSignals(t *testing.T) {
	var received collectedSignals
	received.startGRPC(t)
	t.Setenv(config.EnvOTELMetricsExporter, "otlp")
	received.exercise(t)
}

func (received *collectedSignals) startGRPC(t *testing.T) {
	t.Helper()
	var listen net.ListenConfig
	listener, err := listen.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Trust only the ephemeral loopback test certificate.
	fixture := httptest.NewTLSServer(http.NotFoundHandler())
	identity := fixture.TLS.Certificates[0]
	fixture.Close()
	creds := credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{identity}, MinVersion: tls.VersionTLS12})
	server := grpc.NewServer(grpc.Creds(creds), grpc.UnaryInterceptor(func(_ context.Context, req any, _ *grpc.UnaryServerInfo, _ grpc.UnaryHandler) (any, error) {
		return received.collect(req)
	}))
	logpb.RegisterLogsServiceServer(server, logpb.UnimplementedLogsServiceServer{})
	metricpb.RegisterMetricsServiceServer(server, metricpb.UnimplementedMetricsServiceServer{})
	tracepb.RegisterTraceServiceServer(server, tracepb.UnimplementedTraceServiceServer{})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	configureOTLPCollector(t, "https://"+listener.Addr().String(), identity)
	t.Setenv(config.EnvOTELExporterOTLPProtocol, "grpc")
}

func TestOTLPHTTPFlushesSelectedSignals(t *testing.T) {
	var received collectedSignals
	received.startHTTP(t)
	// Leave the protocol unset to exercise the HTTP/protobuf default.
	t.Setenv(config.EnvOTELMetricsExporter, "otlp,prometheus")
	received.exercise(t)
}

func (received *collectedSignals) startHTTP(t *testing.T) {
	t.Helper()
	newOTLPHTTPCollector(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Error("expected an OTLP protobuf POST")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var payload proto.Message
		switch r.URL.Path {
		case "/v1/traces":
			payload = &tracepb.ExportTraceServiceRequest{}
		case "/v1/metrics":
			payload = &metricpb.ExportMetricsServiceRequest{}
		case "/v1/logs":
			payload = &logpb.ExportLogsServiceRequest{}
		default:
			t.Error("unexpected OTLP path")
			w.WriteHeader(http.StatusNotFound)
			return
		}
		content, err := io.ReadAll(r.Body)
		if err != nil || proto.Unmarshal(content, payload) != nil {
			t.Error("failed to decode OTLP request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, err := received.collect(payload); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
	}))
}

func (received *collectedSignals) exercise(t *testing.T) {
	t.Helper()
	t.Setenv(config.EnvOTELLogsExporter, "otlp")
	t.Setenv(config.EnvOTELTracesSampler, "always_on")
	t.Setenv("OTEL_SERVICE_NAME", "test-service")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "deployment.environment.name=test")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	telemetry, err := NewTelemetry(t.Context(), cfg.Telemetry, testBuild, nil)
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	logger := NewLogger(slog.NewJSONHandler(&stderr, nil), slog.LevelInfo, telemetry).With("token_id", "token-123")
	logger.With("component", "test").WithGroup("details").Debug("private-value")

	router := chi.NewRouter()
	router.Use(RouteScope)
	router.Get("/example/{id}", func(w http.ResponseWriter, r *http.Request) {
		RequestStateFromContext(r.Context()).SetRequestID("request-123")
		w.WriteHeader(http.StatusNoContent)
	})
	router.Get("/panic", func(http.ResponseWriter, *http.Request) { panic("private-value") })
	handler := telemetry.HTTPMiddleware(RequestLogger(logger, telemetry.Metrics())(router), netip.MustParsePrefix("192.0.2.0/24"))
	// The HTTP server handles panics. The span must never record their text.
	func() {
		defer func() {
			if recover() != "private-value" {
				t.Error("expected handler panic to reach the HTTP server")
			}
		}()
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/panic", nil))
	}()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/example/private-value?state=private-value", nil)
	req.Header.Set("Traceparent", "00-"+incomingTraceID+"-00f067aa0ba902b7-01")
	req.Header.Set("Authorization", "private-value")
	handler.ServeHTTP(httptest.NewRecorder(), req)
	if !strings.Contains(stderr.String(), "request completed") || strings.Contains(stderr.String(), "private-value") {
		t.Error("expected only the safe info record on stderr")
	}
	if cfg.Telemetry.Prometheus.Enabled {
		if !strings.Contains(scrape(t, telemetry), "http_server_request_duration_seconds_count") {
			t.Error("Prometheus not exposed alongside OTLP")
		}
	} else {
		recorder := httptest.NewRecorder()
		telemetry.MetricsHandler().ServeHTTP(recorder, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", nil))
		if recorder.Code != http.StatusNotFound {
			t.Errorf("unexpected Prometheus exposition with OTLP alone: %d", recorder.Code)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := telemetry.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	received.mu.Lock()
	defer received.mu.Unlock()
	for _, signal := range []fmt.Stringer{&received.logs, &received.metrics, &received.traces} {
		if data := signal.String(); !strings.Contains(data, "test-service") || strings.Contains(data, "private-value") {
			t.Errorf("%T is missing its service name or contains private input", signal)
		}
	}
	var records []*logspb.LogRecord
	for _, resource := range received.logs.ResourceLogs {
		for _, scope := range resource.ScopeLogs {
			records = append(records, scope.LogRecords...)
		}
	}
	if len(records) != 1 {
		t.Fatalf("expected one exported info record, got %d", len(records))
	}
	record := records[0]
	attributes := map[string]string{}
	for _, attr := range record.Attributes {
		attributes[attr.Key] = attr.Value.GetStringValue()
	}
	if record.Body.GetStringValue() != "request completed" || record.SeverityNumber != logspb.SeverityNumber_SEVERITY_NUMBER_INFO ||
		attributes["token_id"] != "token-123" || attributes["request_id"] != "request-123" || hex.EncodeToString(record.TraceId) != incomingTraceID {
		t.Error("log record missing request attributes, level or incoming trace")
	}
	names := map[string]bool{}
	for _, resource := range received.metrics.ResourceMetrics {
		for _, scope := range resource.ScopeMetrics {
			for _, metric := range scope.Metrics {
				names[metric.Name] = true
			}
		}
	}
	for _, name := range []string{"http.server.request.duration", "izena.audit.finalization.failures", "go.goroutine.count"} {
		if !names[name] {
			t.Errorf("OTLP export missing %s", name)
		}
	}
	if len(received.traces.ResourceSpans) != 1 {
		t.Fatal("expected a single trace resource")
	}
	var inbound *spanpb.Span
	for _, scope := range received.traces.ResourceSpans[0].ScopeSpans {
		for _, span := range scope.Spans {
			if span.Name == "GET /example/{id}" {
				inbound = span
			}
		}
	}
	assertInboundSpan(t, inbound)
	clear(attributes)
	for _, attr := range received.traces.ResourceSpans[0].GetResource().GetAttributes() {
		attributes[attr.Key] = attr.Value.GetStringValue()
	}
	if attributes["service.name"] != "test-service" || attributes["service.version"] != testBuild.Version ||
		attributes["deployment.environment.name"] != "test" || attributes["service.instance.id"] == "" {
		t.Errorf("unexpected trace resource attributes: %v", attributes)
	}
}

func assertInboundSpan(t *testing.T, span *spanpb.Span) {
	t.Helper()
	if span.GetKind() != spanpb.Span_SPAN_KIND_SERVER || hex.EncodeToString(span.GetTraceId()) != incomingTraceID || len(span.GetSpanId()) != 8 {
		t.Fatal("expected a server span with the incoming trace ID and an eight-byte span ID")
	}
}
