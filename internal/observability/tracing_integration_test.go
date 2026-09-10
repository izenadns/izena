//go:build integration

package observability

import (
	"context"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/izenadns/izena/internal/config"
	"github.com/izenadns/izena/internal/pdns"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	tracecollector "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

type grpcTraceCollector struct {
	tracecollector.UnimplementedTraceServiceServer
	exports chan *tracecollector.ExportTraceServiceRequest
}

func (c *grpcTraceCollector) Export(_ context.Context, request *tracecollector.ExportTraceServiceRequest) (*tracecollector.ExportTraceServiceResponse, error) {
	c.exports <- request
	return &tracecollector.ExportTraceServiceResponse{}, nil
}

func TestTracingExportsCorrelatedInboundAndPDNSSpans(t *testing.T) {
	exports := make(chan *tracecollector.ExportTraceServiceRequest, 1)
	collector := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Errorf("Content-Type = %q, want protobuf", request.Header.Get("Content-Type"))
		}
		payload, err := io.ReadAll(request.Body)
		if err != nil {
			http.Error(writer, "read failed", http.StatusBadRequest)
			return
		}
		var exported tracecollector.ExportTraceServiceRequest
		if err := proto.Unmarshal(payload, &exported); err != nil {
			http.Error(writer, "decode failed", http.StatusBadRequest)
			return
		}
		exports <- &exported
		writer.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	pdnsServer := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	}))
	defer pdnsServer.Close()

	tracing, err := NewTracing(context.Background(), config.TracingConfig{
		Enabled: true, ExporterEndpoint: collector.URL, ExporterProtocol: "http/protobuf", SampleRatio: 1,
	})
	if err != nil {
		t.Fatalf("NewTracing() error = %v", err)
	}
	client, err := pdns.NewClient(pdns.Config{BaseURL: pdnsServer.URL, Tracer: tracing.Tracer()})
	if err != nil {
		t.Fatalf("pdns.NewClient() error = %v", err)
	}
	parentTraceID, err := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	if err != nil {
		t.Fatal(err)
	}
	parentSpanID, err := trace.SpanIDFromHex("00f067aa0ba902b7")
	if err != nil {
		t.Fatal(err)
	}
	parent := trace.NewSpanContext(trace.SpanContextConfig{TraceID: parentTraceID, SpanID: parentSpanID, TraceFlags: trace.FlagsSampled, Remote: true})
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/zones", nil)
	propagation.TraceContext{}.Inject(trace.ContextWithRemoteSpanContext(context.Background(), parent), propagation.HeaderCarrier(request.Header))
	tracing.HTTPMiddleware(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if _, err := client.Do(request.Context(), http.MethodGet, []string{"zones"}, nil); err != nil {
			t.Errorf("pdns request error = %v", err)
		}
		writer.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(httptest.NewRecorder(), request)

	shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := tracing.Shutdown(shutdownContext); err != nil {
		t.Fatalf("tracing shutdown error = %v", err)
	}
	select {
	case exported := <-exports:
		var inboundTrace trace.TraceID
		var inboundSpan trace.SpanID
		var outboundTrace trace.TraceID
		var outboundParent trace.SpanID
		for _, resourceSpans := range exported.ResourceSpans {
			for _, scopeSpans := range resourceSpans.ScopeSpans {
				for _, span := range scopeSpans.Spans {
					spanTrace, err := trace.TraceIDFromHex(hex.EncodeToString(span.TraceId))
					if err != nil {
						t.Fatalf("invalid exported trace ID: %v", err)
					}
					if span.Name == "http.request" {
						inboundTrace = spanTrace
						inboundSpan, err = trace.SpanIDFromHex(hex.EncodeToString(span.SpanId))
						if err != nil {
							t.Fatalf("invalid exported inbound span ID: %v", err)
						}
					} else if span.Name == "pdns GET zones" {
						outboundTrace = spanTrace
						if len(span.ParentSpanId) != 8 {
							t.Fatalf("PDNS span parent ID length = %d, want 8", len(span.ParentSpanId))
						}
						outboundParent, err = trace.SpanIDFromHex(hex.EncodeToString(span.ParentSpanId))
						if err != nil {
							t.Fatalf("invalid exported parent span ID: %v", err)
						}
					}
				}
			}
		}
		if !inboundTrace.IsValid() || !outboundTrace.IsValid() || inboundTrace != parentTraceID || outboundTrace != parentTraceID || outboundParent != inboundSpan {
			t.Fatalf("exported spans did not preserve inbound trace: inbound=%s outbound=%s parent=%s want parent=%s", inboundTrace, outboundTrace, outboundParent, inboundSpan)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("collector did not receive OTLP export")
	}
}

func TestTracingExportsOverGRPC(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	collector := &grpcTraceCollector{exports: make(chan *tracecollector.ExportTraceServiceRequest, 1)}
	grpcServer := grpc.NewServer()
	tracecollector.RegisterTraceServiceServer(grpcServer, collector)
	go func() { _ = grpcServer.Serve(listener) }()
	defer grpcServer.GracefulStop()

	tracing, err := NewTracing(context.Background(), config.TracingConfig{
		Enabled: true, ExporterEndpoint: "http://" + listener.Addr().String(), ExporterProtocol: "grpc", SampleRatio: 1,
	})
	if err != nil {
		t.Fatalf("NewTracing() error = %v", err)
	}
	tracing.HTTPMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(
		httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil),
	)
	shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := tracing.Shutdown(shutdownContext); err != nil {
		t.Fatalf("tracing shutdown error = %v", err)
	}
	select {
	case exported := <-collector.exports:
		if len(exported.ResourceSpans) == 0 || len(exported.ResourceSpans[0].ScopeSpans) == 0 || len(exported.ResourceSpans[0].ScopeSpans[0].Spans) == 0 {
			t.Fatal("gRPC collector received an empty trace export")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("gRPC collector did not receive OTLP export")
	}
}
