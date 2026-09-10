package observability

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/izenadns/izena/internal/config"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	tracesdk "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// Tracing owns the optional OpenTelemetry provider and its exporter lifecycle.
// A disabled instance uses the SDK no-op provider and performs no collector
// connections or background work.
type Tracing struct {
	tracer   trace.Tracer
	provider *tracesdk.TracerProvider
}

func NewTracing(ctx context.Context, cfg config.TracingConfig) (*Tracing, error) {
	if !cfg.Enabled {
		return &Tracing{tracer: noop.NewTracerProvider().Tracer("github.com/izenadns/izena")}, nil
	}
	endpoint, err := url.Parse(cfg.ExporterEndpoint)
	if err != nil || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, errors.New("invalid tracing exporter endpoint")
	}
	if !strings.EqualFold(endpoint.Scheme, "http") && !strings.EqualFold(endpoint.Scheme, "https") {
		return nil, errors.New("invalid tracing exporter endpoint")
	}
	ratio := cfg.SampleRatio
	if ratio < 0 || ratio > 1 {
		return nil, errors.New("invalid tracing sample ratio")
	}
	serviceName := cfg.ServiceName
	if serviceName == "" {
		serviceName = "izena"
	}
	resourceValue := resource.NewSchemaless(attribute.String("service.name", serviceName))
	var exporter tracesdk.SpanExporter
	switch cfg.ExporterProtocol {
	case "grpc":
		grpcExporter, err := otlptracegrpc.New(ctx, otlptracegrpc.WithEndpointURL(cfg.ExporterEndpoint))
		if err != nil {
			return nil, fmt.Errorf("start tracing exporter: %w", err)
		}
		exporter = grpcExporter
	case "http/protobuf":
		endpoint.Path = strings.TrimRight(endpoint.Path, "/")
		if !strings.HasSuffix(endpoint.Path, "/v1/traces") {
			endpoint.Path = path.Join(endpoint.Path, "/v1/traces")
		}
		httpExporter, err := otlptracehttp.New(ctx,
			otlptracehttp.WithEndpointURL(endpoint.String()),
			otlptracehttp.WithTimeout(10*time.Second),
		)
		if err != nil {
			return nil, fmt.Errorf("start tracing exporter: %w", err)
		}
		exporter = httpExporter
	default:
		return nil, errors.New("invalid tracing exporter protocol")
	}
	provider := tracesdk.NewTracerProvider(
		tracesdk.WithBatcher(exporter),
		tracesdk.WithResource(resourceValue),
		tracesdk.WithSampler(tracesdk.ParentBased(tracesdk.TraceIDRatioBased(ratio))),
	)
	return &Tracing{provider: provider, tracer: provider.Tracer("github.com/izenadns/izena")}, nil
}

func (t *Tracing) Tracer() trace.Tracer {
	if t == nil || t.tracer == nil {
		return noop.NewTracerProvider().Tracer("github.com/izenadns/izena")
	}
	return t.tracer
}

func (t *Tracing) Shutdown(ctx context.Context) error {
	if t == nil || t.provider == nil {
		return nil
	}
	return t.provider.Shutdown(ctx)
}

// HTTPMiddleware creates one inbound server span and propagates W3C trace
// context. Span attributes are intentionally bounded and omit request data.
func (t *Tracing) HTTPMiddleware(next http.Handler) http.Handler {
	tracer := t.Tracer()
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		state, requestContext := EnsureRequestState(request.Context())
		requestContext = propagation.TraceContext{}.Extract(requestContext, propagation.HeaderCarrier(request.Header))
		requestContext, span := tracer.Start(requestContext, "http.request", trace.WithSpanKind(trace.SpanKindServer), trace.WithAttributes(attribute.String("http.request.method", request.Method)))
		defer span.End()
		spanContext := span.SpanContext()
		if spanContext.IsValid() {
			state.SetTrace(spanContext.TraceID().String(), spanContext.SpanID().String())
		}
		next.ServeHTTP(writer, request.WithContext(requestContext))
	})
}
