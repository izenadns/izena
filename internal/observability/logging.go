package observability

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/izenadns/izena/internal/config"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	"go.opentelemetry.io/otel/trace"
)

// NewLogger enriches records with request correlation and writes them to the
// process handler and, when log export is enabled, to the OTLP exporter at the
// same minimum level.
func NewLogger(handler slog.Handler, level slog.Leveler, telemetry *Telemetry) *slog.Logger {
	if telemetry != nil && telemetry.logs != nil {
		handler = slog.NewMultiHandler(handler, minimumLevel{Handler: telemetry.logs, level: level})
	}
	return slog.New(NewContextHandler(handler))
}

// minimumLevel applies the configured log level to a handler that would
// otherwise accept every level.
type minimumLevel struct {
	slog.Handler
	level slog.Leveler
}

func (h minimumLevel) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= h.level.Level() && h.Handler.Enabled(ctx, level)
}

func (h minimumLevel) WithAttrs(attrs []slog.Attr) slog.Handler {
	return minimumLevel{Handler: h.Handler.WithAttrs(attrs), level: h.level}
}

func (h minimumLevel) WithGroup(name string) slog.Handler {
	return minimumLevel{Handler: h.Handler.WithGroup(name), level: h.level}
}

// newLoggerProvider batches log records to the OTLP exporter. The SDK reads the
// batch settings and the exporter's endpoint and headers from the standard
// variables. The HTTP client refuses redirects and applies the timeout and
// certificate variables, which WithHTTPClient would otherwise replace.
func newLoggerProvider(ctx context.Context, cfg config.SignalConfig, res *resource.Resource) (*sdklog.LoggerProvider, error) {
	var exporter sdklog.Exporter
	var err error
	switch cfg.Protocol {
	case "grpc":
		exporter, err = otlploggrpc.New(ctx)
	case "http/protobuf":
		exporter, err = otlploghttp.New(ctx, otlploghttp.WithHTTPClient(otlpHTTPClient(cfg)))
	default:
		err = errors.New("invalid logs exporter protocol")
	}
	if err != nil {
		return nil, fmt.Errorf("start logs exporter: %w", err)
	}
	return sdklog.NewLoggerProvider(sdklog.WithResource(res), sdklog.WithProcessor(sdklog.NewBatchProcessor(exporter))), nil
}

// ContextHandler enriches slog records with request correlation fields and
// active OpenTelemetry IDs. It delegates all formatting and level handling to
// the configured JSON or text handler.
type ContextHandler struct {
	slog.Handler
}

func NewContextHandler(handler slog.Handler) slog.Handler {
	return ContextHandler{Handler: handler}
}

func (h ContextHandler) Handle(ctx context.Context, record slog.Record) error {
	state := RequestStateFromContext(ctx)
	snapshot := state.snapshot()
	traceID, spanID := snapshot.traceID, snapshot.spanID
	if span := trace.SpanContextFromContext(ctx); span.IsValid() {
		traceID, spanID = span.TraceID().String(), span.SpanID().String()
	}
	attrs := make([]slog.Attr, 0, 8)
	add := func(key, value string) {
		if value != "" {
			attrs = append(attrs, slog.String(key, value))
		}
	}
	add("request_id", snapshot.requestID)
	add("trace_id", traceID)
	add("span_id", spanID)
	add("principal_kind", snapshot.principalKind)
	add("principal_id", snapshot.principalID)
	add("environment_id", snapshot.environmentID)
	add("server_id", snapshot.serverID)
	add("error_code", snapshot.errorCode)
	record = record.Clone()
	if len(attrs) > 0 {
		record.AddAttrs(attrs...)
	}
	return h.Handler.Handle(ctx, record)
}

func (h ContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return ContextHandler{Handler: h.Handler.WithAttrs(attrs)}
}

func (h ContextHandler) WithGroup(name string) slog.Handler {
	return ContextHandler{Handler: h.Handler.WithGroup(name)}
}

// RequestLogger records one bounded, structured event and optional metrics
// after each request. It never logs request or response bodies. Resource scope
// is supplied by the transport from matched route parameters.
func RequestLogger(logger *slog.Logger, metrics *Metrics) func(http.Handler) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			state, requestContext := EnsureRequestState(request.Context())
			request = request.WithContext(requestContext)
			started := time.Now()
			recorder := middleware.NewWrapResponseWriter(writer, request.ProtoMajor)
			next.ServeHTTP(recorder, request)

			route := state.Route()
			if route == "" {
				route = routePattern(request)
			}
			status := recorder.Status()
			if status == 0 {
				status = http.StatusOK
			}
			duration := time.Since(started)
			metrics.ObserveHTTP(requestContext, request.Method, httpScheme(request), route, status, duration)
			attrs := []slog.Attr{
				slog.String("operation", route),
				slog.String("http_method", httpMethod(request.Method).Value.AsString()),
				slog.String("http_route", route),
				slog.Int("http_status", status),
				slog.Int64("duration_ms", duration.Milliseconds()),
			}
			logger.LogAttrs(requestContext, slog.LevelInfo, "request completed", attrs...)
		})
	}
}

// RouteScope records chi's matched route template in the shared request state
// so outer middleware never falls back to an identifier-bearing URL path.
func RouteScope(next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		state, requestContext := EnsureRequestState(request.Context())
		next.ServeHTTP(writer, request.WithContext(requestContext))
		if route := routePattern(request); route != "" {
			state.SetRoute(route)
		}
	})
}

func routePattern(request *http.Request) string {
	if request != nil {
		if route := chi.RouteContext(request.Context()); route != nil {
			if pattern := route.RoutePattern(); pattern != "" {
				return pattern
			}
		}
	}
	return "unmatched"
}
