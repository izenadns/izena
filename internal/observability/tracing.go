package observability

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/izenadns/izena/internal/config"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	tracesdk "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
)

// newTracerProvider batches spans to the OTLP exporter. The SDK reads the
// sampler and the exporter's endpoint and headers from the standard variables.
// The HTTP client refuses redirects and applies the validated timeout and
// certificate settings, which WithHTTPClient would otherwise replace.
func newTracerProvider(ctx context.Context, cfg config.SignalConfig, res *resource.Resource) (*tracesdk.TracerProvider, error) {
	var exporter tracesdk.SpanExporter
	var err error
	switch cfg.Protocol {
	case "grpc":
		exporter, err = otlptracegrpc.New(ctx)
	case "http/protobuf":
		exporter, err = otlptracehttp.New(ctx, otlptracehttp.WithHTTPClient(otlpHTTPClient(cfg)))
	default:
		err = errors.New("invalid tracing exporter protocol")
	}
	if err != nil {
		return nil, fmt.Errorf("start tracing exporter: %w", err)
	}
	return tracesdk.NewTracerProvider(
		tracesdk.WithBatcher(exporter),
		tracesdk.WithResource(res),
		tracesdk.WithoutPanicRecording(), // Panic values can contain private request data.
	), nil
}

// HTTPMiddleware creates one inbound server span named after the matched route.
// Inbound W3C traceparent headers are adopted as parent context only when the
// socket peer belongs to trustedProxies; untrusted peers start a new root trace
// with a span link to any valid remote context so callers cannot suppress
// ParentBased sampling or spoof trace_id correlation.
func (t *Telemetry) HTTPMiddleware(next http.Handler, trustedProxies ...netip.Prefix) http.Handler {
	tracer := t.Tracer()
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		state, requestContext := EnsureRequestState(request.Context())
		method := httpMethod(request.Method)
		startOptions := []trace.SpanStartOption{
			trace.WithSpanKind(trace.SpanKindServer),
			trace.WithAttributes(method, semconv.URLScheme(httpScheme(request))),
		}
		extracted := propagation.TraceContext{}.Extract(requestContext, propagation.HeaderCarrier(request.Header))
		if peerTrusted(request.RemoteAddr, trustedProxies) {
			requestContext = extracted
		} else {
			startOptions = append(startOptions, trace.WithNewRoot())
			if remote := trace.SpanContextFromContext(extracted); remote.IsValid() {
				startOptions = append(startOptions, trace.WithLinks(trace.Link{SpanContext: remote}))
			}
		}
		requestContext, span := tracer.Start(requestContext, serverSpanName(method, ""), startOptions...)
		defer span.End()
		spanContext := span.SpanContext()
		if spanContext.IsValid() {
			state.SetTrace(spanContext.TraceID().String(), spanContext.SpanID().String())
		}
		recorder := middleware.NewWrapResponseWriter(writer, request.ProtoMajor)
		next.ServeHTTP(recorder, request.WithContext(requestContext))

		status := recorder.Status()
		if status == 0 {
			status = http.StatusOK
		}
		span.SetAttributes(semconv.HTTPResponseStatusCode(status))
		if route := httpRoute(state.Route()); route != "" {
			span.SetName(serverSpanName(method, route))
			span.SetAttributes(semconv.HTTPRoute(route))
		}
		if status >= http.StatusInternalServerError {
			span.SetAttributes(semconv.ErrorTypeKey.String(strconv.Itoa(status)))
			span.SetStatus(codes.Error, "")
		}
	})
}

func peerTrusted(remoteAddr string, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return false
	}
	peer, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return false
	}
	address := peer.Addr().Unmap().WithZone("")
	for _, prefix := range trusted {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func serverSpanName(method attribute.KeyValue, route string) string {
	name := method.Value.AsString()
	if name == semconv.HTTPRequestMethodOther.Value.AsString() {
		name = "HTTP"
	}
	if route != "" {
		name += " " + route
	}
	return name
}
