package observability

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/contrib/bridges/otelslog"
	otelruntime "go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/izenadns/izena/internal/buildinfo"
	"github.com/izenadns/izena/internal/config"
)

const instrumentationName = "github.com/izenadns/izena"

// Telemetry owns the OpenTelemetry providers and their exporter lifecycle.
// Signals without a selected exporter use no-op providers and perform no
// collector connections or background work.
type Telemetry struct {
	tracer         trace.Tracer
	metrics        *Metrics
	metricsHandler http.Handler
	logs           slog.Handler
	meter          metric.Meter
	shutdowns      []func(context.Context) error
}

// NewTelemetry starts the providers selected by the standard OpenTelemetry
// variables. The logger receives OpenTelemetry failures and must not export to
// OTLP itself.
func NewTelemetry(ctx context.Context, cfg config.TelemetryConfig, info buildinfo.Info, logger *slog.Logger) (*Telemetry, error) {
	telemetry := &Telemetry{tracer: noop.NewTracerProvider().Tracer(instrumentationName)}
	if !cfg.Traces.Enabled && !cfg.Metrics.Enabled && !cfg.Logs.Enabled && !cfg.Prometheus.Enabled {
		return telemetry, nil
	}
	// The SDK reports export failures through the process-wide handler and
	// configuration problems through its internal logger. Both defaults print
	// dependency errors and variable values, such as malformed headers,
	// verbatim.
	handler := newErrorHandler(logger)
	otel.SetErrorHandler(handler)
	otel.SetLogger(logr.New(errorLogSink{handler: handler}))
	res, err := newResource(ctx, info)
	if err != nil {
		return nil, err
	}
	if err := telemetry.start(ctx, cfg, res); err != nil {
		shutdownContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return nil, errors.Join(err, telemetry.Shutdown(shutdownContext))
	}
	return telemetry, nil
}

func (t *Telemetry) start(ctx context.Context, cfg config.TelemetryConfig, res *resource.Resource) error {
	if cfg.Logs.Enabled {
		provider, err := newLoggerProvider(ctx, cfg.Logs, res)
		if err != nil {
			return err
		}
		t.shutdowns = append(t.shutdowns, provider.Shutdown)
		t.logs = otelslog.NewHandler(instrumentationName, otelslog.WithLoggerProvider(provider))
	}
	if cfg.Metrics.Enabled || cfg.Prometheus.Enabled {
		provider, registry, err := newMeterProvider(ctx, cfg.Metrics, cfg.Prometheus.Enabled, res)
		if err != nil {
			return err
		}
		t.shutdowns = append(t.shutdowns, provider.Shutdown)
		if registry != nil {
			t.metricsHandler = promhttp.HandlerFor(registry, promhttp.HandlerOpts{})
		}
		meter := provider.Meter(instrumentationName)
		t.meter = meter
		if t.metrics, err = newMetrics(meter); err != nil {
			return err
		}
		if err := registerProcessMetrics(meter); err != nil {
			return err
		}
		if err := otelruntime.Start(otelruntime.WithMeterProvider(provider)); err != nil {
			return err
		}
	}
	if cfg.Traces.Enabled {
		provider, err := newTracerProvider(ctx, cfg.Traces, res)
		if err != nil {
			return err
		}
		t.shutdowns = append(t.shutdowns, provider.Shutdown)
		t.tracer = provider.Tracer(instrumentationName)
	}
	return nil
}

func (t *Telemetry) Tracer() trace.Tracer {
	if t == nil || t.tracer == nil {
		return noop.NewTracerProvider().Tracer(instrumentationName)
	}
	return t.tracer
}

// Metrics returns the instruments, or nil when no metric reader is enabled.
func (t *Telemetry) Metrics() *Metrics {
	if t == nil {
		return nil
	}
	return t.metrics
}

// MetricsHandler serves the Prometheus exposition, or 404 while it is disabled.
func (t *Telemetry) MetricsHandler() http.Handler {
	if t == nil || t.metricsHandler == nil {
		return http.NotFoundHandler()
	}
	return t.metricsHandler
}

// Shutdown flushes and stops the providers concurrently, so that an exporter
// retrying against an unavailable collector cannot spend the deadline of the
// others.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	if t == nil {
		return nil
	}
	errs := make([]error, len(t.shutdowns))
	var wg sync.WaitGroup
	for index, shutdown := range t.shutdowns {
		wg.Go(func() { errs[index] = shutdown(ctx) })
	}
	wg.Wait()
	return errors.Join(errs...)
}

// newResource identifies this process to every signal. OTEL_SERVICE_NAME and
// OTEL_RESOURCE_ATTRIBUTES override the defaults.
func newResource(ctx context.Context, info buildinfo.Info) (*resource.Resource, error) {
	return resource.New(ctx,
		resource.WithService(),
		resource.WithAttributes(semconv.ServiceName("izena"), semconv.ServiceVersion(info.Version)),
		resource.WithTelemetrySDK(),
		resource.WithFromEnv(),
	)
}

// errorHandler reports OpenTelemetry failures with a stable code at most once
// a minute. Exporter errors can carry collector responses, so they are never
// logged.
type errorHandler struct {
	logger *slog.Logger
	last   atomic.Int64
}

func newErrorHandler(logger *slog.Logger) *errorHandler {
	if logger == nil {
		logger = slog.Default()
	}
	return &errorHandler{logger: logger}
}

func (h *errorHandler) Handle(error) {
	now := time.Now().UnixNano()
	last := h.last.Load()
	if (last != 0 && now-last < int64(time.Minute)) || !h.last.CompareAndSwap(last, now) {
		return
	}
	h.logger.Warn("telemetry operation failed", "code", "telemetry_failed")
}

// errorLogSink reports the SDK's internal error logs through the error
// handler and discards the rest. Their messages and values can carry
// credentials, so they are never written.
type errorLogSink struct {
	handler *errorHandler
}

func (errorLogSink) Init(logr.RuntimeInfo)                 {}
func (errorLogSink) Enabled(int) bool                      { return false }
func (errorLogSink) Info(int, string, ...any)              {}
func (s errorLogSink) Error(err error, _ string, _ ...any) { s.handler.Handle(err) }
func (s errorLogSink) WithValues(...any) logr.LogSink      { return s }
func (s errorLogSink) WithName(string) logr.LogSink        { return s }
