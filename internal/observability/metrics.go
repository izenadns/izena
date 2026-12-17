package observability

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/izenadns/izena/internal/config"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/otlptranslator"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	otelprometheus "go.opentelemetry.io/otel/exporters/prometheus"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
)

// DBPoolStats is the small database health projection needed by metrics. It
// deliberately contains no driver or pool implementation types.
type DBPoolStats struct {
	Acquired int64
	Idle     int64
}

var (
	// requestDurationBuckets are the advisory boundaries of the HTTP duration
	// conventions, shared by every request-shaped histogram.
	requestDurationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10}
	// authzDurationBuckets resolve the sub-millisecond checks of the embedded
	// authorization engine.
	authzDurationBuckets = []float64{0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1}
)

// newMeterProvider feeds the Prometheus exposition through an isolated registry
// and, when enabled, pushes to the OTLP exporter. The SDK reads the export
// interval and the exporter's endpoint and headers from the standard variables.
// The HTTP client refuses redirects and applies the timeout and certificate
// variables, which WithHTTPClient would otherwise replace. Preserve every
// census series: an overflow gauge loses both the labels and individual values.
// Prometheus takes the provider limit. OTLP can cap other instruments separately.
func newMeterProvider(ctx context.Context, otlp config.SignalConfig, prometheusEnabled bool, res *resource.Resource) (*sdkmetric.MeterProvider, *prometheus.Registry, error) {
	options := []sdkmetric.Option{
		sdkmetric.WithResource(res),
		sdkmetric.WithCardinalityLimit(0),
	}
	var registry *prometheus.Registry
	if prometheusEnabled {
		registry = prometheus.NewRegistry()
		reader, err := otelprometheus.New(
			otelprometheus.WithRegisterer(registry),
			otelprometheus.WithTranslationStrategy(otlptranslator.UnderscoreEscapingWithSuffixes),
			otelprometheus.WithoutScopeInfo(),
		)
		if err != nil {
			return nil, nil, fmt.Errorf("start prometheus exporter: %w", err)
		}
		options = append(options, sdkmetric.WithReader(reader))
	}
	if otlp.Enabled {
		var exporter sdkmetric.Exporter
		var err error
		switch otlp.Protocol {
		case "grpc":
			exporter, err = otlpmetricgrpc.New(ctx)
		case "http/protobuf":
			exporter, err = otlpmetrichttp.New(ctx, otlpmetrichttp.WithHTTPClient(otlpHTTPClient(otlp)))
		default:
			err = errors.New("invalid metrics exporter protocol")
		}
		if err != nil {
			return nil, nil, fmt.Errorf("start metrics exporter: %w", err)
		}
		options = append(options, sdkmetric.WithReader(sdkmetric.NewPeriodicReader(
			exporter,
			sdkmetric.WithCardinalityLimitSelector(func(kind sdkmetric.InstrumentKind) (int, bool) {
				if kind == sdkmetric.InstrumentKindObservableGauge {
					return 0, false
				}
				return 2000, false
			}),
		)))
	}
	return sdkmetric.NewMeterProvider(options...), registry, nil
}

// Metrics records application activity on one OpenTelemetry meter.
// Duration histogram counts give the number of operations.
type Metrics struct {
	httpDuration        metric.Float64Histogram
	dnsProviderDuration metric.Float64Histogram
	jobWait             metric.Float64Histogram
	jobDuration         metric.Float64Histogram
	authzDuration       metric.Float64Histogram

	mu            sync.RWMutex
	dbStats       func() DBPoolStats
	auditFailures func() uint64
}

func newMetrics(meter metric.Meter) (*Metrics, error) {
	m := &Metrics{}
	var err error
	if m.httpDuration, err = meter.Float64Histogram("http.server.request.duration",
		metric.WithUnit("s"), metric.WithDescription("Duration of HTTP server requests."),
		metric.WithExplicitBucketBoundaries(requestDurationBuckets...)); err != nil {
		return nil, err
	}
	if m.dnsProviderDuration, err = meter.Float64Histogram("izena.dns_provider.request.duration",
		metric.WithUnit("s"), metric.WithDescription("Duration of requests from DNS connectors to their providers."),
		metric.WithExplicitBucketBoundaries(requestDurationBuckets...)); err != nil {
		return nil, err
	}
	jobBuckets := slices.Concat(requestDurationBuckets, []float64{30, 60, 120, 300, 600, 1200})
	if m.jobWait, err = meter.Float64Histogram("izena.job.wait.duration",
		metric.WithUnit("s"), metric.WithDescription("Time from insertion to worker pickup of a job."),
		metric.WithExplicitBucketBoundaries(jobBuckets...)); err != nil {
		return nil, err
	}
	if m.jobDuration, err = meter.Float64Histogram("izena.job.duration",
		metric.WithUnit("s"), metric.WithDescription("Time spent executing a job."),
		metric.WithExplicitBucketBoundaries(jobBuckets...)); err != nil {
		return nil, err
	}
	if m.authzDuration, err = meter.Float64Histogram("izena.authz.check.duration",
		metric.WithUnit("s"), metric.WithDescription("Duration of authorization checks."),
		metric.WithExplicitBucketBoundaries(authzDurationBuckets...)); err != nil {
		return nil, err
	}
	auditFailures, err := meter.Float64ObservableCounter("izena.audit.finalization.failures",
		metric.WithUnit("{failure}"), metric.WithDescription("Audit events that could not be finalized."))
	if err != nil {
		return nil, err
	}
	connections, err := meter.Int64ObservableUpDownCounter("db.client.connection.count",
		metric.WithUnit("{connection}"), metric.WithDescription("Database connections by state."))
	if err != nil {
		return nil, err
	}

	pool := semconv.DBClientConnectionPoolName("izena")
	used := metric.WithAttributes(pool, semconv.DBClientConnectionStateUsed)
	idle := metric.WithAttributes(pool, semconv.DBClientConnectionStateIdle)
	if _, err := meter.RegisterCallback(func(_ context.Context, observer metric.Observer) error {
		observer.ObserveFloat64(auditFailures, float64(m.auditFinalizationFailures()))
		if stats, ok := m.dbPoolStats(); ok {
			observer.ObserveInt64(connections, stats.Acquired, used)
			observer.ObserveInt64(connections, stats.Idle, idle)
		}
		return nil
	}, auditFailures, connections); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Metrics) SetDBPoolStats(provider func() DBPoolStats) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.dbStats = provider
	m.mu.Unlock()
}

func (m *Metrics) SetAuditFinalizationFailures(provider func() uint64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.auditFailures = provider
	m.mu.Unlock()
}

func (m *Metrics) dbPoolStats() (DBPoolStats, bool) {
	m.mu.RLock()
	provider := m.dbStats
	m.mu.RUnlock()
	if provider == nil {
		return DBPoolStats{}, false
	}
	return provider(), true
}

func (m *Metrics) auditFinalizationFailures() uint64 {
	m.mu.RLock()
	provider := m.auditFailures
	m.mu.RUnlock()
	if provider == nil {
		return 0
	}
	return provider()
}

func (m *Metrics) ObserveHTTP(ctx context.Context, method, scheme, route string, status int, duration time.Duration) {
	if m == nil {
		return
	}
	attributes := []attribute.KeyValue{
		httpMethod(method),
		semconv.URLScheme(scheme),
		semconv.HTTPResponseStatusCode(status),
	}
	if route = httpRoute(route); route != "" {
		attributes = append(attributes, semconv.HTTPRoute(route))
	}
	m.httpDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(attributes...))
}

// ObserveDNSProvider records one provider request. The status is zero when no
// response arrived, and errorType names the failure, or is empty on success.
func (m *Metrics) ObserveDNSProvider(ctx context.Context, provider, operation string, status int, errorType string, duration time.Duration) {
	if m == nil {
		return
	}
	attributes := []attribute.KeyValue{
		attribute.String("izena.dns_provider.id", boundedLabel(provider, 100, "unknown")),
		attribute.String("izena.dns_provider.operation", boundedLabel(operation, 64, "unknown")),
	}
	if status > 0 {
		attributes = append(attributes, semconv.HTTPResponseStatusCode(status))
	}
	if errorType != "" {
		attributes = append(attributes, semconv.ErrorTypeKey.String(boundedLabel(errorType, 64, semconv.ErrorTypeOther.Value.AsString())))
	}
	m.dnsProviderDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(attributes...))
}

// ObserveJob uses only the configured queue name as a workload label.
func (m *Metrics) ObserveJob(ctx context.Context, queue string, wait, duration time.Duration, failed bool) {
	if m == nil {
		return
	}
	name := attribute.String("izena.job.queue", boundedLabel(queue, 128, "unknown"))
	m.jobWait.Record(ctx, max(0, wait.Seconds()), metric.WithAttributes(name))
	attributes := []attribute.KeyValue{name}
	if failed {
		attributes = append(attributes, semconv.ErrorTypeKey.String("worker_failure"))
	}
	m.jobDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(attributes...))
}

func (m *Metrics) ObserveAuthz(ctx context.Context, operation, decision string, duration time.Duration) {
	if m == nil {
		return
	}
	m.authzDuration.Record(ctx, duration.Seconds(), metric.WithAttributes(
		attribute.String("izena.authz.operation", boundedLabel(operation, 64, "unknown")),
		attribute.String("izena.authz.decision", boundedLabel(decision, 16, "error")),
	))
}

// httpRoute returns a matched route template, or nothing when the request
// matched no route.
func httpRoute(route string) string {
	if route == "unmatched" {
		return ""
	}
	return boundedLabel(route, 256, "")
}

func httpMethod(method string) attribute.KeyValue {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return semconv.HTTPRequestMethodKey.String(method)
	default:
		return semconv.HTTPRequestMethodOther
	}
}

func httpScheme(request *http.Request) string {
	if request.TLS != nil {
		return "https"
	}
	return "http"
}

// boundedLabel keeps attribute values short and single-line, substituting the
// fallback for anything else.
func boundedLabel(value string, max int, fallback string) string {
	if len(value) == 0 || len(value) > max || strings.ContainsAny(value, "\r\n") {
		return fallback
	}
	return value
}
