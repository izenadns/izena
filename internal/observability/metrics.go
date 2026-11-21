package observability

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/izenadns/izena/internal/audit"
	"github.com/izenadns/izena/internal/buildinfo"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// DBPoolStats is the small database health projection needed by metrics. It
// deliberately contains no driver or pool implementation types.
type DBPoolStats struct {
	Acquired float64
	Idle     float64
}

// Metrics owns one isolated Prometheus registry. Isolated registries make
// tests and multiple in-process instances duplicate-safe without mutating the
// process-global default registry.
type Metrics struct {
	registry *prometheus.Registry

	httpRequests        *prometheus.CounterVec
	httpDuration        *prometheus.HistogramVec
	dnsProviderRequests *prometheus.CounterVec
	dnsProviderDuration *prometheus.HistogramVec
	authzChecks         *prometheus.CounterVec
	authzDuration       *prometheus.HistogramVec

	dbMu    sync.RWMutex
	dbStats func() DBPoolStats
}

func NewMetrics(info buildinfo.Info) *Metrics {
	m := &Metrics{registry: prometheus.NewRegistry()}
	m.httpRequests = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "izena_http_requests_total", Help: "Total HTTP requests handled by Izena."}, []string{"route", "method", "status_class"})
	m.httpDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "izena_http_request_duration_seconds", Help: "HTTP request duration in seconds.", Buckets: prometheus.DefBuckets}, []string{"route", "method"})
	m.dnsProviderRequests = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "izena_dns_provider_requests_total", Help: "Total DNS provider requests issued by Izena."}, []string{"provider", "operation", "status_class"})
	m.dnsProviderDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "izena_dns_provider_request_duration_seconds", Help: "DNS provider request duration in seconds.", Buckets: prometheus.DefBuckets}, []string{"provider", "operation"})
	m.authzChecks = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "izena_authz_checks_total", Help: "Total authorization checks performed by Izena."}, []string{"decision", "operation"})
	m.authzDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "izena_authz_check_duration_seconds", Help: "Authorization check duration in seconds.", Buckets: prometheus.DefBuckets}, []string{"operation"})
	// Build labels are attached to a dedicated constant collector so the
	// documented metric remains available without relying on the global
	// registry. The values are bounded before entering Prometheus labels.
	build := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "izena_build_info", Help: "Build metadata for the running Izena process."}, []string{"version", "commit"})
	build.WithLabelValues(metricLabel(info.Version, 128), metricLabel(info.Commit, 128)).Set(1)
	m.registry.MustRegister(build)
	m.registry.MustRegister(m.httpRequests, m.httpDuration, m.dnsProviderRequests, m.dnsProviderDuration, m.authzChecks, m.authzDuration)
	m.registry.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{Name: "izena_audit_finalize_failures_total", Help: "Audit finalization failures observed by Izena."}, func() float64 { return float64(audit.FinalizationFailureCount()) }))
	m.registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "izena_db_pool_acquired_conns", Help: "Currently acquired PostgreSQL connections."}, func() float64 { return m.dbPoolStats().Acquired }))
	m.registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{Name: "izena_db_pool_idle_conns", Help: "Currently idle PostgreSQL connections."}, func() float64 { return m.dbPoolStats().Idle }))
	// These collectors expose the standard process/runtime health surface on
	// the isolated registry without sharing registration state with tests.
	m.registry.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}), collectors.NewGoCollector())
	return m
}

func (m *Metrics) Handler() http.Handler {
	if m == nil || m.registry == nil {
		return http.NotFoundHandler()
	}
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

func (m *Metrics) SetDBPoolStats(provider func() DBPoolStats) {
	if m == nil {
		return
	}
	m.dbMu.Lock()
	m.dbStats = provider
	m.dbMu.Unlock()
}

func (m *Metrics) dbPoolStats() DBPoolStats {
	if m == nil {
		return DBPoolStats{}
	}
	m.dbMu.RLock()
	provider := m.dbStats
	m.dbMu.RUnlock()
	if provider == nil {
		return DBPoolStats{}
	}
	return provider()
}

func (m *Metrics) ObserveHTTP(route, method string, status int, duration time.Duration) {
	if m == nil {
		return
	}
	route, method = normalizeMetricRoute(route), normalizeMetricMethod(method)
	statusClass := statusClass(status)
	m.httpRequests.WithLabelValues(route, method, statusClass).Inc()
	m.httpDuration.WithLabelValues(route, method).Observe(duration.Seconds())
}

func (m *Metrics) ObserveDNSProvider(provider, operation, class string, duration time.Duration) {
	if m == nil {
		return
	}
	operation = metricLabel(operation, 64)
	if operation == "" {
		operation = "unknown"
	}
	if class == "" {
		class = "error"
	}
	provider = metricLabel(provider, 100)
	m.dnsProviderRequests.WithLabelValues(provider, operation, metricLabel(class, 16)).Inc()
	m.dnsProviderDuration.WithLabelValues(provider, operation).Observe(duration.Seconds())
}

func (m *Metrics) ObserveAuthz(operation, decision string, duration time.Duration) {
	if m == nil {
		return
	}
	operation = metricLabel(operation, 64)
	if operation == "" {
		operation = "unknown"
	}
	decision = metricLabel(decision, 16)
	if decision == "" {
		decision = "error"
	}
	m.authzChecks.WithLabelValues(decision, operation).Inc()
	m.authzDuration.WithLabelValues(operation).Observe(duration.Seconds())
}

func normalizeMetricRoute(route string) string {
	if route == "" {
		return "unmatched"
	}
	if len(route) > 256 || strings.ContainsAny(route, "\r\n") {
		return "unmatched"
	}
	return route
}

func normalizeMetricMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return method
	default:
		return "OTHER"
	}
}

func statusClass(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500 && status < 600:
		return "5xx"
	default:
		return "unknown"
	}
}

func metricLabel(value string, max int) string {
	if len(value) == 0 || len(value) > max || strings.ContainsAny(value, "\r\n") {
		return ""
	}
	return value
}
